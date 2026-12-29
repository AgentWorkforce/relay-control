import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import type { EncryptionKeyring } from "../crypto.js";
import { openQuestion } from "../human-inbox/questions.js";
import { validShareSessionId, type SessionShareCheck } from "../sessions/share-check.js";
import { canonicalUuid, controlBearer, erasureRewriteRule, protocol, renderComment, sha256, tenant, type Operation, type Tenant } from "./linear-contract.js";
import { LinearPluginError, linearProvider, wireIssue } from "./linear-provider.js";
import { configInput, installationInput, linearPluginStore, personalInput } from "./linear-store.js";

const uuidTenant = tenant.extend({ orgId: canonicalUuid, workspaceId: canonicalUuid });
const envelope = z.strictObject({ scope: uuidTenant, input: z.unknown() });
const hook = z.object({
  webhookTimestamp: z.number().int(),
  organizationId: canonicalUuid,
  type: z.string(),
  action: z.string(),
  data: z.unknown(),
});
const hookIssue = z.object({
  id: canonicalUuid, identifier: protocol.getIssue.output.shape.issues.element.shape.key.optional(),
  title: z.string().min(1).max(512).optional(),
  teamId: canonicalUuid.optional(), archivedAt: z.string().nullable().optional(),
});
const denied = () => new LinearPluginError(403, "linear_plugin_refused");
const refused = () => new LinearPluginError(409, "linear_plugin_comment_conflict");
const accepted = { accepted: true } as const;
const retracted = "Agent Relay removed its work-group update.";
const upstream = () => new LinearPluginError(502, "linear_upstream_unavailable");

export function isLinearOperation(operation: string): operation is Operation {
  return Object.hasOwn(protocol, operation);
}

export function linearPlugin(deps: {
  db: Database; encryption: EncryptionKeyring; ownership: SessionShareCheck; fetcher?: typeof fetch;
}) {
  const store = linearPluginStore(deps.db, deps.encryption);

  function client(install: Awaited<ReturnType<typeof store.authorize>>) {
    return linearProvider(install.credential().token, deps.fetcher);
  }

  function live(install: Awaited<ReturnType<typeof store.authorize>>) {
    return install.settings.enabled && !install.settings.dryRun;
  }

  async function requireLiveComment(install: Awaited<ReturnType<typeof store.authorize>>, scope: Tenant, tx: SqlExecutor) {
    if (!live(install) || await store.optOutOverflow(scope, tx)) throw denied();
  }

  async function allowedIssue(install: Awaited<ReturnType<typeof store.authorize>>, id: string) {
    const issue = await client(install).lookupId(install.row.team_ids, id);
    if (!issue || install.settings.optedOutIssues.includes(issue.id) ||
        install.settings.optedOutTeams.includes(issue.identifier.split("-")[0]!)) throw denied();
    return issue;
  }

  return {
    async adminAction(action: "read" | "install" | "config" | "optOut", scope: Tenant, raw: unknown, userId: string) {
      if (action === "read") return store.adminView(scope);
      if (action === "config") return store.configure(scope, configInput.parse(raw));
      if (action === "optOut") return store.optOut(scope, userId, personalInput.parse(raw).optedOut);
      const input = installationInput.parse(raw);
      const identity = await linearProvider(input.token, deps.fetcher).identity();
      return store.install(scope, input, { orgId: identity.organization.id, actorId: identity.id });
    },
    async run(operation: Operation, authorization: string | undefined, body: unknown) {
      const bearer = controlBearer.safeParse(authorization);
      if (!bearer.success) throw new LinearPluginError(401, "linear_plugin_auth_required");
      const { scope, input } = envelope.parse(body);
      const install = await store.authorize(scope, bearer.data);

      switch (operation) {
        case "getConfig": {
          protocol.getConfig.input.parse(input);
          return store.runnerConfig(scope, install.row);
        }
        case "listIssues": {
          const value = protocol.listIssues.input.parse(input);
          if (!install.settings.enabled) throw denied();
          const page = await client(install).page(install.row.team_ids, value.cursor);
          for (const issue of page.issues)
            await store.intake(scope, issue.id, new Date(issue.updatedAt), wireIssue(issue));
          return { issues: page.issues.map(wireIssue), cursor: page.cursor };
        }
        case "getIssue": {
          const value = protocol.getIssue.input.parse(input);
          if (!install.settings.enabled) throw denied();
          return { issues: (await client(install).lookup(install.row.team_ids, value)).map(wireIssue) };
        }
        case "findComment": {
          const value = protocol.findComment.input.parse(input);
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (!binding?.custody_token) return { present: false };
            const found = await client(current).find(value.issueId, value.commentId, current.row.provider_actor_id,
              current.row.provider_org_id, binding.custody_token);
            return found.present && !(binding.retired && found.body === retracted)
              ? { present: true, digest: found.digest } : { present: false };
          });
        }
        case "createComment": {
          const value = protocol.createComment.input.parse(input);
          if (!live(install)) throw denied();
          const digest = sha256(renderComment(value.aggregate));
          // Validate scope and collision before recording custody. The committed
          // marker makes an uncertain create recoverable by ID and proof.
          const exists = await deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            await requireLiveComment(current, scope, tx);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (binding?.retired) throw denied();
            await allowedIssue(current, value.issueId);
            const prior = await client(current).find(value.issueId, value.commentId, current.row.provider_actor_id,
              current.row.provider_org_id, binding?.custody_token ?? undefined);
            if (prior.present) {
              if (!binding?.custody_token || prior.digest !== digest) throw refused();
              return true;
            }
            if (!binding) await store.reserve(tx, scope, value.issueId, value.commentId);
            return false;
          });
          if (exists) return accepted;
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            await requireLiveComment(current, scope, tx);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (!binding?.custody_token || binding.retired) throw denied();
            await allowedIssue(current, value.issueId);
            const provider = client(current);
            const prior = await provider.find(value.issueId, value.commentId, current.row.provider_actor_id,
              current.row.provider_org_id, binding.custody_token);
            if (!prior.present) await provider.create(value.issueId, value.commentId, value.aggregate, binding.custody_token);
            else if (prior.digest !== digest) throw refused();
            return accepted;
          });
        }
        case "updateComment": {
          const value = protocol.updateComment.input.parse(input);
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (!binding?.custody_token || binding.retired) throw denied();
            if (!value.erasure) {
              await requireLiveComment(current, scope, tx);
              await allowedIssue(current, value.issueId);
            }
            const provider = client(current);
            const prior = await provider.find(value.issueId, value.commentId, current.row.provider_actor_id,
              current.row.provider_org_id, binding.custody_token);
            if (!prior.present) throw refused();
            if (prior.digest === sha256(renderComment(value.aggregate))) return accepted;
            if (value.erasure && erasureRewriteRule(prior.body, value.aggregate) !== "allow")
              throw new LinearPluginError(409, "linear_plugin_erase_rewrite_requires_delete");
            await provider.update(value.issueId, value.commentId, renderComment(value.aggregate), binding.custody_token);
            return accepted;
          });
        }
        case "deleteComment": {
          const value = protocol.deleteComment.input.parse(input);
          const binding = await deps.db.transaction(async (tx) => {
            await store.authorize(scope, bearer.data, tx, true);
            return store.retire(tx, scope, value.issueId, value.commentId);
          });
          if (!binding.custody_token) return accepted;
          // A prior read can report absence before an uncertain create appears in Linear.
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            const currentBinding = await store.binding(tx, scope, value.issueId, value.commentId);
            const custodyToken = currentBinding?.custody_token;
            if (!currentBinding?.retired || !custodyToken) throw denied();
            const provider = client(current);
            const find = () => provider.find(value.issueId, value.commentId, current.row.provider_actor_id,
              current.row.provider_org_id, custodyToken);
            const prior = await find();
            // Linear deletes a root's replies together with it, and a new
            // reply can appear at any time. Retract only the verified body.
            if (prior.present && prior.body !== retracted) {
              await provider.update(value.issueId, value.commentId, retracted, custodyToken);
              const verified = await find();
              if (verified.present && verified.body !== retracted) throw upstream();
            }
            await store.markErased(tx, scope, value.issueId, value.commentId);
            return accepted;
          });
        }
        case "publishSuggestion": {
          const value = protocol.publishSuggestion.input.parse(input);
          const owner = value.ownerId;
          if (!live(install) || !install.settings.suggestions || await store.optedOut(scope, owner)) throw denied();
          if (!validShareSessionId(value.sessionId)) throw new LinearPluginError(400, "linear_plugin_invalid_request");
          const identity = { ownerUserId: owner, ownerOrganizationId: scope.orgId, ownerWorkspaceId: scope.workspaceId,
            sessionId: value.sessionId, source: value.source };
          const verdict = await deps.ownership.verify(identity, owner, "create");
          if (verdict.outcome === "unsupported" || verdict.outcome === "unavailable")
            throw new LinearPluginError(503, "linear_plugin_ownership_unavailable");
          if (verdict.outcome !== "owned_live_readable" || Object.keys(identity).some((key) =>
            identity[key as keyof typeof identity] !== verdict.attested[key as keyof typeof identity])) throw denied();
          const issue = await allowedIssue(install, value.issueId);
          await openQuestion(deps.db, { workspaceId: scope.workspaceId, ownerUserId: owner }, {
            agentId: "linear-auto-update", name: "Linear auto-update",
          }, {
            question: `A completed session may relate to Linear issue ${issue.identifier}. Review the match in Linear.`,
            severity: "normal", idempotency_key: value.dedupeKey, inbox_version: 1, expires_in_minutes: 1440,
          }, undefined, {
            authorize: async (tx) => {
              const current = await store.authorize(scope, bearer.data, tx, true);
              if (!live(current) || !current.settings.suggestions || await store.optedOut(scope, owner, tx) ||
                  current.settings.optedOutIssues.includes(issue.id) || current.settings.optedOutTeams.includes(issue.identifier.split("-")[0]!) ||
                  !current.row.team_ids.includes(issue.team.id)) throw denied();
            },
          });
          return accepted;
        }
      }
    },
    async webhook(id: string, signature: string | undefined, raw: Buffer) {
      const { scope, row, credential } = await store.webhook(canonicalUuid.parse(id));
      const digest = createHmac("sha256", credential.webhookSecret).update(raw).digest();
      if (!signature || !/^[0-9a-f]{64}$/iu.test(signature) || !timingSafeEqual(digest, Buffer.from(signature, "hex")))
        throw new LinearPluginError(401, "linear_webhook_signature");
      let payload: unknown;
      try { payload = JSON.parse(raw.toString("utf8")); }
      catch { throw new LinearPluginError(400, "linear_webhook_invalid"); }
      const verified = hook.parse(payload);
      if (verified.organizationId !== row.provider_org_id || Math.abs(Date.now() - verified.webhookTimestamp) > 60_000)
        throw new LinearPluginError(401, "linear_webhook_scope");
      if (verified.type === "Issue" && ["create", "update", "remove"].includes(verified.action)) {
        const issue = hookIssue.parse(verified.data);
        const allowed = row.team_ids.includes(issue.teamId ?? "") && !!issue.identifier && !!issue.title;
        const inactive = verified.action === "remove" || Boolean(issue.archivedAt);
        await store.intake(scope, issue.id, new Date(verified.webhookTimestamp),
          allowed && !inactive ? { key: issue.identifier!, title: issue.title! } : null);
      }
      return accepted;
    },
  };
}
