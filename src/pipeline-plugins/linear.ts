import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import type { Database } from "../database.js";
import type { EncryptionKeyring } from "../crypto.js";
import { openQuestion } from "../human-inbox/questions.js";
import { controlBearer, protocol, renderComment, sha256, tenant, type Operation, type Tenant } from "./linear-contract.js";
import { LinearPluginError, linearProvider, wireIssue } from "./linear-provider.js";
import { configInput, installationInput, linearPluginStore, personalInput } from "./linear-store.js";

const uuidTenant = tenant.extend({ orgId: z.uuid(), workspaceId: z.uuid() });
const envelope = z.strictObject({ scope: uuidTenant, input: z.unknown() });
const hook = z.object({
  webhookTimestamp: z.number().int(),
  organizationId: z.uuid(),
  type: z.string(),
  action: z.string(),
  data: z.unknown(),
});
const hookIssue = z.object({
  id: z.uuid(), identifier: protocol.getIssue.output.shape.issues.element.shape.key.optional(),
  title: z.string().min(1).max(512).optional(),
  teamId: z.uuid().optional(), archivedAt: z.string().nullable().optional(),
});
const denied = () => new LinearPluginError(403, "linear_plugin_refused");
const refused = () => new LinearPluginError(409, "linear_plugin_comment_conflict");
const accepted = { accepted: true } as const;

export function isLinearOperation(operation: string): operation is Operation {
  return Object.hasOwn(protocol, operation);
}

export function linearPlugin(deps: { db: Database; encryption: EncryptionKeyring; fetcher?: typeof fetch }) {
  const store = linearPluginStore(deps.db, deps.encryption);

  function client(install: Awaited<ReturnType<typeof store.authorize>>) {
    return linearProvider(install.credential().token, deps.fetcher);
  }

  function live(install: Awaited<ReturnType<typeof store.authorize>>) {
    return install.settings.enabled && !install.settings.dryRun;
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
          return install.settings;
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
            if (!await store.binding(tx, scope, value.issueId, value.commentId)) return { present: false };
            const found = await client(current).find(value.issueId, value.commentId, current.row.provider_actor_id);
            return found.present ? { present: true, digest: found.digest } : { present: false };
          });
        }
        case "createComment": {
          const value = protocol.createComment.input.parse(input);
          if (!live(install)) throw denied();
          // Commit custody before the provider call, so an uncertain create can still be found and erased.
          await deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            if (!live(current)) throw denied();
            await store.reserve(tx, scope, value.issueId, value.commentId);
          });
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (!binding || binding.retired || !live(current)) throw denied();
            await allowedIssue(current, value.issueId);
            const provider = client(current);
            const prior = await provider.find(value.issueId, value.commentId, current.row.provider_actor_id);
            if (!prior.present) await provider.create(value.issueId, value.commentId, value.aggregate);
            else if (prior.digest !== sha256(renderComment(value.aggregate))) throw refused();
            return accepted;
          });
        }
        case "updateComment": {
          const value = protocol.updateComment.input.parse(input);
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            if (!binding || binding.retired) throw denied();
            if (!value.erasure) {
              if (!live(current)) throw denied();
              await allowedIssue(current, value.issueId);
            }
            const provider = client(current);
            const prior = await provider.find(value.issueId, value.commentId, current.row.provider_actor_id);
            if (!prior.present) throw refused();
            if (prior.digest === sha256(renderComment(value.aggregate))) return accepted;
            if (value.erasure) {
              const original = /^Agent Relay work-group update: ([1-9][0-9]*) completed sessions?\. Latest completion: (\d{4}-\d{2}-\d{2})\.$/u.exec(prior.body);
              if (!original || value.aggregate.sessions >= Number(original[1]) || value.aggregate.lastCompletedOn > original[2]!) throw denied();
            }
            await provider.update(value.issueId, value.commentId, value.aggregate);
            return accepted;
          });
        }
        case "deleteComment": {
          const value = protocol.deleteComment.input.parse(input);
          const known = await deps.db.transaction(async (tx) => {
            await store.authorize(scope, bearer.data, tx, true);
            const binding = await store.binding(tx, scope, value.issueId, value.commentId);
            await store.retire(tx, scope, value.issueId, value.commentId);
            return Boolean(binding);
          });
          if (!known) return accepted;
          return deps.db.transaction(async (tx) => {
            const current = await store.authorize(scope, bearer.data, tx, true);
            if (!(await store.binding(tx, scope, value.issueId, value.commentId))?.retired) throw denied();
            const provider = client(current);
            const prior = await provider.find(value.issueId, value.commentId, current.row.provider_actor_id);
            if (prior.present) await provider.delete(value.commentId);
            return accepted;
          });
        }
        case "publishSuggestion": {
          const value = protocol.publishSuggestion.input.parse(input);
          const owner = z.uuid().parse(value.ownerId);
          if (!live(install) || !install.settings.suggestions || install.settings.optedOutUsers.includes(owner)) throw denied();
          const issue = await allowedIssue(install, value.issueId);
          await openQuestion(deps.db, { workspaceId: scope.workspaceId, ownerUserId: owner }, {
            agentId: "linear-auto-update", name: "Linear auto-update",
          }, {
            question: `A completed session may relate to Linear issue ${issue.identifier}. Review the match in Linear.`,
            severity: "normal", idempotency_key: value.dedupeKey, inbox_version: 1, expires_in_minutes: 1440,
          }, undefined, {
            authorize: async (tx) => {
              const current = await store.authorize(scope, bearer.data, tx, true);
              if (!live(current) || !current.settings.suggestions || current.settings.optedOutUsers.includes(owner) ||
                  current.settings.optedOutIssues.includes(issue.id) || current.settings.optedOutTeams.includes(issue.identifier.split("-")[0]!) ||
                  !current.row.team_ids.includes(issue.team.id)) throw denied();
            },
          });
          return accepted;
        }
      }
    },
    async webhook(id: string, signature: string | undefined, raw: Buffer) {
      const { scope, row, credential } = await store.webhook(z.uuid().parse(id));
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
