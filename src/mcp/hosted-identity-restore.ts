import { createHash, randomBytes, randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import { lockUser, lockOrganization } from "../tenancy.js";
import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";

export const PENDING_RECONNECT_PREFIX = "restore:";
const id = z.string().min(1).max(128);
const digestSchema = z.string().regex(/^[a-f0-9]{64}$/);
export const hostedRestoreScopeSchema = z.object({
  operationId: z.string().uuid(), workspaceId: z.string().uuid(), userId: z.string().uuid(),
  organizationId: z.string().uuid(), grantId: z.string().uuid(), previousGrantId: z.string().uuid(),
  clientId: id, resource: z.string().url(), relayWorkspaceId: id, subscriptionId: id,
  defaultAgentName: id, defaultAgentRemoteId: id,
  targets: z.array(z.object({ agent_id: id, original_name: id, original_machine_id: id,
    released_at: z.string().datetime(), conversation_ids: z.array(id).max(100) }).strict()).length(3),
}).strict().superRefine((value, ctx) => {
  for (const key of ["agent_id", "original_name", "original_machine_id"] as const) {
    if (new Set(value.targets.map(target => key === "original_name" ? target[key].toLowerCase() : target[key])).size !== 3) ctx.addIssue({ code: "custom", message: "Duplicate target" });
  }
  if (value.grantId === value.previousGrantId || value.targets.some(target =>
    target.agent_id === value.defaultAgentRemoteId || target.original_name.toLowerCase() === value.defaultAgentName.toLowerCase()
    || new Set(target.conversation_ids).size !== target.conversation_ids.length)) {
    ctx.addIssue({ code: "custom", message: "Restore must preserve the replacement identity and exact distinct pairs" });
  }
});
export type HostedRestoreScope = z.infer<typeof hostedRestoreScopeSchema>;
type Credentials = Array<{ agent_id: string; token: string }>;
const credentialsSchema = z.array(z.object({ agent_id: id, token: z.string().min(1) }).strict()).length(3);
const canonicalJson = (value: unknown): unknown => {
  if (value instanceof Date) return value.toJSON();
  if (Array.isArray(value)) return value.map(canonicalJson);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, child]) => [key, canonicalJson(child)]));
  return value;
};
const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(canonicalJson(value))).digest("hex");
export type HostedRestorePlan = {
  scope: HostedRestoreScope; before: Record<string, unknown>; remoteDigest: string; manifestDigest: string;
};

export class HostedRestoreError extends Error {
  constructor(readonly code: string) { super("Hosted identity restore stopped; inspect the operation before retrying"); this.name = "HostedRestoreError"; }
}
function stop(code: string): never { throw new HostedRestoreError(code); }

// Validate the identity-bearing preview contract before an operator can approve it.
// Preserve the original payload so additional audit/change details remain visible.
const remotePreviewSchema = z.object({
  manifest_digest: digestSchema,
  targets: z.array(z.object({
    agent_id: id, original_address: z.string().min(1).max(257),
    changes: z.object({
      agents: z.object({ action: z.literal("update_existing"), id,
        values: z.object({ name: id, canonical_name: id, status: z.literal("active") }),
        metadata: z.object({ action: z.literal("merge"), chat_grant_id: z.string().uuid() }) }),
      nodes: z.object({ action: z.literal("insert_if_absent"), values: z.object({ machine_id: id }) }),
      agent_node_bindings: z.object({ action: z.literal("insert_if_absent"), values: z.object({ agent_id: id }) }),
      dm_participants: z.object({ action: z.literal("insert_if_absent"), agent_id: id,
        conversation_ids: z.array(id).max(100) }),
    }),
  })).length(3),
});
function validateRemotePreview(scope: HostedRestoreScope, preview: unknown): void {
  const parsed = remotePreviewSchema.safeParse(preview);
  if (!parsed.success) stop("remote_preview_mismatch");
  if (new Set(parsed.data.targets.map(target => target.agent_id)).size !== scope.targets.length) stop("remote_preview_mismatch");
  for (const target of scope.targets) {
    const remote = parsed.data.targets.find(value => value.agent_id === target.agent_id);
    if (!remote || remote.original_address !== `${target.original_name}@${target.original_machine_id}`
      || remote.changes.agents.id !== target.agent_id || remote.changes.agents.values.name !== target.original_name
      || remote.changes.agents.values.canonical_name !== target.original_name.toLowerCase()
      || remote.changes.agents.metadata.chat_grant_id !== scope.grantId
      || remote.changes.nodes.values.machine_id !== target.original_machine_id
      || remote.changes.agent_node_bindings.values.agent_id !== target.agent_id
      || remote.changes.dm_participants.agent_id !== target.agent_id
      || !isDeepStrictEqual([...remote.changes.dm_participants.conversation_ids].sort(), [...target.conversation_ids].sort())) {
      stop("remote_preview_mismatch");
    }
  }
}

function canonicalScope(input: HostedRestoreScope): HostedRestoreScope {
  const scope = hostedRestoreScopeSchema.parse(input);
  return { ...scope, targets: scope.targets.map(target => ({ ...target, conversation_ids: [...target.conversation_ids].sort() }))
    .sort((a, b) => a.agent_id.localeCompare(b.agent_id)) };
}
function remoteManifest(scope: HostedRestoreScope) {
  return { operation_id: scope.operationId, grant_id: scope.grantId, cloud_workspace_id: scope.workspaceId,
    owner_hash: createHash("sha256").update(scope.userId).digest("hex"), targets: scope.targets };
}

export type HostedRestoreRemote = {
  plan(manifest: ReturnType<typeof remoteManifest>): Promise<{ manifest_digest: string; targets: unknown[] }>;
  prepare(manifest: ReturnType<typeof remoteManifest>, digest: string, secret: string): Promise<{ phase: string; credentials: Credentials }>;
  activate(manifest: ReturnType<typeof remoteManifest>, digest: string, secret: string): Promise<{ phase: string }>;
  cancel(operationId: string, digest: string): Promise<{ phase: string }>;
  status(operationId: string): Promise<{ phase: string; manifest_digest?: string }>;
};
/** Existing bound relay only; never provision a connection as part of preview.
 * No automatic write retry and no upstream/driver error text enters output. */
export function hostedRestoreRemote(baseUrl: string, workspaceKey: string): HostedRestoreRemote {
  let origin: URL;
  try { origin = new URL(baseUrl); } catch { stop("remote_https_required"); }
  if (origin.protocol !== "https:" || origin.username || origin.password || origin.search || origin.hash) stop("remote_https_required");
  const request = async (path: string, body?: unknown): Promise<Record<string, unknown>> => {
    try {
      const response = await fetch(`${baseUrl.replace(/\/$/, "")}/v1/agents/hosted-restore/${path}`, {
        method: body === undefined ? "GET" : "POST", redirect: "error", signal: AbortSignal.timeout(15_000),
        headers: { authorization: `Bearer ${workspaceKey}`, "content-type": "application/json",
          "x-relaycast-origin-actor": "relay-control/operator-hosted-restore" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      if (!response.ok) { await response.body?.cancel(); stop(`remote_http_${response.status}`); }
      const payload = z.object({ ok: z.literal(true), data: z.record(z.string(), z.unknown()) }).parse(await response.json());
      return payload.data;
    } catch (error) { if (error instanceof HostedRestoreError) throw error; stop("remote_outcome_unknown"); }
  };
  const handoff = (manifest: ReturnType<typeof remoteManifest>, digest: string, secret: string) => ({ manifest, manifest_digest: digest, handoff_secret: secret });
  return {
    async plan(manifest) { return z.object({ manifest_digest: digestSchema, targets: z.array(z.unknown()).length(3) }).parse(await request("plan", manifest)); },
    async prepare(manifest, digest, secret) { return z.object({ phase: z.enum(["prepared", "active"]), credentials: credentialsSchema })
      .parse(await request("prepare", handoff(manifest, digest, secret))); },
    async activate(manifest, digest, secret) { return z.object({ phase: z.literal("active") }).parse(await request("activate", handoff(manifest, digest, secret))); },
    async cancel(operationId, digest) { return z.object({ phase: z.literal("cancelled") }).parse(await request("cancel", { operation_id: operationId, manifest_digest: digest })); },
    async status(operationId) { return z.object({ phase: z.enum(["absent", "prepared", "active", "cancelled"]), manifest_digest: digestSchema.optional() })
      .parse(await request(encodeURIComponent(operationId))); },
  };
}

type Operation = Record<string, unknown> & {
  id: string; manifest: HostedRestoreScope; manifest_digest: string; remote_digest: string;
  before_state: Record<string, unknown>; participant_ids: string[]; chat_identity_ids: string[];
  handoff_ciphertext: string; credentials_ciphertext: string | null; phase: string;
};
type Dependencies = {
  database: Database; keyring: EncryptionKeyring;
  remote(scope: HostedRestoreScope): Promise<HostedRestoreRemote>;
};

/** The operator uses the same tenant/grant/owner lock order as named-chat admission. */
export function createHostedIdentityRestorer(deps: Dependencies) {
  const encrypt = (value: string) => encryptSecret(value, deps.keyring.active);
  const decrypt = (value: string) => decryptSecret(value, deps.keyring);
  async function readOperation(id: string, db: SqlExecutor = deps.database) {
    return (await db.query<Operation>('SELECT * FROM hosted_identity_restore_operations WHERE id=$1', [id])).rows[0];
  }
  async function lock(tx: SqlExecutor, scope: HostedRestoreScope) {
    await lockUser(tx, scope.userId);
    await lockOrganization(tx, scope.organizationId);
    await tx.query('SELECT id FROM mcp_oauth_grants WHERE id=$1 FOR UPDATE', [scope.grantId]);
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))', ['selfhost-hosted-mcp', `${scope.workspaceId}:${scope.userId}`]);
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`hosted-restore:${scope.operationId}`]);
  }
  async function scopeState(db: SqlExecutor, scope: HostedRestoreScope, reconciling = false) {
    const grant = (await db.query('SELECT * FROM mcp_oauth_grants WHERE id=$1', [scope.grantId])).rows[0];
    const oldGrant = (await db.query('SELECT * FROM mcp_oauth_grants WHERE id=$1', [scope.previousGrantId])).rows[0];
    const sameScope = (row: Record<string, unknown> | undefined) => row && row.workspace_id === scope.workspaceId
      && row.user_id === scope.userId && row.organization_id === scope.organizationId && row.client_id === scope.clientId && row.resource === scope.resource;
    if (!grant || !sameScope(grant) || grant.revoked_at || (!reconciling && (grant.agent_name !== scope.defaultAgentName || grant.agent_remote_id !== scope.defaultAgentRemoteId))
      || !oldGrant || !sameScope(oldGrant) || !oldGrant.revoked_at || oldGrant.revoked_reason !== 'refresh_token_reused'
      || !scope.targets.some(target => target.agent_id === oldGrant.agent_remote_id)) stop('grant_scope_changed');
    const membership = await db.query(`SELECT 1 FROM workspaces w JOIN organization_memberships m ON m.organization_id=w.organization_id
      WHERE w.id=$1 AND w.organization_id=$2 AND w.relaycast_workspace_id=$3 AND m.user_id=$4 AND m.role<>'guest'`,
    [scope.workspaceId, scope.organizationId, scope.relayWorkspaceId, scope.userId]);
    if (!membership.rows.length) stop('workspace_access_changed');
    const sessions = await db.query(`SELECT id FROM mcp_oauth_sessions WHERE grant_id=$1 AND token_family_id=$2 AND user_id=$3
      AND organization_id=$4 AND workspace_id=$5 AND revoked_at IS NULL AND refresh_token_expires_at>$6 LIMIT 1`,
    [scope.grantId, grant.token_family_id, scope.userId, scope.organizationId, scope.workspaceId, new Date()]);
    if (!sessions.rows.length) stop('grant_not_refreshable');
    if (reconciling) return { grant, previousGrant: oldGrant, subscriptionDigest: 'completed_remote_activation' };
    const subscription = (await db.query('SELECT * FROM mcp_chat_event_subscriptions WHERE id=$1', [scope.subscriptionId])).rows[0];
    if (!subscription || subscription.grant_id !== scope.grantId || subscription.status !== 'active'
      || !subscription.refresh_before || new Date(subscription.refresh_before as string).getTime() <= Date.now()) stop('subscription_changed');
    return { grant, previousGrant: oldGrant, subscriptionDigest: hash(subscription) };
  }
  async function absentTargets(db: SqlExecutor, scope: HostedRestoreScope) {
    const existing = await db.query(`SELECT id FROM hosted_relay_participants WHERE relaycast_workspace_id=$1
      AND (lower(agent_name)=ANY($2::text[]) OR agent_remote_id=ANY($3::text[]))`,
    [scope.relayWorkspaceId, scope.targets.map(target => target.original_name.toLowerCase()), scope.targets.map(target => target.agent_id)]);
    if (existing.rows.length) stop('original_binding_exists');
  }
  function verifyOperation(row: Operation | undefined, scope: HostedRestoreScope, digest: string): Operation {
    if (!row || !isDeepStrictEqual(row.manifest, scope) || row.manifest_digest !== digest) stop('operation_conflict');
    if (row.phase === 'cancelled') stop('operation_cancelled');
    return row;
  }
  function credentials(row: Operation): Credentials {
    if (!row.credentials_ciphertext) stop('handoff_missing');
    return credentialsSchema.parse(JSON.parse(decrypt(row.credentials_ciphertext)));
  }
  function matchingCredentials(scope: HostedRestoreScope, issued: Credentials) {
    if (new Set(issued.map(value => value.agent_id)).size !== 3 || scope.targets.some(target => !issued.some(value => value.agent_id === target.agent_id))) stop('remote_identity_mismatch');
  }
  async function checkBindings(tx: SqlExecutor, scope: HostedRestoreScope, row: Operation, allowMissing = false) {
    const issued = row.credentials_ciphertext ? credentials(row) : [];
    for (let index = 0; index < scope.targets.length; index++) {
      const target = scope.targets[index]!;
      const participant = (await tx.query('SELECT * FROM hosted_relay_participants WHERE id=$1 FOR UPDATE', [row.participant_ids[index]])).rows[0];
      const chat = (await tx.query('SELECT * FROM mcp_chat_identities WHERE id=$1 FOR UPDATE', [row.chat_identity_ids[index]])).rows[0];
      if ((!allowMissing && (!participant || !chat)) || participant && (participant.workspace_id !== scope.workspaceId || participant.user_id !== scope.userId
        || participant.relaycast_workspace_id !== scope.relayWorkspaceId || participant.agent_name !== target.original_name || participant.agent_remote_id !== target.agent_id
        || participant.session_hash !== null || participant.chat_grant_id !== scope.grantId || participant.relaygate_agent_id !== null
        || decrypt(participant.token_ciphertext as string) !== issued.find(value => value.agent_id === target.agent_id)?.token)
        || chat && (chat.grant_id !== scope.grantId || chat.participant_id !== row.participant_ids[index]
          || chat.session_hash !== `${PENDING_RECONNECT_PREFIX}${scope.operationId}:${index}`)) stop('attached_binding_changed');
      if ((await tx.query('SELECT 1 FROM mcp_chat_identities WHERE participant_id=$1 AND id<>$2', [row.participant_ids[index], row.chat_identity_ids[index]])).rows.length) stop('identity_in_use');
    }
  }
  return {
    async plan(input: HostedRestoreScope) {
      const scope = canonicalScope(input), before = await scopeState(deps.database, scope);
      await absentTargets(deps.database, scope);
      if (await readOperation(scope.operationId)) stop('operation_exists_use_status');
      const remote = await (await deps.remote(scope)).plan(remoteManifest(scope));
      validateRemotePreview(scope, remote);
      const manifestDigest = hash({ scope, before, remoteDigest: remote.manifest_digest });
      return { scope, before, remoteDigest: remote.manifest_digest, manifestDigest,
        preview: { operationId: scope.operationId, manifestDigest, dryRun: true, remote: remote.targets,
          local: scope.targets.map(target => ({ agentRemoteId: target.agent_id, participant: 'insert original ID with encrypted credential',
            chatBinding: 'explicit reconnect reservation; no historical session inferred' })),
          untouched: ['existing identities', 'grants', 'subscriptions', 'policies', 'history'], previousGrantAttribution: 'only the retained pinned identity is proven' } };
    },
    async apply(plan: HostedRestorePlan) {
      const scope = canonicalScope(plan.scope);
      if (hash({ scope, before: plan.before, remoteDigest: plan.remoteDigest }) !== plan.manifestDigest) stop('plan_changed');
      if (!await readOperation(scope.operationId)) {
        await deps.database.transaction(async tx => {
          await lock(tx, scope);
          const existing = await readOperation(scope.operationId, tx);
          if (existing) { verifyOperation(existing, scope, plan.manifestDigest); return; }
          if (hash(await scopeState(tx, scope)) !== hash(plan.before)) stop('before_state_changed');
          await absentTargets(tx, scope);
          await tx.query(`INSERT INTO hosted_identity_restore_operations
            (id,workspace_id,user_id,grant_id,relaycast_workspace_id,manifest,manifest_digest,remote_digest,before_state,participant_ids,chat_identity_ids,handoff_ciphertext,phase)
            VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9::jsonb,$10::uuid[],$11::uuid[],$12,'planned')`,
          [scope.operationId, scope.workspaceId, scope.userId, scope.grantId, scope.relayWorkspaceId, JSON.stringify(scope), plan.manifestDigest,
            plan.remoteDigest, JSON.stringify(plan.before), scope.targets.map(() => randomUUID()), scope.targets.map(() => randomUUID()), encrypt(randomBytes(32).toString('hex'))]);
        });
      }
      let row = verifyOperation(await readOperation(scope.operationId), scope, plan.manifestDigest);
      const remote = await deps.remote(scope), secret = decrypt(row.handoff_ciphertext);
      if (row.phase === 'planned') {
        const prepared = await remote.prepare(remoteManifest(scope), row.remote_digest, secret);
        matchingCredentials(scope, prepared.credentials);
        await deps.database.query(`UPDATE hosted_identity_restore_operations SET credentials_ciphertext=$2,phase='prepared',updated_at=now()
          WHERE id=$1 AND phase='planned'`, [scope.operationId, encrypt(JSON.stringify(prepared.credentials))]);
      }
      row = verifyOperation(await readOperation(scope.operationId), scope, plan.manifestDigest);
      if (row.phase === 'prepared') {
        const issued = credentials(row); matchingCredentials(scope, issued);
        await deps.database.transaction(async tx => {
          await lock(tx, scope);
          const current = verifyOperation(await readOperation(scope.operationId, tx), scope, plan.manifestDigest);
          if (current.phase !== 'prepared') return;
          if (hash(await scopeState(tx, scope)) !== hash(current.before_state)) stop('before_state_changed');
          await absentTargets(tx, scope);
          for (let index = 0; index < scope.targets.length; index++) {
            const target = scope.targets[index]!;
            await tx.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,session_hash,agent_name,agent_remote_id,token_ciphertext,chat_grant_id)
              VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8)`, [current.participant_ids[index], scope.workspaceId, scope.userId, scope.relayWorkspaceId,
              target.original_name, target.agent_id, encrypt(issued.find(value => value.agent_id === target.agent_id)!.token), scope.grantId]);
            await tx.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at) VALUES ($1,$2,$3,$4,now(),now())`,
              [current.chat_identity_ids[index], scope.grantId, `${PENDING_RECONNECT_PREFIX}${scope.operationId}:${index}`, current.participant_ids[index]]);
          }
          await tx.query("UPDATE hosted_identity_restore_operations SET phase='attached',updated_at=now() WHERE id=$1", [scope.operationId]);
        });
      }
      await deps.database.transaction(async tx => {
        await lock(tx, scope);
        const current = verifyOperation(await readOperation(scope.operationId, tx), scope, plan.manifestDigest);
        if (current.phase === 'active') return;
        if (current.phase !== 'attached') stop('operation_phase_changed');
        const remoteState = await remote.status(scope.operationId);
        if (remoteState.phase === "cancelled") stop("remote_operation_cancelled");
        if (remoteState.phase === 'active') {
          if (remoteState.manifest_digest !== current.remote_digest) stop('remote_operation_conflict');
          // A committed remote activation reconciles independently of later
          // subscription delivery/renewal; live grant and generation checks remain.
          await scopeState(tx, scope, true);
        } else if (hash(await scopeState(tx, scope)) !== hash(current.before_state)) stop('before_state_changed');
        await checkBindings(tx, scope, current);
        // Retain the grant lock through activation. An unknown remote result
        // leaves attached state for exact-operation reconciliation.
        await remote.activate(remoteManifest(scope), current.remote_digest, secret);
        await tx.query("UPDATE hosted_identity_restore_operations SET phase='active',updated_at=now() WHERE id=$1", [scope.operationId]);
      });
      return { operationId: scope.operationId, phase: 'active', reconnectRequired: 3 };
    },
    async status(operationId: string) {
      const row = await readOperation(z.string().uuid().parse(operationId));
      if (!row) return { operationId, phase: 'absent' };
      const remote = await (await deps.remote(canonicalScope(row.manifest))).status(operationId);
      return { operationId, phase: row.phase, remotePhase: remote.phase, manifestDigest: row.manifest_digest };
    },
    async cancel(operationId: string, manifestDigest: string) {
      const existing = await readOperation(z.string().uuid().parse(operationId));
      if (!existing || existing.manifest_digest !== digestSchema.parse(manifestDigest)) stop('operation_conflict');
      const scope = canonicalScope(existing.manifest), remote = await deps.remote(scope);
      return deps.database.transaction(async tx => {
        await lock(tx, scope);
        const row = await readOperation(operationId, tx);
        if (!row || row.manifest_digest !== manifestDigest) stop('operation_conflict');
        if (row.phase === 'active') stop('forward_repair_required');
        await checkBindings(tx, scope, row, true);
        const state = await remote.status(operationId);
        if (state.phase === 'active') stop('forward_repair_required');
        if (state.phase !== 'absent') {
          if (state.manifest_digest !== row.remote_digest) stop('remote_operation_conflict');
          await remote.cancel(operationId, row.remote_digest);
        }
        await tx.query('DELETE FROM mcp_chat_identities WHERE id=ANY($1::uuid[])', [row.chat_identity_ids]);
        await tx.query('DELETE FROM hosted_relay_participants WHERE id=ANY($1::uuid[])', [row.participant_ids]);
        await tx.query("UPDATE hosted_identity_restore_operations SET phase='cancelled',credentials_ciphertext=NULL,updated_at=now() WHERE id=$1", [operationId]);
        return { operationId, phase: 'cancelled' };
      });
    },
  };
}

/** Resolve only the already-bound workspace. No registration or provisioning. */
export function defaultHostedIdentityRestorer(database: Database, keyring: EncryptionKeyring, baseUrl: string) {
  return createHostedIdentityRestorer({ database, keyring, async remote(scope) {
    const row = (await database.query<{ relaycast_api_key_ciphertext: string }>(`SELECT relaycast_api_key_ciphertext FROM workspaces
      WHERE id=$1 AND relaycast_workspace_id=$2`, [scope.workspaceId, scope.relayWorkspaceId])).rows[0];
    if (!row?.relaycast_api_key_ciphertext) stop('relay_binding_changed');
    return hostedRestoreRemote(baseUrl, decryptSecret(row.relaycast_api_key_ciphertext, keyring));
  } });
}
