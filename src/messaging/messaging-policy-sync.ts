import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { iso } from "../admin/audit.js";
import { renewalQueue } from "../sessions/directory-renewal.js";
import {
  bumpMessagingGeneration, messagingPolicy, messagingPolicySnapshot, messagingWorkspace,
  type MessagingMode, type MessagingPolicySnapshot,
} from "./messaging-scope.js";

/**
 * Pushes each workspace's messaging policy to the Relaycast engine
 * (docs/messaging-scope.md, "Sync to the engine"; relaycast
 * docs/messaging-policy.md, "Control contract").
 *
 * Off unless SELFHOST_MESSAGING_POLICY_SYNC=true. Every
 * MESSAGING_POLICY_SYNC_INTERVAL_MS, and right after a settings write, each
 * workspace with a Relaycast binding whose policy the engine should hold is
 * checked: when its generation is past the acknowledged one, or the attested
 * agent owners changed, the full snapshot is sent with
 * `PUT /internal/workspaces/:relaycastWorkspaceId/messaging-policy`. The worker
 * never runs on a request path; a route only enqueues.
 *
 * Mode off stays off: a workspace whose mode is off and that this Control
 * never pushed to its current Relaycast workspace is never pushed (the engine
 * already treats a workspace without a policy as off). Once pushed, every
 * later change is pushed, mode off included, so that turning a workspace back
 * to off reaches the engine.
 */

export const MESSAGING_POLICY_SYNC_INTERVAL_MS = 10_000;
/** Workspaces pushed at once (a few short transactions and one or two HTTP calls each). */
export const MESSAGING_POLICY_SYNC_CONCURRENCY = 2;
/** One engine call. */
export const MESSAGING_POLICY_PUSH_TIMEOUT_MS = 10_000;
/** Statement and lock wait bound of each read. */
export const MESSAGING_POLICY_QUERY_TIMEOUT_MS = 5_000;
/** Backstop for a transaction whose connection hangs (see DIRECTORY_RENEW_HUNG_MS). */
export const MESSAGING_POLICY_HUNG_MS = 30_000;
/** A replica holds a workspace this long at most; well above a run's worst case. */
export const MESSAGING_POLICY_LEASE_MS = 60_000;
/** The first retry after a failure; doubled each time up to the maximum. */
export const MESSAGING_POLICY_RETRY_MIN_MS = 10_000;
export const MESSAGING_POLICY_RETRY_MAX_MS = 5 * 60_000;
/** The engine's limit on `agents` (relaycast MESSAGING_POLICY_LIMITS.agents). */
export const MESSAGING_POLICY_AGENTS_MAX = 50_000;

/** The engine's id rule: 1 to 256 printable ASCII characters, no space. */
const ENGINE_ID = /^[\x21-\x7e]{1,256}$/;

export type MessagingPolicySyncError =
  | "engine_not_found" // 404: an engine without the route (older than relaycast#787), or an unknown Relaycast workspace
  | "unauthorized" // 401 or 403: RELAYCAST_INTERNAL_SECRET is not the engine's
  | "rejected" // another 4xx or a redirect: the engine refused the body
  | "unavailable" // 429 or 5xx
  | "timeout"
  | "unreachable"
  | "stale_generation" // 409 that one forced re-push did not resolve
  | "snapshot_failed"; // Control could not read its own policy

/** Where an agent's owner comes from. Each is a fact Control itself holds; see attestedAgentOwners. */
export type AgentOwnerSource =
  | "person" | "hosted" | "desktop" | "launch" | "capy" | "factory" | "assistant_inbox" | "events_inbox";

export type AttestedAgentOwner = { agentId: string; personId: string };

/**
 * The agents Control can attest belong to a person, for one workspace on its
 * current Relaycast workspace. Every row is one Control wrote itself after it
 * registered the agent for that person, launched it for them, or had Relaycast
 * confirm that the person's own signed-in device holds the agent's token. The
 * agent's own metadata, name or card is never read: an agent can write those.
 * An agent with no such row stays unowned, and the engine applies its unowned
 * rules to it.
 *
 * - person: the person's own human agent (person_identities), registered by
 *   Control for them.
 * - hosted: hosted MCP participants owned by a person (hosted_relay_participants
 *   with user_id), which Control registered or recovered and whose token it
 *   holds. This covers hosted MCP sessions, connector chats (ChatGPT, Grok,
 *   Muse, Cursor cloud runs), Amp and Replicas bindings. On gate-only installs
 *   agent_remote_id stays the upstream Relaycast id. Workspace agent
 *   identities (agent_identity_id, no user_id) belong to the workspace, not a
 *   person, and stay unowned.
 * - desktop: Desktop identities synced by the person's signed-in Desktop
 *   (desktop_relay_identities), kept only after Relaycast confirmed the
 *   presented token controls exactly that agent id (or, for a spawned chat,
 *   after the person's node claim and launch receipt matched). Skipped on
 *   gate-only installs, where the stored id is relaygate's, not the engine's.
 * - launch: agents launched through Control for the person (relay_spawns in
 *   state ready), whose invocation Relaycast attributed to the person's actor
 *   and node.
 * - capy, factory: Capy and Factory bindings in state bound, registered by
 *   Control for the person.
 * - assistant_inbox: the person's assistant-application inbox agent.
 * - events_inbox: the hosted sender of an events-shim inbox the person linked
 *   to one of their bound agents.
 *
 * An agent id that two sources give to different people is ambiguous and
 * left out. Sorted by agent id.
 */
export async function attestedAgentOwners(
  db: SqlExecutor,
  input: { workspaceId: string; relaycastWorkspaceId: string; gateOnly: boolean },
): Promise<AttestedAgentOwner[]> {
  const { rows } = await db.query<{ agent_id: string; person_id: string }>(
    `SELECT agent_id, person_id FROM (
       SELECT agent_remote_id AS agent_id, user_id::text AS person_id FROM person_identities
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2
       UNION ALL
       SELECT agent_remote_id, user_id::text FROM hosted_relay_participants
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2 AND user_id IS NOT NULL
       UNION ALL
       SELECT agent_remote_id, user_id::text FROM desktop_relay_identities
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2 AND NOT $3::boolean
       UNION ALL
       SELECT worker_id, user_id::text FROM relay_spawns
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2 AND state = 'ready' AND worker_id IS NOT NULL
       UNION ALL
       SELECT agent_remote_id, user_id::text FROM capy_bindings
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2 AND state = 'bound' AND agent_remote_id IS NOT NULL
       UNION ALL
       SELECT relay_agent_id, user_id::text FROM factory_bindings
        WHERE workspace_id = $1 AND state = 'bound' AND relay_agent_id IS NOT NULL
       UNION ALL
       SELECT agent_remote_id, user_id::text FROM assistant_inboxes
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2
       UNION ALL
       SELECT sender_remote_id, user_id::text FROM events_shim_agent_links
        WHERE workspace_id = $1 AND relaycast_workspace_id = $2
     ) owned
     ORDER BY agent_id, person_id`,
    [input.workspaceId, input.relaycastWorkspaceId, input.gateOnly],
  );
  const owners = new Map<string, string | null>();
  for (const row of rows) {
    if (!ENGINE_ID.test(row.agent_id)) continue;
    const person = row.person_id.toLowerCase();
    const known = owners.get(row.agent_id);
    if (known === undefined) owners.set(row.agent_id, person);
    else if (known !== person) owners.set(row.agent_id, null);
  }
  return [...owners].flatMap(([agentId, personId]) => (personId === null ? [] : [{ agentId, personId }]))
    .sort((a, b) => (a.agentId < b.agentId ? -1 : a.agentId > b.agentId ? 1 : 0));
}

/** Identifies a mapping; compared with the one the engine acknowledged. */
export function agentOwnersDigest(owners: readonly AttestedAgentOwner[]): string {
  return createHash("sha256").update(JSON.stringify(owners.map((owner) => [owner.agentId, owner.personId]))).digest("hex");
}

/** The engine's PUT body. Owners Control does not list in `people` are dropped (the engine refuses them). */
export type MessagingPolicyPushBody = {
  generation: number;
  mode: MessagingMode;
  defaultScope: MessagingPolicySnapshot["defaultScope"];
  people: MessagingPolicySnapshot["people"];
  guestGrants: MessagingPolicySnapshot["guestGrants"];
  agents: AttestedAgentOwner[];
};

export function messagingPolicyPushBody(snapshot: MessagingPolicySnapshot, owners: readonly AttestedAgentOwner[]): MessagingPolicyPushBody {
  const people = new Set(snapshot.people.map((person) => person.personId));
  return {
    generation: snapshot.generation,
    mode: snapshot.mode,
    defaultScope: snapshot.defaultScope,
    people: snapshot.people,
    guestGrants: snapshot.guestGrants,
    agents: owners.filter((owner) => people.has(owner.personId)).slice(0, MESSAGING_POLICY_AGENTS_MAX),
  };
}

// ---------------------------------------------------------------------------
// The engine.

export type EnginePushResult =
  | { kind: "ok"; generation: number; replayed: boolean }
  | { kind: "stale"; generation: number | null }
  | { kind: "error"; error: MessagingPolicySyncError; status: number | null; code?: string };

export type EngineStatusResult =
  | { kind: "ok"; generation: number; mode: string }
  | { kind: "error"; error: MessagingPolicySyncError; status: number | null; code?: string };

export type MessagingPolicyEngine = {
  put(relaycastWorkspaceId: string, body: MessagingPolicyPushBody): Promise<EnginePushResult>;
  get(relaycastWorkspaceId: string): Promise<EngineStatusResult>;
};

function statusError(status: number): MessagingPolicySyncError {
  if (status === 404) return "engine_not_found";
  if (status === 401 || status === 403) return "unauthorized";
  if (status === 429 || status >= 500) return "unavailable";
  return "rejected";
}

/** Reads a small JSON answer; a larger or non-JSON body is null. Never logged whole. */
async function answer(response: Response): Promise<Record<string, unknown> | null> {
  try {
    const text = await response.text();
    if (text.length > 64 * 1024) return null;
    const parsed = JSON.parse(text) as unknown;
    return typeof parsed === "object" && parsed !== null ? parsed as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

function errorCode(body: Record<string, unknown> | null): string | undefined {
  const error = body?.error;
  const code = typeof error === "object" && error !== null ? (error as Record<string, unknown>).code : undefined;
  return typeof code === "string" && /^[a-z0-9_]{1,64}$/.test(code) ? code : undefined;
}

function thrown(error: unknown): { kind: "error"; error: MessagingPolicySyncError; status: null } {
  const name = error instanceof Error ? error.name : "";
  return { kind: "error", error: name === "TimeoutError" || name === "AbortError" ? "timeout" : "unreachable", status: null };
}

/**
 * The engine's internal messaging-policy routes, with the
 * RELAYCAST_INTERNAL_SECRET bearer. Every call has its own time bound and
 * never follows a redirect.
 */
export function relaycastMessagingPolicyEngine(input: {
  relaycastUrl: string; internalSecret: string; fetchImpl?: typeof fetch; timeoutMs?: number;
}): MessagingPolicyEngine {
  const base = input.relaycastUrl.replace(/\/+$/u, "");
  const fetchImpl = input.fetchImpl ?? globalThis.fetch;
  const timeoutMs = input.timeoutMs ?? MESSAGING_POLICY_PUSH_TIMEOUT_MS;
  const url = (relaycastWorkspaceId: string) => `${base}/internal/workspaces/${encodeURIComponent(relaycastWorkspaceId)}/messaging-policy`;
  return {
    async put(relaycastWorkspaceId, body) {
      let response: Response;
      try {
        response = await fetchImpl(url(relaycastWorkspaceId), {
          method: "PUT",
          headers: { authorization: `Bearer ${input.internalSecret}`, "content-type": "application/json" },
          body: JSON.stringify(body),
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (error) {
        return thrown(error);
      }
      const parsed = await answer(response).catch(() => null);
      if (response.status === 200) {
        const data = parsed?.data as Record<string, unknown> | undefined;
        const generation = Number(data?.generation);
        return Number.isSafeInteger(generation)
          ? { kind: "ok", generation, replayed: data?.replayed === true }
          : { kind: "error", error: "rejected", status: 200 };
      }
      if (response.status === 409 && errorCode(parsed) === "stale_generation") {
        const details = (parsed?.error as Record<string, unknown> | undefined)?.details as Record<string, unknown> | undefined;
        const generation = Number(details?.generation);
        return { kind: "stale", generation: Number.isSafeInteger(generation) ? generation : null };
      }
      const code = errorCode(parsed);
      return { kind: "error", error: statusError(response.status), status: response.status, ...(code ? { code } : {}) };
    },
    async get(relaycastWorkspaceId) {
      let response: Response;
      try {
        response = await fetchImpl(url(relaycastWorkspaceId), {
          method: "GET",
          headers: { authorization: `Bearer ${input.internalSecret}` },
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (error) {
        return thrown(error);
      }
      const parsed = await answer(response).catch(() => null);
      if (response.status === 200) {
        const data = parsed?.data as Record<string, unknown> | undefined;
        const generation = Number(data?.generation);
        return Number.isSafeInteger(generation) && typeof data?.mode === "string"
          ? { kind: "ok", generation, mode: data.mode }
          : { kind: "error", error: "rejected", status: 200 };
      }
      const code = errorCode(parsed);
      return { kind: "error", error: statusError(response.status), status: response.status, ...(code ? { code } : {}) };
    },
  };
}

// ---------------------------------------------------------------------------
// Bookkeeping (workspace_messaging_policy_sync, migration 0166).

type SyncRow = {
  relaycast_workspace_id: string | null;
  acked_generation: string | null;
  acked_agents_digest: string | null;
  failures: number;
};

export type MessagingPolicySyncStatus = {
  /** SELFHOST_MESSAGING_POLICY_SYNC. */
  enabled: boolean;
  /** The Relaycast workspace the acknowledged push went to. */
  relaycastWorkspaceId: string | null;
  /** The generation the engine last acknowledged; null: never pushed. */
  ackedGeneration: number | null;
  ackedMode: MessagingMode | null;
  /** When the engine last acknowledged a push. */
  lastPushAt: string | null;
  lastAttemptAt: string | null;
  /** A short code; null after a successful push. */
  lastError: string | null;
  failures: number;
  nextAttemptAt: string | null;
};

/** What the operator and the workspace's owners and admins see on GET /messaging-policy. */
export async function messagingPolicySyncStatus(db: SqlExecutor, workspaceId: string, enabled: boolean): Promise<MessagingPolicySyncStatus> {
  const { rows: [row] } = await db.query<{
    relaycast_workspace_id: string | null; acked_generation: string | null; acked_mode: MessagingMode | null;
    acked_at: Date | string | null; last_attempt_at: Date | string | null; last_error: string | null; failures: number;
    next_attempt_at: Date | string | null;
  }>(
    `SELECT relaycast_workspace_id, acked_generation::text AS acked_generation, acked_mode, acked_at, last_attempt_at,
            last_error, failures, next_attempt_at
       FROM workspace_messaging_policy_sync WHERE workspace_id = $1`,
    [workspaceId],
  );
  const time = (value: Date | string | null | undefined) => (value == null ? null : iso(value));
  return {
    enabled,
    relaycastWorkspaceId: row?.relaycast_workspace_id ?? null,
    ackedGeneration: row?.acked_generation == null ? null : Number(row.acked_generation),
    ackedMode: row?.acked_mode ?? null,
    lastPushAt: time(row?.acked_at),
    lastAttemptAt: time(row?.last_attempt_at),
    lastError: row?.last_error ?? null,
    failures: row?.failures ?? 0,
    nextAttemptAt: time(row?.next_attempt_at),
  };
}

/**
 * Workspaces to check now: bound to Relaycast, past generation 0, in a mode
 * other than off or already pushed to their current Relaycast workspace, and
 * neither backing off nor held by another replica.
 */
export async function messagingPolicySyncCandidates(db: SqlExecutor): Promise<string[]> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT w.id::text AS id
       FROM workspaces w
       JOIN workspace_messaging_policy p ON p.workspace_id = w.id
       LEFT JOIN workspace_messaging_policy_sync s ON s.workspace_id = w.id
      WHERE w.relaycast_workspace_id IS NOT NULL AND p.generation > 0
        AND (p.mode <> 'off' OR (s.acked_generation IS NOT NULL AND s.relaycast_workspace_id = w.relaycast_workspace_id))
        AND (s.next_attempt_at IS NULL OR s.next_attempt_at <= now())
        AND (s.lease_until IS NULL OR s.lease_until < now())
      ORDER BY w.id`,
  );
  return rows.map((row) => row.id);
}

/** Take the workspace's lease, unless another replica holds it or it is backing off. */
async function claim(db: SqlExecutor, workspaceId: string): Promise<SyncRow | null> {
  await db.query("INSERT INTO workspace_messaging_policy_sync (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING", [workspaceId]);
  const { rows } = await db.query<SyncRow>(
    `UPDATE workspace_messaging_policy_sync
        SET lease_until = now() + ($2::text || ' milliseconds')::interval, updated_at = now()
      WHERE workspace_id = $1 AND (lease_until IS NULL OR lease_until < now())
        AND (next_attempt_at IS NULL OR next_attempt_at <= now())
     RETURNING relaycast_workspace_id, acked_generation::text AS acked_generation, acked_agents_digest, failures`,
    [workspaceId, String(MESSAGING_POLICY_LEASE_MS)],
  );
  return rows[0] ?? null;
}

async function release(db: SqlExecutor, workspaceId: string): Promise<void> {
  await db.query("UPDATE workspace_messaging_policy_sync SET lease_until = NULL WHERE workspace_id = $1", [workspaceId]);
}

async function recordAck(db: SqlExecutor, workspaceId: string, ack: {
  relaycastWorkspaceId: string; generation: number; mode: MessagingMode; digest: string;
}): Promise<void> {
  await db.query(
    `UPDATE workspace_messaging_policy_sync
        SET relaycast_workspace_id = $2, acked_generation = $3, acked_mode = $4, acked_agents_digest = $5, acked_at = now(),
            last_attempt_at = now(), last_error = NULL, failures = 0, next_attempt_at = NULL, lease_until = NULL, updated_at = now()
      WHERE workspace_id = $1`,
    [workspaceId, ack.relaycastWorkspaceId, ack.generation, ack.mode, ack.digest],
  );
}

/** The wait before the next attempt after `failures` consecutive failures. */
export function messagingPolicyRetryDelayMs(failures: number, error: MessagingPolicySyncError): number {
  // An engine without the route stays that way until it is upgraded: wait the longest at once.
  if (error === "engine_not_found") return MESSAGING_POLICY_RETRY_MAX_MS;
  const exponent = Math.min(Math.max(failures - 1, 0), 16);
  return Math.min(MESSAGING_POLICY_RETRY_MIN_MS * 2 ** exponent, MESSAGING_POLICY_RETRY_MAX_MS);
}

async function recordFailure(db: SqlExecutor, workspaceId: string, failures: number, error: MessagingPolicySyncError, code?: string): Promise<void> {
  const delay = messagingPolicyRetryDelayMs(failures, error);
  await db.query(
    `UPDATE workspace_messaging_policy_sync
        SET last_attempt_at = now(), last_error = $2, failures = $3,
            next_attempt_at = now() + ($4::text || ' milliseconds')::interval, lease_until = NULL, updated_at = now()
      WHERE workspace_id = $1`,
    [workspaceId, code ? `${error}:${code}` : error, failures, String(delay)],
  );
}

/** Move the workspace's generation past the engine's, so the next push is newer than what it holds. */
async function bumpPast(db: SqlExecutor, workspaceId: string, engineGeneration: number): Promise<void> {
  await db.query(
    `INSERT INTO workspace_messaging_policy (workspace_id, generation) VALUES ($1, $2::bigint + 1)
     ON CONFLICT (workspace_id) DO UPDATE
       SET generation = GREATEST(workspace_messaging_policy.generation, $2::bigint) + 1, updated_at = now()`,
    [workspaceId, engineGeneration],
  );
}

// ---------------------------------------------------------------------------
// One workspace.

export type MessagingPolicySyncLog = (event: string, fields: Record<string, unknown>) => void;

export type MessagingPolicySyncDeps = {
  database: Database;
  engine: MessagingPolicyEngine;
  /** Gate-only install (SELFHOST_RELAYGATE_PUBLIC_URL set): Desktop rows hold relaygate ids and are skipped. */
  gateOnly: boolean;
  log?: MessagingPolicySyncLog;
};

export type MessagingPolicySyncOutcome =
  | "pushed" | "replayed" | "current" | "skipped_off" | "unbound" | "busy" | "failed";

/**
 * Bring one workspace's engine policy up to date. Never throws: a failure is
 * recorded on the workspace's row with its backoff and returned as "failed".
 * `onError` sees each failure (used to log once per workspace).
 */
export async function syncWorkspaceMessagingPolicy(
  deps: MessagingPolicySyncDeps,
  workspaceId: string,
  onError: (error: MessagingPolicySyncError, detail: { status: number | null; code?: string }) => void = () => undefined,
): Promise<MessagingPolicySyncOutcome> {
  const { database } = deps;
  // A fresh backstop per transaction, so a slow engine call never cuts a later read short.
  const read = () => ({ queryTimeoutMs: MESSAGING_POLICY_QUERY_TIMEOUT_MS, signal: AbortSignal.timeout(MESSAGING_POLICY_HUNG_MS) });
  const bounded = <T>(run: (tx: SqlExecutor) => Promise<T>) => {
    const { queryTimeoutMs, signal } = read();
    return database.transaction(async (tx) => {
      await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)", [`${queryTimeoutMs}ms`]);
      return run(tx);
    }, signal);
  };

  // Mode off stays off: an engine that never heard from this Control already
  // treats the workspace as off, so there is nothing to send and nothing is
  // written here, not even a bookkeeping row.
  const first = await bounded(async (tx) => {
    const workspace = await messagingWorkspace(tx, workspaceId);
    const policy = await messagingPolicy(tx, workspaceId);
    const { rows: [sync] } = await tx.query<{ relaycast_workspace_id: string | null; acked_generation: string | null }>(
      "SELECT relaycast_workspace_id, acked_generation::text AS acked_generation FROM workspace_messaging_policy_sync WHERE workspace_id = $1",
      [workspaceId],
    );
    return { workspace, policy, sync };
  }).catch(() => null);
  if (!first) return "failed";
  if (!first.workspace?.relaycastWorkspaceId) return "unbound";
  const pushedBefore = first.sync?.acked_generation != null && first.sync.relaycast_workspace_id === first.workspace.relaycastWorkspaceId;
  if (first.policy.generation === 0 || (first.policy.mode === "off" && !pushedBefore)) return "skipped_off";

  const state = await claim(database, workspaceId).catch(() => null);
  if (!state) return "busy";
  let failures = state.failures;
  const fail = async (error: MessagingPolicySyncError, detail: { status: number | null; code?: string } = { status: null }) => {
    failures += 1;
    onError(error, detail);
    await recordFailure(database, workspaceId, failures, error, detail.code);
    return "failed" as const;
  };
  try {
    let read1: { relaycastWorkspaceId: string; policy: Awaited<ReturnType<typeof messagingPolicy>>; owners: AttestedAgentOwner[] } | null;
    try {
      read1 = await bounded(async (tx) => {
        const workspace = await messagingWorkspace(tx, workspaceId);
        if (!workspace?.relaycastWorkspaceId) return null;
        return {
          relaycastWorkspaceId: workspace.relaycastWorkspaceId,
          policy: await messagingPolicy(tx, workspaceId),
          owners: await attestedAgentOwners(tx, { workspaceId, relaycastWorkspaceId: workspace.relaycastWorkspaceId, gateOnly: deps.gateOnly }),
        };
      });
    } catch {
      return await fail("snapshot_failed");
    }
    if (!read1) {
      await release(database, workspaceId);
      return "unbound";
    }
    const { relaycastWorkspaceId, policy, owners } = read1;
    const pushedHere = state.acked_generation !== null && state.relaycast_workspace_id === relaycastWorkspaceId;
    if (policy.generation === 0 || (policy.mode === "off" && !pushedHere)) {
      await release(database, workspaceId);
      return "skipped_off";
    }
    const digest = agentOwnersDigest(owners);
    if (pushedHere && policy.generation === Number(state.acked_generation)) {
      if (digest === state.acked_agents_digest) {
        await release(database, workspaceId);
        return "current";
      }
      // The attested agent owners changed, which no settings write bumps: a new generation carries them.
      await bumpMessagingGeneration(database, workspaceId);
    }

    for (let attempt = 0; ; attempt += 1) {
      let snapshot: MessagingPolicySnapshot | null;
      try {
        snapshot = await messagingPolicySnapshot(database, workspaceId, read());
      } catch {
        return await fail("snapshot_failed");
      }
      if (!snapshot || snapshot.relaycastWorkspaceId !== relaycastWorkspaceId || snapshot.generation < 1) {
        // Unbound or rebound since the read above: the next pass sees the new binding.
        await release(database, workspaceId);
        return "unbound";
      }
      const result = await deps.engine.put(relaycastWorkspaceId, messagingPolicyPushBody(snapshot, owners));
      if (result.kind === "ok") {
        await recordAck(database, workspaceId, { relaycastWorkspaceId, generation: snapshot.generation, mode: snapshot.mode, digest });
        return result.replayed ? "replayed" : "pushed";
      }
      if (result.kind === "error") return await fail(result.error, { status: result.status, ...(result.code ? { code: result.code } : {}) });
      // 409 stale_generation: the engine holds this generation with another body, or a newer one (a
      // restored Control database, or a push this Control did not record). Read the engine's
      // generation, move past it and push once more.
      if (attempt > 0) return await fail("stale_generation", { status: 409 });
      const engine = await deps.engine.get(relaycastWorkspaceId);
      const held = engine.kind === "ok" ? engine.generation : result.generation;
      if (held === null) {
        return engine.kind === "error"
          ? await fail(engine.error, { status: engine.status, ...(engine.code ? { code: engine.code } : {}) })
          : await fail("stale_generation", { status: 409 });
      }
      deps.log?.("messaging_policy.sync.stale", { workspace_id: workspaceId, generation: snapshot.generation, engine_generation: held });
      await bumpPast(database, workspaceId, Math.max(held, snapshot.generation));
    }
  } catch {
    // A bookkeeping write failed: the lease runs out on its own.
    return "failed";
  }
}

// ---------------------------------------------------------------------------
// The worker.

export type MessagingPolicySync = {
  start(): void;
  stop(): Promise<void>;
  /** Check one workspace soon (after a settings write). Never blocks and never throws. */
  kick(workspaceId: string): void;
  /** One periodic pass (tests call it directly). */
  tick(): Promise<void>;
  /** Resolves once nothing is queued or running (tests). */
  idle(): Promise<void>;
};

/**
 * The periodic loop, every MESSAGING_POLICY_SYNC_INTERVAL_MS, over a FIFO that
 * runs at most MESSAGING_POLICY_SYNC_CONCURRENCY workspaces at a time and
 * never queues a workspace twice (renewalQueue, as directory renewal). A
 * failure is logged once per workspace until that workspace succeeds again,
 * so an engine older than relaycast#787 (404) or an outage does not flood the
 * log; the backoff on the workspace's row spaces the attempts.
 */
export function createMessagingPolicySync(deps: MessagingPolicySyncDeps & { intervalMs?: number }): MessagingPolicySync {
  const log = deps.log ?? ((event, fields) => console.error(`[messaging-policy] ${event}`, fields));
  const logged = new Map<string, string>();
  const queue = renewalQueue(MESSAGING_POLICY_SYNC_CONCURRENCY, async (workspaceId) => {
    const outcome = await syncWorkspaceMessagingPolicy({ ...deps, log }, workspaceId, (error, detail) => {
      const key = detail.code ? `${error}:${detail.code}` : error;
      if (logged.get(workspaceId) === key) return;
      logged.set(workspaceId, key);
      log("messaging_policy.sync.failed", { workspace_id: workspaceId, error, status: detail.status, ...(detail.code ? { code: detail.code } : {}) });
    });
    if ((outcome === "pushed" || outcome === "replayed" || outcome === "current") && logged.delete(workspaceId)) {
      log("messaging_policy.sync.recovered", { workspace_id: workspaceId });
    }
  });
  let timer: ReturnType<typeof setInterval> | null = null;
  let ticking: Promise<void> | null = null;
  const tick = async () => {
    try {
      queue.enqueue(await messagingPolicySyncCandidates(deps.database));
    } catch {
      log("messaging_policy.sync.candidates_failed", {});
    }
  };
  return {
    start() {
      if (timer) return;
      timer = setInterval(() => {
        if (ticking) return;
        ticking = tick().finally(() => { ticking = null; });
      }, deps.intervalMs ?? MESSAGING_POLICY_SYNC_INTERVAL_MS);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      await ticking;
    },
    kick(workspaceId) {
      queue.enqueue([workspaceId]);
    },
    tick,
    async idle() {
      while (queue.active > 0 || queue.waiting > 0) await new Promise((resolve) => setTimeout(resolve, 5));
    },
  };
}
