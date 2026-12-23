import { createHash, randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { iso, recordAudit } from "../admin/audit.js";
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
 * workspace with a Relaycast binding is looked at read-only. Only when the
 * engine needs something (its generation is behind, the attested agent owners
 * changed, the engine lost or changed what it was told) does a replica take
 * the workspace's lease and push the full snapshot with
 * `PUT /internal/workspaces/:relaycastWorkspaceId/messaging-policy`. The
 * worker never runs on a request path; a route only enqueues.
 *
 * Nothing is ever pushed to a Relaycast workspace until the engine confirmed,
 * with the workspace's own stored key, that the key belongs to it: the
 * internal secret reaches every engine workspace, and an organization admin
 * chooses the binding.
 *
 * Mode off stays off: a workspace whose mode is off and that this Control
 * never pushed to its current Relaycast workspace is not pushed, except to
 * turn off a policy the engine already holds there (checked once per binding).
 * Once pushed, every later change is pushed, mode off included. A rebind or a
 * deletion retires the engine workspace pushed before (messaging_policy_retirements).
 *
 * Every push is a compare-and-set (relaycast#802, `expectedGeneration`): it
 * applies only if the engine still holds exactly the generation this Control
 * last saw it acknowledge there, so another writer is never overwritten,
 * whenever it wrote (AgentWorkforce/relay-control#663). An engine older than
 * #802 refuses the field; the push is then sent without it, as before.
 */

export const MESSAGING_POLICY_SYNC_INTERVAL_MS = 10_000;
/** Workspaces worked on at once (a few short transactions and one or two HTTP calls each). */
export const MESSAGING_POLICY_SYNC_CONCURRENCY = 2;
/** One engine call. */
export const MESSAGING_POLICY_PUSH_TIMEOUT_MS = 10_000;
/** Statement and lock wait bound of each read and bookkeeping write. */
export const MESSAGING_POLICY_QUERY_TIMEOUT_MS = 5_000;
/** Backstop for a transaction whose connection hangs (see DIRECTORY_RENEW_HUNG_MS). */
export const MESSAGING_POLICY_HUNG_MS = 30_000;
/** A replica holds a workspace this long at most; well above a run's worst case. */
export const MESSAGING_POLICY_LEASE_MS = 60_000;
/** The first retry after a failure; doubled each time up to the maximum. */
export const MESSAGING_POLICY_RETRY_MIN_MS = 10_000;
export const MESSAGING_POLICY_RETRY_MAX_MS = 5 * 60_000;
/** A current workspace's attested agent owners are rebuilt at most this often per replica. */
export const MESSAGING_POLICY_OWNERS_RECHECK_MS = 60_000;
/** A current workspace's engine policy is read back at most this often per replica. */
export const MESSAGING_POLICY_RECONCILE_MS = 5 * 60_000;
/**
 * An engine found without compare-and-set (older than relaycast#802) is sent pushes without
 * `expectedGeneration`; this often, and after every restart, one push tries the field again.
 */
export const MESSAGING_POLICY_CAS_REPROBE_MS = 60 * 60_000;
/** A retirement that keeps failing is given up after this many attempts (about four hours at the maximum backoff). */
export const MESSAGING_POLICY_RETIRE_MAX_ATTEMPTS = 50;

/**
 * The engine's caps on one snapshot, mirrored from relaycast#787
 * (MESSAGING_POLICY_LIMITS in @relaycast/engine/gateway, at e2d1abec;
 * docs/messaging-policy.md "Limits"), the generation range and the actors
 * gateway's body cap. A snapshot over any of them is not sent: the push fails
 * with `over_limit:<what>`. Nothing is truncated. relay-control does not
 * depend on the engine package, so a change there must be copied here.
 */
export const ENGINE_POLICY_LIMITS = Object.freeze({
  people: 10_000,
  allowPerPerson: 50,
  allowTotal: 25_000,
  teamsPerPerson: 100,
  teamsTotal: 25_000,
  guestGrants: 10_000,
  agents: 50_000,
  idLength: 64,
  generationMax: Number.MAX_SAFE_INTEGER,
  bodyBytes: 16 * 1024 * 1024,
});

/** The engine's id rule: 1 to 64 printable ASCII characters, without space, '"' or '\'. */
const ENGINE_ID = /^[\x21\x23-\x5b\x5d-\x7e]{1,64}$/;

export type MessagingPolicySyncError =
  | "engine_not_found" // 404: an engine without the route (older than relaycast#787), or an unknown Relaycast workspace
  | "unauthorized" // 401 or 403 on the internal route: RELAYCAST_INTERNAL_SECRET is not the engine's
  | "rejected" // another 4xx or a redirect: the engine refused the request
  | "unavailable" // 429 or 5xx
  | "timeout"
  | "unreachable"
  | "stale_generation" // 409 that one forced re-push did not resolve
  | "foreign_policy" // 409 on a Relaycast workspace never pushed from here, holding a policy: left to the operator
  | "key_mismatch" // the workspace's stored key belongs to another Relaycast workspace
  | "key_rejected" // the engine refused the workspace's stored key, or it is not a full workspace key (an observer token)
  | "shared_binding" // more than one Control workspace is bound to the Relaycast workspace
  | "over_limit" // the snapshot is over one of the engine's caps
  | "snapshot_failed"; // Control could not read its own state

/** Failures that wait the longest at once: they need an upgrade or an operator. */
const OPERATOR_ERRORS: ReadonlySet<MessagingPolicySyncError> = new Set([
  "engine_not_found", "foreign_policy", "key_mismatch", "key_rejected", "shared_binding", "over_limit",
]);

export type AttestedAgentOwner = { agentId: string; personId: string };

export type AttestedAgentOwners = {
  /** Sorted by agent id. */
  owners: AttestedAgentOwner[];
  /** Agent ids two sources gave to different people: left unowned. */
  ambiguous: number;
  /** Agent ids the engine cannot take (its id rule): left unowned. */
  invalid: number;
};

/**
 * The agents Control can attest belong to a person, for one workspace on its
 * current Relaycast workspace. Every row is one Control wrote itself after it
 * registered the agent for that person, launched it for them, or had Relaycast
 * confirm that the person's own signed-in device holds the agent's token. The
 * agent's own metadata, name or card is never read: an agent can write those.
 * An agent with no such row stays unowned, and the engine applies its unowned
 * rules to it.
 *
 * - person_identities: the person's own human agent, registered by Control.
 * - hosted_relay_participants with user_id: hosted participants Control
 *   registered or recovered for the person and whose token it holds (hosted
 *   MCP sessions, connector chats, Cursor cloud runs, Amp and Replicas
 *   bindings). On gate-only installs agent_remote_id stays the upstream
 *   Relaycast id. Workspace agent identities (agent_identity_id) belong to the
 *   workspace, not a person.
 * - desktop_relay_identities: kept only after Relaycast confirmed the token the
 *   person's signed-in Desktop presented controls exactly that agent id (or,
 *   for a spawned chat, the person's node claim and launch receipt matched).
 *   Skipped on gate-only installs, where the stored id is relaygate's.
 * - relay_spawns in state ready: launched through Control for the person, the
 *   invocation attributed by Relaycast to the person's actor and node.
 * - capy_bindings and factory_bindings in state bound: registered by Control
 *   for the person. factory_bindings has no Relaycast workspace column; its
 *   rows count whatever the binding (docs/messaging-scope.md explains why that
 *   is inert after a rebind).
 * - assistant_inboxes: the person's assistant-application inbox agent.
 *
 * Events-inbox senders (events_shim_agent_links) are left out on purpose: they
 * relay untrusted webhook content, so they must not carry their creator's
 * standing.
 */
export async function attestedAgentOwners(
  db: SqlExecutor,
  input: { workspaceId: string; relaycastWorkspaceId: string; gateOnly: boolean },
): Promise<AttestedAgentOwners> {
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
     ) owned
     ORDER BY agent_id, person_id`,
    [input.workspaceId, input.relaycastWorkspaceId, input.gateOnly],
  );
  const owners = new Map<string, string | null>();
  const invalid = new Set<string>();
  for (const row of rows) {
    if (!ENGINE_ID.test(row.agent_id)) {
      invalid.add(row.agent_id);
      continue;
    }
    const person = row.person_id.toLowerCase();
    const known = owners.get(row.agent_id);
    if (known === undefined) owners.set(row.agent_id, person);
    else if (known !== person) owners.set(row.agent_id, null);
  }
  let ambiguous = 0;
  const list: AttestedAgentOwner[] = [];
  for (const [agentId, personId] of owners) {
    if (personId === null) ambiguous += 1;
    else list.push({ agentId, personId });
  }
  list.sort((a, b) => (a.agentId < b.agentId ? -1 : a.agentId > b.agentId ? 1 : 0));
  return { owners: list, ambiguous, invalid: invalid.size };
}

/** Identifies a mapping; compared with the one the engine acknowledged. */
export function agentOwnersDigest(owners: readonly AttestedAgentOwner[]): string {
  return createHash("sha256").update(JSON.stringify(owners.map((owner) => [owner.agentId, owner.personId]))).digest("hex");
}

/** The engine's PUT body. Owners Control does not list in `people` are dropped (the engine refuses them). */
export type MessagingPolicyPushBody = {
  /** Must equal the path's id (relaycast#787 refuses a mismatch with 400 workspace_mismatch). */
  relaycastWorkspaceId: string;
  generation: number;
  mode: MessagingMode;
  defaultScope: MessagingPolicySnapshot["defaultScope"];
  people: MessagingPolicySnapshot["people"];
  guestGrants: MessagingPolicySnapshot["guestGrants"];
  agents: AttestedAgentOwner[];
};

export function messagingPolicyPushBody(
  snapshot: MessagingPolicySnapshot & { relaycastWorkspaceId: string },
  owners: readonly AttestedAgentOwner[],
): MessagingPolicyPushBody {
  const people = new Set(snapshot.people.map((person) => person.personId));
  return {
    relaycastWorkspaceId: snapshot.relaycastWorkspaceId,
    generation: snapshot.generation,
    mode: snapshot.mode,
    defaultScope: snapshot.defaultScope,
    people: snapshot.people,
    guestGrants: snapshot.guestGrants,
    agents: owners.filter((owner) => people.has(owner.personId)),
  };
}

/** The first engine cap the body breaks, or null. Checked before every PUT; nothing is ever truncated. */
export function engineLimitBreach(body: MessagingPolicyPushBody, limits: typeof ENGINE_POLICY_LIMITS = ENGINE_POLICY_LIMITS): string | null {
  if (!ENGINE_ID.test(body.relaycastWorkspaceId)) return "relaycast_workspace_id";
  if (!Number.isSafeInteger(body.generation) || body.generation < 1 || body.generation > limits.generationMax) return "generation";
  if (body.people.length > limits.people) return "people";
  if (body.guestGrants.length > limits.guestGrants) return "guest_grants";
  if (body.agents.length > limits.agents) return "agents";
  let allowTotal = 0;
  let teamsTotal = 0;
  for (const person of body.people) {
    if (person.allow.length > limits.allowPerPerson) return "allow";
    if (person.teams.length > limits.teamsPerPerson) return "teams";
    allowTotal += person.allow.length;
    teamsTotal += person.teams.length;
    if (!ENGINE_ID.test(person.personId) || !person.allow.every((id) => ENGINE_ID.test(id))
      || !person.teams.every((id) => ENGINE_ID.test(id))) return "id";
  }
  if (allowTotal > limits.allowTotal) return "allow_total";
  if (teamsTotal > limits.teamsTotal) return "teams_total";
  if (!body.guestGrants.every((grant) => ENGINE_ID.test(grant.guestId) && ENGINE_ID.test(grant.personId))) return "id";
  if (!body.agents.every((agent) => ENGINE_ID.test(agent.agentId))) return "id";
  if (Buffer.byteLength(JSON.stringify(body)) > limits.bodyBytes) return "body_bytes";
  return null;
}

// ---------------------------------------------------------------------------
// The engine.

type EngineError = { kind: "error"; error: MessagingPolicySyncError; status: number | null; code?: string };

export type EnginePushResult =
  /** `compareAndSet`: the engine checked `expectedGeneration` (false: sent without it, to an engine older than relaycast#802). */
  | { kind: "ok"; generation: number; replayed: boolean; compareAndSet?: boolean }
  | { kind: "stale"; generation: number | null }
  /** 409 generation_mismatch (relaycast#802): the engine holds another generation than `expectedGeneration`, and wrote nothing. */
  | { kind: "mismatch"; generation: number | null; mode: string | null }
  | EngineError;

export type EnginePushOptions = {
  /**
   * Compare-and-set (relaycast#802, docs/messaging-policy.md "Compare-and-set"): apply only if the
   * engine holds exactly this generation (0: nothing stored). Below `body.generation`.
   */
  expectedGeneration?: number;
};

export type EngineStatusResult = { kind: "ok"; generation: number; mode: string } | EngineError;

export type EngineWorkspaceResult = { kind: "ok"; relaycastWorkspaceId: string } | EngineError;

export type MessagingPolicyEngine = {
  put(relaycastWorkspaceId: string, body: MessagingPolicyPushBody, options?: EnginePushOptions): Promise<EnginePushResult>;
  get(relaycastWorkspaceId: string): Promise<EngineStatusResult>;
  /**
   * The Relaycast workspace a full workspace key belongs to: `GET /v1/workspace` with that key
   * names it, and must not describe an observer token; `GET /v1/observer-tokens/{unknown}`, a route
   * only a full workspace key passes, must answer 404 observer_token_not_found (or 200).
   */
  workspaceForKey(workspaceKey: string): Promise<EngineWorkspaceResult>;
};

/** An observer token id no workspace has: the full-key probe only needs its auth to pass. */
const OBSERVER_PROBE_ID = "control_messaging_policy_key_check";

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

// A 409 without a recognized body can be a truncated generation conflict.
function uncertainPush(result: EngineError): boolean {
  return result.status === null || result.status === 409 || result.status >= 500 || result.status < 300;
}

function failed(status: number, parsed: Record<string, unknown> | null): EngineError {
  const code = errorCode(parsed);
  return { kind: "error", error: statusError(status), status, ...(code ? { code } : {}) };
}

/**
 * An engine older than relaycast#802 validates the PUT body with a strict schema and refuses the
 * unknown field: `400 invalid_request` whose message is the first zod issue, `Unrecognized key:
 * "expectedGeneration"` (zod 4; zod 3 says `Unrecognized key(s) in object: 'expectedGeneration'`).
 * An engine with the field refuses a bad value as `expectedGeneration: …`, which is not this.
 */
function lacksCompareAndSet(status: number, body: Record<string, unknown> | null): boolean {
  if (status !== 400 || errorCode(body) !== "invalid_request") return false;
  const error = body?.error;
  const message = typeof error === "object" && error !== null ? (error as Record<string, unknown>).message : undefined;
  return typeof message === "string" && /unrecognized key/i.test(message) && message.includes("expectedGeneration");
}

function thrown(error: unknown): EngineError {
  const name = error instanceof Error ? error.name : "";
  return { kind: "error", error: name === "TimeoutError" || name === "AbortError" ? "timeout" : "unreachable", status: null };
}

/**
 * The engine's internal messaging-policy routes, with the
 * RELAYCAST_INTERNAL_SECRET bearer, and `GET /v1/workspace` with a workspace
 * key. Every call has its own time bound and never follows a redirect
 * (`redirect: "manual"`: a 3xx is a refusal, and no bearer goes anywhere else).
 */
export function relaycastMessagingPolicyEngine(input: {
  relaycastUrl: string; internalSecret: string; fetchImpl?: typeof fetch; timeoutMs?: number;
  /** Logs that the engine lacks compare-and-set (once per process until it has it), and when it gains it. */
  log?: MessagingPolicySyncLog;
  /** MESSAGING_POLICY_CAS_REPROBE_MS unless set (tests). */
  casReprobeMs?: number;
  /** Date.now unless set (tests). */
  now?: () => number;
}): MessagingPolicyEngine {
  const base = input.relaycastUrl.replace(/\/+$/u, "");
  const fetchImpl = input.fetchImpl ?? globalThis.fetch;
  const timeoutMs = input.timeoutMs ?? MESSAGING_POLICY_PUSH_TIMEOUT_MS;
  const url = (relaycastWorkspaceId: string) => `${base}/internal/workspaces/${encodeURIComponent(relaycastWorkspaceId)}/messaging-policy`;
  const call = async (target: string, init: RequestInit): Promise<{ response: Response; parsed: Record<string, unknown> | null } | EngineError> => {
    try {
      const response = await fetchImpl(target, { ...init, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
      return { response, parsed: await answer(response) };
    } catch (error) {
      return thrown(error);
    }
  };
  const log = input.log ?? ((event, fields) => console.error(`[messaging-policy] ${event}`, fields));
  const now = input.now ?? Date.now;
  const reprobeMs = input.casReprobeMs ?? MESSAGING_POLICY_CAS_REPROBE_MS;
  /** When this process last found the engine without compare-and-set (null: it has it, or not known yet). */
  let casMissingAt: number | null = null;
  const send = (relaycastWorkspaceId: string, body: MessagingPolicyPushBody & { expectedGeneration?: number }) =>
    call(url(relaycastWorkspaceId), {
      method: "PUT",
      headers: { authorization: `Bearer ${input.internalSecret}`, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  const pushResult = (done: Awaited<ReturnType<typeof send>>, compareAndSet: boolean, body: MessagingPolicyPushBody): EnginePushResult => {
    if ("kind" in done) return done;
    const { response, parsed } = done;
    if (response.status === 200) {
      const data = parsed?.data as Record<string, unknown> | undefined;
      const generation = data?.generation;
      return parsed?.ok === true && generation === body.generation && Number.isSafeInteger(generation)
        && data?.workspace_id === body.relaycastWorkspaceId && data.mode === body.mode && typeof data.replayed === "boolean"
        ? { kind: "ok", generation, replayed: data.replayed, compareAndSet }
        : { kind: "error", error: "rejected", status: 200 };
    }
    const details = (parsed?.error as Record<string, unknown> | undefined)?.details as Record<string, unknown> | undefined;
    const generation = details?.generation;
    const held = typeof generation === "number" && Number.isSafeInteger(generation) && generation >= 0 ? generation : null;
    if (response.status === 409 && errorCode(parsed) === "stale_generation") return { kind: "stale", generation: held };
    if (response.status === 409 && errorCode(parsed) === "generation_mismatch") {
      return { kind: "mismatch", generation: held, mode: typeof details?.mode === "string" ? details.mode : null };
    }
    return failed(response.status, parsed);
  };
  return {
    async put(relaycastWorkspaceId, body, options = {}) {
      const expected = options.expectedGeneration;
      // An engine found without compare-and-set is sent the plain body until the re-probe is due.
      const probe = expected !== undefined && (casMissingAt === null || now() - casMissingAt >= reprobeMs);
      if (!probe) return pushResult(await send(relaycastWorkspaceId, body), false, body);
      const done = await send(relaycastWorkspaceId, { ...body, expectedGeneration: expected });
      if (!("kind" in done) && lacksCompareAndSet(done.response.status, done.parsed)) {
        // An engine older than relaycast#802 refuses the unknown field (its body schema is strict) and wrote
        // nothing. Say so once, then push without it: the pre-PUT read is all that stands between a
        // foreign write and an overwrite there (docs/messaging-scope.md, "Engines without compare-and-set").
        if (casMissingAt === null) {
          log("messaging_policy.sync.engine_without_compare_and_set", { reprobe_ms: reprobeMs });
        }
        casMissingAt = now();
        return pushResult(await send(relaycastWorkspaceId, body), false, body);
      }
      const result = pushResult(done, true, body);
      if (casMissingAt !== null && (result.kind === "ok" || result.kind === "mismatch" || result.kind === "stale")) {
        // The engine took the field on a re-probe: it was upgraded.
        casMissingAt = null;
        log("messaging_policy.sync.engine_compare_and_set_available", {});
      }
      return result;
    },
    async get(relaycastWorkspaceId) {
      const done = await call(url(relaycastWorkspaceId), { method: "GET", headers: { authorization: `Bearer ${input.internalSecret}` } });
      if ("kind" in done) return done;
      const { response, parsed } = done;
      if (response.status !== 200) return failed(response.status, parsed);
      const data = parsed?.data as Record<string, unknown> | undefined;
      const generation = data?.generation;
      return parsed?.ok === true && typeof generation === "number" && Number.isSafeInteger(generation) && generation >= 0
        && (data?.mode === "audit" || data?.mode === "enforce" || data?.mode === "off")
        ? { kind: "ok", generation, mode: data.mode }
        : { kind: "error", error: "rejected", status: 200 };
    },
    async workspaceForKey(workspaceKey) {
      const headers = { authorization: `Bearer ${workspaceKey}` };
      const done = await call(`${base}/v1/workspace`, { method: "GET", headers });
      if ("kind" in done) return done;
      const { response, parsed } = done;
      if (response.status === 401 || response.status === 403) return { kind: "error", error: "key_rejected", status: response.status };
      if (response.status !== 200) return failed(response.status, parsed);
      const data = parsed?.data as Record<string, unknown> | undefined;
      // An observer token reads this route too, and is marked in the answer: it is no proof.
      if (!data || Object.keys(data).some((key) => key.startsWith("observer"))) {
        return { kind: "error", error: "key_rejected", status: 200, code: "observer_token" };
      }
      const id = data.id;
      if (typeof id !== "string" || id.length === 0) return { kind: "error", error: "rejected", status: 200 };
      // Only a full workspace key passes this route's auth; an unknown token id then answers 404.
      const full = await call(`${base}/v1/observer-tokens/${OBSERVER_PROBE_ID}`, { method: "GET", headers });
      if ("kind" in full) return full;
      if (full.response.status === 401 || full.response.status === 403) {
        return { kind: "error", error: "key_rejected", status: full.response.status, code: "not_workspace_key" };
      }
      const fullKey = full.response.status === 200
        || (full.response.status === 404 && errorCode(full.parsed) === "observer_token_not_found");
      if (!fullKey) return failed(full.response.status, full.parsed);
      return { kind: "ok", relaycastWorkspaceId: id };
    },
  };
}

// ---------------------------------------------------------------------------
// Bookkeeping (workspace_messaging_policy_sync, migration 0166).

// A witnessed write during reset or adoption cannot safely be classified by
// generation alone on another replica. A race is recorded only after key
// verification under the lease, even if the PUT never got an acknowledgement.
// The verified ID therefore scopes the hold, independently of sent/acked IDs.
const CAS_RACE = "foreign_policy:cas_race";

type SyncRow = {
  relaycast_workspace_id: string | null;
  acked_generation: string | null;
  acked_mode: MessagingMode | null;
  acked_agents_digest: string | null;
  sent_generation: string | null;
  sent_relaycast_workspace_id: string | null;
  verified_relaycast_workspace_id: string | null;
  engine_checked_relaycast_workspace_id: string | null;
  adopt_engine_policy: boolean;
  last_error: string | null;
  failures: number;
  due: boolean;
  leased: boolean;
};

function casHeldHere(row: SyncRow | undefined, relaycastWorkspaceId: string): boolean {
  return row?.last_error === CAS_RACE &&
    (row.verified_relaycast_workspace_id === null || row.verified_relaycast_workspace_id === relaycastWorkspaceId);
}

const SYNC_COLUMNS = `relaycast_workspace_id, acked_generation::text AS acked_generation, acked_mode, acked_agents_digest,
  sent_generation::text AS sent_generation, sent_relaycast_workspace_id,
  verified_relaycast_workspace_id, engine_checked_relaycast_workspace_id, adopt_engine_policy, last_error, failures,
  (next_attempt_at IS NULL OR next_attempt_at <= now()) AS due, (lease_until IS NOT NULL AND lease_until >= now()) AS leased`;

export type MessagingPolicySyncStatus = {
  /** SELFHOST_MESSAGING_POLICY_SYNC. */
  enabled: boolean;
  /** The Relaycast workspace the acknowledged push went to. */
  relaycastWorkspaceId: string | null;
  /** The Relaycast workspace the engine confirmed the stored key belongs to. */
  verifiedRelaycastWorkspaceId: string | null;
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
  /** In the last push: agents with one attested owner, and agent ids left unowned because sources disagreed. */
  ownedAgents: number | null;
  ambiguousAgents: number | null;
  /** The operator allowed the next push to move past a policy this Control did not write. */
  adoptPending: boolean;
  /** Another Control workspace is bound to the same Relaycast workspace: nothing is synced (shared_binding). */
  sharedBinding: boolean;
};

/** What the operator and the workspace's owners and admins see on GET /messaging-policy. */
export async function messagingPolicySyncStatus(db: SqlExecutor, workspaceId: string, enabled: boolean): Promise<MessagingPolicySyncStatus> {
  const { rows: [row] } = await db.query<{
    relaycast_workspace_id: string | null; verified_relaycast_workspace_id: string | null; acked_generation: string | null;
    acked_mode: MessagingMode | null; acked_at: Date | string | null; last_attempt_at: Date | string | null; last_error: string | null;
    failures: number; next_attempt_at: Date | string | null; owned_agents: number | null; ambiguous_agents: number | null;
    adopt_engine_policy: boolean;
  }>(
    `SELECT relaycast_workspace_id, verified_relaycast_workspace_id, acked_generation::text AS acked_generation, acked_mode, acked_at,
            last_attempt_at, last_error, failures, next_attempt_at, owned_agents, ambiguous_agents, adopt_engine_policy
       FROM workspace_messaging_policy_sync WHERE workspace_id = $1`,
    [workspaceId],
  );
  const time = (value: Date | string | null | undefined) => (value == null ? null : iso(value));
  const { rows: [shared] } = await db.query<{ shared: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM workspaces w JOIN workspaces o ON o.relaycast_workspace_id = w.relaycast_workspace_id AND o.id <> w.id
                     WHERE w.id = $1) AS shared`, [workspaceId]);
  return {
    enabled,
    relaycastWorkspaceId: row?.relaycast_workspace_id ?? null,
    verifiedRelaycastWorkspaceId: row?.verified_relaycast_workspace_id ?? null,
    ackedGeneration: row?.acked_generation == null ? null : Number(row.acked_generation),
    ackedMode: row?.acked_mode ?? null,
    lastPushAt: time(row?.acked_at),
    lastAttemptAt: time(row?.last_attempt_at),
    lastError: row?.last_error ?? null,
    failures: row?.failures ?? 0,
    nextAttemptAt: time(row?.next_attempt_at),
    ownedAgents: row?.owned_agents ?? null,
    ambiguousAgents: row?.ambiguous_agents ?? null,
    adoptPending: row?.adopt_engine_policy ?? false,
    sharedBinding: shared?.shared ?? false,
  };
}

/**
 * The operator's go to move past a policy the engine holds that this Control
 * did not write (lastError foreign_policy): the next push may, once. Also
 * clears the backoff so it is tried now. Never queue an adoption behind
 * an active push whose result the operator has not seen.
 */
export async function adoptEngineMessagingPolicy(database: Database, input: { workspaceId: string; organizationId: string }): Promise<"adopted" | "binding_unverified" | "sync_busy"> {
  return database.transaction(async (tx) => {
    const { rows } = await tx.query(
      `UPDATE workspace_messaging_policy_sync s
          SET adopt_engine_policy = true, next_attempt_at = NULL, updated_at = now()
         FROM workspaces w
        WHERE w.id = $1 AND s.workspace_id = w.id
          AND s.verified_relaycast_workspace_id = w.relaycast_workspace_id
          AND (s.lease_until IS NULL OR s.lease_until < now())
        RETURNING 1`,
      [input.workspaceId],
    );
    if (!rows.length) {
      const busy = await tx.query(
        `SELECT 1 FROM workspace_messaging_policy_sync
          WHERE workspace_id = $1 AND lease_until >= now()`, [input.workspaceId]);
      return busy.rows.length ? "sync_busy" : "binding_unverified";
    }
    await recordAudit(tx, { organizationId: input.organizationId, workspaceId: input.workspaceId, actor: { kind: "bootstrap" },
      action: "messaging_policy.sync.adopt", target: input.workspaceId });
    return "adopted";
  });
}

/**
 * Workspaces to look at now: bound to Relaycast, neither backing off nor held
 * by another replica, and either already pushed to their current Relaycast
 * workspace, in a mode other than off, or not yet checked once with the
 * engine on this binding.
 */
export async function messagingPolicySyncCandidates(db: SqlExecutor): Promise<string[]> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT w.id::text AS id
       FROM workspaces w
       LEFT JOIN workspace_messaging_policy p ON p.workspace_id = w.id
       LEFT JOIN workspace_messaging_policy_sync s ON s.workspace_id = w.id
      WHERE w.relaycast_workspace_id IS NOT NULL
        AND (s.next_attempt_at IS NULL OR s.next_attempt_at <= now())
        AND (s.lease_until IS NULL OR s.lease_until < now())
        AND ((s.acked_generation IS NOT NULL AND s.relaycast_workspace_id = w.relaycast_workspace_id)
          OR COALESCE(p.mode, 'off') <> 'off'
          OR s.engine_checked_relaycast_workspace_id IS DISTINCT FROM w.relaycast_workspace_id)
      ORDER BY w.id`,
  );
  return rows.map((row) => row.id);
}

/** Retired engine workspaces due for their `off` push. */
export async function messagingPolicyRetirementCandidates(db: SqlExecutor): Promise<string[]> {
  const { rows } = await db.query<{ id: string }>(
    `SELECT relaycast_workspace_id AS id FROM messaging_policy_retirements
      WHERE (next_attempt_at IS NULL OR next_attempt_at <= now()) AND (lease_until IS NULL OR lease_until < now())
        AND coalesce(last_error, '') NOT IN ('generation_mismatch', 'retirement_uncertain')
        AND NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.relaycast_workspace_id = messaging_policy_retirements.relaycast_workspace_id)
      ORDER BY created_at`,
  );
  return rows.map((row) => row.id);
}

/** The wait before the next attempt after `failures` consecutive failures. */
export function messagingPolicyRetryDelayMs(failures: number, error: MessagingPolicySyncError): number {
  // These stay as they are until an upgrade or an operator acts: wait the longest at once.
  if (OPERATOR_ERRORS.has(error)) return MESSAGING_POLICY_RETRY_MAX_MS;
  const exponent = Math.min(Math.max(failures - 1, 0), 16);
  return Math.min(MESSAGING_POLICY_RETRY_MIN_MS * 2 ** exponent, MESSAGING_POLICY_RETRY_MAX_MS);
}

// ---------------------------------------------------------------------------
// One workspace.

export type MessagingPolicySyncLog = (event: string, fields: Record<string, unknown>) => void;

export type MessagingPolicySyncDeps = {
  database: Database;
  engine: MessagingPolicyEngine;
  /** The workspace's stored Relaycast binding, key decrypted (ControlPlaneStore.existingRelaycastBinding). */
  binding: (workspaceId: string) => Promise<{ relaycastWorkspaceId: string; relaycastApiKey: string } | null>;
  /** Gate-only install (SELFHOST_RELAYGATE_PUBLIC_URL set): Desktop rows hold relaygate ids and are skipped. */
  gateOnly: boolean;
  log?: MessagingPolicySyncLog;
  /** MESSAGING_POLICY_OWNERS_RECHECK_MS unless set (tests). */
  ownersRecheckMs?: number;
  /** MESSAGING_POLICY_RECONCILE_MS unless set (tests). */
  reconcileMs?: number;
};

export type MessagingPolicySyncOutcome =
  | "pushed" | "replayed" | "current" | "checked" | "skipped_off" | "unbound" | "busy" | "backing_off" | "failed";

/** Per-replica timestamps only. Retry bodies must always reflect the current workspace. */
export type MessagingPolicySyncMemo = Map<string, { ownersAt?: number; reconciledAt?: number }>;

export type MessagingPolicySyncOptions = {
  memo?: MessagingPolicySyncMemo;
  /** Sees each failure (the worker logs once per workspace). */
  onError?: (error: MessagingPolicySyncError, detail: { status: number | null; code?: string }) => void;
  /** Lease ids this replica holds while it works, so stop() can release them. */
  held?: Set<string>;
  /** Test hook: runs after the read-only look and before the lease is taken. */
  afterLook?: () => Promise<void>;
};

function bounded<T>(database: Database, run: (tx: SqlExecutor) => Promise<T>): Promise<T> {
  return database.transaction(async (tx) => {
    await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
      [`${MESSAGING_POLICY_QUERY_TIMEOUT_MS}ms`]);
    return run(tx);
  }, AbortSignal.timeout(MESSAGING_POLICY_HUNG_MS));
}

/** Take the workspace's lease, unless another replica holds it or it is backing off. */
async function claim(database: Database, workspaceId: string): Promise<{ leaseId: string; row: SyncRow } | null> {
  const leaseId = randomUUID();
  return bounded(database, async (tx) => {
    await tx.query("INSERT INTO workspace_messaging_policy_sync (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING", [workspaceId]);
    const { rows: [row] } = await tx.query<SyncRow>(
      `UPDATE workspace_messaging_policy_sync
          SET lease_id = $2, lease_until = now() + ($3::text || ' milliseconds')::interval, updated_at = now()
        WHERE workspace_id = $1 AND (lease_until IS NULL OR lease_until < now())
          AND (next_attempt_at IS NULL OR next_attempt_at <= now())
       RETURNING ${SYNC_COLUMNS}`,
      [workspaceId, leaseId, String(MESSAGING_POLICY_LEASE_MS)],
    );
    return row ? { leaseId, row } : null;
  });
}

/**
 * Bring one workspace's engine policy up to date. Never throws. A failure is
 * recorded on the workspace's row with its backoff and returned as "failed".
 */
export async function syncWorkspaceMessagingPolicy(
  deps: MessagingPolicySyncDeps,
  workspaceId: string,
  options: MessagingPolicySyncOptions = {},
): Promise<MessagingPolicySyncOutcome> {
  const { database, engine } = deps;
  const memo = options.memo ?? new Map();
  const onError = options.onError ?? (() => undefined);
  const now = Date.now();
  const remembered = memo.get(workspaceId) ?? {};

  // 1. Read only: is anything needed?
  const look = await bounded(database, async (tx) => {
    const workspace = await messagingWorkspace(tx, workspaceId);
    const policy = await messagingPolicy(tx, workspaceId);
    const { rows: [sync] } = await tx.query<SyncRow>(
      `SELECT ${SYNC_COLUMNS} FROM workspace_messaging_policy_sync WHERE workspace_id = $1`, [workspaceId]);
    return { workspace, policy, sync, bound: await boundWorkspaces(tx, workspace?.relaycastWorkspaceId ?? null) };
  }).catch(() => null);
  if (!look) return "failed";
  const relaycastWorkspaceId = look.workspace?.relaycastWorkspaceId;
  if (!relaycastWorkspaceId) return "unbound";
  const sync = look.sync;
  if (sync && !sync.due) return "backing_off";
  if (sync?.leased) return "busy";
  const pushedHere = sync?.acked_generation != null && sync.relaycast_workspace_id === relaycastWorkspaceId;
  const acked = pushedHere ? Number(sync!.acked_generation) : null;
  let firstTarget: Extract<EngineStatusResult, { kind: "ok" }> | undefined;
  let task: "push" | "off_check" | "shared" | "foreign" | "clear" | null = null;
  const heldHere = casHeldHere(sync, relaycastWorkspaceId);
  if (heldHere && !sync?.adopt_engine_policy) return "backing_off";
  if (look.bound > 1) {
    // Two Control workspaces would overwrite each other's policy on one engine workspace.
    task = "shared";
  } else if (heldHere && pushedHere) {
    task = "push";
  } else if (!pushedHere && look.policy.mode === "off") {
    // Mode off stays off, but a policy the engine already holds there is turned off (checked once per binding).
    if (sync?.engine_checked_relaycast_workspace_id === relaycastWorkspaceId) return "skipped_off";
    task = "off_check";
  } else if (pushedHere && look.policy.generation === acked) {
    // A workspace stopped on another writer's policy is read back on every attempt, until that clears.
    const stopped = sync!.last_error === "foreign_policy" || sync!.last_error === "shared_binding";
    if (stopped || now - (remembered.reconciledAt ?? 0) >= (deps.reconcileMs ?? MESSAGING_POLICY_RECONCILE_MS)) {
      // The engine may have been reset or restored, or written by someone else: read it back.
      const status = await engine.get(relaycastWorkspaceId);
      if (status.kind === "ok" && (sync!.adopt_engine_policy || status.generation < acked!)) firstTarget = status;
      memo.set(workspaceId, { ...remembered, reconciledAt: now });
      if (status.kind === "ok" && (status.generation !== acked || status.mode !== sync!.acked_mode)) {
        deps.log?.("messaging_policy.sync.drift", {
          workspace_id: workspaceId, acked_generation: acked, engine_generation: status.generation, engine_mode: status.mode,
        });
        if (status.generation < acked!) {
          // Behind what it acknowledged (an engine reset or restore): push it again.
          task = "push";
        } else if (sync!.adopt_engine_policy) {
          // The operator adopted it: the push's engine read moves past it.
          task = "push";
        } else {
          // Ahead, or the same generation with another mode: another writer. Left to the operator.
          task = "foreign";
        }
      } else if (status.kind === "ok" && stopped) {
        task = "clear";
      }
    }
    if (!task) {
      if (now - (remembered.ownersAt ?? 0) < (deps.ownersRecheckMs ?? MESSAGING_POLICY_OWNERS_RECHECK_MS)) return "current";
      const mapping = await bounded(database, (tx) =>
        attestedAgentOwners(tx, { workspaceId, relaycastWorkspaceId, gateOnly: deps.gateOnly })).catch(() => null);
      if (!mapping) return "failed";
      memo.set(workspaceId, { ...memo.get(workspaceId), ownersAt: now });
      if (agentOwnersDigest(mapping.owners) === sync!.acked_agents_digest) return "current";
      task = "push";
    }
  } else {
    task = "push";
  }
  await options.afterLook?.();

  // 2. Something is needed: take the lease.
  const claimed = await claim(database, workspaceId).catch(() => null);
  if (!claimed) return "busy";
  const { leaseId, row: state } = claimed;
  options.held?.add(leaseId);
  let failures = state.failures;
  const guarded = (sql: string, params: unknown[]) => bounded(database, (tx) => tx.query(sql, [workspaceId, leaseId, ...params]));
  const release = () => guarded(
    `UPDATE workspace_messaging_policy_sync SET lease_id = NULL, lease_until = NULL, updated_at = now()
      WHERE workspace_id = $1 AND lease_id = $2`, []);
  let preserveHold = state.last_error === CAS_RACE && !casHeldHere(state, relaycastWorkspaceId);
  const fail = async (error: MessagingPolicySyncError, detail: { status: number | null; code?: string } = { status: null }) => {
    failures += 1;
    onError(error, detail);
    // Clear even an adoption accepted by an older replica during the PUT.
    // The operator must inspect the winner before authorizing another push.
    const lastError = preserveHold ? CAS_RACE : detail.code ? `${error}:${detail.code}` : error;
    await guarded(
      `UPDATE workspace_messaging_policy_sync
          SET last_attempt_at = now(), last_error = $3, failures = $4,
              adopt_engine_policy = CASE WHEN $6 THEN false ELSE adopt_engine_policy END,
              next_attempt_at = now() + ($5::text || ' milliseconds')::interval, lease_id = NULL, lease_until = NULL, updated_at = now()
        WHERE workspace_id = $1 AND lease_id = $2`,
      [lastError, failures, String(messagingPolicyRetryDelayMs(failures, error)), lastError === CAS_RACE],
    );
    return "failed" as const;
  };
  const errorOf = (result: EngineError) => fail(result.error, { status: result.status, ...(result.code ? { code: result.code } : {}) });
  try {
    // The previous lease may have ended after the read-only look.
    if (casHeldHere(state, relaycastWorkspaceId) && !state.adopt_engine_policy) {
      await release();
      return "backing_off";
    }
    // Another lease can verify a different binding and retire the old
    // acknowledgement even if the workspace has since switched back.
    // Discard the entire pre-lease decision and let the next pass read afresh.
    if ((sync?.verified_relaycast_workspace_id ?? null) !== state.verified_relaycast_workspace_id ||
        (sync?.relaycast_workspace_id ?? null) !== state.relaycast_workspace_id ||
        (sync?.acked_generation ?? null) !== state.acked_generation ||
        (sync?.acked_mode ?? null) !== state.acked_mode ||
        (sync?.adopt_engine_policy ?? false) !== state.adopt_engine_policy) {
      await release();
      memo.delete(workspaceId);
      return "busy";
    }
    if (task === "shared") return await fail("shared_binding");
    if (task === "foreign") return await fail("foreign_policy", { status: null });
    if (task === "clear") {
      await guarded(
        `UPDATE workspace_messaging_policy_sync
            SET last_attempt_at = now(), last_error = NULL, failures = 0, next_attempt_at = NULL,
                lease_id = NULL, lease_until = NULL, updated_at = now()
          WHERE workspace_id = $1 AND lease_id = $2`, []);
      return "current";
    }
    // Recheck the mode under the lease: the look above may be stale. (A rebind since the look is caught
    // by the binding read before verifying and by the snapshot before every PUT.)
    let read: { policy: Awaited<ReturnType<typeof messagingPolicy>>; bound: number };
    try {
      read = await bounded(database, async (tx) => ({
        policy: await messagingPolicy(tx, workspaceId), bound: await boundWorkspaces(tx, relaycastWorkspaceId),
      }));
    } catch {
      return await fail("snapshot_failed");
    }
    if (read.bound > 1) return await fail("shared_binding");
    if (!pushedHere && read.policy.mode === "off" && task === "push") {
      await release();
      return "skipped_off";
    }
    // The workspace's own stored key must belong to the Relaycast workspace before anything is sent there.
    if (state.verified_relaycast_workspace_id !== relaycastWorkspaceId) {
      const binding = await deps.binding(workspaceId).catch(() => null);
      if (!binding || binding.relaycastWorkspaceId !== relaycastWorkspaceId) {
        await release();
        return "unbound";
      }
      const owner = await engine.workspaceForKey(binding.relaycastApiKey);
      if (owner.kind === "error") return await errorOf(owner);
      if (owner.relaycastWorkspaceId !== relaycastWorkspaceId) return await fail("key_mismatch");
      // Move the verified ID and discard the old binding's hold atomically.
      // Discard the old binding's write evidence at the same time. Returning
      // after a failed first push must not treat the old winner as a reset.
      // The rebind trigger has already queued any required retirement.
      await guarded(
        `UPDATE workspace_messaging_policy_sync
            SET verified_relaycast_workspace_id = $3, verified_at = now(), updated_at = now(),
                adopt_engine_policy = false, relaycast_workspace_id = NULL,
                acked_generation = NULL, acked_mode = NULL, acked_agents_digest = NULL, acked_at = NULL,
                owned_agents = NULL, ambiguous_agents = NULL, engine_checked_relaycast_workspace_id = NULL,
                sent_generation = NULL, sent_relaycast_workspace_id = NULL,
                last_error = CASE WHEN last_error = $4 THEN NULL ELSE last_error END
          WHERE workspace_id = $1 AND lease_id = $2`, [relaycastWorkspaceId, CAS_RACE]);
      preserveHold = false;
    }

    /** The operator allowed this push to move past whatever generation the engine holds. */
    const adopted = state.adopt_engine_policy && state.verified_relaycast_workspace_id === relaycastWorkspaceId;
    if (task === "off_check") {
      const status = await engine.get(relaycastWorkspaceId);
      if (status.kind === "error" && status.error !== "engine_not_found") return await errorOf(status);
      if (status.kind === "error" || status.mode === "off") {
        // Nothing to turn off (or an engine without the route, where nothing can be on).
        await guarded(
          `UPDATE workspace_messaging_policy_sync
              SET engine_checked_relaycast_workspace_id = $3, last_attempt_at = now(), last_error = NULL, failures = 0,
                  next_attempt_at = NULL, lease_id = NULL, lease_until = NULL, updated_at = now()
            WHERE workspace_id = $1 AND lease_id = $2`, [relaycastWorkspaceId]);
        return "checked";
      }
      // The engine enforces or audits a policy this Control never wrote (maybe another's). Turning it
      // off is the operator's call: adopt, then the push turns it off past its generation.
      deps.log?.("messaging_policy.sync.engine_not_off", { workspace_id: workspaceId, engine_generation: status.generation, engine_mode: status.mode });
      if (!adopted) return await fail("foreign_policy");
      firstTarget = status;
    }

    let mapping: AttestedAgentOwners;
    try {
      mapping = await bounded(database, (tx) => attestedAgentOwners(tx, { workspaceId, relaycastWorkspaceId, gateOnly: deps.gateOnly }));
    } catch {
      return await fail("snapshot_failed");
    }
    const digest = agentOwnersDigest(mapping.owners);
    // Another body at the generation the engine already has needs a new generation.
    if (pushedHere && read.policy.generation <= acked! && digest !== state.acked_agents_digest) {
      await bounded(database, (tx) => bumpMessagingGeneration(tx, workspaceId));
    }
    /**
     * What this Control knows about its own writes on this engine workspace (docs/messaging-scope.md,
     * "Whose policy the engine holds"):
     * - `confirmed`: the generation the engine acknowledged there (0: none). The engine held exactly
     *   this as this Control's write when it said so.
     * - `sentHere`: the highest generation it may have stored there, acknowledged or not (recorded
     *   before every PUT). A push whose answer was lost may hold it, but so may another writer: only
     *   the engine can tell, by answering a byte-identical replay with 200.
     * - `ours`: the higher of the two. The engine holding more is another writer.
     */
    const confirmed = pushedHere ? acked! : 0;
    const sentHere = state.sent_relaycast_workspace_id === relaycastWorkspaceId && state.sent_generation != null
      ? Number(state.sent_generation) : 0;
    const ours = Math.max(confirmed, sentHere);
    const restoreSent = (hold = false) => guarded(
      `UPDATE workspace_messaging_policy_sync SET sent_generation = $3, sent_relaycast_workspace_id = $4,
              adopt_engine_policy = CASE WHEN $5 THEN false ELSE adopt_engine_policy END,
              last_error = CASE WHEN $5 THEN $6 ELSE last_error END, updated_at = now()
        WHERE workspace_id = $1 AND lease_id = $2`,
      [sentHere > 0 ? sentHere : null, sentHere > 0 ? relaycastWorkspaceId : null, hold, CAS_RACE]);
    const takeSnapshot = () => messagingPolicySnapshot(database, workspaceId,
      { queryTimeoutMs: MESSAGING_POLICY_QUERY_TIMEOUT_MS, signal: AbortSignal.timeout(MESSAGING_POLICY_HUNG_MS) });

    for (let attempt = 0; ; attempt += 1) {
      // Read the engine before every PUT: a policy above `ours` was written by someone else. The
      // compare-and-set below then catches anything written between this read and the PUT.
      const engineNow = await engine.get(relaycastWorkspaceId);
      if (engineNow.kind === "error") return await errorOf(engineNow);
      const held = engineNow.generation;
      // A reset or adoption observed before the lease (or the off check)
      // does not authorize a different policy found just before the PUT.
      if (firstTarget && (held !== firstTarget.generation || engineNow.mode !== firstTarget.mode)) {
        await guarded(
          `UPDATE workspace_messaging_policy_sync
              SET adopt_engine_policy = false, last_error = $3, updated_at = now()
            WHERE workspace_id = $1 AND lease_id = $2`, [CAS_RACE]);
        return await fail("foreign_policy", { status: null, code: "cas_race" });
      }
      /**
       * `expectedGeneration`: the generation the engine must hold for this push to apply.
       * - At or below `confirmed`: the engine holds this Control's acknowledged write (or is behind
       *   it: a reset or restore). Expect exactly what it holds.
       * - Above `confirmed`, up to `sentHere`: maybe this Control's push whose answer was lost.
       *   Expect `confirmed`. If the engine still holds the read generation, only an identical
       *   replay can succeed. If restored to `confirmed` before PUT, it can apply a fresh write,
       *   so never send a cached body that might restore superseded grants.
       * - Above `ours`: another writer. Pushed only after the operator adopted it, expecting exactly
       *   what was read (a deliberate overwrite of that write, and of nothing written since).
       */
      let expected: number;
      // An ordinary push with no answer may have lost to a lower writer.
      // Keep the normal identical replay path when the sent generation is
      // still present, but never infer reset authority from this regression.
      if (!adopted && sentHere > confirmed && held < confirmed) {
        return await fail("foreign_policy", { status: null, code: "cas_race" });
      }
      // The clean reconciliation path also treats a changed mode at the
      // acknowledged generation as foreign. A local edit cannot bypass it.
      if (held === confirmed && confirmed > 0 && engineNow.mode !== state.acked_mode && !adopted) {
        return await fail("foreign_policy");
      }
      if (held > ours) {
        if (!adopted) {
          deps.log?.("messaging_policy.sync.foreign", {
            workspace_id: workspaceId, engine_generation: held, engine_mode: engineNow.mode, ours });
          return await fail("foreign_policy");
        }
        expected = held;
      } else if (held <= confirmed || adopted) {
        expected = held;
      } else {
        expected = confirmed;
      }
      let snapshot: MessagingPolicySnapshot | null;
      try {
        snapshot = await takeSnapshot();
        if (snapshot && snapshot.generation <= expected) {
          // The push must be newer than what it expects (and than what the engine holds).
          await bounded(database, (tx) => bumpPast(tx, workspaceId, expected));
          snapshot = await takeSnapshot();
        }
      } catch {
        return await fail("snapshot_failed");
      }
      if (!snapshot || snapshot.relaycastWorkspaceId !== relaycastWorkspaceId || snapshot.generation < 1) {
        await release();
        return "unbound";
      }
      const sending = {
        body: messagingPolicyPushBody({ ...snapshot, relaycastWorkspaceId }, mapping.owners),
        digest, ambiguous: mapping.ambiguous, invalid: mapping.invalid,
      };
      const { body } = sending;
      const breach = engineLimitBreach(body);
      if (breach) return await fail("over_limit", { status: null, code: breach });
      const oneShot = adopted || held < confirmed;
      // Spend an adoption before its one attempt. Provisionally hold reset
      // and adoption sends until their result is recorded, even across a crash.
      // Record what is about to be sent, under the lease, before it is sent. The record never goes
      // down while an earlier push may still be in flight.
      const { rows: recorded } = await guarded(
        `UPDATE workspace_messaging_policy_sync
            SET sent_generation = $3, sent_relaycast_workspace_id = $4, updated_at = now(),
                adopt_engine_policy = CASE WHEN $5 THEN false ELSE adopt_engine_policy END,
                last_error = CASE WHEN $6 THEN $7 ELSE last_error END
          WHERE workspace_id = $1 AND lease_id = $2 RETURNING 1`,
        [Math.max(sentHere, body.generation), relaycastWorkspaceId, adopted, oneShot, CAS_RACE]);
      if (recorded.length === 0) return "busy"; // the lease was lost: send nothing
      const result = await engine.put(relaycastWorkspaceId, body, { expectedGeneration: expected });
      if (result.kind === "ok") {
        // Lock the binding through acknowledgement. A temporary return
        // alone cannot take over cleanup. Only an acknowledged push at
        // least as new as the retired policy can supersede that intent.
        // A mismatch hold remains an explicit operator decision.
        const { rows: ackedRows } = await guarded(
          `WITH ack AS (
             UPDATE workspace_messaging_policy_sync
              SET acked_generation = CASE WHEN relaycast_workspace_id = $3 THEN GREATEST(COALESCE(acked_generation, 0), $4) ELSE $4 END,
                  relaycast_workspace_id = $3, acked_mode = $5, acked_agents_digest = $6, acked_at = now(),
                  engine_checked_relaycast_workspace_id = $3, adopt_engine_policy = false, owned_agents = $7, ambiguous_agents = $8,
                  last_attempt_at = now(), last_error = NULL, failures = 0, next_attempt_at = NULL,
                  lease_id = NULL, lease_until = NULL, updated_at = now()
            WHERE workspace_id = $1 AND lease_id = $2
              AND EXISTS (SELECT 1 FROM workspaces WHERE id = $1 AND relaycast_workspace_id = $3 FOR SHARE)
           RETURNING 1
           ), superseded AS (
             DELETE FROM messaging_policy_retirements
              WHERE relaycast_workspace_id = $3 AND generation <= $4::bigint + 1
                AND coalesce(last_error, '') NOT IN ('generation_mismatch', 'retirement_uncertain')
                AND (lease_until IS NULL OR lease_until < now())
                AND EXISTS (SELECT 1 FROM ack)
             RETURNING 1
           )
           SELECT EXISTS (SELECT 1 FROM superseded) AS retired_binding FROM ack`,
          [relaycastWorkspaceId, body.generation, body.mode, sending.digest, body.agents.length, sending.ambiguous],
        );
        if (ackedRows.length === 0) {
          const bound = await bounded(database, (tx) => messagingWorkspace(tx, workspaceId));
          if (bound?.relaycastWorkspaceId !== relaycastWorkspaceId && body.mode !== "off") {
            // Rebound or deleted during the PUT: that engine workspace now holds a policy nobody here
            // owns. Retire it one above what was just pushed.
            await bounded(database, (tx) => tx.query(
              `INSERT INTO messaging_policy_retirements (relaycast_workspace_id, generation, workspace_id, reason)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT (relaycast_workspace_id) DO UPDATE
                 SET generation = GREATEST(messaging_policy_retirements.generation, EXCLUDED.generation), next_attempt_at = NULL`,
              [relaycastWorkspaceId, body.generation + 1, workspaceId, bound ? "rebound" : "deleted"]));
            deps.log?.("messaging_policy.sync.rebound_during_push", { workspace_id: workspaceId, generation: body.generation });
            if (bound) await release();
            return "unbound";
          }
          return "busy"; // the lease was lost
        }
        if (ackedRows[0]?.retired_binding) {
          deps.log?.("messaging_policy.sync.retirement_dropped", {
            relaycast_workspace_id: relaycastWorkspaceId, workspace_id: workspaceId, cause: "bound",
          });
        }
        memo.set(workspaceId, { ownersAt: Date.now(), reconciledAt: Date.now() });
        deps.log?.("messaging_policy.sync.pushed", {
          workspace_id: workspaceId, generation: body.generation, mode: body.mode, replayed: result.replayed,
          expected_generation: expected, compare_and_set: result.compareAndSet ?? false,
          owned_agents: body.agents.length, ambiguous_agents: sending.ambiguous, invalid_agent_ids: sending.invalid,
        });
        return result.replayed ? "replayed" : "pushed";
      }
      if (result.kind === "error") {
        if (uncertainPush(result)) {
          // Keep the sent generation, but rebuild the policy on retry.
          // A missing answer might hide the same conflict as a 409. Do not
          // reclassify a winning write below the acknowledgement as a reset.
          if (oneShot) return await fail("foreign_policy", { status: result.status, code: "cas_race" });
        } else {
          // A definite refusal (3xx, 4xx): the engine wrote nothing.
          await restoreSent();
        }
        return await errorOf(result);
      }
      // A 409: the engine refused this push, so it does not hold it. Put the record back.
      // A reset can also happen between an ordinary GET and PUT. Persist
      // the hold together with the restored record before releasing the lease.
      const regressed = result.kind === "mismatch" && (result.generation === null || result.generation < held);
      await restoreSent(oneShot || regressed);
      if (oneShot || regressed) {
        // The winner may still be below the old acknowledgement. A fresh
        // read must not treat it as a reset or extend a spent adoption.
        return await fail("foreign_policy", { status: 409, code: "cas_race" });
      }
      if (result.kind === "mismatch") {
        // relaycast#802: the engine holds another generation than expected, and wrote nothing. A push
        // that expected what it read lost a race with a write since: read the engine again (the next
        // attempt), which finds whose write it is. One that expected less (a replay, or a push that only
        // an identical replay could pass) was answered: the engine's policy is not this Control's.
        deps.log?.("messaging_policy.sync.generation_mismatch", {
          workspace_id: workspaceId, generation: body.generation, expected_generation: expected,
          engine_generation: result.generation, engine_mode: result.mode, ours,
        });
        if (attempt > 0 || expected !== held) return await fail("foreign_policy", { status: 409, code: "generation_mismatch" });
        continue;
      }
      // 409 stale_generation (an engine without compare-and-set, or a push not newer than it holds).
      if (attempt > 0) return await fail("stale_generation", { status: 409 });
      const staleAt = result.generation ?? held;
      // At or below `ours` it is this Control's own earlier push (a lost acknowledgement, the same
      // generation with another body). Above it someone wrote between the read and the PUT.
      if (!adopted && staleAt > ours) return await fail("foreign_policy", { status: 409 });
      deps.log?.("messaging_policy.sync.stale", { workspace_id: workspaceId, generation: body.generation, engine_generation: staleAt });
      await bounded(database, (tx) => bumpPast(tx, workspaceId, Math.max(staleAt, body.generation)));
    }
  } catch {
    // A bookkeeping write failed: the lease runs out on its own.
    return "failed";
  } finally {
    options.held?.delete(leaseId);
  }
}

/** How many Control workspaces are bound to a Relaycast workspace. */
async function boundWorkspaces(db: SqlExecutor, relaycastWorkspaceId: string | null): Promise<number> {
  if (relaycastWorkspaceId === null) return 0;
  const { rows: [row] } = await db.query<{ bound: number }>(
    "SELECT count(*)::int AS bound FROM workspaces WHERE relaycast_workspace_id = $1", [relaycastWorkspaceId]);
  return row?.bound ?? 0;
}

/** Move the workspace's generation past `generation`, so the next push is newer than what the engine holds. */
async function bumpPast(db: SqlExecutor, workspaceId: string, generation: number): Promise<void> {
  await db.query(
    `INSERT INTO workspace_messaging_policy (workspace_id, generation) VALUES ($1, $2::bigint + 1)
     ON CONFLICT (workspace_id) DO UPDATE
       SET generation = GREATEST(workspace_messaging_policy.generation, $2::bigint) + 1, updated_at = now()`,
    [workspaceId, generation],
  );
}

export type MessagingPolicyRetirementOutcome = "retired" | "superseded" | "gone" | "busy" | "failed" | "gave_up";

/**
 * Tell a retired engine workspace `off` (its Control workspace was rebound or
 * deleted), one above the generation last acknowledged there, then forget it.
 * A newer generation there (409) means someone pushed since: nothing to do.
 */
export async function retireMessagingPolicy(
  deps: Pick<MessagingPolicySyncDeps, "database" | "engine" | "log">,
  relaycastWorkspaceId: string,
  held?: Set<string>,
): Promise<MessagingPolicyRetirementOutcome> {
  const { database, engine } = deps;
  const leaseId = randomUUID();
  // Migration 0166's rebind/delete upserts may reset next_attempt_at, but
  // preserve last_error. Enforce that durable hold even on a queued claim.
  const claimed = await bounded(database, async (tx) => (await tx.query<{ generation: string; workspace_id: string; attempts: number; reason: string }>(
    `UPDATE messaging_policy_retirements SET lease_id = $2, lease_until = now() + ($3::text || ' milliseconds')::interval
      WHERE relaycast_workspace_id = $1 AND (lease_until IS NULL OR lease_until < now())
        AND (next_attempt_at IS NULL OR next_attempt_at <= now())
        AND coalesce(last_error, '') NOT IN ('generation_mismatch', 'retirement_uncertain')
        AND NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.relaycast_workspace_id = messaging_policy_retirements.relaycast_workspace_id)
     RETURNING generation::text AS generation, workspace_id::text AS workspace_id, attempts, reason`,
    [relaycastWorkspaceId, leaseId, String(MESSAGING_POLICY_LEASE_MS)],
  )).rows[0]).catch(() => undefined);
  if (!claimed) return "busy";
  held?.add(leaseId);
  const target = [relaycastWorkspaceId, leaseId, claimed.generation, claimed.workspace_id];
  const forget = () => bounded(database, (tx) =>
    tx.query(`DELETE FROM messaging_policy_retirements WHERE relaycast_workspace_id = $1 AND lease_id = $2
                AND generation = $3 AND workspace_id = $4`, target));
  const fields = { relaycast_workspace_id: relaycastWorkspaceId, workspace_id: claimed.workspace_id, reason: claimed.reason };
  try {
    // A binding may have appeared since the lease was taken. Leave
    // cleanup dormant until the next departure or acknowledgement.
    if (await bounded(database, (tx) => boundWorkspaces(tx, relaycastWorkspaceId)) > 0) {
      await bounded(database, (tx) => tx.query(
        `UPDATE messaging_policy_retirements SET lease_id = NULL, lease_until = NULL
          WHERE relaycast_workspace_id = $1 AND lease_id = $2`, [relaycastWorkspaceId, leaseId]));
      return "busy";
    }
    // The retirement's generation is one above this Control's last push there: expect exactly that
    // push, so a policy written there since (at any generation) is never turned off.
    // If the process exits or the engine response is lost, a mismatch
    // could be hidden. Persist the hold before sending, even if the lease
    // later expires or a rebind trigger resets the retry timestamp.
    const armed = await bounded(database, tx => tx.query(
      `UPDATE messaging_policy_retirements
          SET last_error = 'retirement_uncertain', next_attempt_at = 'infinity'
        WHERE relaycast_workspace_id = $1 AND lease_id = $2 AND generation = $3 AND workspace_id = $4
          AND lease_until > now()
          AND NOT EXISTS (SELECT 1 FROM workspaces WHERE relaycast_workspace_id = $1)
        RETURNING 1`, target));
    if (!armed.rows.length) return "busy";
    const generation = Number(claimed.generation);
    const result = await engine.put(relaycastWorkspaceId, {
      relaycastWorkspaceId, generation, mode: "off", defaultScope: "everyone",
      people: [], guestGrants: [], agents: [],
    }, { expectedGeneration: generation - 1 });
    if (result.kind === "ok") {
      await forget();
      deps.log?.("messaging_policy.sync.retired", fields);
      return "retired";
    }
    if (result.kind === "stale" || result.kind === "mismatch" || result.error === "engine_not_found") {
      const empty = result.kind === "mismatch" && result.generation === 0 && result.mode === "off";
      if (result.kind !== "error" && !empty && (result.generation === null || result.generation < generation)) {
        // A restored snapshot and another writer can both present a lower generation.
        // Preserve the original CAS for an operator to reconcile. Repeated writes could
        // otherwise turn off a foreign policy as soon as it reaches the expected number.
        await bounded(database, (tx) => tx.query(
          `UPDATE messaging_policy_retirements
              SET last_error = 'generation_mismatch', next_attempt_at = 'infinity',
                  lease_id = NULL, lease_until = NULL
            WHERE relaycast_workspace_id = $1 AND lease_id = $2 AND generation = $3 AND workspace_id = $4`,
          [relaycastWorkspaceId, leaseId, claimed.generation, claimed.workspace_id]));
        deps.log?.("messaging_policy.sync.retirement_held", {
          ...fields, expected_generation: generation - 1, engine_generation: result.generation,
        });
        return "failed";
      }
      await forget();
      const cause = result.kind === "error" ? "not_found" : empty ? "empty" : "newer_generation";
      deps.log?.("messaging_policy.sync.retirement_dropped", { ...fields, cause });
      return result.kind === "error" ? "gone" : "superseded";
    }
    if (uncertainPush(result)) {
      await bounded(database, tx => tx.query(
        `UPDATE messaging_policy_retirements SET lease_id = NULL, lease_until = NULL
          WHERE relaycast_workspace_id = $1 AND lease_id = $2 AND generation = $3 AND workspace_id = $4`, target));
      deps.log?.("messaging_policy.sync.retirement_held", { ...fields, error: result.error, status: result.status });
      return "failed";
    }
    const attempts = claimed.attempts + 1;
    if (attempts >= MESSAGING_POLICY_RETIRE_MAX_ATTEMPTS) {
      await forget();
      deps.log?.("messaging_policy.sync.retirement_given_up", { ...fields, error: result.error });
      return "gave_up";
    }
    await bounded(database, (tx) => tx.query(
      `UPDATE messaging_policy_retirements
          SET attempts = $3, last_error = $4, next_attempt_at = now() + ($5::text || ' milliseconds')::interval,
              lease_id = NULL, lease_until = NULL
        WHERE relaycast_workspace_id = $1 AND lease_id = $2 AND generation = $6 AND workspace_id = $7`,
      [relaycastWorkspaceId, leaseId, attempts, result.error, String(messagingPolicyRetryDelayMs(attempts, result.error)),
        claimed.generation, claimed.workspace_id]));
    if (attempts === 1) deps.log?.("messaging_policy.sync.retirement_failed", { ...fields, error: result.error, status: result.status });
    return "failed";
  } catch {
    return "failed";
  } finally {
    held?.delete(leaseId);
  }
}

// ---------------------------------------------------------------------------
// The worker.

export type MessagingPolicySync = {
  start(): void;
  /** Stops the loop, waits briefly for running work, then releases any lease this replica still holds. */
  stop(): Promise<void>;
  /** Look at one workspace soon (after a settings write). Never blocks and never throws. */
  kick(workspaceId: string): void;
  /** Push the pending retirements soon (after a rebind or a deletion). Never blocks and never throws. */
  retireSoon(): void;
  /** One periodic pass (tests call it directly). */
  tick(): Promise<void>;
  /** Resolves once nothing is queued or running (tests). */
  idle(): Promise<void>;
};

const RETIRE = "retire:";

/**
 * The periodic loop, every MESSAGING_POLICY_SYNC_INTERVAL_MS, over a FIFO that
 * runs at most MESSAGING_POLICY_SYNC_CONCURRENCY workspaces (and retirements)
 * at a time and never queues one twice (renewalQueue, as directory renewal). A
 * failure is logged once per workspace until that workspace succeeds again, so
 * an engine older than relaycast#787 (404) or an outage does not flood the
 * log; the backoff on the workspace's row spaces the attempts.
 */
export function createMessagingPolicySync(deps: MessagingPolicySyncDeps & { intervalMs?: number; stopWaitMs?: number }): MessagingPolicySync {
  const log = deps.log ?? ((event, fields) => console.error(`[messaging-policy] ${event}`, fields));
  const withLog = { ...deps, log };
  const logged = new Map<string, string>();
  const memo: MessagingPolicySyncMemo = new Map();
  const held = new Set<string>();
  let stopping = false;
  const queue = renewalQueue(MESSAGING_POLICY_SYNC_CONCURRENCY, async (key) => {
    if (stopping) return;
    if (key.startsWith(RETIRE)) {
      await retireMessagingPolicy(withLog, key.slice(RETIRE.length), held);
      return;
    }
    const workspaceId = key;
    const outcome = await syncWorkspaceMessagingPolicy(withLog, workspaceId, {
      memo,
      held,
      onError: (error, detail) => {
        const code = detail.code ? `${error}:${detail.code}` : error;
        if (logged.get(workspaceId) === code) return;
        logged.set(workspaceId, code);
        log("messaging_policy.sync.failed", { workspace_id: workspaceId, error, status: detail.status, ...(detail.code ? { code: detail.code } : {}) });
      },
    });
    if (["pushed", "replayed", "current", "checked"].includes(outcome) && logged.delete(workspaceId)) {
      log("messaging_policy.sync.recovered", { workspace_id: workspaceId });
    }
  });
  let timer: ReturnType<typeof setInterval> | null = null;
  let ticking: Promise<void> | null = null;
  const tick = async () => {
    if (stopping) return;
    try {
      queue.enqueue([
        ...(await messagingPolicyRetirementCandidates(deps.database)).map((id) => RETIRE + id),
        ...await messagingPolicySyncCandidates(deps.database),
      ]);
    } catch {
      log("messaging_policy.sync.candidates_failed", {});
    }
  };
  const idle = async () => {
    while (queue.active > 0 || queue.waiting > 0) await new Promise((resolve) => setTimeout(resolve, 5));
  };
  return {
    start() {
      if (timer || stopping) return;
      timer = setInterval(() => {
        if (ticking) return;
        ticking = tick().finally(() => { ticking = null; });
      }, deps.intervalMs ?? MESSAGING_POLICY_SYNC_INTERVAL_MS);
      timer.unref();
    },
    async stop() {
      stopping = true;
      if (timer) clearInterval(timer);
      timer = null;
      await ticking;
      let waited: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([idle(), new Promise((resolve) => { waited = setTimeout(resolve, deps.stopWaitMs ?? 2_000); })]);
      clearTimeout(waited);
      if (held.size === 0) return;
      // Still running past the wait: free the leases so another replica takes over at once. A late
      // write of the run still going is refused by the lease id.
      const leases = [...held];
      await bounded(deps.database, async (tx) => {
        await tx.query("UPDATE workspace_messaging_policy_sync SET lease_id = NULL, lease_until = NULL WHERE lease_id = ANY($1::uuid[])", [leases]);
        await tx.query("UPDATE messaging_policy_retirements SET lease_id = NULL, lease_until = NULL WHERE lease_id = ANY($1::uuid[])", [leases]);
      }).catch(() => log("messaging_policy.sync.release_failed", {}));
    },
    kick(workspaceId) {
      if (!stopping) queue.enqueue([workspaceId]);
    },
    retireSoon() {
      if (stopping) return;
      void messagingPolicyRetirementCandidates(deps.database)
        .then((ids) => { if (!stopping) queue.enqueue(ids.map((id) => RETIRE + id)); })
        .catch(() => log("messaging_policy.sync.candidates_failed", {}));
    },
    tick,
    idle,
  };
}
