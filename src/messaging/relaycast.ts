import { timingFields } from "./delivery-timing.js";
import { parseSentDmDelivery, type SentDmDelivery, parseMessageDeliveries, type MessageDelivery } from "./delivery-status.js";
export const HOSTED_INBOX_PAGE_SIZE = 100;

export class RelaycastCallError extends Error {
  readonly code: string | null;
  /** True when the request may have been accepted and the outcome was not confirmed. */
  readonly outcomeUnknown: boolean;

  constructor(status: number, body: string, outcomeUnknown = false, readonly retryAfterSeconds?: number) {
    super(`Relaycast answered ${status}`);
    this.name = "RelaycastCallError";
    this.status = status;
    this.body = body;
    this.code = errorCode(body);
    this.outcomeUnknown = outcomeUnknown;
  }

  readonly status: number;
  readonly body: string;
  /** Which client operation failed (for safe diagnostics); null when unlabeled. */
  operation: string | null = null;
}

/** Never retain an echoed id: malformed upstream data can contain credentials. */
export class WorkspaceLeaderIdentityMismatchError extends RelaycastCallError {
  constructor() {
    super(502, "", true);
    this.name = "WorkspaceLeaderIdentityMismatchError";
    this.operation = "workspace_leader_self";
  }
}

export type RegisteredAgent = { id: string; name: string; token: string };

/** The device a person agent's device token is stamped with. */
export type DeviceTokenDevice = { id: string; name: string; kind: "desktop" | "cli" | "web" };

/** `expiresAt` is the upstream ISO expiry, or null when it reported none. */
export type IssuedDeviceToken = { token: string; agentId: string; device: DeviceTokenDevice; expiresAt: string | null };

export type HostedDelivery = ReturnType<typeof timingFields> & {
  seq?: number;
  delivery_id: string;
  message_id: string;
  sender: string | null;
  sender_id: string | null;
  text: string;
  thread_id: string | null;
  conversation_id: string | null;
  reason: string | null;
  channel_id: string | null;
  created_at: string | null;
};

// The event worker can request proof metadata keyed by the exact object it
// received. Never add it to the hosted inbox shape returned to other callers.
export type WakeConversations = WeakMap<HostedDelivery, string | null>;

export type RelayChannel = { id: string; name: string; topic: string | null; memberCount: number; archived: boolean };

export type ChannelMessage = {
  id: string;
  sender: string | null;
  text: string;
  threadId: string | null;
  replyCount: number;
  createdAt: string | null;
};

export type PersonOwner = {
  cloudWorkspaceId: string;
  cloudUserId: string;
  displayName: string | null;
};

export type RemoteAgent = {
  id: string;
  name: string;
  metadata: Record<string, unknown>;
};

export type RosterAgent = RemoteAgent & {
  address: string | null;
  kind: string;
  persona: string | null;
  status: string | null;
  lastSeen: string | null;
};

/** The roster `type` (RosterAgent.kind) of a person's own agent, as the engine's PERSON_AGENT_TYPE. */
export const PERSON_AGENT_KIND = "human";

/**
 * Whether `target` (`name@machine`) names `agent`, as the Relaycast engine's
 * `machineMatches` reads it (packages/engine/src/engine/address.ts).
 *
 * A person agent's machine part is display only. Since engine 15 its messages
 * carry the sender address `<person>@<device id>`, or `<person>@direct` for an
 * unknown device, while its roster address is unchanged; the engine delivers
 * an address to a person whatever its machine part, so any machine names it
 * here too, provided the person is on a node (has a roster address).
 * Every other agent must match its roster address exactly, so a stale machine
 * is refused instead of reaching the agent somewhere else.
 */
export function addressNamesAgent(agent: Pick<RosterAgent, "name" | "kind" | "address">, target: string): boolean {
  if (agent.address !== null && target === agent.address) return true;
  if (agent.kind !== PERSON_AGENT_KIND || agent.address === null) return false;
  return target.length > agent.name.length + 1 && target.startsWith(`${agent.name}@`);
}

/**
 * The agent name of every `agent@machine` reading of `target`, as the engine's
 * `addressSplits`: agent names and machines may both contain `@`, so each
 * separator with text on both sides is a candidate split.
 */
export function addressAgentNames(target: string): string[] {
  const names: string[] = [];
  for (let at = target.indexOf("@"); at !== -1; at = target.indexOf("@", at + 1)) {
    if (at > 0 && at < target.length - 1) names.push(target.slice(0, at));
  }
  return names;
}

/** The engine's workspace leaders setting: patterns plus the registered agents they match. */
export type WorkspaceLeaders = { leaders: Array<{ name: string; agentId: string }>; patterns: string[] };

export type PresenceRow = { agentId: string | null; agentName: string | null; status: string | null };

export type RegisteredHuman = {
  id: string;
  name: string;
  token: string;
};

export type DirectMessage = {
  id: string;
  sender: string;
  text: string;
  createdAt: string | null;
};

export type Conversation = {
  id: string;
  participants: string[];
};


/** A live fleet node as Relaycast's GET /v1/nodes reports it (see src/mcp/relay-spawn.ts). */
/** GET /v1/nodes?status=online honors `limit`: listSpawnTargets reads one page of at most this many live nodes. */
export const RELAY_NODE_PAGE_LIMIT = 100;
/**
 * Relaycast's maximum `limit` for the paginated every-state read (`GET /v1/nodes?history=true`,
 * NODE_LIST_HISTORY_MAX_LIMIT; it answers `{ nodes, next_cursor }`). listAllSpawnTargets reads one such page.
 */
export const RELAY_NODE_HISTORY_LIMIT = 500;

export type RelaySpawnTarget = {
  id: string;
  name: string;
  live: boolean;
  handlersLive: boolean;
  /** Only well-formed `spawn:<harness>` capabilities. */
  capabilities: string[];
  activeAgents: number;
  reservedAgents: number;
  /** 0 is Relaycast's unlimited sentinel. */
  maxAgents: number;
  stale: boolean;
  /** The raw node record, for the allowlisted placement reader. */
  raw: Record<string, unknown>;
  approvalProfilesSupported?: boolean;
  /** True only when the node advertises RELAY_SPAWN_MODEL_OPTIONS_CAPABILITY. */
  modelOptionsSupported?: boolean;
  invalidModelOptions?: string[];
  modelOptionsByHarness?: Record<string, { reasoning_efforts: string[] }>;
  /** The node resolves an omitted profile as `RELAY_APPROVAL_DEFAULT_CAPABILITY` says. */
  approvalDefaultSupported?: boolean;
};

export const RELAY_SPAWN_MODEL_OPTIONS_CAPABILITY = "relay:spawn-model-options:v1";
export const RELAY_EFFORTS = ["none", "off", "dynamic", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "persistent"] as const;

// Only expose validated effort names. Ignore duplicate harness declarations.
function modelDeclarations(capabilities: unknown[]) {
  const declarations = new Map<string, { reasoning_efforts: string[] }>();
  const seen = new Set<string>();
  const invalid = new Set<string>();
  for (const entry of capabilities) {
    const capability = record(entry);
    const name = typeof entry === "string" ? entry : capability?.name;
    if (typeof name !== "string" || !isRelayHarnessCapability(name)) continue;
    const cli = name.slice("spawn:".length);
    if (seen.has(cli)) {
      declarations.delete(cli);
      invalid.add(cli);
      continue;
    }
    seen.add(cli);
    const configured = record(record(capability?.metadata)?.configured);
    if (!configured || !Object.hasOwn(configured, "model_options")) continue;
    const options = record(configured.model_options);
    const efforts = options?.reasoning_efforts;
    if (options?.version !== 1 || !Array.isArray(efforts) || efforts.length > RELAY_EFFORTS.length ||
        !efforts.every(value => RELAY_EFFORTS.includes(value))) {
      invalid.add(cli);
      continue;
    }
    declarations.set(cli, { reasoning_efforts: [...new Set<string>(efforts)] });
  }
  return {
    ...(declarations.size ? { modelOptionsByHarness: Object.fromEntries(declarations) } : {}),
    ...(invalid.size ? { invalidModelOptions: [...invalid] } : {}),
  };
}
export const RELAY_APPROVAL_PROFILE_CAPABILITY = "relay:spawn-approval-profile:v1";
/**
 * The node resolves an omitted approval_profile itself: full access where its
 * owner has it on for the harness, else requester. It reports where a spawned
 * agent's approvable prompts go (`prompts_to`): the spawning agent, the
 * machine owner (approvals from spawning agents off) or refused. An omitted
 * profile is described only for nodes that advertise this.
 */
export const RELAY_APPROVAL_DEFAULT_CAPABILITY = "relay:spawn-approval-default:v1";
export const RELAY_APPROVAL_PROFILES = ["interactive", "requester", "full_access"] as const;
export type RelayApprovalProfile = typeof RELAY_APPROVAL_PROFILES[number];

/** A native spawn or release action invocation. */
export type RelaySpawnInvocation = {
  id: string;
  status: string;
  callerId: string | null;
  /** The verified desktop identity that asked for the launch, echoed by Relaycast beside the caller. */
  requesterAgentId: string | null;
  requesterName: string | null;
  nodeId: string | null;
  name: string | null;
  spawned: boolean;
  ready: boolean;
  taskUnconfirmed: boolean;
  /**
   * The approval profile a current node says the spawn runs under, and
   * whether it chose it (`node_default`), read only when well formed. Its
   * free-text note is never kept.
   */
  applied?: RelaySpawnApplied;
  /** The upstream error code prefix only (never the free-text reason). */
  errorCode: string | null;
  /** A structured spawn refusal code, when Relaycast attached one. */
  errorDetailsCode: string | null;
  /**
   * relay#2499 `output.owner`: the orchestrating agent the node recorded for
   * the spawn (verified against the invoker, or a claim with `verified` unset).
   * Provenance only; it never grants authority.
   */
  orchestrator?: SpawnOrchestrator | null;
  /** relay#2499 `output.task_id`: the Relay task the spawn works on. */
  taskId?: string | null;
};

export type RelaySpawnPromptsTo = "spawning_agent" | "machine_owner" | "refused";
export type RelaySpawnApplied = { approval_profile: RelayApprovalProfile; approval_profile_source: "requested" | "node_default" | null;
  /** Without full access: where the node sends the agent's approvable prompts. */
  prompts_to?: RelaySpawnPromptsTo };

/** The node's own answer about a ready spawn's approval profile, or nothing when absent or malformed. */
export function spawnApplied(output: Record<string, unknown> | null | undefined): RelaySpawnApplied | undefined {
  const profile = output?.approval_profile;
  if (typeof profile !== "string" || !(RELAY_APPROVAL_PROFILES as readonly string[]).includes(profile)) return undefined;
  const source = output?.approval_profile_source;
  const promptsTo = output?.prompts_to;
  return { approval_profile: profile as RelayApprovalProfile,
    approval_profile_source: source === "requested" || source === "node_default" ? source : null,
    ...(promptsTo === "spawning_agent" || promptsTo === "machine_owner" || promptsTo === "refused" ? { prompts_to: promptsTo } : {}) };
}

/** The work-groups agent reference: a session, a registration and a direct address, each optional. */
export type RelayAgentRef = {
  session: { source: string | null; sessionId: string } | null;
  registrationRef: string | null;
  relayAddress: string | null;
};
/**
 * relay#2499 spawn answer `output.owner`: the agent that spawned the worker.
 * `verified` is the node's check against Relaycast's invocation record.
 * Provenance only: it never grants owner input, approval or release.
 */
export type SpawnOrchestrator = { name: string | null; agentId: string | null; agentRef: RelayAgentRef | null; verified: boolean };

const SPAWN_PROVENANCE_MAX = 256;
const bounded = (value: unknown): string | null =>
  typeof value === "string" && value && value.length <= SPAWN_PROVENANCE_MAX ? value : null;
const objectOf = (value: unknown): Record<string, unknown> | null =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
/** Reads relay#2499's `agent_ref`, camelCase or snake_case; anything unreadable is null, never an error. */
export function agentRefFrom(value: unknown): RelayAgentRef | null {
  const ref = objectOf(value);
  if (!ref) return null;
  const session = objectOf(ref.session);
  const sessionId = bounded(session?.sessionId ?? session?.session_id);
  const parsed: RelayAgentRef = {
    session: sessionId ? { source: bounded(session?.source), sessionId } : null,
    registrationRef: bounded(ref.registrationRef ?? ref.registration_ref),
    relayAddress: bounded(ref.relayAddress ?? ref.relay_address),
  };
  return parsed.session || parsed.registrationRef || parsed.relayAddress ? parsed : null;
}
/** relay#2499 `output.owner`; null when absent or naming nobody. Older nodes never send it. */
export function spawnOrchestratorFrom(value: unknown): SpawnOrchestrator | null {
  const owner = objectOf(value);
  if (!owner) return null;
  const name = bounded(owner.name ?? owner.agent_name), agentId = bounded(owner.agent_id ?? owner.agentId);
  if (!name && !agentId) return null;
  return { name, agentId, agentRef: agentRefFrom(owner.agent_ref ?? owner.agentRef), verified: owner.verified === true };
}
/** relay#2499 `output.task_id`: up to 128 letters, digits, `.`, `_`, `:` or `-`. */
export function spawnTaskIdFrom(value: unknown): string | null {
  return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value) ? value : null;
}

/** `spawn:<harness id>`: lowercase letters, digits and hyphens, at most 32 characters. */
export const RELAY_HARNESS_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;
export function isRelayHarnessCapability(capability: string): boolean {
  return capability.startsWith("spawn:") && RELAY_HARNESS_ID_PATTERN.test(capability.slice("spawn:".length));
}

/** Most names per bounded `GET /v1/agents?names=` call; mirrors the Relaycast engine limit. */
const AGENT_NAME_LOOKUP_MAX = 100;
const INVOCATION_STATUSES = new Set(["pending", "dispatched", "running", "completed", "failed"]);

type FetchImpl = typeof fetch;

export function personMetadata(owner: PersonOwner): Record<string, unknown> {
  return {
    source: "cloud-person",
    role: "person",
    cloud_workspace_id: owner.cloudWorkspaceId,
    cloud_user_id: owner.cloudUserId,
  };
}

export function isOwnedBy(agent: RemoteAgent, owner: PersonOwner): boolean {
  return agent.metadata.source === "cloud-person"
    && agent.metadata.cloud_workspace_id === owner.cloudWorkspaceId
    && agent.metadata.cloud_user_id === owner.cloudUserId;
}

export function admissionRejected(error: RelaycastCallError): boolean {
  const body = error.body.toLowerCase();
  return body.includes("register_human") || body.includes("admission");
}

function errorCode(body: string): string | null {
  try {
    const parsed: unknown = body ? JSON.parse(body) : null;
    if (!parsed || typeof parsed !== "object") return null;
    const record = parsed as Record<string, unknown>;
    const error = record.error;
    if (typeof error === "string" && error) return error;
    if (error && typeof error === "object" && !Array.isArray(error)) {
      const code = (error as Record<string, unknown>).code;
      if (typeof code === "string" && code) return code;
    }
    return null;
  } catch {
    return null;
  }
}

/** A message's reply count: the engine serves its SQL count as a number or a decimal string. Anything else is 0. */
function replyCountOf(value: unknown): number {
  const count = typeof value === "string" && /^[0-9]{1,15}$/.test(value) ? Number(value) : value;
  return Number.isSafeInteger(count) && (count as number) >= 0 ? count as number : 0;
}

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

// Relaycast joins the conversation onto the message. Preserve older envelope-only
// deliveries, but never choose between conflicting IDs or infer one from a channel.
function inboxConversationId(nested: unknown, envelope: unknown): string | null {
  if (nested != null && envelope != null && nested !== envelope) return null;
  const id = text(nested ?? envelope);
  return id && !/[\s\p{Cc}\p{Surrogate}]/u.test(id) ? id : null;
}

function payload(parsed: unknown): unknown {
  const wrapper = record(parsed);
  if (wrapper && "data" in wrapper) return wrapper.data;
  return parsed;
}

/** One node as GET /v1/nodes serves it, or nothing when it is malformed. */
function spawnTargetFrom(value: unknown): RelaySpawnTarget[] {
  const node = record(value);
  const id = text(node?.id);
  const name = text(node?.name);
  if (!node || !id || !name || !Array.isArray(node.capabilities) || !Number.isInteger(node.active_agents)
    || !Number.isInteger(node.max_agents) || (node.max_agents as number) < 0 || (node.active_agents as number) < 0) return [];
  // An absent count means no reservations; a malformed one means capacity is unknown.
  const reserved = node.reserved_agents ?? 0;
  const reservedValid = Number.isInteger(reserved) && (reserved as number) >= 0;
  const capabilities = [...new Set((node.capabilities as unknown[])
    .map(item => typeof item === "string" ? item : text(record(item)?.name))
    .filter((item): item is string => typeof item === "string" && isRelayHarnessCapability(item)))];
  return [{
    id, name, live: node.live === true, handlersLive: node.handlers_live === true, capabilities,
    activeAgents: node.active_agents as number, reservedAgents: reservedValid ? reserved as number : 0,
    maxAgents: node.max_agents as number,
    stale: node.live !== true || node.active_agents_stale === true || !reservedValid,
    raw: node,
    ...modelDeclarations(node.capabilities),
    ...(node.capabilities.some(item => (typeof item === "string" ? item : text(record(item)?.name)) === RELAY_SPAWN_MODEL_OPTIONS_CAPABILITY)
      ? { modelOptionsSupported: true } : {}),
    ...(node.capabilities.some(item => (typeof item === "string" ? item : text(record(item)?.name)) === RELAY_APPROVAL_PROFILE_CAPABILITY)
      ? { approvalProfilesSupported: true } : {}),
    ...(node.capabilities.some(item => (typeof item === "string" ? item : text(record(item)?.name)) === RELAY_APPROVAL_DEFAULT_CAPABILITY)
      ? { approvalDefaultSupported: true } : {}),
  }];
}

/** Server-side Relaycast calls. Registration and revocation use the workspace key. */
export function createRelaycastClient(input: {
  internalOrigin: string;
  fetchImpl?: FetchImpl;
}) {
  const fetchImpl = input.fetchImpl ?? fetch;
  const origin = input.internalOrigin.replace(/\/+$/, "");

  async function call(
    method: string,
    path: string,
    token: string,
    body?: Record<string, unknown>,
    idempotencyKey?: string,
    allowNotFound = false,
    signal?: AbortSignal,
    redirect?: RequestRedirect,
  ): Promise<unknown> {
    let response: Response;
    try {
      response = await fetchImpl(`${origin}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(body ? { "content-type": "application/json" } : {}),
          ...(idempotencyKey ? { "idempotency-key": idempotencyKey } : {}),
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
        ...(signal ? { signal } : {}),
        ...(redirect ? { redirect } : {}),
      });
    } catch {
      throw new RelaycastCallError(0, "", true);
    }
    const retryAfter = response.headers.get("retry-after");
    const seconds = retryAfter && /^\d+$/.test(retryAfter) ? Number(retryAfter) : undefined;
    const retryAfterSeconds = seconds !== undefined && Number.isSafeInteger(seconds) ? seconds : undefined;
    let raw: string;
    try {
      raw = await response.text();
    } catch {
      // A body lost after the status (an abort mid-read) leaves the outcome unknown under the same rule as below.
      throw new RelaycastCallError(response.status, "", response.ok || response.status >= 500, retryAfterSeconds);
    }
    if (allowNotFound && response.status === 404) return null;
    if (!response.ok) {
      const unknown = response.status === 0 || response.status >= 500;
      throw new RelaycastCallError(response.status, raw, unknown, retryAfterSeconds);
    }
    if (!raw) return null;
    try {
      return payload(JSON.parse(raw) as unknown);
    } catch {
      throw new RelaycastCallError(response.status, "", true);
    }
  }

  /** Labels a failure with the operation that raised it; the error is otherwise unchanged. */
  async function labeled<T>(operation: string, work: () => Promise<T>): Promise<T> {
    try {
      return await work();
    } catch (error) {
      if (error instanceof RelaycastCallError && error.operation === null) error.operation = operation;
      throw error;
    }
  }

  function rosterFrom(value: unknown): RosterAgent | null {
    const agent = record(value);
    const id = text(agent?.id);
    const name = text(agent?.name);
    if (!agent || !id || !name) return null;
    return {
      id,
      name,
      metadata: record(agent.metadata) ?? {},
      address: text(agent.address),
      kind: text(agent.type) ?? "agent",
      persona: text(agent.persona),
      status: text(agent.status),
      lastSeen: text(agent.last_seen),
    };
  }

  /** Bounded name lookup behind findAgentsByNames and findAgentByName. */
  async function agentsByNames(workspaceKey: string, names: string[], options: { signal?: AbortSignal } = {}): Promise<RosterAgent[]> {
    const wanted = [...new Set(names.map(name => name.trim()).filter(Boolean))];
    const found: RosterAgent[] = [];
    for (let start = 0; start < wanted.length; start += AGENT_NAME_LOOKUP_MAX) {
      const chunk = wanted.slice(start, start + AGENT_NAME_LOOKUP_MAX);
      const query = new URLSearchParams();
      for (const name of chunk) query.append("names", name);
      const data = await labeled("find_agents", () => call("GET", `/v1/agents?${query}`, workspaceKey, undefined, undefined, false, options.signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      const requested = new Set(chunk);
      for (const item of data) {
        const agent = rosterFrom(item);
        // An engine without the `names` filter returns its roster; exact-name
        // filtering keeps the result bounded and correct.
        if (agent && requested.has(agent.name)) found.push(agent);
      }
    }
    return found;
  }

  function agentFrom(value: unknown): RemoteAgent {
    const data = record(value);
    const id = text(data?.id);
    const name = text(data?.name);
    if (!data || !id || !name) throw new RelaycastCallError(502, "", true);
    return { id, name, metadata: record(data.metadata) ?? {} };
  }

  function invocationFrom(value: unknown, write: boolean): RelaySpawnInvocation {
    const data = record(value);
    const output = record(data?.output);
    const id = text(data?.invocation_id) ?? text(data?.id);
    const status = text(data?.status);
    if (!id || !status || !INVOCATION_STATUSES.has(status)) throw new RelaycastCallError(502, "", write);
    const error = text(data?.error);
    const details = record(data?.error_details);
    const warning = output?.warning;
    return {
      id, status, callerId: text(data?.caller_id),
      requesterAgentId: text(data?.requester_agent_id), requesterName: text(data?.requester_name),
      nodeId: text(data?.dispatched_node_id) ?? text(data?.handler_node_id),
      name: text(output?.name), spawned: output?.spawned === true, ready: output?.ready === true,
      taskUnconfirmed: warning === "spawn_task_unconfirmed" || record(warning)?.code === "spawn_task_unconfirmed",
      ...(spawnApplied(output) ? { applied: spawnApplied(output) } : {}),
      // Free text can echo tokens: keep only a code-shaped prefix.
      errorCode: error ? (/^([a-z_]{1,64})(?::|$)/.exec(error)?.[1] ?? "spawn_failed") : null,
      errorDetailsCode: text(details?.code),
      orchestrator: spawnOrchestratorFrom(output?.owner),
      taskId: spawnTaskIdFrom(output?.task_id),
    };
  }

  function leadersFrom(value: unknown): WorkspaceLeaders {
    const data = record(value);
    // Not a document at all is a broken answer; missing lists are just unset.
    if (!data) throw new RelaycastCallError(200, "", true);
    const rawLeaders: unknown = data.leaders;
    const rawPatterns: unknown = data.patterns;
    const leaders = Array.isArray(rawLeaders) ? rawLeaders.flatMap((item: unknown) => {
      const leader = record(item);
      const name = text(leader?.name);
      const agentId = text(leader?.agent_id);
      return name && agentId ? [{ name, agentId }] : [];
    }) : [];
    const patterns = Array.isArray(rawPatterns)
      ? rawPatterns.filter((item: unknown): item is string => typeof item === "string" && item.length > 0)
      : [];
    return { leaders, patterns };
  }

  return {
    async registerHuman(workspaceKey: string, name: string, owner: PersonOwner): Promise<RegisteredHuman> {
      const data = record(await call("POST", "/v1/agents", workspaceKey, {
        name,
        type: PERSON_AGENT_KIND,
        auto_join_general: false,
        ...(owner.displayName ? { persona: owner.displayName } : {}),
        metadata: personMetadata(owner),
      }));
      const id = text(data?.id);
      const registeredName = text(data?.name) ?? name;
      const token = text(data?.token);
      if (!id || !token) throw new RelaycastCallError(502, "", true);
      return { id, name: registeredName, token };
    },

    async getAgent(workspaceKey: string, name: string, signal?: AbortSignal): Promise<RemoteAgent | null> {
      const data = await call("GET", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey, undefined, undefined, true, signal);
      return data === null ? null : agentFrom(data);
    },

    async takeOver(workspaceKey: string, name: string, expectedAgentId: string, actor: string): Promise<string> {
      const data = record(await call("POST", `/v1/agents/${encodeURIComponent(name)}/takeover`, workspaceKey, {
        expected_agent_id: expectedAgentId,
        actor,
        reason: "Recover the person's own messaging identity",
        session_ref: `selfhost-messaging:${actor}`,
        node_id: "selfhost-control",
      }));
      const token = text(data?.token);
      if (!token || text(data?.agent_id) !== expectedAgentId) throw new RelaycastCallError(502, "", true);
      return token;
    },

    async revokeHuman(workspaceKey: string, name: string, expectedAgentId: string, actor: string): Promise<void> {
      await call("POST", `/v1/agents/${encodeURIComponent(name)}/revoke-token`, workspaceKey, {
        expected_agent_id: expectedAgentId,
        actor,
        reason: "Organization membership was removed",
        session_ref: `selfhost-revoke:${actor}`,
        node_id: "selfhost-control",
      }, undefined, true);
      await call("DELETE", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey, undefined, undefined, true);
    },

    /**
     * Mints a device-scoped token for a person agent with the workspace key.
     * The token acts as the agent, and Relaycast stamps what it sends with
     * the device. `ttlSeconds` is always sent: an omitted TTL means a token
     * that never expires. The answer must name the agent and the device id and
     * kind that were asked for. Relaycast cleans the device name, so the
     * returned device carries the name from the answer when it has one.
     */
    async issueDeviceToken(
      workspaceKey: string,
      name: string,
      input: { expectedAgentId: string; device: DeviceTokenDevice; ttlSeconds: number },
      signal?: AbortSignal,
    ): Promise<IssuedDeviceToken> {
      const data = record(await labeled("issue_device_token", () => call(
        "POST",
        `/v1/agents/${encodeURIComponent(name)}/device-tokens`,
        workspaceKey,
        {
          agent_id: input.expectedAgentId,
          device: { id: input.device.id, name: input.device.name, kind: input.device.kind },
          ttl_seconds: input.ttlSeconds,
        },
        undefined,
        false,
        signal,
      )));
      const token = text(data?.token);
      const agentId = text(data?.agent_id);
      const answered = record(data?.device);
      if (!token || agentId !== input.expectedAgentId
        || text(answered?.id) !== input.device.id || text(answered?.kind) !== input.device.kind) {
        throw new RelaycastCallError(502, "", false);
      }
      const device: DeviceTokenDevice = { ...input.device, name: text(answered?.name) ?? input.device.name };
      return { token, agentId, device, expiresAt: text(data?.expires_at) };
    },

    /**
     * Revokes one device's token of an agent; a device with no token (404) is
     * already done. `signal` aborts the request (a caller's deadline).
     */
    async revokeDeviceToken(workspaceKey: string, name: string, deviceId: string, signal?: AbortSignal): Promise<void> {
      await labeled("revoke_device_token", () => call(
        "DELETE",
        `/v1/agents/${encodeURIComponent(name)}/device-tokens/${encodeURIComponent(deviceId)}`,
        workspaceKey,
        undefined,
        undefined,
        true,
        signal,
      ));
    },

    async sendDirectMessage(input: {
      recipientId?: string; token: string;
      to: string;
      /**
       * An exact machine address. When set it is sent instead of `to`:
       * Relaycast's POST /v1/dm takes exactly one of `to` (agent name) or
       * `address` (agent@machine) and refuses a body with both (400).
       */
      address?: string;
      text: string;
      idempotencyKey: string;
      /** A delegate's owner_approval, sent beside the text exactly as given; Relaycast validates it. */
      ownerApproval?: Record<string, unknown>;
    }): Promise<{ conversationId: string; message: DirectMessage; delivery?: SentDmDelivery | null }> {
      const data = record(await labeled("send_dm", () => call(
        "POST",
        "/v1/dm",
        input.token,
        // Presence selects the exact-address contract, including invalid/empty addresses.
        {
          ...(input.address !== undefined ? { address: input.address } : { to: input.to }),
          text: input.text,
          ...(input.ownerApproval ? { owner_approval: input.ownerApproval } : {}),
        },
        input.idempotencyKey,
      )));
      const message = record(data?.message);
      const conversationId = text(data?.conversation_id);
      const messageId = text(message?.id) ?? text(data?.id);
      const sender = text(message?.agent_name) ?? text(message?.sender);
      if (!conversationId || !messageId) throw new RelaycastCallError(200, "", true);
      return {
        ...(input.recipientId ? { delivery: parseSentDmDelivery(data?.delivery, messageId, input.recipientId) ?? null } : {}),
        conversationId,
        message: {
          id: messageId,
          sender: sender ?? "",
          text: text(message?.text) ?? input.text,
          createdAt: text(message?.created_at) ?? text(data?.created_at),
        },
      };
    },

    async listConversations(token: string, exactPair?: readonly [{id:string; name:string}, {id:string; name:string}],
      signal?: AbortSignal): Promise<Conversation[]> {
      const data = await labeled("list_conversations", () => call("GET", "/v1/dm/conversations", token, undefined, undefined, false, signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      return data.flatMap((item) => {
        const conversation = record(item);
        const id = text(conversation?.id);
        const type = text(conversation?.type) ?? text(conversation?.dm_type);
        if (!conversation || !id || (type && type !== "1:1")) return [];
        // Automated replies require the original, immutable 1:1 participants.
        // Never infer those from names or a filtered view of a group.
        if (exactPair) {
          const pair = conversation.participants;
          if (type !== "1:1" || !Array.isArray(pair) || pair.length !== 2 ||
              !exactPair.every(agent => pair.some(p => record(p)?.agent_id === agent.id &&
                record(p)?.agent_name === agent.name))) return [];
        }
        const participants = (Array.isArray(conversation.participants) ? conversation.participants : [])
          .map((participant) => text(record(participant)?.agent_name) ?? text(participant))
          .filter((name): name is string => Boolean(name));
        return [{ id, participants }];
      });
    },

    async listMessages(
      token: string,
      conversationId: string,
      options: { limit?: number; before?: string; signal?: AbortSignal } = {},
    ): Promise<{ messages: DirectMessage[]; hasEarlier: boolean }> {
      const limit = options.limit ?? 50;
      const query = new URLSearchParams({ limit: String(limit) });
      if (options.before) query.set("before", options.before);
      const data = await labeled("list_messages", () => call("GET", `/v1/dm/${encodeURIComponent(conversationId)}/messages?${query}`, token, undefined, undefined, false, options.signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      const messages = data.flatMap((item) => {
        const message = record(item);
        const id = text(message?.id);
        const sender = text(message?.agent_name);
        if (!message || !id || !sender) return [];
        return [{
          id,
          sender,
          text: typeof message.text === "string" ? message.text : "",
          createdAt: text(message.created_at),
        }];
      });
      messages.sort((left, right) => (left.createdAt ?? "").localeCompare(right.createdAt ?? "") || left.id.localeCompare(right.id));
      return { messages, hasEarlier: data.length >= limit };
    },

    async listDeliveries(token: string): Promise<Array<{ id: string; sender: string | null }>> {
      const data = await call("GET", "/v1/deliveries?limit=100", token);
      if (!Array.isArray(data)) return [];
      return data.flatMap((item) => {
        const delivery = record(item);
        const id = text(delivery?.id);
        const message = record(delivery?.message);
        return id ? [{ id, sender: text(message?.agent_name) }] : [];
      });
    },

    /** Idempotent for the owner (Relaycast engine/delivery.ts ackDelivery changed:false at ac38905); 404 = absent or not owned. */
    async acknowledgeDelivery(token: string, deliveryId: string, signal?: AbortSignal): Promise<void> {
      await labeled("ack_delivery", () =>
        call("POST", `/v1/deliveries/${encodeURIComponent(deliveryId)}/ack`, token, {}, undefined, false, signal));
    },

    /** Workspace roster with the default metadata (ownership and declared sessions). */
    async listAgents(
      workspaceKey: string,
      status: "active" | "all",
      options: { includeStale?: boolean; signal?: AbortSignal } = {},
    ): Promise<RosterAgent[]> {
      const query = new URLSearchParams({ status, ...(options.includeStale ? { include_stale: "1" } : {}) });
      const data = await labeled("list_agents", () =>
        call("GET", `/v1/agents?${query}`, workspaceKey, undefined, undefined, false, options.signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      return data.flatMap((item) => {
        const agent = rosterFrom(item);
        return agent ? [agent] : [];
      });
    },

    /**
     * Roster rows for the given agent names only, via the engine's bounded
     * `GET /v1/agents?names=` lookup (one repeated `names` param per name, at
     * most AGENT_NAME_LOOKUP_MAX per call). The engine answers with matching
     * rows whatever their status or age, excluding released agents. An engine
     * without the `names` filter returns its roster instead; exact-name
     * filtering keeps the result bounded and correct there too. Errors are not
     * retried with a full-roster read.
     */
    async findAgentsByNames(workspaceKey: string, names: string[], options: { signal?: AbortSignal } = {}): Promise<RosterAgent[]> {
      return agentsByNames(workspaceKey, names, options);
    },

    /**
     * One agent by exact name through the bounded `names` lookup, or null.
     * Several rows with that name is a broken answer and fails closed.
     */
    async findAgentByName(workspaceKey: string, name: string): Promise<RosterAgent | null> {
      const wanted = name.trim();
      if (!wanted) return null;
      const rows = (await agentsByNames(workspaceKey, [wanted])).filter(agent => agent.name === wanted);
      if (rows.length > 1) throw new RelaycastCallError(502, "", true);
      return rows[0] ?? null;
    },

    /** One agent by name with roster fields (address, status), or null. */
    async getRosterAgent(workspaceKey: string, name: string): Promise<(RosterAgent & { principalId?: string }) | null> {
      const data = await labeled("get_agent", () =>
        call("GET", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey, undefined, undefined, true));
      if (data === null) return null;
      const agent = rosterFrom(data);
      if (!agent) throw new RelaycastCallError(502, "", true);
      const principal = record(data)?.principal_id;
      return typeof principal === "string" ? { ...agent, principalId: principal } : agent;
    },

    /**
     * Sets top-level metadata keys on one agent. Relaycast's
     * `PATCH /v1/agents/:name` merges `metadata` into the stored metadata
     * (`{ ...existing, ...body.metadata }`), so keys not sent are preserved;
     * a key sent replaces that key's value. With `expectedAgentId`, Relaycast
     * 409s if the name now belongs to another agent. Returns the updated record.
     */
    async mergeAgentMetadata(workspaceKey: string, name: string, metadata: Record<string, unknown>, expectedAgentId?: string): Promise<RosterAgent> {
      const data = await labeled("update_agent", () =>
        call("PATCH", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey,
          expectedAgentId ? { metadata, expected_agent_id: expectedAgentId } : { metadata }));
      const agent = rosterFrom(data);
      if (!agent) throw new RelaycastCallError(502, "", true);
      return agent;
    },

    /**
     * A hosted MCP participant (`type: agent`), ported from Cloud's
     * registerHosted. Self-host recovers an orphaned registration with
     * takeover instead of Cloud's recovery proof, so none is sent.
     */
    async registerHosted(workspaceKey: string, name: string, metadata: Record<string, unknown>): Promise<RegisteredAgent> {
      const data = record(await labeled("register_hosted", () => call("POST", "/v1/agents", workspaceKey, {
        name, type: "agent", auto_join_general: false, direct_machine_prefix: "cloud", metadata,
      })));
      const id = text(data?.id);
      const registered = text(data?.name);
      const token = text(data?.token);
      if (!id || registered !== name || !token) throw new RelaycastCallError(502, "", true);
      return { id, name, token };
    },

    /** A server-operated `agent` identity (not a person), e.g. the Agent Relay Support sender. */
    async registerSystemAgent(workspaceKey: string, input: { name: string; persona: string; metadata: Record<string, unknown> }): Promise<RegisteredAgent> {
      const data = record(await labeled("register_system", () => call("POST", "/v1/agents", workspaceKey, {
        name: input.name, type: "agent", auto_join_general: false, persona: input.persona, metadata: input.metadata,
      })));
      const id = text(data?.id);
      const registered = text(data?.name);
      const token = text(data?.token);
      if (!id || registered !== input.name || !token) throw new RelaycastCallError(502, "", true);
      return { id, name: input.name, token };
    },

    /** Re-issues the token of an orphaned hosted participant this owner registered. */
    async recoverHosted(workspaceKey: string, name: string, expectedAgentId: string, actor: string): Promise<RegisteredAgent> {
      const data = record(await labeled("recover_hosted", () =>
        call("POST", `/v1/agents/${encodeURIComponent(name)}/takeover`, workspaceKey, {
          expected_agent_id: expectedAgentId,
          actor,
          reason: "Recover incomplete hosted MCP join",
          session_ref: `selfhost-hosted-mcp:${actor}`,
          node_id: "selfhost-control",
        })));
      const token = text(data?.token);
      if (!token || text(data?.agent_id) !== expectedAgentId) throw new RelaycastCallError(502, "", true);
      return { id: expectedAgentId, name, token };
    },

    /** Deletes exactly this agent id (never a successor that took the name). */
    async releaseHosted(workspaceKey: string, name: string, expectedAgentId: string): Promise<void> {
      for (const delayMs of [0, 25, 75, 150]) {
        if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
        const data = record(await labeled("release_hosted", () => call("POST", "/v1/agents/release-exact", workspaceKey, {
          name, expected_agent_id: expectedAgentId, delete_agent: true, reason: "Hosted MCP participant left",
        }, `hosted-mcp-leave:${expectedAgentId}`)));
        if (data?.status === "completed") return;
      }
      const pending = new RelaycastCallError(502, "", true);
      pending.operation = "release_hosted";
      throw pending;
    },

    /**
     * A workspace outbound event subscription signed with Standard Webhooks
     * (ported from Cloud's createSubscription). Relaycast POSTs matching events
     * to `url`; the `whsec_` secret is sent upstream and never echoed in errors.
     */
    async createSubscription(workspaceKey: string, input: {
      events: string[];
      url: string;
      secret: string;
      /** recipients: message events with one of these recipient agent names or ids. */
      filter?: { mentions?: string; channel?: string; recipients?: string[] };
    }): Promise<string> {
      const data = record(await labeled("create_subscription", () => call("POST", "/v1/subscriptions", workspaceKey, {
        events: input.events,
        url: input.url,
        secret: input.secret,
        signature_scheme: "standard-webhooks",
        ...(input.filter ? { filter: input.filter } : {}),
      })));
      const id = text(data?.id);
      if (!id) {
        const invalid = new RelaycastCallError(502, "", true);
        invalid.operation = "create_subscription";
        throw invalid;
      }
      return id;
    },

    /** Only the immediate subscriber is measured. Keep payloads and errors out of the admin projection. */
    async subscriptionTiming(workspaceKey: string, ids: string[], signal: AbortSignal) {
      const rows = await labeled("subscription_timing", () => call("GET",
        `/v1/subscriptions/deliveries?subscription_ids=${ids.map(encodeURIComponent).join(",")}&include_timing=true`,
        workspaceKey, undefined, undefined, false, signal));
      if (!Array.isArray(rows)) throw new RelaycastCallError(200, "", true);
      return rows.slice(0, 50).flatMap(item => {
        const row = record(item);
        const eventId = text(row?.event_id);
        const timing = record(row?.timing);
        const subscriptionId = text(row?.subscription_id);
        return eventId && subscriptionId ? [{ eventId, subscriptionId,
          ...timingFields(true, "webhook", text(timing?.started_at), text(timing?.accepted_at)) }] : [];
      });
    },

    /** Deletes an outbound subscription; an already-deleted one (404) is fine. */
    async deleteSubscription(workspaceKey: string, id: string): Promise<void> {
      await labeled("delete_subscription", () =>
        call("DELETE", `/v1/subscriptions/${encodeURIComponent(id)}`, workspaceKey, undefined, undefined, true));
    },

    /**
     * relaygate only: enrols one hosted participant with a single-use hosted
     * credential (`sh_ht_`) at POST /v1/register. The answer is not wrapped in
     * { ok, data }. agentId is relaygate's agent id; the rg_ token is valid
     * only at relaygate.
     */
    async registerAtGate(credential: string, name: string): Promise<{ agentId: string; gid: number | null; token: string; expiresAt: string | null; userId: string | null }> {
      const data = record(await labeled("gate_register", () => call("POST", "/v1/register", credential, { name })));
      const agentId = text(data?.agent_id);
      const token = text(data?.token);
      if (!agentId || !token?.startsWith("rg_")) throw new RelaycastCallError(502, "", true);
      return { agentId, gid: typeof data?.gid === "number" ? data.gid : null, token,
        expiresAt: text(data?.expires_at), userId: text(data?.user_id) };
    },

    /**
     * relaygate only: merges metadata into the token's own agent card
     * (PATCH /v1/agent; relaygate keeps its own `relaygate` stamp).
     */
    async mergeOwnAgentMetadata(token: string, metadata: Record<string, unknown>): Promise<void> {
      await labeled("gate_update_agent", () => call("PATCH", "/v1/agent", token, { metadata }));
    },

    /**
     * relaygate only: renews an unexpired rg_ token of a launched or hosted
     * agent (POST /v1/token/refresh); the presented token is revoked.
     * `signal` aborts the request (a caller's deadline or shutdown).
     */
    async refreshGateToken(token: string, signal?: AbortSignal): Promise<string> {
      const data = record(await labeled("gate_refresh", () => call("POST", "/v1/token/refresh", token, {}, undefined, false, signal)));
      const renewed = text(data?.token);
      if (!renewed?.startsWith("rg_")) throw new RelaycastCallError(502, "", true);
      return renewed;
    },

    /**
     * relaygate only: deletes the token's own agent upstream (DELETE
     * /v1/agent). relaygate revokes its tokens; the name stays reserved for
     * its owner. An agent already gone upstream (404) is fine.
     */
    async releaseOwnAgent(token: string): Promise<void> {
      await labeled("gate_release_agent", () => call("DELETE", "/v1/agent", token, undefined, undefined, true));
    },

    /**
     * relaygate only (a client bound to relaygate's origin): the agent an rg_
     * token controls, from GET /v1/whoami. The body is not wrapped in
     * { ok, data }. userId is the Control user that enrolled the agent when
     * relaygate reports one, otherwise null.
     */
    async whoami(token: string, signal?: AbortSignal): Promise<{ agentId: string; name: string; userId: string | null }> {
      const data = record(await labeled("whoami", () => call("GET", "/v1/whoami", token, undefined, undefined, false, signal)));
      const agentId = text(data?.agent_id);
      const name = text(data?.name);
      if (!agentId || !name) throw new RelaycastCallError(502, "", true);
      return { agentId, name, userId: text(data?.user_id) };
    },

    /** The agent a token controls, with its channel memberships. */
    async authenticatedAgent(token: string, signal?: AbortSignal): Promise<RosterAgent & { channels: Array<{ id: string; name: string }>; workspaceId: string | null }> {
      const data = await labeled("authenticated_agent", () => call("GET", "/v1/agent", token, undefined, undefined, false, signal));
      const agent = rosterFrom(data);
      if (!agent) throw new RelaycastCallError(502, "", true);
      const channels = (Array.isArray(record(data)?.channels) ? record(data)!.channels as unknown[] : []).flatMap((item) => {
        const channel = record(item);
        const id = text(channel?.id);
        const name = text(channel?.name);
        return id && name ? [{ id, name }] : [];
      });
      return { ...agent, channels, workspaceId: text(record(data)?.workspace_id) };
    },

    /**
     * Relaycast #543 GET /v1/deliveries/by-message/:id: proof that this exact
     * message is still pending for the agent token, with the server-derived
     * sender id and, where the engine stores one, the immutable
     * `owner_approval` (relay docs/design/owner-trusted-delegates.md §16.2).
     * Unknown, foreign, acknowledged and expired ids all answer null.
     */
    async pendingDeliveryForMessage(token: string, messageId: string): Promise<{
      message_id: string; sender_agent_id: string | null; workspace_id: string; channel_id: string;
      owner_approval: unknown; created_at: string | null;
    } | null> {
      const data = await labeled("delivery_by_message", () =>
        call("GET", `/v1/deliveries/by-message/${encodeURIComponent(messageId)}`, token, undefined, undefined, true));
      if (data === null) return null;
      const row = record(data);
      const id = text(row?.message_id);
      const workspace = text(row?.workspace_id);
      const channel = text(row?.channel_id);
      if (!row || id !== messageId || !workspace || !channel) throw new RelaycastCallError(502, "", true);
      return {
        message_id: id, sender_agent_id: text(row.sender_agent_id), workspace_id: workspace, channel_id: channel,
        owner_approval: row.owner_approval ?? null, created_at: text(row.created_at),
      };
    },

    async heartbeat(token: string, signal?: AbortSignal): Promise<void> {
      await labeled("heartbeat", () => call("POST", "/v1/agents/heartbeat", token, {}, undefined, false, signal));
    },

    async mintDirectNodeCredential(token: string, agentId: string, signal?: AbortSignal) {
      const data = record(await labeled("claude_push_node", () => call("POST", "/v1/agent/node-token", token, {}, undefined, false, signal, "error")));
      const nodeId = text(data?.node_id), nodeName = text(data?.node_name), credential = text(data?.token);
      if (nodeId !== `node_direct_${agentId}` || !nodeName || !credential || credential.length > 4096) throw new RelaycastCallError(502, "", true);
      return { nodeId, nodeName, token: credential };
    },

    /** Internal scans peek. Only a recipient-facing read records pickup, even if timing is omitted. */
    async readHostedInbox(token: string, options: {
      signal?: AbortSignal; afterSeq?: number; wake?: WakeConversations; pickup?: boolean; includeTiming?: boolean;
    } = {}): Promise<HostedDelivery[]> {
      const { signal, afterSeq, wake, pickup, includeTiming } = options;
      const query = afterSeq === undefined ? `limit=${HOSTED_INBOX_PAGE_SIZE}` : `limit=${HOSTED_INBOX_PAGE_SIZE}&after_seq=${afterSeq}`;
      const mode = (pickup ? "" : "&peek=true") + (includeTiming === true ? "&include_timing=true" : "");
      const data = await labeled("read_inbox", () => call("GET", `/v1/deliveries?${query}${mode}`, token, undefined, undefined, false, signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      return data.flatMap((item) => {
        const delivery = record(item);
        const message = record(delivery?.message);
        const id = text(delivery?.id);
        const messageId = text(message?.id);
        if (!id || !messageId) return [];
        const seq = delivery?.seq;
        if (afterSeq !== undefined && (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq <= afterSeq)) {
          throw new RelaycastCallError(200, "", true);
        }
        const observation = record(delivery?.timing);
        const itemDelivery: HostedDelivery = {
          ...timingFields(includeTiming, "polling", null, text(observation?.accepted_at), text(observation?.fetched_at)),
          ...(afterSeq !== undefined && typeof seq === "number" ? { seq } : {}),
          delivery_id: id,
          message_id: messageId,
          sender: text(message?.agent_name),
          sender_id: text(message?.agent_id),
          text: typeof message?.text === "string" ? message.text : "",
          thread_id: text(message?.thread_id),
          conversation_id: text(delivery?.conversation_id),
          reason: text(delivery?.reason),
          channel_id: text(delivery?.channel_id) ?? text(message?.channel_id),
          created_at: text(message?.created_at),
        };
        wake?.set(itemDelivery, inboxConversationId(message?.conversation_id, delivery?.conversation_id));
        return [itemDelivery];
      });
    },

    /** Only call after verifying the parent belongs to the caller's DM. */
    async replyToMessage(input: { recipientId?: string; token: string; parentId: string; text: string; idempotencyKey: string; signal?: AbortSignal }):
      Promise<{ conversationId: string; message: DirectMessage; delivery?: SentDmDelivery | null }> {
      const data = record(await labeled("reply_dm", () => call(
        "POST", `/v1/messages/${encodeURIComponent(input.parentId)}/replies`, input.token, { text: input.text }, input.idempotencyKey, false, input.signal,
      )));
      const id = text(data?.id);
      const conversationId = text(data?.conversation_id);
      if (!id || !conversationId) throw new RelaycastCallError(200, "", true);
      return {
        ...(input.recipientId ? { delivery: parseSentDmDelivery(data?.delivery, id, input.recipientId) ?? null } : {}),
        conversationId,
        message: { id, sender: text(data?.agent_name) ?? "", text: text(data?.text) ?? input.text, createdAt: text(data?.created_at) },
      };
    },

    /** A message's author, thread and channel, read with an agent's token; null when unknown. */
    async getMessage(token: string, messageId: string, signal?: AbortSignal):
      Promise<{ id: string; agentName: string | null; agentId?: string | null; threadId: string | null; channelId: string | null } | null> {
      const data = record(await labeled("get_message", () =>
        call("GET", `/v1/messages/${encodeURIComponent(messageId)}`, token, undefined, undefined, true, signal)));
      if (!data) return null;
      if (text(data.id) !== messageId) throw new RelaycastCallError(200, "", true);
      const agentId = text(data.agent_id);
      return { id: messageId, agentName: text(data.agent_name), ...(agentId ? { agentId } : {}),
        threadId: text(data.thread_id), channelId: text(data.channel_id) };
    },

    /** Agent token only: Relaycast authorizes the immutable message sender. */
    async getMessageDeliveries(token: string, messageId: string): Promise<MessageDelivery[] | null> {
      try {
        const data = await labeled("message_deliveries", () => call("GET", `/v1/messages/${encodeURIComponent(messageId)}/deliveries`, token));
        try { return parseMessageDeliveries(data, messageId); }
        catch { throw new RelaycastCallError(200, "", true); }
      } catch (error) {
        if (error instanceof RelaycastCallError && [404, 501].includes(error.status)) return null;
        throw error;
      }
    },

    async getMessageThreadId(token: string, messageId: string): Promise<string | null> {
      const data = record(await labeled("get_message", () => call("GET", `/v1/messages/${encodeURIComponent(messageId)}`, token)));
      if (text(data?.id) !== messageId) throw new RelaycastCallError(200, "", true);
      return text(data?.thread_id);
    },

    /** Workspace channels (workspace key). */
    async listChannels(workspaceKey: string): Promise<RelayChannel[]> {
      const data = await labeled("list_channels", () => call("GET", "/v1/channels", workspaceKey));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      return data.flatMap((item) => {
        const channel = record(item);
        const id = text(channel?.id);
        const name = text(channel?.name);
        if (!channel || !id || !name) return [];
        return [{
          id, name, topic: text(channel.topic),
          memberCount: Number.isInteger(channel.member_count) ? channel.member_count as number : 0,
          archived: channel.is_archived === true,
        }];
      });
    },

    /** Creates a channel; Relaycast makes the token's agent its owner, so a member. */
    async createChannel(token: string, name: string): Promise<void> {
      const data = record(await labeled("create_channel", () => call("POST", "/v1/channels", token, { name })));
      if (text(data?.name) !== name) throw new RelaycastCallError(200, "", true);
    },

    /** Idempotent upstream: an existing member gets `already_member: true`. */
    async joinChannel(token: string, name: string): Promise<{ alreadyMember: boolean }> {
      const data = record(await labeled("join_channel", () =>
        call("POST", `/v1/channels/${encodeURIComponent(name)}/join`, token, {})));
      if (!data) throw new RelaycastCallError(200, "", true);
      return { alreadyMember: data.already_member === true };
    },

    async leaveChannel(token: string, name: string): Promise<void> {
      await labeled("leave_channel", () => call("POST", `/v1/channels/${encodeURIComponent(name)}/leave`, token, {}));
    },

    async postChannelMessage(input: { token: string; channel: string; text: string; idempotencyKey: string;
      /** A delegate's owner_approval, sent beside the text exactly as given; Relaycast validates it. */
      ownerApproval?: Record<string, unknown> }):
      Promise<{ id: string; createdAt: string | null }> {
      const data = record(await labeled("post_channel", () => call(
        "POST", `/v1/channels/${encodeURIComponent(input.channel)}/messages`, input.token,
        { text: input.text, ...(input.ownerApproval ? { owner_approval: input.ownerApproval } : {}) }, input.idempotencyKey,
      )));
      const id = text(data?.id);
      if (!id) throw new RelaycastCallError(200, "", true);
      return { id, createdAt: text(data?.created_at) };
    },

    /** Only call after verifying the parent belongs to the channel. */
    async replyInChannelThread(input: { token: string; parentId: string; text: string; idempotencyKey: string }):
      Promise<{ id: string; channelId: string; threadId: string; createdAt: string | null }> {
      const data = record(await labeled("reply_channel", () => call(
        "POST", `/v1/messages/${encodeURIComponent(input.parentId)}/replies`, input.token, { text: input.text }, input.idempotencyKey,
      )));
      const id = text(data?.id);
      const channelId = text(data?.channel_id);
      const threadId = text(data?.thread_id);
      if (!id || !channelId || !threadId) throw new RelaycastCallError(200, "", true);
      return { id, channelId, threadId, createdAt: text(data?.created_at) };
    },

    /** Top-level posts, oldest first. Read with the workspace key: callers enforce membership. */
    async listChannelMessages(workspaceKey: string, channel: string, options: { limit: number; before?: string }):
      Promise<{ messages: ChannelMessage[]; hasEarlier: boolean }> {
      const query = new URLSearchParams({ limit: String(options.limit) });
      if (options.before) query.set("before", options.before);
      const data = await labeled("read_channel", () =>
        call("GET", `/v1/channels/${encodeURIComponent(channel)}/messages?${query}`, workspaceKey));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      const messages = data.flatMap((item): ChannelMessage[] => {
        const message = record(item);
        const id = text(message?.id);
        if (!message || !id) return [];
        return [{
          id, sender: text(message.agent_name), text: typeof message.text === "string" ? message.text : "",
          threadId: text(message.thread_id),
          replyCount: replyCountOf(message.reply_count),
          createdAt: text(message.created_at),
        }];
      });
      // Snowflake ids: a shorter decimal string is an earlier message.
      messages.sort((left, right) => left.id.length - right.id.length || left.id.localeCompare(right.id));
      return { messages, hasEarlier: data.length >= options.limit };
    },

    /**
     * One thread: its parent post and the replies after `after`, oldest first.
     * Read with the workspace key (or a gated token through relaygate):
     * callers check the parent's channel and their own membership. Null when
     * the parent does not exist.
     */
    async getChannelThread(credential: string, parentId: string, options: { limit: number; after?: string }):
      Promise<{ parent: ChannelMessage & { channelId: string | null }; replies: ChannelMessage[] } | null> {
      const query = new URLSearchParams({ limit: String(options.limit) });
      if (options.after) query.set("after", options.after);
      const raw = await labeled("read_thread", () =>
        call("GET", `/v1/messages/${encodeURIComponent(parentId)}/replies?${query}`, credential, undefined, undefined, true));
      if (raw === null) return null;
      const data = record(raw);
      const parent = record(data?.parent);
      if (!parent || text(parent.id) !== parentId || !Array.isArray(data?.replies)) throw new RelaycastCallError(200, "", true);
      const row = (message: Record<string, unknown>, id: string): ChannelMessage => ({
        id, sender: text(message.agent_name), text: typeof message.text === "string" ? message.text : "",
        threadId: text(message.thread_id),
        replyCount: replyCountOf(message.reply_count),
        createdAt: text(message.created_at),
      });
      const replies = (data!.replies as unknown[]).flatMap((item): ChannelMessage[] => {
        const reply = record(item);
        const id = text(reply?.id);
        // Only this parent's replies; anything else in the body is not part of the thread.
        return reply && id && text(reply.thread_id) === parentId ? [row(reply, id)] : [];
      });
      replies.sort((left, right) => left.id.length - right.id.length || left.id.localeCompare(right.id));
      return { parent: { ...row(parent, parentId), replyCount: replyCountOf(parent.reply_count), channelId: text(parent.channel_id) }, replies };
    },

    /**
     * Live fleet nodes visible to this workspace key (one page of at most RELAY_NODE_PAGE_LIMIT). The key
     * belongs to one Relaycast workspace, so a node enrolled in another workspace or another installation is
     * never listed.
     */
    async listSpawnTargets(workspaceKey: string): Promise<RelaySpawnTarget[]> {
      const data = await labeled("list_spawn_targets", () =>
        call("GET", `/v1/nodes?status=online&limit=${RELAY_NODE_PAGE_LIMIT}`, workspaceKey));
      if (!Array.isArray(data)) throw new RelaycastCallError(502, "", true);
      return data.flatMap(spawnTargetFrom);
    },

    /**
     * Nodes of every state visible to this workspace key: one page of the paginated history read, at most
     * RELAY_NODE_HISTORY_LIMIT. `complete` is false when Relaycast reports a next page (`next_cursor`).
     * Relaycast has served `{ nodes, next_cursor }` here since @relaycast/engine 8.9.0; any other shape,
     * including the older bare array, is an invalid response, which callers treat as a failed read.
     */
    async listAllSpawnTargets(workspaceKey: string): Promise<{ targets: RelaySpawnTarget[]; complete: boolean }> {
      const data = await labeled("list_spawn_targets", () =>
        call("GET", `/v1/nodes?history=true&limit=${RELAY_NODE_HISTORY_LIMIT}`, workspaceKey));
      const page = Array.isArray(data) ? null : record(data);
      if (!page || !Array.isArray(page.nodes)) throw new RelaycastCallError(502, "", true);
      const cursor = page.next_cursor;
      if (cursor !== null && cursor !== undefined && typeof cursor !== "string") throw new RelaycastCallError(502, "", true);
      return { targets: page.nodes.flatMap(spawnTargetFrom), complete: !cursor };
    },

    /**
     * Sends one native spawn as the hosted actor (agent token); never retried. The optional
     * requester (sent beside `input`, not inside it) is the verified desktop chat behind the
     * launch: Relaycast echoes it next to the caller and the node treats its DMs as native input.
     */
    async spawnRelayAgent(token: string, input: { name: string; cli: string; task: string; target_node: string; worker_cwd?: string; model?: string; reasoning_effort?: string; approval_profile?: RelayApprovalProfile },
      idempotencyKey: string, requester?: { agentId: string; name: string }): Promise<RelaySpawnInvocation> {
      const data = await labeled("spawn_agent", () => call("POST", "/v1/actions/spawn/invoke", token,
        { input: { ...input, verify_ready: true },
          ...(requester ? { requester_agent_id: requester.agentId, requester_name: requester.name } : {}) }, idempotencyKey));
      return invocationFrom(data, true);
    },

    async getRelayInvocation(token: string, action: "spawn" | "release", id: string): Promise<RelaySpawnInvocation> {
      const data = await labeled("spawn_status", () =>
        call("GET", `/v1/actions/${action}/invocations/${encodeURIComponent(id)}`, token));
      return invocationFrom(data, false);
    },

    /** Exact release of one immutable worker identity, as the actor that launched it. */
    async releaseSpawnedAgent(token: string, name: string, expectedAgentId: string, idempotencyKey: string):
      Promise<{ id: string | null; status: string }> {
      const data = record(await labeled("release_spawned_agent", () => call("POST", "/v1/agents/release-exact", token, {
        name, expected_agent_id: expectedAgentId, delete_agent: true, reason: "Released by the owning MCP connection",
      }, idempotencyKey)));
      if (data?.status === "completed") return { id: text(data.invocation_id) ?? text(data.id), status: "completed" };
      const invocation = invocationFrom(data, true);
      return { id: invocation.id, status: invocation.status };
    },

    /** Revokes an agent's tokens with the workspace key, by immutable id. False when the name no longer has that agent. */
    async revokeAgentToken(workspaceKey: string, name: string, expectedAgentId: string, actor: string, reason: string): Promise<boolean> {
      const data = await labeled("revoke_agent_token", () =>
        call("POST", `/v1/agents/${encodeURIComponent(name)}/revoke-token`, workspaceKey, {
          expected_agent_id: expectedAgentId, actor, reason, session_ref: `selfhost-revoke:${actor}`, node_id: "selfhost-control",
        }, undefined, true));
      return data !== null;
    },

    /**
     * Releases and deletes one agent with the workspace key. True once
     * Relaycast confirms it; false while its node still has to act.
     */
    async releaseAgentAsWorkspace(workspaceKey: string, name: string, expectedAgentId: string, reason: string, idempotencyKey: string): Promise<boolean> {
      const data = await labeled("release_agent", () => call("POST", "/v1/agents/release-exact", workspaceKey, {
        name, expected_agent_id: expectedAgentId, delete_agent: true, reason,
      }, idempotencyKey, true));
      return data === null || record(data)?.status === "completed";
    },

    /** Removes an agent with the workspace key. Relaycast takes only its name: check who holds it just before. */
    async deleteAgent(workspaceKey: string, name: string): Promise<void> {
      await labeled("delete_agent", () => call("DELETE", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey, undefined, undefined, true));
    },

    /** The roster entry for a name, with its origin node (spawn readiness checks). */
    async getSpawnedAgent(workspaceKey: string, name: string): Promise<(RosterAgent & { originNodeId: string | null }) | null> {
      const data = await labeled("get_spawned_agent", () =>
        call("GET", `/v1/agents/${encodeURIComponent(name)}`, workspaceKey, undefined, undefined, true));
      if (data === null) return null;
      const agent = rosterFrom(data);
      if (!agent) throw new RelaycastCallError(502, "", true);
      return { ...agent, originNodeId: text(record(data)?.origin_node_id) };
    },

    /** Atomic membership of the authenticated agent only; no workspace-key fallback. */
    async changeOwnWorkspaceLeader(token: string, action: "add" | "remove", expectedAgentId: string) {
      const data = record(await labeled("workspace_leader_self", () =>
        call(action === "add" ? "POST" : "DELETE", "/v1/workspace/leaders/self", token)));
      if (data && data.agent_id !== undefined && data.agent_id !== expectedAgentId) throw new WorkspaceLeaderIdentityMismatchError();
      if (data?.agent_id !== expectedAgentId || !text(data.agent_name) || data.action !== action
        || typeof data.no_op !== "boolean" || !text(data.timestamp)) {
        const error = new RelaycastCallError(502, "", true);
        error.operation = "workspace_leader_self";
        throw error;
      }
      return { agent_id: expectedAgentId, agent_name: data.agent_name as string, action,
        no_op: data.no_op as boolean, timestamp: data.timestamp as string };
    },
    /** The workspace leaders setting (workspace key); never 404, empty lists when unset. */
    async getWorkspaceLeaders(workspaceKey: string): Promise<WorkspaceLeaders> {
      return leadersFrom(await labeled("get_workspace_leaders", () => call("GET", "/v1/workspace/leaders", workspaceKey)));
    },

    /** Replaces the workspace leaders patterns (workspace key); `[]` clears. */
    async setWorkspaceLeaders(workspaceKey: string, patterns: string[]): Promise<WorkspaceLeaders> {
      return leadersFrom(await labeled("set_workspace_leaders", () => call("PUT", "/v1/workspace/leaders", workspaceKey, { patterns })));
    },

    /** Fresh presence from expiring broker keys, independent of roster status. */
    async listPresence(workspaceKey: string, options: { signal?: AbortSignal } = {}): Promise<PresenceRow[]> {
      const data = await labeled("list_presence", () =>
        call("GET", "/v1/agents/presence", workspaceKey, undefined, undefined, false, options.signal));
      if (!Array.isArray(data)) throw new RelaycastCallError(200, "", true);
      return data.flatMap((item) => {
        const row = record(item);
        const agentId = text(row?.agent_id);
        const agentName = text(row?.agent_name);
        if (!agentId && !agentName) return [];
        return [{ agentId, agentName, status: text(row?.status) }];
      });
    },
  };
}

export type RelaycastClient = ReturnType<typeof createRelaycastClient>;
