import { CONNECT_TOOLS } from "./connect-tool-names.js";
import { CLAUDE_CHAT_IDENTITY_TOOLS } from "./claude-chat-protocol.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { workspaceLeaderSelfEnabled } from "./workspace-leader-rollout.js";
import type { ProviderStatus } from "../providers/registry.js";
import { PROVIDER_MANAGEMENT_PROFILE } from "./provider-management-profile.js";
import { GROK_EVENT_TOOLS, GROK_ROUTINE_TOOLS } from "./grok-routine.js";
import { SLASHY_INBOX_TOOLS } from "./slashy.js";
import { AGENT_RULES_TOOLS } from "./agent-rules-tools.js";
import { MCP_HISTORY_SCOPE } from "./oauth/protocol.js";
import { PERSON_APPROVALS_PER_WINDOW } from "../auth/web-session-limits.js";

/**
 * The shared-sessions MCP tool catalog, ported from Cloud's
 * `packages/web/lib/mcp/tool-catalog.ts`. Every group Cloud knows is listed,
 * in Cloud's reporting order, so describe_capabilities explains each one; the
 * self-host plan decides which groups this server registers. Registration goes
 * through `registerToolPlan`, so adding a group is one plan entry and one
 * registrar.
 */

export const MCP_FACADE = { facade: "shared-sessions", path: "/api/v1/mcp/shared-sessions", name: "Agent Relay Sessions" } as const;

const TOOL_TITLE_WORDS: Readonly<Record<string, string>> = {
  api: "API",
  capy: "Capy",
  grok: "Grok",
  slashy: "Slashy",
  mcp: "MCP",
  relay: "Relay",
  replicas: "Replicas",
  ui: "UI",
};

/**
 * Give every registered tool a human-readable title derived from its name.
 * An explicit title supplied by a registrar always wins.
 */
export function ensureToolTitles(server: McpServer): void {
  const registerTool = server.registerTool.bind(server) as (...args: unknown[]) => unknown;
  server.registerTool = ((name: string, config: unknown, ...rest: unknown[]) => {
    const words = name.split(/[._-]+/).filter(Boolean);
    const title = words.map((word, index) => TOOL_TITLE_WORDS[word]
      ?? (index === 0 ? `${word.charAt(0).toUpperCase()}${word.slice(1)}` : word)).join(" ");
    const titledConfig = config && typeof config === "object" && !Array.isArray(config)
      ? { title, ...config as Record<string, unknown> }
      : config;
    return registerTool(name, titledConfig, ...rest);
  }) as McpServer["registerTool"];
}

export const RELAY_TOOLS = ["list_relay_agents", "get_relay_agent_card", "set_relay_agent_card", "send_relay_message", "get_relay_message_status", "read_relay_conversation", "join_relay", "leave_relay",
  "relay_status", "check_relay_inbox", "list_relay_channels", "subscribe_relay_channel", "unsubscribe_relay_channel",
  "post_relay_channel", "read_relay_channel", "become_workspace_leader", "leave_workspace_leader", "request_owner_approval", "get_owner_approval_request", "redeem_owner_approval", "ask_owner_question", "get_owner_question", "cancel_owner_request", "resolve_owner_request", "file_task_escalation"] as const;
/**
 * One-tap Tier O approval requests ask the caller's own person. A workspace
 * agent identity token has none, so it is not offered them (as Cloud,
 * cloud#6704 c2ddd8ed).
 */
export const APPROVAL_REQUEST_TOOLS: readonly string[] = ["request_owner_approval", "get_owner_approval_request", "redeem_owner_approval"];
const PERSON_ONLY_RELAY_TOOLS = [...APPROVAL_REQUEST_TOOLS, "cancel_owner_request", "resolve_owner_request", "file_task_escalation"];
const AGENT_IDENTITY_RELAY_TOOLS: readonly string[] = RELAY_TOOLS.filter(tool => !PERSON_ONLY_RELAY_TOOLS.includes(tool));
/** Directory reads do not act as the managed chat, so they survive a missing synced Desktop identity. */
const RELAY_DIRECTORY_TOOLS = ["list_relay_agents", "get_relay_agent_card"] as const;
const RELAY_SPAWN_TOOLS = ["list_relay_spawn_targets", "spawn_relay_agent", "get_relay_spawn_status", "release_relay_agent", "create_relay_task", "list_relay_tasks", "update_relay_task", "spawn_relay_task_agent"] as const;
const AMP_TOOLS = ["list_amp_threads", "bind_amp_thread", "unbind_amp_thread"] as const;
const WEBHOOK_INBOX_TOOLS = ["link_webhook_inbox", "unlink_webhook_inbox"] as const;
const FACTORY_TOOLS = ["list_factory_sessions", "bind_factory_session", "unbind_factory_session"] as const;
const REPLICAS_TOOLS = ["list_replicas_environments", "spawn_replica", "get_replica_spawn", "recover_replica_spawn",
  "bind_replica", "release_replica"] as const;
const CAPY_BINDING_TOOLS = ["bind_capy_thread", "unbind_capy_thread"] as const;
const CAPY_SPAWN_TOOLS = ["list_capy_projects", "spawn_capy_thread", "get_capy_thread_spawn"] as const;
export const SHARED_SESSION_APP_TOOLS = ["open_shared_sessions", "search_shared_sessions", "get_shared_session", "get_shared_session_context"] as const;
export const SHARED_SESSION_READ_TOOLS = [...SHARED_SESSION_APP_TOOLS, "list_session_timings", "list_session_summaries", "get_session_summary"] as const;
export const SESSION_SHARE_TOOLS = ["create_share", "list_shares", "revoke_share", "open_share"] as const;
/** Read-only proxies for the read API's /v1/relayfacts routes (relayfacts.ts). */
export const RELAYFACTS_TOOLS = ["relayfacts_list", "relayfacts_get"] as const;
const SCREEN_TOOLS = ["show_ui", "show_ui_guide", "open_artifact"] as const;
// Artifact review is stateless; this server has no live canvas store.
const SELFHOST_SCREEN_TOOLS = ["open_artifact"] as const;
const EVENT_TOOLS = ["get_event", "get_recent_events", "relay_events_status", "answer_reply_question",
  "use_relay_identity", "list_relay_identities", "release_relay_identity"] as const;
const INBOX_APP_TOOLS = ["relay_inbox", "relay_inbox_tab", "relay_inbox_refresh", "relay_inbox_conversation"] as const;
const EVENTS_SETTINGS_TOOLS = ["settings.read", "settings.update"] as const;

export const OWNER_INBOX_REVIEW_TOOLS = ["list_owner_requests", "get_owner_request", "approve_owner_request", "deny_owner_request", "answer_owner_question"] as const;
export const CAPABILITY_DISCOVERY_TOOL = "describe_capabilities";
/** A Claude Code on the web session approving its own device sign-in (Cloud #6898/#6902). */
export const DEVICE_APPROVAL_TOOL = "approve_relay_device";
export const DEVICE_APPROVAL_TOOLS = [DEVICE_APPROVAL_TOOL] as const;
/**
 * Kill switch for approve_relay_device, as in Cloud: MCP_DEVICE_APPROVAL=off
 * (or false, 0, disabled) refuses every call, which then falls back to the
 * approval page; the tool stays registered and describe_capabilities reports
 * it restricted. Read on every request; on by default.
 */
export function deviceApprovalEnabled(env: Record<string, string | undefined> = process.env): boolean {
  const value = env.MCP_DEVICE_APPROVAL?.trim().toLowerCase();
  return !(value === "off" || value === "false" || value === "0" || value === "disabled");
}
/** Who may read one session, managed in relaygate (session-access.ts). */
export const SESSION_ACCESS_TOOLS = ["get_session_access", "set_session_access", "reset_session_access",
  "get_session_access_history", ...(process.env.CONTROL_TEAM_TAGGING === "true" ? ["set_session_group_audience" as const] : [])] as const;

export type ToolGroupId =
  | "shared_session_reads" | "session_shares" | "team_activity" | "relayfacts" | "relay_messaging" | "hosted_launch" | "replicas" | "amp" | "factory" | "webhook_inbox" | "capy_binding"
  | "customer_support" | "capy_launch" | "connect" | "events" | "grok_routines" | "grok_events" | "agent_rules" | "slashy_inbox" | "relay_inbox_app" | "screens" | "events_settings"
  | "session_access" | "device_approval" | "owner_inbox_review" | "capability_discovery";

type GroupDefinition = {
  title: string;
  tools: readonly string[];
  /** The shared sessions facade does not register this group. */
  relayEventsOnly?: boolean;
};

/** Every group, in the order describe_capabilities reports them (Cloud's order). */
export const TOOL_GROUPS: Readonly<Record<ToolGroupId, GroupDefinition>> = {
  shared_session_reads: { title: "Shared session search and transcripts", tools: SHARED_SESSION_READ_TOOLS },
  session_shares: { title: "One-session share links", tools: SESSION_SHARE_TOOLS },
  team_activity: { title: "Workspace team activity", tools: ["list_team_activity"] },
  relayfacts: { title: "Relayfacts topics", tools: RELAYFACTS_TOOLS },
  relay_messaging: { title: "Relay messaging and channels", tools: RELAY_TOOLS },
  customer_support: { title: "Private customer support", tools: ["ask_customer_support"] },
  hosted_launch: { title: "Agent launches", tools: RELAY_SPAWN_TOOLS },
  amp: { title: "Amp threads", tools: AMP_TOOLS },
  factory: { title: "Factory Droid sessions", tools: FACTORY_TOOLS },
  replicas: { title: "Replicas agents", tools: REPLICAS_TOOLS },
  webhook_inbox: { title: "Webhook inboxes for bound agents", tools: WEBHOOK_INBOX_TOOLS },
  capy_binding: { title: "Capy thread binding", tools: CAPY_BINDING_TOOLS },
  capy_launch: { title: "Capy thread launches", tools: CAPY_SPAWN_TOOLS },
  connect: { title: "Relay Connect rooms", tools: CONNECT_TOOLS },
  events: { title: "Agent Relay events", tools: EVENT_TOOLS, relayEventsOnly: true },
  grok_routines: { title: "Self-hosted Grok Bot webhook wake-ups", tools: GROK_ROUTINE_TOOLS },
  // SELFHOST_GROK_ROUTINES_CLOUD_COPY: the event reads Cloud's copied routine prompt calls.
  grok_events: { title: "Grok Bot routine events (Cloud copy)", tools: GROK_EVENT_TOOLS },
  agent_rules: { title: "Agent Relay operating rules", tools: AGENT_RULES_TOOLS },
  slashy_inbox: { title: "Slashy inbox reminder", tools: SLASHY_INBOX_TOOLS },
  relay_inbox_app: { title: "Relay inbox app", tools: INBOX_APP_TOOLS, relayEventsOnly: true },
  screens: { title: "Live screens and artifact review", tools: SCREEN_TOOLS },
  events_settings: { title: "Event handling settings", tools: EVENTS_SETTINGS_TOOLS, relayEventsOnly: true },
  session_access: { title: "Session access management", tools: SESSION_ACCESS_TOOLS },
  device_approval: { title: "Agent Relay device sign-in approval (Claude Code on the web)", tools: DEVICE_APPROVAL_TOOLS },
  owner_inbox_review: { title: "Private owner inbox review", tools: OWNER_INBOX_REVIEW_TOOLS },
  capability_discovery: { title: "Capability discovery", tools: [CAPABILITY_DISCOVERY_TOOL] },
};

export type ToolPlanEntry = { group: ToolGroupId; tools: readonly string[] };

function enabledRelayTools(tools: readonly string[]): readonly string[] {
  return workspaceLeaderSelfEnabled() ? tools : tools.filter(tool => tool !== "become_workspace_leader" && tool !== "leave_workspace_leader");
}

/** The self-host shared-sessions plan, in registration order. */
export function planToolGroups(options: { providerManagement?: boolean; amp?: boolean; factory?: boolean; replicas?: boolean; webhookInbox?: boolean; launch?: boolean; connect?: boolean; capyPermits?: boolean; grokRoutines?: boolean; grokEvents?: boolean; agentRules?: boolean; sessionAccess?: boolean; sessionShares?: boolean; staffReadGrant?: boolean; agentIdentity?: boolean; slashy?: boolean; claudeChat?: boolean;
  /** An OAuth connection whose request named a valid Claude Code on the web session (X-Agent-Relay-Web-Session). */
  deviceApproval?: boolean; ownerInboxReview?: boolean } = {}): ToolPlanEntry[] {
  // A staff read grant (docs/staff-read-grants.md) reaches the shared-session
  // reads and capability discovery only, whatever else the server enables.
  if (options.staffReadGrant) {
    return (["shared_session_reads", "capability_discovery"] as const).map(group => ({ group, tools: TOOL_GROUPS[group].tools }));
  }
  // A workspace agent identity token (docs/identity.md) reaches Relay
  // messaging and capability discovery only, whatever else the server enables.
  if (options.agentIdentity) {
    return [{ group: "relay_messaging", tools: enabledRelayTools(AGENT_IDENTITY_RELAY_TOOLS) }, { group: "capability_discovery", tools: TOOL_GROUPS.capability_discovery.tools }];
  }
  const groups: ToolGroupId[] = ["shared_session_reads", "team_activity", "relayfacts", "relay_messaging", "customer_support"];
  if (options.sessionShares) groups.push("session_shares");
  // Launch tools exist only when SELFHOST_FEATURES selects launch; role and
  // connection kind are checked on every call.
  if (options.launch) groups.push("hosted_launch");
  if (options.connect) groups.push("connect");
  // Amp tools exist only when SELFHOST_AMP_ENABLED is on.
  if (options.providerManagement && options.amp) groups.push("amp");
  // Factory tools exist only when SELFHOST_FACTORY_ENABLED is on.
  if (options.providerManagement && options.factory) groups.push("factory");
  // Replicas tools exist only when SELFHOST_REPLICAS_ENABLED is on.
  if (options.providerManagement && options.replicas) groups.push("replicas");
  // Webhook inbox links exist only while the events_shim feature is selected.
  if (options.webhookInbox) groups.push("webhook_inbox");
  if (options.providerManagement && options.capyPermits) groups.push("capy_binding");
  if (options.grokRoutines) groups.push("grok_routines");
  if (options.grokRoutines && options.grokEvents) groups.push("grok_events");
  if (options.agentRules) groups.push("agent_rules");
  // A Slashy OAuth connection gets its one-call inbox reminder setup.
  if (options.slashy) groups.push("slashy_inbox");
  // Session access tools exist only where the read API is relaygate and the
  // connection is a person's own session (src/sessions/access.ts).
  if (options.sessionAccess) groups.push("session_access");
  // Only an OAuth connection from a Claude Code on the web session: other
  // clients can never use it and should not see a device-approval tool.
  // Registered even while the kill switch is off, so a cached client gets the
  // handler's disabled refusal rather than an unknown-tool error.
  if (options.deviceApproval) groups.push("device_approval");
  if (options.ownerInboxReview) groups.push("owner_inbox_review");
  groups.push("screens", "capability_discovery");
  return groups.map(group => ({ group, tools: group === "relay_messaging" ? enabledRelayTools(options.claudeChat ? [...TOOL_GROUPS[group].tools, ...CLAUDE_CHAT_IDENTITY_TOOLS] : TOOL_GROUPS[group].tools)
    : group === "screens" ? SELFHOST_SCREEN_TOOLS : TOOL_GROUPS[group].tools }));
}

export type ToolPlanRegistrars = { [G in ToolGroupId]?: (entry: ToolPlanEntry) => void };

/** Registers a plan through the server's registrars; a group without one is a programming error. */
export function registerToolPlan(plan: readonly ToolPlanEntry[], registrars: ToolPlanRegistrars): void {
  for (const planned of plan) {
    const register = registrars[planned.group];
    if (!register) throw new Error(`No MCP registrar for tool group ${planned.group}`);
    register(planned);
  }
}

/** The owner/admin refusal shared by describe_capabilities and every launch tool. */
export const LAUNCH_ROLE_REFUSAL = "Only current workspace owners and admins can manage agent launches. Call describe_capabilities for details.";

export type McpAuthMode = "session" | "cli_login" | "oauth" | "staff_read_grant" | "agent_identity";

/** The only tools a staff read grant may list or call; the MCP route refuses every other call before a server is built. */
export const STAFF_READ_GRANT_TOOLS: readonly string[] = [...SHARED_SESSION_READ_TOOLS, CAPABILITY_DISCOVERY_TOOL];

/**
 * The only tools a workspace agent identity token may list or call: Relay
 * messaging and capability discovery. The MCP route refuses every other call
 * before a server is built, and the server registers nothing else for it.
 */
export const AGENT_IDENTITY_TOOLS: readonly string[] = [...AGENT_IDENTITY_RELAY_TOOLS, CAPABILITY_DISCOVERY_TOOL];

const AUTH_MODE_LABELS: Readonly<Record<McpAuthMode, string>> = {
  session: "browser session",
  cli_login: "Agent Relay CLI login",
  oauth: "workspace-bound OAuth connection",
  staff_read_grant: "staff read grant (read-only, sessions-only, pinned to one workspace)",
  agent_identity: "workspace agent identity token (Relay messaging only, as one named agent)",
};

export type WorkspaceRole = "owner" | "admin" | "member" | "guest" | "none" | null;

export type CapabilityGroup = {
  id: ToolGroupId;
  title: string;
  status: "available" | "restricted" | "unavailable";
  tools: string[];
  /** Listed tools whose calls are refused while the rest of the group remains usable. */
  restricted_tools?: Array<{ name: string; reason: string }>;
  reason?: string;
  how_to_enable?: string;
  other_endpoint?: string;
  call_requirements?: string;
};

export type CapabilityReport = {
  endpoint: { facade: typeof MCP_FACADE.facade; name: string; url: string };
  connection: { auth_mode: McpAuthMode; description: string; scopes: string[] };
  workspace: {
    workspace_id: string; role: Exclude<WorkspaceRole, null> | "unknown"; can_launch: boolean | null;
    /** With launches on: the spawn memory policy mode (docs/specs/spawn-placement-memory.md). */
    spawn_memory_policy?: "off" | "observe" | "rank" | "enforce";
  };
  groups: CapabilityGroup[];
  /** The provider catalog with this build's runtime state (src/providers/registry.ts). */
  providers: ProviderStatus[];
};

/**
 * What this connection can use and, for everything else, why not. Derived
 * from the same plan the server registered. The separate ChatGPT Events
 * endpoint is listed when enabled. `can_launch` is true only when the launch feature is
 * selected and the consenting person's role read at
 * admission is owner or admin; each launch call checks again.
 */
export function describeCapabilities(input: {
  endpointUrl: string;
  authMode: McpAuthMode;
  scopes: readonly string[];
  workspaceId: string;
  role: WorkspaceRole;
  providerManagement?: boolean;
  amp?: boolean;
  factory?: boolean;
  replicas?: boolean;
  webhookInbox?: boolean;
  launch?: boolean;
  connect?: boolean;
  capyPermits?: boolean;
  customerSupport?: boolean;
  grokRoutines?: boolean;
  grokEvents?: boolean;
  chatEventsEndpoint?: string;
  agentRules?: boolean;
  /** An OAuth connection classified as Slashy (context.slashy). */
  slashy?: boolean;
  /** Verified ordinary Claude Chat OAuth connector, without native authority. */
  claudeChat?: boolean;
  /** The request named a valid Claude Code on the web session (context.webSessionId). */
  webSession?: boolean;
  /** Whether this connection was given the session access tools (see planToolGroups). */
  sessionAccess?: boolean;
  sessionShares?: boolean;
  /** The owner's explicit read-only inbox consent for this OAuth connection. */
  ownerInboxReview?: boolean;
  /** Whether a managed native call resolves to its synced Desktop identity. */
  nativeAuthorityAvailable?: boolean;
  /** Safe reason and remedy when the managed native identity cannot be used. */
  nativeAuthorityReason?: string;
  nativeAuthorityHowToEnable?: string;
  providers: ProviderStatus[];
}): CapabilityReport {
  const launchRole = input.role === "owner" || input.role === "admin";
  const canLaunch = Boolean(input.launch) && launchRole;
  const planned = new Map(planToolGroups({ providerManagement: input.providerManagement, amp: input.amp, factory: input.factory, replicas: input.replicas, webhookInbox: input.webhookInbox, launch: input.launch, connect: input.connect,
    capyPermits: input.capyPermits && input.authMode === "oauth", grokRoutines: input.grokRoutines, grokEvents: input.grokEvents, agentRules: input.agentRules, sessionAccess: input.sessionAccess, sessionShares: input.sessionShares,
    staffReadGrant: input.authMode === "staff_read_grant", agentIdentity: input.authMode === "agent_identity",
    slashy: input.slashy && input.authMode === "oauth", claudeChat: input.claudeChat && input.authMode === "oauth",
    deviceApproval: input.authMode === "oauth" && Boolean(input.webSession),
    ownerInboxReview: input.authMode === "oauth" && input.ownerInboxReview })
    .map(item => [item.group, item]));
  const groups = (Object.keys(TOOL_GROUPS) as ToolGroupId[]).map((id): CapabilityGroup => {
    const definition = TOOL_GROUPS[id];
    const base = { id, title: definition.title };
    const item = planned.get(id);
    if (input.authMode === "staff_read_grant") {
      if (item) return { ...base, status: "available", tools: [...item.tools] };
      return { ...base, status: "unavailable", tools: [...definition.tools],
        reason: "This connection is a staff read grant: read-only access to one workspace's shared sessions and capability discovery, nothing else.",
        how_to_enable: "Use your own Agent Relay sign-in as a member of a workspace for these tools." };
    }
    if (input.authMode === "agent_identity") {
      if (item) return { ...base, status: "available", tools: [...item.tools], ...(id === "relay_messaging"
        ? { call_requirements: "Acts only as this token's named agent. join_relay takes no desktop_address and no other name; `as` may name only this agent." } : {}) };
      return { ...base, status: "unavailable", tools: [...definition.tools],
        reason: "This connection is a workspace agent identity token: Relay messaging as one named agent and capability discovery, nothing else.",
        how_to_enable: "Use a person's Agent Relay sign-in for these tools." };
    }
    if (!input.providerManagement && ((id === "amp" && input.amp) || (id === "factory" && input.factory) ||
        (id === "replicas" && input.replicas) || (id === "capy_binding" && input.capyPermits && input.authMode === "oauth"))) {
      return { ...base, status: "unavailable", tools: [...definition.tools],
        reason: "This connection uses the standard tool list.",
        how_to_enable: `Reconnect using ${input.endpointUrl}?${PROVIDER_MANAGEMENT_PROFILE}. Workspace permissions still apply.` };
    }
    if (id === "customer_support" && !input.customerSupport) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "The customer support backend is not configured on this installation.",
      how_to_enable: "Configure SELFHOST_CUSTOMER_SUPPORT_URL and SELFHOST_CUSTOMER_SUPPORT_TOKEN for the support service." };
    // OAuth reads need the opt-in relay:history scope (never in the baseline
    // grant); with it the group is available as for a native session.
    if (item && (id === "shared_session_reads" || id === "relayfacts") && input.authMode === "oauth" && !input.scopes.includes(MCP_HISTORY_SCOPE)) {
      return { ...base, status: "restricted", tools: [...item.tools],
        reason: "This OAuth connection was not granted relay:history.",
        how_to_enable: "Reconnect and request the relay:history scope on the sessions resource; the consent page lists it as a separate line." };
    }
    if (item && id === "hosted_launch" && !launchRole) {
      return { ...base, status: "restricted", tools: [...item.tools],
        reason: LAUNCH_ROLE_REFUSAL + " Members can still create, list and update tasks.",
        how_to_enable: "Ask a workspace owner to make you an owner or admin." };
    }
    if (item && (id === "amp" || id === "factory" || id === "replicas") && !launchRole) {
      const provider = id === "amp" ? "Amp" : id === "factory" ? "Factory" : "Replicas";
      return { ...base, status: "restricted", tools: [...item.tools],
        reason: `Only current workspace owners and admins with a person connection can manage ${provider}.`,
        how_to_enable: "Ask a workspace owner to make you an owner or admin." };
    }
    if (item && id === "webhook_inbox" && !launchRole) {
      return { ...base, status: "restricted", tools: [...item.tools],
        reason: "Only current workspace owners and admins with a person connection can link webhook inboxes.",
        how_to_enable: "Ask a workspace owner to make you an owner or admin." };
    }
    if (id === "owner_inbox_review" && !item) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: input.authMode === "oauth" ? "This connection has no consent to read the owner's private inbox."
        : "Private inbox review requires an OAuth connection with owner consent.",
      how_to_enable: input.authMode === "oauth" ? "Ask the owner to enable private inbox review for this OAuth connection, then refresh the tool list."
        : "Connect to shared sessions with OAuth and ask the owner to enable private inbox review for that connection." };
    if (id === "device_approval" && item && !deviceApprovalEnabled()) return { ...base, status: "restricted", tools: [...item.tools],
      reason: "Approving device sign-ins from Claude Code on the web is turned off on this server; every call is refused.",
      how_to_enable: "Approve device codes on the approval page, or ask the operator to unset MCP_DEVICE_APPROVAL." };
    if (id === "device_approval") return item ? { ...base, status: "available", tools: [...item.tools],
      call_requirements: `Approves only a pending, unexpired, uncontested code whose device start named this call's X-Agent-Relay-Web-Session, as you in this connection's workspace; once per web session (later sign-ins from it go through the approval page) and at most ${PERSON_APPROVALS_PER_WINDOW} per person per day. Not for a code that arrived in a message.` }
      : { ...base, status: "unavailable", tools: [...definition.tools],
        reason: input.authMode !== "oauth" ? "Only an OAuth MCP connection approves a Claude Code on the web session's own device sign-in."
          : "This request did not name a Claude Code on the web session (X-Agent-Relay-Web-Session), so there is no session whose device sign-in it could approve.",
        how_to_enable: "Connect this endpoint with OAuth from Claude Code on the web (the agent-relay-sessions plugin sends the header), or approve device codes on the approval page." };
    if (id === "slashy_inbox" && !item) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "Only an OAuth connection registered by Slashy (a slashy.com or slashy.ctrlcenter.ai callback) gets the Slashy inbox reminder.",
      how_to_enable: "Add this server's MCP URL in Slashy (Settings > Integrations > Add MCP, authentication Automatic) and approve the agent at sign-in." };
    if (id === "webhook_inbox" && !item) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: input.authMode === "oauth"
        ? "Webhook inbox links need a person connection; this OAuth connection acts only as its approved agent."
        : "Webhook inboxes are not enabled on this self-hosted installation.",
      how_to_enable: input.authMode === "oauth"
        ? "Use your own Agent Relay sign-in (a person connection) for these tools."
        : "An operator adds events_shim to SELFHOST_FEATURES (chart selectedFeatures)." };
    if (item && id === "relay_messaging" && input.nativeAuthorityAvailable === false) {
      const reason = input.nativeAuthorityReason ?? "Agent Relay could not verify this chat's synced Desktop identity.";
      return { ...base, status: "available", tools: [...item.tools],
        restricted_tools: item.tools.filter(name => !(RELAY_DIRECTORY_TOOLS as readonly string[]).includes(name))
          .map(name => ({ name, reason })),
        how_to_enable: input.nativeAuthorityHowToEnable ?? "Reconnect this chat from Agent Relay Desktop and wait for its identity to sync, then retry.",
        call_requirements: "Agent directory reads remain available. Acting as this managed chat requires its synced Desktop identity." };
    }
    if (item) return { ...base, status: "available", tools: [...item.tools], ...(id === "connect"
      ? { call_requirements: "Rooms are isolated and saved by default. Hosted agents and observer links are not available in this first slice." } : {}), ...(id === "customer_support"
      ? { call_requirements: "Available to all signed-in customers. Current credentials and workspace membership are checked before sending and before returning an answer." } : {}) };
    if (id === "grok_events" && !item) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "Grok Bot routine events serve Grok Bot connections only, on a server with SELFHOST_GROK_ROUTINES_CLOUD_COPY on.",
      how_to_enable: "Ask your operator to set SELFHOST_GROK_ROUTINES_CLOUD_COPY=on, then connect from Grok Bot." };
    if (id === "grok_routines") return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "Webhook wake-ups require a Grok Bot OAuth connection on this self-hosted server.",
      how_to_enable: "Connect Grok Bot to this server's /cloud/api/v1/mcp/shared-sessions endpoint, then call connect_grok_bot_routine." };
    if (id === "relay_inbox_app") return { ...base, status: "unavailable", tools: [...definition.tools],
      ...(input.chatEventsEndpoint ? { other_endpoint: input.chatEventsEndpoint } : {}),
      reason: "The Relay inbox app is served on the separate Relay Events OAuth resource.",
      how_to_enable: input.chatEventsEndpoint
        ? "Connect from an MCP Apps host to the Events endpoint with relay:events and call relay_inbox."
        : "Ask the operator to enable SELFHOST_MCP_EVENTS, then connect with relay:events." };
    if (id === "events") return { ...base, status: "unavailable", tools: [...definition.tools],
      ...(input.chatEventsEndpoint ? { other_endpoint: input.chatEventsEndpoint } : {}),
      reason: "ChatGPT Relay Events uses a separate OAuth resource.",
      how_to_enable: input.chatEventsEndpoint
        ? "Connect from ChatGPT to the Events endpoint with relay:events."
        : "Ask the operator to enable SELFHOST_MCP_EVENTS, then connect from ChatGPT with relay:events." };
    if (id === "replicas") return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "Replicas agents are not enabled on this self-hosted installation.",
      how_to_enable: "An operator sets SELFHOST_REPLICAS_ENABLED=true and an owner or admin connects Replicas in Settings → Connections." };
    if (id === "hosted_launch") {
      return { ...base, status: "unavailable", tools: [...definition.tools],
        reason: "Agent launches are not enabled on this self-hosted installation.",
        how_to_enable: "An operator adds launch to SELFHOST_FEATURES (chart selectedFeatures)." };
    }
    if (id === "session_access") return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: input.authMode === "oauth"
        ? "Session access management needs your own Agent Relay sign-in; an OAuth connection cannot use it."
        : "Session access management needs relaygate's sessions listener as this installation's session read API, and your own exchanged Agent Relay sign-in.",
      how_to_enable: "An operator points the session read API URL at relaygate's sessions listener, makes read token mints carry the reader kind (SESSION_READ_MINT_INCLUDE_READER_KIND=true, or unset with SELFHOST_RELAYGATE_PUBLIC_URL set) and sets SESSION_READ_API_MCP_READS=true; then connect with your own Agent Relay sign-in. relaygate still decides who is a session access administrator." };
    if (id === "session_shares") return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "One-session sharing is disabled here or this connection lacks session history read permission.",
      how_to_enable: "An operator sets SESSION_SHARES_ENABLED=true and configures the owner-scoped session read API; connect with a personal history-readable sign-in or an OAuth grant with relay:history." };
    if (id === "connect" && !input.connect) return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: "Relay Connect is off on this installation.",
      how_to_enable: "An operator adds connect to SELFHOST_FEATURES (chart selectedFeatures)." };
    return { ...base, status: "unavailable", tools: [...definition.tools],
      reason: `${definition.title} are not part of the self-hosted Agent Relay edition.`,
      how_to_enable: "Use the hosted Agent Relay Cloud for these tools." };
  });
  return {
    endpoint: { facade: MCP_FACADE.facade, name: MCP_FACADE.name, url: input.endpointUrl },
    connection: { auth_mode: input.authMode, description: AUTH_MODE_LABELS[input.authMode], scopes: [...input.scopes] },
    workspace: { workspace_id: input.workspaceId, role: input.role ?? "unknown", can_launch: canLaunch },
    groups,
    providers: input.providers,
  };
}
