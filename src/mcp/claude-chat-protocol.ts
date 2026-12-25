import { CONNECT_TOOLS } from "./connect-tool-names.js";
/** Ordinary Claude Chat tool names. Import leaf constants only. */
export const CLAUDE_CHAT_IDENTITY_TOOLS = ["use_relay_identity", "list_relay_identities", "release_relay_identity"] as const;
/** Connect has its own seat authority; never replace its approved connector actor. */
export const CLAUDE_CHAT_CONNECT_TOOLS: readonly string[] = CONNECT_TOOLS;
/** Read/discovery calls must not consume permanent named-participant slots. */
export const CLAUDE_CHAT_CREATE_ACTOR_TOOLS: readonly string[] = [
  "join_relay", "use_relay_identity", "send_relay_message", "set_relay_agent_card",
  "subscribe_relay_channel", "unsubscribe_relay_channel", "post_relay_channel",
  "ask_owner_question", "cancel_owner_request", "resolve_owner_request", "file_task_escalation",
  "request_owner_approval", "redeem_owner_approval", "become_workspace_leader", "leave_workspace_leader",
  "create_relay_task", "update_relay_task", "spawn_relay_task_agent", "spawn_relay_agent", "release_relay_agent",
];
/** Choose once before any tool whose result or side effect belongs to the caller's inbox. */
export const CLAUDE_CHAT_ACTOR_TOOLS: readonly string[] = [
  "relay_status", "send_relay_message", "get_relay_message_status", "read_relay_conversation", "check_relay_inbox", "set_relay_agent_card",
  "list_relay_channels", "subscribe_relay_channel", "unsubscribe_relay_channel", "post_relay_channel", "read_relay_channel",
  "ask_owner_question", "get_owner_question", "cancel_owner_request", "resolve_owner_request", "file_task_escalation",
  "request_owner_approval", "get_owner_approval_request", "redeem_owner_approval",
  "become_workspace_leader", "leave_workspace_leader",
];
