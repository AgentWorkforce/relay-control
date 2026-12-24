/** Ordinary Claude Chat tool names. Keep this module free of imports. */
export const CLAUDE_CHAT_IDENTITY_TOOLS = ["use_relay_identity", "list_relay_identities", "release_relay_identity"] as const;
/** Connect has its own seat authority; never replace its approved connector actor. */
export const CLAUDE_CHAT_CONNECT_TOOLS: readonly string[] = ["create_connect", "join_connect", "connect_send", "connect_inbox", "connect_status",
  "extend_connect", "create_connect_observer", "list_connect_observers", "revoke_connect_observer", "end_connect"];
/** Choose once before any tool whose result or side effect belongs to the caller's inbox. */
export const CLAUDE_CHAT_ACTOR_TOOLS: readonly string[] = [
  "relay_status", "send_relay_message", "get_relay_message_status", "read_relay_conversation", "check_relay_inbox", "set_relay_agent_card",
  "list_relay_channels", "subscribe_relay_channel", "unsubscribe_relay_channel", "post_relay_channel", "read_relay_channel",
  "ask_owner_question", "get_owner_question", "cancel_owner_request", "resolve_owner_request", "file_task_escalation",
  "request_owner_approval", "get_owner_approval_request", "redeem_owner_approval",
  "become_workspace_leader", "leave_workspace_leader",
];
