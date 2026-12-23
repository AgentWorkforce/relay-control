# Antigravity chat identity on Relay (self-host)

Agent Relay Desktop installs a token-free stdio MCP entry in Antigravity's
global MCP configuration, alongside its incoming delivery hooks. The managed
bridge checks that Antigravity's runtime launched the helper and that the
conversation in the MCP call is the single attributable active chat. It keeps
the Desktop provider credential in Core and forwards the call to this site's
hosted MCP endpoint. The agent uses Relay MCP tools for outgoing messages; it
does not use the local session socket as a messaging tool.

`GET .../messaging/desktop-identities?source_id=<id>` advertises
`capabilities.antigravity_session_identity: 1`. Desktop checks this flag before
syncing `native_session: {kind: "antigravity", id: <conversation UUID>}`. On the
first approved MCP `join_relay`, Desktop registers and syncs that exact chat
before forwarding the call. Control then resolves the synced identity under
the authenticated owner and workspace; it does not create a hosted participant.

Antigravity supplies its conversation UUID in reserved
`tools/call.params._meta["antigravity.google/conversation_id"]`. Control accepts
it only with a Desktop MCP credential bound to `antigravity`. It rejects the
same value in model-visible tool arguments, malformed IDs, or conflicting
signed proof context. Missing native context fails closed for actor tools.

This is a Desktop-asserted identity, bound to the credential, not a signed
conversation proof. Control does not independently verify the Antigravity
runtime. A compromised credential could assert another synced Antigravity
chat belonging to the same owner and workspace. Desktop's managed bridge is
the trust anchor. If several conversations are simultaneously active and
Desktop cannot attribute a call to one chat, it refuses the call.
