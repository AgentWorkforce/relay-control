# Claude Code chat identity on Relay (self-host)

Agent Relay Desktop connects Claude Code to the hosted MCP endpoint
(`/api/v1/mcp/shared-sessions`, also `/cloud/...`) with the app's own login
and the `X-Agent-Relay-Desktop: 1` marker. Claude Code caches MCP headers per
connection and one process can change chats (`/resume`, `/clear`), so headers
cannot name the chat. Instead Desktop signs every hosted tool call. This is a
port of Cloud's `lib/mcp/claude-attestation.ts`
(`src/mcp/claude-attestation.ts`); no environment variable is involved.

## Negotiation and key registration

`GET /api/v1/workspaces/{ws}/messaging/desktop-identities?source_id=<uuid>`
advertises `capabilities.claude_session_attestation: 1`, and MCP `initialize`
advertises `capabilities.experimental["com.agentrelay/claude-session-attestation"].version: 1`.
Desktop reports Claude Code **Messaging unavailable** until it sees the flag.
Both are advertised because the endpoint verifies and enforces the proof.

After negotiation, identity sync (`PUT` on the same path) names each
registered Claude Code chat with `native_session: {kind: "claude", id: <session UUID>}`
and sends the installation's Ed25519 key as
`attestation_key: {kid, alg: "Ed25519", public_key: <base64url raw 32 bytes>}`.
`kid` must be base64url (no padding) of the first 16 bytes of SHA-256 over the
raw key; any other `kid` is refused with 400. The key is stored per owner,
workspace and source in `desktop_attestation_keys` (migration 0020, shared
with Copilot). Omitting the key preserves it. An explicit null or an empty identity snapshot removes it.

### Active aliases

When the capability response includes `claude_active_alias: 1`, Desktop can send
`claude_attestation_version: 2` with its snapshot. It includes the stable
original registration and assigns the native Claude SID only to the current
sender. Control stores the proof mode with the native row in the snapshot
transaction and echoes version 2 when a non-spawned Claude row was accepted.
Spawned workers use their separate launch proof and version 1 attestation.
A version 2 proof cannot fall back to a spawned worker.

Both direct and handed-off version 2 proofs sign the workspace, user, current
agent ID, original link address and an unpadded base64url SHA-256 digest of
the UTF-8 tool-use ID, a zero byte and the current sender token. Actor resolution
checks the signed binding against the synced credential. A verified original
address can identify the chat on join while the current sender handles its DM.
A released sender cannot act. On gate-only installs, version 2 reads each
side's rename markers through its authenticated gate token. The agent name
and `metadata.relaygate.agent_id` must match the verified gate identity. A
missing stamp on either side requires repair before sending.
A legacy version 1 proof continues to work for a legacy snapshot. Once the
native row requires version 2, an outstanding version 1 proof cannot act as it.

## The proof

Desktop's PreToolUse hook adds `_agent_relay_attestation` to the call's
arguments: a compact JWS with header
`{"alg":"EdDSA","kid":<kid>,"typ":"agent-relay-attest+jws"}` and payload
`{"v":1,"kind":"claude","sid":<lowercase chat UUID>,"src":<source_id>,"tuid":<tool use id>,"tool":<MCP tool name>,"iat":<s>,"exp":<s>}`.
Claude Code itself sends the tool-use id as `params._meta["claudecode/toolUseId"]`,
which the model cannot set.

Before any tool runs, the MCP route removes the proof from the arguments
(whether or not it verifies) and, on a desktop-managed call (the app bearer
with `X-Agent-Relay-Desktop: 1`, or a provider credential bound to `claude`),
fails closed unless all of these hold:

- header and payload have exactly these members and values;
- `kid` is the key registered for `src` under the authenticated owner and
  workspace, and the Ed25519 signature verifies;
- `tuid` equals `_meta["claudecode/toolUseId"]` and `tool` equals `params.name`;
- `exp - iat <= 60`, `now <= exp` and `iat <= now + 30 s`;
- `tuid` was not spent before. Spent ids live in `mcp_attestation_tool_uses`
  until two minutes past `exp`.

A failed proof, a batched request carrying a proof, a proof on a credential
bound to another provider, or a proof alongside other native context
(`_meta.threadId`, OpenCode metadata, `X-Agent-Relay-Native-Session-Id`) is
refused with JSON-RPC `-32602 Invalid native chat context.` A verified proof
sets the call's native chat to `{kind: "claude", id: sid}` and requires the
synced identity that resolves it to come from source `src`.

Desktop-managed calls act only as that chat's synced Desktop identity
(Relaycast re-verifies the token on every call) and cannot pick another actor
with `as`, `hosted` or `as_person`. A managed call with no verified chat (no
proof, an unsynced chat, a duplicate mapping) fails closed; it never falls
back to a hosted participant. Outside desktop management a proof is stripped
and ignored.

## Handing the proof off ahead of the call

Claude Code's auto mode refuses any call whose input a hook rewrote, so a hook
that adds `_agent_relay_attestation` (or strips `name` from a `join_relay`)
breaks every hosted call in auto mode. Identity sync therefore also advertises
`capabilities.claude_attestation_handoff: 1`, and Desktop, when it sees it,
hands the same proof over first and sends the call unchanged:

    POST /api/v1/workspaces/{ws}/messaging/desktop-identities/attestations
    {"attestation": "<compact JWS>"}

The route uses the identity sync's auth (`cli:auth`, also under `/cloud`)
and requires a session with a token family (400 `unbound` otherwise).
Cookie requests still undergo the same-origin check before the token-family
check. The body has exactly that member. The proof's
format, `kind: "claude"`, lifetime, key and signature are checked as above
(not its tool or tool use: there is no call yet, and nothing is spent), then
it is stored for the authenticated workspace and user under its `tuid`, with
the depositing session's token family, in `mcp_attestation_handoffs`
(migration 0097) until two minutes past `exp`;
expired rows are pruned on later handoffs. Answers: 204 (also for the same
proof again); 400 `invalid_attestation` for a malformed body or proof or
another kind; 403 `attestation_rejected` for an unknown key, a bad signature,
an expired proof or one issued in the future; 409 `conflict` when another
proof (or the same proof from another session family) is stored for that tool
use, or a call already spent it; otherwise the
identity sync's 401, 403 and 404. The Desktop sign-in's redirect token is
refused here and at identity sync (403 `handoff_not_exchanged` before its PKCE
exchange, 403 `forbidden` after), as at the MCP route. Neither the proof nor
key material is echoed or logged. Each handoff logs `claude attestation
handoff` with `outcome` (`stored`, `repeat`, `conflict`, `invalid`,
`rejected`, `unbound`) and a fixed `reason`, plus workspace and user ids.

On a single desktop-managed `tools/call` with no proof in its arguments, on
the app bearer with the marker or a credential bound to `claude` (never
`cursor` or `copilot`), the route takes (reads and deletes, in one statement)
the proof handed off for `_meta["claudecode/toolUseId"]` by the same session
token family as the call, and verifies it
exactly as an in-argument proof, spend included; any failure is the same
`-32602 Invalid native chat context.` With nothing handed off the call has no
verified chat, as a call without a proof always had. A store failure while
taking the proof is logged and treated the same way (the call fails closed,
never a 500); a store failure while verifying a proof, handed off or not,
still fails the request as before. Each take logs `claude attestation
handoff take` with `outcome` `hit`, `miss`, `unbound` (a call with no token
family), `error` or `verify_failed` (with a
fixed `reason`), never the proof, the tool-use id or key material. An
in-argument proof still works and is checked first.

## Async handoff

Claude Code allows the PreToolUse hook only a few seconds, so a hook that
waits for the deposit above can time out and deny the call. Identity sync
therefore also advertises `capabilities.claude_attestation_async_handoff: 1`.
A Desktop that sees both handoff flags may return from the hook at once and
deposit the proof in the background. The same route takes two more bodies;
the body is exactly one of the three shapes, and mixed or extra members are
400 `invalid_attestation`:

- `{"async_handoff": true}`, the declare: "this Desktop sign-in deposits
  proofs in the background, and a marker for every call it will not sign."
  It upserts a sentinel row in `mcp_attestation_handoffs` with tool use
  `async-handoff:<token family>` (the `:` means no Claude tool-use id can
  equal it, so no call takes it), proof `""`, the caller's token family and
  an expiry two hours out. Desktop sends it again at each identity sync. 204.
- `{"unattested": "<tool_use_id>"}`, the marker: "no proof is coming for
  this call; don't wait." The id must match `^[A-Za-z0-9_-]{1,200}$` (400
  `invalid_attestation`). It is stored with proof `""` for 180 s. It never
  replaces a stored row (a real proof stays and still verifies), and nothing
  is stored for a tool use a call already spent. Always 204. A marker is
  unsigned, so it never keeps out a proof: a proof deposited later that
  verifies replaces a stored marker, whichever sign-in of the same person
  left it (in one statement, and only while the row is still a marker).

Both also require a session with a token family. No
migration is involved: `""` satisfies the table's constraints, and the sweep
of expired rows removes sentinels and markers too. A marker or sentinel is
never echoed or logged. The handoff log line adds the outcomes `declared`,
`unattested` (reason `exists` or `spent` when nothing was stored) and
`unbound`.

At the call, a taken `""` is a marker: no verified chat, never verified or
spent, logged as take outcome `unattested`. On a miss, the call waits only
when both hold: its tool acts as the chat, that is, it is not one of
Desktop's identity-free tools (`list_relay_agents`, `get_relay_agent_card`,
`open_shared_sessions`, `search_shared_sessions`, `get_shared_session`,
`get_shared_session_context`, `list_session_timings`,
`list_session_summaries`, `get_session_summary`, `list_team_activity`,
`show_ui`, `show_ui_guide`, kept in `CLAUDE_IDENTITY_FREE_TOOLS` to mirror
relay-app's `IDENTITY_FREE_TOOLS`), which Desktop never signs or marks; and
the call's token family has an unexpired sentinel, which is read and never
taken. It then takes again after 100, 150, 250, 400, 500, 500… ms, for up to
10 s in all since the first miss; the sentinel read and every take are
bounded by the time left, so a stalled store read is abandoned at the
deadline. A proof or a marker ends the wait as above. A call that waited
re-checks its credential before it acts: a credential revoked, or a session
that no longer resolves to the same person, token family and workspace,
during the wait is refused with JSON-RPC `-32001 Unauthorized` (HTTP 401),
and nothing is dispatched. Still nothing is no verified chat, logged as `miss_after_wait`, so
actor tools fail closed as before. If the sentinel read confirms before the
deadline that the actor tool's token family has no sentinel, the call makes
one immediate atomic take for a deposit that arrived during the read and
awaits its result. A recovered handoff also triggers credential revalidation.
A take or sentinel read failure is logged as
`error` and the call proceeds with no verified chat.

What a pending handoff proves: it is bound to the Desktop sign-in that
deposited it. The row keeps the depositing session's token family, which
survives access-token refresh and which a desktop provider credential shares
with its parent sign-in; a call takes the row only when its own session is in
the same family, for the same user and workspace. Tool-use ids are not
secrets: they appear in Claude Code's transcripts and hook input. But the id
alone is useless without that Desktop sign-in's own token: another sign-in of
the same person, an MCP OAuth connector or any other credential holding the id
takes nothing, and a row without a family never matches. The proof's tool
name is still bound to `params.name`, it lives at most 60 seconds, and it is
spent once.

Because Desktop no longer strips them, a desktop-managed `join_relay` may
carry `name` when it is the verified identity's own name (trimmed, any letter
case); `description` is ignored, since the join never changes the card, and
the result then carries a `note` saying it was not applied. Any
other `name`, or a `desktop_address` that is not the identity's, is refused
with "This chat can only use its verified desktop identity."
