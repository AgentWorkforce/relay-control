# Workspace leaders

Workspace leaders are the agents a workspace treats as its coordinators: a list of agent-name patterns, and the
currently registered workspace agents whose name matches one of them. Agent hosts use the setting to identify who
may direct their work.

The setting is stored by the Relaycast engine (`/v1/workspace/leaders`). relay-control stores nothing: it proxies
both routes to the engine with the workspace's server-side Relaycast key, so organization admins can manage the
setting without holding that key. Agent hosts read it from the engine directly and cache it for about a minute,
so a change can take that long to reach every host.

## Routes

`GET /api/v1/workspaces/{workspaceId}/leaders`: any workspace member (bearer, or the session cookie under
`/cloud`). Never 404: an unset setting answers empty lists. `leaders` holds the agents whose names match a pattern,
skipping released agents, one entry per agent id, sorted by name then id.

```json
{
  "leaders": [{ "name": "reviewgrok", "agent_id": "ag_123" }, { "name": "lead", "agent_id": "ag_456" }],
  "patterns": ["*grok", "lead"]
}
```

`PUT /api/v1/workspaces/{workspaceId}/leaders`: workspace owner or admin. Replaces the patterns; `{"patterns": []}`
clears them. Answers the same document as `GET`.

```json
{ "patterns": ["*grok", "lead"] }
```

- Cookie callers must send JSON from an allowed Origin (`403 csrf_rejected` otherwise).
- Audited as `workspace_leaders.set` with the pattern count and the stored patterns.
- Not gated by `SELFHOST_OPERATOR_CONTROLS`: this is a workspace setting, not an operator control.
- Both routes share a per-user rate limit (`429 rate_limited`), since each call spends the workspace key.
- An unreachable or failing engine answers `502 workspace_leaders_unavailable`.

## Pattern rules

Checked by relay-control before the engine is called, and again by the engine (`400 invalid_request`):

- at most 64 patterns;
- each pattern is trimmed and must then be 1 to 128 characters, with no control characters;
- duplicates collapse, keeping the first occurrence's order;
- `*` (any run of characters) and `?` (one character) are the only wildcards; every other character is literal;
- a pattern matches the whole agent name, case-sensitively, so `lead` is an exact name and `Grok*` does not match
  `grokbot`.


## Self membership through MCP

The tools are dormant unless `MCP_WORKSPACE_LEADER_SELF_ENABLED=true` (exactly).
Catalogs, tool registration and the call path all use the same default-off
flag. Set it only in a separately authorized rollout after the engine self
endpoints are live. Removing it or setting `false` stops new and cached calls;
it does not revoke leadership already recorded in the engine. This PR ships
no enabled deployment setting.

`become_workspace_leader` and `leave_workspace_leader` accept `{}` and change
only the calling MCP identity's explicit immutable agent id. They need no
approval or owner/admin role. The engine's atomic agent-token
`POST /v1/workspace/leaders/self` and `DELETE /v1/workspace/leaders/self`
endpoints own the mutation and audit event; Control never replaces the list.
Each result includes `agent_id`, `agent_name`, `action`, `no_op`, and `timestamp`.
Repeated adds and absent removes succeed with `no_op: true` and are audited.
Administrator patterns and other explicit leaders are preserved. A name pattern
may still confer leadership after explicit self membership is removed.

The setting is effective immediately at the engine; hosts still refresh their
cached list on their normal schedule. This requires an engine version providing
the self endpoints before the Control code is deployed. Gate-only identities
are refused on this install because their tokens are scoped to relaygate;
Control never forwards a gate token to Relaycast or uses the workspace key in
its place. Shared Cursor cloud connections also refuse: their run identity
currently requires an `as` selector, and these tools accept no identity
arguments. A trusted per-call run binding is required to support them. An
unjoined session is told to join first; leaving never creates a new agent.
Native Codex chats act as their current verified DM sender, including after
a rename. These code PRs authorize no deployment or live membership changes.

Leadership permits relay-node native stdio input and, only on machines with
`spawn_leader_approvals` enabled by their owner, answering spawn approval
prompts. This change does not enable that machine setting. Self-service
intentionally loosens an auth or security check, with scope recorded in
`#owner-decisions` 255518314205384704 and the subsequent merge lane in
255524808954089472.

Control also emits a structured `workspace_leader.self` event for each successful
call, including no-ops. It records the authenticated human when present,
credential kind, OAuth grant/client identifiers, identity-selection path,
workspace, agent id/name, action and receipt timestamp. It logs no tokens; the
engine retains the transactional, durable mutation audit.
