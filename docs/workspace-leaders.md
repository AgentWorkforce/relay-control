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

Leadership permits relay-node native stdio input only when the machine has
`spawn_native_input` enabled. Answering spawn approval prompts also requires
`spawn_leader_approvals` enabled by the machine owner. Self-service enables
neither machine setting. Self-service intentionally loosens an auth or security check, with scope recorded in
`#owner-decisions` 255518314205384704 and the subsequent merge lane in
255524808954089472.

Control also emits a structured `workspace_leader.self` event on success and
failure. It records the authenticated human when present,
credential kind, OAuth grant/client identifiers, identity-selection path,
workspace, resolved agent id/name, action, time and whether a mutation was
attempted. Confirmed receipts include `no_op`; refused, uncertain and mismatch
attempts use `no_op: null`. Outcomes are `confirmed`, `refused`, `failed`
(uncertain), or `mismatch`. Mismatches are logged at error level without
retaining the echoed id. No tokens or upstream bodies are logged. The engine
retains its transactional, durable mutation audit.

Definitive 4xx refusals stop retries until resolved. Network, 5xx and invalid
receipts have uncertain outcomes and may be repeated safely. An identity
mismatch requires operator investigation before another call. Identity lookup
can validate/refresh an existing binding or presence; it does not provision a
leadership identity. Disabled tools are omitted from both registration and
capability discovery.

## Operator rollback and membership reconciliation

1. Disable the rollout flag through the authorized deployment pipeline. This
   stops MCP calls, including cached registrations; it does not remove existing
   memberships or disable the engine's direct self endpoint.
2. Read `GET /v1/workspace/leaders` through the existing authorized administrative
   connection. Compare immutable ids with workspace-scoped `workspace_leader.self`
   events and the engine's durable `workspace_leader.add`/`workspace_leader.remove`
   identity audit records using existing authorized audit access. This change adds
   no engine audit-read endpoint; if no approved reader exists, obtain one from
   the operator instead of querying production SQL by hand. Reconcile uncertain
   and mismatch attempts too. GET returns a union with admin patterns, not just
   explicit self membership.
3. Have each affected agent call `DELETE /v1/workspace/leaders/self` directly with
   its own token, empty body and no target. Do not collect or borrow agent tokens.
   Check its removal receipt/audit, re-read leaders and allow the node cache to
   refresh. Administrator patterns may still confer leadership.
4. For an uncooperative agent or lost token, stop and obtain the code owner's
   approved containment/eviction plan. This change provides no admin explicit-id
   eviction endpoint. Pattern reset preserves explicit ids, and token revocation
   does not remove them. No ad hoc SQL deletion, takeover or machine approval
   changes are authorized by this runbook.

Per-workspace opt-out and administrator eviction remain policy decisions outside
this PR. Flipping the rollout flag is not complete revocation of existing authority.

The MCP flag gates tool exposure and calls. Deploying a hosted engine with the self
endpoint activates direct agent-token self-election in every workspace,
independent of this flag; that engine rollout is the security activation event.
Control audit events always include `principal_id`, the authenticated principal.
For agent-token callers it equals `agent_identity_id`; it is not a human id.
`agent_identity_id` is null for person credentials; use `human_user_id` to
reconcile a human actor. The default container logs the event object as plain,
potentially multiline stdout/stderr. Search for `workspace_leader.self` and the
workspace id, then inspect the adjacent event fields. If your log sink parses
those fields, filter by `event` and `workspace_id` there. Retention follows that
sink, not a new durable Control audit table; verify the retained window before
reconciliation.

Every event includes `refusal_reason`, null for confirmed, failed or
post-mutation mismatch outcomes. Refused calls use `disabled`, `no_identity`,
`sender_unavailable`, `identity_changed`, `released`, `unsupported_install`,
`shared_identity`, `rate_limited`, `upstream_refusal` or `local_refusal`.
The last value covers other local guards without inferring an identity change
from the audit phase. Alert on `identity_changed`: it remains a definitive
refusal with `mutation_attempted: false`, distinct from an unknown
post-mutation `outcome: mismatch`.

The audit and retry guidance share this classification. A definitive 429 has
reason `rate_limited`; an uncertain 429 remains `failed` with a null reason.
No membership write was sent when `mutation_attempted` is false. When true,
`outcome: failed` or `outcome: mismatch` requires reconciliation with the engine
audit.

Identity-change refusals are emitted at warning level with
`refusal_reason=identity_changed`. Pre-mutation identity changes were previously
indistinguishable `refused` warnings. Alert on
`event=workspace_leader.self AND refusal_reason=identity_changed` (any occurrence
should trigger investigation), rather than relying only on log severity. Missing
pinned-agent records are identity drift, while an unjoined caller has `no_identity`. A non-null reason can accompany
`mutation_attempted=true` when the engine definitively refuses the attempted
request (for example a 4xx). These fields are operational identifiers, not
bearer credentials. A 401 without positive identity-drift evidence remains an
`upstream_refusal`; operators should include it in credential health monitoring.

For renamed Codex chats, the verified current DM sender is the acting identity;
a released pre-rename original does not veto that sender. When no sender is
synced, `sender_unavailable` takes precedence over the original's released
status and retains the original's stored actor for diagnosis. Typed drift in
the sender proof retains `identity_changed` and the stored sender actor.
Identity or ownership drift takes precedence over a replacement roster row's
released status. Ordinary conversation fallback remains unchanged.

First-lookup rate limits or outages can still lack actor fields; correlate them
by workspace and principal. Monitor `local_refusal` volume as a catch-all for
untyped setup guards. The shared refusal error subclasses the existing tool
error; only leadership consumes its reason for audit and retry classification.
