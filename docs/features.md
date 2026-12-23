# Optional features

`SELFHOST_FEATURES` selects which optional components an installation serves.
It is a comma list of `flows`, `relayfile`, `chief`, `usage`, `launch`, `usage_people`, `events_shim`, `teams`, `connect` and `assistants`, read once at startup.
Unset selects `usage` and `usage_people` (the owner-only usage pages); an explicit list, including an empty one, is exact. An unknown name stops startup. Everything
else is core and always on.

| Feature | When selected |
|---|---|
| `flows` (Relayflows) | Flows routes, worker enrolment and the worker protocol serve. Operators can also mint enrollment tokens with `agent-relay-selfhost-worker-enrollment` ([repository guide](repository-guide.md#worker-enrollment-tokens-from-the-command-line)) and start and inspect runs with `agent-relay-selfhost-flows` ([repository guide](repository-guide.md#relayflows-runs-from-the-command-line)), which refuses `run` while `flows` is not selected |
| `relayfile` | Reported as a capability; Control has no Relayfile routes |
| `chief` | Chief routes serve; with no backend configured they answer 503 `chief_unavailable` |
| `usage` | The owner-only usage API serves and Control records daily counts ([usage.md](usage.md)); nothing is recorded while it is off. Selected by default |
| `usage_people` | The owner-only per-member People drill-down serves, with an audit row per view ([usage.md](usage.md#people-usage_people)). Selected by default |
| `launch` | The shared-sessions MCP endpoint serves the agent launch tools ([agent-launch.md](agent-launch.md)) |
| `events_shim` | Webhook inboxes that wake an agent serve under `/api/v1/events-shim` ([events-shim.md](events-shim.md)). While off every such path answers 404 before authentication, not 403 |
| `teams` | Organization teams routes serve under `/api/v1/organizations/{organizationId}/teams`, and `GET .../memberships` items carry `teamId` ([teams.md](teams.md)). Off by default. Member removal closes the member's team assignment whether or not it is selected |
| `connect` | Isolated Relay Connect rooms, public joins, and participant saved chats serve ([relay-connect.md](relay-connect.md)). Off by default |
| `assistants` | The hosted personal assistant partner API serves ([assistant-partner-api.md](assistant-partner-api.md)). Off by default. While off every such path answers 404 before authentication |

## Reading it

- `GET /api/v1/capabilities` (also `/cloud/api/v1/capabilities`): any signed-in
  member. Returns `{ "capabilities": { "flows": bool, "relayfile": bool, "chief": bool, "usage": bool, "launch": bool, "usage_people": bool, "events_shim": bool, "teams": bool, "connect": bool, "assistants": bool, "session_delete": bool, "session_delete_own": bool, "session_access": bool, "session_shares": bool, "session_share_preview": bool, "session_share_link_origins": string[], "enrollment_keys": true, "enrollment_self_mint": bool } }` (`enrollment_keys` is always true; `enrollment_self_mint` is false only when `SELFHOST_ENROLLMENT_SELF_RENEWAL=false`; see [identity.md](identity.md#desktop-enrollment-keys)).
- `/readyz` includes the same `capabilities` object.

`session_delete` is derived from configuration, not selected by `SELFHOST_FEATURES`:
it is true only when `SESSION_ERASE_API_URL` and its dedicated secret are configured,
`SELFHOST_OPERATOR_CONTROLS` permits writes, and a cached, side-effect-free probe
shows the pipeline's erase route is live for Control's secret
([session-erasure.md](session-erasure.md#enable-it)). It tells the dashboard whether to
offer hard delete; it does not grant authorization or promise that a particular
session's storage can be erased. The owner/admin,
CSRF, operator-gate and pipeline checks still apply. Older servers omit this key;
clients must treat absence as false. See [session-erasure.md](session-erasure.md).

`session_delete_own` is also derived, not selected: true only when erase is configured,
`SELFHOST_OPERATOR_CONTROLS` permits writes, and a cached probe of the pipeline's non-mutating
`GET /internal/v1/session-erase/capabilities` answers 200 with `features.session_delete_own: true`. It tells the
dashboard whether to offer members deletion of sessions they own; the pipeline proves ownership on every request.
Older servers omit it; treat absence as false. See
[session-erasure.md](session-erasure.md#delete-your-own-session).

`session_access` is also derived from configuration: true only when session
access management is on (read token mints carry the reader kind,
`SESSION_READ_API_MCP_READS=true`, and a History URL is set). It tells the
dashboard whether to offer per-session access; it grants nothing, and relaygate
still decides who administers each session. Older servers omit it; treat
absence as false. See [sessions-read-api.md](sessions-read-api.md#session-access).

`session_shares` is a derived capability, not a `SELFHOST_FEATURES` selection.
`SESSION_SHARES_ENABLED=true` selects the default-off Share routes and MCP group.
The capability is true only when this flag is set and the owner-scoped
share-transcript read is configured and supported. A missing route or a
reader-kind requirement makes the installation unsupported; the capability
stays false with empty `session_share_link_origins` and creation returns `share_unsupported`.

## Refusals

Every Flows route (including worker enrolment and the worker protocol) and
every Chief route checks the selection after authentication and membership
and before any backend call. A feature that is not selected answers 403:

```json
{ "error": "feature_not_enabled", "message": "...", "feature": "chief" }
```

Core startup and ordinary core routes do not initialize Flows storage or parse
its optional configuration. Selecting Flows retains its startup validation.
Disabled Flows protocol routes authenticate enrollment, worker, and run
credentials before returning `feature_not_enabled`; they do not redeem an
enrollment token, record callbacks, touch workers, or run queue maintenance.
