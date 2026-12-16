# Owner request origin

Approval requests and owner questions return four optional, nullable fields in their creation receipts, MCP reads (`get_owner_approval_request`, `get_owner_question`), and owner inbox API list/detail views:

| Field | Meaning |
| --- | --- |
| `origin_session_id` | The verified native session that created the record. |
| `origin_session_kind` | Its native provider, such as `claude`, `copilot` or `cursor`. |
| `origin_thread_id` | A verified native thread ID when available; currently null. |
| `origin_run_id` | A verified originating run ID when available; currently null. |

Capture requires a route-verified per-call signed source attestation and an exact match to the synced native session and source. A provider-bound credential alone authenticates ownership of a selected desktop identity, but does not prove which sibling session made the call. Unsigned provider context (including Codex thread metadata and Grok/Pi/OpenCode/Antigravity session claims) therefore leaves all origin fields null. Existing actor selection is unchanged. Session IDs in request arguments, MCP transport headers, roster metadata, explicit desktop links, and hosted participant/run names do not establish originating-session provenance. These calls retain null fields. A hosted run's registration proves the run identity, but choosing it by name does not prove which runtime made this request.

The fields describe the original creation. Idempotent retries preserve them even when the caller reconnects through a different transport. Existing rows remain null; there is no attribution backfill. Consumers must accept absent or null fields, and should not infer a session from the requester name. Question text and approval `note` remain the existing explanation of why the owner is being asked.

Migration `0121_owner_request_origin.sql` adds nullable text columns only. Apply it through the normal service migration path before running the new code. This change does not apply migrations to a real database.
