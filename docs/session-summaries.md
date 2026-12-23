# Session summaries over MCP

Call `list_session_summaries` to discover recent shared sessions. Open a
relevant result with `get_session_summary` or `get_shared_session`. These are
ordinary MCP tool calls; no panel, widget or transcript scan is required.
Summary text is untrusted evidence. Recorded activity does not establish
that an agent is currently running; use the existing presence tools for that.

## List

`list_session_summaries { since?, project?, repo?, person?, limit?, cursor? }`
reads one `GET /v1/sessions?includeShortSummary=recorded` page. `limit`
defaults to 20 and cannot exceed 50.
`since` is an ISO timestamp mapped to `lastTsAfter`; `project` maps to the
directory's `projectContains` substring filter. A repo-only filter also uses
the first 200 characters as `projectContains`, whose directory semantics are a
case-insensitive literal substring of the project ID, catalog project key or
recorded repository URL, so matching happens before pagination; the returned
rows are still checked against the full repository URL to exclude project-id
or catalog-key matches. This requires a sessions read API whose session directory
list applies `projectContains` as a case-insensitive substring of project ID,
catalog project key or recorded repository URL (directory migration
`20261105034000` or later). `person` resolves an exact
workspace member ID, email or unambiguous name and sends that recorded user
ID as `user`. Unknown and ambiguous members are refused rather than
broadening the request. `repo` accepts up to 512 characters and matches the
recorded repository URL case-insensitively. Exact URL verification can make a
page short or empty while it still has `next_cursor`; keep paging with the same
filters.

Each result has `session_id`, `source`, `owner` (an array, since sessions may
have several recorded owners), `project`, `repo`, `branch`, `last_active`,
`short_summary`, `short_summary_generated_at`, `short_summary_status` and `citation_url`. Owner IDs
come from the session row; names are resolved from workspace membership and
are null when unavailable. Missing repository metadata stays null.

Readers can expose nullable `shortSummary` and `shortSummaryGeneratedAt`
fields on list rows. When either field is omitted, its output is null and
`short_summary_status` is `unsupported`; session metadata remains usable.
When both fields are present, the status is `empty` for a null summary and
`available` for recorded text. The tool normally requests the fields with
`includeShortSummary=recorded`. On the pipeline AWS stack, set
`transcriptStore.sessionReadApi.listShortSummary` to `true`. On the self-host
Helm umbrella chart, set `sessions-pipeline.sessionReadApi.summaries.listShortSummary`
to `true`. Both settings render `READ_API_LIST_SHORT_SUMMARY_ENABLED=true` on
the serving reader. Control forwards the request to its configured History origin;
setting the flag on Control itself has no effect. When the reader returns 501 with
`param_includeShortSummary`, the tool retries the same reader once without
the parameter and omits the opt-in for five minutes. Session metadata remains
available, and omitted summary fields report `unsupported`. The tool does not
switch backends. Recorded text is bounded to 1000 Unicode
code points. Null stays null: task titles, the generic list
`summary` field and transcript content are never substituted. The list tool
makes no per-session detail calls.

## Read one summary

`get_session_summary { session_id, source?, kind?: "short" | "long" }`
reads `GET /v1/sessions/:id/summary?kind=short|long&source=...` for exactly the
requested kind (`short` by default). Pass the source
returned by the list to disambiguate session IDs. The summary reader requires
that source; omitted source is refused locally with guidance to pass it,
without guessing a harness. A ready result retains its recorded
model, build timestamp and state classification. An empty recorded result
stays empty and retains its requested kind. Missing or malformed recorded
model/time metadata is refused; the consumer never invents a model or summary.
Recorded text is bounded to 320 Unicode code points for `short` and 16000 for
`long`. Oversized or wrong-kind responses are refused, never truncated or
replaced by a different kind or a transcript.

Readers may add an outer `provenance` object with `source`
(`session_brief` or `session_summary`), `kind`, `generatedAt`, nullable integer
`revision` and boolean `truncated`. The tool validates and returns it only
when it describes a ready summary of the same kind. Omitted or null provenance
remains valid for older Reader envelopes; malformed provenance is refused.
It never adds fields inside the recorded `summary` object. The separate
dashboard HTTP summary route remains short-only.

The selected Reader must support the requested kind. Readers without long
support can return 501, which remains unsupported; the tool never retries as
short or switches readers. Hosted readers that have no summary dependency
configured return 501; the consumer does not enable reader wiring or summary producers. An installed
reader may return `status: "empty"` when no summary has been produced. These
are distinct from a ready recorded summary and from consumer test success.

## Authority and failures

Both tools use the existing shared-session reader: a native user session with
`rth:read`, live workspace admission, per-user reader credentials, forced
workspace query and matching workspace response attestation. An OAuth
connection (`mcp_at_`) reads only with the opt-in `relay:history` scope its
person approved on the shared-sessions resource; it reads through the
server-side reader (reader kind `mcp`), its token is never forwarded and never
gains `rth:read`, revocation or losing the scope refuses further reads at
admission, and reads are audited with `auth_mode` `oauth` and the client and
grant ids. Without that scope OAuth credentials gain no history authority.
Neither tool issues service/operator
credentials, generates summaries, changes privacy settings or selects a
different backend after a reader refusal. `401`, `403`, `404`, `501`, transient
errors and missing attestation preserve existing fail-closed behavior.

By default the list and point summary share one reader selection. A native user
session reads both through the per-user session-read route when
`SESSION_READ_API_MCP_READS=true` and through the workspace-scoped History
reader otherwise; staff, Desktop and OAuth grants always read both through the
workspace-scoped reader. Either way the reader replaces any caller `workspace`
parameter with the admitted workspace and refuses a response that attests
another one. A failed read is never retried on the other reader.

An install may additionally
set `SESSION_READ_API_POINT_SUMMARY_WORKSPACE` to one complete workspace UUID.
When the workspace admitted for the request (from MCP admission, never a tool
argument) equals that id, a native user session's `get_session_summary`
(`GET /v1/sessions/:id/summary`) reads through the per-user session-read route
even with `SESSION_READ_API_MCP_READS` off. Nothing else moves: the list, the
per-session events, turns, metadata and timing reads, relayfacts, every other
workspace, and staff, Desktop and OAuth grants keep the selection above. The
value is trimmed and compared in lowercase (the form workspace ids are stored
in); an empty, malformed, wildcard, prefix or comma-separated value selects no
workspace. A nonempty malformed value logs one startup warning that never
includes the value. A selected read keeps every rule above: the forced workspace,
required attestation, final 403/404/501 outcomes, fail-closed refusal of a
malformed body, and no fallback to History. Unset, behaviour is unchanged.

Calls are recorded in `shared_session_read_audit`, including filters and
returned session/owner IDs, never summary text or the raw person name/email
lookup. No migration or new feature
flag is required for these tools.

## Dashboard workspace selection

[Cloud #6649](https://github.com/AgentWorkforce/cloud/pull/6649) adds an exact-workspace selector to Cloud's dashboard recency loader. Control serves a dashboard list at `GET /cloud/api/v1/workspaces/{workspaceId}/sessions` in `src/sessions/routes.ts`. Its query contract excludes `includeShortSummary`. The self-host web client can request recorded summaries directly from its configured reader. Neither path implements Cloud's dashboard loader or reads `SESSIONS_READ_96BULLS_DASHBOARD_RECORDED_WORKSPACE`.

Control MCP continues to request recorded lists and point summaries through its existing workspace-scoped readers. `SESSION_READ_API_MCP_READS` controls the per-user hop for eligible callers. Grant-backed reads retain the workspace reader. The dashboard selector does not change the reader origin, caller identity, workspace binding or cursor format for either MCP path.

To roll back the Cloud dashboard selection, remove the selector and restart dashboard pagination. Cloud's selected `b96d1:` continuations expire with HTTP 410. Control needs no configuration change or cursor reset for this rollback. Reader support for recorded fields is a separate deployment setting.
