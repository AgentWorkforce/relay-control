# First-party Linear pipeline plugin

A workspace admin or owner uses the routes below with an exchanged credential
bound to that workspace. An installation starts disabled and in dry-run mode.
The provider token and webhook signing secret are encrypted in the Control
database. The installer receives a separate tenant-scoped runner bearer once.

| Method | Path below `/api/v1/workspaces/{workspaceId}/pipeline-plugins/linear` | Body |
| --- | --- | --- |
| GET | The base route | None. Returns installation and config state. |
| PUT | `/install` | `{token, webhookSecret, teamIds}` |
| PUT | The base route | `{enabled, dryRun, suggestions, optedOutTeams, optedOutIssues}` |
| PUT | `/opt-out` | `{optedOut}`. A workspace member changes their own preference. |

The installation returns `webhookId`. Configure the Linear Issue webhook for
`/webhooks/pipeline-plugins/linear/{webhookId}`. Control verifies the signature
over the raw body, the timestamp, and the provider organization. Only issue
identifiers, titles, and freshness are stored from the verified payload.
Configure the Linear integration with a dedicated account authorized to read
the chosen teams and manage its own comments. Reinstalling can rotate the
credential for the same account and organization.

The pipeline runner calls `POST /internal/v1/pipeline-plugins/linear/{operation}`
with the issued bearer and a `{scope,input}` body. The fixed Linear operations
are `listIssues`, `getIssue`, `findComment`, `createComment`, `updateComment`,
and `deleteComment`. `getConfig` reads the current tenant preferences and
`publishSuggestion` places a deduplicated item in the session owner's inbox.
The scoped credential cannot supply a provider query, URL, or comment body.

Control checks the issue scope and comment ID before recording custody. A
Control-issued marker on the comment verifies custody even after an ambiguous
provider response. Erasure can rewrite content or retract it by replacing the
plugin's body with a fixed notice. Retraction preserves human replies and
counts as absence only after verification. A confirmed issue-not-found
response counts as absence after Control rechecks the provider identity.
Provider or credential failures leave cleanup pending. Keep the credential
valid until external erasure receipts have been verified. A workspace can be
deleted after its plugin comments have been erased.

Suggestion requests include the source and canonical session ID. Control uses
the owner-scoped Pipeline read to verify the exact session before opening an
inbox item. Suggestions are refused when ownership cannot be verified.

When more than 1,000 users opt out, the runner receives effective dry-run
settings and continues cleanup. Control checks personal opt-outs directly
and rejects live comment writes while the runner's list would be incomplete.
