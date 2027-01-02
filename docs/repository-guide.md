# Self-hosted sessions control plane

`relay-control` is a standalone Node/Postgres server for headless Agent
Relay session clients. It does not import Next, SST, Cloudflare, or the Cloud
web application, so building and running it cannot change the existing hosted
Cloud deployment.

Included:

- remote provider connection management (Amp, Capy, Replicas, Devin, Cursor
  Cloud); see [the provider parity matrix](remote-agent-parity.md) for
  the runtime/history work still required before retiring Cloud

- RFC 8628-style device start/approve/token flow
- rotating access/refresh sessions and revocation
- whoami, organizations, workspaces, and organization memberships
- single-organization (default) or multi-tenant installations
  (`SELFHOST_TENANCY=multi`: personal and self-serve organizations,
  operator-assigned auto-join domains, cross-organization workspace switching;
  see [docs/identity.md](identity.md#tenancy))
- Relaycast workspace URL/key resolution
- RelayHistory session issuance through the sessions pipeline (read API
  handoff and ingest edge credentials) and internal token introspection
- Cloud-compatible `/cloud/api` aliases and fixed RelayHistory session reads
- Secure HttpOnly same-origin browser device login at `/login`
- Agent Relay Desktop browser sign-in (`/cli/login` handoff, `/auth/desktop/session`) and fleet node claims
- Desktop enrollment keys: an owner or admin mints a one-time `sh_ek_` key for
  an employee and the installer exchanges it for a device session
  (`/auth/enrollment/token`); see
  [docs/identity.md](identity.md#desktop-enrollment-keys)
- opaque per-workspace runtime configuration
- workspace leaders: owners and admins set the agent-name patterns the
  Relaycast engine treats as workspace leaders, proxied with the workspace key
  and stored nothing here ([docs/workspace-leaders.md](workspace-leaders.md))
- native owner-input provenance with exact message/session binding and dated
  sender ownership evidence ([contract](owner-input-attestation.md))
- liveness/readiness and an OpenAPI contract
- opt-in, aggregate-only telemetry with a "what we send" preview, an
  air-gapped export, and a customer "report an issue" API
  ([docs/telemetry.md](telemetry.md))
- Relayflows: flow definitions, runs, run events/steps/logs/artifacts, and the
  cloud worker assignment protocol used by `agent-relay cloud worker`
- workspace admin: environment variables, provider connections (bring-your-own
  OAuth apps), workspace API tokens, organization rename, and an admin audit
  trail (see [Workspace admin](#workspace-admin))

- hosted MCP at `POST /api/v1/mcp/shared-sessions` (also
  `/cloud/api/v1/mcp/shared-sessions`, the Desktop path) for personal `cli:auth`
  credentials, serving the shared session reads, team activity (Relaycast roster
  and presence plus RelayHistory; no running flows), relay messaging (DMs,
  inbox and channels as a hosted Relaycast participant per MCP session or
  `join_relay` name, kept in `hosted_relay_participants`), and
  capability discovery tool groups. `ask_customer_support` provides private
  support for all current members through the configured support service,
  independently of Cloud; see [the support contract](customer-support-mcp.md).
  MCP Apps hosts can review and return edited Markdown inline with
  `open_artifact`; see [the artifact editor contract](mcp-artifact-editor.md).
  `join_relay desktop_address` (the direct
  `name@machine` address Desktop syncs, as shown by `GET /whoami` on the local
  relay socket or an injected `[reply: ...]` hint; an alias address is refused
  with the direct one named) links the MCP session to a synced Agent Relay Desktop identity, kept in
  `desktop_relay_session_bindings`: DMs, channel posts, `relay_status` and
  `check_relay_inbox` then act as that identity and replies are injected by
  Desktop, while the hosted participant stays the fallback inbox. Hosted
  `join_relay name` or `leave_relay` removes the link, and a Desktop re-sync
  that drops the identity removes it too. Launches and person-identity sends
  (`as_person`) are not yet available.
- Renamed native Codex chats use the separately synced `codex_sender` role
  for DMs. That role cannot be linked as an ordinary MCP transport identity;
  cards, channels and native authority stay on the original registration.
  New DMs require the current sender once the same registered actor has
  attempted sender-role adoption. A new canonical actor starts its own
  adoption state. Before adoption, a missing sender permits the verified
  original registration to send with `legacy_original` guidance.
  The latch belongs to the persisted canonical row. Transient sync outages
  preserve it. A definite identity refusal deletes that registration and its
  links; even the same actor/source/thread must prove its credential again
  to create a fresh row. An original-only re-admission starts unadopted and
  can use legacy fallback. A valid rotation on a retained row keeps adoption.
  That fallback rechecks the same canonical binding and credential, adoption
  and sender absence in one database snapshot before it authorizes the send.
  Invalid sender bindings, disagreeing rename markers and unavailable sender
  verification refuse new DMs, including before adoption. After the original
  registration verifies, its own history, receipts and replies under an exact
  parent in its DM with that peer remain available during those failures.
  Canonical verification failures or a positively contradicted canonical
  binding require fresh proof for the whole operation. Native status
  and join explain the unavailable sender and report `dm_sender_ready: false`.
  After a Desktop downgrade, restore a compatible Desktop on the same
  installation and workspace, then re-sync the valid original/sender pair.
  Confirm `relay_status` reports the intended current address and
  `dm_sender_ready: true` before resuming new DMs.
  Relaycast deduplicates within the acting identity: after a sender transition,
  inspect receipts and both histories before retrying an unconfirmed new DM.
- provider catalog at `GET /api/v1/workspaces/:id/providers` (and in
  `describe_capabilities`): Amp, Factory, Copilot, Capy, Replicas, Dot and Grok
  Bot descriptors with separate `implemented`/`configured`/`enabled` runtime
  states (all false until a build injects `providerProbes` into `createApp`).
- Copilot in VS Code through Agent Relay Desktop: provider MCP credentials
  (`/api/v1/workspaces/{ws}/mcp/shared-sessions-tokens`), Desktop identity
  sync (`.../messaging/desktop-identities`) and Ed25519-attested Copilot tool
  calls that act as the chat's own Desktop identity. No environment variables;
  see [docs/integrations/copilot-vscode.md](integrations/copilot-vscode.md)
- Claude Code chat identity through Agent Relay Desktop: per-call Ed25519
  hook proofs (`claude_session_attestation`) verified on the hosted MCP
  endpoint, so a Claude Code chat sends as its own Desktop identity; see
  [docs/integrations/claude-code.md](integrations/claude-code.md)
- Cursor chat identity through Agent Relay Desktop: Desktop's Cursor MCP
  helper signs each call (`cursor_session_attestation`, kind `cursor` on the
  Claude proof path, arguments signed and bound), so a Cursor chat sends as its own
  Desktop identity; see [docs/integrations/cursor.md](integrations/cursor.md)
- Antigravity chat identity through Agent Relay Desktop: its managed stdio MCP
  bridge checks the calling runtime and forwards the current conversation ID
  in reserved MCP metadata with an `antigravity`-bound provider credential.
  Control accepts only a synced Antigravity chat for actor tools; see
  [docs/integrations/antigravity.md](integrations/antigravity.md)
- events shim (`SELFHOST_FEATURES=events_shim`, off by default): a webhook
  inbox that wakes an agent. A signed-in person creates one and gets an MCP
  URL (`claude mcp add --transport http webhooks <mcp_url>`) and a webhook
  URL; each post is stored and forwarded to the agent's own Agent Relay
  session webhook, so Agent Relay Desktop injects it and wakes an idle
  session (without Desktop the agent long-polls `wait_for_webhook`). Served by
  `@agent-relay/events-shim`; see [docs/events-shim.md](events-shim.md).
- ChatGPT Relay message wake-ups on the hosted OAuth Events resource
  (`SELFHOST_MCP_EVENTS` and `SELFHOST_MCP_EVENTS_PUMP`, both off by default).
  Named Work chats share their identity with their automation runs. See
  [docs/mcp-oauth.md](mcp-oauth.md#chatgpt-relay-message-wake-ups).
- Grok Bot webhook wake-ups: an existing Grok OAuth MCP connection can return
  a browser setup link for its routine URL and key. Control delivers inbox
  wake-ups with retries, without Cloud or Desktop. See [docs/grok-bot.md](grok-bot.md).

Explicitly absent: billing, fleet, and Relayfile.

### Renamed Codex DM senders

Identity sync advertises `codex_active_sender: 1`. A supported Desktop sends
the original `codex` registration and one `codex_sender` for the same native
thread in the same source snapshot. Control verifies both credentials against
their immutable agent IDs, owner, workspace and exact native thread/source.
The authenticated alias markers can veto this pair; they never select an
identity by name. The sender role is not accepted as MCP native call context.
Orphaned senders and all senders for an ambiguous registration/sender pair are
omitted from the snapshot with `skipped: [{ agent_id, reason: "invalid_codex_sender" }]`.
Each omission logs the failed check without credentials. Other identities and
their token rotations continue to sync; an omitted role cannot authorize a DM.

Native Codex DM tools use the verified current sender. A reply to an original
registration's DM uses the original credential only after the exact parent is
found in its authorized conversation with that peer. Unknown parents, other
peers and sibling chats are refused before a write. When both identities have
a DM history with the peer, `read_relay_conversation` returns
`other_conversation_id`; pass that as `conversation_id` and keep it with the
`before` cursor when paging. Receipt lookup can check the original sender when
the current sender has no receipt.

The registration row and existing session links stay stable through sender
rotation. Launch authority, channel membership/posts, cards and inbox reporting
continue to use that registration. `relay_status` reports the current DM
address, the separate `registration_address` and `dm_sender_ready`. Before a
canonical registration's source attempts the sender role for that native
thread, new DMs retain the verified original sender with `legacy_original`
telemetry and update guidance. After adoption, missing or inconsistent senders
refuse new DMs; authorized original-parent replies remain possible. Adoption
survives omitted/rejected senders and token rotation, and resets when the
registration's native thread or kind changes. Migration `0104` adds this state
with a false default for existing registrations. The request wire format and
capability stay unchanged. Older binaries ignore the extra column on rollback;
kind-exact native lookups ignore sender rows until the next source sync removes
them. A rollback does not itself remove persisted adoption state.

Gate-only installs keep each `rg_` credential on relaygate. A registration's
missing advisory card retains its identity verification behavior and the
pre-adoption legacy-original path. After sender adoption it cannot establish
the current Codex sender, even when its sender row is also absent. Fresh
Codex DMs then refuse until that state is known; a verified original-parent
reply remains available. Other providers keep their existing
registration path. This change neither provisions nor deploys a Desktop or
Control update.

### Relay Chief integration

`createApp` accepts an optional `chief` backend implemented by `relay-chief`.
Workspace-scoped `/cloud/api/v1/workspaces/:id/chiefs` routes preserve the existing
cookie/bearer login and workspace membership checks. Setup and scans require an
owner/admin; cookie mutations require same-origin JSON. Without a backend the
routes return an explicit unavailable response.

For integrated local validation, `scripts/dev-server.ts` accepts a trusted
operator-selected `DEV_CHIEF_MODULE` exporting `createChiefBackend({dataDir})`,
with `DEV_CHIEF_DATA_DIR` pointing to a private state directory. This development
composition is not enabled by production startup and does not provision EC2.
Set `SELFHOST_DASHBOARD_URL` when the local dashboard origin differs from the API.

## Configuration

There are no hosted service defaults. Startup fails until every required value
is explicit. History is served only by the sessions pipeline: see
[RelayHistory (sessions pipeline)](#relayhistory-sessions-pipeline).

| Variable | Meaning |
| --- | --- |
| `DATABASE_URL` | Least-privilege runtime Postgres connection; server only |
| `DATABASE_MIGRATIONS_URL` | Migration-owner Postgres connection; migrate CLI only |
| `SELFHOST_RUNTIME_DATABASE_ROLE` | Runtime Postgres role granted CRUD on application tables, but not migration metadata or schema creation |
| `SELFHOST_PUBLIC_URL` | Public origin of this API |
| `SELFHOST_ENVIRONMENT` | Owner approval environment name (lowercase letters, digits and hyphens; default `production`). Set `staging` on staging control planes so new approval requests default to staging. |
| `SELFHOST_CUSTOMER_SUPPORT_URL` | Optional support service origin. Configure with the dedicated token below; all current members can use the tool without staff enrollment. |
| `SELFHOST_CUSTOMER_SUPPORT_TOKEN` | Dedicated support service credential, at least 32 bytes (`_FILE` supported). Paired with relay-agent's `SUPPORT_CONTROL_TOKEN` and exact `SUPPORT_CONTROL_ORIGIN`; never returned to clients. |
| `RELAYCAST_URL` | Internal Relaycast origin for server-to-server traffic |
| `RELAYCAST_PUBLIC_URL` | Public Relaycast origin returned to clients; bare HTTPS public DNS origin |
| `SESSION_READ_API_URL` | Internal HTTP(S) origin of the sessions pipeline read API; the credential handoff and every History read go here ([docs/sessions-read-api.md](sessions-read-api.md)) |
| `SESSION_READ_API_PUBLIC_URL` | Public origin of the read API and ingest edge: read token audience, default introspection audience and the `baseUrl` returned to clients; bare HTTPS public DNS origin |
| `SESSION_READ_API_SECRET` | At least 32 bytes (`_FILE` supported). Dedicated Control-to-reader handoff secret; never sent to clients |
| `SESSION_READ_API_POINT_SUMMARY_WORKSPACE` | Optional, default unset. One complete workspace UUID whose native MCP point-summary reads (`GET /v1/sessions/{id}/summary`) take the per-user read pair even with `SESSION_READ_API_MCP_READS` off; every other route and workspace is unchanged. Any value that is not exactly one UUID selects nobody ([docs/session-summaries.md](session-summaries.md#authority-and-failures)) |
| `SELFHOST_SESSION_READ_TIMEOUT_MS` | Optional integer from 1000 to 58000, default 15000. Deadline in milliseconds for each session read Control proxies to the read API: dashboard and MCP GET reads (sessions, events, turns, transcript, timing, summary and the rest), batched POST reads unless the caller sets its own deadline, and session access calls. Read token mints and the live stream keep their own limits. Raise it when the read API's own deadline is longer than 15 s, keeping it below any load balancer idle timeout in front of Control. Any other value refuses startup ([docs/sessions-read-api.md](sessions-read-api.md#read-credentials)) |
| `RELAYHISTORY_URL`, `RELAYHISTORY_PUBLIC_URL` | Optional aliases; if set they must equal `SESSION_READ_API_URL` and `SESSION_READ_API_PUBLIC_URL` |
| `RELAYHISTORY_BACKEND` | Optional; unset or `native` (the only backend). Any other value refuses startup |
| `RELAYCONTROL_INTROSPECT_SECRET` | At least 32 bytes (`_FILE` supported). Bearer for `POST /internal/v1/auth/introspect`, shared only with the sessions pipeline ingest edge (and relayfile) |
| `RELAYCHIEF_CONTROL_RELAY_SECRET` | Optional, at least 32 bytes, `_FILE` supported, must differ from the broker secret. Enables `POST /internal/v1/chief/workspaces/{id}/relay-agents`, which registers a chief as a Relaycast agent for relaychief-control. A repeat call rotates that chief's live token. Requires the `chief` feature. Unset, it answers 404. |
| `RELAYFILE_CONTROL_URL`, `RELAYFILE_CONTROL_WORKSPACE_DELETE_SECRET` | Optional, set together. The secret is at least 32 bytes, `_FILE` supported, and must differ from every other service secret, the broker secret included. Deleting a workspace then queues the same delete for relayfile-control's Flows data (`DELETE /internal/v1/flows/workspaces/{id}`), retried until it confirms; see [docs/flows-workspace-delete.md](flows-workspace-delete.md). Unset, nothing is queued. |
| `RELAYFILE_CONTROL_BROKER_SECRET` | Optional, at least 32 bytes, `_FILE` supported. Enables the internal credential routes under `/internal/v1/flows/credentials/` for relayfile-control's Flows service. Unset, they answer 404. Its `relayfile` action mints the per-run path-scoped `sh_fr_` Relayfile credential a Flows worker uses; see [docs/flows-relayfile-credential.md](flows-relayfile-credential.md). |
| `SELFHOST_INTROSPECT_AUDIENCES` | Optional comma-separated general service origins a token may be introspected for, default empty. Acquisition and Relayfile origins belong here; customer History origins use the dedicated variable below. The two lists must not overlap. Matched as normalized origins; `GET /readyz` lists the union under `introspection.audiences` |
| `SELFHOST_RELAYHISTORY_AUDIENCES` | Optional comma-separated History origins allowed to receive user bearers; default `SESSION_READ_API_PUBLIC_URL` and must include it. Add every imported workspace History origin. Values canonicalize to lowercase ASCII/punycode with no DNS trailing dot or default port; HTTPS is required except explicit loopback. A stored History origin is refused through the general list even for legacy configuration |
| `SELFHOST_INTROSPECT_OUTAGE_HOLD_MS` | Optional, default `0` (off); otherwise an integer from 1000 to 3600000. During a database outage, introspection of a Desktop `sh_at_` token may answer from that token's last active verdict for up to this long, marked `held: true` with `exp` clamped. Connection errors only; machine claims and other token kinds are never held. `GET /readyz` shows it as `introspection.outageHoldMs`. See [docs/identity.md](identity.md#database-outage-hold) |
| `SELFHOST_ACQUISITION_ISSUER_ENABLED` | Optional, default off (`true`/`false`). Turns on the dormant cloud-class acquisition assertion issuer ([docs/acquisition-issuer.md](acquisition-issuer.md)); off, no other issuer variable is read and `/api/v1/acquisition/*` answers 404 |
| `SELFHOST_ACQUISITION_ORIGIN` | Required when the issuer is enabled. The pipeline's `ACQUISITION_ORIGIN`; must also be listed in `SELFHOST_INTROSPECT_AUDIENCES` |
| `SELFHOST_ACQUISITION_ISSUER_KEY_ID` | Required when the issuer is enabled. The `issuerKeyId` published and stamped into every assertion |
| `SELFHOST_ACQUISITION_ISSUER_PRIVATE_KEY` | Required when the issuer is enabled (`_FILE` supported). Unencrypted PKCS#8 PEM Ed25519 key |
| `SELFHOST_ACQUISITION_ISSUER_PREVIOUS_PUBLIC_KEYS` | Optional. JSON array of `{issuerKeyId, publicKeyBase64}` still published during a key rotation |
| `SELFHOST_BOOTSTRAP_TOKEN` | At least 32 bytes; initial management bearer |
| `SELFHOST_ENCRYPTION_KEY_ID` | 1-64 URL-safe characters; stamped into each new ciphertext |
| `SELFHOST_ENCRYPTION_KEY` | Exactly 32 bytes encoded as 64 hex chars or base64 |
| `SELFHOST_ENCRYPTION_PREVIOUS_KEY_ID` | Optional prior key ID for decryption during rotation; must be set with the previous key |
| `SELFHOST_ENCRYPTION_PREVIOUS_KEY` | Optional prior 32-byte key for decryption during rotation |
| `SELFHOST_FLOWS_STORAGE` | Optional run object storage: `postgres` (default, bytes inline) or `gcs` |
| `SELFHOST_FLOWS_GCS_BUCKET` | Bucket for `gcs` storage; credentials come from the GKE metadata server (Workload Identity) |
| `SELFHOST_FLOWS_GCS_PREFIX` | Optional object prefix in the bucket, default `relayflows` |
| `SELFHOST_FLOWS_WORKER_RELAYCAST_URL` | Optional Relaycast origin handed to workers; default `RELAYCAST_PUBLIC_URL` |
| `SELFHOST_FLOWS_WORKER_RELAYFILE_URL` | Optional Relayfile origin handed to workers; default empty |
| `SELFHOST_FLOWS_RELAYFILE_CREDENTIAL_TTL_MS` | Optional lifetime of a per-run `sh_fr_` Relayfile credential, default `43200000` (12 h), minimum 5 minutes, maximum 24 hours. Credentials are minted only when `SELFHOST_FLOWS_WORKER_RELAYFILE_URL` is set and its origin is in `SELFHOST_INTROSPECT_AUDIENCES`; see [docs/flows-relayfile-credential.md](flows-relayfile-credential.md) |
| `SELFHOST_FLOWS_QUEUE_WAIT_MS` | How long queued work waits for a worker before failing, default 600000 |
| `SELFHOST_FLOWS_ENROLLMENT_TTL_MS` | Default enrollment token lifetime, default 3600000 (max 7 days) |
| `SELFHOST_FLOWS_QUEUE_PING_MS` | SSE keepalive cadence, default 20000; keep it below proxy idle timeouts |
| `SELFHOST_INTERNAL_TOKEN` | Optional, at least 32 bytes (`_FILE` supported). Service bearer for `/internal/v1/*` runtime reads across all workspaces. Unset disables that credential (workspace API tokens and flows worker tokens still work). When set, each flows assignment payload also merges the workspace runtime environment from `GET /internal/v1/workspaces/{id}/environment?includeIntegrations=1` |
| `SELFHOST_FLOWS_RUNTIME_ENV_URL` | Origin serving that internal route, default `http://127.0.0.1:$PORT` (this process) |
| `SELFHOST_OAUTH_REDIRECT_URL` | Optional. OAuth redirect URI registered in each provider OAuth app. Default `$SELFHOST_PUBLIC_URL/api/v1/integrations/oauth/callback` |
| `SELFHOST_DASHBOARD_URL` | Optional dashboard origin. Link shown on the OAuth result page (default `$SELFHOST_PUBLIC_URL/`) and, when https, `runUrl` on mirrored flow runs |
| `SELFHOST_APPROVALS_PAGE` | Optional, `true` or `1`. Off by default. Enable only after the deployed relay-webapp image includes AgentWorkforce/relay-web#205, which serves `/dashboard/approvals/<request_id>` and the **Needs your input** inbox (`#/approvals`) where owners decide requests and answer questions; enabling it earlier hands owners dead approval links. When unset, `request_owner_approval` returns `approvals_unavailable` and `ask_owner_question` returns `owner_inbox_unavailable` |
| `SELFHOST_ROUTED_SITE_URL` | Optional https origin of a third site whose edge router forwards `<site>/cloud/...` here and overwrites `x-original-host` with that site's host. When one such header names this origin's host, the Desktop/CLI sign-in answers (`api_url`, `apiUrl`, `verification_uri`) name it instead of the Host-selected origin. Unset: unchanged. See [Desktop sign-in through an edge router](#desktop-sign-in-through-an-edge-router) |
| `SELFHOST_EXTRA_SITES` | Optional comma-separated list (at most 8) of more public host sets in front of this same deployment, each `<dashboard origin>\|<API origin>` (https origins, may be equal). Browser origin checks accept them, and Host-selected answers name the site a request arrived on. Unset: one site only. See [Several public host sets](#several-public-host-sets) |
| `SELFHOST_BOOTSTRAP_ORG_NAME` / `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` | Optional, set together (or the org name with `SELFHOST_ADMIN_EMAILS`). First-boot bootstrap: creates the organization with this admin as owner and a default workspace bound to a new Relaycast workspace. Idempotent. See [docs/identity.md](identity.md) |
| `SELFHOST_BOOTSTRAP_ADMIN_NAME` / `SELFHOST_BOOTSTRAP_WORKSPACE_NAME` | Optional display name for the admin (default: the email's local part) and the workspace name (default `Default`) |
| `RELAYCAST_INTERNAL_SECRET` | Optional (`_FILE` supported), at least 32 bytes, equal to Relaycast's own internal secret. Lets the bootstrap create the default workspace through Relaycast's `POST /internal/workspaces` |
| `SELFHOST_OIDC_ISSUER` / `SELFHOST_OIDC_CLIENT_ID` / `SELFHOST_OIDC_CLIENT_SECRET[_FILE]` | Optional OpenID Connect sign-in (Google Workspace, Okta, Entra ID, Keycloak...). Authorization code + PKCE. See [docs/identity.md](identity.md) |
| `SELFHOST_OIDC_ALLOWED_DOMAINS` / `SELFHOST_OIDC_DISPLAY_NAME` / `SELFHOST_OIDC_SCOPES` / `SELFHOST_OIDC_REDIRECT_URL` | Optional OIDC refinements: email domains allowed to sign in, button label, scopes (default `openid email profile`), and a fixed redirect URI (default `<site>/login/oidc/callback`) |
| `SELFHOST_MICROSOFT_CLIENT_ID` / `SELFHOST_MICROSOFT_CLIENT_SECRET[_FILE]` / `SELFHOST_MICROSOFT_TENANT` / `SELFHOST_MICROSOFT_REDIRECT_URL` | Optional "Continue with Microsoft" sign-in for personal Microsoft accounts (Outlook.com, Hotmail) and Entra ID work or school accounts. Client ID and secret are set together; tenant `common` (default), `consumers`, `organizations` or a tenant ID; redirect URI default `<site>/login/microsoft/callback`. Works beside `SELFHOST_OIDC_*`. See [docs/identity.md](identity.md#microsoft-accounts-outlookcom-hotmail-and-entra-id) |
| `SELFHOST_CLOUD_BRIDGE_ENABLED` | Optional, default off (`true`/`false`, anything else fails start-up). Turns on the session bridge for organizations moved from Agent Relay Cloud ([docs/identity.md](identity.md#session-bridge-for-organizations-moved-from-agent-relay-cloud)); off, no other bridge variable is read and the bridge routes answer 404 |
| `SELFHOST_CLOUD_BRIDGE_ISSUER` / `SELFHOST_CLOUD_BRIDGE_AUDIENCE` | Required when the bridge is enabled. The exact `iss` and (string) `aud` Cloud signs |
| `SELFHOST_CLOUD_BRIDGE_HANDOFF_URL` | Required when the bridge is enabled. Cloud's handoff page; https (http only on localhost), no query or fragment. Its origin is the only `Origin` the consume route accepts |
| `SELFHOST_CLOUD_BRIDGE_PUBLIC_KEYS[_FILE]` | Required when the bridge is enabled. A JWKS (`{"keys":[...]}`) of 1-4 public Ed25519 keys (`kty` `OKP`, `crv` `Ed25519`), each with a unique `kid` and no private `d` member |
| `SELFHOST_CLOUD_BRIDGE_MAX_AUTH_AGE_SECONDS` | Optional, default `2592000` (30 days), at most `7776000` (90 days). The oldest Cloud sign-in (`auth_time`) the bridge accepts |
| `SELFHOST_SMTP_HOST` / `_PORT` / `_SECURITY` / `_USERNAME` / `_PASSWORD[_FILE]`, `SELFHOST_EMAIL_FROM` | Optional SMTP for invite emails and sign-in links |
| `SELFHOST_EMAIL_LOGIN` | Optional `true`: email sign-in links (requires SMTP) |
| `SELFHOST_SIGNIN_METHODS` | Optional comma list of `email_link` and `password`. `email_link` requires SMTP; `password` does not (without SMTP only its emailed register and reset are off, answering 404 `email_not_configured`). Default: `email_link` when `SELFHOST_EMAIL_LOGIN=true`. Unlisted methods answer 404 `signin_method_disabled`. Failed password sign-ins lock per account and client (5 free, then 30 s doubling to 15 min) and per account across all clients (50 in an hour locks it for 15 min and mails the owner, at most once a day). See [docs/identity.md](identity.md#email-and-password-optional) and [Lockout](identity.md#lockout) |
| `SELFHOST_SETUP_KEY[_FILE]` | Optional one-time first-admin setup key (32-256 bytes, generate per install, e.g. `openssl rand -hex 32`; no default). While the bootstrap admin has never signed in, `/login` offers "First-time setup: enter setup key", which signs in as that admin after they set a password; then the key is spent. It expires 24 hours after the server first records it. Needs `password` in `SELFHOST_SIGNIN_METHODS`; no SMTP needed. The bootstrap bearer can mint a fresh one with `POST /api/v1/installation/setup-key`. See [docs/identity.md](identity.md#first-time-setup-without-email); owners and admins can also set [temporary passwords](identity.md#temporary-passwords) for members |
| `SELFHOST_PASSWORD_PEPPER_FILE` / `SELFHOST_PASSWORD_HIBP` / `SELFHOST_PASSWORD_ARGON2_MEMORY_KIB` / `_TIME_COST` / `_PARALLELISM` | Optional password sign-in settings: a versioned HMAC pepper file (`v<n>:<secret>` lines, owned by the server's user, mode `0600` or `0400`), the Have I Been Pwned check (default `off`), and argon2id parameters, which can only be raised above m=19456 KiB, t=2, p=1 |
| `SELFHOST_TRUSTED_PROXIES` | Number of reverse proxies that append to `X-Forwarded-For` (default `0`: use the TCP peer address and ignore the header). Use `1` only behind a single HTTP proxy that appends to `X-Forwarded-For` (for example the Helm chart's ingress) and only when direct access to the pod or Service that bypasses that proxy is restricted; any other proxy chain needs its actual hop count. Used by every per-IP limit and the password lockout; IPv6 is bucketed by /64. **Required when `SELFHOST_SIGNIN_METHODS` includes `password`: set it explicitly, even to `0`** (unset or empty refuses to start). Use `0` when clients connect directly. See [docs/identity.md](identity.md#client-address) |
| `SELFHOST_LOGIN_LOGO_URL` | Optional https logo URL, published by `GET /api/v1/auth/login-config` |
| `SELFHOST_LOGIN_ORG_NAME` | Optional name shown beside the logo (default `SELFHOST_BOOTSTRAP_ORG_NAME`); published only while a logo is set |
| `SELFHOST_ADMIN_EMAILS` | Optional comma list of admin addresses: the first to sign in with a verified email becomes owner, the rest admins. `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` is an alias that is made owner at first boot |
| `SELFHOST_AUTO_JOIN_DOMAINS` | Optional, single mode only (multi mode refuses to start with it). Email domains whose verified users join as `member` on first sign-in, without an invite. The only authority for auto-join in single mode: absent or empty means none |
| `SELFHOST_TENANCY` | `single` (default): one organization. `multi`: many organizations on one installation; requires `SELFHOST_BOOTSTRAP_ORG_NAME` / `SELFHOST_BOOTSTRAP_ADMIN_EMAIL`. See [docs/identity.md](identity.md#tenancy) |
| `SELFHOST_PERSONAL_ORG_ON_SIGNIN` | Multi mode only, default `true`: a first sign-in with no invite, membership or assigned domain creates a personal organization. The bootstrap bearer can override it at runtime via `PATCH /api/v1/installation/settings` |
| `SELFHOST_ORGANIZATION_SETUP_STEP` | Multi mode only, default `false`: a first sign-in with no invite, membership or assigned domain asks for the new organization's name, or for an invite, instead of creating one silently |
| `SELFHOST_SELF_SERVE_ORGANIZATIONS` | Multi mode only, default `true`: signed-in people may create organizations. Overridable the same way |
| `SELFHOST_INVITE_TTL_HOURS` | Invite link lifetime, default 168 (7 days), 1-720 |
| `SELFHOST_DESKTOP_RELEASES_REPO` | Optional `owner/repository` of a public GitHub releases repo the downloads card shows when the signed Desktop feed has nothing. Unset: `GET /api/v1/desktop/releases` is 404. See [docs/desktop-feed.md](desktop-feed.md#github-releases-source) |
| `SELFHOST_FEATURES` | Comma list of optional components to serve: `flows`, `relayfile`, `chief`, `usage`, `launch`, `usage_people`, `events_shim`, `teams`. Unset selects `usage,usage_people`; `""` selects nothing. Unselected routes answer 403 `feature_not_enabled` (`events_shim` routes answer 404). See [docs/features.md](features.md) |
| `SELFHOST_SPAWN_MEMORY_POLICY` | With `launch`. Optional `off`/`observe`/`rank`/`enforce`, default `observe`: how free memory on a node affects agent launches. `observe` reports each target's memory and logs what `enforce` would refuse; `rank` also orders targets and alternatives by it; `enforce` also refuses with `spawn_memory_low`. Tune with `SELFHOST_SPAWN_MEMORY_FLOOR` (default `desktop=2GiB/10%,broker=1GiB/5%`), `SELFHOST_SPAWN_HARNESS_MEMORY` (default `claude=1.5GiB,codex=1GiB,opencode=1.5GiB,grok=1GiB,*=1.5GiB`), `SELFHOST_SPAWN_AGENT_MEMORY` (default `1GiB`), `SELFHOST_SPAWN_DENSITY_CAPS_CONFIGURED` (default `false`) and `SELFHOST_SPAWN_MEMORY_FRESH_SECONDS` (default `45`). Any invalid value refuses startup. See [docs/agent-launch.md](agent-launch.md#free-memory) |
| `SELFHOST_EVENTS_SHIM_RELAY_ORIGINS` | Optional comma list of https origins (no path) an events-shim inbox may forward wake posts to (`link_relay_wake`). Default: the `RELAYCAST_PUBLIC_URL` origin. Set it, e.g. to `https://cast.agentrelay.com`, when your agents' Agent Relay uses another Relaycast. See [docs/events-shim.md](events-shim.md) |
| `SELFHOST_RELAYGATE_PUBLIC_URL` | Optional public https origin of relaygate on a gate-only install (relaygate is the only public way into Relaycast), e.g. `https://cast.example.com` when that host routes to relaygate. Set: `GET /api/v1/workspaces/{id}/resolve` answers `urls.relaygateUrl` and omits `relaycastApiKey`, so no device receives the workspace-wide Relaycast key; desktops enrol at the gate with their Control token. Clients that need the key fail closed with "no key". The events-shim temporary workspace is not issued either. It also withholds the person credential and relay-node enrol token (both `403 gate_only`; the person credential refusal is audited as `workspace.person_credential.withheld`). Unset: all are unchanged. See [docs/identity.md](identity.md#gate-only-installs-relaygate) |
| `SELFHOST_RELAY_NODE_SELF_MINT` | Gate-only installs only. Optional `true`/`false` (also `1`/`0`, `on`/`off`), default `true`: a member's signed-in Agent Relay Desktop may mint its own relay-node token at `POST /api/v1/workspaces/{id}/relay-node/self-tokens`. Off: those routes answer 403 `self_mint_disabled`; the admin mint is unchanged. Any other value refuses startup. See [docs/relay-node-credential.md](relay-node-credential.md#member-self-mint) |
| `SELFHOST_FACTORY_ENABLED` | Optional `true`/`false`, default `false`. Factory sessions: when off every Factory route is 404 and the worker does not start. See [docs/factory-sessions.md](factory-sessions.md) |
| `SELFHOST_FACTORY_API_URL` | Factory API origin, default `https://api.factory.ai`; absolute https only |
| `SELFHOST_FACTORY_HISTORY_INTERVAL_MS` | Dormant Factory history loop cadence, default 300000, minimum 60000 |
| `SELFHOST_OPERATOR_CONTROLS` | Operator-control writes (capture policy PUT/DELETE, session hard delete): `always` (default) or `off`; an unrecognised value is treated as `off`. Reads are never gated. See [docs/capture-policy.md](capture-policy.md) and [docs/session-erasure.md](session-erasure.md) |
| `SELFHOST_ENROLLMENT_MAX_USES` | Largest `maxUses` a desktop enrollment key may be minted with: positive integer, default `50`, clamped to 500. See [docs/identity.md](identity.md), "Desktop enrollment keys" |
| `SELFHOST_ENROLLMENT_MAX_DAYS` | Longest `expiryDays` of a single-use desktop enrollment key: positive integer, default `30` (at most 365) |
| `SELFHOST_ENROLLMENT_MULTI_USE_MAX_DAYS` | Longest `expiryDays` of a multi-use desktop enrollment key (`maxUses` above 1): positive integer, default `90` (at most 365) |
| `SELFHOST_ENROLLMENT_SELF_MINT_MAX_DAYS` | Default and longest `expiryDays` of a member self-minted enrollment key (`POST /api/v1/me/enrollment-keys`): positive integer, default `7`, never above `SELFHOST_ENROLLMENT_MAX_DAYS` |
| `SELFHOST_ENROLLMENT_SELF_RENEWAL` | Optional `true`/`false` (also `1`/`0`, `on`/`off`), default `true`: a signed-in member may mint a single-use enrollment key for their own next machine at `POST /api/v1/me/enrollment-keys`. Off: that route answers 403 `self_mint_disabled` and capabilities and login-config answer `enrollment_self_mint: false`; admin mints are unchanged. Any other value refuses startup. See [docs/identity.md](identity.md), "Member self-mint" |
| `SELFHOST_MESSAGING_POLICY_SYNC` | Optional `true`/`false`, default `false`: push each workspace's messaging policy (who may message whose agents) and the agents Control can attest a person owns to the Relaycast engine with `RELAYCAST_INTERNAL_SECRET`, every 10 s and after each settings write. Off: nothing is pushed. `true` without `RELAYCAST_INTERNAL_SECRET`, or any other value, refuses startup. See [docs/messaging-scope.md](messaging-scope.md), "Sync to the engine" |
| `SELFHOST_TEAM_SYNC_BACKFILL` | Optional `true`/`false`, default `false`: at startup and every 10 minutes, turn team sync on (`single_team`, recorded in history at that instant, directory synced) for each workspace that has no session-audience setting row, as an owner's `PATCH .../session-audience {"teamSync": true}` would. A workspace with a row, explicit `false` included, is never changed. Batched, one replica at a time, deleted or deleting workspaces skipped; logged as `[session-audience] team-sync backfill`. Runs only where per-session access is configured. Any other value refuses startup. See [docs/team-scoped-sessions.md](team-scoped-sessions.md), "Backfilling existing workspaces" |
| `SESSION_ERASE_API_URL`, `SESSION_ERASE_API_SECRET` (or `_FILE`) | Internal origin and dedicated secret (at least 32 bytes) of the session pipeline's per-session erase. Unset, the session hard-delete routes answer 501. See [docs/session-erasure.md](session-erasure.md) |
| `SELFHOST_DESKTOP_FEED_SIGNER` / `SELFHOST_DESKTOP_FEED_STORAGE` | Optional, set together: turn on the signed Desktop release feed (`/api/v1/desktop/feed/*`). Signer `awskms` (or `memory`, tests and development only), storage `s3`, `gcs` (or `memory`). Unset: the feed routes answer 404. See [docs/desktop-feed.md](desktop-feed.md) |
| `SELFHOST_DESKTOP_FEED_KMS_REGION` / `SELFHOST_DESKTOP_FEED_KMS_KEY_ALIASES` | `awskms`: region (default `AWS_REGION`) and a JSON object of profile id to KMS alias, one Ed25519 key per profile. Credentials: the standard AWS chain: static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, container credentials (EKS Pod Identity, ECS task role), web identity (EKS IRSA), then the EC2 instance role via IMDSv2 |
| `SELFHOST_DESKTOP_FEED_KEY_LABEL` | The `key_id` label, default `k1` for `awskms` |
| `SELFHOST_DESKTOP_FEED_S3_BUCKET` / `_S3_REGION` / `_S3_PREFIX` | `s3`: private bucket without dots, its region (default `AWS_REGION`, then the KMS region) and key prefix (default `desktop-feed`) |
| `SELFHOST_DESKTOP_FEED_GCS_BUCKET` / `_GCS_PREFIX` | `gcs`: private bucket and object prefix (default `desktop-feed`). Credentials: the metadata server only (GKE Workload Identity, or the attached service account); signed download URLs need `roles/iam.serviceAccountTokenCreator` on the service account itself |
| `SELFHOST_DESKTOP_FEED_SITE_PROFILES` | Optional comma list of `<profileId>:<ownerOrgId>` entries: profile ids, pinned to the only organization that may register them, offered to every workspace on the deployment and downloadable without signing in through `/api/v1/desktop/site-downloads`; publishing and administration stay with the owning organization. Ids must match `^[a-z0-9]{1,32}$`, owners must be UUIDs. See [docs/desktop-feed.md](desktop-feed.md#site-wide-profiles) |
| `SELFHOST_DESKTOP_FEED_PUBLISHER_TOKEN_HASHES` | Optional JSON object of profile id to token sha256 hex digests, for publisher tokens (`sh_dfp_...`) provisioned through env; tokens can also be minted through the admin routes |
| `SELFHOST_HISTORY_UPLOAD_DIRECT` | Direct-to-S3 session upload credentials (`POST .../relayhistory/upload-credentials`): `off` (default), `allowlist` or `on`. Off: the route answers 404 `history_upload_direct_off`. See [docs/sessions-read-api.md](sessions-read-api.md) |
| `SELFHOST_CAPTURE_POLICY_UPLOADS` | Capture policy revision check on `POST .../relayhistory/upload-credentials`: `report` (default) logs a request naming no or an older policy revision (`X-Agent-Relay-Capture-Policy-Revision`) and answers it; `enforce` refuses it 409 `capture_policy_stale`. Only when the organization's policy sets a key. See [docs/capture-policy.md](capture-policy.md) |
| `SELFHOST_DEFAULT_SHARING_MODE` | Deployment default capture sharing mode: `all`, `new` or `selected`; unset (default) serves none. Served per caller when the organization has not saved a `sharing_mode`; never stored and never moves a revision. An invalid value stops Control at start. See [docs/capture-policy.md](capture-policy.md) |
| `SELFHOST_SHARING_MODE_OVERRIDE_ROLES` | Comma-separated organization roles that are never locked on sharing mode: `owner` and/or `admin`; unset (default) locks every role. Their policy omits `sharing_mode`, and the v2 document serves the effective mode in `capture.defaults`. An invalid entry (including `member`) stops Control at start. See [docs/capture-policy.md](capture-policy.md) |
| `SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES` | Comma-separated organization roles that are never locked on who controls uploading: `owner` and/or `admin`; unset (default) locks every role. Their policy omits `upload_control` and `oops_window_seconds`. An invalid entry stops Control at start. See [docs/capture-policy.md](capture-policy.md) |
| `SELFHOST_HISTORY_UPLOAD_ALLOWLIST` | `allowlist` mode: comma-separated user ids (required); ignored for `on` |
| `SELFHOST_HISTORY_UPLOAD_BUCKET` / `_REGION` / `_KEY_ROOT` | Pipeline bucket, its region (default `AWS_REGION`) and the shared key root (default `96bulls`) |
| `SELFHOST_HISTORY_UPLOAD_ROLE_ARN` / `_KMS_KEY_ARN` | AWS S3 (no endpoint): upload role Control assumes (role chaining, 1 h sessions) and the KMS key every upload must use. With an endpoint the role must be unset and the key is an optional opaque key id |
| `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT` / `_INTERNAL_ENDPOINT` | Optional S3-compatible store (for example bundled MinIO): the origin upload clients reach (path-style presigned URLs only; `kind: sts` answers 501) and, optionally, the in-cluster origin Control reads privacy journals through (default: the public endpoint) |
| `SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` (or `_FILE`) | Static keys of the S3-compatible store's dedicated issuer user, required with `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT` and unset otherwise. Used only by the upload issuer; the process-wide AWS credential chain is untouched |
| `SELFHOST_HISTORY_UPLOAD_WITNESS_KEY` (or `_FILE`) | Privacy witness HMAC key: base64url of 32 random bytes (must decode to at least 32 bytes), shared with the pipeline consumer |
| `SELFHOST_HISTORY_UPLOAD_MAX_OBJECT_BYTES` | Per-object cap reported to clients, default 2097152 (1024 to 104857600) |
| `SELFHOST_TELEMETRY_LEVEL` | Telemetry: `off` (default when unset), `errors`, or `full`. See [docs/telemetry.md](telemetry.md) for this and the other `SELFHOST_TELEMETRY_*` settings |
| `PORT` | Listener port, default `3000` |
| `SELFHOST_AMP_ENABLED` | Optional `true` turns on Amp control (default `false`). Off: every Amp route answers 404 `{"error":"Not found"}` before authentication and no outbox worker runs. See [docs/amp.md](amp.md) |
| `SELFHOST_REPLICAS_ENABLED` | Optional `true` turns on the Replicas agent bridge (default `false`). Off: every Replicas bridge route answers 404 `{"error":"Not found"}` before authentication and no Replicas MCP tool is registered. See [docs/replicas.md](replicas.md) |
| `SELFHOST_REPLICAS_IDENTITY_ISSUER` | Optional https issuer for Replicas `workspace_identity` tokens accepted by `POST /api/v1/replicas/mcp` (default `https://api.replicas.dev`, no trailing slash, query or credentials). Keys come from its discovery document on the same origin. See [docs/replicas.md](replicas.md) |
| `SELFHOST_REPLICAS_SYNC_INTERVAL_SECONDS` | Optional seconds between periodic Replicas environment syncs (default `60`, minimum `30`, lower values are raised to 30, `0` turns it off). Runs at startup and then on the interval for every Replicas connection whose all-environments default is on. See [docs/replicas.md](replicas.md) |
| `SELFHOST_MCP_OAUTH` | Optional, default on. Hosted MCP OAuth connectors; `off`, `false` or `0` disables them (`on`/`true`/`1` enables; other spellings fail start-up). A missing or partial signing-key set, invalid key material or an unreadable MCP OIDC `_FILE` leaves the server running (routes answer 501 `mcp_oauth_unavailable`); a value supplied both directly and via `_FILE` still fails start-up. See [docs/mcp-oauth.md](mcp-oauth.md) |
| `RELAY_MCP_DIAGNOSTIC_KEYS_LOG` | Optional, default off. Only `1` enables one JSON log line per authenticated incoming MCP `tools/call`, before request-field rewriting. Fields: `event: "mcp_request_context_keys"`, `header_names` (lowercase, sorted), `meta_keys` (sorted `{path,type,string_length?}` entries for `params._meta`, including dotted nested object paths and array indices; string lengths count UTF-16 code units), `tool`, `oauth_connector_kind` (from `connector-kind.ts`, or `null` without OAuth), `has_openai_session` and `has_claudecode_tool_use_id` (own-key presence in `_meta`). Header values, metadata values, RPC IDs and arguments are excluded. This observes request shape only; it does not establish a trusted chat identity. Unset after diagnostic capture. |
| `SELFHOST_MCP_EVENTS` | Optional, default off (`on`/`true`/`1` or `off`/`false`/`0`). Mounts the ChatGPT Relay Events OAuth resource. See [docs/mcp-oauth.md](mcp-oauth.md) |
| `SELFHOST_MCP_EVENTS_PUMP` | Optional, default off, same spellings. Starts the ChatGPT Relay wake worker. `on` requires `SELFHOST_MCP_EVENTS=on` |
| `SELFHOST_MCP_PROVIDER_EVENTS_TOKEN` | Optional dedicated internal publisher credential for GitHub and Slack events. Requires working hosted OAuth and `SELFHOST_MCP_EVENTS=on`. Supports `_FILE`. With OAuth and Events on, a configured token shorter than 32 bytes or reused from another service fails startup. |
| `SELFHOST_GROK_ROUTINES_CLOUD_COPY` | Optional, default off, same spellings. Grok Bot routines use Agent Relay Cloud's copied prompt, polling mode, encrypted event log and per-message wakes (migration `0093`). See [docs/grok-bot.md](grok-bot.md#cloud-copy-mode-selfhost_grok_routines_cloud_copy) |
| `SELFHOST_GROK_DYNAMIC_PROMPT` | Optional, default off, same spellings; `on` requires `SELFHOST_GROK_ROUTINES_CLOUD_COPY=on` or start-up fails. The pasted Grok routine prompt becomes a bootstrap that calls `get_agent_rules` on every run. See [docs/agent-rules.md](agent-rules.md) |
| `AMP_TRANSPORT_ORIGIN` / `AMP_TRANSPORT_TOKEN[_FILE]` | Optional, set together. Bare https origin of the persistent Amp process service and its bearer (at least 32 bytes); calls go to `POST /v1/internal/amp/operation`. Unset: every Amp operation answers 503 `amp_transport_not_configured` |
| `SELFHOST_AMP_INTERNAL_SECRET` | Optional (`_FILE` supported), at least 32 bytes. Bearer for `POST /api/v1/internal/amp/job` (scheduler sweeps and inject jobs). Unset: that route answers 404 |
| `SELFHOST_AMP_WORKER_INTERVAL_MS` / `SELFHOST_AMP_LEASE_MS` | Outbox drain interval, default 5000 (250-600000), and delivery lease, default 120000 (1000-3600000). An expired lease becomes `unknown` and is never resent |
| `HOST` | Listener address, default `0.0.0.0` |

**Upgrade note (client address).** Per-IP limits and the password lockout now use the TCP peer address unless `SELFHOST_TRUSTED_PROXIES` is set. Deployments behind a proxy must set `SELFHOST_TRUSTED_PROXIES` to the number of proxy hops that append to `X-Forwarded-For` (`1` only for a single such proxy, such as the Helm chart's ingress, with direct pod or Service access restricted); otherwise every client shares the proxy's bucket, and the server logs one warning when it sees `X-Forwarded-For` with `0` trusted hops (per-IP limits, including the password IP lockout, use the socket address). With password sign-in enabled the variable must now be set explicitly, even to `0`, or the server refuses to start; `1` is correct for a Helm install only when the chart's ingress is the single proxy and direct access to the pod or Service that bypasses it is restricted. `X-Real-IP` is no longer read.

Sensitive variables also accept a mutually exclusive `_FILE` form. The API
server reads `DATABASE_URL_FILE`; `agent-relay-selfhost-migrate` reads only
`DATABASE_MIGRATIONS_URL_FILE`. It never falls back to the runtime credential,
and the server never reads the migration credential.
The migrate command rejects a runtime role that is the connected migration
owner, and never grants that role access to `control_schema_migrations`.

The two public service origins are intentionally separate from their internal
counterparts. They must be bare HTTPS origins on multi-label public DNS hosts;
IP literals, single-label names, credentials, paths, query strings, fragments,
and special-use names such as `localhost`, `.local`, `.internal`, and
`.example` are rejected. Relaycast and History fetches use the internal
URLs. Workspace resolution returns `RELAYCAST_PUBLIC_URL`; History read tokens
are bound to `SESSION_READ_API_PUBLIC_URL` as their audience, and issued
sessions return it as `baseUrl`.

### RelayHistory (sessions pipeline)

History in a self-hosted install is served only by the sessions pipeline: its
read API and its session ingest edge, on one public origin. The standalone
RelayHistory service and RelayAuth were removed. Startup refuses
`RELAYAUTH_URL`, `RELAYAUTH_API_KEY` (and `_FILE`), `RELAYHISTORY_READ_API_URL`
and any `RELAYHISTORY_BACKEND` other than `native` by name; see
[docs/sessions-read-api.md](sessions-read-api.md) for the exact messages
and the pipeline-side configuration.

Required: `SESSION_READ_API_URL` (internal HTTP(S) origin),
`SESSION_READ_API_PUBLIC_URL` (bare public HTTPS origin), `SESSION_READ_API_SECRET`
or its mutually exclusive `_FILE` form (at least 32 bytes), and
`RELAYCONTROL_INTROSPECT_SECRET`. `SELFHOST_RELAYHISTORY_AUDIENCES` must
include the public origin (it does by default). Use a dedicated
Control-to-reader secret; it is never sent to clients. Control's History probe is
`${SESSION_READ_API_URL}/healthz`.

Before applying migration 0062 to a database that may contain imported Cloud
metadata, run `scripts/preflight-0062-cloud-identity-security.sql` read-only.
Every query must return zero rows; its remediation column names the required
origin or slug cleanup. Migration 0062 repeats the checks and refuses with the
offending row ids before it replaces any constraint or index.

The session read API credential handoff:

- `POST /api/v1/workspaces/{workspace}/session-read/session`, body `{ label? }`.
- `POST /api/v1/workspaces/{workspace}/session-read/refresh`, body `{ refreshToken }`.

Both also accept the `/cloud` prefix.

`SESSION_SEARCH_AGENT_TOKENS=true` (default false) reads `@name` tokens in API and MCP search text as agent filters. Enable it once the session backend's agent catalog is ready; until then those tokens stay ordinary search text. The explicit `agent` parameter does not need this setting and answers 501 `agent_filter_not_ready` until the backend is ready.

`SESSION_READ_API_MCP_READS=true` (default false) gives MCP session reads their own per-user read pair. MCP obtains and refreshes the calling user's pair through Control, validates its user/organization/workspace, audience and `rth:read` scope, and uses the returned reader URL. Only `rth_at_read_` access tokens reach read routes; the MCP reader client has no internal issuer or service credential. Unsupported views (501) remain unavailable. A refused refresh requires reauthentication; an unavailable refresh retains the pair for a same-reader retry. When the setting is off, MCP reads use the dashboard read path below, which is the same read API, so cursors stay valid either way. With the setting on, Control calls its own
`SELFHOST_PUBLIC_URL` handoff route and then `SESSION_READ_API_PUBLIC_URL` from
inside the cluster, so both public origins must resolve and accept connections
from the Control process itself (an ingress that does not hairpin fails the
exchange with an upstream error); the default off path needs only the internal
`SESSION_READ_API_URL`.

Control authenticates the user, refuses unexchanged Desktop handoffs, checks
live workspace membership and `rth:read` on every issue and refresh, and
requests credentials from the read API. The read API issues, stores, rotates,
revokes and verifies its own opaque tokens. Control neither creates nor
persists reader tokens. Caller-supplied tenant, audience, scope and URL fields
are rejected. The response's identity, audience, read-only scope, token format
and expiry are validated before credentials are returned with `Cache-Control:
no-store`. Each user/workspace may request credentials 30 times per minute.

Bearer-authenticated clients receive `{ baseUrl, sessionId, userId, orgId,
workspaceId, audience, scopes: ["rth:read"], accessToken,
accessTokenExpiresAt, refreshToken, refreshTokenExpiresAt, tokenType: "Bearer" }`.
Refresh requires both a current Control access token and the reader refresh
token. The reader binds and atomically rotates that token for the authorized
identity. A rejected refresh requires sign-in again; an unavailable reader
fails closed without returning upstream bodies.

Browser cookie clients call `/cloud/.../session` with JSON and the dashboard
or API `Origin`. They receive only the access credential; both refresh fields
are omitted. After expiry they request a new session through Control, checking
membership again. Cookie requests to `/refresh` are refused. No refresh token
custody or reader token storage is added to Control.

The internal reader contract is `POST /internal/v1/session-read/sessions` or
`/internal/v1/session-read/sessions/refresh`, authenticated by the dedicated
secret. Control supplies `{ userId, orgId, workspaceId, audience, scopes:
["rth:read"], label? }`, with `refreshToken` instead of `label` on refresh.
With `SESSION_READ_MINT_INCLUDE_ROLE=true` (default false) the body also
carries `role: "owner" | "admin" | "member" | "guest"`, the caller's live organization
role ([docs/sessions-read-api.md](sessions-read-api.md#read-credentials)).
`reader_kind: "browser" | "device" | "mcp"` is added for ordinary reads when
`SESSION_READ_MINT_INCLUDE_READER_KIND=true`; unset, it is sent exactly when
`SELFHOST_RELAYGATE_PUBLIC_URL` is set, and `false` omits it. A site that
routes only the internal session read API through relaygate, without a public
relaygate URL, sets it to `true` so that relaygate policy rules using
`readerKinds` can match; with `false` (or unset without a relaygate URL) such
rules match nothing
([docs/sessions-read-api.md](sessions-read-api.md#read-credentials)).
Relay Share's owner-scoped read uses the fixed server-side kind `share` when
this field is enabled; it is not selectable by a caller. Set up the gate route,
then its `share` read policy, then enable Share in Control. Without a gate
policy or proof route, explicit permanent refusals report `share_unsupported`.
The reader returns the bearer response above without `baseUrl`; Control sets
that from configuration. Keep these internal routes off public ingress.

`POST /api/v1/workspaces/{workspace}/relayhistory/session` (and the `/cloud`
alias) takes `mode`:

- `read`: the read API handoff above, same response.
- `sync` (default): bearer clients holding `rth:sync` only. Control
  introspects the caller's own `sh_at_` token for the public origin and hands
  it back unchanged as the upload credential for the ingest edge: `{ baseUrl,
  accessToken, accessTokenExpiresAt, refreshToken: "native_ingest_no_refresh",
  refreshTokenExpiresAt, tokenType: "Bearer", scopes: ["rth:sync"], orgId,
  workspaceId }`, expiring with the token (at most 15 minutes). Nothing is
  minted and no upstream is called. `refreshToken` is a fixed placeholder; the
  edge refuses refresh, and Desktop renews through this route.

The ingest edge verifies every upload by calling
`POST /internal/v1/auth/introspect` with `RELAYCONTROL_INTROSPECT_SECRET`,
the public origin as `aud`, and the workspace. `workspace` is optional:
absent or null, the answer's `workspace` (the token session's only
workspace) is authoritative; present, it must be a non-empty string equal
to the session's workspace (an empty string or another type is a 400).
relaycontrol answers from the token session row on every call (no cache):
active with the user, organization, workspace, scopes, `iat`/`exp` and a
`token_id` that changes on every refresh, or inactive with one reason in this
order: `wrong-kind`, `unknown`, `revoked`, `expired`, `audience`,
`workspace`. The edge may also send `machine`, the caller's claimed machine (a
Relaycast node id, as claimed through `POST /api/v1/fleet/nodes/claim`;
malformed is a 400). Only after the token checks pass, relaycontrol answers
active with `machine_id` set to it when the token's user claimed that node in
the token's workspace, else inactive with `machine_not_owned` (another user's
claim in this workspace), `machine_workspace_mismatch` (claimed only in
another workspace) or `machine_unclaimed`. Without `machine`, `machine_id` is
null and the edge refuses writes. The edge takes the machine id only from
this answer. Revoking or refreshing the access token makes the next
introspection fail.

`GET /api/v1/workspaces/{workspace}/relayhistory/origin` (and the `/cloud`
alias) answers `{ workspace, origin, audience }` for a caller authorized like
the session route: `origin` and `audience` are both the public History
origin, the value sessions are bound to. It is read-only and
throttle-independent: nothing is issued, History is not called, and it shares
no state with session issue/renew, so Agent Relay Desktop uses it for
site-push admission and cold-process delete/revoke lookups. It accepts the
user sessions the session route accepts (device session, exchanged Desktop
handoff, `/cloud` browser cookie) except an unexchanged Desktop sign-in
handoff, which answers 403 `handoff_not_exchanged`; service, bootstrap,
workspace API, revoked and expired tokens answer 401. A workspace in the
token's own organization that the caller is a member of, but the token is not
bound to, answers 403 `forbidden`; any workspace outside the token's
organization (even one the same person belongs to) or unknown answers 404
`workspace_not_found`.

Fixed session reads under `/cloud/api/sessions` cache a read API token per
caller token session, renewed on its own refresh lineage, so a refreshed or
revoked caller token never reuses another session's read token. Views the
read API does not serve answer 501 `unsupported_by_backend`; an expired cursor
answers 410 `cursor_expired`.

## Run

From the repository:

```sh
npm run build
npm run migrate
npm run start
```

Published images are available at `ghcr.io/agentworkforce/relay-control`
(pin a release tag or, better, an `image@sha256:...` digest). To build the
production image yourself, use the repository root as context:

```sh
docker build -t agent-relay-selfhost-api .
```

Repository maintainers can publish a multi-architecture GHCR release with the
manual **Release relay-control image** workflow. Dispatch it from `main` with a
unique lowercase release tag, the exact selected commit SHA, and the
`publish-relay-control` confirmation. The publishing job uses the protected
`selfhost-api-release` GitHub Environment; repository administrators must
configure its required reviewers before the first release.

The workflow publishes `linux/amd64` and `linux/arm64` manifests to
`ghcr.io/<repository-owner>/relay-control`. It refuses to overwrite the release
tag or its `sha-<commit>` tag, and reports the resulting digest in the run
summary. The legacy `selfhost-api` image name is deprecated and receives no new
releases. Deploy by the `image@sha256:...` reference when
immutability matters. BuildKit SBOM and max-mode provenance attestations are
attached where GHCR supports them. The workflow only publishes this standalone
image; it does not invoke or modify the hosted Cloud deployment.

### Verifying image provenance

Each release also carries a signed Sigstore provenance bundle (GitHub artifact
attestation) for the published index digest. Verify it with
the GitHub CLI, using the digest from the run summary:

```sh
gh attestation verify oci://ghcr.io/agentworkforce/relay-control@sha256:<digest> --owner AgentWorkforce
```

Images published before signed attestations were added, including `0.4.0`
(`sha256:f57b2da3fae1615790aeffbb01bad0b85fa30ee5c239bd892d9322bf1ff84dce`),
have no signed attestation; they carry only the unsigned BuildKit SBOM and
provenance statements, so `gh attestation verify` fails for them.

The image runs as an unprivileged user. In production, run
`agent-relay-selfhost-migrate` as a one-shot job with only
`DATABASE_MIGRATIONS_URL_FILE`, then run the server with only
`DATABASE_URL_FILE`.

## Bootstrap

### Isolated real-Engine development

On POSIX hosts, the local `scripts/dev-server.ts` harness can exercise the real device-auth and
node-claim handlers against a separately owned loopback Engine. Set
`DEV_CONTROL_CONFIG_FILE` to an owner-only regular JSON file (for example, mode 0600) with
`relaycastOrigin` (a bare loopback HTTP origin), `bootstrapToken` (32-64 random
bytes encoded as hex), and `encryptionKeyHex` (32 random bytes encoded as hex).
Generate these credentials separately with a secure random generator; repeated-byte
placeholders are refused, but format checks do not prove randomness. Keep the file
outside Git. Start with a fresh private `DEV_PGLITE_DIR` and an unused `PORT`:

```sh
DEV_CONTROL_CONFIG_FILE=/absolute/private/control.json \
DEV_PGLITE_DIR=/absolute/private/control-db PORT=3101 \
npx tsx scripts/dev-server.ts
```

This mode refuses unmarked nonempty databases, including fixture databases. A
private sibling marker binds a new database to its Engine origin and credential
configuration; matching normal HTTP-created tenants survive restarts. A different
configuration requires a fresh database, and fixture mode cannot open a marked one.
Windows is refused because this harness does not implement its ACL/reparse-point
protections. This mode creates no fixture organization, owner or workspace. Use the normal
HTTP bootstrap endpoints below with the private bootstrap bearer and the real
Engine-issued workspace credential, then the normal device start/approve/token
flow. Claims still verify the actual node token against that Engine and check
workspace membership. Claim response logs contain only status and UTC time,
without headers, bodies, credentials or tenant/node identifiers. The harness
binds only to loopback and refuses
`NODE_ENV=production`. Hosted configuration validation and claim handlers are
unchanged. History remains unconfigured in this harness; this composition does
not qualify session-history ingestion or reads. Without the explicit file, the
existing fixture-backed development mode is retained.

Before the native consume check tracked in [Relay #2344](https://github.com/AgentWorkforce/relay/issues/2344),
verify the separately supplied Engine fixture and Control workspace through their
normal read-only HTTP seams:

```sh
DEV_WORKSPACE_PROOF_FILE=/absolute/private/workspace-proof.json \
npx tsx scripts/verify-dev-workspace.ts
```

The proof file must be an owned regular file with no group/other permissions
(for example, mode 0600), containing exactly these seven fields and no extra fields:
`controlOrigin`, `engineOrigin`, `engineWorkspaceId`,
`engineWorkspaceKey`, `controlBootstrapToken`, `organizationId`, and
`controlWorkspaceId`. Use the isolated Engine owner's issued workspace ID/key
and the IDs returned by normal Control bootstrap; keep this file outside Git.
Private files keep credentials out of command arguments and environment dumps.
Both origins must be bare loopback HTTP origins; never point this command at
shared Cloud. The command authenticates `GET /v1/workspace` with the supplied
Engine key, requires its issued ID to match, then authenticates Control's normal
workspace-list endpoint and requires the same binding. It follows no redirects,
creates no tenants or agents, changes no configuration, and prints only the
binding outcome. This is a configuration seam check, not node acceptance,
native consumption, sender reconnect, or live device proof.

Set `SELFHOST_BOOTSTRAP_ORG_NAME`, `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` and
`RELAYCAST_INTERNAL_SECRET`, and configure a sign-in method (OIDC or email
links): on first start the API creates the organization, its owner and a
`Default` workspace bound to a fresh Relaycast workspace, and the admin signs
in at `/login`. Teammates are invited from the dashboard (Settings > Members).
[docs/identity.md](identity.md) covers sign-in, invites and roles.

The manual path below remains available as the operator break-glass.

Create the first tenant with the bootstrap bearer:

```sh
curl -X POST "$SELFHOST_PUBLIC_URL/api/v1/organizations" \
  -H "Authorization: Bearer $SELFHOST_BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme","ownerEmail":"owner@acme.example","ownerName":"Owner"}'
```

Then create a workspace under the returned organization ID. A Relaycast key is
required and encrypted before storage:

```sh
curl -X POST "$SELFHOST_PUBLIC_URL/api/v1/organizations/$ORG_ID/workspaces" \
  -H "Authorization: Bearer $SELFHOST_BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Default","relaycastApiKey":"rk_live_..."}'
```

The bootstrap bearer can approve the first device code by supplying the
returned owner and workspace IDs. After that, user access tokens can approve
additional devices for their own identity.

### Approving a device (Agent Relay Desktop, CLI)

`POST /api/v1/auth/device/start` returns
`verification_uri = $SELFHOST_PUBLIC_URL/cloud/api/v1/auth/device/approve` (under
`/cloud/api` so it reaches this service on a shared dashboard origin too). Opening
it redirects (303) to the dashboard approval route
`$SELFHOST_DASHBOARD_URL#/device?user_code=...`. A signed-out person goes through
`/login?next=...` and returns there. The dashboard looks the code up (`action:
"lookup"`: client name, Desktop host name, target workspace), and the person
approves or denies it with their session cookie. Cookie decisions must be JSON
from the dashboard or API origin (CSRF check); the session's workspace is the
target.

The token endpoint returns `api_url: <site>/cloud` and refresh returns `apiUrl`
with the same value, matching hosted Cloud. Agent Relay Desktop refuses any other
value, and requires `verification_uri` to be on its site. `<site>` is the
configured origin the request arrived on: `SELFHOST_DASHBOARD_URL`'s origin when
the request's Host is the dashboard host (which also serves `/cloud/api`),
otherwise `SELFHOST_PUBLIC_URL`. A Host that matches neither falls back to
`SELFHOST_PUBLIC_URL`; it is never echoed. So a Desktop built for either origin
signs in. The same rule applies to `verification_uri`, the browser handoff's
`api_url` and the desktop session's `apiUrl`.

Desktop opens its browser links (session "View on web", settings, downloads) as
`<site>/cloud/dashboard/...` or `<site>/dashboard/...`. When
`SELFHOST_DASHBOARD_URL` has a different origin from `SELFHOST_PUBLIC_URL`, a
GET or HEAD to those paths on the API host answers 302 to the matching dashboard
route (`src/dashboard-links.ts`); the target is always the configured dashboard
origin. A Desktop session link carries no `source`, so it opens
`?session=<id>` and the dashboard shows the session list.

Rate limits match hosted Cloud and are per process: device start 10 per 5 minutes
and token polling 120 per minute per client address (the TCP peer, or the
`X-Forwarded-For` entry chosen by `SELFHOST_TRUSTED_PROXIES`), and approval 30 per 5 minutes per signed-in user. Desktop's PKCE proof
fields are accepted but not enforced (self-host has no Desktop-authority grant).

See `openapi.yaml` (also served at `/openapi.yaml`) for the exact contract.

### Browser sign-in (Agent Relay Desktop welcome screen)

Desktop's GUI signs in with hosted Cloud's browser flow, not the device flow:
it opens `$SELFHOST_PUBLIC_URL/cloud/api/v1/cli/login?redirect_uri=http://127.0.0.1:<port>/callback/<state>&state=<state>&client=desktop&workspace_selection=desktop&code_challenge=<S256>&code_challenge_method=S256[&desktop_host_name=<host>]`
(or hosted's `/cloud/api/auth/google/start` and `/cloud/api/auth/microsoft/start`
with `next=/api/v1/cli/login?...`, which here land on the `/login` chooser
with the inner parameters kept, never on one provider; only the Microsoft
start goes to `/login/microsoft/start`, when `SELFHOST_MICROSOFT_*` is
configured). A signed-out browser goes through `/login` and
returns. With a session cookie the API issues a 15-minute handoff access
token bound to the challenge and redirects to the loopback `redirect_uri`
with `state`, `access_token`, `access_token_expires_at` and
`api_url=<site>/cloud` (see above); no refresh token is placed in the URL.
When the sign-in names its host, a same-origin consent page asks the person
to approve "Agent Relay Desktop on <host>" first (single-use consent token
stored as a shared database row, so any replica may receive the post; Origin
and Fetch Metadata checked). Desktop then redeems the handoff once at
`POST /cloud/api/v1/auth/desktop/session` with `codeVerifier`, receiving a
renewable access/refresh pair in the same token family. Rate limits match
hosted: 30 per minute per client address on both routes.

Self-host has no Desktop-authority grant: approving a named host records
nothing beyond the session itself. A session is bound to one workspace, so a
`workspace` parameter naming another is refused (403).

### Desktop sign-in through an edge router

Some deployments are reached through an edge router on a third site origin
that forwards `<site>/cloud/...` here. Those requests arrive with this
service's own Host, so the rule above would name the API or dashboard origin,
and a Desktop that signed in through `<site>` would refuse the answer. Set
`SELFHOST_ROUTED_SITE_URL` to that site's https origin (no path, query,
fragment or credentials).

The rule: when the request carries exactly one `x-original-host` header whose
value, trimmed and lower-cased, equals the host of `SELFHOST_ROUTED_SITE_URL`,
these answers name `SELFHOST_ROUTED_SITE_URL` instead of the Host-selected
origin:

- the browser handoff's loopback redirect `api_url` (`GET`/`POST /cloud/api/v1/cli/login`;
  the redirect target itself is still the loopback `redirect_uri`)
- `apiUrl` from `POST /cloud/api/v1/auth/desktop/session`
- `apiUrl` from `POST /cloud/api/v1/auth/desktop/workspaces`
- `verification_uri` and `verification_uri_complete` from `POST /cloud/api/v1/auth/device/start`
- `api_url` from `POST /cloud/api/v1/auth/device/token`
- `api_url` from `POST /cloud/api/v1/auth/enrollment/token`
- `apiUrl` from `POST /cloud/api/v1/auth/token/refresh`

A repeated header or one naming any other host falls back to the
Host-selected origin. Nothing else uses the setting: emailed sign-in and
password links carry one-time tokens and keep the Host-selected origin, OIDC
redirect URIs are registered per origin, the MCP endpoint URL is unchanged,
and browser origin checks and cookies are unchanged. A browser sign-in page
reached through that router is therefore not covered by this setting: the
Desktop consent form, like every cookie-authenticated write, still admits
only the API and dashboard origins, so a consent posted from the routed site
is refused. The device and enrollment-key sign-ins and every session-bearer
call are covered.

The header only selects a configured value and is never echoed. A caller that
reaches the service directly and sends the header itself only receives the
operator-configured public origin in its own response; that origin scopes no
cookie, is never the target of a redirect this service sends and is not
stored. The router must
overwrite `x-original-host` with its own site's host rather than pass a
client's copy through.

### Several public host sets

An operator can put a second public host set (another load balancer, same
routes) in front of one deployment; its requests arrive with the new Host
header. List each extra set in `SELFHOST_EXTRA_SITES`:

```
SELFHOST_EXTRA_SITES=https://app.public.example.com|https://api.public.example.com, https://one.example.net|https://one.example.net
```

Each comma-separated entry is `<dashboard origin>|<API origin>`; whitespace
around entries and around `|` is ignored. Both sides must be https origins
without credentials, path, query or fragment, and may be the same origin (a
single-host site). At most 8 entries. A host belongs to one site only:
startup fails when an extra host equals the host of `SELFHOST_DASHBOARD_URL`,
`SELFHOST_PUBLIC_URL`, `SELFHOST_ROUTED_SITE_URL` or another entry's host.
Errors name the entry by position and never echo it.

For each extra site:

- both origins join the browser origin allowlist (sign-in forms, Desktop
  consent, every cookie-authenticated write and the MCP Origin check);
- a request arriving on either host gets that host's origin wherever the
  answer is Host-selected (the Desktop/CLI sign-in answers listed above,
  emailed sign-in and password links, OIDC and Microsoft redirect URIs
  without a fixed redirect URL);
- `GET /cloud/api/v1/auth/device/approve` and the Desktop dashboard links
  (`/dashboard/...`, `/cloud/dashboard/...`) redirect to the site's own
  dashboard (the `SELFHOST_DASHBOARD_URL` path on the extra dashboard origin);
- an integrations connect `returnTo` on its dashboard origin is accepted
  (relative values still resolve against `SELFHOST_DASHBOARD_URL`).

A Host that is not configured still answers with `SELFHOST_PUBLIC_URL`, and
the `x-original-host` rule above is unchanged and takes precedence.

These stay single-origin:

- MCP OAuth issuer, resource URLs and consent origin: always
  `SELFHOST_PUBLIC_URL` ([docs/mcp-oauth.md](mcp-oauth.md)).
- Invite links, the password page's forgot-password and register links, MCP
  citation links and the Flows run URL: the primary dashboard.
- The integrations OAuth callback URL (`SELFHOST_OAUTH_REDIRECT_URL`).
- The session read API public URL (`SESSION_READ_API_PUBLIC_URL`).
- Cookies stay host-only: each host has its own session, and signing in on
  one site does not sign the browser in on another.
- With a fixed `SELFHOST_OIDC_REDIRECT_URL` (or Microsoft redirect URL),
  sign-in through that provider only completes on that URL's host.

CORS allowlists outside this service (the edge router, relaygate and the
sessions read API) are configured in those services; add the extra dashboard
origins there as well.

### Desktop enrollment keys (no browser)

For managed rollouts an organization owner or admin mints a one-time key per
employee with `POST /api/v1/workspaces/{id}/deployment-api-tokens`
`{label, purpose: "desktop-enrollment", email, mcpConsent?, expiryDays?}`
(1-30 days, default 7). The installer exchanges it once at
`POST /cloud/api/v1/auth/enrollment/token` for the device/token response.
The key is never a bearer anywhere else. An MDM script can mint, list and
revoke its own keys with an `enrollment-operator` workspace API token
(`enrollment:mint`) instead of a signed-in admin. Contract, consent,
revocation and audit: [docs/identity.md](identity.md#desktop-enrollment-keys).

### Fleet node claims

`POST /api/v1/fleet/nodes/claim` with `{workspaceId, nodeToken}` records a
Relaycast node as the caller's computer, as hosted does for Desktop's spawn
node: the token is proven with Relaycast's `/v1/node/me` and the workspace
key's read of that node, then stored only as the owner record. A node owned by
someone else, through another workspace, or through a previous relay binding
is refused (409). `DELETE` with `{workspaceId, nodeId}` releases it (owner or
organization owner). Revoking a membership drops its node ownerships.

### Resolving a workspace's Relaycast key

`GET /api/v1/workspaces/{workspaceId}/resolve` returns the decrypted
workspace Relaycast key to a person credential with the `cli:auth` scope
(device and browser sessions carry it; any workspace role). Tokens without
`cli:auth`, workspace API tokens (`sh_wk_`), and `SELFHOST_INTERNAL_TOKEN` get
`403`; the bootstrap token gets `401`; another or departed tenant gets `404`.
Each disclosure is audited as `workspace.relaycast_key.resolved` with the
session id, never the key or token.
On a gate-only install (`SELFHOST_RELAYGATE_PUBLIC_URL` set) the key is never
returned: the answer adds `urls.relaygateUrl`, omits `relaycastApiKey`, and is
audited as `workspace.relaycast_key.withheld`. See
[docs/identity.md](identity.md#gate-only-installs-relaygate).

### Replacing a workspace's Relaycast key

`PUT /api/v1/organizations/{organizationId}/workspaces/{workspaceId}` with any
of `relaycastApiKey`, `relaycastWorkspaceId`, `name` (bootstrap bearer or an
organization owner/admin) replaces the stored, encrypted key, for a Relaycast
that was reset and re-minted. The workspace id, and so Desktop sign-ins bound
to it, stay the same.

### Re-keying Relaycast credentials

Relaycast on durable actors routes only `ar_` credentials. Before a
self-hosted Relaycast moves from `runtime.backend: postgres` to durable
actors, and after it has been switched to `credentials.format: ar` with a
keyring and a long legacy grace (legacy credentials keep verifying), run
`agent-relay-selfhost-relaycast-rekey` once as a Kubernetes Job with the
API's image, environment and Secrets. The image puts every package command
on `PATH` (`node node_modules/relay-control/dist/relaycast-rekey-cli.js` is
the same thing; from a source checkout, `npm run relaycast-rekey --`):

```sh
agent-relay-selfhost-relaycast-rekey --dry-run          # counts by table and kind, writes nothing
agent-relay-selfhost-relaycast-rekey [--workspace <id>] # re-key; prints a run id
agent-relay-selfhost-relaycast-rekey --undo <run-id>    # put the run's old values back
```

It reads `DATABASE_URL`, `RELAYCAST_URL`, `RELAYCAST_PUBLIC_URL` (optional),
`RELAYCAST_INTERNAL_SECRET` (not needed for `--dry-run` or `--purge`) and the
`SELFHOST_ENCRYPTION_*` keyring, each secret also as `<NAME>_FILE`; no secret
is accepted on the command line. It replaces, for every row (or one
workspace's rows):

| Column | Kind | How |
| --- | --- | --- |
| `workspaces.relaycast_api_key_ciphertext` | workspace key | `POST /internal/workspaces/{id}/api-key` with only `grace_ms`: Relaycast mints an `ar_ws_` key one generation up. One rotation per Relaycast workspace, stored in every row bound to it |
| `person_identities.token_ciphertext` | agent | `POST /v1/credentials/upgrade` with the stored token |
| `hosted_relay_participants.token_ciphertext` | agent | same |
| `desktop_relay_identities.token_ciphertext` | agent | same (Desktop's own upgrade of the token returns the same `ar_` credential) |
| `amp_bindings.token_ciphertext` | agent | same |
| `factory_bindings.hosted_token_envelope` | agent | same |
| `capy_bindings.token_ciphertext` | agent | same |
| `events_shims.wake_secret_ciphertext` | webhook | same, only for wake links on this Relaycast's origin |

A credential that already starts with `ar_` (or that Relaycast answers `409
credential_not_legacy`) is skipped, so reruns are safe. Each Relaycast
workspace's key is read, rotated and stored in one transaction that holds an
advisory lock for that Relaycast workspace and its rows, so overlapping Jobs
rotate it once and Control always stores the key (and generation) Relaycast
holds. The rotation and the store cannot be atomic: if the store fails after
Relaycast answered, nothing is stored, the old key still verifies for the
grace, and a rerun rotates again. Each old ciphertext is
written to `relaycast_rekey_backups` (migration 0049) in the same transaction
that swaps the new one in, and only while the row still holds the value read,
so a concurrent writer is never overwritten. A failed credential (Relaycast
error, unreadable ciphertext, concurrent change) is reported by its error code
and the others continue; the exit code is then 1 (2 for a usage or
configuration error). Output is one JSON line per credential with table,
column, row id, kind and outcome, then a summary; never a credential or
ciphertext.

The rotated-out workspace key keeps working for `--grace-ms` (default and
Relaycast's maximum: one hour). Desktops and CLIs that resolved the old key
must resolve it again after that. Legacy agent tokens keep working for
Relaycast's legacy grace.

`--undo <run-id>` is all or nothing. It first checks every backup of the run
without changing anything: the row still holds the run's value, the old
ciphertext is readable with the current keyring, workspace backups are
complete, `--grace-ms` is the full one-hour recovery window and Relaycast answers its internal API with
the secret. Any problem refuses the whole undo (exit 1; the failing rows carry
their code, the rest `undo_refused`). Then, in one transaction holding the
same locks and rows, it pushes each old workspace key back to Relaycast one
generation above the rotation and restores every ciphertext. If anything
fails, no row changes; Control's still-stored current key remains valid for
the full hour, and a key push that already landed is safe to repeat since
Relaycast treats a re-push of its live key as a no-op. Fix the cause and rerun
`--undo` inside that recovery window. A shorter (including zero) undo grace is
refused before any read or write. Rows deleted since the run are reported as `gone`. Restored agent
tokens work only while the legacy grace lasts, and restoring a workspace key
needs Relaycast to accept the old key again: a Relaycast that accepts only
`ar_` credentials refuses it, and then the undo fails without restoring
anything. Undo is meant for before the cutover.

The backups hold old Relaycast credential ciphertexts, so delete them once
the cutover is done and undo is no longer wanted:

```sh
agent-relay-selfhost-relaycast-rekey --purge <run-id>            # preview: counts only, deletes nothing
agent-relay-selfhost-relaycast-rekey --purge <run-id> --confirm  # delete the run's backups
```

The preview reports, per run, how many backed-up rows still hold the run's
new value (`live`: undo could still restore them), were rewritten since
(`changed`), no longer exist (`gone`) or were already restored by `--undo`.
Only `--confirm` deletes, and after it `--undo` for that run is impossible.
Purge does not need `RELAYCAST_INTERNAL_SECRET` and logs counts only.
Deleting a workspace deletes its backups too.

### Deleting a workspace

`DELETE /api/v1/organizations/{organizationId}/workspaces/{workspaceId}`
(bootstrap bearer or an organization owner/admin) answers `204` and removes the
workspace with its sessions, tokens, credentials, flows and workspace-scoped
audit events; the deletion is audited at organization level as
`workspace.deleted`. A workspace outside the organization is `404`. An
organization's last workspace is `409 last_workspace` unless the bootstrap
bearer deletes it, and a workspace with a Factory connection or binding is
`409 workspace_in_use`.

Stored objects are not cleaned up. The Relaycast workspace behind it stays, as
do uploaded run objects (`SELFHOST_FLOWS_STORAGE=gcs`) and the encrypted
subscription-login blobs in Postgres, GCS or S3. Control has no route to them
once the workspace is gone; use a bucket lifecycle rule for bucket storage.

## Dashboard contract

Every Desktop route under `/api/v1/*` has an identical
`/cloud/api/v1/*` alias. Bearer authentication continues to work. Browser
requests may instead use the Secure, HttpOnly, SameSite cookie issued by
`/login`; the page keeps both the device code and resulting access token out of
JavaScript and returns no access or refresh token to the browser.

The dashboard session endpoints are deliberately not a general proxy:

- `GET /cloud/api/v1/workspaces/:id/sessions` reads RelayHistory's fixed
  `/v1/sessions` path. Dashboard `since` and `until` filter last activity:
  Control maps them to the directory's `lastTsAfter` and `lastTsBefore`,
  preserving the dashboard's inclusive upper bound. A `project` pick narrows
  with `projectContains`, then retains exact recorded project IDs; continue
  `nextCursor` even if a page contains no exact matches. Project IDs over
  the reader's 200-character bound remain explicitly unsupported. `owner=me`
  lists only sessions the signed-in person uploaded; Desktop uses it to offer
  their sessions from other computers.
- `GET /api/v1/workspaces/:id/sessions/members` returns `{ members: [{ id, name }] }`
  (organization members, display names only, no email) and never reads History;
  it is meant for a dashboard that reads sessions directly from the read API.
- `GET /cloud/api/v1/workspaces/:id/sessions/:sessionId/events` forwards only
  `source` to the fixed session-events path and requests ascending order.
- `GET /cloud/api/v1/workspaces/:id/sessions/:sessionId/live?source=` (and
  `GET /api/v1/workspaces/:id/reflex/sessions/:sessionId/live` for Desktop and
  iPad) relays the read API's live stream as server-sent events. A connection
  lasts about 30 seconds and the client reconnects with the last `cursor`, so
  workspace access is checked again each time. A refusal keeps its status and
  code (404, 409, 429, 501, 503), and the client reads `/events` pages instead.
- `GET /api/v1/workspaces/:id/reflex/sessions/:sessionId/records?source=` gives
  Desktop a session's stored records, a page at a time, to continue it on another
  computer. The read API answers only the person who uploaded the session (403
  `not_session_owner` to anyone else). A refusal keeps its status and code.
- `GET /cloud/api/v1/workspaces/:id/sessions/:sessionId/summary` accepts the
  required `source` and optional `kind=short`. It returns the backend's recorded
  description, model and generation time; missing provenance is an upstream
  error, and an absent summary stays `status: empty`. With the direct read API
  configured, this read uses the caller's workspace-bound token without issuing
  a History session or falling back to another backend.
- `GET|PATCH /cloud/api/v1/workspaces/:id/sessions/:sessionId/access`,
  `POST .../access/reset` and `GET .../access/history` manage who may read one
  session when the read API is relaygate's sessions listener and read token
  mints carry the reader kind (`src/sessions/access-routes.ts`; the public
  relaygate URL is not required). The policy
  is relaygate's; `src/sessions/access.ts` validates input, resolves member
  emails to user ids and maps relaygate's answers, and the MCP tools in
  `src/mcp/session-access.ts` use the same service. Each call carries the
  person's own read token to relaygate's per-session access routes, which take
  no `workspace=` (docs/sessions-read-api.md, "Session access").

These upstream requests add `workspace=` from the tenant-authorized database
record. Caller-supplied origins, paths, workspace IDs, and credentials are
never forwarded.

## Relayflows

Flows are saved definitions (`/api/v1/flows`). Runs (`/api/v1/workflows/*`)
execute on self-registered workers that speak the same assignment protocol as
hosted Agent Relay Cloud, so the stock CLI works unchanged:

```sh
# Workspace owner/admin, from the dashboard or:
curl -X POST "$SELFHOST_PUBLIC_URL/cloud/api/v1/workers/enrollment-tokens" \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"relayflows-worker"}'
# On the worker host (or the relayflows chart in cloudWorker mode):
agent-relay cloud worker register --token "$ENROLLMENT_TOKEN" \
  --name relayflows-worker --base-url "$SELFHOST_PUBLIC_URL"
agent-relay cloud worker start --name relayflows-worker --base-url "$SELFHOST_PUBLIC_URL"
```

### Worker enrollment tokens from the command line

An operator without a workspace owner or admin session (for example someone
running a customer's install) mints, lists and revokes enrollment tokens with
`agent-relay-selfhost-worker-enrollment` inside the API pod. The image puts it
on `PATH` (`node node_modules/relay-control/dist/worker-enrollment-cli.js` is
the same thing; from a source checkout, `npm run worker-enrollment --`). It
reads `DATABASE_URL` (or `DATABASE_URL_FILE`) and, for `create --output json`,
`SELFHOST_PUBLIC_URL`; the API pod already has both.

```sh
# Find the workspace id:
kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment workspaces
# Mint a token straight into a Secret (no -t: stdout must stay clean):
kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment \
    create --workspace <workspace> --name relayflows-worker \
  | kubectl create secret generic relayflows-enrollment \
      --from-file=AGENT_RELAY_WORKER_ENROLLMENT_TOKEN=/dev/stdin
# Inspect and revoke:
kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment list --workspace <workspace>
kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment revoke --workspace <workspace> --id <token id>
```

Use the API Deployment's name in your install (for the agent-relay suite,
`<release>-relay-control`) and `-n <namespace>`.

| Command | Prints on stdout |
| --- | --- |
| `workspaces` | `{"workspaces":[{id, name, slug, organizationId, organizationName}]}` |
| `create --workspace <ws> [--name <worker>] [--tag <tag>]... [--expires-in-minutes <1..10080>] [--output token\|json]` | `token` (default): the raw token only, with no trailing newline unless stdout is a terminal. `json`: the `POST /api/v1/workers/enrollment-tokens` body (`id`, `token`, `expiresAt`, `createdAt`, `cloudUrl`, `registerCommand`, `startCommand`) |
| `list --workspace <ws>` | `{"tokens":[...]}` as `GET /api/v1/workers/enrollment-tokens`, with no token material |
| `revoke --workspace <ws> --id <token id>` | `{"id", "status":"revoked"}`; only an unused, unrevoked token of that workspace |

`<ws>` is a workspace id, or a slug or name that matches exactly one workspace
(case-insensitive); an ambiguous one lists the matching ids and mints nothing.
Tokens are minted by the same code as the dashboard route (prefix, hash,
last-4 hint, single use, and the `SELFHOST_FLOWS_ENROLLMENT_TTL_MS` default
lifetime clamped to one minute to seven days) and record no creating user
(`createdBy` is null in listings, and the worker it registers has no
`registeredBy`). Logs go to stderr as JSON lines with ids and names, never a
token; no secret is accepted on the command line. `create` warns on stderr when
`SELFHOST_FEATURES` leaves out `flows`, since registration then answers
`feature_not_enabled`. Exit 0 on success, 1 when the workspace or token is not
found, 2 for a usage, configuration or unexpected error (database errors report
their code only).

### Relayflows runs from the command line

The run routes (`POST /api/v1/workflows/run`, `/api/v1/flows*`,
`GET /api/v1/workflows/runs`) need a signed-in workspace member. An operator
without one starts and inspects runs with `agent-relay-selfhost-flows` inside
the API pod, for example to run a first test flow on a worker that is already
registered and online. The image puts it on `PATH`
(`node node_modules/relay-control/dist/flows-operator-cli.js` is the same thing;
from a source checkout, `npm run flows-operator --`). It loads the API's own
configuration (`DATABASE_URL`, the encryption keyring and the other variables
the API requires) and the `SELFHOST_FLOWS_*` variables, which the API pod
already has, and refuses to start where the API would.

```sh
# Find the workspace and check its worker is online:
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows workspaces
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows workers --workspace <workspace>
# Run a local workflow file and wait for it (-i streams stdin; never pass -t):
kubectl exec -i deploy/relay-control -- agent-relay-selfhost-flows \
  run --workspace <workspace> --file - --wait < hello.yaml
# Inspect, with the run's log, and cancel:
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows status --workspace <workspace> --run <run id>
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows status --workspace <workspace> --run <run id> --logs
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows runs --workspace <workspace> --limit 10
kubectl exec deploy/relay-control -- agent-relay-selfhost-flows cancel --workspace <workspace> --run <run id>
```

`--file -` reads the workflow from stdin, so `kubectl exec` needs `-i`. Do not
add `-t`: a pseudo-terminal mixes carriage returns and prompts into stdin and
stdout, and the command refuses to read a workflow from a terminal. Use the API
Deployment's name in your install (for the agent-relay suite,
`<release>-relay-control`) and `-n <namespace>`.

| Command | Prints on stdout |
| --- | --- |
| `workspaces` | `{"workspaces":[{id, name, slug, organizationId, organizationName}]}` |
| `run --workspace <ws> (--file <path>\|- [--file-type yaml\|ts] [--name <name>] \| --flow <flow id or name>) [--input <key>=<value>]... [--worker <id or name>] [--tag <tag>]... [--wait [--timeout-seconds <1..86400>]]` | `{runId, workspaceId, status, assignmentId, assignmentStatus, dispatchedTo, workerId, requestedWorkerId}`. Without `--wait` the run is just queued: `dispatchedTo` and `workerId` stay null until a worker claims it, even for a run pinned with `--worker` (that is `requestedWorkerId`). With `--wait`, the final state plus `exitCode`, `durationMs`, `summary`, `error` and `completedAt`, or `timedOut: true` |
| `runs --workspace <ws> [--limit <1..100>] [--status <status>]` | `{"runs":[...], totalRuns, activeRuns, failedRuns}`, newest first (default 20) |
| `status --workspace <ws> --run <run id> [--logs [--log-file <key>]]` | `{run, worker, steps, events}`: the run (status, assignment status, worker, inputs, result, error), its worker's status and last heartbeat, a step summary, and the last 20 run events. `--logs` adds `logs` with the tail (256 KiB) of `runner.log`, or of `--log-file` such as `<step>/agent.log`, and the run's other log keys |
| `cancel --workspace <ws> --run <run id>` | `{runId, status: "cancelled"}`, as the dashboard's cancel |
| `workers --workspace <ws>` | `{"workers":[...]}` as `GET /api/v1/workers` (status `online`, `offline`, `pending` or `revoked`) |
| `flows --workspace <ws>` | The workspace's saved flows, for `run --flow` |

A run is created by the same `FlowsStore.createRun` as
`POST /api/v1/workflows/run`, with trigger `operator` and no creating user
(`createdBy` is null; `workflow_runs.created_by` is nullable, so no
`--as-email` is needed). The command only queues the run; the API process
builds the assignment payload when a worker claims it, so workspace env vars,
integration tokens (through `SELFHOST_INTERNAL_TOKEN`, which only the API
needs), subscription logins and the run's Relayfile credential are delivered
exactly as for a dashboard run. A file's extension picks the file type (stdin
defaults to yaml). `--worker` takes an active worker's id, else its exact name.
`--input` values are strings recorded on the run as the API records `inputs`;
the assignment payload does not carry run inputs today (for dashboard runs
either), so a workflow cannot read them yet, and the command logs
`flows_operator.inputs_recorded_only` when they are given. They are stored and
shown in plain text: never pass a secret, and the command accepts no env
secrets. `run` warns on stderr when no online worker can claim the run (it then
waits in the queue until `SELFHOST_FLOWS_QUEUE_WAIT_MS` passes) and refuses
when `SELFHOST_FEATURES` leaves out `flows`. `run --wait` polls every two
seconds and, like the dashboard's run list, expires queue entries past their
deadline and fails work whose worker disappeared; a timeout leaves the run
going. `runs`, `workers` and `status` do the same before reading. That upkeep
is installation-wide, as the API's is; while `flows` is not selected the
commands skip it and only read. Every command is scoped
to the resolved workspace: another workspace's run is not found.

Logs go to stderr as JSON lines with ids, names and statuses, never a secret,
and stdout carries one JSON document. Run records show `hasEnvSecrets`, never
env values; `status --logs` prints what the run itself logged, as the dashboard
does. Exit 0 on success (for `run --wait`, the run completed), 1 when the
workspace, run, flow or worker is not found or a waited run failed or was
cancelled, 2 for a usage, configuration or unexpected error (database errors
report their code only), 3 when `run --wait` timed out.

`--base-url` may be the bare origin or `<origin>/cloud`; both route to the same
handlers. Protocol summary:

- `POST /api/v1/workers/register` consumes a single-use, hashed enrollment
  token and returns `{workerId, workerToken, heartbeatIntervalMs}`.
- `POST /api/v1/workers/{id}/heartbeat`, `GET /api/v1/workers/{id}/queue`
  (SSE: `ping`, `assignment`, `revoke`), `POST .../assignments/{runId}/ack`,
  `POST .../assignments/{runId}/status`, and `GET|HEAD|PUT
  .../assignments/{runId}/storage/{key}` authenticate with the worker token.
- A worker runs one assignment at a time. Work can be pinned to a worker
  (`runtime.config.workerId|name`) or require tags. Unacknowledged work is
  redelivered when the queue stream reconnects. The queue polls Postgres, so
  multiple API replicas are safe.
- The assignment payload is built at delivery time and includes the
  workspace's decrypted Relaycast key and any run `envSecrets`; envSecrets are
  stored encrypted with `SELFHOST_ENCRYPTION_KEY` and never returned by the
  dashboard API.

Workspace environment and integrations reach runs this way:

- **Delivery.** The stock worker cannot call the internal runtime contract, so
  relaycontrol resolves the workspace environment (env vars and integration
  tokens) when it builds the assignment payload for the authenticated worker
  that claimed the run. It never resolves it into the queued row.
- **Precedence.** The result merges under the run's own `envSecrets`, which
  win.
- **Redaction.** `RELAY_SECRET_ENV_NAMES` lists every delivered name.
- **Store unreachable.** If the store is unreachable, the claim is released
  and retried.
- **Warnings.** Skipped names and integration errors are recorded as a
  `run.environment_warnings` event with names only.
- **Just-in-time tokens.** A worker token can also read
  `/internal/v1/workspaces/{id}/integrations/{provider}/token`. To enable
  this, pass `runtimeCredentialVerifier: (token) =>
  flows.verifyRuntimeCredential(token)` to `createAdminModule`.
- **v1 shell steps.** The v1 runtime passes only an allow-listed environment
  to `deterministic` shell steps. Delivered values reach the runtime and agent
  steps, not arbitrary shell commands.

What the dashboard sees:

- Lifecycle events for every run (`run.queued`, `run.assigned`,
  `run.acknowledged`, `run.running`, `run.completed|failed|cancelled`), plus
  exit code, duration, summary, and error from the worker.
- Steps: the `agent-relay` worker executes the v1 relayflows runtime, which
  reports only run-level status. For those runs, YAML-declared steps are shown
  with a status inferred from the run. Runtimes that mirror progress (the
  v2 cloud-mirror contract: `local-run`, `runs/{id}/events`,
  `runs/{id}/steps/snapshot`, `runs/{id}/steps`, `runs/{id}/storage/{key}`,
  `callback`) produce reported steps, logs, and artifacts.
- Cancel withdraws queued work at once. Work already running on a worker
  cannot be interrupted over the protocol; the run is marked cancelled and
  stays cancelled.
- Resume re-queues a finished run as a linked run, optionally with
  `startFrom` (`--start-from`). The v1 runtime's `--resume` needs its own
  internal run ID, which workers do not report.

Local development without Postgres: `npx tsx scripts/dev-server.ts` runs the
API on PGlite at `http://127.0.0.1:8787` with fixed development secrets.

## Security boundaries

- Access tokens are bound to one user, organization, and workspace.
- The transport (bearer header or `/cloud` cookie) never confers authority.
  Reaching another workspace needs a capability scope fixed at issue:
  `account` (browser sessions) or `desktop:workspaces` (Desktop sessions);
  see the mint matrix in [docs/identity.md](identity.md#scope-mint-matrix).
- In multi mode the bootstrap bearer is the only credential that reaches
  every organization; each use on an organization route is audited as
  `bootstrap.access`.
- Every workspace query joins through active organization membership.
- Cross-tenant workspace lookups return `404`.
- Tokens and device codes are stored only as SHA-256 hashes.
- Refresh rotates the access and refresh hashes in one conditional update;
  both previous tokens immediately stop working.
- Relaycast keys and run envSecrets use AES-256-GCM at rest.
- Worker enrollment tokens, worker tokens, and run ingestion tokens are
  stored only as SHA-256 hashes; each worker token is scoped to one worker
  and can only read or write storage for its own active assignment.
- History read credentials returned by the read API must exactly match user,
  organization, workspace, the `rth:read` scope and the configured public
  History origin before they are returned or used.
- Token introspection requires its own secret, compared in constant time;
  only `sh_at_` access tokens are looked up, and the token, its hash, the
  secret and the request body are never logged. Imported workspace-specific
  History origins are globally unique canonical origins, HTTPS except for
  explicit loopback, and usable only when listed in
  `SELFHOST_RELAYHISTORY_AUDIENCES`. A History audience must also equal the
  token session workspace's own imported origin (or the installation default).
- Browser access/refresh tokens are never returned in HTML or JSON; only the
  opaque access credential is carried in a Secure HttpOnly same-origin cookie.

## Shared-session read audit

`list_session_summaries` is a plain MCP tool for discovering recent sessions
before opening transcripts. It returns at most 50 rows with recorded short
summaries, owners, project/repository metadata, timestamps and citation links.
`get_session_summary` reads one recorded short summary; long summaries are
explicitly unsupported until the reader supplies that contract. Both use the
existing per-user workspace reader and appear in the read audit. See
[docs/session-summaries.md](session-summaries.md) for filters and backend
requirements.

Every MCP shared-session read (search, session and context reads, timings,
open) writes an append-only `shared_session_read_audit` row: who asked, from
which calling chat (and whether a signed proof verified it), the bounded
query or requested session, and the returned sessions with their owners.
Never transcript content. Owners and admins export it as JSON or CSV with
`GET /api/v1/workspaces/:id/shared-session-read-audit`; rows are kept until an
operator deletes them. See
[docs/shared-session-read-audit.md](shared-session-read-audit.md).

## Workspace admin

Ported from the hosted dashboard's Settings (Environment, Connections, API
tokens, Organization). Differences from hosted are listed at the end.

**Roles.** Reads are open to every workspace member. Every write is owner/admin
only (hosted lets any member edit environment variables and connections;
self-host is stricter). Cookie-authenticated writes must be `application/json`.

**Environment variables** (`/api/v1/workspaces/:id/secrets`, hosted path and
shapes). `POST` creates or replaces; values are AES-256-GCM encrypted with the
`SELFHOST_ENCRYPTION_KEY` keyring and never returned again (only
`maskedValue`, first/last two characters). Records carry `createdBy`,
`updatedBy`/`setBy`, `createdAt`, `updatedAt`, and every write is audited.
Hosted validation and limits apply: names `^[A-Za-z_][A-Za-z0-9_]{0,127}$`,
values up to 32 KiB without NUL, at most 200 variables / 256 KiB per
workspace; startup-altering names and sandbox-provider credentials are refused,
and launcher-owned names (`RELAY_*`, `RELAYFILE_*`, ...) are stored but not
delivered. Scope is the workspace (hosted has no per-environment scope).

**Provider connections.** Hosted delegates OAuth to Nango. Self-host replaces
it with the customer's own OAuth app per provider, configured by the operator,
and connects just in time: the CLI (`agent-relay cloud integration connect`,
relayfile setup), flow onboarding and flow creation call `connect-session`
(any workspace member), open the provider's authorize URL, and the callback
page links back to where the user started (`returnTo`). relaycontrol runs the
authorization-code flow (PKCE where supported, single-use hashed state,
10-minute expiry), stores tokens encrypted, refreshes them on demand under a
row lock, and never returns tokens to users. There is no settings page for it.

OAuth apps are operator configuration, not a per-user action:

| Env (chart: `relay-cloud-api.integrations.<provider>.existingSecret`) | Meaning |
| --- | --- |
| `SELFHOST_OAUTH_<PROVIDER>_CLIENT_ID` | the app's client ID (`<PROVIDER>` upper-cased, `-` as `_`) |
| `SELFHOST_OAUTH_<PROVIDER>_CLIENT_SECRET_FILE` (or `_CLIENT_SECRET`) | the client secret, mounted from a Secret |
| `SELFHOST_OAUTH_<PROVIDER>_SCOPES` | optional scope override |

Existing Cloud GitHub App installations can use direct installation token
minting with `SELFHOST_GITHUB_APP_ID` and
`SELFHOST_GITHUB_APP_PRIVATE_KEY_FILE`, using the same App registration as
Cloud. The trusted importer retains the installation ID; users do not need
to reconnect. OAuth connect and callbacks continue to work; credential mode
is selected per connection row. See [GitHub App credentials](github-app-connections.md)
for the import contract, encrypted token cache, and refresh behavior.

Register this callback URL in every provider app:
`$SELFHOST_PUBLIC_URL/api/v1/integrations/oauth/callback` (or
`SELFHOST_OAUTH_REDIRECT_URL`). An operator app wins over a per-workspace app
stored through `PUT integrations/{provider}/oauth-app` (kept for existing
installs). When neither exists, `connect-session` answers 409
`oauth_app_not_configured` with "Your administrator needs to configure the
<Provider> app before it can be connected.", and `integrations/providers`
returns the same text as `adminMessage`. The registry in
`src/admin/providers.ts` ships GitHub, Slack, Linear, and Notion (OAuth) and
PostHog, Shortcut, Telegram, Cloudflare, and Neon (API key). Routes keep
hosted/relayfile CLI shapes (`integrations/catalog`, `connect-session` with
`relayWorkspaceId`, bare-array list, `{provider}/status`).

**Coding agents** (`/cloud-agents`, `/provider-credentials/byok`,
`/provider-credentials/setup-token`; hosted Settings > Connections > "Coding
agents"). Model-provider credentials for the workspace: API keys for
Anthropic, OpenAI, OpenRouter, xAI, and Google, and Claude setup
tokens (`claude setup-token`). Secrets are encrypted with the
`SELFHOST_ENCRYPTION_KEY` keyring; responses carry only `secretPreview` (first
7 and last 4 characters) and metadata. Each provider has two selections, as
hosted: **LLM call access** (`isActive`, any connected credential) and
**Sandbox access** (`harnessActive`, setup tokens only). The first credential
of a provider takes the selection, and deleting a selected credential promotes
the most recent remaining one. `POST cloud-agents/:id/check` makes one
authenticated provider read; a rejected key is marked `error` and is not
delivered until a later check passes. Flow runs receive the selections through
the runtime environment read below:

| Selection | Env var in the run |
| --- | --- |
| LLM call access, API key | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `XAI_API_KEY`, `GEMINI_API_KEY` |
| LLM call access, setup token | `CLAUDE_CODE_OAUTH_TOKEN` |
| Sandbox access (setup token) | `CLAUDE_CODE_OAUTH_TOKEN` (wins over an LLM-selected setup token) |

A selected credential wins over a workspace variable of the same name; a run's
own `envSecrets` win over both.

**Subscription logins** (hosted `provider_oauth`). Imported Claude Pro/Max
logins, Codex (ChatGPT), and Grok (xAI) use the CLI's refreshable login file.
Codex and Grok sign in from the dashboard's Connect agent dialog with the providers'
device flows (`POST provider-credentials/{openai,xai}-device/start|status`):
the operator approves a one-time code on the provider's site and relaycontrol
exchanges it, with no hosted callback. The resulting auth file is stored as an
envelope: a fresh AES-256-GCM data key per write, wrapped with the
`SELFHOST_ENCRYPTION_KEY` keyring (so keyId rotation applies), AAD-bound to the
credential and version. Envelopes go to object storage:

| `SELFHOST_CREDENTIAL_STORAGE` | Where |
| --- | --- |
| unset | `gcs` when `SELFHOST_FLOWS_STORAGE=gcs` (same bucket), else `postgres` |
| `postgres` | inline in `coding_agent_credential_blobs` |
| `gcs` | `SELFHOST_CREDENTIAL_GCS_BUCKET` (or `SELFHOST_FLOWS_GCS_BUCKET`), Workload Identity |
| `s3` | `SELFHOST_CREDENTIAL_S3_BUCKET`, `SELFHOST_CREDENTIAL_S3_REGION`/`AWS_REGION`, credentials from the standard AWS chain (static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`[/`AWS_SESSION_TOKEN`], required (checked at startup) for a non-AWS `SELFHOST_CREDENTIAL_S3_ENDPOINT` such as R2/MinIO; else EKS Pod Identity, IRSA, ECS or the EC2 instance role), optional `SELFHOST_CREDENTIAL_S3_ENDPOINT` (R2, MinIO) |

Objects are `${SELFHOST_CREDENTIAL_PREFIX:-coding-agent-credentials}/workspaces/<ws>/accounts/<id>/v<n>.json.enc`.
A login is sandbox-only (never an env var). When a workspace has a selected
login, the assignment payload carries `cliCredentials` with a short-lived,
run-scoped reference (hashed at rest, revoked when the run finishes). The
worker presents it with its worker token at
`GET /api/v1/workers/:w/assignments/:run/cli-credentials` and gets each auth
file, refreshed first (under a per-credential advisory lock, so concurrent
runs spend one single-use refresh token) when it expires within 45 minutes. It
writes them 0600 under the run's private directory as
`$HOME/.claude/.credentials.json`, `$CODEX_HOME/auth.json`, or
`$GROK_HOME/auth.json`, and after the run `PUT`s back a file the CLI
refreshed (same account only, never over a newer login). A login that is
expired and cannot refresh becomes `refresh_failed` and is skipped.
Claude still has no Control browser login; an imported
`provider_oauth` file keeps existing Cloud users signed in, while new logins
can use the setup token above.

**Workspace API tokens** (`/deployment-api-tokens`, hosted shapes). Owner/admin
only, shown once, stored as SHA-256. Purposes: `agent-runtime` (runtime env and
integration reads), `workflow` (adds workflow scopes; may never expire), and
`deployment`, plus `relayfile-agent` (`fs:read`, `fs:write`, `sync:read`,
`sync:trigger`; requires `agent_name`, unique among a workspace's live
relayfile-agent tokens, and `aud`, one of the accepted introspection
audiences; may never expire), which relayfile verifies through
`POST /internal/v1/auth/introspect` as an `agent` principal, and
`acquisition-operator` (`acquisition:operate`; requires `aud`, one of the
accepted introspection audiences, refuses `agent_name`; may never expire;
several may coexist), which RelayHistory verifies through the same endpoint
as a `service` principal, and `relay-node` (`relay:workspace:read`,
`relay:nodes:read`, `relay:nodes:enroll`, `relay:agents:read`; requires
`nodeName`; expires within 365 days; several per node), accepted only by the
`/relay-node/v1` Relaycast broker
([docs/relay-node-credential.md](relay-node-credential.md)), and
`enrollment-operator` (`enrollment:mint`; expires within 365 days), the one
workspace API token these routes accept as a bearer, only to mint, list and
revoke its own `desktop-enrollment` keys. Scopes are fixed by purpose (`scope`/`scopes` in the
body is a 400). Minted and revoked only through these owner/admin user-token
routes, also served at `/cloud/api/v1`. Desktop-issued sessions (device flow,
Desktop browser handoff and exchange) carry `cli:auth rth:read rth:sync
rth:acquire` (Desktop handoff sessions add `desktop:workspaces`); dashboard
browser sessions carry `cli:auth rth:read rth:sync account`, never `rth:acquire`.

**Runtime read contract** (`/internal/v1/workspaces/:id/...`). For the flows
worker and run executors, never user sessions. Accepts
`SELFHOST_INTERNAL_TOKEN`, a workspace API token with the runtime scope (bound
to its workspace), or a credential accepted by the optional
`runtimeCredentialVerifier` hook passed to `createAdminModule`.

- `GET environment[?includeIntegrations=1]`: decrypted deliverable env and
  the selected coding-agent credentials, plus, optionally, `WORKFORCE_INTEGRATION_<PROVIDER>_TOKEN` (hosted naming), and
  `secretEnvNames` for log redaction.
- `GET integrations`: connection metadata, no tokens.
- `POST integrations/:provider/token {forceRefresh?}`: a usable access token.

Every runtime read is audited. These routes are bearer-authenticated, but
deployments should still deny `/internal` at the public edge.

**Differences from hosted.** No Nango or Composio, so no syncs, webhooks, or
provider proxying, and no upstream connection deletion on disconnect. GitHub
uses an OAuth app rather than the hosted GitHub App installation. Model-provider
keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, ...) saved as workspace variables
are delivered, because self-host has no hosted credential proxy. Coding
agents are workspace credentials (hosted stores one set per member), there is
no Agent Relay house key ("Agent Relay API key", "OpenCode managed"), keys are
not probed at save (use Check token). Members are
added directly (there is no email invite flow), and workspaces cannot be
deleted from the API.

Connection management listings verify authorization with read-only provider
identity requests. `authorizationStatus` (`active`, `inactive`, `unknown`),
`authorizationReason` and `authorizationCheckedAt` describe that check separately
from the stored connection status. A saved credential alone is not verification.
Refresh retries unknown checks; rate limits, insufficient verification scopes,
unsupported providers and outages remain unknown rather than appearing revoked.
The provider checks and bounded scheduler come from `@relayfile/connection-health`.

Authorization checks cache completed proofs for 30 seconds, keyed by workspace and credential revision. Explicit Refresh (`refreshAuthorization=true` on management GETs) bypasses completed proofs; concurrent reads still share in-flight work. Up to eight checks run at once, with at most five seconds queued and five seconds active (ten seconds total for authorization checks). Overflow returns unknown/checks_busy. Unknown results are not cached and emit a sanitized, per-provider/reason warning at most once a minute. Runtime/environment listings keep their existing readiness contract.

## MCP provider management

The standard connection includes shared-session reads, Relay messaging and
owner inbox requests. To manage Amp, Factory, Replicas, or Capy, append
`?tool_profile=provider-management` to the MCP URL in the client and reconnect
with the same sign-in. Availability follows the installation's enabled
providers and the caller's existing permissions. Capy binding requires an
OAuth connection. Use `describe_capabilities` to see what the connection can use.
