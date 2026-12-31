# Sign-in, first-boot bootstrap and invites

By default (`SELFHOST_TENANCY=single`) a self-hosted installation has one
organization. With `SELFHOST_TENANCY=multi` one installation serves many
organizations; see [Tenancy](#tenancy). This page covers how the
organization is created, how people sign in, and how owners and admins invite
teammates.

## First boot

| Variable | Meaning |
|---|---|
| `SELFHOST_BOOTSTRAP_ORG_NAME` | Organization name (set together with `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` or `SELFHOST_ADMIN_EMAILS`) |
| `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` | The first owner |
| `SELFHOST_ADMIN_EMAILS` | Optional comma list of admin addresses. The first listed address to sign in with a verified email becomes owner if the organization has none; the others become admins. Each grant is applied once, so a later demotion sticks. `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` is an alias for a listed address that is made owner at first boot |
| `SELFHOST_BOOTSTRAP_ADMIN_NAME` | Optional display name until their first sign-in (default: the email's local part) |
| `SELFHOST_BOOTSTRAP_WORKSPACE_NAME` | Optional, default `Default` |
| `RELAYCAST_INTERNAL_SECRET[_FILE]` | Relaycast's internal admin secret (same value as Relaycast's `RELAYCAST_INTERNAL_SECRET`) |

On every start the API runs one idempotent pass in the background:

1. No organization yet: it creates the organization, with the admin email as
   its owner. If the organization already exists (for example, it was created
   by hand), its name and data are left alone. The configured admin email is
   made an owner once. The bootstrap records which email it acted on, so if
   another owner later demotes or removes that person, a restart does not
   undo it.
2. The organization has no workspace yet: it calls Relaycast's
   `POST /internal/workspaces`. This is the same call used to rebind the
   proof's `Default` workspace by hand. The new workspace's key is encrypted
   with `SELFHOST_ENCRYPTION_KEY` and stored as the `Default` workspace.
   - On a durable-actors Relaycast the key is an `ar_ws_` key.
   - On the SQLite image it is an `rk_live_` key.

   If a workspace appears while the call is in flight, the Relaycast
   workspace the API just created is deleted.
3. While Relaycast is starting or unreachable, the pass retries with a
   backoff from 5 s to 60 s. The API keeps serving meanwhile, and the
   break-glass path below works.

Events are logged as `[selfhost-api] bootstrap: ...` and recorded in the audit
table:
- `organization.bootstrap`
- `membership.bootstrap_owner`
- `workspace.bootstrap`

## Sign-in methods

`GET /login` on the dashboard origin offers each configured method. It also
always has a collapsed **Operator sign-in** device code, which is the
break-glass path.

### OpenID Connect (recommended)

| Variable | Meaning |
|---|---|
| `SELFHOST_OIDC_ISSUER` | Issuer URL. Discovery is read from `<issuer>/.well-known/openid-configuration` |
| `SELFHOST_OIDC_CLIENT_ID` | OAuth client ID |
| `SELFHOST_OIDC_CLIENT_SECRET[_FILE]` | Client secret. Mount it from a Secret |
| `SELFHOST_OIDC_ALLOWED_DOMAINS` | Optional. Email domains allowed to sign in. Everyone else is refused |
| `SELFHOST_OIDC_DISPLAY_NAME` | Button label, shown as "Continue with <name>" |
| `SELFHOST_OIDC_SCOPES` | Default `openid email profile` |
| `SELFHOST_OIDC_REDIRECT_URL` | Optional fixed redirect URI. The default is `<site>/login/oidc/callback`, where the site is the dashboard origin, or the API origin when sign-in starts there |
| `SELFHOST_OIDC_ALLOW_HTTP_ISSUER` | Test only: accept an `http://` issuer (for example an in-cluster Dex) |
| `SELFHOST_OIDC_TRUST_MISSING_EMAIL_VERIFIED_ISSUER` | Optional. Treats an `id_token` with no `email_verified` claim as verified, which matters for domain auto-join in multi mode. Must equal `SELFHOST_OIDC_ISSUER`. See [Providers that omit `email_verified`](#providers-that-omit-email_verified) |

The flow is the authorization-code flow with PKCE (S256), `state` and
`nonce`.
- The attempt is kept in an encrypted, HttpOnly cookie scoped to `/login/oidc`
  that lasts 10 minutes.
- The code is exchanged with `client_secret_basic`, or with
  `client_secret_post` when the provider advertises only that.
- The `id_token` must pass all of these checks:
  - its signature verifies against the provider's JWKS (RS/PS/ES algorithms
    only, never `none` or HS*);
  - `iss` and `aud`/`azp` match;
  - `exp`, `iat` and `nonce` are valid;
  - it carries an `email` claim;
  - `email_verified` is not `false`.

Register this redirect URI with the provider:
`https://<dashboard host>/login/oidc/callback`.

**Google Workspace**
1. Open Google Cloud console → APIs & Services → OAuth consent screen and pick
   "Internal".
2. Open Credentials → Create credentials → OAuth client ID, with type "Web
   application".
3. Set the authorized redirect URI to
   `https://<dashboard host>/login/oidc/callback`.
4. Set these variables:
   - issuer: `https://accounts.google.com`
   - `SELFHOST_OIDC_ALLOWED_DOMAINS`: your domain. With exactly one domain,
     Google preselects it through `hd`.

**Okta**
1. Create an OIDC "Web Application" app integration with grant type
   Authorization Code.
2. Use issuer `https://<org>.okta.com/oauth2/default` (or your custom
   authorization server). The `email` scope, requested by default, puts both
   `email` and `email_verified` in the `id_token`.
3. Assign the people who should sign in to the app. Okta refuses anyone who
   is not assigned.

**Microsoft Entra ID**
1. Create an app registration with a Web redirect URI, for accounts in this
   organizational directory only.
2. Use issuer `https://login.microsoftonline.com/<tenant-id>/v2.0`, with the
   directory (tenant) ID. The shared `common` and `organizations` issuers
   are refused at sign-in: their discovery document names no single issuer.
3. Add the optional `email` claim to the ID token. Entra omits
   `email_verified`; see below. `preferred_username` and `upn` are never used
   in place of `email`, so a person with no email on their directory record
   is refused.

#### Providers that omit `email_verified`

Microsoft Entra ID sends no `email_verified` claim. An explicit `false` is
always refused. When the claim is missing:

| Path | Single mode | Multi mode |
|---|---|---|
| Bootstrap owner | Signs in as owner | Signs in as owner |
| Existing member | Signs in | Signs in |
| Invite (link or open invite) | Signs in with the invited role | Signs in with the invited role |
| Domain auto-join | Joins as `member` | Does not join: personal organization when those are on, else `403 no_organization` |

Single mode needs no setting. To let a provider's accounts auto-join assigned
domains in multi mode, set
`SELFHOST_OIDC_TRUST_MISSING_EMAIL_VERIFIED_ISSUER` to the exact value of
`SELFHOST_OIDC_ISSUER`. Startup fails when it differs, or when it names a
shared Microsoft issuer (`common`, `organizations`, `consumers`).

Use it only when the people who can set an email address in that directory
are people you trust with membership of the organization. Microsoft documents
the `email` claim as mutable, so anyone able to edit a directory user's email
could use it to take on that address here.

### Microsoft accounts (Outlook.com, Hotmail and Entra ID)

A second, Microsoft-specific provider for people who sign in with a personal
Microsoft account (Outlook.com, Hotmail, Live) or a work or school account in
any Entra ID tenant. It uses the same authorization code + PKCE flow as the
generic provider, at `/login/microsoft/start` and `/login/microsoft/callback`,
and shows a "Continue with Microsoft" button.

| Variable | Meaning |
|---|---|
| `SELFHOST_MICROSOFT_CLIENT_ID` | Application (client) ID of the app registration |
| `SELFHOST_MICROSOFT_CLIENT_SECRET[_FILE]` | Client secret value. Set together with the client ID; one without the other refuses to start. Mount it from a Secret |
| `SELFHOST_MICROSOFT_TENANT` | Optional. `common` (default: work or school and personal accounts), `consumers` (personal accounts only), `organizations` (work or school accounts only), or one tenant ID as a lowercase UUID. Anything else refuses to start |
| `SELFHOST_MICROSOFT_REDIRECT_URL` | Optional fixed redirect URI. It must be `<origin>/login/microsoft/callback`. The default is `<site>/login/microsoft/callback`, as for the generic provider |

The issuer is `https://login.microsoftonline.com/<tenant>/v2.0`, the scopes are
`openid email profile` and the button label is "Microsoft". None of these can be
changed. There is no domain allow-list for this provider: who may join is
decided by invites, `SELFHOST_ADMIN_EMAILS` and `SELFHOST_AUTO_JOIN_DOMAINS`
(see [Who may sign in](#who-may-sign-in)).

#### Register the app

In the Microsoft Entra admin center, under App registrations, choose New
registration:

1. **Supported account types:** "Accounts in any organizational directory and
   personal Microsoft accounts" for `common`. Choose "Personal Microsoft
   accounts only" for `consumers`, "Accounts in any organizational directory"
   for `organizations`, or "Accounts in this organizational directory only"
   for a single tenant ID.
2. **Redirect URI:** platform Web, `https://<dashboard host>/login/microsoft/callback`.
3. Under Certificates & secrets, create a client secret. Set its value as
   `SELFHOST_MICROSOFT_CLIENT_SECRET` and the application (client) ID as
   `SELFHOST_MICROSOFT_CLIENT_ID`.
4. Under Token configuration, choose Add optional claim, token type ID, and add
   `email` and `xms_edov`.

#### Which email addresses count as verified

Every token must carry a tenant ID (`tid`), and its issuer must be
`https://login.microsoftonline.com/<tid>/v2.0`. With a single tenant ID, or with
`consumers`, the token must also come from that tenant. The `email` claim is
required.

- **Personal accounts** (Outlook.com, Hotmail, Live): Microsoft verifies the
  address, so it is accepted.
- **Work or school accounts:** accepted only when the token carries
  `xms_edov` set to true, which means the tenant has verified the address's
  domain. Add the optional claim in step 4.
- Anything else is refused: "Your Microsoft account's email address isn't
  verified." Nothing is created and no session is issued.

#### Beside SELFHOST_OIDC_*

Both providers can be configured at once. The login page then shows "Continue
with <name>" for the generic provider first and "Continue with Microsoft"
below it. `GET /api/v1/auth/login-config` and `GET /api/v1/auth/methods`
publish `microsoft: { displayName }` (or `null`) beside `oidc`. When
Microsoft is configured, Agent Relay Desktop's "Continue with Microsoft" opens
`/login/microsoft/start`; otherwise it, and Desktop's Google start, open the
`/login` chooser, which lists every configured provider, even when
`SELFHOST_OIDC_*` is set. A signed-out bounce never forces one provider.

#### Invites

An invite to a personal address such as `x@outlook.com` is redeemed through
"Continue with Microsoft" on the invite link, and the invite's address is sent
as the sign-in hint. Signing in with a different account is refused with "This
invite was sent to x@outlook.com. You signed in as <address>. Sign in with the
invited account.", and the way back keeps the invite. Audit rows record
`via=microsoft`.

#### Troubleshooting

| What you see | Likely cause |
|---|---|
| `AADSTS50011` | The redirect URI registered on the app isn't exactly `https://<dashboard host>/login/microsoft/callback` |
| "Your Microsoft account's email address isn't verified" | A work or school account without `xms_edov`: the optional claim is missing from the app registration, or the address's domain isn't verified in that tenant |
| "did not share an email address" | No optional `email` claim, or no email on the directory user |
| "id_token issuer does not match" | The account belongs to a tenant that `SELFHOST_MICROSOFT_TENANT` excludes |
| "Discovery issuer does not match the Microsoft tenant" | `SELFHOST_MICROSOFT_TENANT` names a tenant that Microsoft doesn't publish |
| "The identity provider refused the sign-in (invalid_client)" | Wrong or expired client secret |

### Test your SSO before go-live

Run this after configuring the provider and before announcing sign-in. Use a
private browser window for each person, so an earlier session can't answer
for the next one.

1. Check that the issuer is exact. The `issuer` printed must equal
   `SELFHOST_OIDC_ISSUER`, without a trailing slash difference:

   ```sh
   curl -s "$SELFHOST_OIDC_ISSUER/.well-known/openid-configuration" | jq -r .issuer
   ```

2. Prepare test accounts at the provider:
   - **Okta:** in the app's Assignments tab, assign the bootstrap admin, one
     person at an auto-join domain, and one invited person. Use an issuer
     from Security → API → Authorization Servers. If your org has no custom
     authorization server, use `https://<org>.okta.com`.
   - **Entra ID:** on each test user, confirm the Email field is filled in.
     In the app registration, under Token configuration, confirm the optional
     `email` claim is listed for ID tokens. Under API permissions, confirm
     `openid`, `email` and `profile`, and grant admin consent if your tenant
     requires it.

3. Open `https://<dashboard host>/login` and choose "Continue with
   <name>". Check each of these:

   | Sign in as | Expected |
   |---|---|
   | `SELFHOST_BOOTSTRAP_ADMIN_EMAIL` | Lands in the organization as owner |
   | Someone at an auto-join domain, not yet a member | Joins as `member` (multi mode with Entra: see above) |
   | Someone invited, using the invite link | Joins with the invited role |
   | The same person a second time | Signs in with no new membership |
   | Someone outside `SELFHOST_OIDC_ALLOWED_DOMAINS` | Refused: "Accounts from <domain> can't sign in here" |
| Microsoft: someone invited, choosing "Continue with Microsoft" with a different account | Refused: "This invite was sent to ... Sign in with the invited account." No membership |

4. In the Agent Relay Desktop app, sign in to this installation. The browser
   opens `/login`; after sign-in it returns to the app, signed in to the
   workspace.

5. If something fails:

   | What you see | Likely cause |
   |---|---|
   | "Discovery issuer does not match" | `SELFHOST_OIDC_ISSUER` differs from the `issuer` in step 1, or names `common`/`organizations` |
   | Entra `AADSTS50011`, or Okta's redirect URI error | The redirect URI registered with the provider isn't exactly `https://<dashboard host>/login/oidc/callback` |
   | "did not share an email address" | Entra: no optional `email` claim, or no email on the directory user |
   | "You cancelled the sign-in" on Okta, with no cancel | The person is not assigned to the app (Okta answers `access_denied`) |
   | Entra `AADSTS50105` | The app requires assignment and the person isn't assigned |
   | "The identity provider refused the sign-in (invalid_client)" | Wrong or expired client secret |
   | "doesn't have access to <org>" | Not a member, not invited, and the domain is not in `SELFHOST_AUTO_JOIN_DOMAINS` |

### Email sign-in links (optional)

Set the SMTP variables below and `SELFHOST_EMAIL_LOGIN=true`. A person enters
their email address and receives a single-use link that expires after
15 minutes.
- Only members, people with an open invite, and auto-join domains get mail.
- The page gives the same answer for every address, so addresses can't be
  enumerated.
- Opening the link shows a "Continue" button that signs the person in with a
  same-origin POST. This keeps mail scanners that prefetch links from using up
  the token.

| Variable | Meaning |
|---|---|
| `SELFHOST_SMTP_HOST` / `SELFHOST_SMTP_PORT` | SMTP server. The default port is 587 |
| `SELFHOST_SMTP_SECURITY` | `starttls` (the default), `tls` (the default for port 465), or `none` |
| `SELFHOST_SMTP_USERNAME` / `SELFHOST_SMTP_PASSWORD[_FILE]` | Optional, set together |
| `SELFHOST_EMAIL_FROM` | For example `Agent Relay <relay@example.com>` |

SMTP alone, without `SELFHOST_EMAIL_LOGIN`, is used to email invites.

### Email and password (optional)

Turn it on with `SELFHOST_SIGNIN_METHODS`, a comma list of `email_link` and
`password`. When the variable is unset the old behaviour holds:
`SELFHOST_EMAIL_LOGIN=true` means `email_link` alone. `email_link` needs SMTP.
`password` does not: without SMTP, password sign-in, the
[first-time setup key](#first-time-setup-without-email) and
[temporary passwords](#temporary-passwords) work, and only self-service
registration and reset (which mail a link) answer
`404 {"error":"email_not_configured"}`; the sign-in page then hides
"Forgot password?" and "Create an account". With SMTP configured, every
self-registered password still starts from a verified email address. A method
that is not listed answers `404 {"error":"signin_method_disabled"}` on all of
its routes. That covers `/api/v1/auth/password/*` and `/login/password` for
`password`, and `/login/email` and `/login/email/verify` for `email_link`.

| Variable | Meaning |
|---|---|
| `SELFHOST_SIGNIN_METHODS` | `email_link`, `password`, or both. The default is `email_link` when `SELFHOST_EMAIL_LOGIN=true`, otherwise none |
| `SELFHOST_LOGIN_LOGO_URL` | Optional customer logo for the sign-in pages, shown in a "for <logo> <name>" line under the Agent Relay lockup (Agent Relay stays the product). Must be an absolute `https` URL without credentials. It is drawn 16px tall through an `<img>`, so script inside an SVG does not run |
| `SELFHOST_LOGIN_ORG_NAME` | Optional name shown beside that logo. The default is `SELFHOST_BOOTSTRAP_ORG_NAME`. Public through `login-config`, and only while a logo is set |
| `SELFHOST_PASSWORD_PEPPER_FILE` | Optional file of versioned peppers, one `v<version>:<secret>` per line (for example `v1:...`, `v2:...`). Each secret is at least 32 bytes. The highest version hashes new passwords. See [Pepper file](#pepper-file) for the required permissions |
| `SELFHOST_PASSWORD_ARGON2_MEMORY_KIB` / `_TIME_COST` / `_PARALLELISM` | Optional. These can only raise argon2id above the baseline of 19456 KiB, 2 passes and 1 lane. A lower value refuses to start |
| `SELFHOST_PASSWORD_HIBP` | `off` (the default) or `on`: also refuse passwords found in Have I Been Pwned |
| `SELFHOST_TRUSTED_PROXIES` | Number of reverse proxies in front of the server that append to `X-Forwarded-For`, `0` to `99`. **Required when `password` is enabled: set it explicitly, even to `0`.** Unset or empty refuses to start. Use `1` only behind a single proxy that appends to `X-Forwarded-For` (such as the Helm chart's ingress) with direct pod or Service access restricted; use `0` when clients connect directly. See [Client address](#client-address) |

#### Login config

`GET /api/v1/auth/login-config` is public and returns only what a sign-in page
needs:

```json
{
  "methods": ["email_link", "password"],
  "oidc": { "displayName": "Okta" },
  "logo_url": "https://cdn.example.com/logo.svg",
  "org_name": "Example Corp",
  "allowed_domain_hint": true,
  "password_policy": { "min_length": 12, "max_length": 128 },
  "password_self_service": true,
  "setup_key": false
}
```

`password_self_service` is whether register and reset (emailed links) are
available, i.e. SMTP is configured. `setup_key` is whether to show the
"First-time setup: enter setup key" field (see
[First-time setup without email](#first-time-setup-without-email)).

`allowed_domain_hint` is a boolean that says whether auto-join or OIDC
domains are configured. The domains themselves are never returned. Neither are
secrets, peppers or SMTP settings.

#### Flows

Every API route is `POST` with a JSON body. Requests must send a JSON content type
and an `Origin` that matches `SELFHOST_PUBLIC_URL` or the dashboard origin.
Anything else answers `403 csrf_rejected`. Unknown body fields are refused.
Native clients (Desktop, CLI or scripts) that call these routes directly must
also send an `Origin` header equal to one of those two origins. Without
`Origin`, only a request with `Sec-Fetch-Site: same-origin` is accepted.
Browsers send that header themselves. Any other request without `Origin` is
refused.

A password is never chosen before the address is proven. Registration takes
three steps: register, verify and set.

1. **Register.** `POST /api/v1/auth/password/register {email, invite?}`
   - There is no password in the body. `invite` is the token from an invite
     link (at most 256 characters). It is carried into the verification link.
   - The answer is always `202 {"status":"verification_sent"}` for a
     well-formed request, whatever the address.
   - Mail goes only to an address that may join: a configured admin email, an
     existing member, an open invite, or an auto-join domain. That address
     receives a single-use link to
     `<site>/login/password/verify#token=...`, valid for 1 hour. `<site>` is
     the configured origin the request arrived on (`SELFHOST_PUBLIC_URL` or
     the `SELFHOST_DASHBOARD_URL` origin), as for email sign-in links; this
     server serves the page. The
     token sits in the URL fragment, so it never reaches server logs, proxies
     or a `Referer` header. The page's script reads it, clears it from the
     address bar and posts it same-origin with the chosen password
     (`POST /login/password/verify`, form fields `token` and `password`). On
     success the page redirects with `303` to `/` and the session cookie set.
   - A newer request does not cancel older links, so a delayed message still
     works. Using any link voids every other pending link for that address.
   - An address that already has a password receives a pointer to the reset
     page instead.
2. **Verify.** `POST /api/v1/auth/password/verify {token}`
   - Spends the link and answers
     `200 {"status":"verified","email":...,"setupToken":"sh_ps_...","expiresAt":...}`.
   - The set-password token is single-use and valid for 15 minutes. Only its
     SHA-256 hash is stored. Nothing else is written at this step: no account,
     no credential and no session.
   - A used, expired or unknown link answers `410 token_invalid`. If the
     address got a password meanwhile, the answer is `409 password_already_set`.
3. **Set the password.** `POST /api/v1/auth/password/set {token, password}`
   - Checks the password policy (below) against the verified address.
   - Spends the set-password token, creates or joins the account and writes
     the credential in one transaction. Either all of it happens or none of it.
   - Answers `200` with the session cookie and
     `{userId, email, organizationId, workspaceId}`. Membership follows the
     usual sign-in rules for a verified address (invites, auto-join, admin
     emails).
   - A used, expired or unknown token answers `410 token_invalid`. An address
     that already has a password answers `409 password_already_set`.
   - A `token` is always required. Someone who already has an account (from
     OIDC or an email link) adds a password through the same register,
     verify and set steps, which prove control of the mailbox. There is no
     way to add a password from a signed-in session.
   - Once the password is set, a "password added" notice is mailed to the
     address, with a pointer to the reset page.
4. **Sign in.** `POST /api/v1/auth/password/login {email, password}`
   - Answers `200` with the session cookie and the same body as set.
   - Every failure is `401 {"error":"invalid_credentials","message":"Incorrect email or password."}`.
     An unknown address, a wrong password, a locked account or IP, and a
     malformed address all look the same.
   - The `/login` page has a matching email and password form, which posts to
     `POST /login/password` (same-origin form; `email`, `password`, `next`,
     `invite`). On success it redirects with `303` to `next` (a local path;
     anything else becomes `/`). On failure it redirects back to
     `/login?error=invalid_credentials`. This form is what lets CLI login and
     Desktop browser login, which both land on `/login`, work when `password`
     is the only method. With `password` enabled the page also links to the
     dashboard's forgot-password and register pages on the
     `SELFHOST_DASHBOARD_URL` origin, carrying `next` and `invite`. The
     emailed link itself does not carry them.
5. **Request a reset.** `POST /api/v1/auth/password/reset {email}`
   - Always `202 {"status":"reset_requested"}`, for every address.
   - An address with a password receives a link to
     `<site>/login/password/reset#token=...` (the same `<site>` as above). The link is single-use and
     valid for 30 minutes. As with registration the token is in the fragment;
     the page posts it same-origin with the new password
     (`POST /login/password/reset`). Without a token the page offers a form
     to request a new link.
   - The token is stored only as a SHA-256 hash. A newer request does not
     cancel older tokens; completing a reset voids all of them.
6. **Complete a reset.** `POST /api/v1/auth/password/reset/complete {token, password}`
   - Checks the policy against the account's email, then sets the new password.
   - In the same transaction it:
     - revokes every browser, CLI and Desktop session of that person
       (`revoked_reason = password_reset`) and every MCP OAuth grant;
     - deletes the person's Desktop relay identities (the Relaycast agent
       tokens Desktop synced), so this server's MCP endpoint stops acting as
       those agents. The tokens themselves are not revoked at Relaycast: a
       copy still works against Relaycast directly until Desktop replaces it.
       Desktop syncs its identities again after the person signs in;
     - expires approved device authorizations that have not been collected yet
       (the polling client then gets `expired_token`);
     - voids unredeemed MCP authorization codes;
     - cancels outstanding reset, registration, set-password and email sign-in
       tokens;
     - clears the account's lockout (every counter for that address).
   - Answers
     `200 {"status":"password_reset","revoked":{"sessions":n,"mcpGrants":n,"desktopRelayIdentities":n,"deviceAuthorizations":n,"mcpCodes":n}}`
     and clears the session cookie. The person then signs in again.
   - A "password changed" notice is mailed to the address afterwards.
   - Not touched: person messaging identities (the person's human agent in
     each workspace, used for direct messages) and workspace API keys. API
     keys belong to the workspace rather than to the person. Rotate them
     separately if needed.
   - A reset takes the address's identity lock first, the same lock a sign-in
     holds while it issues a session. A sign-in whose verify started before the
     reset re-reads the credential under that lock and fails with the usual
     `401` if the hash changed, so it can never leave a live session behind.

Registration mail and reset mail have separate buckets: each allows 3 messages
per address and 10 per IP every 10 minutes. Above the limit the answer stays
the same `202` and no mail is sent. Verify, set and reset-complete accept 30
attempts per IP every 5 minutes, and password sign-in 60 per IP per minute
(`429 rate_limited`).

At most 8 argon2id hashes or verifies run at once in each replica. When all 8
are busy, sign-in, set and reset-complete answer `429 rate_limited` at once
instead of queueing. A sign-in refused this way is not counted as a failure:
when the slots fill after the attempt was reserved against the lockout
counters, the reservation is given back before the `429`.

#### Error codes

| Status | `error` | When |
|---|---|---|
| 400 | `invalid_request` | The body is not the expected JSON object |
| 400 | `email_invalid` | Register with an address that is not an email |
| 400 | `password_too_short` / `password_too_long` | Fewer than 12 or more than 128 characters |
| 400 | `password_common` | On the bundled common-password list |
| 400 | `password_contains_email` | Contains the address's local part |
| 400 | `password_breached` | Found by the HIBP check (only when `SELFHOST_PASSWORD_HIBP=on`) |
| 401 | `invalid_credentials` | Any failed sign-in |
| 403 | `csrf_rejected` | Wrong content type, or a missing or foreign `Origin` |
| 404 | `signin_method_disabled` | The method is not in `SELFHOST_SIGNIN_METHODS` |
| 405 | `method_not_allowed` | Not `POST` |
| 409 | `password_already_set` | Verify or set for an address that already has a password |
| 410 | `token_invalid` | A used, expired or unknown verify, set-password or reset token |
| 429 | `rate_limited` | Too many sign-in, verify, set or reset-complete attempts from one IP, or all argon2id slots are busy |

#### Password policy

- Between 12 and 128 characters, counted as Unicode code points after NFC
  normalisation. There are no composition rules.
- Not on the bundled list of the 10,000 most common passwords (SecLists, MIT,
  see `NOTICE`). The check ignores case and a short trailing run of digits or
  symbols, so `Sunshine2024!` counts as common.
- Does not contain the email's local part, when that is 3 characters or more.
- With `SELFHOST_PASSWORD_HIBP=on`, it is also not in Have I Been Pwned. Only
  the first 5 hex characters of the SHA-1 leave the server (k-anonymity range
  API, with padding). If HIBP cannot be reached within 3 seconds the check
  fails open: the password is accepted and a `password.hibp.unavailable`
  audit event is recorded.

#### Hashing

- Passwords are hashed with argon2id, at least m=19456 KiB, t=2, p=1 (the
  OWASP baseline), with a 16-byte random salt.
- The hash is stored as a PHC string together with its parameters and pepper
  version. The pepper itself is never stored.
- With a pepper file, the password is first HMAC-SHA256'd with the current
  pepper.
- On a successful sign-in the password is re-hashed if the parameters were
  raised or the pepper version changed. Keep an old version in the file until
  its hashes have been re-hashed, because a removed version can no longer
  verify.
- The library is `@node-rs/argon2`. It ships prebuilt native binaries for
  every platform we build on, so the image's `npm ci --ignore-scripts` needs no
  compiler or install script. It wraps the reference RustCrypto argon2
  implementation, and its verify compares in constant time.
- An unknown account still spends one argon2id verify against a dummy hash,
  so its response time matches a wrong password. A locked attempt answers
  without any argon2id work.
- At most 8 hashes or verifies run at once per replica; above that the
  request answers `429 rate_limited` without waiting.

#### Pepper file

The pepper file is a secret, so the server refuses to start unless only its
own user can read it:

- It must be a regular file (not a directory or device).
- It must be owned by the user the server runs as.
- It must have no group or other permission bits. Use `chmod 600` (or `400`).
  A mode such as `644`, `640` or `604` refuses to start.

Every line is `v<version>:<secret>`, and each secret is at least 32 bytes.
Blank lines and `#` comments are ignored. To rotate, add a higher version and
keep the old line until its hashes have been re-hashed on sign-in. When the
file comes from a mounted secret, make sure the mounted file ends up owned by
the server's user with mode `0400` or `0600`. A root-owned or group-readable
mount refuses to start.

On Kubernetes a Secret volume is owned by root, with group bits from
`fsGroup`, so the file check fails when the file is mounted directly. Either
copy it in an init container into an `emptyDir` with mode `0400`, owned by the
server's uid, and point `SELFHOST_PASSWORD_PEPPER_FILE` at the copy, or use a
projected volume whose ownership and `defaultMode` give the server's uid sole
read access.

#### Client address

Rate limits, lockouts and audit records use one client address. By default
(`SELFHOST_TRUSTED_PROXIES=0`) it is the TCP peer address, and
`X-Forwarded-For` and `X-Real-IP` are ignored, because any client can send them.

Behind reverse proxies, set `SELFHOST_TRUSTED_PROXIES` to the number of proxies
that append to `X-Forwarded-For`. Use `1` only for a single proxy that appends to the
header (for example the Helm chart's ingress) and only when direct access to the
pod or Service that bypasses that proxy is restricted; any other proxy chain
needs its actual hop count. The client address is then the Nth entry from the right, the one
the outermost trusted proxy appended. Entries further left are client-supplied
and never trusted. With `password` enabled the variable must be set
explicitly, even to `0`; unset or empty refuses to start and names the
variable. Use `0` when clients connect directly.
Setting the number higher than the real proxy count lets
clients pick their own address. Setting it lower makes every request share the
proxy's address. The chosen entry is reduced to a bare IP (brackets, a port
and an IPv4-mapped `::ffff:` prefix are dropped); an entry that is not an IP
falls back to the TCP peer address.

The same address is used for the device-flow and Desktop limits. For
per-IP limits and the IP lockout, an IPv6 address is bucketed by its /64
prefix, because one host usually holds a whole /64. Audit records keep the
full address.

With `SELFHOST_TRUSTED_PROXIES=0` the IP lockout, like every per-IP limit,
always uses the TCP peer address, whether or not the request carries
`X-Forwarded-For`; a forged header cannot move a client to another counter.
When a request does carry the header, the server logs one warning per
process: the header was seen with 0 trusted hops, per-IP limits use the
socket address, and `SELFHOST_TRUSTED_PROXIES` should be set if a proxy is in
front.

**Upgrade note.** Earlier builds took the leftmost `X-Forwarded-For` entry, then
`X-Real-IP`. Deployments behind a proxy must now set
`SELFHOST_TRUSTED_PROXIES` to the number of proxy hops (`1` only for a single
proxy that appends to the header, with direct pod or Service access restricted); with the default
`0` every client shares the proxy's address for per-IP limits. With
`password` enabled the variable must now be set explicitly (even to `0`), or
the server refuses to start. `X-Real-IP` is no longer read.

#### Lockout

Failed sign-ins are counted in Postgres (`login_attempts`) under
three subjects. The account is the normalized email, also for addresses with
no account; the client is the client address (IPv6 by /64).

| Subject | Limit | Then |
|---|---|---|
| Account and client | 5 free failures | Locked for 30 s, doubling with each further failure, capped at 15 minutes |
| Account, from every client | 50 failures in a rolling hour | Locked for 15 minutes |
| Client, across every account | 30 free failures | Same backoff as the first row |

- The short lock is per account and client, so a guesser elsewhere cannot
  lock the owner out with a handful of attempts. The account-wide limit
  stops a guess spread over many addresses.
- When the account-wide lock engages, the owner is mailed a notice ("Too many
  failed sign-ins"), at most once every 24 hours.

- An attempt is reserved in Postgres before any argon2id work starts, in a
  single row-locked update. Parallel requests cannot all slip in before the
  first failure is recorded. Once the free failures are used, each lock window
  admits exactly one attempt, however many requests arrive at once.
- A counter starts over after 1 hour without failures.
- While a lock lasts, even the right password gets the same `401`. Attempts
  refused during a lock are not counted and do not extend it.
- A successful sign-in clears the account-wide counter and its own account
  and client counter, and gives back the client attempt it reserved. Other
  clients' counters for the account stay. A completed reset clears every
  counter for the account.
- A locked or refused attempt writes no audit row. One `login.lockout` row is
  written when a lock engages or escalates.

**Limiter and lockout.** There are two layers, and they do different jobs:

- The lockout above is shared by every replica, because it lives in Postgres.
  It is the guessing defence.
- The `429 rate_limited` limits on verify, set and reset-complete, and the mail
  limits on register and reset, are in-memory and per replica. With N replicas
  a client can get up to N times those numbers. They protect the server from
  load, not the account.

**Lock trade-off.** The reservation holds a row lock on the subject's counter
only for the short update, not during the argon2id work. The argon2id hash runs
after the reservation commits. This keeps a slow hash from blocking other
sign-ins on the same account or IP. The cost is that a reserved attempt counts
even if the request later fails for another reason, such as a client
disconnect or a server error. Holding the lock through the hash would avoid
that, but it would serialise every sign-in from one IP (a shared NAT or proxy)
behind argon2id.

#### Retention

An hourly sweep in each replica deletes:

- login attempt counters with no activity for 24 hours (well past the 1-hour
  reset);
- registration links, set-password tokens and reset tokens that were spent
  or expired more than 7 days ago.

Credentials and the audit log are not swept.

#### Audit events

All of these are recorded in `admin_audit_events`. Targets carry the
address and a reason, never a password, hash or token.
- `login.password.success`, with `rehashed=true` when the hash was upgraded
- `login.password.failure`, with reason `wrong_password`, `unknown_account`,
  `invalid_email` or `credential_changed` (a reset landed during the verify).
  Attempts refused by a lock are not recorded.
- `login.lockout`, with scope `account_key`, `account` or `ip`, once each time
  a lock engages or escalates
- `password.registration.verified`
- `password.registration.completed`
- `password.reset.requested`
- `password.reset.completed`, with revocation counts (including
  `desktop_relay_identities_deleted`)
- `password.hibp.unavailable`
- `setup_key.used` (with `source=configured|minted`), `setup_key.failure`
  (reason `invalid_key`, `spent` or `password_already_set`; never the key),
  `setup_key.lockout`, `setup_key.minted`, and `setup_key.revoked` (the admin
  signed in another way)
- `password.temporary.create` (in the organization's audit, with the setter as
  actor and the expiry; never the password), `login.temporary_password.accepted`,
  `password.temporary.changed`; a wrong one is `login.password.failure` with
  reason `wrong_temporary_password`, `no_temporary_password` or
  `temporary_password_spent` / `temporary_password_not_a_member`

#### Limitations

- A password can only be added through a mailed link, the one-time setup
  key, or a temporary password an owner or admin set, never from a
  signed-in session. Sessions carry no sign-in time, so a session path could
  not check recency, and a stolen session cookie could have been turned into
  a durable password. Someone with mailbox access can still add a password to
  an existing account; the "password added" notice goes to that same mailbox.
  SSO-only installations should leave `password` out of
  `SELFHOST_SIGNIN_METHODS`.
- A hash made with older (weaker) argon2id parameters or an older pepper
  version still verifies at its stored cost until the person's next
  successful sign-in re-hashes it. Raising the parameters does not upgrade
  hashes of people who do not sign in. A reset always hashes with the current
  parameters.
- The per-IP `429` limits and the argon2id slot cap are per replica.

Migration `0029_password_signin.sql` adds the credential, pending
registration, set-password token, reset token, login attempt and admin email
grant tables.

### First-time setup without email

A fresh install does not need SMTP, SSO or the operator sign-in code to get
its first administrator in.

**Setup key.** `SELFHOST_SETUP_KEY` (or `SELFHOST_SETUP_KEY_FILE`) is a
one-time key for the bootstrap admin (`SELFHOST_BOOTSTRAP_ADMIN_EMAIL`, else
the first `SELFHOST_ADMIN_EMAILS` entry). There is no default: generate one
per install, like the bootstrap token, and keep it in the Kubernetes Secret.
It must be 32-256 bytes without spaces and needs `password` in
`SELFHOST_SIGNIN_METHODS`.

```sh
# at install, into the chart's existing Secret
kubectl -n <ns> create secret generic <secret> ... \
  --from-literal=selfhost-setup-key="$(openssl rand -hex 32)"
# the operator reads it back once
kubectl -n <ns> get secret <secret> -o jsonpath='{.data.selfhost-setup-key}' | base64 -d
```

- `/login` shows "First-time setup: enter setup key" (and `login-config`
  answers `setup_key: true`) only while a key is live and the admin has never
  signed in and has no password.
- A valid key asks for the admin's password (the usual 12-128 character
  policy) and only then signs in: there is no session before the password is
  set. The JSON form is `POST /api/v1/auth/password/setup-key`
  `{setupKey, password}`. A rejected password does not spend the key.
- Then the key is spent. It also stops working 24 hours after the server
  first recorded it, used or not, and as soon as the admin signs in any other
  way (checked again under the sign-in lock when it is spent). A restart
  never renews it.
- Only its SHA-256 hash is stored (`setup_keys`, migration 0041); it is
  compared in constant time and never logged or audited in clear. Wrong keys
  are audited (`setup_key.failure`) and limited per client: 20 per 10 minutes
  in memory, and 5 free then a 30 s doubling backoff shared by every replica.
- Lost or expired? `POST /api/v1/installation/setup-key` with the bootstrap
  bearer mints a fresh key, returned once, and revokes the earlier ones
  (including `SELFHOST_SETUP_KEY`). It answers 409 `admin_already_signed_in`
  once the admin has signed in.
- The bootstrap token is unaffected and remains the break-glass.

### Temporary passwords

An owner or admin can give someone a temporary password, so a copied invite
link works without SMTP and a member who forgot their password can be let back
in without a reset email.

- `POST /api/v1/organizations/{id}/memberships/{userId}/temporary-password`
  for an existing member, `POST .../invitations/{invitationId}/temporary-password`
  for an open invite, or `temporaryPassword: true` on
  `POST .../invitations`. Optional `expiresInHours` (1-168, default 72).
- The server generates it (144 random bits) and returns it once. It is stored
  only as an argon2id hash (`temporary_passwords`, migration 0041), never
  emailed and never shown again. A newer one replaces the older; canceling the
  invite cancels it.
- Owners (and the bootstrap bearer) may set one for anyone; admins only for a
  member or guest. A user principal needs the dashboard's account session (not a CLI
  or Desktop token). Refused with 409 `member_of_other_organizations` for
  someone who also belongs to another organization, so an owner here cannot
  take over an account that is used elsewhere.
- Signing in with it never issues a session: `POST /api/v1/auth/password/login`
  answers 403 `password_change_required` (the `/login` form shows "Choose a
  new password"). `POST /api/v1/auth/password/change`
  `{email, currentPassword, newPassword}` then sets the person's own password
  and signs in. It is checked like a login (the same lockout and audit); the
  new password must pass the policy and differ from the temporary one.
- It works once and until it expires (never past the invite it was set
  with). Until it is used, the member's existing password keeps working; using
  it replaces that password. Existing sessions are not revoked. A completed
  reset, a replaced or canceled invite, or a newer temporary password cancels
  it, and redeeming it is refused if the person belongs to (or would accept an
  invite to) any other organization by then.
- With SMTP configured, emailed verification, invites and reset are unchanged.

### Setting and resetting passwords without email

On an install without working SMTP, people still choose and reset their own
passwords. Neither path below needs email delivery, so they work the same
whether SMTP is not configured or configured but failing. When SMTP works, the
address still gets the usual "password added" or "password changed" notice
afterwards; a failed notice does not affect the result:

- **Invite link.** Opening a valid invite link (`/login?invite=sh_inv_...`)
  for an address with no password shows "Set password and join" instead of the
  password sign-in form. It posts to `POST /login/password/invite` (JSON:
  `POST /api/v1/auth/password/invite {invite, email?, password}`). The invite
  token is the proof: it must be open (not accepted, canceled, replaced or
  expired), the password goes to the invited address only (a different
  `email` answers 403 `invite_email_mismatch`), and only while that address
  has no password (409 `password_already_set`: sign in instead) and neither
  belongs to nor has an open invite to another organization (409
  `member_of_other_organizations`; a later password sign-in would otherwise
  accept that other invite on the strength of this one). `/login` offers the
  form only when it would be accepted. Spending the
  invite, writing the credential and issuing the session commit in one
  transaction that row-locks the invite, so the link works once (a second use
  answers 410 `invite_invalid`). The person lands in the invited organization
  with the invited role. An outstanding temporary password for the address is
  canceled. This works with SMTP configured too; the emailed invite carries
  the same link. Refusals for a known, open invite (wrong address, a
  password already set, another organization, including those found in the
  transaction) are audited as `password.invite.refused`. An unknown or spent
  link (410 `invite_invalid`) and a password the policy rejects are not
  audited, like the same answers on registration.
- **Reset link from an owner, an admin or the bootstrap bearer.** Settings >
  Members can create a single-use reset link for a member:
  `POST /api/v1/organizations/{id}/memberships/{userId}/password-reset-link`
  answers `201 {userId, email, resetUrl, expiresAt}`. The link is the emailed
  reset's: `<site>/login/password/reset#token=sh_pr_...`, 30 minutes, stored
  only as a SHA-256 hash, and completing it revokes every session and pending
  grant exactly like an emailed reset. As with an emailed reset, two kinds of
  session can survive it: one that a concurrent device poll or Desktop handoff
  exchange issues at that moment, and one minted from an enrollment key
  (relay-control#439). The same rules as temporary passwords decide who may
  create one (owners and the bootstrap bearer for anyone,
  admins for members and guests, from the dashboard's account session). Both roles are
  read again inside the creating transaction, under share locks, so a
  promotion or demotion that lands after the route's own check still counts
  (403 `forbidden`). A path segment that is not valid percent-encoding
  answers 400 `invalid_request`; a user id that decodes but is not a UUID
  answers 404 `membership_not_found`, like a UUID with no membership. The link belongs to the organization it was created in
  (migration 0112), and creation and use are checked separately:
  - Creation answers 404 `membership_not_found` when the person is not a
    member of that organization, and 409 `member_of_other_organizations` when
    they belong to, or have an unexpired open invite to, another one.
  - The transaction that completes an existing link answers 409
    `reset_link_not_applicable` (audited as `password.reset.refused`) when the
    person has since left that organization, or now belongs to, or has an
    open invite to, another one.

  Creation takes the person's identity lock, so a link either precedes a
  concurrent reset (which spends it) or follows it.
  60 per signed-in actor per hour (the bootstrap bearer is break-glass and
  exempt, as for temporary passwords and invitations) and 3 per member every
  10 minutes whoever creates them; both limits are in memory and per
  replica, like the other password limits. Audited as
  `password.reset_link.create`; completion as `password.reset.completed`.
- **Scoped to the organization that asserted the address.** A password
  chosen from an invite link or an organization-bound reset link (created by
  an owner, an admin or the bootstrap bearer) proves only what that
  organization asserted, not the mailbox (`password_credentials.address_proven`,
  migration 0112). It is confined to that organization
  (`password_credentials.confined_organization_id`):
  - Signing in with it is not treated as a verified address. It accepts no
    other organization's open invite, and earns no `SELFHOST_ADMIN_EMAILS`
    grant or domain auto-join, in either tenancy mode
    (`SELFHOST_AUTO_JOIN_DOMAINS` included).
  - It signs in only while the person is a member of that organization. Once
    removed, signing in with that password neither works nor rejoins the
    person, even while a new invitation to that organization is open: without
    the invitation's link it is not accepted. Other paths still can: a new invitation's link, or, where an
    auto-join domain covers the address (`SELFHOST_AUTO_JOIN_DOMAINS` or an
    organization domain), an emailed sign-in link, which proves the mailbox
    for that session. Either way the stored password stays confined until an
    emailed password reset.
  - Creating another organization (self-serve) is refused with 409
    `password_confined` while the person's password is confined: the new
    owner membership would delete it and sign them out everywhere, which on a
    password-only installation leaves no way back in. What lifts it is an
    emailed password reset (`POST /api/v1/auth/password/reset`, then
    `POST /api/v1/auth/password/reset/complete` with the mailed token): the
    reset proves the mailbox for the stored password and clears the
    confinement, and the person signs in again with the new password. An
    emailed sign-in link proves the mailbox only for the session it starts,
    so the password stays confined and creation is still refused. Without
    working SMTP there is no way to lift it.
  - When the person joins any other organization, by whatever path (an
    emailed link, an invite, an admin adding them), a database
    trigger deletes the password. It also revokes every existing session of
    the person, their approved-but-uncollected device logins and every device
    credential (the shared web one included), so no existing session can
    switch into the new membership. The sign-in that joined issues its own
    session after the trigger runs, and that session stays. The person then
    signs in by email or gets a new reset link. A device approval
    (`POST /api/v1/auth/device/approve`) and a workspace switch take the same
    identity lock before anything else, so an approval either commits first
    (the trigger then expires it) or sees its own session revoked (401
    `session_revoked`), and a switch never holds a session row that the
    trigger's revocation is waiting for. Desktop issuance from an existing
    session (the browser handoff and `POST /api/v1/auth/desktop/workspaces`)
    takes the same lock and rechecks that its source session is live (401
    `session_revoked`), so a request authenticated just before the join
    cannot mint a session in the new organization.
  - Every writer that adds a membership takes the person's identity lock, as
    password sign-in does, so the two never interleave. A password sign-in
    also re-reads the credential `FOR SHARE` as its last step, which
    serializes it with the trigger even without that lock. Removing a
    membership does not take that lock and does not need it: a removal never
    grants access anywhere, and a confined password then no longer signs in
    (it would need a new membership, which fires the trigger).
  - Deleting that organization deletes the password.

  An emailed password reset (`POST /api/v1/auth/password/reset`, then its
  link) proves the address again and lifts the confinement; nothing else
  does (an emailed sign-in link proves only its own session). Credentials that existed before 0112, and temporary passwords,
  keep today's behaviour.
- Without SMTP configured, `/login` and the reset page tell people to ask an
  owner or admin for a reset link. With SMTP configured, the reset page and its
  "check your email" answer add that hint in case no email arrives (a failing
  send is not visible to the person, by design: the answer never reveals
  whether an address has an account). `GET /api/v1/auth/methods` reports
  `invitePasswordSetup` and `passwordResetLinks` so the dashboard can offer
  both.

### Changing your own password

A signed-in person changes their password in the dashboard (Settings >
Account), which calls `POST /api/v1/me/password {currentPassword, newPassword}`
with the dashboard's account session. No email is involved, so it works on an
install without working SMTP. The details:

- The current password is checked like a login, with the same lockout, rate
  limit and audit. A temporary password does not count: at sign-in, it is
  replaced through `POST /api/v1/auth/password/change` instead.
- The new password must pass the password policy and differ from the current
  one.
- In one transaction under the identity lock:
  - the credential is replaced, unless a reset or another change replaced it
    meanwhile (409 `credential_changed`);
  - outstanding reset links, temporary passwords, registration and
    set-password tokens and emailed sign-in links stop working;
  - every other session of the person ends: web, CLI device tokens, Desktop
    sessions and unexchanged Desktop handoffs. So do their MCP grants and
    unredeemed MCP codes, device authorizations they approved that were not
    yet collected, their Desktop relay identities and their web-device
    credential.
  - Every Desktop enrollment key bound to the person is revoked, whether the
    person or an admin minted it, so no key can mint a session afterwards. An
    admin mints a new key if a machine still needs enrolling.
  - A session that a concurrent device poll, Desktop handoff exchange or
    enrollment-key exchange is issuing at that moment ends too. The change
    waits for that transaction, then revokes again.
- What survives, and why:
  - The calling sign-in (its token family) stays signed in. Its holder just
    proved the current password.
  - Workspace API tokens of every other purpose survive: `agent-runtime`,
    `workflow`, `deployment`, `relayfile-agent`, `acquisition-operator`,
    `relay-node` and `enrollment-operator`. That includes tokens the person
    created. Why: they are bound to the workspace, not to a person (`user_id`
    is NULL; `created_by_user_id` only records who minted them). They
    authenticate as the workspace or one of its agents, never as the person,
    so the person's password is not what protects them. Revoking them when
    one owner changes a password would stop running agents, workflows and
    deployments. An owner who suspects the old password was misused should
    review the workspace's tokens (`GET /api/v1/workspaces/{id}/deployment-api-tokens`)
    and revoke any they do not recognise.
- Password reset does not revoke enrollment keys yet (relay-control#439).
- A password that is confined to one organization (set from an invite or
  reset link, see "Setting and resetting passwords without email") stays
  confined after a change: knowing the current password does not prove the
  mailbox.
- With SMTP configured, the address gets a "password changed" notice.
- 10 changes per person an hour, per replica (the limiter is in memory, like
  the other per-person limits), audited as `password.changed`.
  `GET /api/v1/auth/methods` reports `passwordChange`.

### Break-glass: the bootstrap bearer

`SELFHOST_BOOTSTRAP_TOKEN` can still:
- approve a `/login` device code for any member (`POST /api/v1/auth/device/approve`
  with `user_id` and `workspace_id`);
- create invitations and manage memberships.

Keep it in the Secret and use it only when no sign-in method works.

The bootstrap bearer is an installation-wide operator credential in both
modes: it reaches every organization. With `SELFHOST_TENANCY=multi` every use
against an organization route is written to `admin_audit_events`
(action `bootstrap.access`, actor `bootstrap`, target `METHOD path`).

**Rotating it.** The token is read at startup and compared on each request;
nothing derived from it is stored. To rotate: write a new value of at least
32 bytes to the Secret, restart (roll) every API replica, and confirm the old
value gets `401` while the new one gets `200` on
`GET /api/v1/installation/settings`. Sessions, device tokens and Desktop
tokens are unaffected. Rotate after anyone who held it leaves, and whenever
the `bootstrap.access` audit rows show use you can't account for.

### Tokens other services verify

Every sign-in method ends in the same `sh_at_` access token. The sessions
pipeline ingest edge (and relayfile) accept that token directly and verify it
through `POST /internal/v1/auth/introspect`, authenticated with
`RELAYCONTROL_INTROSPECT_SECRET`. The answer comes from the live token
session, so removing a member, revoking a session or refreshing the token
takes effect on the service's next check; refresh, bootstrap and worker
tokens, and every workspace API token other than a relayfile agent or
acquisition operator token (below), are always reported as `wrong-kind` (an
`sh_wk_` that matches no token is `unknown`). See
[RelayHistory (sessions pipeline)](repository-guide.md#relayhistory-sessions-pipeline).
`GET /readyz` lists the accepted audiences (`introspection.audiences`, empty
while introspection is disabled), so a scheme or port mismatch shows up there
instead of as a runtime 401.
Flows workers carry another kind: an opaque per-run `sh_fr_` Relayfile
credential minted through the Flows credential broker. It introspects as
principal `agent` (`agent_name` `flows-run-<runId>`) with only the run's
`relayfile:fs:*` path scopes, for the worker Relayfile origin alone, and is
revoked when the run ends. See
[docs/flows-relayfile-credential.md](flows-relayfile-credential.md).
The sessions pipeline ingest edge is such a service: it introspects the
upload credential (the caller's own `sh_at_` token, handed back by
`POST .../relayhistory/session` with `mode: "sync"`) with the public History
origin as `aud` on every upload. History reads do not use it: the read API
issues its own read tokens through Control's handoff. See
[docs/sessions-read-api.md](sessions-read-api.md).

The `workspace` in the request is optional. A token session is bound to
exactly one workspace, so a service that only has the bearer (the Desktop
upload edge) omits it (or sends null) and takes the `workspace` in the answer
as authoritative. When it is sent it must be a non-empty string equal to the
session's workspace, else the answer is inactive with `workspace`; an empty
string or any other type is a 400. `aud` is always required.

A service that writes on behalf of a computer also sends the caller's claimed
`machine` (the Relaycast node id the Desktop claimed through
`POST /api/v1/fleet/nodes/claim`). Once the token itself is active,
relaycontrol checks that node's claims: claimed by the token's user in the
token's workspace answers active with `machine_id` set to it; otherwise the
answer is inactive with `machine_not_owned` (another person's claim in this
workspace), `machine_workspace_mismatch` (no claim in this workspace, but one
in another) or `machine_unclaimed` (no claim). Releasing the claim takes
effect on the next check. Without `machine` the answer carries
`machine_id: null` and History treats the caller as read-only. History takes
the machine id only from this answer, never from its own caller.

#### Database outage hold

The ingest edge has no positive cache, so without help every Desktop upload
stops the moment Control's database stops answering, even for tokens Control
verified seconds earlier. `SELFHOST_INTROSPECT_OUTAGE_HOLD_MS` closes that gap
for Desktop user tokens. It is off by default (unset or `0`); otherwise it is
an integer from 1000 to 3600000 milliseconds, and any other value refuses
startup. `GET /readyz` shows the value in effect as
`introspection.outageHoldMs`.

While the database answers nothing changes: every introspection runs the
query, and the hold is never consulted. Each active answer for an `sh_at_`
token adds or refreshes that audience's in-memory confirmation, keyed by the
token hash (never the token), with the time of the check; an `unknown`,
`revoked` or `expired` answer removes every audience for the token. At most
10000 tokens are remembered per process, least recently used first out. A
live `audience` refusal removes that audience's earlier confirmation while
retaining the token's other audiences. When the query then fails with a
connection-class
database error (connection refused, reset or timed out, DNS failure, pool
connect timeout, connection terminated, SQLSTATE class `08`, `57P01`-`57P03`,
`53300`), and only then, the remembered answer for that token is served if it
is at most the hold old and the token has not expired. Held answers stop one
second before the hold or the token would run out, so a verifier never reads
a held `exp` as already passed. Any other error, a
token with no remembered answer, or a stale one still fails with 500 as
before, so the edge keeps answering 503. The hold is per process: each
replica remembers only the tokens it verified itself.

The verifier sees the normal active answer plus `held: true`, with `exp`
clamped to the earlier of the token's expiry and the end of the hold. The
requested audience must have its own still-current authoritative active
answer, and the `workspace` check still runs against the request. A request
that sends `machine` is never held: machine ownership needs the node-claims
query, so it still fails with 500. `sh_wk_` and `sh_fr_` tokens are never
held.

The bound this accepts: a revocation, membership removal or workspace removal
that happened after the token's last successful introspection and before the
outage is not visible until the hold runs out or the database returns. The
Desktop uploads, and so introspects, continuously, so for an active Desktop
that window is the gap since its last upload. Each held answer is logged as
`[selfhost-api] token introspection held` with `token_id`, `aud`,
`workspace`, `age_ms` (time since the last successful check) and `cause` (the
error's errno or SQLSTATE); the token is never logged.

#### Relayfile agent tokens

An agent that talks to relayfile presents a workspace API token of purpose
`relayfile-agent`. A workspace owner or admin mints it with
`POST /api/v1/workspaces/{id}/deployment-api-tokens`
`{label, purpose: "relayfile-agent", agent_name, aud, expiryDays? | neverExpires?}`;
the `sh_wk_` value is shown once. `agent_name` follows the node id pattern
(`[A-Za-z0-9._:-]`, 1-200) and is unique among the workspace's non-revoked
relayfile-agent tokens (409 otherwise; revoke the old one first). `aud` must
normalize to one of the accepted introspection audiences, so minting is a 400
while introspection is disabled. Scopes are fixed: `fs:read`, `fs:write`,
`sync:read`, `sync:trigger`, never admin scopes.

Introspecting such a token answers with `principal_type: "agent"`, `sub` and
`token_id` set to the token id, `email: null`, `agent_name`, `machine_id: null`,
the token's workspace, organization and scopes, `aud` (the stored audience),
`iat` (mint time) and `exp`. `exp` is the token's own expiry when it has one;
a token that never expires gets `now + 3600` recomputed on every call, so a
caller may cache an answer for at most an hour and revocation takes effect on
its next check. Inactive reasons: an `sh_wk_` with no such token is
`unknown`; any other `sh_wk_` token is `wrong-kind`;
then `revoked`, `expired`, `audience` (the request `aud` must normalize to the
token's stored `aud`), `workspace` (same rule as for users), and any `machine`
is `machine_not_owned`, since an agent token is not a computer.

#### Acquisition operator tokens

An operator service (Backend, Cloud) that drives session acquisition in
RelayHistory presents a workspace API token of purpose `acquisition-operator`.
Only a workspace owner or admin mints or revokes one, with their own user
token, through the same routes as every workspace API token:
`POST /api/v1/workspaces/{id}/deployment-api-tokens`
`{label, purpose: "acquisition-operator", aud, expiryDays? | neverExpires?}`,
`GET` on the same path, and `DELETE .../deployment-api-tokens/{tokenId}`. Like
every `/api/v1` route they are also served at `/cloud/api/v1`. There is no
internal or service-token mint path: a workspace API token, the internal
service token or the bootstrap token is a 401 there. The `sh_wk_` value is
shown once. `aud` is required and must normalize to one of the accepted
introspection audiences (so minting is a 400 while introspection is
disabled); `agent_name` is a 400. The scope is fixed to `acquisition:operate`
(a `scope` or `scopes` field is a 400 for every purpose). The token may never
expire (`neverExpires: true`) or expire after `expiryDays` (1-365, default
90). A workspace may hold several at once.

Introspecting one answers like a relayfile agent token except
`principal_type: "service"`, `agent_name: null` and
`scopes: ["acquisition:operate"]`; the inactive reasons are the same
(`revoked`, `expired`, `audience`, `workspace`, and any `machine` is
`machine_not_owned`).

#### Relay node tokens

A relay node host presents a workspace API token of purpose `relay-node`,
minted through the same routes with
`{label, purpose: "relay-node", nodeName, expiryDays?}` (scopes fixed to
`relay:workspace:read`, `relay:nodes:read`, `relay:nodes:enroll`,
`relay:agents:read`; expires within 365 days; several per `nodeName`). It is
accepted only by the `/relay-node/v1` broker; every other workspace API token
gate treats it as no credential and introspection answers `wrong-kind`. See
[relay-node-credential.md](relay-node-credential.md).

#### Workspace agent identity tokens

A workspace agent identity token lets an unattended agent (a CI job, a
scheduled worker, a bot) join this workspace's Relay as its own named agent,
not as a person. It is a workspace API token (`sh_wk_`) of purpose
`agent-identity`, with scopes fixed to exactly `["relay:agent"]`. An owner or
admin mints it on the usual route:

```sh
curl -s -X POST "$CONTROL_URL/api/v1/workspaces/$WORKSPACE_ID/deployment-api-tokens" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"purpose": "agent-identity", "agentName": "release-bot", "expiryDays": 30}'
```

- `agentName` is required. It is trimmed, at most 64 characters, must pass
  the Relay agent-name rules (a letter or digit, then letters, digits, `.`,
  `_` or `-`), and may not be a reserved Relay name in any letter case or
  start with `launcher-` or `cursor-cloud-`. Otherwise the answer is `400`.
- `label` is optional and defaults to the name.
- `expiryDays` is 1 to 365 (default 90). The token always expires:
  `neverExpires: true` is `400`.
- A member who is not an owner or admin gets `403`. An enrollment-operator
  token gets `403 enrollment_operator_scope`, and an agent identity token
  (like any other workspace API token) gets `401`.
- The response carries the plaintext `accessToken` once.

The identity is keyed by the workspace and the lower-cased name, and keeps
the letter case of its first mint. A name that a person's hosted Relay
participant or a linked Desktop agent of this workspace already uses is
`409 name_taken`.

Before minting, the route also reads the workspace's Relaycast roster for the
name (the identity's first-mint letter case when it already exists):

- no roster agent has the name: the token is minted;
- the roster agent is the one this identity registered at an earlier join:
  the token is minted (rotation keeps working after the agent joined);
- any other roster agent has it, released or not: `409 name_taken`;
- the roster cannot be read (network error, or an error answer other than
  not found): `503 relay_unavailable` with `Retry-After: 5`. Nothing is
  written: no identity and no token.

For an owner or admin caller, the route's workspace access check runs first
and binds a workspace that has no Relaycast binding yet, as every owner/admin
route does; the roster is then read with that binding. When the installation
cannot provision the binding, the route answers `503 relaycast_not_ready` with
`Retry-After: 5` and writes nothing. The roster read runs before, and outside,
the minting transaction, so check and mint are not atomic: an agent can take
the name on the roster in between. The identity's join is the backstop: it
never attaches to a roster agent the identity does not own, and refuses the
registration instead. Names given by relay nodes are not checked.

In the other direction, a person cannot take an identity's name, in any letter
case: `join_relay` with that name (or an automatic name equal to it) is
refused with "That relay name is already taken", in the transaction that
writes the participant and before any Relaycast call, and on a gate-only
install also before relaygate enrols anything. MCP OAuth consent reports the
name as taken. Neither direction takes a lock against the other, so a person's
join and an identity's first mint for the same name, at the same moment, can
both pass their checks; the identity's join then refuses the name because the
person's roster agent holds it. Not covered by the refusal: Agent Relay
Desktop identity sync (Desktop registers its agents on Relaycast itself;
Control only records them) and the participants Control registers for
Replicas, Amp, Capy, chief, Factory, Grok routines and webhook agent links.
The identity's join refuses any of those names held on the roster.

The agent presents the token as a header bearer on the shared-sessions MCP
facade only:

```sh
curl -s -X POST "$CONTROL_URL/api/v1/mcp/shared-sessions" \
  -H "Authorization: Bearer $AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
       "params": {"name": "join_relay", "arguments": {}}}'
```

It can:

- call the Relay messaging tools (`join_relay`, `leave_relay`,
  `relay_status`, `list_relay_agents`, `get_relay_agent_card`,
  `set_relay_agent_card`, `send_relay_message`, `get_relay_message_status`,
  `read_relay_conversation`, `check_relay_inbox`, `list_relay_channels`,
  `subscribe_relay_channel`, `unsubscribe_relay_channel`,
  `post_relay_channel`, `read_relay_channel`) and `describe_capabilities`,
  which reports `auth_mode: "agent_identity"`;
- use `ask_owner_question` and `get_owner_question` when the owner inbox is
  enabled, before or after joining Relay. New questions go to the identity's
  original creator while they are a workspace member, or to the longest-serving
  organization owner with current access to the workspace. Polling and replay
  require the original recipient to retain workspace access. If they have left,
  use a new idempotency key to submit a new question. Use `blocking` when work has
  stopped and `urgent` when the decision is time-sensitive;
- act only as its own agent. `join_relay` with no arguments joins as that
  agent. A `join_relay` `name`, or an `as` on any other tool, must equal the
  token's name, ignoring letter case (`name` accepts only lowercase letters,
  digits and `-`, so omit it for other names).

It cannot:

- call any other tool. `tools/list` names only the tools above, and any other
  `tools/call` is refused with `403` before a tool runs. That covers agent
  launch and release, Desktop and webhook-inbox linking, shared-session,
  summary, timing and team-activity reads, customer support, provider
  bindings (Amp, Factory, Replicas, Capy) and UI tools;
- join with `desktop_address`, `cursor_identity_token` or another `name`, or
  act `as` another agent; those are refused with a message naming its agent;
- authenticate from a cookie, on `/mcp` or any other MCP path, or on any
  other route: every other workspace API token gate refuses it as before,
  and introspection reports it inactive;
- read or act in another workspace: the workspace and organization come only
  from the token row, and it holds no membership;
- mint, list or revoke tokens.

Gate-only installs (relaygate) enrol hosted participants for a person only,
so there the token is admitted but `join_relay` and the acting tools refuse
with a message saying so.

Rotation and revocation: minting again with the same name (any letter case)
issues a new token for the same identity, and the agent keeps its Relay
participant. Older tokens stay live until they expire or are revoked. The
token list (`GET .../deployment-api-tokens?purpose=agent-identity`) shows
`purpose` and `agent_name` on each item. `DELETE
.../deployment-api-tokens/{tokenId}` revokes one token and leaves the others
live; revoke every token of the name to stop the agent. The identity and its
participant row (table `agent_identities` and
`hosted_relay_participants.agent_identity_id`, migration 0086) are kept, so a
later mint resumes the same agent.

#### Desktop session scopes

Sessions issued to the Desktop (and CLI) through the device flow, and the
Desktop browser handoff (`/cloud/api/v1/cli/login`) and its exchange
(`POST /cloud/api/v1/auth/desktop/session`), carry `cli:auth`, `rth:read`,
`rth:sync` and `rth:acquire` (Desktop handoff sessions also carry
`desktop:workspaces`). Dashboard browser sessions (the `/login` page, SSO and
email-link sign-in) carry `cli:auth`, `rth:read`, `rth:sync` and `account`,
never `rth:acquire`. A
refresh keeps the session's scopes, so a session issued before `rth:acquire`
existed gains it only at the next sign-in. Introspection returns the scopes
verbatim.

#### Desktop client telemetry

On every `GET /api/v1/workspaces/{id}/access/me` (Desktop reads it at
sign-in, on workspace refresh and every 15 minutes) Control records what a
device-client session reports about itself on its `token_sessions` row:
`client_version` and `client_platform` from the `User-Agent`
`AgentRelayDesktop/<version>` or `AgentRelayDesktop/<version> (<platform>)`,
`policy_revision_applied` from the `X-Agent-Relay-Policy-Revision` header
(the workspace policy revision the client applied, a non-negative integer),
and `policy_seen_at`. Only sessions from the device flow, the Desktop
browser sign-in exchange and enrollment-key exchanges record it; browser
account sessions, unredeemed handoffs and every other credential never do.
Values are parsed strictly (version up to 64 characters of `[0-9A-Za-z.+-]`,
platform up to 32 characters of `[a-z0-9_-]` after lower-casing, revision
0 to 2147483647); anything else is ignored and the read answers as usual. A
missing value leaves its column as it was, and the row is written only when
a value changed or `policy_seen_at` is null or older than 10 minutes. The
uploader's `X-Agent-Relay-Capture-Policy-Revision` header is unrelated.
Whether the applied revision matches the current policy is computed by the
fleet read model from these columns, not stored.

#### Desktop enrollment keys

An organization owner or admin can sign an employee's Desktop in without a
browser: mint an enrollment key for the employee, hand it to the
installer, and the installer exchanges it for a normal device session bound
to that employee. A key is single-use by default; a per-person key may sign
in several of the employee's machines (`maxUses`). The API is the only
surface; there is no dashboard page.

Mint, list and revoke use the workspace API token routes (owner or admin
only):

- `POST /api/v1/workspaces/{id}/deployment-api-tokens` with
  `{label, purpose: "desktop-enrollment", email, mcpConsent?, policyConsent?,
  maxUses?, expiryDays?}`.
  The answer carries the key (`sh_ek_...`) once, like every other workspace
  API token.
  - `email` names the employee. An existing member of the organization is
    bound as is. A new address gets a user (no password, no verified-email
    claim) and a `member` membership of this organization, in the same
    transaction and lock order as every other membership writer, audited as
    `membership.provision`. An address that already belongs to another
    organization but not this one is refused with `409 invitation_required`:
    invite that person instead.
  - `mcpConsent` is `"admin"` or absent. With `"admin"` the admin consents
    to Desktop MCP access on the employee's behalf (below).
  - `policyConsent` is `"admin"` or absent. With `"admin"` the admin
    consents to the workspace policy on the employee's behalf: every session
    the key provisions is a managed session (below, and
    [workspace-policy.md](workspace-policy.md)).
  - `maxUses` is an integer from 1 to the `SELFHOST_ENROLLMENT_MAX_USES`
    ceiling (default 50, never above 500); default 1, a single-use key. The
    key signs in up to that many machines of the same employee; every
    exchange signs in the member bound at mint (the installer never names
    anyone).
  - `expiryDays` is 1 to the ceiling, default 7 (or the ceiling, if lower).
    The ceiling is `SELFHOST_ENROLLMENT_MAX_DAYS` (default 30) for a
    single-use key and `SELFHOST_ENROLLMENT_MULTI_USE_MAX_DAYS` (default 90)
    for a key with `maxUses` above 1; a longer request is refused with
    `400 invalid_request`. Keys always expire; `neverExpires: true` is
    refused with `400`.
  - `email`, `mcpConsent`, `policyConsent` and `maxUses` are refused with
    `400` for every other purpose.
  - The ceilings are read from the environment on every mint. Each is a
    positive integer; any other value (empty, `0`, `abc`, `5.5`) means the
    default. Day ceilings never exceed 365. `SELFHOST_ENROLLMENT_SELF_MINT_MAX_DAYS`
    (default 7) applies to member self-minted keys only (see "Member
    self-mint" below), never to an admin mint.
- `GET /api/v1/workspaces/{id}/deployment-api-tokens` lists the keys with
  `userId`, `userEmail`, `mcpConsent`, `policyConsent`, `exchangedAt`,
  `exchangedHostName` and `mintedByTokenId` (these are `null` on other
  purposes; `mintedByTokenId` is also `null` on a key a person minted), and
  `maxUses` and `useCount` (`1` and `0` on other purposes). `exchangedAt`
  and `exchangedHostName` name the latest exchange; once the key is spent,
  the last one. The list is the
  newest 100 tokens of the workspace; add `?purpose=desktop-enrollment` (or
  any other purpose) to list one purpose only, so many keys never hide the
  other tokens. An unknown purpose is `400 invalid_request`.
- A key's `status` is `revoked`, else `exchanged` once it has been spent
  (`useCount` reached `maxUses`), else `expired` past its expiry, else
  `active`.
- `DELETE /api/v1/workspaces/{id}/deployment-api-tokens/{tokenId}` revokes
  the key and, if it was exchanged, every session it provisioned (including
  refreshed sessions and their MCP child sessions), with revoked reason
  `enrollment_key_revoked`. Desktop relay identities are keyed by source,
  not by session, so they are not deleted; they cannot be used without a
  live session.
- When the person changes their own password (`POST /api/v1/me/password`),
  every key bound to them is revoked, admin-minted ones included ("Changing
  your own password").

The employee can see, mint and revoke their own keys with a signed-in user
token (`cli:auth` or `account` scope) in the token's organization:

- `GET /api/v1/me/enrollment-keys` answers
  `{keys: [{id, label, status, mcpConsent, policyConsent, maxUses, useCount,
  createdAt, expiresAt, exchangedAt, exchangedHostName, mintedBy}]}`,
  `status` as above.
- `POST /api/v1/me/enrollment-keys` mints a key for the caller's next
  machine; see "Member self-mint" below.
- `DELETE /api/v1/me/enrollment-keys/{id}` (a bearer token, or the `/cloud`
  session cookie from a same-origin page; otherwise `403 csrf_rejected`)
  answers `204` with the same
  cascade as the admin revoke, or `404 token_not_found` for a key that is
  not theirs.

##### Member self-mint

A member who is already signed in can mint a key for their own next machine,
without an admin:

```http
POST /api/v1/me/enrollment-keys
{ "label": "new laptop", "expiryDays": 3 }
```

- The caller is the session's user (a bearer `cli:auth` or `account` token,
  or the `/cloud` session cookie from a same-origin page; otherwise
  `403 csrf_rejected`). The key is minted in the session's workspace, for the
  caller's own user and email; the body cannot name anyone else.
- The body accepts only `label` (1-128 characters, default
  `Desktop self-renewal`) and `expiryDays`. Any other key (`email`,
  `maxUses`, `mcpConsent`, `policyConsent`, `purpose`, ...) is refused with
  `400 invalid_request`.
- `maxUses` is always 1.
- `expiryDays` defaults to, and may not exceed,
  `SELFHOST_ENROLLMENT_SELF_MINT_MAX_DAYS` (default 7), or
  `SELFHOST_ENROLLMENT_MAX_DAYS` when that is lower. A longer or non-integer
  value is `400 invalid_request`.
- Consent is inherited, never raised: when the calling session was
  provisioned by one of the caller's own enrollment keys, the new key copies
  that key's `mcpConsent` and `policyConsent`. Any other session (device
  flow, browser sign-in) mints a key with both `null`.
- A person may hold at most 5 unexchanged keys in the organization (not
  used, not revoked, not expired; admin-minted keys count). The sixth
  self-mint answers `409 self_mint_limit`; exchange or revoke one first. The
  cap does not apply to admin mints.
- At most 10 self-mints per person per hour; then `429 rate_limited` with
  `Retry-After`.
- `SELFHOST_ENROLLMENT_SELF_RENEWAL=false` turns the route off with
  `403 self_mint_disabled` (listing and revoking stay available).

The answer is `201` with the same shape as the admin mint: the key record
(`purpose: "desktop-enrollment"`, `maxUses: 1`, `useCount: 0`, the inherited
consent) plus `accessToken`, shown once. The mint is audited
`api_token.create` and `enrollment_key.self_mint`, both with the member as
actor.

The installer exchanges the key, once per use, at
`POST /api/v1/auth/enrollment/token` (also under `/cloud`):

```json
{ "enrollment_key": "sh_ek_...", "client_name": "Agent Relay Desktop", "desktop_host_name": "build-01" }
```

`client_name` follows the device flow rules (1 to 120 characters, reserved
names refused); `desktop_host_name` is required (1 to 80 characters). The
`200` body is the `POST /api/v1/auth/device/token` body: `access_token`,
`refresh_token`, `token_type`, `access_token_expires_at`,
`refresh_token_expires_at`, `scope` and `api_url`, plus `managed` (boolean:
the key carries `policyConsent: "admin"`) and `policy_revision` (the
organization's workspace policy revision, 1 when unset; compare it with a
cached policy) and `workspace_policy` (the served document, as on
`access/me`, with this session's `managed`). The session carries the
device scopes, is labelled with `client_name` and stores the host name. Each
exchange uses the key once, under a lock on the key row, so concurrent
exchanges never exceed `maxUses`. A
missing, expired, revoked or spent (every use taken) key gets one answer,
`400 {"error": "invalid_grant", "error_description": "..."}`, whatever the
reason. The route allows 30 exchanges per client address per 5 minutes and
then answers `429 slow_down`.

Every exchange is audited `enrollment_key.exchange` as the employee, target
`<key id> ip=<client address> host=<desktop_host_name> use=<n>/<maxUses>
client=<version>`, where `<version>` comes from a
`User-Agent: AgentRelayDesktop/<version>` header (`unknown` without one).
The key itself is never logged or audited.

Managed sessions: a session provisioned by a key with
`policyConsent: "admin"` is managed. `GET /api/v1/workspaces/{id}/access/me`
serves its `workspace_policy` with `managed: true` (every other session:
`false`), and introspection answers `managed: true` for its access token
(see [workspace-policy.md](workspace-policy.md)). A refresh keeps it managed,
like the provisioning link.

Consent: a key minted with `mcpConsent: "admin"` yields a Desktop-verified
session, exactly like a Desktop browser-consent handoff, so the Desktop can
mint its MCP credential at once. Without it the session is unverified like
a device-code session, and Desktop MCP waits for the employee's own browser
consent. The consent is visible to the employee in their key list and in
`GET /api/v1/auth/whoami`, which answers `provisioning` for a session
issued by an enrollment key:

```json
{ "kind": "enrollment_key", "keyId": "...", "label": "...", "mcpConsent": "admin",
  "mintedBy": { "id": "...", "name": "..." }, "mintedAt": "...", "exchangedAt": "..." }
```

and `provisioning: null` for every other session. A refresh keeps the link.

Removing a member (`DELETE /api/v1/organizations/{id}/memberships/{userId}`)
revokes that user's enrollment keys in the organization and the sessions
they provisioned, exchanged keys included, one `api_token.revoke` audit row
per key with `reason=member_removed`. Re-adding the person does not revive
those sessions; mint a new key.

Discovery: `GET /api/v1/capabilities` answers `enrollment_keys: true` and
`GET /api/v1/auth/login-config` answers `enrollment_keys: true`; an installer
falls back to the device flow when the field is absent. Both also answer
`enrollment_self_mint`, `false` when `SELFHOST_ENROLLMENT_SELF_RENEWAL=false`
turns member self-mint off, else `true`.

The key is not a bearer. Every workspace API token gate, the relay node
broker and the admin routes treat `sh_ek_` as no credential (`401`), and
introspection answers `wrong-kind`. Only the exchange route accepts it.

Audit actions (all in the minting workspace's audit log, `GET /api/v1/workspaces/{id}/admin/audit`):
- `api_token.create`: target `<keyId> (desktop-enrollment: user <userId>[ mcpConsent=admin])`
- `membership.provision`: actor the minting admin, target `<userId> <email> role member`
- `enrollment_key.self_mint`: actor the member, target `<keyId> (desktop-enrollment: user <userId>[ mcpConsent=admin][ policyConsent=admin][ from=<source key id>])`
- `enrollment_key.exchange`: actor the employee, target `<keyId> ip=<client address> host=<host name>`; never the key
- `api_token.revoke`: target `<keyId> (desktop-enrollment: user <userId>) sessions=<n>`, with ` reason=member_removed` when a membership removal revoked it

An action taken with an enrollment-operator token (below) is recorded with
actor kind `token` and the operator token's id as the actor id.

##### Enrollment operator tokens

A fleet rollout mints keys from an MDM script, not from a signed-in admin.
For that an owner or admin mints one workspace API token of purpose
`enrollment-operator` (`sh_wk_`, scope `enrollment:mint`) with the usual
`POST /api/v1/workspaces/{id}/deployment-api-tokens` and
`{label, purpose: "enrollment-operator", expiryDays?}`. It expires like
other workspace API tokens (default 90 days, at most 365);
`neverExpires: true` is refused with `400`.

Keep the token in the MDM's secret store and hand it to the rollout script
from there. Never send it over Relay, paste it into a chat or commit it to
git: it mints sign-in keys for any address the organization may provision.

The token is accepted on exactly three routes, and only for its own
workspace:

- `POST /api/v1/workspaces/{id}/deployment-api-tokens` with
  `purpose: "desktop-enrollment"` and the same body as an admin mint.
  Any other purpose is `403 enrollment_operator_scope`. The key records the
  operator as `mintedByTokenId`; its `createdBy` is `null`, and so is
  `provisioning.mintedBy` in the employee's `GET /api/v1/auth/whoami` and
  `mintedBy` in their `GET /api/v1/me/enrollment-keys`.
- `GET /api/v1/workspaces/{id}/deployment-api-tokens?purpose=desktop-enrollment`
  lists only the keys this operator minted. No filter, or any other
  purpose, is `403 enrollment_operator_scope`.
- `DELETE /api/v1/workspaces/{id}/deployment-api-tokens/{tokenId}` revokes
  a key this operator minted, with the same session cascade as an admin
  revoke. Any other id (another operator's key, an admin-minted key, a
  token of another purpose, the operator itself) is `404 token_not_found`.

A revoked or expired operator token, or one of another workspace, is
`401 unauthorized` on these routes. Every other admin and runtime route
answers `401` for it, as for an unknown `sh_wk_` token; introspection
answers `wrong-kind`. An
owner or admin sees the operator's keys in the full list and can revoke
them. Revoking the operator token stops further mints but leaves the keys
it minted, and their sessions, alive; revoke those keys separately.

#### Staff read grants

An owner of the operator organization (on its domains, when it has any) can
mint a short-lived `sh_sr_` credential that reads one customer workspace's
shared sessions over the shared-sessions MCP facade, without a membership.
See [staff-read-grants.md](staff-read-grants.md).

## Who may sign in

**Single mode (the default).** An email the provider did not mark unverified
signs in when one of these is true:
1. it already belongs to a member;
2. it followed an invite link sent to that same email;
3. it has any open invite (invites are accepted automatically at sign-in,
   as in hosted Cloud);
4. its domain is in `SELFHOST_AUTO_JOIN_DOMAINS`, in which case it joins as
   `member`.

Everyone else sees "<email> doesn't have access to <org>. Ask an owner or
admin to invite you." A session is bound to the organization's first
workspace.

`SELFHOST_AUTO_JOIN_DOMAINS` is the only authority for auto-join in single
mode, including when it is absent or empty. On every bootstrap pass (each
start) the bootstrap organization's rows in `organization_domains`
are made equal to the normalized list (lowercase, IDNA ASCII, a leading `@`
dropped): missing rows are inserted, extra rows deleted, and all rows are
cleared when the variable is absent or empty, which means no auto-join, as
before 0014. A change takes effect on the next restart. The domain routes
answer `409 domains_managed_by_env` to `PUT` and `DELETE` in single mode.

**Multi mode.** The organization a sign-in lands in is chosen in this order:
1. the invite the person followed (and any other open invite for the email
   in that organization); without an invite link, every open invite for
   the email (each is accepted; the session lands in the last one accepted);
2. otherwise an existing membership: the remembered organization
   (`users.last_organization_id`) when still a member, else the
   newest;
3. otherwise the organization the operator assigned the email's domain to,
   as `member`, and only for a verified email (see [Domains](#domains));
4. otherwise a personal organization named "<name>'s Workspace" with a
   `Default` workspace, when personal organizations are on; else
   `403 no_organization`.

So an invited person joins the inviting organization and never gets a
personal one, whether they sign in through the invite link or not, by any
sign-in method. Only an open invite counts: without the link, an expired or
revoked invite is ignored (a personal organization when those are on); with
the link, an expired, revoked or replaced invite answers `410` and a rotated
one `404 invite_invalid`, and nothing is created. An invite created while a
personal organization's Relaycast workspace is being provisioned still wins:
the selection runs again before the organization is written and the unused
workspace is released. Someone who already has a personal organization keeps
it when invited later and lands in the inviting organization on their next
sign-in. Invite and sign-in emails are compared lower-cased and trimmed.

The workspace is the remembered one (`last_workspace_id`) when it is in that
organization, else the organization's oldest. A refused sign-in rolls back
and leaves no user row. Personal and self-serve organizations need
`RELAYCAST_INTERNAL_SECRET` to create their Relaycast workspace; without it
they answer `503 not_ready`.

## Session bridge for organizations moved from Agent Relay Cloud

When an organization moves from Agent Relay Cloud to this deployment, its
people still sign in to Cloud out of habit. The session bridge lets a browser
that holds a live Cloud session continue here without signing in again:
Cloud signs a short-lived, single-use assertion naming the person, and this
deployment verifies it and issues its own browser session. This deployment
never validates a Cloud session or a Cloud token; it only trusts the
assertion's signature, under keys the operator configured.

It is off by default (`SELFHOST_CLOUD_BRIDGE_ENABLED`). While it is off,
every route below answers 404 like an unknown route.

### Flow

1. `GET /cloud/api/v1/auth/cloud-bridge/start?next=<path>` (also served as
   `/api/v1/auth/cloud-bridge/start`). This deployment makes a 32-byte random
   nonce, stores `{nonce, next}` in the encrypted HttpOnly attempt cookie
   `agent_relay_cloud_bridge` (Path `/cloud/api/v1/auth/cloud-bridge/consume`,
   5 minutes, `SameSite=None; Secure`) and redirects to
   `SELFHOST_CLOUD_BRIDGE_HANDOFF_URL?nonce=<nonce>`. Only the nonce goes to
   Cloud. `next` must be a same-site path; anything else becomes `/`.
2. Cloud's handoff page, for a person with a live Cloud session, signs an
   assertion for that nonce and auto-posts a form to
   `POST /cloud/api/v1/auth/cloud-bridge/consume` with the single field
   `assertion`. It must post to the `/cloud` form of the path: the attempt
   cookie is only sent there.
3. This deployment checks the request and the assertion, spends it, signs the
   person in, sets the usual session cookie (Path `/cloud`), clears the attempt
   cookie and answers `303` to `next` (checked again as a same-site path).

The consume request is a cross-site form post by design, so it is exempt from
this deployment's same-origin rule for its own forms. Instead its `Origin`
header must equal the origin of `SELFHOST_CLOUD_BRIDGE_HANDOFF_URL` exactly; a
missing header, `null` or any other value is refused before the assertion is
read. A handoff page served with `Referrer-Policy: no-referrer` makes
browsers send `Origin: null` on its form post, and the bridge then refuses
every sign-in: Cloud's handoff page must use a policy that keeps the origin
(for example `strict-origin-when-cross-origin`). The attempt cookie is
`SameSite=None` because a `Lax` cookie is not sent on a cross-site POST.

### The assertion

A compact JWS signed with Ed25519, verified with Node's own crypto.

| Part | Rule |
| --- | --- |
| `alg` (header) | Exactly `EdDSA` |
| `typ` (header) | Exactly `cloud-bridge+jwt` |
| `kid` (header) | Required; one of the configured keys (Cloud uses the RFC 7638 thumbprint; it is compared as opaque text) |
| `crit` (header) | Refused when present |
| `iss` | Exactly `SELFHOST_CLOUD_BRIDGE_ISSUER` |
| `aud` | A string exactly equal to `SELFHOST_CLOUD_BRIDGE_AUDIENCE` (an array is refused) |
| `sub` | Required. The Cloud user id, which the import keeps as the user's id here. The only identity key: the account is never matched by email |
| `org_id` | Required. The organization being bridged into |
| `workspace_id` | Optional. Used when it names a workspace of that organization; otherwise ignored |
| `auth_time` | Required. When the person signed in to Cloud (seconds) |
| `auth_method` | Optional. Recorded in the audit row only |
| `use` | Exactly `browser` |
| `nonce` | Required. Must equal the nonce in this browser's attempt cookie |
| `jti` | Required, opaque, at most 128 characters. Single use |
| `iat`, `exp` | Required. `exp - iat` at most 120 seconds; `iat` not more than 30 seconds in the future; `exp` not more than 30 seconds in the past |
| `nbf` | Optional. Refused when more than 30 seconds in the future |
| `email` | Ignored |

The whole assertion is capped at 4 KiB. The signature is verified before any
claim is judged.

### What it never does

- It creates nothing: no user, organization, membership, workspace or
  invitation. The person, the organization's bridge window and the membership
  must already exist. An invite or an auto-join domain that matches the
  person's email does not help, and neither do the admin-email rules.
- It accepts no Cloud token or Cloud session cookie.
- It exchanges no Desktop credential, MCP OAuth grant or API token. Desktop
  completes its normal browser sign-in on the bridged browser session.

### Checks and refusals

In order, after the assertion verified: the user exists (by `sub`), the
organization has an open bridge window, the user is a member, `auth_time` is
not older than `SELFHOST_CLOUD_BRIDGE_MAX_AUTH_AGE_SECONDS` (nor in the
future beyond the skew), and the person has not signed out here since. Then
the workspace is chosen: the `workspace_id` claim when it is the
organization's, else the person's last used workspace there, else the oldest.
The session is labelled "Browser sign-in (moved from Cloud)" and audited as
`auth.cloud_bridge.accepted` (target: `jti` and `authMethod`). The assertion's
`jti` is spent before these checks, so a refused assertion cannot be retried.

**Signed out since.** Cloud cannot end its own session server-side, so a kept
copy of it could otherwise bridge again. Signing out of this deployment (or a
password reset or operator session removal) ends bridging for every Cloud
sign-in made before it; a new Cloud sign-in can still bridge while the
organization's window is open. Precisely: any session of the person ended at
or after `auth_time` refuses the assertion, except a session ended by a
workspace switch or by removing one Desktop MCP provider, which are not
sign-outs.

Refusals are HTML pages with a link to `/login`. They are never cached and
always clear the attempt cookie. The page's `x-error-code` header carries the
code:

| Code | Status | When |
| --- | --- | --- |
| `cloud_bridge_invalid` | 400 | Anything wrong with the request or the assertion: Origin, missing or expired attempt cookie, nonce mismatch, header, signature, claims, lifetime, replay |
| `cloud_bridge_user_unknown` | 403 | No user here has the `sub` id |
| `cloud_bridge_org_not_moved` | 403 | The organization has no open bridge window |
| `cloud_bridge_not_member` | 403 | The user is not a member of the organization |
| `cloud_bridge_auth_too_old` | 403 | The Cloud sign-in is older than the maximum age |
| `cloud_bridge_signed_out` | 403 | The person signed out here after that Cloud sign-in |

A `503 not_ready` page means the installation or the organization's workspace
is not set up yet.

Every refusal writes one log line, `cloud bridge refused`, with an internal
`reason`: `origin`, `attempt_missing`, `malformed`, `wrong_type`, `wrong_alg`,
`unknown_kid`, `bad_signature`, `wrong_issuer`, `wrong_audience`, `expired`,
`not_yet_valid`, `lifetime_too_long`, `wrong_use`, `nonce_mismatch`,
`replayed`, `user_unknown`, `org_not_moved`, `not_member`, `auth_too_old` or
`signed_out`. The line names the `kid` when it is plain base64url text, and
`sub`, `orgId` and `jti` only once the signature verified. It never holds the
assertion, any part of it, the nonce or the cookie. When the signature
verified and the organization exists here, the refusal is also audited in it
as `auth.cloud_bridge.refused` with the reason.

**Rate limits.** Per source address: 30 starts and 30 consumes per 5
minutes. Once the signature verified: 10 per person (`sub`) and 1,200 per
organization per 10 minutes. Over a limit, the browser gets the usual
"Too many attempts" page (429).

### Configuration

| Variable | |
| --- | --- |
| `SELFHOST_CLOUD_BRIDGE_ENABLED` | `true` or `false` (default); anything else fails start-up |
| `SELFHOST_CLOUD_BRIDGE_ISSUER` | Required when enabled. The exact `iss` |
| `SELFHOST_CLOUD_BRIDGE_AUDIENCE` | Required when enabled. The exact `aud` |
| `SELFHOST_CLOUD_BRIDGE_HANDOFF_URL` | Required when enabled. https (http only on localhost), no query or fragment |
| `SELFHOST_CLOUD_BRIDGE_PUBLIC_KEYS[_FILE]` | Required when enabled. JWKS with 1-4 Ed25519 public keys (`kty` `OKP`, `crv` `Ed25519`), unique `kid`s, no `d` member |
| `SELFHOST_CLOUD_BRIDGE_MAX_AUTH_AGE_SECONDS` | Optional, default `2592000` (30 days), at most `7776000` (90 days) |

**Key rotation.** Change `SELFHOST_CLOUD_BRIDGE_PUBLIC_KEYS` and restart. It
holds up to 4 keys, so the old and new key can be listed together while
Cloud switches over; remove the old one afterwards.

### Operator routes

Bootstrap bearer only, like the
[installation settings](#installation-settings-kill-switches); 404 while the
bridge is off.

- `GET /api/v1/installation/cloud-bridge/organizations` lists
  `{organizations: [{organizationId, opensAt, closesAt, setBy, updatedAt}]}`.
- `PUT /api/v1/installation/cloud-bridge/organizations/{organizationId}` with
  `{"closesAt": "<time>", "opensAt": "<time>", "setBy": "<who>"}` opens or
  changes the window. `opensAt` defaults to now; `closesAt` must be in the
  future and at most 90 days after `opensAt`; `setBy` (1-120 characters) names
  who made the change, since the bootstrap bearer names no person. An unknown
  organization is 404; one with no members is `409 organization_empty`.
  Audited as `installation.cloud_bridge.organization_set`.
- `DELETE` on the same path removes the window (`204`; 404 when there is
  none). Audited as `installation.cloud_bridge.organization_removed`.

List an organization only after its import has been applied and verified, as
part of the same operator step.

### Operations

- Cloud must end the Cloud session it vouches for when it signs the
  assertion, so the person is not signed in to both.
- A reverse proxy in front of a separate dashboard host must route
  `/cloud/api/v1/auth/cloud-bridge/start` and
  `/cloud/api/v1/auth/cloud-bridge/consume` to this service and pass
  `Set-Cookie` on the consume response.

**Removal.** The bridge is a migration tool. Once the last organization's
window has closed, set `SELFHOST_CLOUD_BRIDGE_ENABLED=false`. Its routes,
tables (`cloud_bridge_organizations`, `cloud_bridge_assertions`) and settings
can be deleted in a later release.

## Invites

Owners and admins invite people by email from Settings → Members. The API
calls are below. They take a dashboard session (a same-origin JSON request)
or the bootstrap bearer.

| Call | Purpose |
|---|---|
| `GET /api/v1/organizations/{org}/invitations` | Open invites, without their links |
| `POST /api/v1/organizations/{org}/invitations` `{email, role}` | Creates an invite. Returns `{invitation, inviteUrl, emailDelivery: sent\|failed\|not_configured}` |
| `POST /api/v1/organizations/{org}/invitations/{id}/link` `{send?}` | Issues a new link (the old link stops working and the expiry restarts). Optionally re-emails it |
| `DELETE /api/v1/organizations/{org}/invitations/{id}` | Revokes an invite |
| `GET /api/v1/auth/methods` | Which sign-in methods and invite delivery are configured (for the dashboard) |

How invites behave:
- The link is `<dashboard>/login?invite=sh_inv_...`. Only its SHA-256 is
  stored, so the link is shown once. Use "new link" to copy it again.
- Links are single use and expire after `SELFHOST_INVITE_TTL_HOURS`
  (default 7 days).
- A new invite for the same email replaces the open one.
- Inviting an existing member is refused.
- The invitee must sign in with the invited email.
- When SMTP is configured, the invite is emailed. The link is returned
  either way.

Audit actions:
- `invitation.create`
- `invitation.rotate`
- `invitation.revoke`
- `invitation.accept`
- `membership.auto_join`
- `membership.provision` (a desktop enrollment key minted for a new member; see "Desktop enrollment keys")
- `membership.update`
- `membership.remove`

## Roles

| Role | Can |
|---|---|
| `owner` | Everything, including granting or removing `owner` |
| `admin` | Invite `admin`/`member`/`guest`, change and remove admins, members and guests, manage workspace settings |
| `member` | Use the workspace and view settings and members |
| `guest` | Nothing by default: their own account, and sessions shared with them by link |

The last owner cannot be demoted or removed.

### Guests

`guest` ranks below `member` and is denied by default. A guest sees no member
list, workspace list, sessions, policy or Relay messages.

- **What a guest can call** is the list in `src/auth/guest-access.ts`: who they
  are, changing their own password, the installation's capabilities, the
  organizations they belong to, and claiming and reading sessions shared with
  them by link (docs/session-shares.md). Every other route answers 403
  `guest_forbidden`, or 401 where it authenticates on its own. A new route is
  closed to guests until it is listed there.
- **Only the first workspace** of the organization is named to a guest. Their
  sign-in has to be bound to one.
- **Other services** see `role: "guest"` with empty `scopes` from token
  introspection, so a service that does not know the role grants nothing. Control
  mints no session-read token for a guest.
- **Making a member a guest** ends what removal ends, because the membership row
  is replaced: they are signed out everywhere and lose MCP connections, desktop
  enrollment keys, Relay and Desktop identities, provider bindings, machines,
  Connect host seats, team and directory membership, and the shares they
  created. They sign in again as a guest. Sessions shared with them stay. As on
  removal, a Relaycast workspace key their machine already holds is not rotated,
  and a session-read token issued earlier works until it expires.
- **New checks of membership** must exclude guests (`role <> 'guest'`) unless
  they serve the routes above. A membership row alone does not mean access.
- Auto-join domains and enrollment keys add people as `member`. Auto-join does
  not change an existing guest, and an enrollment key for one is refused (409
  `guest_not_allowed`).

Per-person and per-group session access (relaygate) does not reach guests:
Control gives them no read token, and they see only sessions shared by link. Migration 0127 allows the role.

## Tenancy

| Variable | Meaning |
|---|---|
| `SELFHOST_TENANCY` | `single` (the default) or `multi`. Validated at startup and logged once |
| `SELFHOST_PERSONAL_ORG_ON_SIGNIN` | Multi mode only. A first sign-in with no invite, membership or domain creates a personal organization. Default `true` |
| `SELFHOST_ORGANIZATION_SETUP_STEP` | Multi mode only. Asks first instead: the person names the new organization, or is told to ask for an invite. Default `false`. See [Setting up a new organization](#setting-up-a-new-organization) |
| `SELFHOST_SELF_SERVE_ORGANIZATIONS` | Multi mode only. Any person signed in to the dashboard (the browser account session) may `POST /api/v1/organizations` and owns the result. Default `true` |

The two `true` values are the multi-mode defaults; change them by editing
the constants `DEFAULT_PERSONAL_ORG_ON_SIGNIN` and
`DEFAULT_SELF_SERVE_ORGANIZATIONS` in `src/tenancy.ts` or by setting the env
flag. Single mode ignores both flags.

Multi mode refuses to start with `SELFHOST_AUTO_JOIN_DOMAINS` set (assign
domains per organization instead) and requires `SELFHOST_BOOTSTRAP_ORG_NAME`
and `SELFHOST_BOOTSTRAP_ADMIN_EMAIL`. The bootstrap organization is the
operator's; the bootstrap pass adopts only the organization recorded in
`installation_bootstrap`, never "the only organization".

### Readiness

`GET /readyz` checks the database and the migrations and, in single mode,
that at most one organization exists. With more than one it answers not
ready with reason `tenancy_mismatch` ("SELFHOST_TENANCY=single but N
organisations exist"). The
check runs before any bootstrap work: while mismatched the bootstrap pass
does nothing (it does not sync domains or grant owners). Nothing is deleted.
Either switch to `multi` or consolidate the organizations by hand.

### Setting up a new organization

By default, multi mode silently makes "<name>'s Workspace" for anyone who
signs in without an invite, a membership or an assigned domain. With
`SELFHOST_ORGANIZATION_SETUP_STEP=true` nothing is created until they choose,
on `GET /login/organization`:

- **Joining a team?** Ask an owner or admin to invite the address shown, then
  sign in again.
- **Set up a new organization.** They type its name and own it, with a
  `Default` workspace, and continue to where the sign-in was going (the
  dashboard, CLI, Desktop or an app).

The proof of who they are waits in an encrypted, HttpOnly cookie scoped to
that page, for 15 minutes. It is not a session, it works once, and a password
changed meanwhile ends it. Invites, memberships and domains are checked again
when the form is sent, so an invite that arrived in between wins. Creations
are audited as `organization.signup_create` and share the limits of personal
organizations.

`POST /api/v1/auth/password/login` answers `409 organization_required` with
`url: "/login/organization"` and the cookie; open that page (add your own
`?next=`). It is not counted as a failed attempt. Registration links,
temporary passwords and setup keys only go to people who already belonged
somewhere; if that ended meanwhile they answer `403 no_organization` and
stay unspent. So does a password set from an invite or reset link, which
works only in its own organization.

The step only replaces the silent creation:
`SELFHOST_PERSONAL_ORG_ON_SIGNIN=false` and the kill switch below still make
the installation invite-only. Self-serve creation by people already signed in
has its own switch.

### Installation settings (kill switches)

`GET|PATCH /api/v1/installation/settings`, bootstrap bearer only:

```json
{ "personalOrgSignupEnabled": false, "selfServeOrganizationsEnabled": null }
```

A non-null value overrides the env flag; `null` follows it again; an omitted
field is unchanged. The response includes the stored values and
`effective: {personalOrgOnSignIn, selfServeOrganizations}`. The values are
read on every request, so a change applies to the next sign-in or
`POST /api/v1/organizations` without a restart. Each change is audited as
`installation.settings`. In single mode both effective values are `false`.

### Domains

In multi mode the installation operator assigns auto-join domains per
organization:

| Call | Who |
|---|---|
| `GET /api/v1/organizations/{org}/domains` | Any member, or the bootstrap bearer |
| `PUT /api/v1/organizations/{org}/domains/{domain}` | Bootstrap bearer only. `201` assigned, `200` already assigned here, `409 domain_assigned` when another organization holds it |
| `DELETE /api/v1/organizations/{org}/domains/{domain}` | Bootstrap bearer only. `204`, or `404 domain_not_found` |

Owners and admins get `403`: assigning a domain lets every address at it join
the organization, which only the operator can vouch for. A domain belongs to
at most one organization (it is the table's primary key). Only a verified
email auto-joins: an OIDC `id_token` with `email_verified: true` (a provider
that omits the claim signs in but does not auto-join, unless you name its
issuer; see [Providers that omit `email_verified`](#providers-that-omit-email_verified)),
or an email sign-in link (the link proves the mailbox). An invite or an existing membership always
wins over a domain. Audit actions: `organization.domain_assign`,
`organization.domain_remove`.

### Organizations and workspaces

`POST /api/v1/organizations` `{name}` with the browser account session (the
`/cloud` cookie, scope `account`; multi mode, when self-serve is on) creates
an organization the caller owns, with a `Default` workspace. CLI, Desktop
and pre-upgrade credentials get `403 reauthentication_required`. The bootstrap bearer keeps the operator form
`{name, ownerEmail, ownerName}` in both modes. Rate limits apply per user and
per IP.

Every token, cookie and session is bound to one user, organization and
workspace. The transport (bearer header or the `/cloud` cookie) never confers
authority: an organization route checks the caller's membership in the path
organization and answers `404` otherwise. Reaching another workspace takes a
capability scope:

| Route | Needs | Does |
|---|---|---|
| `GET /cloud/api/auth/session` | `account` | The person, the current organization and workspace, and every organization and workspace they belong to |
| `POST /cloud/api/auth/workspace` `{workspaceId}` | `account`, same-origin cookie | Replaces the session with one bound to that workspace (a new cookie), revokes the old access and refresh tokens, remembers the choice |
| `POST /cloud/api/auth/logout` | same-origin cookie, or nothing | Signs this browser out; see [Browser sign-out](#browser-sign-out) |
| `GET /api/v1/auth/desktop/workspaces` | `desktop:workspaces` (bearer) | The person's workspaces across organizations |
| `POST /api/v1/auth/desktop/workspaces` `{workspaceId}` | `desktop:workspaces` (bearer) | A new Desktop access/refresh pair bound to that workspace, in the same token family |
| `/api/v1/cli/login` picker | `account` | Lists every member workspace; a session without `account` stays bound to its own workspace |
| `POST /api/v1/auth/device/approve` | `account` (or the bootstrap bearer) | Approves for any workspace the person belongs to; other credentials approve for their own workspace only |

Membership is checked live on every request and mint, so removing a person
from an organization takes effect on their next request.

### Browser sign-out

`POST /cloud/api/auth/logout` signs the browser out. Send it from the
dashboard page with `Content-Type: application/json` (the body, if any, is
ignored) and the browser's own `Origin`, exactly like
`POST /cloud/api/auth/workspace`:

- A cross-origin request, a request with neither a configured `Origin` nor
  `Sec-Fetch-Site: same-origin`, or one without the JSON content type gets
  `403 csrf_rejected` and changes nothing. A bearer token gets `401`: this
  route never signs out the CLI or Desktop (they use
  `POST /api/v1/auth/token/revoke`).
- The session the `/cloud` cookie carries is revoked
  (`revoked_reason = signed_out`) if it is a browser session. Its row holds
  the access and the refresh token, so both stop working at once and a copied
  cookie is dead when replayed. Messaging credentials bound to that session
  are ended. The person's other sessions, other browsers, the CLI, Desktop
  (including a Desktop sign-in this browser started) and MCP grants are
  untouched.
- Only a browser session is revoked. A session counts as one when its label
  is `relay-dashboard` (`/login`) or `Browser sign-in (...)` (OIDC,
  Microsoft, password, email link, Cloud bridge; a workspace switch keeps it),
  its scopes are within `cli:auth rth:read rth:sync account` (so a browser
  session from before the `account` scope still counts), and it has no
  Desktop handoff, enrollment key or Desktop client telemetry. A CLI, Desktop,
  handoff or enrollment token planted as the cookie is left alone; the answer
  is still `204` with the cleared cookie, and nothing is audited.
- The answer does not wait for Relaycast: the upstream revoke of those
  messaging credentials starts after the `204` is sent, with the same
  5-second bound on its Relaycast calls as `/api/v1/auth/token/revoke`.
  Anything it does not finish stays pending for a later sweep (the next
  sign-out or the organization's next messaging credential request).
- The answer is `204` with `Cache-Control: no-store` and
  `Set-Cookie: agent_relay_session=; Path=/cloud; Max-Age=0; Secure; HttpOnly; SameSite=Lax`.
  Cloud's own `agent_relay_session` cookie on `Path=/` is not touched.
- It is idempotent: no cookie, an unknown cookie or one already signed out
  also gets `204` and the cleared cookie.
- A revocation writes one `session.signed_out` audit row (actor the person,
  target `session=<id>`) in the session's organization and workspace.
- Because the revocation is not a workspace switch, it also fences the Cloud
  session bridge: a Cloud sign-in older than the sign-out cannot bridge again.
  The sign-out takes the person's user lock before it revokes, the lock the
  bridge sign-in holds while it reads that fence, so a bridge sign-in either
  commits first or sees the fence.

There is no server-rendered `GET /logout` page. Control's own pages are the
sign-in forms, which have no signed-in state to leave; the dashboard calls the
route and then shows `/login`.

### Native iOS sign-out and device sessions

A successful `ios_native` device exchange returns `session_id` and
`revocation_token` alongside the sign-in pair. Store the revoke-only credential
with the sign-in and retain it across refreshes. An existing native session
receives the equivalent `sessionId` and `revocationToken` fields on the first
successful refresh after upgrading. Before that refresh, the existing
`POST /api/v1/auth/token/revoke` supports an online sign-out for that session.

`POST /api/v1/auth/ios/logout` accepts JSON with `revocation_token`. The
credential authorizes sign-out for exactly one native session and remains valid
across refresh, including when the refresh response is lost. The app can queue
it for retry after clearing the sign-in pair. A well-formed credential gets
`204` even after the session ends. The access and refresh tokens and the local
per-device messaging credential are revoked together. Upstream Relaycast
cleanup runs after the response. If Relaycast is unavailable, cleanup stays
pending for the next retry or messaging sweep, or the device token expires.

`GET /api/v1/auth/ios/sessions` and `DELETE /api/v1/auth/ios/sessions/{id}`
require a verified iOS access bearer with workspace device consent and live
non-guest membership. Each row represents one active native sign-in for that
user in the bearer's organization and workspace. `is_current` identifies the
calling sign-in. `last_refreshed_at` records token refresh, and may be null.
A removal can include the calling session. Inactive, foreign and unknown IDs
return `404` when the calling session is still authorized.

Allowing a verified iOS bearer lets the native app offer device management
without opening a browser. A stolen live bearer can list or remove the same
account's native sign-ins in that workspace. Browser, Desktop, CLI and MCP
sessions stay outside this authority, and the bearer gains no admin rights.
Control audits list and revoke operations with the user and session IDs.
Session revocation covers per-device Relaycast credentials. The separate
workspace-wide Relaycast key has its own lifecycle.

### Person messaging credential

`POST /api/v1/workspaces/{id}/messaging/identity/credential` (scope
`cli:auth` or the browser session) hands the caller a Relaycast token for the
person's own human agent. Each signed-in device gets its own device token for
that one agent, minted with the workspace key
(`POST /v1/agents/{name}/device-tokens`). The agent's shared token never
leaves Control while Relaycast serves device tokens.

- The device comes from the server-side session only; the client cannot name
  it (device fields in the body are ignored). The browser session (the `/cloud`
  cookie) is the device `{id: "web", name: "web", kind: "web"}`, bound to no
  sign-in. A bearer is its
  own sign-in's device: kind `desktop` when the session carries a Desktop host
  name (the handoff consent or an enrollment key exchange), otherwise `cli`.
  The name is that host name with control and bidirectional formatting
  characters removed, cut to 80 UTF-16 units on a grapheme boundary, or the
  kind when empty. The id is `<slug of the name, up to 32 chars>-<first 8 hex
  of sha256(session id)>`: lowercase `[a-z0-9-]`, at most 64 characters, never
  Relaycast's reserved `unknown` or `direct`. The session id survives a token
  refresh, so a refreshed sign-in keeps its device and token.
- Every mint asks for a 12 hour TTL (`ttl_seconds: 43200`) and sends the
  expected `agent_id`; an answer naming another agent, or another device id
  or kind, is refused. Relaycast cleans the device name it records (control
  characters to spaces, whitespace collapsed, trimmed, at most 80
  characters), so the name stored and served is the one in its answer. The
  stored expiry is the earlier of Relaycast's `expires_at` and now + 12 hours.
- The answer is
  `{identity: {name, agentId, token, relaycastUrl, device: {id, name, kind}, expiresAt}}`.
  A stored token is served again while it is more than one hour from expiry
  and Relaycast still accepts it (`GET /v1/agent` with the token, on every
  request, never cached). A refused token is re-minted. While Relaycast is
  unreachable the stored token is served as long as it is unexpired. A probe
  answered `403 device_token_forbidden` is a `502`, never a re-mint.
- The request body is optional and read the same way as on the hosted
  service, so one client works against both. No body, a JSON object without
  `refusedTokenSha256`, or `"refusedTokenSha256": null` changes nothing;
  other keys are ignored. A client that saw its token refused may send
  `{"refusedTokenSha256": "<64 lowercase hex>"}`, the SHA-256 of that token.
  When it matches the stored token (compared in constant time; neither the
  hash nor the token is logged) the stored token is dropped without a probe
  and a new one minted, at most once per device every 30 seconds, measured
  from the stored token's `minted_at` by the database clock so every replica
  agrees. Inside that window the answer is `429 rate_limited`, with
  `Retry-After` in seconds, matching the hosted route. A hash that does not
  match takes the normal path (probe, no forced mint). A body that is not JSON
  or not an object, or a
  `refusedTokenSha256` that is not 64 lowercase hex (uppercase included), is
  `400 invalid_request`. The shared-token fallback below ignores the field.
- Errors from this POST use the hosted envelope
  `{error: "<human-readable message>", code: "<machine-readable code>"}`,
  including authentication and origin-check failures. Clients branch on
  `code`, rather than treating `error` as a code. Other Control routes retain
  their existing envelopes.
- A device row revoked while its calling session still authenticates answers
  `403 device_revoked`; sign in again for a new device. If the calling session
  or membership ends while a probe, mint or fallback lookup is in flight, the
  request also answers `403 device_revoked` and never hands out a credential.
  This live calling-session check includes browser requests: the web device
  row remains unbound to a sign-in, but the browser session authorizing that
  individual request must remain live. A later browser request with valid
  authority can mint the web device again.
- Mints, sweeps of revoked device tokens, the person agent's registration,
  takeover and recovery, and member revocation take the same per-person
  advisory lock, so a mint never interleaves with a recovery or a removal.
  After a minted token is saved, the mint re-checks in the same transaction
  that the calling session is live and the person is still a member; if not,
  the row is revoked and the token revoked upstream (or left to the sweep).
  A sign-in row deleted while the mint was in flight leaves the token
  recorded with no sign-in, already revoked, for the same upstream revoke.
- A device token is never presented to Relaycast's token rotation, recovery
  or upgrade routes; recovery uses the workspace key and the shared token.
  Relaycast refuses device tokens there with `403 device_token_forbidden`,
  which Control treats as an error, never as a refused token to re-mint.
- A relay node token minted with a device token ends when that device token
  is revoked, renewed or expires, or when the person agent is taken over. A
  client mints its node token again after it receives a renewed device token.
- A mint refused with `404 agent_not_found` or `409 agent_identity_conflict`
  recovers the person agent once (the same recovery as a refused shared
  token, which ends every device token of the agent) and mints again. Any
  other refusal, including `400` and `409 not_a_person_agent`, answers
  `502 upstream_unavailable`.
- Tokens are stored encrypted in `person_device_credentials` (migration
  0082), one row per workspace, person and device. A device row is deleted
  with its sign-in row. Ending a sign-in (sign-out, workspace switch,
  revoke-all, API token or Desktop credential revocation) revokes its rows in
  the same transaction; revoke-all also revokes the web row. Relaycast is told
  with `DELETE /v1/agents/{name}/device-tokens/{device}` (a `404` means
  already gone) right after sign-out, which waits at most 5 seconds for it,
  and by a bounded sweep on every messaging request until it confirms. A
  token Relaycast never hears about still ends at its 12 hour expiry.
- Removing a membership deletes the person's sign-in rows, and with them
  their device rows. Their device tokens end because member revocation
  deletes the person agent at Relaycast, not by per-device revokes.
- Each upstream device-token mint, stored-token probe and missing-route
  confirmation lookup has a 15-second deadline. A probe outage or timeout can
  serve an existing token only while it is unexpired and the calling session
  and membership are still live. With live authority, a timed-out mint has
  an unknown upstream outcome and answers `502 upstream_unavailable`; it is never reported as a
  successful mint. This is a bound per operation, not on the total request.
- If a mint loses its calling session or membership, its immediate upstream
  undo has a 5-second budget. The cleanup rechecks the revoked row under the
  person lock before revoking, so it cannot revoke a newer live replacement
  for the same device. An unsuccessful undo leaves the row pending for the
  bounded sweep and the token's expiry remains the backstop.
- A Desktop browser handoff token never holds a messaging credential: before
  its PKCE exchange it answers `403 handoff_not_exchanged`, after it
  `403 handoff_not_capable`. The session the exchange issues is the device.
- A Relaycast release without device tokens is detected only by its own
  missing-route answer to the mint (`404` with code `not_found` and message
  `Route not found`) while a workspace-key lookup still finds the person's
  agent under the expected id. Control then answers with the shared person
  token in the old shape (`{name, agentId, token, relaycastUrl}`, no `device`
  or `expiresAt`) and logs
  `[selfhost-api] messaging device credential fallback: Relaycast has no device-token route`
  with `workspaceId` and `deviceKind`. Any other answer is not a missing
  route.

Gate-only installs answer `403 gate_only` instead (below).

### Gate-only installs (relaygate)

On a gate-only install, relaygate is the only public way into Relaycast and
Sessions. Set `SELFHOST_RELAYGATE_PUBLIC_URL` to relaygate's public https
origin (a bare origin, validated like `RELAYCAST_PUBLIC_URL`), e.g.
`https://cast.example.com` when that host routes to relaygate. Control then
hands no Relaycast workspace key to anything outside the cluster:

- `GET /api/v1/workspaces/{id}/resolve` keeps its identity fields and
  `urls.relaycastUrl`, adds `urls.relaygateUrl` (the configured origin) and
  omits `relaycastApiKey`. Each call is audited as
  `workspace.relaycast_key.withheld` in place of
  `workspace.relaycast_key.resolved`. A desktop enrols at relaygate with its
  Control device token. Older desktop and iPad builds that need the key fail
  closed and say the workspace shared no key. The CLI reads only
  `cloudWorkspaceId` from resolve.
- The events-shim temporary workspace (`POST /t/<mcp token>/workspace`) is not
  issued ([events-shim.md](events-shim.md#temporary-agent-relay-workspace)).

Agents never hold a Relaycast credential on a gate-only install, so the
per-identity handouts stop too:

- The person credential
  (`POST /api/v1/workspaces/{id}/messaging/identity/credential`) answers
  `403 gate_only` with `urls.relaycastUrl` and `urls.relaygateUrl`, audited as
  `workspace.person_credential.withheld`. Control registers no person identity
  on Relaycast: the desktop enrols the name it chooses at relaygate
  `/v1/register` with its Control device token.
- Relay nodes do not hold their Relaycast node token either. The relay-node
  broker's enrol answer carries no token; Control keeps it sealed (migration
  0059 `relay_node_credentials`) and the node connects to Control's
  `GET /relay-node/v1/ws` bridge instead of Relaycast's node socket. The
  bridge attaches each launch's credential (below) to the spawn invocation it
  forwards as `input.launch_credential` and does not forward `deliver` frames.
  The broker's read routes are unchanged. See
  [relay-node-credential.md](relay-node-credential.md#gate-only-installs).
  A member's signed-in Agent Relay Desktop can mint its own relay-node token
  at `POST /api/v1/workspaces/{id}/relay-node/self-tokens`, without an admin
  ([relay-node-credential.md](relay-node-credential.md#member-self-mint)).
  Agent Relay Desktop claims such a node by its enrolled name instead of a
  node token ([Claiming the node](relay-node-credential.md#claiming-the-node)).
- MCP join and spawn keep their participant tokens server-side and return
  none to callers, so they are unchanged.
- Person identities Control registers server-side (messaging conversation
  sends) and the Agent Relay Support sender for customer-support reply
  notices (`control-agent-relay-support`) get names starting `control-`.
  relaygate reserves that prefix at `/v1/register`, so a desktop-enrolled name
  never collides with one. Only new registrations get it: identities that
  already exist keep their stored names and are not renamed.
- Desktop identities
  (`PUT /api/v1/workspaces/{id}/messaging/desktop-identities`) carry the
  `rg_` token relaygate issued at enrolment and relaygate's own agent id as
  `agent_id`. Relaycast does not accept that token, so Control verifies each
  identity with relaygate instead, at sync and again on every MCP call:
  relaygate's `GET /v1/whoami` must answer with the same `agent_id` and
  `name` (and, once relaygate reports `user_id`, the syncing user, else the
  identity is skipped `not_owned`). whoami is the proof. The upstream
  Relaycast agent card of that name, read with the workspace key, is
  advisory: relaygate stamps `metadata.relaygate.agent_id` only when it first
  registers the upstream agent (a takeover or a metadata update can leave it
  missing), so the field is compared only when present, and only a
  different id there skips the identity `unverified`; a missing card or
  field does not. `metadata.source` and `owner_hash` are not required, and
  the address is stored as the desktop sent it. Each skipped identity logs
  `[selfhost-api] desktop identity skipped` with `workspace_id`, `user_id`,
  `source_id` (sync only), `agent_name`, `agent_id`, `reason`, `check` (the
  failed check, for example `whoami_refused:401`, `whoami_agent_id`,
  `whoami_name`, `whoami_user_id` or `card_relaygate_agent_id`) and, for a
  refused token, the upstream HTTP `status`; never the token or the whoami
  body. The sync response itself is unchanged (`{agent_id, reason}`). The stored
  `agent_remote_id` is relaygate's agent id. MCP messaging as a desktop
  identity (DMs, channels, conversation reads) goes through relaygate with
  that token. Routes relaygate does not proxy answer an error there:
  `get_relay_message_status` reports delivery confirmation as unavailable
  because relaygate does not proxy `/v1/messages/{id}/deliveries`.

Unset, nothing changes.

#### Relay launch credentials

On a gate-only install, every agent launch through the MCP launch tool
(`spawn_relay_agent`) also gets a one-time launch credential, which the
launched agent presents to relaygate's `POST /v1/register`:

- An opaque `sh_lt_` token, valid for 10 minutes and redeemable once, bound to
  the launch's workspace, organization, target node name, agent name and
  launching user (table `relay_launch_credentials`, migration 0060, one row
  per `relay_spawns` launch). Control stores its sha256 hash and a copy sealed
  under the active encryption key, and never returns it to the MCP caller.
- It is minted after the launch is journaled and before it is sent. It is not
  part of the spawn invocation sent to Relaycast, so Relaycast never sees it.
  The relay-node socket bridge attaches it to the spawn frame it forwards to
  the node as `input.launch_credential`
  ([relay-node-credential.md](relay-node-credential.md#gate-only-installs)). A launch Relaycast rejects outright deletes
  its credential.
- relaygate introspects it at `POST /internal/v1/auth/introspect` with
  `{token, aud}`, `aud` being its configured audience (one of
  `SELFHOST_INTROSPECT_AUDIENCES`). Inactive reasons: `unknown`, `expired`,
  `revoked` (already redeemed), `audience`, `workspace` (when the request
  names another workspace) and `machine_not_owned` (any `machine`). Only
  when every check passes is it burned (redeemed, sealed copy cleared); a
  concurrent second presentation answers inactive. The active answer is
  `{active: true, sub: <launching user id>, email: null, principal_type:
  "relay_launch", agent_name, node_name, machine_id: null, org, workspace,
  scopes: ["relay:agent:enrol"], aud, iat, exp, token_id: <credential id>}`.
  `node_name` there is informational for relaygate: relaygate verifies
  `agent_name`, and the node binding rests on the credential reaching only
  that node's bridge, single use and the 10 minute TTL; relaygate does not
  re-prove the node at `/v1/register`.
- Audit events `relay_launch.credential.issued` and
  `relay_launch.credential.redeemed` (actor: the launching user; target: the
  credential id, spawn id, node name and agent name, plus the expiry on
  issue). The token and its hash are never logged or audited.

#### Membership check

A launched or hosted agent presents its credential once and then renews its own
relaygate token, so relaygate asks Control whether the person behind it is still
a member, at each renewal and in a regular sweep:
`POST /internal/v1/auth/membership` with
`{"members": [{"user": "<uuid>", "org": "<uuid>"}]}`, 1 to 100 entries,
authenticated with `RELAYCONTROL_INTROSPECT_SECRET` like introspection (unset:
404). It answers the same list with `role`: the current organization role, or
null for someone who is not a member. `org` may be null, for an agent enrolled
before relaygate kept it: the role is then the person's highest in any
organization of this install. Nothing is cached or held. Upgrade Control before
relaygate: a relaygate that gets a 404 here renews without the check.

#### Launch check

Before a launch is journaled, its credential minted or anything sent to
Relaycast, Control asks relaygate whether the launching person may send this
task to the target node:

- `POST <SELFHOST_RELAYGATE_PUBLIC_URL>/v1/check` with
  `{"op": "w", "resource": {"kind": "stream", "id": "node:<workspace id>/<node name>"}, "content": <task>}`.
  `content` is the caller's `task` exactly as passed.
- The bearer is an `sh_at_` Control mints for the launching person just for
  this call (the MCP caller's own credential may be an OAuth grant or API key):
  no scopes, valid 60 seconds, revoked right after the check whatever the
  answer. It is never returned, logged or audited, nor is the task text.
- `200 {"decision": "allow"}` lets the launch continue. `403` refuses it with
  `relaygate_classified` (when relaygate answers that error) or
  `relaygate_denied` (any other 403), not retryable. `400` (relaygate rejected
  the check body) and `401` (it rejected the check token) are answers about
  this check rather than an outage and refuse it with `relaygate_denied` too.
  `503`, any other status, an unexpected body, a network error or a 5-second
  timeout refuse it with `relaygate_unavailable`, retryable. A refused launch reserves nothing, so
  retrying with the same `idempotency_key` checks again.
- Audit events `relay_launch.check.denied` (target: node name, code and HTTP status) and
  `relay_launch.check.unavailable` (target: node name and HTTP status), actor
  the launching user. An allowed check is not audited separately.

Unset `SELFHOST_RELAYGATE_PUBLIC_URL`: no check is made, no credential is minted and every
`sh_lt_` introspects as `unknown`.

#### Hosted participants on gate-only installs

A hosted participant is the relay agent a hosted MCP connection acts as: a
native MCP session's participant, an OAuth connector's approved agent
(ChatGPT, Grok Bot, Muse, Cursor cloud agents, any MCP client), as opposed to
an Agent Relay Desktop identity. On a gate-only install every hosted
participant enrols at relaygate and holds only an rg_ token, so relaygate's
policy decides what it may do. Control uses neither the workspace key nor a
Relaycast agent token for its traffic:

- **Enrolment.** For each participant Control mints an opaque `sh_ht_`
  hosted credential, valid for 2 minutes and redeemable once. It is bound to
  the workspace, the organization, the owning user, the exact agent name and
  the hosted client (table `relay_hosted_credentials`, migration 0079; only
  the hash is stored). Control presents it to relaygate's `POST /v1/register`
  itself, with no database transaction open, because relaygate introspects it
  here. The client is the connection's admission kind: `chatgpt`, `grok-bot`
  or `muse` when every redirect URI its authorization codes were delivered
  to is that provider's callback, else `mcp`. A client that registers a
  provider's callback beside its own receives its codes at its own callback,
  so it enrols as `mcp` and never matches a rule written for a provider. (A
  connection with no recorded delivery is a provider's only when every
  registered redirect URI is.) The kind says where the codes went, not which
  software redeemed them: OAuth clients here are public and self-registered,
  and the consenting user can read a code out of their own browser. It keeps
  another application from passing as a provider; it does not restrain the
  user who consents. Native MCP sessions enrol as `mcp`.
- **Name ownership.** relaygate reserves a name for its first enroller and
  takes over an upstream agent of that name it did not register. So before
  minting a credential Control checks the name with the workspace roster (a
  control-plane read with the workspace key, as on other installs): an agent
  another owner, or a provider binding, holds is refused ("That relay name is
  already taken") and relaygate never sees an enrolment. relaygate's answer
  is checked again: the agent must be the one checked, this owner's, or one
  relaygate registered itself for this enrolment. Anything else is refused
  and never released, since releasing deletes the agent by name. A stored
  participant is enrolled again (a lapsed token, or a new hosted client) only
  while the roster still shows its own upstream agent under that name; a
  replaced or renamed agent is never handed to relaygate. An answer relaygate
  gives for another Control user is refused and nothing is released.
- **Introspection.** Checked and burned like a launch credential. The active
  answer is `{active: true, sub: <owner user id>, email: null, principal_type:
  "relay_hosted", agent_name, client, machine_id: null, org, workspace,
  scopes: ["relay:hosted:enrol"], aud, iat, exp, token_id: <credential id>}`.
  Audit events: `relay_hosted.credential.issued` and
  `relay_hosted.credential.redeemed`. Unset `SELFHOST_RELAYGATE_PUBLIC_URL`:
  every `sh_ht_` is `unknown`.
- **relaygate fails closed.** A hosted credential matches only relaygate
  `controlPrincipals` rules whose `kinds` lists `"hosted"`, never a catch-all.
  Without one, `join_relay` (and any tool that would auto-join) fails with a
  message naming the rule to add, e.g.
  `{"match": {"orgIds": ["<org>"], "kinds": ["hosted"], "clients": ["mcp"], "as": ["agent"]}, "gid": 22}`.
  See "Hosted participants" in relaygate's `docs/contract.md`.
- **The row.** `hosted_relay_participants.relaygate_agent_id` holds relaygate's
  agent id, and `token_ciphertext` seals the rg_ token. `agent_remote_id`
  stays the upstream Relaycast agent id, which pins, retirement and teardown
  key on. Owner metadata (`source`, `owner_hash`, `cloud_workspace_id`,
  `kind`, `hosted_client`) is merged onto the agent card through relaygate's
  `PATCH /v1/agent`. Ownership is decided by relaygate's `GET /v1/whoami` (the
  agent id and the owner), never by that metadata.
  `hosted_relay_participants.admitted_clients` (migration 0079) lists the
  hosted clients relaygate enrolled the participant for. A participant is
  used only by a connection whose admission kind is in that list.
- **A second hosted client.** When a connection of another kind (for example
  Grok Bot for a participant enrolled from ChatGPT) uses the participant,
  Control enrols it again at relaygate as that kind first, so relaygate's
  policy decides that client too. relaygate then applies the current rule's
  groups to the agent and revokes its earlier tokens; the row keeps the new
  token and adds the kind. If relaygate refuses (no rule for that client),
  the call fails, naming the rule to add, and the row and its token stay as
  they were, still usable by the clients already admitted.
- **Traffic.** Sends, replies, inbox, conversations, channels and cards go to
  relaygate with the rg_ token. So do directory reads (the roster, names,
  channel lists and history), which relaygate filters by its policy. On a
  gate-only install a session with no relay identity is asked to `join_relay`
  before it can list agents or channels.
- **Renewal.** relaygate tokens last 24 hours. When relaygate rejects the
  stored one, Control enrols the participant again before taking the owner
  lock: the same owner gets the same upstream agent back. If relaygate
  answers with a new relaygate agent id for that same upstream agent, the row
  adopts it; an enrolment answered with a different upstream agent is never
  adopted. Enrolling again after a rejected token resets `admitted_clients`
  to the current client, since relaygate revoked the tokens of the others.
  Grok Bot routines renew a participant's token with relaygate's
  `POST /v1/token/refresh` once it is 12 hours old. When relaygate rejects a
  routine's token (it lapsed while the routine was idle), or the participant
  was not admitted as `grok-bot`, the routine enrols it again as `grok-bot`
  after its delivery transaction ends. It adopts the new token only if
  relaygate answered with the stored relaygate agent and the grant's
  upstream agent and the row is unchanged; otherwise it records a delivery
  failure and releases nothing.
- **Release.** `leave_relay`, linking a desktop identity and OAuth teardown
  release a gated participant through relaygate's `DELETE /v1/agent`, which
  also revokes its relaygate tokens. If relaygate no longer accepts the token,
  Control releases the upstream agent with the workspace key. That is cleanup
  of an agent no one can use.
- **Migration.** A participant registered in Relaycast directly before the
  install set `SELFHOST_RELAYGATE_PUBLIC_URL` (or before this change) is
  enrolled through relaygate on its next use. First, a one-time workspace-key
  roster check confirms that its upstream agent is still the owner's. It keeps
  its name and upstream agent id, so OAuth connections keep working without
  reconnecting. If relaygate refuses it (no hosted rule), it can't send or
  read until the operator adds a rule, but `leave_relay` still removes it.
- **Not hosted participants.** The owner's launcher (`launcher-<hash>`) stays a
  Relaycast identity: relaygate does not proxy launches, which are checked at
  relaygate's `/v1/check` instead (above). The launcher name can't be joined
  as a messaging participant. OAuth connections cannot launch agents on a
  gate-only install. Provider bindings (Amp, Factory, Capy, Replicas) are
  unchanged.

### Scope mint matrix

Scopes are fixed when a credential is issued and stored on its session row.
They are additive: `account`, `desktop:workspaces` and `rth:acquire` are added to the
existing set; nothing is removed. Refresh keeps a session's scopes and never
adds one.

| Credential | Issued by | Scopes |
|---|---|---|
| Browser session (cookie under `/cloud`) | `/login/oidc/callback`, `/login/email/verify`, `POST /login/poll` for a `/login` device code, `POST /cloud/api/auth/workspace` | `cli:auth rth:read rth:sync account` |
| Desktop session | `/api/v1/cli/login` handoff exchanged at `/api/v1/auth/desktop/session`, `POST /api/v1/auth/desktop/workspaces` | `cli:auth rth:read rth:sync rth:acquire desktop:workspaces` |
| Device / CLI token | `POST /api/v1/auth/device/token` | `cli:auth rth:read rth:sync rth:acquire` |
| Enrollment key session | `POST /api/v1/auth/enrollment/token` (one exchange of an `sh_ek_` key) | `cli:auth rth:read rth:sync rth:acquire` |
| Refreshed token | `POST /api/v1/auth/token/refresh` | Unchanged from the session it refreshes |
| Staff read grant (`sh_sr_`) | `POST /api/v1/workspaces/{id}/staff-read-grants`, staff only ([staff-read-grants.md](staff-read-grants.md)) | `rth:read`, on the shared-sessions MCP facade only; never refreshed |
| Workspace agent identity token (`sh_wk_`) | `POST /api/v1/workspaces/{id}/deployment-api-tokens` with `purpose: "agent-identity"`, owner or admin ([Workspace agent identity tokens](#workspace-agent-identity-tokens)) | `relay:agent`, on the shared-sessions MCP facade's Relay messaging tools only; expires within 365 days |
| Launch-check token (gate-only installs) | Control itself, for one relaygate `POST /v1/check` per launch; 60 seconds, revoked after the check | None |
| MCP, workspace API, worker and service tokens | Their own routes | Never `account` or `desktop:workspaces` |

Hosted MCP OAuth connectors (`mcp_at_`/`mcp_rt_`) are on by default and work only
at their granted MCP resource; see [mcp-oauth.md](mcp-oauth.md).

`/login` starts its device code with the reserved client name
`relay-dashboard`. Only that code, redeemed by `POST /login/poll` as the
browser cookie, becomes an `account` session; `POST /api/v1/auth/device/start`
refuses the name with `400` (also after surrounding and invisible characters
are cleaned from it), and the same code redeemed at
`/api/v1/auth/device/token` gets the device scopes.

A credential issued before this release has the device scopes only. It keeps
working on every resource route, bound to its workspace; the account and
Desktop workspace routes answer `403 reauthentication_required`, and the
dashboard's `GET /cloud/api/auth/session` answers `401`
`{authenticated: false, reason: "reauthentication_required"}` so the
dashboard signs in again. Signing in again issues a session with the new
scope.

A Desktop handoff token (from `/api/v1/cli/login`) is good only for its
verifier exchange: until then the Desktop workspace routes answer
`403 handoff_not_exchanged` and the account routes refuse it.

### Lock order

Every writer that touches users, memberships or organizations takes
transaction-scoped advisory locks in one order (`src/tenancy.ts`):

1. the email: `hashtext('email:' || normalized email)`, before the user row
   is upserted (a new person has no id yet);
2. the user: `hashtext('user:' || user id)`, once the row exists;
3. each organization joined or changed: `hashtext('org:' || organization id)`,
   in id order;
4. the organization-creation lock `1947182642`, last, only when creating an
   organization that must be unique (single mode, and the bootstrap
   organization).

No path takes an earlier lock after a later one. Sign-in, invite acceptance,
domain auto-join, personal and self-serve organizations, membership changes
and the bootstrap pass all follow it.

PGlite runs one transaction at a time, so the in-process tests prove the
logic, not the locking. The two-connection race (the same identity racing
first sign-in, organization creation and the bootstrap) runs against a real
PostgreSQL only when you opt in:

```sh
createdb relaycontrol_race
TEST_DATABASE_URL=postgres://localhost/relaycontrol_race \
  node --import tsx --test test/tenancy-postgres.test.ts
```

Without `TEST_DATABASE_URL` the test is reported as skipped. Point it only at
an empty throwaway database: the test migrates it, refuses to run if any
organization exists, and leaves its rows behind (drop the database
afterwards).

### Telemetry

With `SELFHOST_TENANCY=multi` an organization admin's telemetry view
(`/api/v1/organizations/{org}/telemetry`, `/preview`, `/export`) covers only
the issue reports filed in that organization. Digests, error reports,
snapshots (`?snapshot=1`) and hypothetical previews (`?level=`) are
installation-wide and answer `403 installation_scope` to anyone but the
bootstrap bearer. An organization export signs its reports without marking
them exported; delivery stays with the operator. See
[telemetry.md](telemetry.md).

### Rolling back migration 0014

Migrations run forward only. Going back to an image older than 0014 is
supported only while **exactly one organization** exists; the old image
enforces that. With the old image stopped, run this as the migration owner:

```sql
BEGIN;
DO $$
BEGIN
  IF (SELECT count(*) FROM organizations) <> 1 THEN
    RAISE EXCEPTION 'rollback of 0014 requires exactly one organization';
  END IF;
END
$$;
-- telemetry organization column
DROP INDEX IF EXISTS telemetry_outbox_organization_idx;
ALTER TABLE telemetry_outbox DROP COLUMN IF EXISTS organization_id;
-- domains, selections, kill switches, single-organization constraint
ALTER TABLE installation_bootstrap
  DROP COLUMN IF EXISTS personal_org_signup_enabled,
  DROP COLUMN IF EXISTS self_serve_organizations_enabled;
DROP TABLE IF EXISTS organization_domains;
ALTER TABLE users
  DROP COLUMN IF EXISTS last_organization_id,
  DROP COLUMN IF EXISTS last_workspace_id;
ALTER TABLE organizations
  ADD COLUMN installation_slot smallint NOT NULL DEFAULT 1,
  ADD CONSTRAINT organizations_single_slot CHECK (installation_slot = 1);
CREATE UNIQUE INDEX organizations_singleton_idx
  ON organizations (installation_slot);
CREATE UNIQUE INDEX single_organization_idx
  ON organizations ((true));
DELETE FROM control_schema_migrations
 WHERE name = '0014_multi_tenant.sql';
COMMIT;
```

What is lost: the operator-assigned domains (in single mode they are a copy
of `SELFHOST_AUTO_JOIN_DOMAINS`, which the old image reads directly), the
remembered selections, the kill-switch overrides, and the organization
attribution of queued issue reports. Sessions issued with `account` or
`desktop:workspaces` keep working on the old image, which ignores scopes it
does not know. Upgrading again re-applies the migration.


### Desktop device-code proof and consent

Desktop device-code sign-in binds `desktop_code_challenge` (base64url SHA-256),
`desktop_code_challenge_method: "S256"` and `desktop_host_name` at start. All
three fields are required together. Mixed iOS/Desktop bindings, malformed
challenges and missing hosts are refused. A client name or host alone grants
no authority. Every poll of the bound request requires `desktop_code_verifier`
(43–128 RFC 7636 characters), including after an ordinary approval.

The dashboard must show the normalized lookup host and explicitly submit
`desktop_consent: true` plus that same `desktop_host_name` from an authenticated
account browser cookie. The decision rechecks the live session, account scope,
expiry, the presented cookie digest and selected workspace membership after lock
waits. A refreshed credential on the same session row cannot extend an old
cookie's consent. The submitted host echo must match the displayed normalized
host verbatim; it is not normalized again at approval. A requested workspace
on a proof-bound grant must match the decision. Within the device-code flow,
only this consent plus the local verifier can mint a session with
`desktop_host_name` and `desktop_verified_at`. Enrollment-key consent is a
separate contract and is unchanged.
The device scopes stay unchanged. CLI/bootstrap bearers and MCP approval cannot
grant Desktop consent. A valid ordinary approval without the matching consent
clears the host but keeps the challenge: collection remains proof-bound and the
result has ordinary device scopes. Its retained Desktop-flow origin still
excludes it from the staff-only read-grant routes. Denial, invalid origin, revoked/expired session
and failed workspace authorization are refusals, never ordinary approvals.

Migration 0118 fences mixed-version writers with an internal proof-required
marker, decision timestamp and successful-exchange timestamp. Older approval or
poll writers cannot complete a new bound grant; a failing consumed update rolls
back its token insert. The challenge cannot be cleared on a bound grant to
turn it into an ordinary request. Existing unbound rows remain ordinary, and
new poll code refuses a supplied Desktop verifier against such a row. An entirely
old start/poll pair remains unverified. There is no backfill or promotion of
already-issued credentials. After deployment, an affected user needs a fresh,
properly consented sign-in; a healthy whoami alone is not Desktop verification.

Rollout dependency: the serving dashboard must display the normalized host and
send both consent fields. The Cloud UI source supports that wire contract;
the actual staging dashboard version still needs runtime qualification. Source
and synthetic tests do not prove the live pod revision or a historical session.
The migration adds CHECK constraints, so its merge/deployment requires the
contract-migration owner gate, separate from code review and test success.
