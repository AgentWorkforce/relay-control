# iOS Owner Inbox device authorization

Control and Cloud use the same device grant. Send the routes below relative to
the backend's API mount. Keep the verifier and returned credentials private.

## Start and approve

Generate a random RFC 7636 verifier of 43–128 unreserved ASCII characters.
Base64url-encode the SHA-256 of the verifier without padding.

```http
POST /api/v1/auth/device/start
Content-Type: application/json

{
  "client_kind": "ios_native",
  "code_challenge": "<base64url SHA-256>",
  "code_challenge_method": "S256"
}
```

An optional UUID `workspace_id` restricts which workspace the person may
approve. The start response is HTTP 201 with `device_code`, `user_code`,
`verification_uri`, `verification_uri_complete`, `expires_in` and `interval`.
Open the server's verification URL for the person to sign in and approve the
code in the browser. **Approve Owner Inbox access** names the permission to
answer questions and approve or deny requests in that workspace. The page sends
`action: "approve_ios_native"` with the user code and selected workspace to the
existing device-approval endpoint. It binds the grant to that person and
workspace. This action requires a signed-in account browser. A client name
alone carries no authority.

## Exchange

```http
POST /api/v1/auth/device/token
Content-Type: application/json

{
  "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
  "device_code": "<device_code>",
  "code_verifier": "<original verifier>"
}
```

Poll at the server interval. HTTP 400 `authorization_pending` means the person
has not approved yet. `slow_down` sets a longer interval. A denied, expired or
already consumed grant cannot issue a session. A missing or incorrect verifier
returns `invalid_grant`.

A successful HTTP 200 returns `access_token`, `refresh_token`, `token_type`,
`access_token_expires_at`, `refresh_token_expires_at`, and `scope` in the
normal token shape, plus `client_kind: "ios_native"` and the approved
`workspace_id`. Use `api_url` when returned for the configured backend.
Refresh through the backend's existing token refresh route. An iOS session
keeps its proof when that same session row rotates. Moving to another
workspace requires its own authorization.

## Owner Inbox verification

Send the access token as a bearer on the v1 list, detail, prepare and confirm
routes. The server checks live membership and matches the token to the exact
session, consumed iOS grant, approving user, workspace and organization.
Prepare and confirm recheck that proof under transaction locks. A rotated or
revoked access token loses its authority and a confirmation remains bound to
the token that prepared it. Use a fresh card after refresh. The grant does not
confer Desktop-specific authority or prove an Apple-signed binary.
