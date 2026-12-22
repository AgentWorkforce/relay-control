# Recreate Agent Relay Code

Captured through Chrome computer use on 2026-12-22 from:
https://github.com/organizations/AgentWorkforce/settings/apps/agent-relay-code

The original app is **Agent Relay Code**. Recreation produces a different app
and new credentials. Original app/client IDs and the environment-specific Nango
webhook identifier are omitted from this repository. No original secrets or
private keys were read, exported, or changed.

## Service ownership and webhook receiver

This kit lives in **relay-control**, which owns the App identity, canonical
credentials and installation-token minting. Configure the new App ID through
`SELFHOST_GITHUB_APP_ID` and its signing key through
`SELFHOST_GITHUB_APP_PRIVATE_KEY_FILE` (or the mutually exclusive direct-secret
setting). See [GitHub App installation credentials](../github-app-connections.md).

**relayfile-control** owns GitHub webhook ingress and event processing. Its
receiver is `POST /api/v1/webhooks/github`, also available as
`/cloud/api/v1/webhooks/github`. Set the new App's webhook URL to that receiver's
public environment URL and configure its generated webhook secret as
`GITHUB_WEBHOOK_SECRET` in relayfile-control. The captured event subscriptions
are listed below; validate delivery of the events your integration consumes.
See [relayfile-control webhook ingest](https://github.com/AgentWorkforce/relayfile-control/blob/main/docs/design/webhook-ingest.md).
Deployment-specific App/installation IDs, endpoint URLs and secret-store
locations belong in the deployment's onboarding/runbook documentation.

## Quick recreation

Requires Python 3, with no extra packages. From this folder:

```sh
python3 recreate.py --name "Agent Relay Code Dev" \
  --webhook-url https://YOUR-RECEIVER.example/github
```

1. Open the local URL printed in your terminal in the browser where you are signed into GitHub.
2. Review the manifest and choose **Continue to GitHub**, then **Create GitHub App** on GitHub. Choose a globally unique name; the original name is already in use.
3. Leave the terminal running until GitHub returns to the local success page. The helper exchanges the temporary registration code and saves the full response in `generated/github-app-<random>.json`, readable only by your OS user (mode `0600`). The response contains the new app ID, client ID, client secret, webhook secret, and PEM private key. Do not commit that file.
4. Apply the settings below, then configure Nango/the consuming service with the new credentials and install the new app on the required repositories. Existing installations and user authorizations are not copied.

The helper binds only to `127.0.0.1`, validates a random callback state, does not log callback codes, and exits after conversion. It makes no GitHub request until you create the app and GitHub redirects back. No personal access token is needed. Complete the registration and conversion within one hour.

Optional target overrides:

```sh
python3 recreate.py --name "Agent Relay Code Staging" --org AgentWorkforce \
  --webhook-url https://YOUR-RECEIVER.example/github \
  --callback-url https://YOUR-AUTH.example/oauth/callback
```

If the environment has a separate post-installation setup handler, also pass
`--setup-url https://YOUR-AUTH.example/github/setup`. This selects setup instead
of install-time OAuth (`request_oauth_on_install: false`), because GitHub makes
those flows mutually exclusive. `callback_urls` still configures later user
OAuth authorization. Without `--setup-url`, the captured install-time OAuth
configuration is preserved. Use the exact receiver, OAuth callback and setup
routes provided by the owning staging services.

The JSON preserves the shared Nango OAuth callback URL. Its webhook URL is an
intentionally non-routable placeholder; the helper requires a receiver URL for
the target environment. Supply a different OAuth callback URL if that environment
does not use Nango. Nango must be configured with the
**new** webhook secret and OAuth credentials; reusing a URL alone does not make
the new app operational. The existing app's secret is not recoverable from its
settings page.

## Remaining settings to verify in GitHub

These observed settings have no field in GitHub's documented manifest format;
check them after creation to reproduce the source faithfully:

| Location | Source setting |
| --- | --- |
| General → Identifying and authorizing users | **Allow wildcard matching: enabled** for the callback configuration. Enable only when you control all matching destinations. |
| General → Identifying and authorizing users | **Enable Device Flow: disabled** |
| General → SSL verification | **Enable SSL verification: selected** |
| Optional features | **User-to-server token expiration: enabled** (8-hour access tokens with refresh tokens) |
| General → Display information | A logo is configured; upload the original logo asset separately. Badge background: **#000000**. The logo file was not exported. |
| General → IP allow list | Empty |

The manifest sets OAuth authorization during installation and redirect on update
to `true`, as observed. Setup URL is empty/disabled in the source because OAuth
during installation is enabled. Verify redirect-on-update behavior after creation;
the UI describes redirection to the OAuth callback in this configuration.

## Permissions and webhook events

The manifest includes all 10 selected repository permissions plus mandatory
metadata and the one selected organization permission. No account or enterprise
permissions were selected in the source UI.

| Permission | Access |
| --- | --- |
| Actions | Read and write |
| Checks | Read |
| Commit statuses | Read |
| Contents | Read and write |
| Deployments | Read |
| Issues | Read and write |
| Metadata | Read (mandatory) |
| Packages | Read |
| Pull requests | Read and write |
| Repository webhooks | Read and write |
| Workflows | Read and write |
| Organization members | Read |

Selected webhook events: `installation_target`, `meta`, `deployment_status`,
`issue_comment`, `issues`, `pull_request`, `pull_request_review`,
`pull_request_review_comment`, `pull_request_review_thread`, and `push`.
Webhook delivery is active. The app is public (installable on other accounts).

During the first staging recreation, the operator reported that GitHub's
conversion response listed eight events, omitting `installation_target` and
`meta` even though the manifest requested them. Delivery of those two events
has not been verified. After creation, check **Permissions & events** and
select them if needed to match the source app; do not assume the conversion
response preserved every selected event.

## Using just the manifest

`agent-relay-code.manifest.json` is valid JSON using documented manifest
parameters. Replace `hook_attributes.url` with the target environment's receiver
before submitting it directly. A manifest is submitted as a JSON-encoded `manifest` field
in an HTML form POST to
`https://github.com/organizations/ORGANIZATION/settings/apps/new`.
For an automated flow, add your registration handler as `redirect_url`, include
and verify a random `state`, then exchange the returned code with
`POST https://api.github.com/app-manifests/{code}/conversions`.
This registration redirect is separate from the app's OAuth `callback_urls`.
The helper supplies the local registration redirect automatically without
altering the saved source manifest.

References:
- [GitHub App manifest parameters and flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)
- [Manifest conversion endpoint](https://docs.github.com/en/rest/apps/apps#create-a-github-app-from-a-manifest)

Automated validation covers the captured manifest, a mocked conversion and the
local callback flow. A separate staging operator reported successful app
registration using the manifest flow, with the event-list limitation above.
The target environment's installation, credentials and webhook delivery still
need their own runtime verification.

Run the local checks from this directory:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_recreate.py
```
