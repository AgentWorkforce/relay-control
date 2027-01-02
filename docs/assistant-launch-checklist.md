# Personal assistant beta launch checklist

Audit date: 2026-12-31. Launch scope: invite-only beta, 30-day request/response
retention. Production is **not qualified** by the local checks below.

## Implemented and gated

- Control owns registration, partner keys, connect/consent, private review,
  exact-text approval, follow-ups, revocation, webhooks and notices. Merged work:
  #517, #534, #570, #572, #573, #577, #579, #644, #645 and #698.
- `SELFHOST_FEATURES` includes `assistants`; read at startup, off by default.
  Off routes return 404 before authentication. The list is exact: preserve
  other features (unset defaults to `usage,usage_people`).
- This beta change adds `SELFHOST_ASSISTANT_PARTNER_WORKSPACES`, an exact UUID
  allowlist, empty by default. No partner-specific secret needs provisioning:
  an invited workspace owner/admin registers the app and receives its key once.
  Runtime encryption uses Control's existing encryption keyring. Customer
  operations require full personal sign-in; an agent or partner key cannot substitute.
- Existing migrations: `0130_assistant_connections.sql`,
  `0149_assistant_partner_api.sql`, `0163_assistant_notices.sql`, plus the merged
  Muse migrations `0184_muse_polling.sql` and `0185_muse_assistant_provider.sql`.
  This beta change adds no migration. Verify the deployed image's complete
  migration ledger through the normal Control deploy path; do not apply just
  these selected files to an unknown database.
- Infra #820 supplies chart gating and dashboard ingress routing. Umbrella
  `relay-control.selectedFeatures` adds `/cloud/assistants` on its supported
  edges. A standalone webapp ingress needs `ingress.assistantPages: true`.
- `SELFHOST_ASSISTANT_WEBHOOK_ORIGINS` is optional; without it use polling.
  SMTP is optional; without it the customer opens the review page.
- Muse support is merged through #782/#783 and included in this branch's base.
  Do not claim availability until its runtime and real round trip are qualified.

## Observed staging state

Unauthenticated probes on 2026-12-31, without cookies or customer reads:

| URL on `https://app.public-staging.agentrelay.com` | Observation |
| --- | --- |
| `/cloud/assistants` | 200, actual Control review shell |
| `/cloud/assistants/apps` | 200, HTML shell |
| `/cloud/api/v1/assistant-links` | 401, authentication required |

The feature is already reachable on the canonical staging origin. No enable
mutation was performed. Runtime image, invitation settings, migration ledger,
transport retention and authenticated behavior still need operator verification.
The public alias redirected `/cloud/assistants` to `/assistants`, dropping the
required prefix; held site PR #408 fixes it. Use the canonical dashboard origin
until that router change is approved and deployed.

## Staging operator handoff

Devopsgrok deploys via integrationsgrok. No staging/prod deployment or
configuration change is authorized by this checklist itself.

1. Pin the reviewed beta Control PR's exact merged SHA and resulting immutable
   image digest. Keep existing feature selections; staging already has assistants
   enabled. Add only `assistants` if a verified target lacks it.
2. Set `SELFHOST_ASSISTANT_PARTNER_WORKSPACES` to the designated synthetic partner
   workspace UUID through the private configuration handoff. Do not publish that
   value in a PR, evidence file or Relay message. An empty list denies everyone.
3. Confirm the existing public/dashboard origins and cookie/CSRF allowlist refer
   to the canonical staging dashboard. Verify Control can resolve the synthetic
   owner's real Grok Bot grant to an immutable ID and exact address; allow the
   returned private inbox sender if its routine uses a sender filter.
4. Run the standard migration/readiness procedure for the pinned image, then
   roll every replica. Confirm the retention worker runs even with API serving
   off. Inspect only synthetic application state and operational counts.
5. Verify actual Relaycast message retention and pruning for the synthetic
   customer workspace. The chart's `retention.messageTtlDays` default is null
   (forever); workspace overrides and backups need separate qualification.
   Changing shared transport retention requires a specifically reviewed scope.
6. Hand off an authorized full synthetic owner sign-in privately. Naming the
   synthetic owner/provider is not a sign-in credential. Integrationsgrok is the
   designated real Grok Bot; confirm it is connected to this staging owner.

## Real staging acceptance, still required

- [ ] An uninvited workspace cannot register; its existing keys cannot call the
  partner API. Invited workspace admin creates one test app. Store keys privately.
- [ ] Partner creates a connect session for opaque synthetic org/user IDs.
  Customer claims it, explicitly consents and selects the real Grok Bot.
- [ ] Send one fictional question. Retry the same idempotency key and original
  deadline; observe a single assistant request.
- [ ] Receive a genuine provider draft in the private review page. The partner
  still sees pending and cannot fetch the draft.
- [ ] Keep one draft private. Share another exact reviewed answer and verify the
  partner receives only those words. Check a changed draft is refused.
- [ ] Ask a follow-up in the same thread and require a separate approval.
- [ ] Revoke; verify pending requests cancel and further sends fail. Disable the
  synthetic app and verify its key is refused.
- [ ] Verify 30-day read cutoff and purge on an isolated synthetic fixture via
  the approved staging test procedure; qualify transport pruning independently.
- [ ] Record timestamps, runtime SHA/digest, status codes and assertions. Exclude
  keys, customer IDs, connect fragments, private drafts and observer links.

## Production hold

Prepare the same reviewed image and invite-only configuration only after the
real staging run passes. Capture the exact existing production feature list
through devopsgrok's approved operational path and append `assistants` without
dropping other features. Do not guess or replace it with a sample list. Pin the
approved partner workspace list privately, qualify transport/backup retention,
and verify registration, consent, review and revoke with synthetic data after
deploy. No production database or customer-data reads are needed for this handoff.

All PRs remain ready with `merge-train:hold`; Khaliq's per-PR OK is required.
Cloud production deployment remains with devopsgrok through integrationsgrok.
Rollback removes `assistants` from serving while the purge keeps running; remove
the invite allowlist to stop partner keys. Rollback must retain a purge-capable
image or another verified retention worker. Never roll back into indefinite data
retention. Partner apps, credentials and connections are not deleted as rollback.

Local evidence is saved outside the worktrees under
`~/pa-api-launch-evidence`. Simulated browser proof is not real provider proof.
