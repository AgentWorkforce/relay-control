# One-time hosted identity restore (relay-control)

This operator-only workflow restores exactly three released hosted ChatGPT identities onto an existing replacement OAuth grant. It preserves each immutable Relaycast ID, original name and independently verified original direct address, together with retained history. It leaves existing connections, grant pins, subscriptions, policies, identities and history intact. It never unrevokes the old grant.
The durable operation also protects S2 from automatic identity-check binding, including checks delivered before restoration. Naming or reconnecting a chat cannot move that callback; explicit subscription setup is a separate customer action. Unclaimed `restore:` reservations are excluded from live-chat discovery and identity-check candidates. Cancelling the operation removes this protection; normal workspace deletion cascades its local journal.


The implementation requires Relaycast PR [841](https://github.com/AgentWorkforce/relaycast/pull/841). It uses the same HTTP protocol as the Cloud coordinator, with relay-control SQL tables and its encryption keyring. There are no sibling-service database imports. No restore runs as part of migration, deployment, startup or a customer request.

## Evidence and approval gates

For cs#29 the three Relaycast tombstones and retained one-to-one conversation reservations were verified read-only. Only the old grant's retained pinned identity is proven; the other two identities' old-grant attribution remains **unproven**. The restore does not infer that attribution. The released metadata proves the same workspace and person; the operator must independently verify all original full addresses before signing the manifest.

A historical ChatGPT session is not recoverable from current local rows. Explicit reconnect reservations are created instead. After activation the customer selects each original name from a ChatGPT conversation without another identity. The claim requires the exact restored remote ID and current ownership; it never registers, replaces, recovers or releases an identity. Existing conversations already bound to a different identity are refused. Reservations cannot become listen/channel keys or automatic routing targets.

Before any production write, obtain independent review and green checks on the exact deployed heads, deploy the additive migrations and service changes through their separately approved release process, then obtain and redeem the owner's own approval for the exact manifest digest, operation UUID, deployment heads, three immutable IDs, target replacement grant and proposed apply. The CLI records `--approval-link`; possession of an arbitrary URL is **not** approval and is not verified by this program. This runbook authorizes no production operation.

## Private manifest and read-only preview

Use `hostedRestoreScopeSchema` in `src/mcp/hosted-identity-restore.ts` for the manifest fields. Supply a new UUID `operationId`, exact workspace/user/organization IDs, G3 `grantId`, G1 `previousGrantId`, OAuth client/resource, Relaycast workspace, S2 subscription ID and G3 default name/remote ID. Supply exactly three distinct targets with `agent_id`, `original_name`, `original_machine_id`, precise `released_at` and **all** retained one-to-one reservation `conversation_ids`. Do not infer channel or group membership from authored messages.

Restore HTTP requests require HTTPS without embedded credentials, query strings or fragments.

Keep manifests and plans outside the checkout, owned by the operator with mode 0600. Do not put customer identifiers or credentials in a PR, Relay message or terminal output. Use an authorized production environment without printing or saving connection strings. Never log driver errors.

From the clean, reviewed relay-control checkout with worktree-local dependencies, run the reviewed TypeScript source using the authorized service environment. Mutations refuse compiled or copied entrypoints because ignored build output cannot attest the approved source revision. The operator command is a source-only npm script; it is not a distributed binary:

```sh
npm run hosted-identity-restore -- plan --manifest /private/scope.json --out /private/plan.json
```

`plan` makes only reads locally and remotely. The private output shows each intended remote change and local insertion, preserves the grant before-images, hashes the entire subscription, and includes the remote before-state digest. No credentials are issued. The public output contains only the operation UUID, digest and count. Re-run preview if S2 is renewed, ownership changes, a target name/address is occupied, G3 is revoked or no longer refreshable, or any target before-state changes. A separate S2 renewal must finish before the final plan is approved.

Review the private Relaycast plan: exact released actor rows, recovery verifiers, reservations, conversations, absent memberships/direct-node bindings and free names/addresses. Original full address evidence remains an operator prerequisite because a tombstone does not retain its former direct-node row. The supplied address is an assertion requiring review, not something the restore infers.

## Apply, status and interrupted runs

After approval, run `apply --plan /private/plan.json --approval-link HTTPS_APPROVAL_LINK --approved-head EXACT_CONTROL_SHA --out /private/result.json` with the same runner. The CLI checks a clean checkout at that exact SHA, validates private-file ownership/mode and creates an exclusive result file before applying. It does not verify Relay approval itself. Keep the operation UUID and digest for every retry; never generate a new operation to bypass a refusal.

The durable phases are:

1. **planned:** `hosted_identity_restore_operations` stores the immutable manifest, local before-state, remote digest, generated local participant/chat row IDs, and encrypted handoff secret. No existing row changes.
2. **prepared:** Relaycast `hosted_identity_restores` stores complete exact agent/recovery/reservation/conversation before-images plus sealed replacement credentials. Released actors remain released. The coordinator stores credentials encrypted with its existing keyring.
3. **attached:** insert only three missing `hosted_relay_participants` and three `mcp_chat_identities` reservations (`restore:<operation>:<index>`). No real historical session is asserted. The grant is checked under the existing membership/grant/identity locks.
4. **active:** while retaining the grant lock, Relaycast atomically revives the three original actor rows, rotates their unusable credentials, restores original direct nodes/bindings and retained one-to-one memberships, removes stale recovery slots and writes audit receipts. Metadata binds the named identities to G3. Control records active only after confirmation. The customer can now explicitly reconnect each name.

Run `status --operation UUID` after a timeout or crash. It reports both service phases without credentials. A lost prepare response reuses the persisted handoff secret and same issued credentials. A lost activation response leaves attached state; re-running the same approved apply reconciles remote activation and records active. Every retry needs a **new** `--out` path because output creation is exclusive. Preserve the earlier result; do not overwrite or remove it to retry. Keep the same approved plan, operation UUID and digest. For example, repeat the approved apply with `--out /private/result-attempt-2.json`. No automatic transport retry or replacement registration is used. An active receipt is historical completion evidence, not a fresh claim that an identity is still live.

## Before-state and rollback map

| Phase | Exact state captured | Approved undo |
| --- | --- | --- |
| planned | Full G1/G3 rows, S2 digest, allocated row IDs, encrypted handoff key. Participant/chat absence is rechecked at preview, admission and attachment; it is not a persisted before-image | Cancel operation; recheck remote status even if local phase is cancelled |
| prepared | Relaycast exact actor rows, recovery verifier rows, retained pair reservations/conversations; sealed issued credentials | Mark remote receipt cancelled, clear sealed credentials; actors were never changed |
| attached, remote still prepared | Same before-images plus exact generated local row IDs and encrypted token generations | Compare every owned local row/credential/reservation and remote digest; cancel remote preparation, delete only these newly inserted still-unclaimed local rows, retain cancelled journals |
| active or remote outcome active | Historical before-images and activation audit | **No automatic rollback.** Forward repair requires a new reviewed plan and owner approval |

Cancellation uses `cancel` with the same plan and a separately scoped approval reference/head. It refuses any changed binding, claimed chat, different remote receipt or live activation. It never deletes an existing customer connection, subscription, history row or pre-existing identity. A late prepare arriving after cancellation can leave an inert remote prepared receipt; status plus repeating the same approved cancellation reconciles it. The cancelled local journal prevents activation. Do not interpret an unknown outcome as permission to undo.

Restored one-to-one read cursors start at null because the deleted cursor is unknown. Group/channel memberships are not reconstructed. After activation an agent may have read history even without writing a message, so rollback cannot safely assume it was unused.

## Validation and incident scope

Coordinator and reconnect PGlite coverage verifies private staging, replay, partial failure, cancellation, before-state drift, reserved-key isolation, exact-ID claims and preserving existing bindings/subscriptions/history. Run targeted tests, full typecheck, build and migration tests on the final head. Relaycast validates both SQLite/D1-style batches and real PostgreSQL atomic activation separately.

The double-refresh fix is a separate proven code defect: measure the existing grace window at trusted store entry before database waits. It does not widen the window. The available December 12 retirement timestamps do not establish this defect as the incident cause; the actual presented token and request start are unavailable. Do not claim a confirmed historical root cause or change reuse policy without separate evidence and review.

## Control-specific mapping

Migration `0188_hosted_identity_restore_operations.sql` adds only the operator journal. `hosted_relay_participants.chat_grant_id` binds each restored participant to G3; its credential uses `token_ciphertext`. `mcp_chat_identities.participant_id` links each explicit reservation. S2 stays in `mcp_chat_event_subscriptions` unchanged. Tenant/user, organization, OAuth grant and hosted-owner locks match admission order. The existing workspace key is decrypted only in memory for the Relaycast HTTP calls; this workflow never provisions a workspace or connection.
