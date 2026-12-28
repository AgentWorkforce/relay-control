# Desktop owner binding

Direct workspaces can opt in by setting `RELAYCAST_DESKTOP_OWNER_WORKSPACES`
to a comma-separated list of product workspace IDs. The default is empty.
Keep the list identical across API processes and workers. Leave gate-only
installations and isolated shards out. Existing v1 clients keep their normal
sync behavior outside this cohort. The product recovery operation is disabled
outside it. Do not enable the Relay Node product recovery mode until the
backend and the engine support audited owner binding.

## Before activation

1. Verify the canonical Relaycast service supports the internal owner-binding
   GET and PUT and has the existing `RELAYCAST_INTERNAL_SECRET` configured.
2. Inventory every Desktop identity, including sender aliases. Reconcile old
   rows against independently verified account, installation, workspace and
   registration evidence. A successful historical sync, self-enrolled signing
   key, name, owner hash or token alone cannot establish ownership.
3. Require a current audit receipt for every registration before ordinary sync.
   The engine cannot overwrite an existing legacy owner. Keep workspaces with
   unresolved registrations on v1. New registrations also need an independently
   verified binding before admission. Do not enable the cohort if these cannot
   be provisioned or if the required evidence is unavailable.

## Repairing an ownerless historical registration

After independently validating the original installation and ownership, a
trusted operator can approve one exact first binding. Read the current
`registration_revision` from the protected owner-binding GET. It includes the
registration's credential hash, machine and native session. Compute each
digest as lowercase SHA-256 hex of the UTF-8 bytes of compact JSON arrays
using `JSON.stringify`, with string fields in this order.

- `principal = digest(["desktop-owner-v1", productWorkspaceId, relayWorkspaceId, userId])`
- `approval = digest([principal, lowerCaseSourceUuid, agentId, registrationRevision])`

Set `RELAYCAST_DESKTOP_OWNER_APPROVALS` to the comma-separated approved
digests during the repair window. These are scoped approval references.
Never supply credentials or take a digest from a client. Enable the exact
workspace for repair. The signed-in CLI must still present a live session
and match the historical row and credential. Remove the approval after the
audit receipt is recorded. A changed revision requires a new review.
A retry against the same audited principal needs no new approval.

## Failure handling

Sync rechecks the current receipt, including on unchanged rows, and keeps
the prior snapshot intact on binding failure so recovery history survives.
Verified MCP actors, owner-input recipients and native delegation bindings
also require a matching receipt. Never switch a migrated workspace back to
legacy metadata as an automatic fallback. Diagnose conflicts before retrying.

SQL-only automatic reply and reminder decisions cannot check a current
receipt. In opted-in workspaces they exclude Desktop rows as automatic
ownership evidence, even after repair. Control also omits these rows from
its messaging policy projection. Explicit sender grants and ownership from
other independently verified sources continue to work. Check these changes
against each workspace's expected reply and messaging policy before opting in.
