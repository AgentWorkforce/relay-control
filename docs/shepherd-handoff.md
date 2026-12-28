# Compare a repository shepherd with its incumbent

Run this offline from a checkout with npm dependencies installed. Keep the inputs
in a protected local directory outside Git. They contain private work and may
contain identifiers or sensitive evidence. Use opaque references and exclude
credential values. Keep IDs and large numbers as strings. The tool reads local
JSON only. It never calls a provider, starts a process on a host, imports work,
or grants authority.

```sh
node scripts/shepherd-handoff.mjs inventory "$dir/ledger.json"
node scripts/shepherd-handoff.mjs fingerprint "$dir/normalized-record.json"
node scripts/shepherd-handoff.mjs compare "$dir/first.json" "$dir/second.json"
node scripts/shepherd-handoff.mjs rollback "$dir/active.json" "$dir/drained.json"
```

Exit 0 means no discrepancy found in the supplied evidence, 1 means investigate
the reported keys, 2 means invalid input. Every report says `authorized: false`.
Historical sweeps can be replayed for audit. Verify recency, independent provenance,
completeness and actual enforcement at the sources before making decisions.
The tool cannot validate a receipt or detect two reports that omit the same
external work. A successful dry run cannot demonstrate live cutover.

## Collect a sweep

Use one workspace and repository per file. Capture read-only copies of the
incumbent's canonical `~/state/ledger.json` and lane-specific trackers. Record
their revisions and the common event watermark. Independently ask the read-only
thread and the incumbent to reconcile to that watermark. Require a fresh
assessment receipt for each side covering every category, even where zero
items exist. A single assessment can cover multiple categories on one side.
Never reuse its receipt on the other side or in a later sweep, even under a
different category. Do not copy one side's answers into the other.

The following JSON illustrates a **partial** snapshot. Fill both source maps
and item lists. Empty maps fail validation. Routes, subscriptions and timers
must each have an actual record. Capture the full ledger in the ledger array.

```json
{
  "version": 1,
  "workspace": "staging-workspace-id",
  "repository": "AgentWorkforce/relay-control",
  "incumbent": "layered-control",
  "shepherd": "gpt-repo-relay-control-shepherd",
  "sweep": 1,
  "capturedAt": "2026-12-15T12:00:00Z",
  "fenceReceipt": "verified-routing-and-writer-audit-id",
  "ledger": [],
  "layered": {
    "sources": {
      "tasks": "incumbent-report-1", "commitments": "incumbent-report-1",
      "approvals": "incumbent-report-1", "branches": "incumbent-report-1",
      "reviews": "incumbent-report-1", "releases": "incumbent-report-1",
      "timers": "incumbent-report-1", "workers": "incumbent-report-1",
      "routes": "incumbent-report-1", "subscriptions": "incumbent-report-1",
      "holds": "incumbent-report-1"
    },
    "items": [], "canDispatch": true, "canLand": true
  },
  "thread": {
    "sources": {}, "items": [], "canDispatch": false, "canLand": false
  },
  "closed": []
}
```

For Relay App use `AgentWorkforce/relay-app`, `layered-relay-app` and
`gpt-repo-relay-app-shepherd`. Add any new binding explicitly in the CLI and
test cross-repository rejection before onboarding. Verify account and thread
IDs against live bindings separately. Writer flags describe the exclusive
coordination path capable of requesting dispatch or landing under normal
gates. They confer no permission to perform a particular operation.

Each item has four fields. Use the category names above, a `key` digest of a
stable logical ID, a `state` digest of the normalized record, and a
`disposition` of `tracked`, `held`, `uncertain` or `incumbent-only`. Use
`fingerprint` on each JSON value for the digest. Object keys are sorted,
array order is preserved. Include substantive evidence in state and keep
per-sweep observation IDs in sources. The same category and key must appear
exactly once per side with identical state and disposition.

- For layered tasks, `inventory` computes the required items from full rows.
  Preserve the original activity ID, claims, work key, worker generation,
  dispatch and native receipts, history, checkpoint and acceptance criteria.
  Reconstruct each observed row from the thread's ledger and compare independently.
  Keep additional open tasks and commitments from other trackers too. Archive
  digests retain exact closed statuses for audit. Inspect legacy closures manually.
  A managed archive row still blocks comparison if its dispatch is unresolved,
  a sent message lacks an ID, or its closure lacks a matching outcome and
  evidence. Supply an evidence reference or a nonempty list of references.
  A failed or dropped activity can instead carry an explicit disposition note.
  Inspect the original records before relying on the disposition.
  Resolve holds with the incumbent, including vague statuses and conflicting
  claims. For sending or uncertain dispatches reconcile the original message ID
  and receipt before any retry. Never assign a new worker to clear uncertainty.
- Track approvals as `incumbent-only`, including target, exact head, expiry,
  issuer and status. Keep redemption material out. Reconcile outstanding requests
  with the original authority. Obtain fresh authorization on any change of actor.
- For Control include PR head, base, CI, review threads, independent verdict,
  merge outcome, staging artifact digest and deployment run. For Relay App use
  `review/*` refs, tree and source SHA, round and reviewer provenance, local CI,
  GitHub gates, rebases and macOS/GTK overlap. Include each candidates.json
  channel, source sha, run_id, version, status, dispatch and automation setting.
  Check source resolution in the actual run and preserve separate signing gates.
- Record worker ownership, subscriptions, routing, event cursors and timer
  replacements including existing host dependencies. Compare both assessments
  of the same current and proposed mapping.

## Compare, transfer and recover

1. Compare two consecutive sweeps 10–15 minutes apart with only the incumbent
   writer enabled. Every disappearance needs a second-sweep `closed` entry
   with the original `category`, `key` and an `evidence` receipt ID. Review
   all changes between sweeps for valid transitions. Repeat after any discrepancy.
   Both comparison modes require each managed activity to remain in the
   second full ledger. A closed activity keeps its archive row even when its
   task no longer appears in the open assessment. Managed archive rows must
   remain unchanged. Existing history stays a prefix of the new history.
   A change of owner requires the original previous-owner and reassign events
   for each successive delegation. Preserve any sent dispatch and its handoff
   evidence. The checker follows new dispatch history through each generation
   and compares the resulting state and attempt count with the recorded dispatch.
   An uncertain attempt requires evidence before resolution. Native receipts
   marked `in_doubt` require reconciliation. Preserve the sender, update time,
   state and review marker. When a native task ID rotates, keep its retirement entry. Native
   status can advance between observations, so inspect the original receipts
   independently. The checker validates identity continuity, not the truth of
   a reported outcome. A changed work key or missing receipt requires manual
   reconciliation before retrying the comparison.
2. Rehearse rollback in isolation. Compare equivalent monthly totals from
   measured host compute, storage and network against incremental thread,
   event delivery, worker, CI and retained host costs. Record region, period,
   units, rates, dual-run costs and shared services that cannot be retired.
3. Require explicit owner approval before actual cutover. Separately authorize
   credential changes, production transitions or host shutdown. Freeze new
   dispatch and landing, checkpoint receipts, import deltas idempotently,
   verify claims and fence stale generations. Transfer routing, worker replies,
   subscriptions and timers with durable cursors. Verify the old writer is
   denied before enabling the new one. Keep the old ledger and recovery path.
4. For rollback capture the last thread-only writer sweep with the incumbent
   observing. Fence both writers and drain in-flight receipts. Restore the
   incumbent from the latest ledger plus post-transfer work and replay missing
   events without side effects. Capture the next sweep within 15 minutes with
   both writers disabled. Run `rollback` and inspect the receipts. On mismatch
   keep both disabled and reconcile. With owner approval restore only the
   incumbent's routes, subscriptions, timers and writer, verify stale requests
   are denied and confirm one real event is handled exactly once.
