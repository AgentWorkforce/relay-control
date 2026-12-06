# Skip task-thread grants in Control

Control owns the identity-side grant record for Skip's caller-scoped task
threads. Migration 0102 adds one policy head per Control organization,
workspace, person and token family. `SkipTaskGrantStore` replaces or revokes an
explicit list of ledger task IDs, advances the policy revision on every change,
and can hold its database row lock through an awaited publication callback.
The grant's audience is `skip-task-threads`, action is `read`, and only
`summary`, `blocker`, `next`, and a separately selected session reference can
be authorized for each task. The base card is allowed only for a task named in
the grant. A grant expires within one hour.

The head survives membership removal so its revision cannot restart at zero
for a surviving token family. A separate membership-generation row cascades
when membership is removed. Publication requires the grant's UUID generation
to match the current one, so a rejoined member cannot reuse an earlier grant,
even if timestamps collide or transactions commit out of start order.
Replacing the grant after rejoin creates a fresh generation and advances the
same witnessed policy head.

The store requires three supplied authorities, none of which has a production
implementation in this change:

1. An authenticated Control Desktop principal from the current token-session
   and workspace membership. Browser, handoff and service credentials do not
   qualify. The store checks those rows again and locks them while publishing.
2. A canonical ledger scope verifier proving that person may read every named
   task and selected field, plus a publication lease that holds this authority
   through the awaited output commit. A workspace membership or project-cache
   hit alone is insufficient. The lease must respect cancellation within five
   seconds; the sink receives the earlier of credential and grant expiry and
   must make its final output write inside the supplied synchronous,
   one-shot `commitOutput` gate. The canonical lease owns an `isCurrent` guard
   and invalidates it synchronously before releasing the entitlement fence;
   promise settlement alone is too late. An unawaited or late callback cannot
   reopen that gate.
3. A monotonic revision witness outside Control's restorable database. It
   must retain the highest committed head across database restore. When its
   floor differs from the stored revision, the store refuses publication and
   further mutation until an operator resolves the divergence. A failed DB
   commit after witness advance therefore fails closed.

This code has no route and no registered Cloud publication source. It cannot
enable Cloud #6847's dormant GET/SSE routes by itself. Before wiring a source:

- Prove the mapping from Cloud's authenticated Desktop user, workspace and
  token family to Control's principal. These IDs are not assumed equal. Send
  an audience-bound assertion over an authenticated service channel; never
  forward the Desktop bearer to the Skip host.
- Hold credential, membership, grant and ledger-restore revocation fences
  through the source's awaited publication callback. Control's row locks cover
  its own credential, membership and grant writes, but do not fence the Skip
  ledger or Cloud's own credential store. A callback that ignores its abort
  signal or final wall-clock expiry is unsuitable for live publication.
- Agree on the cross-reconnect epoch or durable snapshot-revision contract.
  Skip's v1 wire has no epoch; a stale restored snapshot must not reappear.
- Run a signed-in hosted denial and then an authorized two-person GET/SSE
  fixture, including revocation and stale replay, before registering the source.

Control's grant revisions and Cloud's snapshot revisions are distinct. Every
grant replacement and revocation increments the Control policy revision, even
when the selected tasks and fields are unchanged. A Cloud source must publish
that revision alongside the snapshot so a narrower grant clears old fields.
