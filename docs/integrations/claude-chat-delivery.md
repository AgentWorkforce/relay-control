# Claude Chat delivery receipts

This branch prepares durable dispatch receipts for a future Desktop consumer.
It adds no HTTP route, association, poller or native sender authority. The
receipt store is not called by the running application.

Each receipt binds one message to the exact user, workspace, OAuth grant,
grant-owned participant, Relay realm and immutable agent ID, native Claude
organization and CSE. It contains no message body or provider credential.
The personal caller and the current delivery association must be authorized
inside every transaction. The store also locks and checks the live grant,
Relay scope, owned named participant and current workspace realm.

Two Desktop installations compete for one 30-second claim. Only the current
claimant can begin dispatch. An expired claim can move to another installation
only while no dispatch has begun. Beginning dispatch durably records that a
send might reach Claude; repeating begin never authorizes another injection.

```mermaid
stateDiagram-v2
    [*] --> claimed
    claimed --> claimed: expired, new claimant
    claimed --> dispatching: current claim begins once
    dispatching --> delivered: confirmed success
    dispatching --> refused: confirmed refusal
    dispatching --> uncertain: timeout or unknown result
    uncertain --> delivered: late confirmation for same attempt
    uncertain --> refused: late refusal for same attempt
```

An uncertain attempt is never automatically retried. This prevents duplicate
injection after a process restart or lost acknowledgement; it does not promise
that every uncertain attempt actually reached Claude. Successful acknowledgements
are idempotent and cannot be downgraded to uncertain. Stale attempts, other
installations and changed native destinations cannot settle the receipt.

The remaining association must come from an explicit action by the person in
Desktop, with fresh personal authentication and current local consent. It must
enforce one hosted participant to one opted-in native CSE, and invalidate on
grant revocation, participant release/reset, account or realm change, and local
opt-out. Unavailable or conflicting destinations keep messages in the hosted
inbox. A bounded scan of provider history cannot establish global uniqueness
of inherited tool IDs and must not create an automatic association.

The future API must accept personal Desktop authentication only; OAuth MCP
credentials cannot manage routes or dispatch receipts. Association, message
reads and acknowledgements are delivery-only. They must not alter native
attestation, `linkedDesktop`, `assertActor`, delegation or owner approval.
Desktop must check consent again immediately before native injection and use
the receipt fence across all installations. Cloud schema/API parity and the
paired macOS/GTK consumer are still required before end-to-end delivery exists.
