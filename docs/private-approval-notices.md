# Private approval notice rollout

Approval requesters and subscribers receive a private wake after the decision commits.
Only the requester gets the approval ID and expiry. The authenticated request lookup
remains authoritative and polling works throughout this rollout.

1. Deploy a Relaycast server supporting `POST /internal/workspaces/{id}/notices`.
   Provision a dedicated sender in the engine for each Relaycast workspace. Give it a
   stable producer ID and its own random `pns_live_` bearer. Never reuse an admin token.
2. Deploy this version to every writer and sweeper. With no configuration, all requests
   continue through the existing decision endpoint.
3. Mount `RELAYCAST_PRIVATE_NOTICES_FILE` or set `RELAYCAST_PRIVATE_NOTICES`. Use a JSON list of entries with `workspace_id`
   (the immutable Relaycast workspace ID), `cutover_at` (an ISO 8601 timestamp with zone)
   and `secret` (the dedicated bearer). Use a future cutoff, identical across replicas,
   far enough ahead for configuration propagation and any rolling restarts.
4. Confirm that requests created before the cutoff stay on the existing endpoint,
   even when decided later. At or after the cutoff, new requests use only the scoped
   route. Unlisted workspaces stay on the old route. Verify receipt replay and requester
   versus subscriber content in a test workspace before enabling additional workspaces.

Keep the binding, timestamp, producer ID and rendering stable for pending requests and
the one-hour retry period after each decision. The DM receipt lasts 24 hours. Each retry
derives the same text and idempotency key from the stored request and decision.
Do not switch route on an error. A lost response may follow a committed send.

To pause the new writer, set the affected entry's `secret` to JSON `null` and keep the
workspace and cutoff in place. Do not remove an activated entry or roll back to an old
writer while decisions may still be retried. Removing the configuration restores legacy
routing and can duplicate a delivered message. Rotate by accepting both credentials in
Relaycast under the same producer, switching the writer, then retiring the old credential.
