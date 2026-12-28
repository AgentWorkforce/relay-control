# Hosted approval DMs with private evidence

This rollout is off by default. Apply only after the schema, guarded evidence
route, pending proof and excerpt redaction are deployed, both attestation
services have compatible readers, and the exact recipient runtime has passed
live and queued delivery checks. All writer replicas must recognize the key
format before the first use.

`RELAY_APPROVAL_EVIDENCE_TARGETS` is a JSON array of verified destinations.
Each entry binds the product workspace, Relaycast workspace, immutable agent
ID and exact machine address. An example for a test installation follows.

```json
[{"workspace_id":"workspace-1","relay_workspace_id":"relay-1","agent_id":"ag-peer","address":"peer-agent@laptop"}]
```

Use `send_relay_message` with that exact address in `to`, a valid
`owner_approval`, and a unique `idempotency_key` of the form
`arpe1_<agent-id>_<16-character-nonce>`. The key accepts letters, digits,
underscore and hyphen. The agent ID can use up to 41 characters. Reuse the
entire key and original request for retries. The prefix fixes the storage
format. Relaycast checks the address and ID at admission.

Unmarked keys continue to use the legacy contract even for listed recipients.
A marked send with missing or mismatched readiness fails closed. Channel
membership can change before admission, so marked posts are refused. Replies
and automatic sends are also outside this rollout.

To pause, remove readiness entries. Keep the guarded writers and both readers
in place through the retry and retention windows. Never retry an uncertain
outcome with another key. Revalidate the runtime before restoring an entry.
