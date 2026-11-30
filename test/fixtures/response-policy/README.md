# Synthetic Control receipt ledger for #732

Run from the repository root with Node 22.23.4 or compatible Node with built-in SQLite.

```sh
layered-heavy node --test --test-concurrency=1 test/response-policy-synthetic.test.mjs
```

The test creates a temporary WAL database and independent publisher, lifecycle writer and reader connections. Each writer acquires the same database-wide SQLite reservation with BEGIN IMMEDIATE before reading authority, touching a claim or advancing a stream. This coarse lock gives all synthetic lifecycle changes one order. The race barrier pauses the winner after its writes, waits for the contender to observe SQLITE_BUSY, then releases the winner. WAL readers can still see the last committed snapshot. Stream position, opaque cursor, signed proof, historical notice and logical receipt become durable in one transaction.

The local fixture owner provisions the native epoch, original reply intent, exporter registration, typed audience grants, per-operation principal handles and historical claim. Each claim pins the authority revisions and generation. The authority clock belongs to one synthetic JavaScript isolate and advances only at explicit fixture steps. The final clock check and synchronous SQLite commit execute in one uninterrupted step of that clock. A different or uncertain clock withholds commit. Real native epoch transitions, Cloud grants, real-time expiry at physical commit, and distributed authority remain open integration questions.

The in-process Fetch handler accepts POST under `/synthetic/response-policy/`. The `x-fixture-principal` header selects a locally provisioned test identity. Publish accepts `claim`, `generation` and compact `token`. Reconcile accepts `claim` under a fresh publisher/typed-audience read grant. Replay accepts an optional opaque `cursor` and bounded `limit` under a current reader grant. Original notice bytes come from the trusted historical fixture. A reader advances its own checkpoint after applying a page, including a filtered empty page. An unconfigured handler returns HTTP 503 with unknown outcome. These modules live outside the package build and have no server mount.

The proposed producer artifact is copied byte-for-byte from layered-agents PR99 at `15a3b65d921cf0c4247db8cf5c0b93b532e09a79`, path `test/fixtures/policy-jws-v1/vector.json`, Git blob `6fbb4a77a99d17e61e6cf23db2192db1927d4371`. The suite independently checks the 706-byte claims payload, pinned SHA-256, historical notice digest and Ed25519 signature using the fixture public key. Other scenarios use a distinct locally generated ephemeral key. The reference contracts are Relaycast authority `526852b138e9ec9e636b086206f0a15f99b433cc` and export claims `ec15b99bdd6dfe82e417935c5e737cff29a20137`. Producer/Hosted joint adoption and end-to-end native delivery remain unverified here.
