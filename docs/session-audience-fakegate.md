# FakeGate against relaygate

`test/support/fake-gate.ts` (FakeGate) models relaygate's session access for the
session-created intake's race tests: `test/session-audience.test.ts` (PGlite) and
`test/session-audience-postgres.test.ts` (real PostgreSQL). This page compares each
FakeGate rule with the relaygate code it mirrors, at relaygate `main` `c05f2c7`.
The `src/` tree there is unchanged since `8b61844`. The contract is relaygate
`docs/contract.md`, "Runtime session access".

## Why a comparison, not a contract test

Running relaygate inside this suite would mean importing a sibling repository's
source. AGENTS.md forbids that: services cross only through documented HTTP seams.
It is also impractical. relaygate needs Node 24 or later for `node:sqlite`, while
this repository's CI runs Node 22, and that CI has no relaygate checkout.

relaygate carries the paired half itself. `test/directory.test.ts:2279` (relaygate
#84) races a version-0 default against the uploader's fence or private write, on
in-memory and file-backed SQLite. Exactly one write lands, the other gets
`409 currentVersion: 1`, and the result is never wider than the person's choice.
That is the gate-side property these tests assume (rule 3 below).

## Write serialization

relaygate stores access in `node:sqlite` `DatabaseSync` (store.ts:2, 142). Every
access write runs inside `BEGIN IMMEDIATE … COMMIT`: it reads the scope and the
current row, compares `expectedVersion`, decides, writes and appends a history
row, all inside that one transaction:

| Write | relaygate code |
| --- | --- |
| person PATCH | `putSessionAccess`, store.ts:681-707 |
| fence | `fenceSessionAccess`, store.ts:744-785 |
| service writers | `serviceWriteSessionAccess`, store.ts:852-892 |
| tombstone | `tombstoneSession`, store.ts:898-932 |

The policy in force is read just before the store call, with no `await` in between
(access-writers.ts:157-160 and 188-197).

FakeGate gets the same atomicity from a synchronous step after one `await`.
FakeGate does not model relaygate's cross-process `SQLITE_BUSY`, which would
surface as a 5xx, that is `lost`.

## Rule by rule

`fg:` is a line in `test/support/fake-gate.ts`. AW is relaygate
`src/access-writers.ts`, S is `src/sessions.ts`, and ST is `src/store.ts`.

### Versions and history

| # | FakeGate rule | relaygate | Match or divergence |
| --- | --- | --- | --- |
| 1 | `create()`: version 0, `untouched()`, a fixed workspace (fg:40-42) | No access row means version 0 (ST:690, 878). Scope is `serviceScope` (ST:838-846), from binding plus claims. | Matches for a session never erased. **Diverges** for an id that was tombstoned: `claimSessions` calls `markTombstoned` (ST:993-996, 821-832). The session starts as a private marker one past the highest tombstone version (actor `svc:session-recovery`, reason `tombstone`), so a version-0 default conflicts. FakeGate starts it at 0. |
| 2 | `untouched()` is `600`, no grants, gid 100, label null (fg:24) | `resolveSession` reads `sessionDefaults` / `sessionOverrides` / `groupLabel` (S:516-536). | Matches only a gate whose policy has no session defaults. |
| 3 | `#write`: version + 1 and a history row with `seq`, actor, version, reason and `after` (fg:49-57) | `writeSessionAccess` (ST:713-736) upserts the row and appends `session_access_audit`. | Matches. relaygate's `after` also carries `reset`, `private` and `version`, and its row has `before`. Control reads only `seq`, `actor_name`, `version` and `reason`. |
| 4 | Person actor `ctl:<userId>` (fg:77-91) | `ensureControlAgent`: name `ctl:${userId}` (ST:1009-1010) | Matches. |

### Person routes (`fencedTransport` → the person's own credential)

| # | FakeGate rule | relaygate | Match or divergence |
| --- | --- | --- | --- |
| 5 | GET card `{runtime, reset, access:{…, version}, features:["fence"]}` (fg:44-47, 71) | S:1081-1091 returns `{...currentCard, actor, features}` (S:1047-1057, 1058-1068). | Matches in shape: `cardOf` reads both. relaygate adds `actor` and `updatedAt`. With a live row its card is `{runtime:true, access}`, with `reset` inside `access`. |
| 6 | An unknown session is 404 `relaygate_not_found` (fg:70) | `permitAccess` / `accessDeny` run first (S:1019-1033). | **Diverges:** a non-admin gets 403 `relaygate_denied` whether or not the session exists. Only an admin sees the 404. |
| 7 | GET history works for anyone (fg:72) | S:1289-1299 calls `permitAccess(c, id, "admin")`, with `after` and `limit` (default 200, max 1000). | **Diverges:** admin only, so an owner gets 403. Control's administrator probe relies on that 403, and FakeGate makes every person look like an admin. The race tests never call it. |
| 8 | `expectedVersion` mismatch is 409 `relaygate_conflict` with `currentVersion` (fg:74) | ST:690-694, mapped at S:1230 | Code and body match. **Diverges:** `expectedVersion` is optional (S:184), and a body without it writes with no compare-and-set. FakeGate refuses it as 409. Also, relaygate checks who may write (403) before the version (409). |
| 9 | An owner write that changes nothing is 403 (fg:89-90) | `ownerAccessChange` returns `changed \|\| Boolean(before && !before.reset)` (S:437). | **Diverges:** refused only when no live row exists. With a live row, a no-op succeeds as version + 1. |
| 10 | A non-fence PATCH applies any `mode`, `acl` or `users` (fg:81-91) | `ownerAccessChange` (S:406-438) and directory checks (S:1142-1241). | **Diverges.** relaygate lets an owner only narrow `mode` with the owner digit fixed (S:418), keep `gid` and `label` (S:416-417), add `r` grants and keep non-read grants (S:423-430). The body must carry `workspaceId` equal to the caller's workspace and `expectedDirectoryVersion` (S:415). Control adds those in production (src/sessions/access.ts:714-734), but tests that call `fencedTransport` directly do not. It also returns `directory_stale` / `directory_expired` (S:1212-1216). So `session-audience.test.ts` "manual A then manual B" (`600` → `640` by the owner) would be 403 at relaygate. |
| 11 | Fence: version + 1, the policy copied, flags kept (fg:78-80) | `fenceAccess` (S:1097-1130) → `fenceSessionAccess` (ST:744-785) | Version + 1 with a live row copied matches (ST:764-766). **Diverges:** with no live row, relaygate writes a marker, `reset:true` plus `private:true` when the policy is private (ST:767-777); FakeGate keeps `reset:false`. A non-admin needs a personal browser or device credential and `workspaceId` equal to the caller's (S:1103), so MCP agent-behalf calls get 403. `expectedVersion` and `reason` are required (S:195-201). |
| 12 | Reset: version + 1 to `untouched()`, `runtime:false, reset:true` (fg:76-77) | S:1244-1285 | **Diverges:** admin only (S:1247), and it writes the policy defaults in force. Proof for a reset target is `card.reset && !card.runtime` (src/sessions/audience-ledger.ts:81), which matches relaygate's reset card. |

### Service writers (`AudienceEngine` → `relaygateServiceWriters`)

Both principals first pass `authed` (AW:92-102): the internal-listener header,
else 404 `relaygate_route_not_proxied`, and the bearer, else 401. Control maps
both to `lost`. Bodies are validated with zod (AW:32-61; the person PATCH schema is S:169-187): reason 1–200
characters with no control characters, mode `^[0246]{3}$`, and a `fence` with no
access field. FakeGate checks neither.

| # | FakeGate rule | relaygate | Match or divergence |
| --- | --- | --- | --- |
| 13 | Scope: `missing`, `in_workspace`, `unscoped` (workspace `null`) or `other_workspace`. `unscoped` is 409 `relaygate_conflict` with `detail:"unscoped"`; the others are 404 `relaygate_not_found` with `detail:<scope>` (fg:102-108) | `serviceScope` (ST:838-846), `scopeDeny` (AW:107-108) | Status, code and detail match. relaygate also derives `unscoped` from an unbound session with more than one claim, and `other_workspace` from a claim elsewhere. |
| 14 | read: a tombstone for this workspace gives `{tombstone:true, version}`; otherwise scope, then the card with `features` (fg:110-117) | AW:112-125 | Matches. |
| 15 | history: the session's rows, else this workspace's tombstone rows, with no scope check (fg:118-121) | AW:126-142, then `sessionAccessAudit(id, after, limit, workspace)` | **Diverges:** relaygate checks scope. A missing id with no tombstone is 404, and other or unscoped is refused. It returns tombstone rows and the later session rows (the marker included) in one list, filtered to the workspace. It is paginated with `after` and `limit` (max 1000), which Control loops through (src/sessions/audience-writers.ts:101-123). |
| 16 | narrow: scope, then version (409 `currentVersion`), then subset (403 `relaygate_denied` with `detail:"not_a_subset"`) (fg:122-134) | AW:148-162 → ST:872-881 → `narrowDecision` (AW:236-266), `answer` (AW:201-209) | The order and codes match. The subset rule matches: owner digit equal, mode narrows, grants narrow (AW:249-254). **Diverges on flags:** a same-policy narrow without `fence` is a fence and its reply carries `fence:true` (AW:255-259). A fence, or a private result, with no live row writes a `reset` / `private` marker (AW:231-234, 260-264). FakeGate always writes `runtime:true, reset:false`. |
| 17 | tombstone: only for a missing id, else 409 `detail:"exists"` with `scope`. The version is compared with this workspace's tombstone, else 409 `currentVersion`. The row's actor is `svc:session-recovery` (fg:142-153) | AW:164-176 → ST:898-932 | Matches. |
| 18 | writeDefault: a missing id with a tombstone is 409 `tombstoned`; then scope; then version ≠ 0 is 409 `currentVersion`; then a directory version ≠ is 409 `directory_stale`. It writes `600`, `[{gid, perm:"r"}]`, no users, gid 100, label null, as `svc:session-defaults` (fg:155-170) | AW:179-199 → ST:852-892 → `defaultDecision` (AW:268-306) | **Diverges in order and in the tombstone rule.** relaygate: scope first, so a missing id is 404 `missing` even when tombstoned (ST:873). Then 409 `tombstoned` for an existing session with any workspace's tombstone (AW:196, ST:875-876), then the version (ST:879). Then `not_untouched`, `override`, `not_uploader` (409), `not_a_directory_group` (**400**), `directory_stale`, `directory_expired` (the lease), and `not_member` (409) (AW:276-289). It writes mode `<owner digit>00`, the session gid and the policy label, and binds the session to the workspace (AW:291-304). FakeGate has none of the uploader, membership, gid-ownership or lease checks, and its gids are made up rather than allocated by relaygate's directory. |
| 19 | `hold` delays a default until release (fg:156, 175-179) | none | Equivalent to request latency: relaygate checks and writes in one step when the request arrives. |
| 20 | `loseNext*`: commit, then lose the reply (fg:93-96, 136-139, 166-169) | none | A valid model of a reply lost after commit. |

## Divergences that matter to the race tests

Ranked by whether a race could pass against FakeGate and fail against relaygate:

1. **Erase, then upload (rules 1 and 18).** At relaygate, a session first uploaded
   after its tombstone starts past version 0, so a default conflicts. A missing but
   tombstoned id gets 404 `missing`, not `tombstoned`. Control handles either:
   - the default obligation is already superseded by the revoke, so `whileCurrent`
     makes the answer a no-op;
   - `not_in_gate` before the revoke commits is overtaken by `suppressed`.

   The erase race in `session-audience-postgres.test.ts` asserts only what holds in
   both cases: suppressed, revoke proven, private or tombstoned.
2. **Owner PATCH rules (rules 8-10).** The races send a Private, which is a fence
   on an untouched session or an owner narrowing after a default. Both are allowed
   at relaygate. They also include `expectedVersion`. The PGlite test that widens
   `600` to `640` as the owner, and any test without `workspaceId` and
   `expectedDirectoryVersion` in the body, passes only against FakeGate.
3. **Defaults-writer refusals (rule 18).** At relaygate a default can also be
   refused as `not_uploader`, `not_member`, `not_a_directory_group`, `override`
   or `directory_expired`. Control ends each of them `private`
   (src/sessions/audience-engine.ts:186-189). None of them can widen access.
4. **Markers (rules 11 and 16).** After a fence or private narrow on an untouched
   session, relaygate's card reads `runtime:false, reset:true`. Control proves
   fences and revokes by policy (`samePolicy`, `isPrivate`), not by these flags, so
   only a reset target's proof reads them.
5. **History scope (rules 7 and 15).** Person history is admin only, and service
   history is scope-checked and merged with tombstone rows. Control's proof filters
   by actor and reason tag (src/sessions/audience-engine.ts:219-225), so a merged
   list proves the same rows.
