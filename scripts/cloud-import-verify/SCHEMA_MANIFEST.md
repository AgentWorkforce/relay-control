# Reviewed target schema and verification scope

0185 replaces only the assistant provider check constraint to also accept Muse.
The PostgreSQL 15 manifest retains 4,479 catalogue objects; every other definition
and prior migration hash is unchanged. Existing connections and provider values
remain valid. This constraint replacement requires the repository's owner merge
gate; no production migration was applied by this PR.

0184 adds Muse polling state and shared hint-rate admission (27 catalogue
objects), generated from a fresh local PostgreSQL 15 database. All 4,452 prior
objects and their definitions are unchanged; the manifest now has 4,479 objects.

`schema-manifest.json` is a committed reference built from all 144 checked-in
Control migrations (including Codex sender adoption, Skip task grants, Grok
routine receipts, the workspace group directory and the device web-session
binding, operator-approved OP runtime authority, human inbox requests,
ChatGPT Relay Events, owner question expiry, Skip voice calls and agent wake
webhooks, and the session audience ledger), in a
fresh disposable
local PostgreSQL cluster. It is never generated from the target being qualified.
Its seal covers
all expected entries and migration file hashes; verification also checks the
migration files in the verifier checkout still match those hashes.

The mandatory inventory has 204 tables and 3,751 logical catalogue objects.

0149 adds the hosted personal assistant partner API (docs/assistant-partner-api.md):
the `assistant_apps`, `assistant_links`, `assistant_connect_sessions`,
`assistant_inboxes` and `assistant_events` tables with their constraints and
indexes, 85 objects in all. The PostgreSQL 15 candidate changes nothing else;
every prior object and migration hash is unchanged.

0148 adds the structured owner question columns: nullable `choices`, `source`
and `choice_ids` jsonb, nullable `answer_other` text, and `multi_select` and
`allow_other` booleans (NOT NULL DEFAULT false) on `human_inbox_questions`, plus
nullable `choice_ids` jsonb and `answer_other` text on
`human_inbox_confirmations`: 8 column objects. The PostgreSQL 15 candidate
changes nothing else; every prior object and migration hash is unchanged.

0145 adds the session audience ledger (docs/proposals/session-created-v1-control.md):
the `session_audience_init`, `session_audience_obligations` and
`session_audience_refusals` tables, the history epoch, and the append-only
`workspace_session_audience_history`, `session_audience_team_history`,
`session_audience_role_history` and `session_audience_team_archive_history`
tables. It also adds their trigger functions and AFTER triggers on
`workspace_session_audience`, `organization_team_assignments`,
`organization_team_access_members`, `organization_memberships` and
`organization_teams`: 128 catalogue objects. All 3,521 prior objects and 140
migration hashes remain unchanged.

0144 adds the `human_inbox_events` and `human_inbox_event_deliveries` tables (the
Task Ledger transactional outbox), the `human_inbox_task_event()` trigger function
and its AFTER UPDATE triggers on `delegation_approval_requests` and
`human_inbox_questions`: 51 catalogue objects. All 3,470 prior objects and 139
migration hashes remain unchanged.

0143 adds the `human_inbox_task_controllers` and `human_inbox_resolutions` tables
(the owner's Task Ledger controller registry and recorded auto-resolve/dismiss
outcomes) and 50 catalogue objects. All 3,420 prior objects and 138 migration
hashes remain unchanged.

0142 adds the `human_inbox_task_links` table (Task Ledger lineage and open-item
dedupe for Owner Inbox requests, with its role-specific principal columns and the claimed work-groups session
pair) and 39 catalogue objects, including its named
checks and the partial unique open-dedupe index. All 3,381 prior objects and 137
migration hashes remain unchanged.

0141 adds 79 catalogue objects for Relay Tasks, mirroring Cloud's
0526_relay_tasks: the `relay_tasks` and `relay_task_policies` tables with
their columns, ownership/status/PR/CI/reconcile checks, the parent and
launch foreign keys, keys and indexes, the `relay_task_sync_spawn` function
and trigger on `relay_spawns`, and two nullable `relay_spawns` columns
(`orchestrator`, `task_id`) for the spawn answer's owner and task. The
disposable PostgreSQL 15 candidate preserves all 3,302 prior definitions and
136 migration hashes.

0140 adds 39 catalogue objects for team-scoped sessions
(docs/team-scoped-sessions.md): four tables
(`organization_team_access_members`, `workspace_session_audience`,
`workspace_team_directory_groups`, `workspace_member_directory_groups`),
15 columns, 13 constraints and seven indexes. It is expand-only. The
candidate from the disposable PostgreSQL 15 harness changes no prior
definition, and the 135 prior migration hashes remain unchanged.

0138 adds 24 catalogue objects for scoped worker identity. The Claude
binding adds one table, twelve columns, five constraints and four indexes.
The Codex binding gains a nullable launch ID and its foreign key. The
disposable PostgreSQL 15 candidate preserves all 3,239 prior definitions
and 134 migration hashes.

0136 adds 18 catalogue objects for `spawned_desktop_actors`. The addition
contains one table, ten columns, three constraints and four indexes. The
prior 3,221 definitions and 133 migration hashes remain unchanged.

0135_delegation_approval_environment.sql adds two nullable environment columns
on approval requests and approvals. Existing rows resolve to the issuing
control plane at read time. New requests and approvals store their configured
environment. The candidate from the disposable PostgreSQL 15 harness adds only
these two catalogue objects and the 0135 migration hash; all 3,219 prior
objects and 132 migration hashes remain unchanged.

0134 adds the `relay_spawn_retirements` table and 13 catalogue objects in total,
including an index on live `relay_spawns` rows.

0133 adds one audit index for self-minted relay-node tokens. The disposable
PostgreSQL 15 fixture preserves all prior objects and migration hashes.

0132 adds five nullable Relay Connect history columns and one participant-history
index after 0131. The candidate from the disposable PostgreSQL 15 harness adds
only these six catalogue objects and the 0132 migration hash; all 3,199 prior
objects and 129 migration hashes remain unchanged.

0123 precedes 0124 in the combined inventory. Relative to 0123, 0124 adds seven
isolated Relay Connect tables and 122 catalogue objects. Its room
host and workspace foreign keys retain a claimed guest copy when the host
account or workspace is deleted, its binding index permits multiple
room-scoped seats for one MCP connection, and guest access is bound to the
workspace used at join or claim. The candidate was captured from the
disposable PostgreSQL 15 harness; all prior
required objects and migration hashes remain unchanged.

0114 adds 2 catalogue objects for member own-session erase attribution: the
`session_erasures.actor_pending` column and the `session_erasures_pending_not_completed`
CHECK constraint. All prior definitions and all 113 prior migration hashes remain unchanged.
It covers tables/relation kind and RLS flags, column types/positions/nullability/
defaults/identity/generated/collation, constraints and definitions/validation/
deferral/FK-trigger state, indexes and definitions/predicates/validity/readiness/
NULL semantics, user triggers, migration-owned functions and sequences. OIDs,
row contents and mutable sequence positions are excluded. Actual catalogue reads
also expose unexpected non-extension public relations, functions/sequences and
custom types; unknown object names/bodies are not echoed in reports.

Missing tables, columns, constraints or indexes are failures even when the
source has zero corresponding rows. A same-name weakened index/constraint or
validator function is a definition mismatch. Constraint/index presence cannot
be inferred from the constraints/indexes that happen to remain. A schema
failure stops subsequent data/credential checks; a skipped check cannot mark
the copier verified. Column discovery uses pg_catalog, not privilege-filtered
information_schema gating. Inaccessible data fails closed rather than becoming
an empty target.

The manifest keeps a generic map of separately identified optional inventories;
it is currently empty. The staff-grant table from the checked-in 0061 migration
is part of the required inventory like every other migration. If an optional
inventory is ever present, all of its expected objects must match and the
report profile is `main-plus-optional`, which the cutover guard rejects; the
production profile is `main`.

Qualified reports expose `targetSchema` with the baseline, committed manifest
seal, expected/actual schema digests, object counts and missing/changed expected
names. Unexpected objects contribute a count and digest, never untrusted names
or definitions. Extensions belong to the provider and their member objects are
excluded. This is a logical Control schema check, not a dump of provider roles,
extension implementation or physical storage state.

For a reviewed migration update, generate a candidate only through the isolated
synthetic harness:

```sh
CLOUD_VERIFY_PG_BIN=/opt/homebrew/opt/postgresql@15/bin node --import tsx scripts/cloud-import-verify/dry-run.ts --write-schema-manifest /tmp/candidate-schema-manifest.json
```

Inspect the migration hashes and complete object diff against the committed
manifest and request review before accepting an update. Never regenerate an
expected manifest from a production or rehearsal target to clear a failure.
The compact file has one object per line so a named constraint/index diff is
reviewable. A changed PostgreSQL deparser representation is a failure to
investigate, not an automatic normalization or waiver.

The manifest is a PostgreSQL 15 catalog fingerprint. Generate and verify it with
PostgreSQL 15 binaries (`CLOUD_VERIFY_PG_BIN` pointing at a 15 `bin` directory,
for example `/usr/lib/postgresql/15/bin`). A different major reports unexpected
objects and is not a schema change; 18, for example, records NOT NULL constraints
in `pg_constraint`. CI's harness job installs PostgreSQL 15 for this reason.

0126 adds the nullable `mcp_oauth_grants.slashy_trust` and
`mcp_oauth_grants.slashy_trust_pending` jsonb columns (Slashy trusted agents and
a trust request awaiting the owner, stored on the grant). The candidate
generated in a disposable PostgreSQL 15 cluster adds exactly those two column
definitions and the migration hash; all 3,155 prior catalogue entries and 123
prior migration hashes remain unchanged.

0125 adds the `personal_sign_in` boolean to OAuth authorization codes and sessions,
`non_personal_sign_in` to native token sessions, and the approval origin to device
authorizations. The candidate generated in a disposable PostgreSQL 15 cluster adds
exactly those four column definitions and the migration hash; all 3,151 prior catalogue entries
and 122 prior migration hashes remain unchanged.

0127 widens the `membership_role` and `invitation_role` CHECK constraints to allow
`guest`. The candidate generated in a disposable PostgreSQL 15 cluster changes exactly
those two definitions and adds the migration hash; it adds no catalogue objects, and all
other entries and the 124 prior migration hashes remain unchanged.

0129 adds the `session_shares.preview` boolean (not null, default false). The candidate
generated in a disposable PostgreSQL 15 cluster adds exactly that column definition and
the migration hash; all other entries and the 126 prior migration hashes remain unchanged.

0131 adds the nullable `relay_connect_rooms.joins_closed_at` and
`relay_connect_seats.removed_at` timestamps. The candidate generated in a disposable
PostgreSQL 15 cluster adds exactly those two column definitions and the migration hash;
all 3,197 prior catalogue entries and the 128 prior migration hashes remain unchanged.

Every `verifyImport` report contains normalized `scope` (lowercase, sorted,
deduplicated UUIDs, or `orgIds:null` for all) and `sourceOrganizationCensus`.
The census streams every source organization independently of the requested
subset, returns all-source and selected counts and length-framed SHA-256 UUID
digests, and rejects unknown requested organizations. A subset result may pass
for its declared subset while another organization is corrupt; it remains
explicitly a subset result.

The final identity/copy runners accept only `--all-organizations`. They call
`requireAllSourceScope` before report/secret reads or connection, then check
`cutoverScopeFinding` on the returned result. That requires identity-import
evidence, all-source scope, a matching nonempty all/selected census and the
production `main` schema profile. The copier runner additionally requires
`credentialCopy:verified`. Contract-only reports are labeled `contract-only`
and cannot pass this guard. Application smoke checks remain separate/pending.

The ordinary offline test suite compares every migration filename/hash against
the committed manifest, so a newly merged or changed migration fails CI until
its inventory update is reviewed. This check does not require PostgreSQL and
cannot silently skip with the integration tests. Baseline b79cb5f adds only the
43 catalogue objects from 0059 relay-node credentials and 0060 relay-launch
credentials; the earlier 1,777 required definitions remain identical. 0068
(users.signup_source) adds exactly 2 more: the nullable text column and the
validated `users_signup_source_known` CHECK; the 1,820 prior definitions are
unchanged.

0106 adds exactly 57 catalogue objects for `op_runtime_enrollments`,
`op_runtime_profile_grants` and their two guard functions: 2 tables, 27 columns,
13 constraints, 10 indexes, 3 triggers and 2 functions. The 2,652 prior object
definitions and all 105 prior migration hashes remain unchanged. This inventory
update records the additive migration; it does not seed authority records or
enable the optional OP service composition.

0107 adds 25 catalogue objects for the human inbox table, approval request
metadata, and read-only inbox consent on OAuth grants. The prior 2,709 definitions
and 106 migration hashes remain unchanged.

0108 adds 72 catalogue objects for named ChatGPT identities and Events delivery.
It adds four tables, 38 columns, 16 constraints and 14 indexes. The prior
2,734 definitions and all 107 migration hashes remain unchanged.

0109 adds the nullable `human_inbox_questions.expires_at` timestamp. The prior
2,806 definitions and all 108 migration hashes remain unchanged.

0110 adds 18 catalogue objects for `skip_voice_calls`: 1 table, 8 columns,
5 constraints and 4 indexes. The prior 2,807 definitions and all 109 migration
hashes remain unchanged.

0111 adds 13 catalogue objects for owner-input pin and sender-history evidence:
1 table, 4 columns, 3 constraints, 1 index, 2 triggers and 2 functions. The
prior 2,825 definitions and all 110 migration hashes remain unchanged. The
manifest was generated by the isolated synthetic PostgreSQL 15 harness.

0112 adds 8 catalogue objects for organization-bound password reset links and
confined (unproven) passwords: 3 columns, 3 constraints, 1 function and 1
trigger. The prior 2,838 definitions and all 111 migration hashes remain
unchanged.

0113 adds 33 catalogue objects for repository approval, scoped run tokens and
terminal revocation tombstones: 3 tables, 19 columns, 6 constraints and 5 indexes.
All 2,846 prior definitions and all 112 prior migration hashes remain unchanged.
The candidate inventory was generated in a disposable local PostgreSQL 15
cluster, never from a production or rehearsal target. This additive inventory
and its migration require review together; no authority records are seeded.


0118 adds exactly 6 catalogue objects for Desktop device-code proof: four
columns on `device_authorizations` and the binding/exchange CHECK constraints.
All 2,948 prior catalogue definitions and 115 prior migration hashes are
unchanged. The candidate inventory was generated by the PostgreSQL 15 synthetic
harness, never from a production or rehearsal target. The constraints fence
older writers; they are a contract-step migration under the owner workflow.

0119 adds exactly 20 catalogue objects for agent wake webhooks: the
`agent_wake_webhooks` table, its 14 columns, its primary key, `status` CHECK and
(workspace, organization) foreign key, and the primary key and
`agent_wake_webhooks_workspace` indexes. All 2,954 prior catalogue definitions and
116 prior migration hashes are unchanged. The candidate inventory was generated by
the PostgreSQL 15 synthetic harness, never from a production or rehearsal target.
It is expand only (a new table; no existing object changes).

0120 adds three columns and a case-insensitive partial unique index to
`workspace_directory_groups`. The index uses the group ID when an older group
has no display name, matching the name shown by the API. It also changes
`advance_workspace_directory()` to permit name updates without a directory
version bump while retaining identity
and retirement checks. The 2,974
prior catalogue entries and 117 prior migration hashes were compared to the
candidate generated in a fresh disposable PostgreSQL 15 cluster. No prior
object was removed; the named function is the sole changed definition.


0121 adds the native session retirement guard after main's 0120 directory group
names migration. The manifest was regenerated in a fresh synthetic PostgreSQL
15 cluster. All existing migration hashes are preserved; the renamed native
retirement migration retains its original checksum. Native proof adds eight
catalogue objects relative to main; desktop column positions reflect the
preceding 0117 columns. No earlier migration was changed.

0153 adds nullable `mcp_chat_event_subscriptions.last_error` and
`last_delivery_at`, plus `delivery_revision bigint NOT NULL DEFAULT 0` to fence
health changes during callback verification. The candidate was generated only
by the documented disposable PostgreSQL15 harness on T7. Its complete diff is
three added columns and the0153 migration hash; no existing schema object or
migration hash changed. The focused synthetic verifier passes against it.

0150 adds eleven catalogue entries for the event-position table, its sequence,
constraints/indexes, function and insert trigger. Its candidate came from the
isolated PostgreSQL15 harness on T7. No prior schema entry or migration hash
changed; the focused synthetic verifier passes against the updated manifest.

0154 adds eleven catalogue entries: the nullable delivery disposition column,
the retention-watermark table and its columns/constraints/index, plus the
retention function and delete trigger. The isolated PostgreSQL15 candidate
changes no prior entry or migration hash. Focused synthetic verification passes.

0152 adds eight catalogue entries for the per-grant pull-position table:
three columns, two foreign keys, the primary key/index and table. The candidate
was generated by the isolated PostgreSQL15 harness on T7; no prior entry or
migration hash changed. Focused synthetic verification passes.

The final0152 candidate additionally adds the defaulted boolean
`mcp_chat_events.history_only`, preventing manually restored history from
becoming a cursor-replay wake. Regeneration used the same isolated PostgreSQL15
harness. Relative to the preceding candidate, exactly one new column entry and
the unmerged0152 hash change; all earlier migration hashes/entries are unchanged.

0157 adds nullable `mcp_chat_event_deliveries.send_started_at`, one column
object. It records this delivery row's own dispatch, is never inherited by a
handover copy, and is not backfilled from ambiguous legacy attempt counts.

0159 adds nullable `mcp_chat_events.provider_relay_workspace_id`, one column
object. Provider ingestion sets it from the bound participant when the fact is
first stored; a repeat cannot rebind it. It is outside payload JSON, so old
serializers cannot expose it. Unknown legacy origins are not backfilled. The
isolated PostgreSQL15 candidate preserves every prior object and migration hash.

0156 adds first-known delivery failure age in `mcp_chat_event_failures`: six
catalogue objects (one table, two columns, two constraints and one index).
Its event foreign key cascades on journal retention or grant deletion. The
isolated PostgreSQL15 candidate changes no prior object or migration hash.
The separate table preserves migration ordering for the staged replay column.

The #607 integration keeps0158_shepherd_history_outbox unchanged, preserves
this PR's already reviewed0157 send-proof migration, and allocates0159 to
provider origin after checking main and all open PR file lists. The single
PostgreSQL15 regeneration adds exactly the two nullable columns above and
the0157/0159 ledger hashes relative to that base; every existing required
object, optional definition and migration hash is unchanged.

0162 adds only the nullable UUID column
`mcp_chat_event_subscriptions.renewal_id` to distinguish responses to identical
callback destinations across renewals. The disposable PostgreSQL 15 candidate
preserves all 3,946 prior catalogue entries and 156 migration hashes.

0163 adds only the `assistant_notices` table (when to email a person about a
waiting assistant question, and their off switch) with its keys and partial
index: 12 catalogue objects. The disposable PostgreSQL 15 candidate preserves
all 3,947 prior catalogue entries and 157 migration hashes.

0164 adds five nullable event observations (`wake_started_at`, `wake_read_at`,
`wake_reply_reserved_at`, `wake_reply_message_id`, `wake_stalled_at`) and the
nullable `shepherd_wake_claims.recovery_attempted_at` reservation and
`dispatch_cursor` checkpoint. The isolated
synthetic PostgreSQL 15 candidate adds exactly seven column objects and the new
migration hash; all 3,959 prior required objects, 158 prior migration hashes
and optional inventory remain unchanged. No outcomes are backfilled.

0165 adds the messaging scope settings (docs/messaging-scope.md): 53 catalogue
objects. They are the `workspace_messaging_policy`, `workspace_messaging_scopes`
and `workspace_messaging_guest_grants` tables (3 tables, 17 columns, 16
constraints, 6 indexes), the `bump_workspace_messaging_generations(uuid)`
function, and five trigger functions with their AFTER triggers on
`organization_team_assignments`, `organization_team_access_members`,
`organization_memberships`, `organization_teams` and `workspaces`
(`relaycast_workspace_id`). The migration is expand
only. The disposable PostgreSQL 15 candidate preserves all 3,966 prior catalogue
entries and 159 migration hashes.

0166 adds the messaging policy sync bookkeeping (docs/messaging-scope.md, "Sync
to the engine"): 53 catalogue objects. They are the
`workspace_messaging_policy_sync` table (21 columns; 9 constraints: primary key,
workspace foreign key and seven checks) and the `messaging_policy_retirements`
table (10 columns; 5 constraints: primary key and four checks), with their
primary key indexes. They also include two trigger functions with their AFTER
triggers, `messaging_policy_sync_deleted` on
`workspace_messaging_policy_sync` and `messaging_policy_sync_rebound` on
`workspaces` (`relaycast_workspace_id`). No index is built on an existing
table. The migration is expand only. The disposable PostgreSQL 15 candidate
preserves all 4,019 prior catalogue entries and 160 migration hashes.

0167 adds the owner-only repository writer and effect tables
(`shepherd_writers` and `shepherd_effects`). The disposable PostgreSQL 15
candidate adds 37 catalogue entries across two tables, 17 columns, 14
constraints and four indexes. It preserves all 4,072 prior catalogue entries
and 161 migration hashes. Both tables start empty and receive no runtime
grants. See [the handoff rehearsal](../../docs/shepherd-effect-fence.md).

0168 adds the workload authorization grant tables `relay_workloads` and
`relay_workload_access` to the runtime table inventory. The disposable
PostgreSQL 15 candidate adds 32 catalogue entries across two tables, 17
columns, six constraints and seven indexes. It preserves all 4,109 prior
catalogue entries and 162 migration hashes. Neither table stores raw tokens.

0169 adds three nullable columns to `relay_spawns` for the node enrollment
present at reservation. The disposable PostgreSQL 15 candidate adds three
columns and preserves all 4,141 prior catalogue entries and 163 migration
hashes. No old rows are backfilled or made eligible for a grant.

0174 adds approval request subscribers and decision notices (cloud#7111's
twin): a defaulted `notify_agents` jsonb column and two partial indexes on
`delegation_approval_requests`, and the `delegation_approval_decision_notices`
table. The disposable PostgreSQL 15 candidate adds 13 catalogue entries (one
table, six columns, three constraints and three indexes). It preserves all
4,144 prior catalogue entries and 164 migration hashes. The migration is
additive; the new table starts empty.

0175 adds shepherd_reply_watch for read diagnostics. The disposable
PostgreSQL 15 harness adds nine objects (one table, four columns, two
constraints and two indexes). All 4,157 previous objects and 165 migration
hashes are unchanged.

0176 adds person-selected Claude Chat delivery routes and durable dispatch
receipts. The disposable PostgreSQL 15 harness adds 60 catalogue objects:
two tables, 27 columns, 18 constraints, seven indexes, five invalidation
triggers and one function. All 4,166 prior definitions and 166 migration
hashes are unchanged. The new tables start empty and grant no sender authority.

0172 adds human_inbox_dedupe_replays for caller-scoped replay after a dedupe
hit. Regenerated on the disposable PostgreSQL 15 harness after 0174-0176, it
adds 16 catalogue objects (one table, eight columns, six constraints and one
index). All 4,251 prior definitions and 167 migration hashes are unchanged.
The migration is additive; the new table starts empty.

0177 adds Relay task loop closure (docs/relay-tasks.md, "Loop closure"): the
`relay_task_loop_state`, `relay_task_loop_actions` and
`relay_task_outbox_cursors` tables. The disposable PostgreSQL 15 harness adds
47 catalogue objects (three tables, 28 columns, ten constraints and six
indexes). All 4,267 prior definitions and 168 migration hashes are unchanged.
The migration is additive; the new tables start empty and nothing is built on
an existing table.

0178 adds the `human_inbox_dedupe_replays_created` index on
`human_inbox_dedupe_replays (created_at)` for bounded replay retention (the
twin of Cloud's index). The disposable PostgreSQL 15 harness adds one index.
All 4,314 prior definitions and 169 migration hashes are unchanged. The
migration is additive and touches only the table 0172 created.

0179 adds the approval preference shadow tables (`approval_preference_cursors`,
`approval_preference_observations`, `approval_preference_shadow`). The disposable
PostgreSQL 15 harness adds 58 catalogue objects: three tables, 36 columns,
13 constraints and six indexes. All 4,315 prior definitions and 170 migration
hashes are unchanged. The only new migration hash is 0179. These derived tables
start empty, cascade with their source/tenant as applicable and grant no authority.

0183 adds `support_status_grants` (docs/support-status.md). The disposable
PostgreSQL 15 harness adds 23 catalogue objects: one table, 12 columns, seven
constraints and three indexes. Every prior definition and migration hash is
unchanged. The migration is additive; the new table starts empty and grants no
authority.

### Hosted identity restore journal (0188)

The `control-hosted-identity-restore` candidate was generated by the isolated
synthetic harness against a dedicated local PostgreSQL 15 container after
rebasing onto the landed 0186 grant-default migration. Slot 0187 is reserved
by the open channel-default PR. It adds exactly 24
catalog entries for `hosted_identity_restore_operations`: the table, 16 columns,
five constraints and two indexes. All 4,481 previous catalog entries and all
178 previous migration hashes are unchanged. The additive journal has no
backfill or existing-row mutation. The importer/verifier rehearsal and the
ordinary committed-manifest check must pass against this inventory.
