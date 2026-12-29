# Bounded migration sessions

Run `agent-relay-selfhost-migrate --bounded-timeouts` to opt in. Without the flag,
existing behavior is preserved; unknown or duplicate flags refuse startup.
The API has no corresponding flag. The chart's migration-only `migrations.args`
can carry it without shared environment changes. Do not change a credential URL, role defaults
or the API's PostgreSQL settings to enable it.

The migration runner configures the exact checked-out connection before
`BEGIN`, including before the advisory migration lock. It verifies all three
effective server values before running any migration:

| PostgreSQL setting | Maximum |
| --- | --- |
| `lock_timeout` | 1 second per lock acquisition |
| `statement_timeout` | 10 seconds per statement |
| `transaction_timeout` | 30 seconds per transaction |

A stricter nonzero existing value is retained. A missing setting, unsupported
server, failed configuration or readback mismatch refuses the transaction.
`transaction_timeout` requires PostgreSQL 17 or newer. Configured connections
are discarded after success or failure, so the settings cannot leak to a
later pool user. The runner invokes the migration batch once; it adds no retry.
Applied SQL files and their checksums are unchanged.

These are PostgreSQL execution controls, not a promise of instantaneous lock
release, a Kubernetes wall-clock deadline or a completion receipt. The Job's
deadline includes scheduling and image pull; Pod termination has its own grace
period. Preserve zero automatic Job retries for the staging acceptance window.

## Failure and reconciliation

Do not promote the API after a failed or ambiguous migration Job. Before a
separately approved retry, the authorized operator must confirm that the old
backend has gone and its locks are released, then reconcile the actual migration
ledger and checksums through the separately approved migration-credential path.
Never grant the API ledger access or expose migration credentials to it.

A lock or statement cancellation before commit rolls the batch back. A
transaction timeout terminates its session. A lost reply around `COMMIT` can
still leave completion ambiguous; a failed Job alone does not establish rollback.
Stop and reconcile rather than delete/recreate the Job or retry automatically.

The 0.5.92 baseline has 167 files. The 174-file upgrade expects exactly
`0172`, `0177`, `0178`, `0179`, `0180`, `0181` and `0182` pending,
with all 167 baseline checksums unchanged. Refresh this expectation, the target
preflight, backup/capacity receipts, replacement Job identity, trusted plan and
exact approval whenever source or deployment inputs change. Live use still
requires the executing operator's authorized reconciliation path.

## API startup

Before binding either listener or starting background work, Control checks
runtime readiness. The probe checks the public tables, columns, effective
runtime privileges and cleanup index required by this upgrade. It does not
read migration history or attest checksums. A missing object, unavailable
database, or failed tenancy check causes startup to exit with an error.
A new replica that starts before the migration transaction commits may
therefore restart. Never retry the migration Job based on API readiness.

For a single-replica `Recreate` deployment, expect an outage from old pod
termination through successful API startup. Allow for image pull, migration
time and Kubernetes restart backoff even after a successful commit. Before
the rollout, verify an operator can inspect the Job, reconcile the ledger
and invoke the separately approved recovery workflow without access to the
Control API. If startup remains blocked, use that independent path. Confirm
the committed state before any rollback or retry. Do not change the
deployment strategy or run overlapping workers to bypass the gate.

After startup, `/readyz` repeats the check. Removing schema or grants while
workers are running is unsupported. Fence the workers before rollback.
The runtime probe cannot determine whether an operator received a successful
Job result. Keep the independent ledger and Job verification gate.

## Disposable test database

The PostgreSQL 17 regression suite requires its own
`MIGRATION_TIMEOUT_TEST_DATABASE_URL`; it ignores generic `TEST_DATABASE_URL`.
It refuses a nonempty public schema before creating any role or applying SQL.
Use only a fresh disposable database. CI creates a separate PostgreSQL 17
container for this step and sets `REQUIRE_MIGRATION_PG17=true`, which refuses
to silently skip a missing target or unsupported server.
