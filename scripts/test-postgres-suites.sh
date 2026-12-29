#!/usr/bin/env bash
# Runs every real-PostgreSQL suite (each test file that reads TEST_DATABASE_URL),
# each against its own freshly created database. Several suites migrate into the
# public schema and require it to start empty (tenancy-postgres,
# cloud-import-copier-postgres), so they cannot share one database. New suites
# are picked up automatically: read TEST_DATABASE_URL and skip without it.
#
#   POSTGRES_ADMIN_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres npm run test:postgres
#
# POSTGRES_ADMIN_URL must name a server where this role may CREATE and DROP
# databases; never point it at a shared or production server.
set -euo pipefail
: "${POSTGRES_ADMIN_URL:?POSTGRES_ADMIN_URL must name a throwaway PostgreSQL server (it creates and drops databases)}"
base="${POSTGRES_ADMIN_URL%/*}"
mapfile -t files < <(grep -l 'process.env.TEST_DATABASE_URL' test/*.test.ts)
if [ "${#files[@]}" -eq 0 ]; then echo "No PostgreSQL suites found." >&2; exit 1; fi
status=0
for file in "${files[@]}"; do
  db="suite_$(basename "$file" .test.ts | tr -c 'a-z0-9\n' '_')"
  psql "$POSTGRES_ADMIN_URL" -q -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db"
  echo "::group::$file"
  # Mixed suites also run PGlite. Match the Node shards' baseline Wasm
  # compiler after V8 crashed during teardown in runs 52460423604 and 52462614925.
  if ! TEST_DATABASE_URL="$base/$db" node --liftoff-only --import tsx --test --test-concurrency=1 "$file"; then
    status=1
    echo "::error file=$file::PostgreSQL suite failed"
  fi
  echo "::endgroup::"
  psql "$POSTGRES_ADMIN_URL" -q -c "DROP DATABASE IF EXISTS $db" || true
done
exit "$status"
