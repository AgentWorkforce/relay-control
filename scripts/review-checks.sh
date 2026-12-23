#!/usr/bin/env bash
# Passed verbatim by the trusted verifier to an isolated, disposable container.
set -euo pipefail
lane=$1
jobs=$2
[[ $(id -u) = 1000 && $PWD = /work && $jobs =~ ^[1-8]$ ]]
# The trusted host maps the committed engine to a fixed expression before
# either lane starts. Check the operator-selected image before extraction.
runtime=$(node --version)
[[ $runtime =~ ${REVIEW_NODE_PATTERN:?} ]] || exit 1
unset REVIEW_NODE_PATTERN
mkdir /work/home /work/source /work/npm
cp -R /opt/review-npm/_cacache /work/npm/
cd /work/source
tar -xf - --no-same-owner
if [[ $lane = cloud ]]; then
  npm ci --offline --no-audit --no-fund
  npm run build:core
  ./node_modules/.bin/vitest run --maxWorkers=1 --no-file-parallelism \
    packages/web/lib/human-inbox/{contract,http,delivery,task-ledger}.pglite.test.ts
  exit 0
fi
[[ $lane = control && $(postgres --version) = 'postgres (PostgreSQL) 15.'* ]]
npm ci --offline --ignore-scripts --no-audit --no-fund
# Keep the Control commands independent of candidate package scripts.
./node_modules/.bin/tsc -p tsconfig.json --noEmit
python3 -m unittest discover -s agent/test -v
node --test --test-concurrency=1 test/response-policy-synthetic.test.mjs
node --test --test-concurrency=1 test/core-observation-enrollment.test.mjs
node --import tsx --test --test-concurrency=1 test/owner-inbox-{contract,http,delivery,task-ledger}.test.ts
node --import tsx --test --test-concurrency="$jobs" test/*.test.ts

# Never take an external server URL. The disposable cluster exists solely in
# this container's network and mount namespaces, separate from the verifier.
export CLOUD_VERIFY_PG_BIN=/usr/lib/postgresql/15/bin
node --import tsx scripts/cloud-import-verify/dry-run.ts
export PGDATA=/work/postgres
initdb --username=postgres --auth=trust --no-locale --encoding=UTF8
pg_ctl -l /work/postgres.log -o '-h 127.0.0.1 -k /tmp -c max_locks_per_transaction=256' -w start
trap 'pg_ctl -m immediate -w stop' EXIT
POSTGRES_ADMIN_URL=postgres://postgres@127.0.0.1:5432/postgres bash scripts/test-postgres-suites.sh
