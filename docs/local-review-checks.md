# Local checks for a Control review branch

Run the verifier from a trusted Control checkout on a dedicated Linux worker.
It reads local Git objects and writes a private evidence file and two bounded
logs. It does not fetch a branch, dispatch CI, create a GitHub check, merge,
publish or deploy. Existing PR checks and approval rules remain in force.

## Worker preparation

Provision this outside the check. Use a local Docker daemon on
`/var/run/docker.sock` on an isolated non-production worker with no deployment
credentials. Keep the repository, trusted verifier, runner image IDs and
evidence paths under the operator’s control. The source being tested cannot
choose them. Do not run a verifier supplied by the review branch.

Provide Python 3.11+, Git and local Control and Cloud checkouts. Include the
exact base and review commit, the canonical commit in
`contracts/owner-inbox/v1/source.json` and the Cloud commit pinned in
`.github/workflows/owner-inbox-parity.yml`. A shallow clone may omit a pin.
Provision missing objects separately using approved read-only access. The
verifier checks the two contract files, both normalized TypeScript adapters
and the canonical suite digest. Route changes to the CI contract, verifier
or trusted pins through separate review before using changed checks.

Use two preloaded, independently reviewed Linux/amd64 images by local image
ID. Cloud runs Node 22. Match the Control image to the exact candidate
`engines.node` in both package.json and the lockfile root. For `>=22`
use Node 22. For `>=24.5.0` use a stable Node 24 release at least 24.5.0.
Other declarations, mismatches and unsupported runner versions fail closed.
The verifier never downloads or switches images. A change to a CI workflow
still requires independent review before using that workflow as a baseline.

Each image needs npm, Bash 5, tar, Python 3, Git, UID/GID
1000 and an offline dependency cache in `/opt/review-npm/_cacache`. The
Control image also needs PostgreSQL 15 server and client in
`/usr/lib/postgresql/15/bin`. Prepare each cache independently using
`npm ci --ignore-scripts --no-audit --no-fund --cache <private-empty-directory>`
in a vetted copy of that repository on a matching dependency builder.
Only export the reviewed cache for that lockfile. Never copy a personal
npm cache, source checkout, npm credentials, Docker socket or secrets into
a runner. Keep Cloud packages out of the Control image. Rebuild only when
dependencies or tools change. Pin the approved IDs in worker configuration.
The check never pulls an image. Missing packages fail offline.

## Run

Resolve full immutable SHA values in the authorized repository. Use a new,
private path for every attempt. Run `python3 -I -B test/review_verifier_test.py`
on the trusted verifier before rollout.

```sh
python3 -I -B scripts/verify-review.py \
  --base "$MAIN_SHA" --head "$REVIEW_SHA" --cloud ../cloud \
  --control-image "$CONTROL_IMAGE_ID" --cloud-image "$CLOUD_IMAGE_ID" \
  --jobs 4 --timeout 3600 --evidence "$PRIVATE_DIR/attempt.json"
```

The candidate must descend from the supplied base. Each snapshot is checked
against the Git tree, including file contents and executable bits, before
its archive goes to a fresh container. Each container runs as an unprivileged
user with no network beyond its private loopback, no persistent writes, no
host mounts and no shared database. Cloud contract tests and Control run
sequentially in separate containers. Control runs typecheck, agent tests,
the response-policy and Core enrollment suites, the owner-inbox suites, all Node tests, the
Cloud import verifier and the real PostgreSQL suites. The verifier and
PostgreSQL suites use separate disposable clusters. The Node test budget
is 1–8 concurrent test processes. The container wall-clock budget is shared.
A timeout, interrupted process, failed test, incomplete export or unavailable
dependency fails the check. Each log retains at most 8 MiB. Treat output
as untrusted and keep it private. Check for abandoned containers after a
host crash before retrying.

## Handoff to an authorized worker

The result is unsigned local evidence. Keep the verified runner and evidence
under trusted custody. Bind review, approval and result to the exact
repository, base SHA, head SHA and tree, verifier digests, image IDs and
review round. Refuse if either local check is absent, incomplete or failed.
Re-read the remote refs, owner holds, independent reviews, repository policy
and all required statuses just before landing. Any changed input needs fresh
verification. If squashing or rebasing, prepare and verify the actual candidate
before updating main. Restrict writes to the authorized worker, use a
non-force compare-and-swap against the reviewed base and require a separate
decision for any repository protection change. If branch protection requires
a GitHub check, preserve it. This CLI cannot satisfy that check or authorize
a bypass. Verify main’s resulting commit and record the receipt before
retiring the review ref.

## Fast native API smoke test for trusted code

For an independently reviewed commit that includes both synthetic suites,
use a trusted Control checkout and its already installed dependencies. The
host needs Python 3.11+, the matching Control Node version above on
`PATH`, PostgreSQL 15 binaries, tar and Git. Run
as an unprivileged local user. No server needs to be running.

```sh
python3 -I -B scripts/review-native.py \
  --trusted-head "$REVIEWED_COMMIT_SHA" \
  --dependencies "$TRUSTED_CONTROL_CHECKOUT" \
  --pg-bin /opt/homebrew/opt/postgresql@15/bin
```

Treat the source, tools and dependency installation as trusted. This path
executes code directly as the current user with access to local files and
network. The runner compares the checkout lock and installed package versions.
Missing optional packages are allowed. These checks cannot verify package
contents or detect extra packages.
Keep untrusted proposals on isolated workers. Never treat smoke output as
full parity, CI evidence for a required check, or permission to land.

The runner verifies a fresh Git archive, uses the existing dependency
directory and runs both the synthetic response-policy and Core enrollment
suites. It starts a disposable PostgreSQL cluster with TCP disabled and
local trust confined to a new private directory. The real Control HTTP
handler listens on a private Unix socket. The fixture applies migrations,
checks health and readiness, creates a synthetic organization and workspace,
then verifies a pending device request, approval, token issuance and replay
refusal. All generated credentials remain in that process and its disposable
database. An error, timeout or interrupt stops the server and cleans up the
directory. A successful exit prints a single unsigned JSON summary. No
GitHub action, Docker daemon, staging resource or package download is used.
