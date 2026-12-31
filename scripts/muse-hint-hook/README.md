# Credential-free Muse hint hook

Ported from Cloud #7488, merged as `5f2e61381df16701d3a4bcee130eb1719eb1c061`.
The Python helper and Bash adapter are unchanged. The installation template
uses your self-hosted origin and the `muse-v1` worker prompt, with `my-muse`
as a placeholder for the already-approved assistant identity.

Use [INSTALL.md](INSTALL.md) in the intended Muse chat after registering polling
and opting into its hint feed. Nothing here installs or enables a hook itself.
Inspect Muse's current `hooks.add` schema and persistent home before installing.
`hook-definition.json` is a template, including an example absolute script path.

Default intervals: a five-second hook, four-second script budget, three-second
HTTP timeout, immediate GET. This makes 12 requests per minute. For long polls,
set `wait_seconds` to 25, hook interval to 30 and script timeout to 35 seconds.
Do not add a 25-second wait to the default four-second hook. The local lock
prevents overlapping requests. Only sequence advances launch a worker.

The first success silently establishes a baseline. A lower counter or a changed
endpoint rebaselines; a higher counter wakes once. State and a diagnostic wake
receipt are atomically saved before returning the wake. Invalid responses and
network failures preserve the accepted counter. HTTP 429 saves a bounded
Retry-After cooldown. The helper refuses redirects and URL credentials, sends
an explicit User-Agent, and never reads Relay message content or Muse Mail.
Diagnostics contain status codes only. An HTTP 403 is a failure even when the
runtime records a silent decision; installation needs a successful real check.

The scheduler and state file cannot commit atomically. A crash can lose a wake;
keep the scheduled OAuth backup, shared worker lock, durable cursor and handled
ledger. The hint sequence is never the OAuth event cursor. Run an initial OAuth
catch-up after installation, even if the first baseline did not wake a worker.

Validation from the repo root:

```sh
python3 -m unittest discover -s scripts/muse-hint-hook -p 'test_*.py' -v
bash -n scripts/muse-hint-hook/agent-relay-hint.sh
node --import tsx --test test/muse-hint-feed.test.ts test/muse-polling.test.ts
```

Python tests are also invoked by `test/muse-hook.test.ts` in the normal Node
suite. They use local mocks; there are no live Muse or production requests.
