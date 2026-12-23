# Relay Control

The self-hosted control service manages who can sign in to Agent Relay and which workspaces and sessions they can access.

## Get started

Start with the [Agent Relay getting-started guide](https://agentrelay.com/docs/getting-started). See the [repository guide](docs/repository-guide.md) for self-hosted setup, service boundaries, configuration and operation.

Compare two release source commits with the [offline Control API changelog](docs/control-changelog.md).

### Operator commands

The image puts each operator command on `PATH`, to run with `kubectl exec` or as a Job with the API's environment:

- `agent-relay-selfhost-migrate`: apply database migrations.
- `agent-relay-selfhost-relaycast-rekey`: re-key stored Relaycast credentials ([guide](docs/repository-guide.md#re-keying-relaycast-credentials)).
- `agent-relay-selfhost-worker-enrollment`: mint, list and revoke Relayflows worker enrollment tokens without a workspace user's session ([guide](docs/repository-guide.md#worker-enrollment-tokens-from-the-command-line)), for example `kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment create --workspace <workspace> --name <worker> | kubectl create secret generic relayflows-enrollment --from-file=AGENT_RELAY_WORKER_ENROLLMENT_TOKEN=/dev/stdin`.
- `agent-relay-selfhost-flows`: start, inspect and cancel Relayflows runs without a workspace user's session ([guide](docs/repository-guide.md#relayflows-runs-from-the-command-line)), for example `kubectl exec -i deploy/relay-control -- agent-relay-selfhost-flows run --workspace <workspace> --file - --wait < hello.yaml` (`-i`, never `-t`).

### Desktop Skip chat and voice

The self-hosted API serves the workspace-scoped Skip chat, live-session and
terminal usage routes documented in `openapi.yaml`, including their Desktop
`/cloud/api/v1` aliases. Chat accepts a person's CLI bearer or a same-origin
dashboard session. Voice requires an interactive bearer. A provider failure
never falls back to a hosted Cloud account.

The server uses `SELFHOST_SKIP_CHAT_KEY` for Anthropic and
`SELFHOST_SKIP_VOICE_KEY` for OpenAI GPT-Live. Each is optional and supports
the corresponding `_FILE` setting. An absent key leaves that service
unavailable. `SELFHOST_SKIP_CHAT_MODEL` overrides the chat model.
Configuring a provider sends that feature's inputs to it, including any
workspace history read for the conversation. The person reviews proposed
messages in Desktop before sending.

Voice reserves a per-person slot before starting a paid call. Usage reports
are scoped to the creating person and workspace. Reports retain the largest
bounded duration. Retry `voice_close_unconfirmed` with the same session ID.
An ambiguous start reserves a slot for up to 30 minutes. The server
periodically retries overdue calls with known provider IDs. Usage is local
allowance accounting, with a 6,000-second monthly allowance and two active
calls per person.
