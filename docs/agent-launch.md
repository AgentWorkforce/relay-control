# Agent launches over MCP

With `launch` in `SELFHOST_FEATURES`, the shared-sessions MCP endpoint
(`/api/v1/mcp/shared-sessions`, also under `/cloud`) can start Codex, Claude
or any other harness a machine advertises, on **existing, live machines** in
the current workspace. It does not provision machines. The tools and their
arguments match hosted Agent Relay Cloud, so prompts and clients work
unchanged. The feature is off by default; with it off the tools are not
registered and `describe_capabilities` reports `can_launch: false` with the
setting that enables it.

## Model and reasoning effort

Use `model_options_by_harness` in `list_relay_spawn_targets` to find the
available settings. Each listed CLI accepts `model` and its `reasoning_efforts`
list gives the recognized levels. The older `model_options_supported` flag
covers only Claude and Codex. Both `spawn_relay_agent` and `spawn_relay_task_agent`
accept either field independently. Omit a field to keep the harness default.

```json
{ "cli": "claude", "model": "fable", "reasoning_effort": "high" }
```

```json
{ "cli": "codex", "model": "gpt-6.3-astra", "reasoning_effort": "ultra" }
```

```json
{ "cli": "opencode", "model": "openai/gpt-5", "reasoning_effort": "high" }
```

Model IDs start with an ASCII letter or digit and have at most 128 characters.
Dots, underscores and hyphens are allowed. Except for Codex, IDs may also
contain colons, slashes and the at sign. Only Claude accepts the `[1m]` suffix.
On the [native Relay node](https://github.com/AgentWorkforce/relay/pull/2522),
OpenCode uses `provider/model` and treats effort as a variant. Grok, Muse
and Antigravity (`agy`) use launch flags. Devin needs a session that offers
the requested effort. The native node blocks managed Factory Droid launches
until it can isolate MCP startup. The service follows the target's declarations
so a node that resolves the isolation issue can offer Droid without a server change.

An empty effort list allows model-only overrides. Malformed or duplicate
declarations put the CLI in `invalid_model_options`. Overrides for that CLI
are refused even when the legacy flag is present. Check node registration
for duplicate capabilities or unknown effort values.

Unsupported target selections return `spawn_model_options_unsupported`.
Actual availability depends on the model and account.
Relay forwards the selector
without checking the provider catalog. Launch receipts and status show
`requested_model` and `requested_reasoning_effort` when set. Readiness
confirms the launch only. Check the provider for the actual settings.
Relay does not retry with a different model on a launch error.

For `spawn_relay_agent`, retry a lost response with the same key and
identical options. Use a fresh key only for a separate launch. During
rollback keep a compatible MCP endpoint serving retries until all override
requests are accounted for. An older endpoint cannot recover a lost
receipt by replaying a request with fields it does not recognize.

For `spawn_relay_task_agent`, the task supplies the key. A bound task
returns its existing launch state. Only the original launch authority gets
`spawn_model_options_conflict` for conflicting explicit overrides. Other
authorized callers always receive the same limited state for a valid retry,
regardless of whether the requested options match. No retry starts another agent. Create a
new task or use a separate direct launch to change settings.

## Who can launch

- A **current workspace owner or admin**. The role is read again on every MCP
  request, so a demotion takes effect on the next call. A member gets "Only
  current workspace owners and admins can manage agent launches."
- On a **person connection**: an Agent Relay CLI login (`cli:auth`), the
  dashboard session, or an Agent Relay Desktop provider credential. A
  managed Desktop chat, or a session linked with `join_relay desktop_address`,
  must still prove its Desktop identity or it launches nothing.
- An **OAuth MCP connection** may launch as the agent approved for its exact
  workspace grant, when the consenting person is currently an owner or admin.
  Grant revocation, credential expiry and demotion are checked on every call.
  Workspace API tokens and service tokens remain refused at admission.

Native launches are sent as the owner's **launcher** participant, a hosted relay
agent named `launcher-<hash of the user id>`. It is never a person, a Desktop
identity or another chat's participant, so relinking or leaving a chat does
not strand a launch. OAuth launches use the grant's immutable approved agent
instead; a different grant cannot inspect or release the old grant's launches.
`leave_relay` refuses to remove a participant that still
owns a launch that is not failed or released.

## Where a launch can go

Targets come from `GET /v1/nodes` on the install's Relaycast with **this
workspace's own Relaycast key**. A node enrolled in another workspace or
another installation is never listed and cannot be selected. Owners come from
`fleet_node_owners` rows for this workspace and its Relaycast workspace
(Agent Relay Desktop records them through `POST /api/v1/fleet/nodes/claim`
when its person signs in; on gate-only installs it claims by enrolled node
name, see
[relay-node-credential.md](relay-node-credential.md#claiming-the-node)).

| Node | Allowed |
|---|---|
| Yours (you claimed it) | yes |
| A teammate's claimed node | only when it advertises `metadata.configured.teammates: true` ("Allow teammates to spawn here" in Agent Relay Desktop) |
| An unclaimed desktop, or an unclaimed node that states no `node_kind` | no |
| An unclaimed broker (`node_kind: "broker"`) | yes |

`list_relay_spawn_targets` ranks allowed first, then yours, then desktop
before broker, then free capacity and measured load. With the memory policy
at `rank` or `enforce`, a target that would take the launch now (free slots
and memory) ranks above everything but permission; see [Free memory](#free-memory).

Each target also carries `usage`, per harness, when its relay node reports the
subscription usage of that harness's login (`metadata.live.usage`: `used_percent`,
`exhausted`, `limited_until`, `plan`, `observed_at` and up to six `windows`;
malformed readings are dropped). When you pass `harness` and that harness's
login is exhausted with no `limited_until` or one still ahead, the target has
`admissible: false`, is not offered as an alternative, and ranks after every
target that is not limited, permission still first. Another harness's usage
never counts, and launches are not refused for usage.

## Using the tools

1. `list_relay_spawn_targets`: choose an `allowed` `target_node` and one of its
   `harnesses`.
2. `spawn_relay_agent` with `name`, `cli`, `target_node` (a node id, or the
   name of exactly one live node; see [Target node input](#target-node-input)),
   `task` (at most
   8,192 UTF-8 bytes), optional `worker_cwd` (literal absolute path) and a
   stable `idempotency_key`. Optional `approval_profile` accepts `interactive`,
   `requester`, or `full_access`; omit it for the node default (on nodes that advertise `relay:spawn-approval-default:v1`: full access where the machine owner enabled it for the harness, otherwise `requester`, where approvable prompts go to the spawning agent for harnesses that send them over Relay, such as Codex and Claude, and other harnesses refuse what would ask). `accepted` means dispatch receipt, not readiness.
   Refusals (`spawn_target_not_allowed`, `spawn_target_offline`,
   `spawn_target_unavailable`, `spawn_harness_unavailable`,
   `spawn_capacity_exceeded`, `spawn_memory_low` (retryable; under the
   `enforce` memory policy only), and on gate-only installs `relaygate_denied`,
   `relaygate_classified` and `relaygate_unavailable`) carry up to three
   allowed `alternatives`. Only `relaygate_unavailable` of the relaygate
   codes is retryable; see [identity.md](identity.md), "Launch check".
   A launch made by a verified desktop-linked chat (a managed desktop call,
   or a session linked with `join_relay` `desktop_address`) also carries
   `requester_agent_id` and `requester_name`, the chat's own Relaycast
   identity, so the node treats that chat's DMs to the worker as native
   input alongside the launcher's; OAuth and unlinked sessions omit both.
3. `get_relay_spawn_status` until `ready` (with the agent's address),
   `failed` or `unknown`. If the launcher never polls, the worker's first
   owner-approval attest or redeem settles the launch to `ready` on the same
   evidence. See [owner-delegates.md](owner-delegates.md), "Bindings".
4. `release_relay_agent` stops exactly that worker by its immutable id.

## Target node input

`target_node` is free text: it is trimmed, then accepts 1 to 128 characters
with no control, format or line/paragraph separator characters (Unicode `Cc`,
`Cf`, `Zl`, `Zp`: bidi overrides, zero-width characters, U+2028/U+2029).

Relaycast keeps node names unique per workspace, and its spawn selector trims
the requested name and matches it exactly, case-sensitively, against stored
names of nodes in every state. This server always sends the stored name of the
node it resolved, so each node id seen in the page read reaches exactly one
machine.

- **Id first.** A value equal to a live node's id selects it; that launch never
  reads offline nodes. On a miss, nodes of every state are read: an offline
  node's id keeps its offline (or not-allowed) refusal and is never reread as
  another node's name. If that read is incomplete, a live name match is
  refused, since it might be an unseen node's id, and so is a value matching
  nothing (both still list the live ids and names):
  - the read failed, or answered anything but `{ nodes, next_cursor }`
    (including a bare array), logged as the counter-only
    `spawn_every_state_roster_failed`: `retryable: true`, try again or pass
    the node's id;
  - Relaycast reported another page (`next_cursor`): `retryable: false`, since
    the same roster gives the same answer; pass the node's id.
- **Past the live page.** A node that the every-state read shows as live but
  that is not on the live page (more than 100 live nodes) cannot be ranked or
  checked for capacity. By id or by name it is refused with
  `spawn_target_unavailable`, `retryable: true`: try again, or pass the id of
  a node from `list_relay_spawn_targets`.
- **Name fallback.** Otherwise the value is compared with node names of every
  state (Relaycast's selector matches stored names of every state), one entry
  per node id with the live page's view first, after trimming, NFC
  normalization, curly apostrophes (U+2018, U+2019, U+02BC) as a straight
  `'`, and lowercasing. It resolves only when exactly one node carries that
  key and the node is live (see the tiebreak below). Admission (permission,
  harness, capacity, memory) then runs on that node as it would for its id, and the receipt and
  journal record its id. A lone offline match keeps its offline (or
  not-allowed) refusal, so an offline node's own name never launches on a live
  look-alike; an offline node whose stored name is padded gets the
  padded-name refusal below instead.
- **Exact-name tiebreak.** When several nodes of any state share the key, the
  one whose stored name equals the trimmed value exactly (case-sensitive, byte
  for byte) is used if it is live: that is the node Relaycast's exact selector
  reaches. With a live `Studio` and an offline `studio`, `Studio` launches on
  the live node, while `studio` and `STUDIO` stay refused. The trade-off: a
  caller who types one variant's exact spelling gets that machine without
  being told a look-alike exists, in exchange for not refusing a value that
  names exactly one node to Relaycast. An exact match that is offline is never
  swapped for a live variant. If the every-state read is incomplete, a live
  exact match gets the could-not-read refusal above (retryable by its cause),
  not the ambiguity refusal.
- **Ambiguous names.** Otherwise several nodes of any state on that key are
  refused with `spawn_target_unavailable`, `retryable: false`, listing their
  `id (name)` pairs; pass one of those ids. Case or apostrophe variants are distinct
  machines to Relaycast, so a launch by either id is fine and live ones remain
  alternatives.
- **Padded names.** A node whose stored name has surrounding whitespace
  (`" lab "`) can never be reached by its own name, because the selector trims
  it. It is refused by id or by name, live or offline, `retryable: false`,
  asking the owner to rename it, and is never offered as an alternative.
- **No match.** Refused with `spawn_target_unavailable`, `retryable: false`,
  listing live ids and names in the message and in `valid_targets` (at most
  20, with an "(and N more; call list_relay_spawn_targets)" suffix; ambiguous
  matches are capped the same way).
- **Echoed text.** Node, machine and owner names and the ranking reason in
  refusal messages, `node`, `owner`, `alternatives`, `valid_targets` and
  `list_relay_spawn_targets` results come
  from the roster or user profiles, so control, format and separator
  characters in them are shown as `\u{...}` escapes. `node` is for display
  only: pass ids back as `target_node`.
- **Replayed failures.** Reusing the key of a failed launch returns its
  receipt with `alternatives` as of now, from the live read only (no
  every-state read), excluding the receipt's node by id however `target_node`
  was spelled. If that read fails, the receipt is returned without them.
- **Idempotency.** An `idempotency_key` covers the trimmed `target_node` as
  given, so reusing a key after switching from a node's name to its id (or to
  another spelling of its name) is refused as a different launch.
- **Limits.** Each roster read is one page of Relaycast's `GET /v1/nodes`.
  The live read (`status=online&limit=100`) sees at most 100 live nodes. The
  every-state read uses the paginated `history=true` contract (`{ nodes,
  next_cursor }`) at Relaycast's maximum `limit` of 500
  (`NODE_LIST_HISTORY_MAX_LIMIT`); a `next_cursor` means more nodes exist and
  the read is incomplete, as above. Relaycast has served that contract since
  `@relaycast/engine` 8.9.0; any other answer, including the older bare
  array, is treated as a failed read.
  Matching is only as complete as the page read: an id or name beyond it is
  not seen.

## Who can see and stop a launch

`get_relay_spawn_status`, `release_relay_agent` and a replayed
`idempotency_key` reach only launches you started:

- **Native connections** (CLI login, dashboard session, Desktop provider
  credential): a launch belongs to the person, the workspace, its Relaycast
  workspace and the person's launcher. It stays reachable from a later MCP
  session of the same person in the same workspace, so a client that restarts
  (and gets a new `Mcp-Session-Id`) can still check and stop the agents it
  started. Launches journaled before this rule, when ownership included the
  MCP session, are reachable the same way; no migration is needed. A client
  must still initialize MCP and keep `Mcp-Session-Id` within a session before
  it starts agents. Another person, even an owner or admin of the same
  workspace, another workspace and an OAuth connection get "This launch was
  not started by you in the current workspace." (native) or "This launch is
  not owned by this connection in the current workspace." (OAuth).
- **OAuth connections**: a launch belongs to the exact grant and its approved
  agent, and remains accessible after MCP reconnects within that grant. A new
  consent grant cannot recover it, and a native connection of the same person
  cannot reach it.

An `idempotency_key` reused from a later native session returns the earlier
receipt instead of sending a second launch, for launches made after this rule.
The key of a launch made before it is not recognised from a new session:
recover such a launch by its `spawn_id`, and do not resend it under the old
key. Without an `idempotency_key` the default key is per session and request,
so a new session never replays an earlier launch.

Release workers before disconnecting an OAuth grant. Revocation ends tool access immediately;
cleanup retains the launcher credentials while its journal has active or
unconfirmed launches. An operator must drain those workers and reconcile their
journal rows before the deferred cleanup can finish; it never marks a live
worker released merely because the grant was revoked.

## When the person leaves

Removing someone from the organization, or making them a guest, ends the agents
they launched, on any machine:

- Their live launches are queued in the same transaction
  (`relay_spawn_retirements`, migration 0134), and their unused launch and
  hosted credentials are deleted. A credential of someone who is not a member,
  or is a guest, also introspects as `unknown`. A launch already past its role
  check is refused when it is journaled.
- Right after the commit, Control acts with the workspace key: it revokes the
  agent's Relaycast token, then releases the agent by its immutable id.
- If the next attempt, normally a minute later, does not confirm the release
  either, or it fails, Control removes the agent from Relaycast. Until then that machine
  could recover the agent's identity; afterwards nothing can. The process
  itself may keep running on a machine that ignores the release, without
  access.
- An unreachable Relaycast is retried with doubling waits up to an hour. Rejoining does not
  cancel it. A launch that was still starting is released once its agent
  appears, and given up after 24 hours if none does.
- Each pass also queues live launches whose person is not a member, so agents
  of people who left before this version end after the upgrade.
- Audit event `relay_launch.owner_left`, with the outcome: `released`,
  `absent` (already gone), `never_started`, or `workspace_mismatch` (the
  workspace now uses another Relaycast workspace, so nothing was done).

Only launches made through Control are covered. An agent that a launched agent
started itself, with its own Relaycast token, is not recorded here: check the
agent list after removing someone who could launch agents. A launch already
recorded as `failed` is not followed either, and until a launch's status has
been read once, its agent is recognised by the `fleet` entry in its Relaycast
metadata, so one that changed that entry is not found.

On a gate-only install relaygate ends the agent's own token as well
([identity.md](identity.md#membership-check)).

## Free memory

Each relay node reports its free and total memory with every heartbeat.
`SELFHOST_SPAWN_MEMORY_POLICY` decides what that does (spec:
[specs/spawn-placement-memory.md](specs/spawn-placement-memory.md); the policy
is the shared `@agent-relay/spawn-placement` package, so Cloud judges memory
the same way):

| Mode | Effect |
|---|---|
| `off` | Today's behavior; targets carry no memory fields |
| `observe` (default) | Each target carries `memory` (tier, free, floor, need, agents that fit) and `admissible`; launches that `enforce` would refuse are logged as `spawn_memory_policy_shadow` (counts, no names) |
| `rank` | Also: a target that would take the launch ranks first, then by memory tier; alternatives only offer such targets |
| `enforce` | Also: a launch to a node without the memory is refused with `spawn_memory_low`, a memory snapshot and up to three alternatives (`retry_after_seconds` when there are none) |

A launch fits when the node's free memory, less launches still starting,
covers the harness's budget (claude and opencode 1.5 GiB, codex and grok
1 GiB, others 1.5 GiB) on top of a floor it keeps free (desktops: the larger
of 2 GiB and 10% of total; brokers: 1 GiB or 5%). A node with no agent limit
(`max_agents` 0) is full at `(total − floor) / 1 GiB` agents. A sample older
than 45 s, or none, never refuses a launch. Pass `harness` to
`list_relay_spawn_targets` to have memory judged for the harness you will
launch. A node itself enforcing memory at launch is a relay-node follow-up.

## Journal and failure handling

Each launch is written to `relay_spawns` before it is sent, bound to the
workspace, user, MCP authority, Relaycast workspace and launcher. The
authority is the OAuth grant on an OAuth connection and one fixed value on a
native one (it held the auth mode and the MCP session before launches survived
a restart);
native lookups do not compare it (see
[Who can see and stop a launch](#who-can-see-and-stop-a-launch)).
Repeating the same idempotency key returns the same receipt and never sends a
second launch; a key reused for a different request is refused. A lost or
5xx response leaves the row `unknown` rather than guessing. Readiness requires
the native invocation's caller and node to match and the registered worker's
`metadata.fleet` to name that invocation and node. Rows stay for audit after
failure or release. No upstream error text, token or workspace key is
returned by any tool.

## Enabling

Add `launch` to `SELFHOST_FEATURES` (chart: `selectedFeatures`). The install's
Relaycast must serve the native node and action API (relaycast-self-host
12.7.0 or later does). Desktops enroll their spawn node against that Relaycast
when their person signs in to this site.

### Approval profiles

Explicit profiles require a node release containing
[relay#2226](https://github.com/AgentWorkforce/relay/pull/2226) and the capability
advertisement from [relay#2270](https://github.com/AgentWorkforce/relay/pull/2270). Update the selected
nodes before relying on this field. Explicit profiles require the selected node
to advertise `relay:spawn-approval-profile:v1`; otherwise admission refuses with
`spawn_approval_profile_unsupported` before journaling or dispatch. Omitted profiles send no new field, preserve
the existing node default and keep pre-profile idempotency hashes unchanged.
Explicit profile changes under an existing key are refused as a different launch.

`interactive` excludes the spawning requester; the owner and independently
authorized workspace leaders retain access. On nodes without
`relay:spawn-approval-default:v1`, `requester` also permits the authenticated
spawning agent to answer over Relay, subject to the node's
requester/native-input controls. `full_access` disables prompts only when the
machine owner enabled full access for that harness. The node enforces approval
authorization and competing answers; the control plane does not grant it.

On gate-only installs, an explicit `requester` launch also requires a verified
Desktop requester identity. Link it with `join_relay` and `desktop_address` first;
unlinked sessions are refused before reservation or dispatch. Existing receipts
remain recoverable and omitted profiles preserve the prior path.

The reservation audit and spawn/status receipts include `approval_profile`, or
`node_default` for omitted profiles and older rows. This records the requested
policy rather than proving what a node applied. With `node_default`, on a node
advertising `relay:spawn-approval-default:v1`, the reservation also records the
target's advertised `full_access` for the harness (capability
`metadata.configured.full_access`) when it reports one for that harness.
Only then do receipts before readiness add `node_default_profile` (`full_access`
or `requester`) and, when full access is off, `full_access_available: false` with a one-line `full_access_note` on
turning it on once in the node's spawn settings. Once the spawn is ready, the
node's own `approval_profile`, `approval_profile_source` and `prompts_to`
replace the advertisement (`applied_approval_profile`,
`applied_approval_profile_source`, `prompts_to`, and `node_default_profile`
derived from them, also when no `full_access` was advertised); the node's
free-text note is never kept. The reservation records `approval_default: true`
for such a target, and only then is a default described after readiness:
`node_default_profile` is the profile the node applied, with the full-access
note only for `requester`. A launch that failed or was released without becoming ready describes no default, since it was never confirmed ready. A ready spawn whose node reported no applied profile describes no default either, since what was advertised at reservation is not known to be what the node applied. Older nodes keep their earlier default, and no default is described
for them, before or after readiness. `list_relay_spawn_targets` shows the per-harness `full_access`.

On nodes that advertise `relay:spawn-approval-default:v1`, explicit `requester`
sends approvable prompts to the authenticated spawning agent, not to the machine owner, who may still answer and is sent them only if
the spawning agent cannot answer them. That holds for harnesses that send
prompts over Relay; on others, such as opencode, actions that would ask are
refused, and the ready result says which in `prompts_to`. A profile refusal from an older
or owner-restricted node is terminal for that receipt (`spawn_failed`,
`retryable: false`), with any allowed alternatives. Retain the original receipt
for investigation; only a new intentional launch uses a new key.

Hosted counterpart: [cloud#6421](https://github.com/AgentWorkforce/cloud/pull/6421).
