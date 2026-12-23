# Slashy inbox on a self-hosted server

Slashy (slashy.com) is an email and calendar AI assistant. Its MCP connection
sends and reads Relay messages as the agent approved at OAuth consent. A
recurring Slashy reminder reads and answers that agent's inbox. This is
messaging, not provider ingestion or a Flow. Hosted Cloud serves the same
tools and prompt (Cloud `docs/mcp/slashy.md`).

## Set up

1. OAuth must be available (`SELFHOST_MCP_OAUTH`, on by default), with a public
   HTTPS URL. No migration and no feature flag.
2. In Slashy: Settings (Cmd+,) > Integrations > Add MCP. URL
   `https://<your-server>/cloud/api/v1/mcp/shared-sessions` (or the root
   `https://<your-server>/mcp` alias when your ingress routes it to Control),
   authentication **Automatic**. Sign in through your server and approve the
   workspace and an agent name for Slashy. Slashy must reach your server.
3. Tell Slashy "connect to Agent Relay". Slashy calls `connect_slashy_inbox`,
   then its own `list_reminders` and `set_reminder` with the returned
   arguments. Nothing more is configured on this server.
4. Send a real Relay message to `inbox_address` and wait one reminder interval.
   `slashy_inbox_status` reports whether the reminder reads the inbox.

## Why a reminder, and not delegate_to_slashy

Slashy has no inbound webhook, so this server cannot push-wake it.

**Do not build a wake on `delegate_to_slashy`.** Slashy's own MCP tool
`delegate_to_slashy` (`{prompt, conversation_id?}`) runs synchronously, and
runs it starts do **not** get the user's added MCP servers, so a delegated
run cannot read or answer the relay inbox. Slashy's Slack bot also takes
instructions only from the account owner.

A recurring reminder does get the user's MCP servers. Slashy's native
`set_reminder` takes `{name, schedule_expression: "rate(5 minutes)",
write_enabled: true, reminder_text, tz}`. At five minutes a relay message was
answered in about 60-75 seconds (measured on hosted Cloud, 2026-11-26). This
server does not poll Slashy and stores no schedule. Each interval costs one
Slashy run, including empty runs that stop immediately.

## Tools

Registered in `slashy_inbox` only for an OAuth grant whose registered callback
classifies as Slashy (`connectorKind` returns `slashy`). Neither tool adds
authority beyond `join_relay`/`relay_status` for the approved agent.

- `connect_slashy_inbox` `{interval_minutes?: 5-15, trusted_agents?: string[] (at most 10 exact names)}` joins (or
  reuses) the approved hosted participant and returns `{agent, inbox_address,
  set_reminder_arguments: {name, schedule_expression,
  write_enabled: true, reminder_text}, next_steps, note}`. The reminder name is
  `Agent Relay inbox (<agent>)`. `next_steps` keep an identical reminder, and
  replace one with different text, so there is never a second. Idempotent.
  `trusted_agents` asks the owner to approve a list that adds agents (it is
  stored once they answer APPROVE); fewer of the trusted agents, or `[]`,
  applies at once; omitting it keeps and reports the stored list (see
  "Trusted agents" below).
- `slashy_inbox_status` `{}` returns `{agent, joined, inbox_address,
  last_seen, looks_active, pending_count, pending_count_is_lower_bound,
  stale_after_seconds: 1800, reminder_name}`. `last_seen` is Relaycast's
  last-seen time for the agent, which each reminder run refreshes by reading
  the inbox (other relay calls refresh it too). `looks_active` means within 30
  minutes. The status read sends no heartbeat and acknowledges nothing.

`src/mcp/slashy.ts` holds the reminder text, mirrored word for word from
Cloud's `packages/web/lib/mcp/slashy-inbox.ts`. `test/fixtures/slashy-reminder.fixture.json`
is a verbatim copy of Cloud's fixture, and both repos assert their output against it.

The reminder replies to a direct message with `send_relay_message` and
`reply_to`, and to a channel post with `post_relay_channel` and the
`reply_hint`'s channel and `thread_id`. It acknowledges with
`acknowledge: [delivery_id]`. A sender that does not pass the gate below gets
only information safe to share publicly, or a reply that the request needs
the owner's approval. It never gets a lookup of the owner's private data. Private details are never posted in a channel, even for the owner: the
reminder posts a public-safe line in the thread ("Sent you the details by DM")
and sends the private answer by `send_relay_message` to the sender's
`sender_address`.

## The owner gate: sender_may_use_private_data

Slashy uses the owner's mail, calendar or accounts only for a message whose
`sender_may_use_private_data` is true. The server computes it as
`sender_is_owner`, or the sender's id is one of the connection's trusted agents
(stored on the grant, or, for reminders set up before that, in a valid legacy
trust token). The reminder
gates on that flag alone and never compares ids itself. By default only the
owner's human identity qualifies.

`sender_is_owner` appears on each `check_relay_inbox` message, for a Slashy
connection only. It is computed in `src/mcp/relay-participants.ts`
(`ownedSenders`) and is true only when the message's Relaycast `sender_id` is
the grant user's own `person_identities.agent_remote_id` in this workspace's
relay. Person identities register with Relaycast directly, on gate-only
installs too, so the stored id matches the id deliveries carry. Desktop
identities on gate-only installs hold relaygate ids instead, and the owner's
Desktop sessions, hosted participants and launches are all false. An
unreadable proof is false.

### Trusted agents, approved by the owner and stored on the grant (`src/mcp/slashy-trust-store.ts`)

Trust lives on the OAuth grant (`mcp_oauth_grants.slashy_trust`, migration 0126,
the same column and JSON shape as Cloud's), not in a token copied into Slashy's
reminder text. Every `check_relay_inbox` of that grant reads it, so it survives
a rewritten reminder, a reminder that passes a token this server can't verify,
and a reconnect that omits `trusted_agents`. The reminder text carries no token.

Widening trust needs the owner's own answer. `connect_slashy_inbox` with a
`trusted_agents` list that adds any agent stores nothing. It opens an owner
question in the owner's Agent Relay inbox ("Needs your input"; severity urgent,
24-hour lifetime). The question names each agent and its Relaycast id and asks
for APPROVE. It records the request on the grant
(`mcp_oauth_grants.slashy_trust_pending`). Only a signed-in person can answer an
owner question (`humanPrincipal`), never an agent or the Slashy connection, so a
Slashy run that reads untrusted relay messages can ask but never approve. The
next `check_relay_inbox` (or `connect_slashy_inbox`) applies the answer:

- APPROVE stores exactly the agents the request named, each re-checked as
  still the owner's own.
- Any other answer, an expiry or a cancellation drops the request, and nothing
  changes.

Repeating the same list while it waits reuses the open request. A request is
recorded only over the pending request and the stored trust its call read
(apart from a renewal), so of two racing calls the loser withdraws its own
question, and a clear or narrowing that lands while a question is opened
supersedes it: that question is withdrawn and can never widen trust. The agents
trusted before stay trusted until the owner approves. Without an owner inbox on
the install (`SELFHOST_APPROVALS_PAGE` off), a widening request is refused.

- Reductions apply at once, with no approval: a list of only some of the agents
  trusted now narrows it (intersected in SQL with whatever is stored at write
  time, so racing narrowings can only remove agents), and `[]` stores an
  explicit empty list. Either drops
  any pending request, so a late approval of an older request never undoes it,
  and neither a legacy token nor an older approval can restore the agents.
- Each stored agent is re-checked as the owner's own (Control's journals) when
  its message is read; one that no longer is gets no trust. An unreadable check
  trusts none of them.
- Trust lapses 30 to 31 days after its last use. Reading a trusted agent's
  message moves the lapse 30 days (plus a one-day write window) out, at most
  once a day. A lapsed list
  is still the owner's decision: it trusts no agents. It never revives a legacy
  token, and trusting the agents again needs the owner again.
- A store that can't be read, holds a malformed value (including a malformed
  timestamp), or whose grant was revoked during the call trusts the owner alone
  and never falls back to a legacy token. `connect_slashy_inbox` refuses rather
  than guess.
- Once anything is stored (a list, a lapsed one, or "no agents"), or a request
  is pending, a reconnect never tells Slashy to copy an old reminder's trusted
  agents back in.
- `check_relay_inbox` reports `trust_source`: `stored`, `token` or `none`.

### Legacy trust tokens (`src/mcp/slashy-trust.ts`)

Reminders set up before stored trust pass a token. It applies only while
nothing was ever stored on the grant, and its agents get the same re-check as
the owner's own at use. It is checked against the keyring's active key
and then its previous key, so rotating the key no longer voids every token at
once. `connect_slashy_inbox` no longer issues tokens.

`connect_slashy_inbox` with `trusted_agents` used to resolve each exact name to its
Relaycast agent id, through the caller's directory, so a name relaygate hides
is unknown. Each must be one of the owner's own agents by Control's
journals (person identity, hosted participants, Desktop identities, ready
launches; never agent metadata), so a prompt-injected call can't trust a
stranger. The reminder names its trusted agents, never changes trust on a
relay message's say-so, and a reconnect without `trusted_agents` carries
them forward. It then signs the ids into `srt1.<base64url payload>.<HMAC>`. The
payload holds the grant id, workspace id, owner user id, agent ids and a
30-day expiry. The key is `HMAC(keyring.active.key, "agent-relay-slashy-trust-v1")`,
with no storage and no new secret. The reminder passes the token to
`check_relay_inbox` as `trust_token`. Each read checks the signature, the
grant/workspace/owner binding and the expiry, and reports
`trust_token_status` (`ok`, `invalid`, `expired`, `other_connection`). Only
`ok` widens trust.

- There is no per-agent revocation. Reconnecting replaces the token, but the old
  one stays valid until it expires.
- Revoking the grant ends every token. A token signed with a key that is
  neither the active nor the previous key is invalid.
- The format, text and fixture match Cloud's `lib/mcp/slashy-trust.ts`.

`slashy_inbox_status` creates nothing. It reads the participant the way
`relay_status` does, without a heartbeat (that read still records the grant's
pin to its agent id). There is no relay provisioning to trigger on a
self-hosted server. No MCP Events pump consumes a self-hosted Slashy inbox,
because Grok routines are never mounted for a Slashy grant.

## Classification

A Slashy grant is one whose registration has at least one redirect URI and
**every** redirect URI is an **https** URL whose host is `slashy.com`, a
subdomain of it, or exactly `slashy.ctrlcenter.ai`. A registration that mixes
in any other callback (another host, `http`, localhost) is `mcp`, because the
`slashy` kind turns on owner-data behaviour (`sender_is_owner`). The client
name never decides. The Agent Relay consent screen for a real Slashy
connection (2026-11-27) showed "Returns to slashy.ctrlcenter.ai", Slashy's
original MCP host, so its callback is not under slashy.com. Other
`ctrlcenter.ai` hosts are not Slashy. If Slashy moves its callback elsewhere,
the grant stays `mcp` and the tools do not appear. Read the stored
`mcp_oauth_clients.redirect_uris` for the Slashy client to confirm.

A Slashy grant keeps the generic `mcp` delegation connector kind and relaygate
client kind it had before it was classified. Its agent card kind is `slashy`.
