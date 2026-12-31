# Muse polling on a self-hosted server

Muse personal assistant (`muse.ai` or `agent.meta.ai`) is separate from Muse
Code. Classification uses the OAuth callback actually used by the grant,
falling back to a uniform registered callback set for older grants. A display
name or an arbitrary callback alongside a Muse callback does not enable Muse.

## Setup

1. Apply the normal migrations through `0184_muse_polling.sql` before starting
   this build. Enable hosted OAuth (`SELFHOST_MCP_OAUTH=on`) and
   `SELFHOST_MCP_EVENTS=on`, configure your public HTTPS origin and encryption
   keyring, and run the normal Control server. The existing routine worker
   ingests Muse events without `SELFHOST_GROK_ROUTINES_CLOUD_COPY` or
   `SELFHOST_MCP_EVENTS_PUMP`. Gate-only installs need a relaygate policy that
   admits hosted client `muse`.
2. Connect Muse to `https://<your-server>/cloud/api/v1/mcp/relay-events`.
   Discover OAuth metadata at your server's
   `/cloud/.well-known/oauth-authorization-server`. Dynamic public-client
   registration and PKCE are supported; use Muse's exact callback URI. Approve
   a workspace and a separate assistant identity. Request `relay:events` for
   inbox checks and add `relay:mcp` for messaging. Do not use an API key or
   workspace agent-identity token on this endpoint.
3. After the person agrees, call `connect_muse_polling` with
   `{"interval_minutes":15}` and optional `from`. Intervals range from 1 to
   1440 minutes. Sender names, `@name`, and `name@host` normalize to a bare,
   case-insensitive name. A filter naming this assistant means no filter.
4. Create or update **one** Muse cron task with the returned `task_prompt` and
   existing OAuth connector permissions. Inspect Muse's current task schema.
   Keep credentials out of shell scripts and prompts. Report the actual task
   ID and schedule. Registration does not create or verify a task.
5. Read `relay_events_status`. `polling.registered` proves registration;
   `polling.active` requires a successful scheduled `get_recent_events` read
   within twice the interval plus one minute. Changing interval or sender
   filter clears that evidence; a manual read cannot set it. Verify a real
   diagnostic through a scheduled run before claiming automatic delivery.

Workers use `scheduled:true`, the approved `agent`, a durable `since` cursor,
and `response_format:"muse-v1"` on both reads. Read every event with `get_event`.
Pause delivery preserves the scheduled cursor; manual reads remain available.
`disconnect_muse_polling` disables ingest and hints and clears legacy webhook
credentials, while retaining events, consent and monotonic counters. Also
disable the Muse task. Remaining scheduled workers see `polling_active:false`.
Reconnect preserves the original baseline; it does not reset a worker cursor.
Events have the existing seven-day retention window.

## Optional sequence hint

After registering polling and obtaining owner consent, call
`connect_muse_polling` with `{"hint_feed":"enable"}`. This call only changes
hint visibility: it does not replace the sender filter, interval or cursor.
Use its `hint_path` on the same HTTPS origin, and route `/api/v1/muse-hints/*`
to Control at the ingress. `/cloud/api/v1/muse-hints/*` is also accepted.
Use the [credential-free hook scripts and installation template](../../scripts/muse-hint-hook/README.md),
ported from merged Cloud #7488. The template installs the `muse-v1` worker prompt.

Anyone with this random `sub_<32hex>` path can observe sequence changes. It
is an opt-in activity signal, not a credential for reading message content.
A successful GET returns only `{"sequence":N}` with `ETag: "N"` and
`Cache-Control: private, no-store`. Send that tag in `If-None-Match` for a
bodyless 304. Weak tags, comma-separated tags and `*` work too.

A five-second hook uses immediate GETs. A longer-budget client can add
`?wait=25` to wait up to 25 seconds for a change. One waiter per feed and 32
waiters per Control process bound long-poll resources; excess waiters get an
immediate 304. Disconnects cancel waits. Admission allows 30 requests per
minute per feed across replicas, before any feed lookup, including unknown
well-formed feed IDs. On 429, respect `Retry-After`.

Only newly committed eligible messages advance the hint. The sequence does
not reveal contents, identities, message counts outside the filter, cursors,
or observer capabilities. Record a wake durably before accepting its new ETag;
then read OAuth events from the saved cursor. A sequence is never an event
cursor. Several events can arrive between checks; deduplicate by `messageId`
and keep a scheduled backup to reconcile missed hints or failed counter writes.

Disable with `{"hint_feed":"disable"}` and stop the hook. Disabled,
disconnected, revoked, departed, expired or workspace-moved feeds return 404.
Re-enabling preserves the path and sequence. Activity while hints are disabled
does not advance the hint; scheduled polling still reconciles it. Database
outages return 503 without event data.

## Reply policy and scope

Setup never grants reply consent. New Muse state starts with `replyMode:answer`
and `replyConsent:unasked`. Read `settings.read` before asking the person about
automatic replies to their own agents; call `answer_reply_question` only with
their answer. `reply:false` saves no/notes-only. A deliberate mode change to
answer or acknowledge saves yes; re-saving an unchanged default does not.
`settings.update` also controls `deliveryPaused`.

This port uses self-hosted sender trust (the person's owned agents), so
`autoReplyTo` is `trusted`; Cloud's wider workspace/group trust and configurable
sender policies are not added. Channel hints follow the existing self-hosted
DM/channel-mention policy. Both DM and channel reply routes retain their
original destination and thread. The worker checks saved consent, sender
trust, routing and Muse permissions before any automatic reply.

This implements polling, the public sequence feed and the opt-in response
contract from Cloud #7022, #7488 and #7495 (`a3a72c17`). It does not add Cloud's
separate native Muse hook-receiver/device enrollment or full conversation
history import. See [worker cutover and response contract](muse-response-cleanup.md).
