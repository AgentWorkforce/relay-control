# Agent wake webhooks

An agent wake webhook wakes an agent whose host is asleep. An owner or admin
names one of the workspace's Relay agents and an https callback. Control
then sends the callback one signed event for each of these messages:

- a DM to the agent, or a reply in one of its DM threads;
- a channel post that @mentions the agent, or a reply in a channel thread the
  agent started;
- a post or thread reply in a channel the webhook lists.

The first user is a layered agent on a Freestyle VM that suspends when idle
(AgentWorkforce/cloud `POST /api/v1/layered-agents/{agent}/wake`). The callback
resumes the VM. The agent then reads the DM, or the channel post, itself.

This is not MCP Events (`SELFHOST_MCP_EVENTS`). MCP Events wakes ChatGPT chats
for an OAuth grant's own hosted inbox and accepts only ChatGPT callbacks. A
wake webhook is for an agent that keeps its own Relay identity, such as one
whose Agent Relay Desktop runs on the sleeping host. A hosted inbox cannot
take that agent's name.

## Turning it on

| Variable | Meaning |
|---|---|
| `SELFHOST_AGENT_WAKE_CALLBACK_ORIGINS` | Comma list of https origins a callback may be on, for example `https://agentrelay.com`. Unset or empty: off, and every route below answers 404 `{"error":"Not found"}` before authentication |

Relaycast must reach Control's receiver, which is built on
`SELFHOST_PUBLIC_URL`. Relaycast delivers only to public https URLs.

## Routes

| Route | Authority |
|---|---|
| `GET /api/v1/workspaces/{id}/agent-wake-webhooks` | A current owner or admin, signed in as a person (`cli:auth`) |
| `POST /api/v1/workspaces/{id}/agent-wake-webhooks` | The same. Body: `{agent, url, secret, channels?}`. Answers 201 `{id, agent, channels, url, status, created_at}` |
| `DELETE /api/v1/workspaces/{id}/agent-wake-webhooks/{hookId}` | The same |
| `POST /api/v1/agent-wake/relay-events/{hookId}` | Relaycast only: Standard Webhooks v1, signed with the secret Control minted for this webhook |

All of them are also served under `/cloud`.

The `POST` body has these fields:

- `agent`: a Relay agent name in the workspace. A leading `@` is dropped.
- `url`: https on an allowed origin, with no credentials and no port.
- `secret`: the subscriber's own Standard Webhooks secret: `whsec_` followed by
  base64 of 24 to 64 bytes. It is stored encrypted and never returned.
- `channels`: at most 10 channel names. A leading `#` is dropped.

A workspace can have at most 10 webhooks. Every call reads the caller's role
again. A sign-in handoff token is refused, before and after its exchange; use
the session the exchange issues. A cookie-only `POST` must be JSON from an
allowed origin; a cookie-only `DELETE` needs an allowed `Origin` or
`Sec-Fetch-Site: same-origin`.

A webhook is bound to the agent's immutable Relaycast id, read when it is
created. If the name later belongs to a different agent, deliveries are not
forwarded (200 `{delivered: false, agent_changed: true}`); delete the webhook
and create it again.

## How it works

Creating a webhook makes Relaycast subscriptions with the workspace key, which
never leaves Control:

- `dm.received` and `thread.reply`, filtered to the agent (by name or id) as
  recipient;
- `message.created`, filtered to mentions of the agent;
- `message.created` and `thread.reply` for each listed channel.

All of a webhook's subscriptions deliver to Control's receiver, signed with one
secret Control mints for that webhook. Each subscription id is recorded as soon
as Relaycast returns it. The webhook's `status` is `creating` until all exist,
then `active`; only an `active` webhook forwards anything.

If a subscription cannot be made, Control answers 502
`relay_subscription_failed` and tries to delete the ones already made. When
they are all gone the webhook is removed. When some cannot be deleted, the
webhook stays, in `cleanup`, holding only the ids still on Relaycast; deleting
it retries them.

Deleting a webhook deletes its recorded subscriptions first, one by one. If any
fails, the webhook is kept with the ones left and the call answers 502, so it
can be retried. One exception: when the workspace has been rebound to a
different Relaycast workspace, Control no longer holds the old workspace's key.
It then removes the webhook and answers `relaycast_subscriptions_left` with the
number of subscriptions still on the old workspace. Remove those on Relaycast;
until then they deliver only to a receiver that answers 410.

On each delivery the receiver checks the signature. It then checks that the
webhook's creator is still an owner or admin, that the workspace still uses
the same Relaycast workspace, and that the callback's origin is still
allowed. If any check fails it answers 410, and Relaycast does not retry. The
receiver then decides whether the message is for this webhook, as listed at
the top. For a channel thread reply in an unlisted channel that does not
mention the agent, it reads the thread's parent with the workspace key and
forwards only if the agent wrote it. It also checks the agent's name still
maps to the id the webhook was made for. If Relaycast cannot be reached for
either check, it answers 503 and Relaycast retries. The agent's own messages
are never forwarded. Anything else gets 200 `{delivered: false}`.

A matching message is sent to the callback in the body Control's MCP Events
webhooks use. It is signed with the subscriber's secret (`webhook-id`,
`webhook-timestamp`, `webhook-signature`):

```json
{"eventId": "evt_…", "name": "relay.message", "timestamp": "…", "cursor": "evt_…",
 "data": {"messageId": "…", "agent": "layered-sales", "from": "…", "summary": "…",
          "conversationId": "…", "threadId": null}}
```

A channel event has `"name": "relay.channel_message"`. Its `data` has
`channel`, `threadId` and `addressed` (`mention`, `thread` or `channel`) in
place of `conversationId`. The full message `text` is not sent, but `summary`
holds up to the first 200 characters of it, so treat the callback as receiving
message content.

`eventId`, which is also the `webhook-id`, is derived from the webhook, the
event name and the message id. A redelivered message keeps the same one, so
the callback can deduplicate.

The callback gets 8.5 seconds, less than Relaycast's own 10-second timeout.
These answers make Control answer Relaycast 503, so Relaycast retries:

- a 5xx, 408 or 429;
- a timeout or a network error.

Relaycast retries after 30 s, 2 min, 10 min, 30 min, 1 h and 2 h. Any other
4xx is a permanent refusal and is not retried.

## Storage

Migration 0115 adds `agent_wake_webhooks`. The callback (`{url, secret}`) and
the receiver secret are encrypted with the keyring. The Relaycast subscription
ids are kept so that delete can remove them. Deleting the workspace deletes
its webhooks. Their Relaycast subscriptions then stay until they are deleted
on Relaycast. Subscription cleanup is best effort in that case and after a
rebind; see above.

## Not covered

GitHub events, and other provider events, are not Relay messages and are
outside this feature. Provider webhook ingress belongs to relayfile-control.
Control's own MCP Events provider path (for example `github.pull_request` and
`slack.message.created`) delivers only to ChatGPT grants.
