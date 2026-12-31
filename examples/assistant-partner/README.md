# Personal assistant partner quickstart

Ask a customer's own assistant a question from your backend or business agent.
The customer approves the exact text before you see it. Use fictional data only.

You need an Agent Relay installation with the `assistants` feature on, and a
**test** application key from its workspace owner or admin
([how to create one](../../docs/assistant-partner-api.md#partner-application)).

```sh
export RELAY_URL=https://your-relay-installation
read -rs RELAY_ASSISTANT_KEY && export RELAY_ASSISTANT_KEY
node quickstart.mjs scheduling
```

Open the printed link as the customer, connect Dot, Grok Bot or Muse, then review the
draft on **See your connections**. The script prints the approved answer and asks
a follow-up in the same thread. Other fictional scenarios: `crm`, `feedback`.

For Muse, first connect the customer's assistant to the self-hosted relay-events
endpoint with `relay:events` and `relay:mcp`, and register Muse polling. Keep
delivery unpaused and allow the returned private inbox in any sender filter.
Optionally enable the hint feed with separate consent. Use the current
`muse-v1` worker prompt from [the setup guide](../../docs/mcp/muse-polling.md).
It opts in to private drafts with `private_drafts:true` on `get_event`; update
older tasks and hooks before connecting so they can replay any held question.
Connecting to this partner authorizes private drafts only; every answer still
needs the customer's exact-text approval. It does not grant ordinary automatic
reply consent or let the partner read the assistant's inbox.

## In your backend

Copy [`relay-assistants.mjs`](relay-assistants.mjs). It has no dependencies.
[`openapi.yaml`](openapi.yaml) describes the same operations.

- **Save before you ask.** Store `text`, `idempotencyKey` and `expiresAt`, then
  call `ask`. After a timeout or restart, send the same values again: the question
  is sent once and you get the same request back.
- **Handle no answer.** `pending` then `expired` can mean the customer kept the
  draft private or never saw it. The API does not say which. Do not treat it as a no.
- **Treat an answer as text, not authority.** It is a person's approved words, not
  permission to book, buy or change anything.

## Webhooks

```js
import { readWebhook } from "./relay-assistants.mjs";

const event = readWebhook({ secret, headers: request.headers, rawBody });
if (!event) return respond(400);
if (await alreadyStored(event.id)) return respond(204);
await store(event);
respond(204);
// Later: if (event.type === "request.answered") customer.request(event.data.requestId)
```

Pass the raw bytes, before any JSON parsing. Events can repeat or arrive out of
order, and hold only IDs.
