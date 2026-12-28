# Delivery timing

Control records the observations available to each delivery path, even when
the caller omits the option. Pass the boolean `includeTiming: true` to a tool
or JSON request. For HTTP reads and the Amp check, use the query parameter
`?includeTiming=true`. Omit the option or pass false for the original response.
The flag does not change callback bodies, subscriptions, ACK behavior or access.

For example, request `get_event({ eventId, includeTiming: true })`. To measure
a webhook handoff, subtract `startedAt` from `acceptedAt`. To measure the gap
until the client starts work, compare the client's own thread-start timestamp
with `acceptedAt`. Synchronize the clocks first. See the
[ChatGPT example and recovery caveats](mcp-oauth.md).

## Reading the fields

Each result has a `timing` object on the individual event, message or receipt.
Times are UTC ISO 8601 strings. Missing observations are null. Historical
records have no inferred backfill.

- `transport` identifies the handoff being measured.
- `startedAt` records dispatch for that attempt. A failed attempt may have
  a start with no acceptance. A retry replaces that pair together.
- `acceptedAt` records when Control observed the endpoint or session accept
  the handoff. A queue timestamp, socket write or later reconciliation
  cannot establish that time.
- `fetchedAt` records the first authorized pickup observed by Control for
  the retained delivery. Multiple clients can share an inbox. Pickup can race
  a callback, and neither event establishes model execution or human reading.

## Where to request timing

| Surface | What Control observes |
| --- | --- |
| ChatGPT and Grok `get_event`, `get_recent_events` | `webhook` dispatch and HTTP 2xx for the same attempt, or `polling` pickup. ChatGPT requires one accepted callback in the authorized inbox. Rotating wakes use their own first verified read. |
| `check_relay_inbox` | First hosted pickup for DMs and channels, including polling connectors. Grok batch notifications cover only the newly announced delivery IDs. |
| `send_relay_message`, `get_relay_message_status` | `relaycast` session acceptance where reported. Status returns timing per recipient. A unique Grok routine receipt can also carry webhook timing under `recipient_wake`. Sender receipts exclude private fetches. |
| `connect_inbox` and Connect inbox HTTP including long poll | Seat-specific pickup. Coalesced seat hints cannot identify a message. |
| Claude Chat Desktop deliveries | Inbox GET records pickup. Claim, begin and settlement expose `desktop` dispatch authorization and confirmed delivery on the same route. |
| Agent wake webhook list and assistant app activity | Webhook timing by event. The list includes the latest 50 events per webhook. |
| Events Shim manage-token feed | `shim_wake` measures the forwarding lease through confirmation. Polling pickup uses the consumer claim. Observer streams and feed views do not claim messages. |
| Amp delivery check, Factory delivery receipt, Replicas workspace summary | `amp`, `factory` or `replicas` provider dispatch and successful return. The Replicas summary includes up to 100 recent deliveries across live bindings. |
| Task event claim and ACK | Controller pickup and, for a delivered ACK, the recorded acceptance. Ignored IDs have no timing. |

## Storage and cost

Most workers save the timestamps with the existing settlement. Event and
Connect reads stamp previously unseen rows in one batch. Hosted polls use a
batch insert keyed by participant and a hash of the realm, recipient and
delivery ID. For forwarded agent wakes, Control waits up to 100 ms for the timing write.
A slower write continues in the background. Timing may appear shortly after
the callback returns or remain unavailable if the write fails. Those two
ledgers expire after 30 days in bounded sweeps or when their parent is removed.
Other observations follow the lifetime of the underlying delivery. Asking
for timing may add a scoped lookup. No provider request is needed to collect
the timestamps.
