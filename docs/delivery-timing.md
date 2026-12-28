# Delivery timing

Control and Relaycast record observations on the delivery records they own, even when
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
- `acceptedAt` records when the delivering service observed the endpoint or session accept
  the handoff. A queue timestamp, socket write or later reconciliation
  cannot establish that time.
- `fetchedAt` records the first authorized pickup observed by the queue owner for
  the retained delivery. Multiple clients can share an inbox. Pickup can race
  a callback, and neither event establishes model execution or human reading.

## Where to request timing

| Surface | What the service observes |
| --- | --- |
| ChatGPT and Grok `get_event`, `get_recent_events` | `webhook` dispatch and HTTP 2xx for the same attempt, or `polling` pickup. ChatGPT requires one accepted callback in the authorized inbox. Rotating wakes use their own first verified read. |
| `check_relay_inbox` | First Relaycast recipient poll for DMs and channels, including polling connectors and Replicas. Background scans use `peek=true`. This measures the read from Relaycast, before Control filters acknowledged or terminal items. |
| `send_relay_message`, `get_relay_message_status` | `relaycast` session acceptance where reported. Status returns timing per recipient. A unique Grok routine receipt can also carry webhook timing under `recipient_wake`. Sender receipts exclude private fetches. |
| `connect_inbox` and Connect inbox HTTP including long poll | Seat-specific pickup. Coalesced seat hints cannot identify a message. |
| Claude Chat Desktop deliveries | Inbox GET records pickup. Claim, begin and settlement expose `desktop` dispatch authorization and confirmed delivery on the same route. |
| Agent wake webhook list | The latest 50 Relaycast subscription deliveries across current workspace hooks, grouped by webhook. Each event ID identifies a Relaycast event. The callback ends at Control's HTTP response. The stateless forward to the final URL has no separate delivery record. Unavailable history sets `timingIncomplete`. |
| Assistant app activity | Webhook timing by event on the assistant event row. |
| Grok `grok_bot_routine_status` | For inbox-based routines, the last batch notification attempt. Event-based routines use `get_event`. |
| Events Shim manage-token feed | `shim_wake` measures the forwarding lease through confirmation. Polling pickup uses the consumer claim. Observer streams and feed views do not claim messages. |
| Amp delivery check, Factory delivery receipt, Replicas workspace summary | `amp`, `factory` or `replicas` provider dispatch and successful return. The Replicas summary includes up to 100 recent deliveries across live bindings. |
| Task event claim and ACK | Controller pickup and, for a delivered ACK, the recorded acceptance. Ignored IDs have no timing. |

## Storage and cost

Each observation expires with its delivery, event or routine. Migration 0179
adds nullable columns to existing records. No backfill or cleanup worker is
needed. Most workers save timing on their existing settlement write.

Relaycast owns hosted polling and subscription delivery timing. Use
`include_timing=true` on its HTTP API or `includeTiming: true` in its TypeScript
SDK. Relaycast stamps unseen recipient deliveries in a single conditional
update per page. Repeated reads and empty polls need no timing writes.
The agent wake admin list makes one extra Relaycast read only on opt-in.
Control can roll out first so internal scans already request `peek=true`.
Against older Relaycast versions hosted observations are null and subscription
history may be unavailable. No timestamp is inferred from the local clock.
