# Message delivery receipts over MCP

For Desktop-only delivery, pass `expected_sender_mode: "verified_native"` to
`send_relay_message`. The server requires a verified native chat with a provider
credential or signed source before sending. A Desktop header alone is insufficient.
Your own `as` name or address is allowed. Omit the option for ordinary hosted
or OAuth sends. This option does not apply to channel posts or receipt lookups.

After `send_relay_message`, call `get_relay_message_status` with its
`message_id`. Both self-hosted and Cloud MCP expose the same arguments:
`message_id`, optional `as` for your own sending participant, and optional
`as_person` for an explicit Cloud person send (refused on self-hosted sites).
OAuth uses
only its approved agent. A receipt lookup never uses a workspace key.

The response includes `message_id`, `you`, `confirmation`, `deliveries` and
`note`. `confirmation: available` means the engine returned receipt data,
not that the message arrived. Inspect each delivery's `state`:

| State | Meaning |
| --- | --- |
| queued | Waiting; a socket write alone does not confirm acceptance |
| delivered | Recipient software durably accepted the message |
| consumed | Recipient acknowledged the delivery |
| replied | An explicitly correlated reply exists; see `reply_message_id` |
| failed | Delivery failed; arbitrary upstream error details are withheld |

`read_at` is a protocol read marker and may be written when a delivery is
acknowledged. It does not mean a person read the message or a model understood it. An empty list does
not confirm delivery.

When a delivery targets a webhook-mode Grok routine owned by this Control
workspace, the send result and verified status result also include a top-level
`recipient_wake` without changing the engine delivery's `state`:

| `recipient_wake.state` | Meaning |
| --- | --- |
| `queued` | The routine exists, but Control has not received a 2xx webhook response for this message |
| `backoff` | A wake attempt failed and will retry at `next_attempt_at` |
| `failed` | Wake delivery reached a terminal failure |
| `wake_sent` | The routine endpoint accepted the trigger; `wake_sent_at` is that acceptance time, not proof that the client woke |
| `replied` | The routine sent an explicitly correlated reply; `replied_at` is when it did so |

`recipient_wake.attempts` reports recorded webhook attempts, and its `hint`
explains that a reply can follow a successful wake. Status enrichment occurs
only after Relaycast returns a sender-scoped delivery receipt; it does not make
a foreign message visible.

The engine must include Relaycast #625's delivery-confirmation API and its
migrations. Older engines, unknown messages and messages not visible as your
own outgoing message return `confirmation: unavailable`, an empty delivery
list and an unconfirmed note on 404/501. Other authorization failures and
outages remain errors. Do not resend solely because confirmation is absent.
Send responses retain `queued_unconfirmed` / `queued_offline` for compatibility;
use this lookup for current receipt state.
