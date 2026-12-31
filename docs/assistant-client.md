# Personal assistant requests

This server-side module uses existing authenticated Relay MCP connections. The application can ask questions and poll results. A separate owner context can inspect a proposed reply and release the exact text. An opt-in Fetch handler and [partner sandbox](../examples/assistant-pilot/README.md) exercise this contract. No production routes are mounted. Request history stores question text and approved answers. Set retention before using real data.

## Bind an existing assistant

Control hosts this contract itself behind the `assistants` feature: see [assistant-partner-api.md](assistant-partner-api.md). The rest of this page is for a host that embeds it.

The trusted host constructs one AssistantRelay per application and environment. Supply workspaceAssistants(db, publicOrigin, host) as its resolver. The host maps an authenticated application actor to a consenting Relay owner and workspace. Resolve the private inbox client and roster address by the immutable remote agent ID in that workspace. Never give the partner access to this client, the owner's DM history or the owner methods. Use a dedicated private inbox identity separate from the partner. Do not accept identity mapping or a client URL from request parameters.

| Provider | Owner selects | Delivery |
| --- | --- | --- |
| dot | A specific active ChatGPT Events chat identity ID and exact roster address | Relay DM. Background delivery depends on the chat's event subscription. |
| grok-bot | An active Grok Bot grant ID with an answer-enabled Cloud-copy routine and exact roster address | Relay DM. The sender filter must allow the actual inbox identity. Polling routines require a poll. |
| muse | An active Muse OAuth grant with relay:events and relay:mcp, enabled/unpaused Muse polling and exact roster address | Relay DM, optional sequence hint, then muse-v1 OAuth reads. Sender filter must allow the private inbox. |

A live Dot inbox can have a roster name but no machine address. The client rejects these bindings. Do not invent an address or fall back to sending partner data by name. Supporting these inboxes requires a send operation that checks the intended immutable recipient ID before delivery and a receipt that confirms it. The simulated Dot fixture covers an addressed peer only.

The host must authenticate the owner independently and present the application, user and exact assistant before calling owner.connect. Check consent again for each approval. The database resolver checks current grants, workspace membership, resource, token family, scopes and identity on use. A send receipt only means Relay accepted the message.

```ts
const relay = new AssistantRelay(db, appId, environment, workspaceAssistants(db, origin, host))
const actor = { organizationId, userId }

// Trusted owner action, after pairing consent
const owner = relay.owner(actor)
const connection = await owner.connect({ provider: "dot", bindingId, address })

// Application workflow, behind a separate authenticated endpoint
const user = relay.user(actor)
const request = await user.ask(connection.id, {
  text: "Did James book a demo?",
  idempotencyKey: workflowRunId,
  expiresAt: deadline.toISOString()
})

// Owner review surface only. Render the draft as untrusted plain text.
// Approve only after explicit confirmation of destination and exact text.
const shown = await owner.preview(request.id)
if (shown && await confirmSharing(shown.text)) await owner.approve(request.id, shown)

// Application can poll, then ask a follow-up in the same thread.
const result = await user.requests.get(request.id)
if (result.status === "answered") await user.threads.ask(result.threadId, followUp)
```

Keep private dismisses the draft locally. It makes no API call. The request stays pending until expiry. Draft replies live in the owner-side Relay DM and can be visible to anyone with access to that inbox. Only approved text is copied to the request table. Revocation cancels pending turns and cannot recall a message already dispatched.

Retry an uncertain send with identical question, deadline and key after 30 seconds. The caller drives retries and polling. The assistant must reply in the original DM thread using the request-specific prefix in the question. A missing prefix or wrong thread never releases an answer. Preview searches up to 300 recent messages.

Run `node --import tsx --test test/assistant-client.test.ts` for the local MCP round trip. It uses a real Control server and PGlite with simulated Relaycast peers. Hosted setup URLs, actor mapping, owner UI, retention policy, webhooks and live provider acceptance remain integration work.
