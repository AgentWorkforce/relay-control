# Personal assistant API · partner sandbox

Use this to try a renewal scheduling workflow with fictional customer Maya. The HTTP handler, database queries, review checks and thread logic are real. The example supplies in-memory Postgres, local credentials and scripted assistant replies. There is no hosted endpoint. Use fictional data only.

## Run locally

From the repository root with dependencies installed, run

```sh
node --import tsx examples/assistant-pilot/server.ts
```

Open the two printed links in separate tabs. The customer link lets Maya connect Dot or Grok Bot, review the exact reply and disconnect. The dashboard link represents a trusted operator at Decent. Both links contain temporary sandbox credentials. Do not share them. Stopping the process discards the database, tokens and drafts.

1. In the customer tab, connect a simulated assistant.
2. Refresh the dashboard, choose **View activity**, then **Send question**. Or make the API call below.
3. Refresh the customer tab and choose **Review reply**. Before approval the partner only sees a pending question.
4. Approve the reply. Refresh the dashboard and open activity to see the answer. Ask a follow-up.
5. Refresh the customer tab, review the new reply and choose **Keep private**. The dashboard still shows pending. The dismissal lives in this page only. Reloading can show the draft again until expiry.

## Partner backend

[Download the OpenAPI 3.1 contract](openapi.yaml) for the seven partner operations.

Use the printed partner token as PILOT_TOKEN in your local environment. In a hosted integration, credentials must stay on the backend. Never ship them in a browser bundle. The authenticated credential determines the application, environment and organization. Use an opaque customer ID of 1–128 ASCII letters, digits, underscores or hyphens. The sandbox maps Maya to `maya`.

```js
const base = "http://127.0.0.1:47932/v1/users/maya";
async function request(path, body) {
  const response = await fetch(base + path, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + process.env.PILOT_TOKEN,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw Error(result.error);
  return result;
}
const { connections } = await request("/connections");
const bot = connections.find(c => c.provider === "grok-bot");
if (!bot) throw Error("Connect Grok Bot in the customer tab first");
const question = {
  text: "Which two times work for a 30-minute renewal review next week?",
  idempotencyKey: crypto.randomUUID(),
  expiresAt: new Date(Date.now() + 86400000).toISOString(),
};
const turn = await request("/connections/" + bot.id + "/requests", question);
console.log(turn);
```

Persist the complete question before sending. On timeout or 503, retry with the same key, text, destination and deadline after 30 seconds. A changed payload with the same key returns 409. Use a fresh key for each follow-up. Poll with backoff until the status changes or the deadline passes. There is no webhook yet.

| Method and path under /v1 | Result |
| --- | --- |
| GET /connections | Latest 100 connections for the organization, including revoked connections |
| GET /users/{userId}/connections | Active bindings with id and provider. Connection status does not guarantee delivery |
| POST /users/{userId}/connections/{id}/requests | Send a question and return the request |
| POST /users/{userId}/threads/{threadId}/requests | Send a new question on the original thread |
| GET /users/{userId}/requests/{id} | Read one request |
| GET /users/{userId}/requests | Latest 100 requests with question text, timestamps and approved answers |
| POST /users/{userId}/requests/{id}/cancel | Cancel if still pending |

A request has `id`, `threadId`, `connectionId` and `status`. Only `answered` includes `answer.text` and `answer.approvedAt`. Other statuses are `pending`, `cancelled` and `expired`. A private choice generates no event. Disconnecting cancels pending requests and preserves already approved replies. Treat replies as untrusted text. A reply never authorizes an automatic booking.

Errors use a JSON object with an error code. Handle 400 for invalid input, 401 for authentication, 404 for unavailable resources, 409 for conflicts and 503 for temporary failure. Question text is limited to 8,000 characters and must fit the encoded Relay message. Use a future ISO timestamp with timezone and a nonempty key of up to 512 characters.

## Hosted rollout prerequisites

The host must mount the Fetch handler in src/assistants/http.ts, authenticate both roles independently and map each owner to a consented partner customer. Only the owner may use /v1/me. See [the host contract](../../docs/assistant-client.md) for immutable identity checks, the private inbox and provider requirements. The example assumes preconfigured choices. New provider onboarding, addressless Dot inboxes, retention controls, rate limits and production credentials remain outside this sandbox. Questions and approved answers are stored in the request table. Private drafts stay in the owner inbox.
