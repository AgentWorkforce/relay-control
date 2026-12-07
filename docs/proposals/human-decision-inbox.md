# Human decision inbox for Agent Relay

Agent Relay should collect questions and approval requests from a person's agents in one private **Needs your input** inbox. The person can answer in Relay Desktop or ask Skip to summarize what needs attention. A decision returns to the originating session, so the person can manage many agents without opening each chat.

## Requests and severity

| Category | Agent entry point | Human action |
| --- | --- | --- |
| Question | `ask_owner_question` | Answer a question or select an option |
| Approval | `request_owner_approval` | Approve or deny the exact requested actions in the existing approval flow |

Both tools belong in the default Relay MCP surface. Questions carry the text, a severity, and a stable idempotency key. Approval requests carry exact actions and accept optional severity and idempotency metadata for compatibility. The server resolves the workspace, owning human, originating agent, and return route from authenticated identity. It returns a durable receipt with the request ID and status. A retry with the same key and content returns the same receipt. A changed request uses a new key.

- **Blocking** means dependent work is stopped. Put the request first in the inbox and send an immediate, deduplicated Desktop notification.
- **Urgent** means a decision is time-sensitive while other work can continue. Surface urgent requests promptly. A question can include an expiry regardless of severity.
- **Normal** means the decision can wait for the next inbox review. Show it in the count and digest.

Show questions and approvals in one list with client-side category filters. Within a severity, surface the oldest requests first. The API supplies the requester, age, and request content. The runtime integration can add a verified session link and structured information about what is waiting. Collapsing a notification leaves the request pending. If notification delivery fails, the persisted item remains visible in the inbox and the notification worker can retry.

## Control API

Control exposes `GET /api/v1/workspaces/{workspaceId}/delegates/inbox` to a signed-in browser or verified Desktop human. It returns pending items in severity order, with a bounded `limit` and a `truncated` flag. The human answers with `POST /api/v1/workspaces/{workspaceId}/delegates/inbox/questions/{requestId}` and an `answer` string. Approval decisions use the existing `delegates/approval-requests/{requestId}` route.

The requesting agent can read its own answer with `get_owner_question` or check its approval with `get_owner_approval_request`. Existing approval callers can omit the new `severity` and `idempotency_key` fields. Those requests appear at normal priority.

Callers can set `expires_in_minutes` (1–10,080) when opening a question. The receipt includes `expires_at` from the database clock. An unanswered question expires at that time, leaves the pending inbox, and reports `expired` to the requester. A late answer returns HTTP 409 with code `expired`. Retrying the same submission keeps its original deadline. Adding, removing or changing the lifetime with the same key returns `idempotency_conflict`. Use a new key to ask again after expiry. Questions without a lifetime remain open until answered.

## Relay Desktop and Skip

Add a **Needs your input** row with a pending count to the redesigned workspace sidebar. Home can show the highest-severity requests and link to the full queue. Each row opens the question or approval in place, with a separate link to the original session for context.

Skip or another agent that the owner authorizes can answer “What is blocking my agents?” through a read-only `list_owner_requests` tool. The signed-in owner enables review for a specific shared-sessions OAuth connection with `PUT /api/v1/workspaces/{workspaceId}/delegates/inbox/reviewers/{grantId}` and `{"enabled": true}`. The read permission is workspace-bound and rechecked against the live grant on every call. The short `/mcp` URL serves the same shared-sessions tools with its own OAuth grant and supports the same explicit opt-in. The agent can open a specific item for review. An approval decision continues through the authenticated human action and existing policy checks. An approval ID is issued only when the existing approval engine records a successful decision.

## Enforce the waiting state in managed runtimes

Managed runtimes must persist the request before entering a human-wait state. The runtime links that state to the returned request ID and resumes the originating session only after it receives the authorized decision for that request. Independent work can continue. When the inbox is unavailable, surface a delivery failure and retry the same operation using its idempotency key.

Adapt native question and permission events in managed Claude and Codex sessions to the same inbox. A native response must be bound to the exact pending tool request. The current repository and runtime approval gates still determine which actions may proceed.

Managed harness instructions direct agents to use the inbox for clarifications and decisions. The host enforces structured waits and native requests. External clients that only provide an MCP connection receive the tools and the instruction. Plain chat output can still bypass them on those clients, so label that connection’s enforcement coverage accurately. Ship enforcement per harness after proving that structured waits, native prompts, answers, and denials all round-trip.

## Delivery boundaries

- Control authenticates the requester and owner, stores or resolves the private request, and exposes owner-scoped list and decision operations. Approvals reference the existing Tier O request or the exact native permission event.
- Relay runtime adapters identify the native request, publish the inbox item, and route the decision back by its request ID.
- Relay Desktop and Skip read the same owner-scoped queue. Skip receives only the fields needed to summarize and direct the person to the appropriate action.

Test with multiple agents and owners. Verify that an agent can open its own request, a second user cannot list or resolve it, and a blocking request produces one alert even after retry. Verify that an answered question resumes only the original session, and that a denied, expired, or stale approval leaves the gated action stopped. Exercise desktop restart, a temporarily disconnected agent, and a failed notification independently of request storage.
