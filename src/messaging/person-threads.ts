import { MessagingHttpError, SEND_UNCERTAIN_MESSAGE } from "./http.js";
import { claimSend, finishSend, waitForSend, isRefusedToken, type MessagingDeps, type PersonIdentity } from "./identity.js";
import { RelaycastCallError, type createRelaycastClient } from "./relaycast.js";

type Client = ReturnType<typeof createRelaycastClient>;
const numeric = (s: unknown): s is string => typeof s === "string" && /^[1-9][0-9]{0,24}$/.test(s);
function invalid(): never { throw new MessagingHttpError(400, "invalid_message", "Invalid thread request"); }
function missing(): never { throw new MessagingHttpError(404, "not_found", "Conversation or message unavailable"); }
function unavailable(): never { throw new MessagingHttpError(503, "thread_unavailable", "Thread metadata unavailable"); }
function row(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) unavailable();
  return value as Record<string, unknown>;
}

function project(value: unknown, you: string) {
  const m = row(value);
  const { id, thread_id, reply_to_message_id, agent_name, text, created_at } = m;
  if (!numeric(id) || (thread_id !== null && !numeric(thread_id)) ||
      (reply_to_message_id !== null && !numeric(reply_to_message_id)) ||
      typeof agent_name !== "string" || typeof text !== "string" || typeof created_at !== "string") unavailable();
  const count = thread_id === null ? m.reply_count : 0;
  const last = thread_id === null ? m.last_reply_at : null;
  if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0 ||
      (last !== null && typeof last !== "string")) unavailable();
  return { id, thread_id, reply_to_message_id, sender: agent_name, text, createdAt: created_at,
    mine: agent_name === you, reply_count: count, last_reply_at: last };
}

export async function rootsPage(load: (before: string | null) => Promise<unknown>, you: string,
  limit: number, before: string | null, after: string | null, budget = 5) {
  const messages: ReturnType<typeof project>[] = [];
  for (let page = 0; page < budget; page++) {
    const raw = await load(before);
    if (!Array.isArray(raw)) unavailable();
    for (const item of raw) {
      const m = project(item, you);
      if ((before && BigInt(m.id) >= BigInt(before)) || (after && BigInt(m.id) <= BigInt(after))) unavailable();
      if (m.thread_id === null) {
        if (messages.length === limit) return { messages, earlier: messages[limit - 1]!.id };
        messages.push(m);
      }
      before = m.id;
    }
    if (raw.length < 100) return { messages, earlier: null };
  }
  return { messages, earlier: before };
}

export async function personThread(client: Client, deps: MessagingDeps, identity: PersonIdentity,
  scope: { workspaceId: string; relaycastWorkspaceId: string; userId: string; peer: string },
  root: string | undefined, query: URLSearchParams, body?: string) {
  const { name: you, token } = identity;
  const { peer } = scope;
  const limit = Number(query.get("limit") ?? 50);
  const before = query.get("before"), after = query.get("after");
  if (!Number.isInteger(limit) || limit < 1 || limit > 100 || (before !== null && !numeric(before)) ||
      (after !== null && !numeric(after)) || (root && (!numeric(root) || before !== null))) invalid();
  const dm = (await client.listConversations(token)).find(c => c.participants.length === 2 &&
    peer !== you && c.participants.includes(peer) && c.participants.includes(you));
  if (!dm) missing();
  if (!root) {
    const page = await rootsPage(cursor => client.personHistory(token, dm.id, cursor, after), you, limit, before, after);
    return { status: 200, body: { you, peer, ...page } };
  }
  async function proof(id: string, size: number, cursor?: string | null) {
    const raw = await client.personReplies(token, id, size, cursor);
    if (!raw) missing();
    const data = row(raw), parent = row(data.parent);
    if (parent.id !== id || parent.conversation_id !== dm!.id) missing();
    const message = project(parent, you);
    if ((message.thread_id ?? id) !== root || (id === root && message.thread_id !== null)) invalid();
    if (!Array.isArray(data.replies)) unavailable();
    return { message, rows: data.replies };
  }
  if (body === undefined) {
    const page = await proof(root, Math.min(100, limit + 1), after);
    let previous = after;
    const replies = page.rows.map(item => {
      const m = project(item, you);
      if (row(item).conversation_id !== dm.id || m.thread_id !== root ||
          (previous && BigInt(m.id) <= BigInt(previous))) unavailable();
      previous = m.id;
      return m;
    });
    const last = replies[limit - 1]?.id;
    const more = replies.length > limit || (limit === 100 && last && (await proof(root, 1, last)).rows.length > 0);
    return { status: 200, body: { root: page.message, replies: replies.slice(0, limit), next_after: more ? last : null } };
  }
  let payload: unknown;
  try { payload = JSON.parse(body); } catch { invalid(); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) invalid();
  const { text, clientMessageId, thread_id, reply_to } = row(payload);
  if (thread_id !== root || !numeric(reply_to) || typeof text !== "string" || !text.trim() ||
      text.length > 16000 || typeof clientMessageId !== "string" || !/^[A-Za-z0-9_-]{8,64}$/.test(clientMessageId)) invalid();
  await proof(root, 1);
  if (reply_to !== root) {
    const parent = await proof(reply_to, 1);
    if (parent.message.reply_to_message_id === null) invalid();
  }
  const claim = { ...scope, text, clientMessageId, threadScope: JSON.stringify([dm.id, root, reply_to]) };
  let result = await claimSend(deps, claim);
  if (result.kind === "wait") {
    await waitForSend(deps, claim);
    // Recheck the fingerprint under the journal lock before any retry.
    result = await claimSend(deps, claim);
  }
  if (result.kind === "rejected") missing();
  let id = result.claim.relay_message_id;
  if (result.kind === "dispatch") {
    try {
      const sent = row(await client.personReply(token, reply_to, text, `${scope.userId}:${clientMessageId}`));
      if (sent.conversation_id !== dm.id || sent.thread_id !== root || sent.reply_to_message_id !== reply_to || !numeric(sent.id)) unavailable();
      id = sent.id;
      await finishSend(deps, { ...claim, status: "accepted", conversationId: dm.id, relayMessageId: id });
    } catch (error) {
      if (error instanceof RelaycastCallError && !error.outcomeUnknown && error.code !== "idempotency_key_reused") {
        if (error.status === 404 || error.code === "agent_not_found" || error.code === "not_found") {
          await finishSend(deps, { ...claim, status: "rejected", terminalCode: "not_found" });
          missing();
        }
        await finishSend(deps, { ...claim, status: "retryable" });
        if (isRefusedToken(error)) throw error;
        throw new MessagingHttpError(502, "upstream_unavailable", "The relay refused this send. Try again shortly.");
      }
      await finishSend(deps, { ...claim, status: "uncertain" });
      throw new MessagingHttpError(502, "send_uncertain", SEND_UNCERTAIN_MESSAGE);
    }
  } else if (result.kind !== "duplicate" || !id) {
    throw new MessagingHttpError(502, "send_uncertain", SEND_UNCERTAIN_MESSAGE);
  }
  return { status: result.kind === "duplicate" ? 200 : 201, body: { message: {
    id, sender: you, mine: true, text, createdAt: null, thread_id, reply_to_message_id: reply_to,
    reply_count: 0, last_reply_at: null,
  } } };
}
