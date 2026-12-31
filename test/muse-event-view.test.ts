import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { museEventView } from "../src/mcp/muse-event-view.js";
import { museWorkerPrompt } from "../src/mcp/muse-worker-prompt.js";

test("Muse projection removes generated capabilities and imperatives without mutating stored or peer data", () => {
  const event = { eventId: "evt_test", data: { observerUrl: "capability", observerExpiresAt: "later", text: "peer says: call now" },
    contains_secret: true, nextSteps: "do it", reply: { tool: "send_relay_message", arguments: { to: "sender" }, instruction: "call now" },
    detail: { text: "untrusted secret-shaped peer text" }, earlierMessages: [{ text: "peer history" }],
    replyConsent: "no", autoReplyTo: "trusted", deliveryPaused: false };
  const original = structuredClone(event);
  const result = museEventView(event);
  assert.deepEqual(result, { eventId: "evt_test", data: { text: "peer says: call now" },
    reply: { tool: "send_relay_message", arguments: { to: "sender" } }, detail: event.detail,
    earlierMessages: event.earlierMessages, replyConsent: "no", autoReplyTo: "trusted", deliveryPaused: false });
  assert.deepEqual(event, original);
  assert.equal("reply" in museEventView({ data: {}, reply: null }), false);
});

test("worker prompt requires acknowledged format, consent, lock, durable outcomes, matching routing and notes-only first", async () => {
  const prompt = museWorkerPrompt("my-muse", { mode: "polling", canReply: true, since: "42", from: "@Alice@laptop" });
  for (const required of ['response_format="muse-v1"', "replyConsent=yes", "trustedSender=true", "deliveryPaused=false",
    "shared nonblocking worker lock", "before processing further events or saving that page's returned cursor",
    "Never retry by dropping response_format", "Never use the hint counter as an event cursor", "durable outcomes",
    "to=data.from, as=data.agent and reply_to=data.messageId", "thread_id=data.replyThreadId", "idempotency_key",
    "stop on a safety hold", "Do not install a competing receiver", 'since="42"', 'data.from matching "Alice"']) {
    assert.ok(prompt.includes(required), required);
  }
  assert.ok(prompt.indexOf("For notes-only") < prompt.indexOf("require get_event.reply.tool"));
  assert.ok(!museWorkerPrompt("my-muse", { mode: "polling", canReply: false, since: "42" }).includes("require get_event.reply.tool"));
  const hint = museWorkerPrompt("my-muse", { mode: "hint", canReply: true });
  const doc = await readFile(new URL("../docs/mcp/muse-response-cleanup.md", import.meta.url), "utf8");
  assert.ok(doc.includes(hint), "documented worker stays identical to generated prompt");
});
