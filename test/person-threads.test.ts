import { test } from "node:test";
import assert from "node:assert/strict";
import { rootsPage } from "../src/messaging/person-threads.js";

const rows = Array.from({length: 105}, (_, i) => ({
  id: String(200 - i), agent_name: "peer", text: "", created_at: "2026-01-01T00:00:00Z",
  thread_id: i < 100 ? "100" : null, reply_to_message_id: i < 100 ? "100" : null,
  reply_count: 0, last_reply_at: null,
}));
const load = async (cursor: string | null) => rows.filter(m => !cursor || Number(m.id) < Number(cursor)).slice(0, 100);
test("roots scan preserves reply-only continuation and mid-page lookahead", async () => {
  const empty = await rootsPage(load, "me", 3, null, null, 1);
  assert.deepEqual(empty, {messages: [], earlier: "101"});
  const page = await rootsPage(load, "me", 3, null, null);
  assert.equal(page.earlier, "98");
  const last = await rootsPage(load, "me", 3, page.earlier, null);
  assert.deepEqual([...page.messages, ...last.messages].map(m => m.id), ["100","99","98","97","96"]);
  assert.equal(last.earlier, null);
  await assert.rejects(rootsPage(async () => [{...rows[0], thread_id: undefined}], "me", 1, null, null));
});
