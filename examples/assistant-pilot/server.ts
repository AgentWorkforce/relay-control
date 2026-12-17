// Loopback-only sandbox. No hosted credentials, provider calls or real customer data.
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { PGliteDatabase } from "../../test/support/harness.js";
import { AssistantRelay } from "../../src/assistants/client.js";
import { assistantApi, type Access } from "../../src/assistants/http.js";

const db = new PGliteDatabase();
await db.exec(await readFile(new URL("../../migrations/0128_assistant_connections.sql", import.meta.url), "utf8"));
const choices = (["dot", "grok-bot"] as const).map(provider => ({
  provider, bindingId: randomUUID(), address: provider + "@sandbox",
}));
const owner = randomUUID();
const partner = randomUUID();
const grants = new Map<string,Access>([
  [owner, { role: "owner", organizationId: "sandbox", userId: "maya", choices }],
  [partner, { role: "partner", organizationId: "sandbox" }],
]);
let sequence = 1000;
const receipts = new Map();
const drafts: Record<string,unknown>[] = [];
const relay = new AssistantRelay(db, "renewals", "sandbox", async (actor, binding) => {
  const peer = binding.provider;
  if (actor.userId !== "maya" || !choices.some(c => c.address === binding.address && c.bindingId === binding.bindingId && c.provider === peer))
    throw Error("Assistant unavailable");
  return { callTool: async ({ name, arguments: input }) => {
    const conversation_id = "sandbox-" + peer;
    if (name === "read_relay_conversation") return { content: [], structuredContent: {
      conversation_id, you: "review", earlier: null, messages: drafts.filter(d => d.sender === peer),
    } };
    if (name !== "send_relay_message" || input?.to !== binding.address) throw Error("Unsupported tool");
    const key = String(input.idempotency_key);
    if (!receipts.has(key)) {
      const message_id = String(++sequence);
      receipts.set(key, { from: "review", to: peer, to_address: binding.address, conversation_id, message_id });
      drafts.push({ sender: peer, thread_id: input.reply_to ?? message_id, mine: false, message_id: String(++sequence),
        text: "[draft " + key + "] " + (input.reply_to ? "Thursday at 2 pm Pacific works best." : "Tuesday at 10 am or Thursday at 2 pm Pacific.") });
    }
    return { content: [], structuredContent: receipts.get(key) };
  } };
});
const handler = assistantApi(relay, async key => grants.get(key) ?? null);
const files = new Map(await Promise.all(["index.html","pilot.js","pilot.css"].map(async name =>
  ["/" + name, await readFile(new URL(name, import.meta.url))] as const)));
const port = Number(process.env.PILOT_PORT ?? 47932);
const origin = "http://127.0.0.1:" + port;
createServer(async (req,res) => {
  res.setHeader("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  res.setHeader("Cache-Control","no-store");
  res.setHeader("Referrer-Policy","no-referrer");
  if (req.headers.host !== "127.0.0.1:" + port || req.headers.origin && req.headers.origin !== origin) {
    res.writeHead(403).end(); return;
  }
  try {
    const path = req.url === "/" ? "/index.html" : req.url!;
    if (files.has(path)) {
      res.setHeader("Content-Type", path.endsWith("js") ? "text/javascript" : path.endsWith("css") ? "text/css" : "text/html");
      res.end(files.get(path)); return;
    }
    const chunks: Buffer[] = [];
    let bytes = 0;
    for await (const chunk of req) {
      if ((bytes += chunk.length) > 65536) { res.writeHead(413).end(); return; }
      chunks.push(chunk);
    }
    const response = await handler(new Request(origin + path, {
      method: req.method, headers: { authorization: req.headers.authorization ?? "", "content-type": req.headers["content-type"] ?? "" },
      body: bytes ? Buffer.concat(chunks) : undefined,
    }));
    res.writeHead(response.status, Object.fromEntries(response.headers.entries()));
    res.end(await response.text());
  } catch { res.writeHead(400).end(); }
}).listen(port, "127.0.0.1", () => {
  console.log("Synthetic pilot only. Open the two session links in separate tabs.");
  console.log("Customer " + origin + "/#owner/" + owner);
  console.log("Dashboard " + origin + "/#partner/" + partner);
  console.log("Partner API token for this local process only " + partner);
});
