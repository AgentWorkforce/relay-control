import { runInNewContext } from "node:vm";
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { RELAY_INBOX_HTML } from "../src/mcp/inbox-app-html.js";

// Runs the Relay inbox page's script against a minimal DOM and a fake ChatGPT
// host on the MCP Apps postMessage bridge, so the page's own tool calls can be
// asserted. Only the DOM surface the page touches is modeled.

type Rpc = { jsonrpc: "2.0"; id?: number; method?: string; params?: Record<string, unknown>; result?: unknown };

function fakeElement() {
  const listeners: Record<string, Array<() => void>> = {};
  const children: Array<{ textContent: string }> = [];
  return {
    children,
    textContent: "", hidden: false, className: "", tabIndex: 0,
    style: { setProperty() {} },
    replaceChildren() { children.length = 0; }, appendChild(child: { textContent: string }) { children.push(child); }, setAttribute() {},
    addEventListener(type: string, fn: () => void) { (listeners[type] ??= []).push(fn); },
    fire(type: string) { for (const fn of listeners[type] ?? []) fn(); },
  };
}

function boot(toolResult: (name: string, args: Record<string, unknown>) => unknown, hostContext: Record<string, unknown> = {}) {
  const script = /<script>([\s\S]*)<\/script>/.exec(RELAY_INBOX_HTML)![1]!;
  const elements = new Map<string, ReturnType<typeof fakeElement>>();
  const element = (id: string) => elements.get(id) ?? elements.set(id, fakeElement()).get(id)!;
  const sent: Rpc[] = [];
  const messageListeners: Array<(event: { source: unknown; data: Rpc }) => void> = [];
  const parent = {
    postMessage(message: Rpc) {
      sent.push(message);
      if (message.id === undefined || !message.method) return;
      const result = message.method === "ui/initialize" ? { hostContext }
        : message.method === "tools/call"
          ? { structuredContent: toolResult(String(message.params!.name), message.params!.arguments as Record<string, unknown>) }
          : {};
      queueMicrotask(() => { for (const listener of messageListeners) listener({ source: parent, data: { jsonrpc: "2.0", id: message.id, result } }); });
    },
  };
  const window = {
    parent,
    addEventListener(type: string, fn: (event: { source: unknown; data: Rpc }) => void) { if (type === "message") messageListeners.push(fn); },
  };
  const document = {
    visibilityState: "visible",
    documentElement: { setAttribute() {}, style: { setProperty() {} } },
    getElementById: element,
    createElement: () => fakeElement(),
    addEventListener() {},
  };
  runInNewContext(script, { window, document, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {}, Promise, Object, Date, isNaN, Math, JSON, String });
  const toolCalls = () => sent.filter((message) => message.method === "tools/call")
    .map((message) => ({ name: message.params!.name, arguments: JSON.parse(JSON.stringify(message.params!.arguments)) }));
  return { sent, toolCalls, element };
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

const conversation = (peer: string, agent: string) => ({ page: "conversation", peer, agent, messages: [], includesReplies: true, blocked: false, observerUrl: null });
const inbox = { page: "inbox", agent: "grok-main", settings: {}, conversations: [
  { peer: "alice", agent: "grok-support", lastAt: null, lastSummary: "", received: 1, observerUrl: null },
  { peer: "alice", agent: "grok-main", lastAt: null, lastSummary: "", received: 1, observerUrl: null },
] };
const tools = (name: string, args: Record<string, unknown>) =>
  name === "relay_inbox_conversation" ? conversation(String(args.agent), String(args.as ?? "grok-main")) : inbox;

describe("Relay inbox page", () => {
  it("labels a failed refresh as saved data instead of claiming no messages exist", async () => {
    const page = boot(() => ({ ...inbox, conversations: [], refresh: { status: "failed" } }));
    await settle();
    const text = page.element("main").children.map(child => child.textContent).join(" ");
    assert.ok(text.includes("Could not refresh messages"));
    assert.ok(text.includes("No saved conversations"));
    assert.ok(!text.includes("No relay messages yet"));
  });

  it("opens a deep link's conversation as the receiving bot it names", async () => {
    const page = boot(tools, { "openai/deepLink": { url: "/conversations/alice?as=grok-support" } });
    await settle();
    assert.ok(page.toolCalls().some(call => isDeepStrictEqual(call, { name: "relay_inbox_conversation", arguments: { agent: "alice", as: "grok-support" } })));
    assert.ok(!page.toolCalls().some(call => isDeepStrictEqual(call, { name: "relay_inbox_conversation", arguments: { agent: "alice" } })));
  });

  it("leaves a legacy deep link's receiving bot to the server", async () => {
    // The server opens the bot that received that sender's newest message
    // (grok-routine.e2e.pglite.test.ts); the page must not pin a default.
    const page = boot(tools, { "openai/deepLink": { url: "/conversations/alice" } });
    await settle();
    assert.deepEqual(page.toolCalls().filter((call) => call.name === "relay_inbox_conversation"),
      [{ name: "relay_inbox_conversation", arguments: { agent: "alice" } }]);
  });

  it("asks the model to read and reply as the conversation's receiving bot", async () => {
    const page = boot(tools, { "openai/deepLink": { url: "/conversations/alice?as=grok-support" } });
    await settle();
    page.element("reply").fire("click");
    const message = page.sent.find((item) => item.method === "ui/message")!;
    const text = (message.params!.content as Array<{ text: string }>)[0]!.text;
    assert.ok(text.includes("alice as grok-support"));
    assert.ok(text.includes('as: "grok-support"'));
  });
});
