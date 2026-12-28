import { createContext, runInContext } from "node:vm";
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { afterEach, describe, it } from "node:test";
import { ARTIFACT_EDITOR_HTML } from "../src/mcp/artifact-app-html.js";
import { ARTIFACT_MAX_CONTENT_CHARS, ARTIFACT_MAX_CONTENT_JSON_BYTES, artifactSourceBytes } from "../src/mcp/artifact-limits.js";

// Ported from Cloud #7458 implementation head 41e5c8d84312311c84a1c1f54d468f996f236f29.
// The packaged script runs unchanged in a strict DOM, without a browser or external services.
type Rpc = { jsonrpc: string; id?: number; method?: string; params?: Record<string, unknown>; result?: unknown; error?: { code: number; message: string } };

/** Strict DOM: any HTML-parsing sink or executable element fails immediately. */
class Element {
  children: Element[] = [];
  attributes: Record<string, string> = {};
  listeners: Record<string, Array<() => void>> = {};
  private text = "";
  value = "";
  hidden = false;
  disabled = false;
  readOnly = false;
  className = "";
  type = "";
  scope = "";
  start = 1;
  styleCalls: string[][] = [];
  style = { setProperty: (key: string, value: string) => this.styleCalls.push([key, value]) };
  scrollHeight = 500;
  constructor(public tag = "div") {}
  set textContent(text: string) { this.text = text; this.children = []; }
  get textContent(): string { return this.text + this.children.map(child => child.textContent).join(""); }
  set innerHTML(_value: string) { throw new Error("HTML parsing is forbidden"); }
  set outerHTML(_value: string) { throw new Error("HTML parsing is forbidden"); }
  appendChild(child: Element) { this.children.push(child); return child; }
  replaceChildren() { this.text = ""; this.children = []; }
  setAttribute(key: string, value: string) { if (/^on/i.test(key)) throw new Error("Event attributes are forbidden"); this.attributes[key] = value; }
  addEventListener(name: string, fn: () => void) { (this.listeners[name] ??= []).push(fn); }
  fire(name: string) { if (name === "click" && this.disabled) return; for (const fn of this.listeners[name] ?? []) fn(); }
  focus() {}
  all(tag: string): Element[] { return this.children.flatMap(child => [...(child.tag === tag ? [child] : []), ...child.all(tag)]); }
}

/** Per-frame deterministic timers; no global timer replacement or wall-clock waits. */
class Clock {
  private now = 0;
  private nextId = 0;
  private tasks = new Map<number, { at: number; callback: () => void }>();
  setTimeout = (callback: () => void, delay = 0) => {
    const id = ++this.nextId;
    this.tasks.set(id, { at: this.now + Math.max(0, Number(delay) || 0), callback });
    return id;
  };
  clearTimeout = (id: number | null | undefined) => { if (id != null) this.tasks.delete(id); };
  async advance(milliseconds: number) {
    const end = this.now + milliseconds;
    let executions = 0;
    while (true) {
      const next = [...this.tasks].filter(([, task]) => task.at <= end)
        .sort(([a, x], [b, y]) => x.at - y.at || a - b)[0];
      if (!next) break;
      assert.ok(++executions < 10_000, "a timer loop must not hang the suite");
      const [id, task] = next;
      this.tasks.delete(id);
      this.now = task.at;
      task.callback();
      await settle();
    }
    this.now = end;
    await settle();
  }
}
// VM objects have different prototypes; compare their JSON wire representation.
const plain = (value: unknown) => JSON.parse(JSON.stringify(value));

const disposers: Array<() => void> = [];
function boot(options: { hold?: string[]; reject?: string[]; standalone?: boolean; context?: Record<string, unknown> } = {}) {
  const clock = new Clock();
  const elements = new Map<string, Element>();
  const element = (id: string) => elements.get(id) ?? elements.set(id, new Element()).get(id)!;
  for (const id of ["preview", "source", "edit", "reset", "return"]) element(id).disabled = true;
  element("source-pane").hidden = true;
  const sent: Rpc[] = [];
  const listeners: Array<(event: { source: unknown; data: Rpc }) => void> = [];
  const emit = (data: Rpc, source: unknown = parent) => listeners.forEach(listener => {
    context.messageHandler = listener;
    context.messageEvent = { source, data };
    // Interrupt synchronous parsing regressions, including catastrophic regex work.
    runInContext("messageHandler(messageEvent)", context, { timeout: 1000 });
  });
  const parent = { postMessage(message: Rpc) {
    sent.push(message);
    if (!message.method || message.id === undefined || options.hold?.includes(message.method)) return;
    const reply: Rpc = options.reject?.includes(message.method)
      ? { jsonrpc: "2.0", id: message.id, error: { code: -32000, message: "Host denied request" } }
      : { jsonrpc: "2.0", id: message.id, result: message.method === "ui/initialize" ? { hostContext: options.context ?? {} } : {} };
    queueMicrotask(() => emit(reply));
  } };
  const window: { parent: unknown; addEventListener: (type: string, listener: (event: { source: unknown; data: Rpc }) => void) => void } = {
    parent, addEventListener(type, listener) { if (type === "message") listeners.push(listener); },
  };
  if (options.standalone) window.parent = window;
  const root = new Element("html");
  const document = {
    documentElement: root, body: new Element("body"), getElementById: element,
    createTextNode: (text: string) => { const node = new Element("#text"); node.textContent = text; return node; },
    createElement: (tag: string) => {
      if (!/^(?:h[1-6]|p|span|button|code|pre|hr|blockquote|ol|ul|li|div|table|thead|tr|th|tbody|td|strong|em|del)$/.test(tag)) throw new Error(`Forbidden element ${tag}`);
      return new Element(tag);
    },
  };
  const script = /<script>([\s\S]*)<\/script>/.exec(ARTIFACT_EDITOR_HTML)![1]!;
  const context = createContext({ window, document, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout, queueMicrotask, URL, TextEncoder });
  runInContext(script, context, { timeout: 1000 });
  const load = (content: string, extra: Record<string, unknown> = {}) => emit({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: {
    structuredContent: { artifact: { artifact_id: "doc-1", title: "Review", format: "markdown", content, ...extra } },
  } });
  const edit = (value: string) => { element("edit").fire("click"); element("editor").value = value; element("editor").fire("input"); };
  const reply = (request: Rpc, result: unknown = {}) => emit({ jsonrpc: "2.0", id: request.id, result });
  disposers.push(() => emit({ jsonrpc: "2.0", id: 9999, method: "ui/resource-teardown" }));
  return { element, sent, emit, load, edit, reply, root, advance: (ms: number) => clock.advance(ms), requests: (method: string) => sent.filter(message => message.method === method) };
}
const settle = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };
const returned = (rpc: Rpc) => JSON.parse((rpc.params!.content as Array<{ text: string }>)[0]!.text.split("\n").slice(1).join("\n"));

afterEach(async () => { for (const dispose of disposers.splice(0)) dispose(); await settle(); });

describe("artifact editor MCP Apps bridge", () => {
  it("initializes with the MCP Apps protocol and follows host theme variables", async () => {
    const app = boot({ context: { theme: "dark", styles: { variables: { "--font-sans": "system-ui", bad: "ignored" } } } });
    await settle();
    assert.deepEqual(plain(app.requests("ui/initialize")[0]!.params), { protocolVersion: "2026-01-26", appInfo: { name: "agent-relay-artifact-editor", version: "1.0.0" }, appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] } });
    assert.equal((app.requests("ui/notifications/initialized")).length, 1);
    assert.equal(app.root.attributes["data-theme"], "dark");
    assert.deepEqual(plain(app.root.styleCalls), [["--font-sans", "system-ui"]]);
    assert.ok(app.requests("ui/notifications/size-changed").length > 0);
  });

  it("renders Markdown and switches among preview, source, and live edit preview", async () => {
    const app = boot(); await settle();
    app.load("# Heading\n\n**Bold** and *emphasis* with `code`.\n\n- [x] Done\n- [ ] Next\n\n> Quote\n\n| A | B |\n| --- | --- |\n| One | Two |\n\n~~~js\nlet n = 1;\n~~~");
    const preview = app.element("rendered");
    for (const tag of ["h1", "strong", "em", "code", "ul", "blockquote", "table", "th", "td", "pre"]) assert.ok(preview.all(tag).length > 0, tag);
    assert.ok((preview.textContent).includes("☑ Done"));
    app.element("source").fire("click");
    assert.equal(app.element("editor").readOnly, true);
    assert.equal(preview.hidden, true);
    app.edit("## Updated"); await app.advance(120);
    assert.equal(app.element("editor").readOnly, false);
    assert.equal(preview.all("h2")[0]!.textContent, "Updated");
    assert.equal(app.element("change").textContent, "Edited draft");
    app.element("reset").fire("click");
    assert.ok((app.element("editor").value).includes("# Heading"));
    assert.equal(app.element("change").textContent, "Original");
  });

  it("returns exact edited Unicode content and caller identity as document data", async () => {
    const app = boot(); await settle(); app.load("original");
    const content = "# Reviewed 🐑\n\n<script>alert('x')</script>\n\u0000\n```\nfile data\n```\n";
    app.edit(content); app.element("return").fire("click"); await settle();
    const message = app.requests("ui/message")[0]!;
    assert.equal(message.params!.role, "user");
    assert.deepEqual(plain(returned(message)), { type: "artifact-edit", artifact: { artifact_id: "doc-1", title: "Review", format: "markdown", content }, changed: true });
    assert.ok((app.element("status").textContent).includes("Edits returned"));
    assert.equal(app.element("return").disabled, true);
    assert.deepEqual(plain(app.requests("tools/call")), []);
  });

  it("preserves original line endings until a user edits, including after reset", async () => {
    const app = boot(); await settle(); const original = "# CRLF\r\n\r\nBody\rEnd"; app.load(original);
    // Real browsers normalize textarea.value; the untouched raw string is kept separately.
    app.element("editor").value = original.replace(/\r\n?/g, "\n");
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, original);
    app.edit("changed"); app.element("reset").fire("click");
    assert.equal(app.element("change").textContent, "Original");
  });

  it("keeps newer edits when an older snapshot is acknowledged and prevents duplicate sends", async () => {
    const app = boot({ hold: ["ui/message"] }); await settle(); app.load("original"); app.edit("first");
    app.element("return").fire("click"); app.element("return").fire("click");
    assert.equal((app.requests("ui/message")).length, 1);
    app.edit("newer"); app.reply(app.requests("ui/message")[0]!); await settle();
    assert.equal(app.element("editor").value, "newer");
    assert.ok((app.element("status").textContent).includes("newer edits"));
    assert.equal(app.element("return").disabled, false);
    app.element("return").fire("click");
    assert.equal(returned(app.requests("ui/message")[1]!).artifact.content, "newer");
  });

  for (const failure of ["denied", "error-result"]) it(`retains the draft and allows retry after a ${failure} return`, async () => {
    const app = boot(failure === "denied" ? { reject: ["ui/message"] } : { hold: ["ui/message"] });
    await settle(); app.load("original"); app.edit("keep me"); app.element("return").fire("click");
    if (failure === "error-result") app.reply(app.requests("ui/message")[0]!, { isError: true });
    await settle();
    assert.equal(app.element("editor").value, "keep me");
    assert.ok(!(app.element("status").textContent).includes("Edits returned"));
    assert.equal(app.element("return").disabled, false);
  });

  it("keeps a timed-out return unconfirmed, prevents duplicate posts, and accepts a late acknowledgement", async () => {
    const app = boot({ hold: ["ui/message"] }); await settle(); app.load("original"); app.edit("sent draft");
    app.element("return").fire("click"); await app.advance(300_000);
    assert.ok((app.element("status").textContent).includes("unconfirmed"));
    assert.equal(app.element("editor").value, "sent draft");
    app.element("return").fire("click");
    assert.equal((app.requests("ui/message")).length, 1);
    assert.equal(app.element("return").disabled, true);
    app.reply(app.requests("ui/message")[0]!); await settle();
    assert.ok((app.element("status").textContent).includes("Edits returned"));
    assert.equal(app.element("return").disabled, true);
    app.edit("next draft");
    assert.equal(app.element("return").disabled, false);
  });

  it("preserves a newer draft after an unconfirmed return is denied and retries only that newer source", async () => {
    const app = boot({ hold: ["ui/message"] }); await settle(); app.load("original"); app.edit("sent draft");
    app.element("return").fire("click");
    app.edit("newer local draft"); await app.advance(300_000);
    assert.ok(app.element("status").textContent.includes("unconfirmed"));
    assert.equal(app.element("editor").value, "newer local draft");
    assert.equal(app.element("return").disabled, true);
    const first = app.requests("ui/message")[0]!;
    app.emit({ jsonrpc: "2.0", id: first.id, error: { code: -32000, message: "Host declined the earlier edits" } });
    await settle();
    assert.equal(app.element("editor").value, "newer local draft");
    assert.equal(app.element("return").disabled, false);
    assert.equal(app.requests("ui/message").length, 1);
    app.element("return").fire("click");
    const second = app.requests("ui/message")[1]!;
    assert.equal(returned(second).artifact.content, "newer local draft");
    app.reply(second); await settle();
    assert.ok(app.element("status").textContent.includes("Edits returned"));
  });

  it("tears down a pending return without sending again or accepting its late acknowledgement", async () => {
    const app = boot({ hold: ["ui/message"] }); await settle(); app.load("original"); app.edit("keep this source");
    app.element("return").fire("click");
    const pending = app.requests("ui/message")[0]!;
    app.emit({ jsonrpc: "2.0", id: 700, method: "ui/resource-teardown" }); await settle();
    assert.equal(app.element("editor").value, "keep this source");
    assert.equal(app.element("return").disabled, true);
    assert.ok(app.element("status").textContent.includes("closed"));
    app.reply(pending); await app.advance(300_000);
    app.element("return").fire("click");
    assert.equal(app.requests("ui/message").length, 1);
    assert.ok(!app.element("status").textContent.includes("Edits returned"));
  });

  it("ignores other frames and invalid JSON-RPC, including spoofed acknowledgements", async () => {
    const app = boot({ hold: ["ui/message"] }); await settle();
    app.emit({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: { artifact: { title: "spoof", content: "bad", artifact_id: "x", format: "text" } } } }, {});
    app.emit({ jsonrpc: "1.0", method: "ui/notifications/tool-result", params: {} });
    assert.equal(app.element("return").disabled, true);
    app.load("trusted"); app.edit("draft"); app.element("return").fire("click");
    app.emit({ jsonrpc: "2.0", id: app.requests("ui/message")[0]!.id, result: {} }, {}); await settle();
    assert.equal(app.element("status").textContent, "Returning edits…");
  });

  it("does not overwrite local edits on duplicate or unrelated tool notifications", async () => {
    const app = boot(); await settle(); app.load("first"); app.edit("local"); app.load("replacement");
    assert.equal(app.element("editor").value, "local");
    app.emit({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { isError: true } });
    assert.equal(app.element("editor").value, "local");
  });

  it("reads JSON text fallback when structuredContent is unavailable", async () => {
    const app = boot(); await settle();
    app.emit({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { content: [{ type: "text", text: JSON.stringify({ artifact: { title: "Fallback", artifact_id: "f", content: "fallback source", format: "text" } }) }] } });
    assert.equal(app.element("editor").value, "fallback source");
  });

  it("rejects malformed and oversized results, and blocks oversized drafts without truncation", async () => {
    const app = boot(); await settle(); app.load("x".repeat(ARTIFACT_MAX_CONTENT_CHARS + 1));
    assert.equal(app.element("return").disabled, true);
    app.load("okay"); app.edit("x".repeat(ARTIFACT_MAX_CONTENT_CHARS + 1)); await app.advance(120);
    assert.equal(app.element("return").disabled, true);
    assert.equal((app.element("editor").value).length, ARTIFACT_MAX_CONTENT_CHARS + 1);
    assert.ok((app.element("rendered").textContent).includes("too large"));
    app.edit(""); app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, "");
  });

  it("rejects malformed tool-result fields before enabling the editor or return bridge", async () => {
    for (const extra of [
      { title: "" }, { title: "t".repeat(161) }, { title: 7 },
      { artifact_id: "" }, { artifact_id: "i".repeat(129) }, { artifact_id: null },
      { content: 7 }, { format: "html" },
    ]) {
      const app = boot(); await settle(); app.load("source", extra);
      assert.equal(app.element("return").disabled, true);
      assert.equal(app.element("edit").disabled, true);
      assert.ok(app.element("status").textContent.includes("No valid artifact"));
      assert.deepEqual(app.requests("ui/message"), []);
    }
  });

  it("handles standalone use, initialization failure, cancellation, ping, and teardown", async () => {
    const standalone = boot({ standalone: true }); assert.deepEqual(plain(standalone.sent), []);
    assert.ok((standalone.element("status").textContent).includes("MCP Apps host"));
    const failed = boot({ reject: ["ui/initialize"] }); await settle(); failed.load("document");
    assert.equal(failed.element("return").disabled, true);
    const app = boot(); await settle(); app.load("document");
    app.emit({ jsonrpc: "2.0", method: "ui/notifications/tool-cancelled", params: {} });
    assert.ok((app.element("status").textContent).includes("cancelled"));
    app.emit({ jsonrpc: "2.0", id: 901, method: "ping" });
    assert.ok((app.sent).some(value => isDeepStrictEqual(plain(value), { jsonrpc: "2.0", id: 901, result: {} })));
    app.emit({ jsonrpc: "2.0", id: 902, method: "unsupported" });
    assert.equal(app.sent.find(message => message.id === 902)!.error!.code, -32601);
    app.emit({ jsonrpc: "2.0", id: 903, method: "ui/resource-teardown" });
    assert.equal(app.element("return").disabled, true);
    assert.ok((app.sent).some(value => isDeepStrictEqual(plain(value), { jsonrpc: "2.0", id: 903, result: {} })));
  });
});

describe("artifact Markdown safety", () => {
  for (const [index, rule] of ["---", "--- | --- | ---"].entries()) {
    for (const prefix of ["", "Intro\n"]) it(`keeps mismatched table columns literal ${index}: ${rule} (${prefix ? "after paragraph" : "at document start"})`, async () => {
      const content = prefix + "A | B\n" + rule + "\nUse A | B | C";
      const app = boot(); await settle(); app.load(content);
      const preview = app.element("rendered");
      assert.equal(preview.all("table").length, 0);
      if (rule === "---") assert.equal(preview.all("hr").length, 1);
      assert.ok(preview.textContent.includes("Use A | B | C"));
      assert.ok(preview.all("p")[0]!.textContent.includes(prefix + "A | B"));
      app.element("source").fire("click");
      assert.equal(app.element("editor").value, content);
      app.element("return").fire("click"); await settle();
      assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
    });
  }

  for (const [index, prefix, delimiter, tag] of [
    [0, "Set user_id to ", "_", "em"],
    [1, "Set user__id to ", "__", "strong"],
    [2, "Set Δ_名 to ", "_", "em"],
    [3, "Use _word_id and ", "_", "em"],
  ] as const) it(`keeps identifier underscores from consuming later emphasis ${index}`, async () => {
    const content = prefix + delimiter + "required" + delimiter + ".";
    const app = boot(); await settle(); app.load(content);
    const preview = app.element("rendered");
    assert.equal(preview.textContent, prefix + "required.");
    assert.deepEqual(plain(preview.all(tag).map(node => node.textContent)), ["required"]);
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
  });

  it("bounds rescanning after a rejected identifier delimiter near the source limit", async () => {
    const content = "name_" + " ".repeat(48_000) + "_required_";
    assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
    const app = boot(); await settle(); app.load(content);
    assert.equal(app.element("rendered").all("em")[0]!.textContent, "required");
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
  });

  for (const [index, table, row] of [
    [0, "A | B\n--- | ---\n", "Use A | B | C"],
    [1, "| A | B |\n| --- | --- |\n| one | two |\n", "| Use A | B | C |"],
  ] as const) it(`keeps overwide body rows visible after a valid table ${index}`, async () => {
    const content = table + row;
    const app = boot(); await settle(); app.load(content);
    const preview = app.element("rendered");
    assert.equal(preview.all("table").length, 1);
    assert.ok(preview.all("p").some(node => node.textContent === row));
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
  });

  it("keeps dense identifier prose inside the preview node budget", async () => {
    const content = "Set max_retry_count and min_delay_ms in cfg. ".repeat(1000);
    assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
    const app = boot(); await settle(); app.load(content);
    assert.equal(app.element("rendered").all("p").length, 1);
    assert.equal(app.element("rendered").textContent, content);
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
  });

  it("parses later Markdown inside rejected underscore spans without opening links automatically", async () => {
    const app = boot(); await settle();
    app.load("snake_case *x* and `code` [docs](https://example.com/docs) more_");
    const preview = app.element("rendered");
    assert.deepEqual(plain(preview.all("em").map(node => node.textContent)), ["x"]);
    assert.deepEqual(plain(preview.all("code").map(node => node.textContent)), ["code"]);
    assert.equal(app.requests("ui/open-link").length, 0);
    preview.all("button")[0]!.fire("click"); await settle();
    assert.deepEqual(plain(app.requests("ui/open-link")[0]!.params), { url: "https://example.com/docs" });
  });

  it("preserves escaped pipes in table cells and at their boundaries", async () => {
    const app = boot(); await settle();
    app.load("| Expression | Meaning |\n| --- | --- |\n| A \\| B | Bitwise OR |\n| \\|start | end\\| |");
    assert.deepEqual(plain(app.element("rendered").all("td").map(node => node.textContent)), ["A | B", "Bitwise OR", "|start", "end|"]);
  });

  it("does not treat inline triple ticks as a fence or consume following blocks", async () => {
    const app = boot(); await settle();
    app.load("\x60\x60\x60example\x60\x60\x60\n\n## Next heading\n\nFollowing paragraph.");
    assert.ok((app.element("rendered").textContent).includes("\x60\x60\x60example\x60\x60\x60"));
    assert.equal((app.element("rendered").all("pre")).length, 0);
    assert.equal(app.element("rendered").all("h2")[0]!.textContent, "Next heading");
  });

  for (const [index, following] of ["## Choose A | B", "> Quote A | B", "- Item A | B", "~~~text\nA | B\n~~~"].entries()) it(`stops a table before another block ${index}`, async () => {
    const app = boot(); await settle();
    app.load("| A | B |\n| --- | --- |\n| one | two |\n" + following);
    assert.deepEqual(plain(app.element("rendered").all("td").map(node => node.textContent)), ["one", "two"]);
    assert.ok((app.element("rendered").textContent).includes("A | B"));
  });

  it("opens balanced-parenthesis URLs through the host and leaves unbalanced/overlong destinations literal", async () => {
    const app = boot(); await settle();
    app.load("[API reference](https://example.com/API_(v2)) [nested](https://example.com/a(b(c)d)) [unclosed](https://example.com/a(b) [long](https://example.com/" + "x".repeat(2050) + ")");
    const links = app.element("rendered").all("button");
    assert.deepEqual(plain(links.map(node => node.textContent)), ["API reference", "nested"]);
    links[0]!.fire("click"); await settle();
    assert.deepEqual(plain(app.requests("ui/open-link")[0]!.params), { url: "https://example.com/API_(v2)" });
  });

  it("enforces the encoded-source budget for multibyte and escaped drafts without truncating them", async () => {
    for (const content of ["界".repeat(17000), '"'.repeat(24576), "\u0000".repeat(8192)]) {
      const app = boot(); await settle(); app.load("original"); app.edit(content); await app.advance(120);
      assert.ok(content.length < ARTIFACT_MAX_CONTENT_CHARS);
      assert.ok(artifactSourceBytes(content) > ARTIFACT_MAX_CONTENT_JSON_BYTES);
      assert.equal(app.element("return").disabled, true);
      assert.equal(app.element("editor").value, content);
      assert.ok((app.element("change").textContent).includes("48 KiB"));
    }
  });

  for (const [index, content] of ["x".repeat(49150), "界".repeat(16383), '"'.repeat(24575), "\u0000".repeat(8191)].entries()) it(`returns exact source at encoded boundary ${index}`, async () => {
    const app = boot(); await settle(); app.load(content, { format: "text" });
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
  });

  it("preserves literal trailing hashes and underscores inside identifiers", async () => {
    const app = boot(); await settle();
    app.load("# C#\n\n## foo#\n\n### Closing hashes ###\n\nuser_id_with_suffix and café_id_suffix and user__id__suffix.\n\n_emphasis_ and __strong__.");
    const preview = app.element("rendered");
    assert.equal(preview.all("h1")[0]!.textContent, "C#");
    assert.equal(preview.all("h2")[0]!.textContent, "foo#");
    assert.equal(preview.all("h3")[0]!.textContent, "Closing hashes");
    assert.ok((preview.textContent).includes("user_id_with_suffix and café_id_suffix and user__id__suffix."));
    assert.deepEqual(plain(preview.all("em").map(node => node.textContent)), ["emphasis"]);
    assert.deepEqual(plain(preview.all("strong").map(node => node.textContent)), ["strong"]);
  });

  it("renders a heading with a long internal whitespace run without regex backtracking", async () => {
    const app = boot(); await settle();
    const label = "x" + " ".repeat(40_000) + "y";
    app.load("# " + label);
    assert.equal(app.element("rendered").all("h1")[0]!.textContent, label);
  });

  for (const separator of ["\u2028", "\u2029"]) {
    for (const [name, tag, content] of [
      ["heading", "h1", "# " + " ".repeat(48_000) + separator],
      ["list", "li", "- " + " ".repeat(48_000) + separator],
      ["fence", "pre", "~~~" + "~".repeat(48_000) + separator],
    ] as const) it(`bounds ${name} parsing with U+${separator.charCodeAt(0).toString(16)}`, async () => {
      assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
      const app = boot(); await settle();
      // load() has a 1 s VM timeout; tag assertions also catch old parsing on faster engines.
      app.load(content);
      assert.equal(app.element("rendered").all(tag).length, 1);
      app.element("source").fire("click");
      assert.equal(app.element("editor").value, content);
      app.element("return").fire("click"); await settle();
      assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
    });

    it(`bounds a later list row with U+${separator.charCodeAt(0).toString(16)}`, async () => {
      const content = "- First item\n- " + " ".repeat(48_000) + separator;
      assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
      const app = boot(); await settle(); app.load(content);
      assert.equal(app.element("rendered").all("li").length, 2);
      assert.equal(app.element("rendered").all("li")[0]!.textContent, "First item");
      app.element("source").fire("click");
      assert.equal(app.element("editor").value, content);
      app.element("return").fire("click"); await settle();
      assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
    });
  }

  for (const [index, pattern] of ["[a](", "`a", "**a"].entries()) it(`bounds repeated unclosed inline delimiter ${index}`, async () => {
    const app = boot(); await settle();
    app.load(pattern.repeat(Math.floor(ARTIFACT_MAX_CONTENT_CHARS / pattern.length)));
    assert.ok(app.element("rendered").textContent.length > 0);
    assert.equal(app.element("return").disabled, false);
  });

  it("renders raw HTML, script terminators, SVG, event handlers and code fences as inert text", async () => {
    const app = boot(); await settle();
    const payload = '<script>globalThis.pwned=1</script>\n<img src=x onerror=alert(1)>\n<svg onload=alert(1)>\n\n```html\n</script><script>alert(1)</script>\n```';
    app.load(payload, { title: '<img src=x onerror="alert(1)">' });
    assert.ok((app.element("title").textContent).includes("<img"));
    assert.ok((app.element("rendered").textContent).includes('<img src=x onerror=alert(1)>'));
    assert.equal(app.element("rendered").all("code")[0]!.textContent, "</script><script>alert(1)</script>");
    assert.doesNotMatch(ARTIFACT_EDITOR_HTML, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|<script\s+src=/);
  });

  it("blocks executable and relative links, never fetches images, and opens safe links only after a click", async () => {
    const app = boot(); await settle();
    app.load('[bad](javascript:alert) [data](data:text/html,x) [relative](//evil.test) [file](file:///tmp/x) [encoded](java&#x73;cript:alert) ![Tracker](https://tracker.test/pixel) [safe](https://example.com/a?b=1&c=2)');
    const links = app.element("rendered").all("button");
    assert.equal((links).length, 1);
    assert.ok((app.element("rendered").textContent).includes("[Image: Tracker]"));
    assert.deepEqual(plain(app.requests("ui/open-link")), []);
    links[0]!.fire("click"); await settle();
    assert.deepEqual(plain(app.requests("ui/open-link")[0]!.params), { url: "https://example.com/a?b=1&c=2" });
  });

  it("keeps plain text literal and handles delimiter-heavy input without recursive token growth", async () => {
    const app = boot(); await settle(); app.load("# Not a heading\n<script>x</script>", { format: "text" });
    assert.deepEqual(plain(app.element("rendered").all("h1")), []);
    assert.ok((app.element("rendered").all("pre")[0]!.textContent).includes("# Not a heading"));
    const markdown = boot(); await settle(); markdown.load("[".repeat(ARTIFACT_MAX_CONTENT_CHARS));
    assert.equal((markdown.element("rendered").textContent).length, ARTIFACT_MAX_CONTENT_CHARS);
  });

  it("bounds DOM expansion for wide sparse tables and retains the complete editable source", async () => {
    const app = boot(); await settle();
    const content = Array(1000).fill("A").join("|") + "\n" + Array(1000).fill("---").join("|") + "\n" + "|\n".repeat(10000);
    assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
    app.load(content);
    assert.ok((app.element("rendered").textContent).includes("too complex to preview"));
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
    app.edit("# Simpler draft"); await app.advance(120);
    assert.equal(app.element("rendered").all("h1")[0]!.textContent, "Simpler draft");
  });
});

// Preview is a Markdown subset; Source/Return must preserve all formatting syntax.
describe("artifact delimiter and list fidelity", () => {
  async function roundtrip(content: string, check: (preview: Element) => void) {
    const app = boot(); await settle(); app.load(content);
    check(app.element("rendered"));
    app.element("source").fire("click");
    assert.equal(app.element("editor").value, content);
    app.element("return").fire("click"); await settle();
    assert.equal(returned(app.requests("ui/message")[0]!).artifact.content, content);
    assert.equal(app.requests("tools/call").length, 0);
  }
  for (const content of [
    "**/*.ts", "src/**/*.ts", "***x***",
    "2 * 3 * 4", "a ** b ** c", "*.ts and *.js", "( _ x _ )", "a ~~ b ~~ c",
    "a _\tword_ b", "a *word\u00a0* b", "a ~~\u2028word~~ b",
  ]) it(`keeps literal operator and delimiter-run examples: ${JSON.stringify(content)}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.textContent, content);
      for (const tag of ["em", "strong", "del"]) assert.equal(preview.all(tag).length, 0);
    });
  });
  it("continues to real emphasis after a rejected operator without splitting literal runs", async () => {
    await roundtrip("2 * 3 * 4 then **required** and _ready_ and ~~old~~", preview => {
      assert.equal(preview.textContent, "2 * 3 * 4 then required and ready and old");
      assert.equal(preview.all("strong")[0]!.textContent, "required");
      assert.equal(preview.all("em")[0]!.textContent, "ready");
      assert.equal(preview.all("del")[0]!.textContent, "old");
    });
  });
  it("keeps dense formulas and globs within the unchanged preview node budget", async () => {
    const content = "2 * 3 * 4 and *.ts or *.js; ".repeat(1500);
    assert.ok(artifactSourceBytes(content) < ARTIFACT_MAX_CONTENT_JSON_BYTES);
    await roundtrip(content, preview => {
      assert.equal(preview.all("p").length, 1);
      assert.equal(preview.textContent, content);
    });
  });
  for (const start of [1000001, 999999999]) it(`preserves ordered-list start ${start}`, async () => {
    await roundtrip(`${start}. first\n${start + 1}. second`, preview => {
      assert.equal(preview.all("ol")[0]!.start, start);
      assert.equal(preview.all("li").length, start === 999999999 ? 1 : 2);
      if (start === 999999999) assert.ok(preview.textContent.includes("1000000000. second"));
    });
  });
  for (const content of ["1000000000. outside the marker bound", "The total was\n2000000. Then more"]) it(`keeps non-list numbers literal: ${JSON.stringify(content)}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.all("ol").length, 0);
      assert.equal(preview.all("p").length, 1);
      assert.equal(preview.textContent, content);
    });
  });
  it("retains supported paragraph interruption by a list beginning at one", async () => {
    await roundtrip("Intro\n1. First", preview => {
      assert.equal(preview.all("p")[0]!.textContent, "Intro");
      assert.equal(preview.all("ol")[0]!.start, 1);
      assert.equal(preview.all("li")[0]!.textContent, "First");
    });
  });
  for (const content of ["~~~ delete prod ~~~\nnext", "~~~x"]) it(`keeps fence information exact in Source and Return: ${JSON.stringify(content)}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.all("pre").length, 1);
      assert.equal(preview.all("code")[0]!.textContent, content.includes("\n") ? "next" : "");
    });
  });
  it("retains destinations in source while preview uses labels and image placeholders", async () => {
    await roundtrip("[](https://e.com) [a](https://e.com) ![](secret)", preview => {
      assert.equal(preview.all("button").length, 2);
      assert.equal(preview.textContent, " a [Image: ]");
    });
  });
  it("retains explicit list markers in source while the preview numbers consecutive items", async () => {
    await roundtrip("1. a\n5. b", preview => {
      assert.equal(preview.all("ol")[0]!.start, 1);
      assert.equal(JSON.stringify(preview.all("li").map(node => node.textContent)), '["a","b"]');
    });
  });
  for (const [content, tag, text] of [
    ["# Learn C #", "h1", "Learn C"], ["C:\\_dir", "p", "C:_dir"], ["__init__", "strong", "init"],
  ] as const) it(`retains formatted syntax in source: ${JSON.stringify(content)}`, async () => {
    await roundtrip(content, preview => assert.equal(preview.all(tag)[0]!.textContent, text));
  });
  it("explains that Preview formats syntax and Source contains the exact text", () => {
    assert.ok(ARTIFACT_EDITOR_HTML.includes("Markdown formatting can hide"));
    assert.ok(ARTIFACT_EDITOR_HTML.includes("Use Source to review exact text"));
  });
  it("keeps supported emphasis beside punctuation", async () => {
    await roundtrip("(*ready*) and [**set**]", preview => {
      assert.equal(preview.textContent, "(ready) and [set]");
      assert.equal(preview.all("em")[0]!.textContent, "ready");
      assert.equal(preview.all("strong")[0]!.textContent, "set");
    });
  });
  it("retains exact source for unspaced arithmetic that is valid Markdown", async () => {
    await roundtrip("2*3*4 and x**2**y", preview => {
      assert.equal(preview.textContent, "234 and x2y");
      assert.equal(preview.all("em")[0]!.textContent, "3");
      assert.equal(preview.all("strong")[0]!.textContent, "2");
    });
  });
  it("retains exact source for separated path globs that are valid Markdown", async () => {
    await roundtrip("src/*/lib/*.ts", preview => {
      assert.equal(preview.textContent, "src//lib/.ts");
      assert.equal(preview.all("em")[0]!.textContent, "/lib/");
    });
  });
  it("allows a zero-padded numeric start of one to interrupt a paragraph", async () => {
    await roundtrip("Intro\n01. First", preview => {
      assert.equal(preview.all("p")[0]!.textContent, "Intro");
      assert.equal(preview.all("ol")[0]!.start, 1);
      assert.equal(preview.all("li")[0]!.textContent, "First");
    });
  });

  for (const content of ["a*.*", "test*.ts and test*.js", "foo*.ts bar*.js", "x~~.~~", "test**.ts and test**.js", "é*.ts and é*.js", "*a.*word", "word*𐄀*"]) it(`keeps punctuation-flanked glob markers literal: ${content}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.textContent, content);
      for (const tag of ["em", "strong", "del"]) assert.equal(preview.all(tag).length, 0);
    });
  });
  for (const [content, visible, code] of [
    ["Use *.ts or `*.js`", "Use *.ts or *.js", "*.js"],
    ["Use *text `a*b` end*", "Use *text a*b end*", "a*b"],
    ["**text `code` end**", "**text code end**", "code"],
    ["prefix _text `code` end_", "prefix _text code end_", "code"],
    ["~~text `code` end~~", "~~text code end~~", "code"],
  ] as const) it(`keeps code ahead of crossing emphasis: ${content}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.textContent, visible);
      assert.equal(preview.all("code")[0]!.textContent, code);
      for (const tag of ["em", "strong", "del"]) assert.equal(preview.all(tag).length, 0);
    });
  });
  it("keeps adjacent standalone code and emphasis supported", async () => {
    await roundtrip("`a*b` then *done*", preview => {
      assert.equal(preview.textContent, "a*b then done");
      assert.equal(preview.all("code")[0]!.textContent, "a*b");
      assert.equal(preview.all("em")[0]!.textContent, "done");
    });
  });
  for (const [content, visible] of [[String.raw`*a\*`, "*a*"], [String.raw`**a\**`, "**a**"], [String.raw`~~a\~~`, "~~a~~"]] as const) it(`does not use an escaped delimiter to close emphasis: ${content}`, async () => {
    await roundtrip(content, preview => {
      assert.equal(preview.textContent, visible);
      for (const tag of ["em", "strong", "del"]) assert.equal(preview.all(tag).length, 0);
    });
  });
  it("supports punctuation at the edge of otherwise valid emphasis", async () => {
    await roundtrip("*“ok”*", preview => {
      assert.equal(preview.all("em")[0]!.textContent, "“ok”");
      assert.equal(preview.textContent, "“ok”");
    });
  });
  it("keeps indented prose outside the documented code-block subset", async () => {
    await roundtrip("    y = a*b*c", preview => {
      assert.equal(preview.all("pre").length, 0);
      assert.equal(preview.textContent, "    y = abc");
      assert.equal(preview.all("em")[0]!.textContent, "b");
    });
  });

});
