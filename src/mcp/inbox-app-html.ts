// The Relay inbox MCP App page. Self-contained (no network, no external
// scripts): it talks to ChatGPT over the MCP Apps postMessage JSON-RPC bridge,
// renders the first tool result, then refreshes through app-only tools.
// Relay message text is untrusted: it is only ever assigned via textContent.
export const RELAY_INBOX_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relay inbox</title>
<style>
  :root {
    --bg: var(--color-background-primary, #ffffff);
    --bg2: var(--color-background-secondary, #f4f4f5);
    --fg: var(--color-text-primary, #18181b);
    --muted: var(--color-text-secondary, #71717a);
    --line: var(--color-border-primary, #e4e4e7);
    --accent: var(--color-text-info, #2563eb);
    --mine: var(--color-background-info, #e0ecff);
    color-scheme: light dark;
  }
  :root[data-theme="dark"] {
    --bg: var(--color-background-primary, #18181b);
    --bg2: var(--color-background-secondary, #27272a);
    --fg: var(--color-text-primary, #fafafa);
    --muted: var(--color-text-secondary, #a1a1aa);
    --line: var(--color-border-primary, #3f3f46);
    --accent: var(--color-text-info, #60a5fa);
    --mine: var(--color-background-info, #1e3a5f);
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg); font: 14px/1.45 var(--font-sans, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif); }
  header { display: flex; align-items: center; gap: 8px; padding: 12px 16px; border-bottom: 1px solid var(--line); position: sticky; top: 0; background: var(--bg); }
  header h1 { font-size: 15px; margin: 0; font-weight: 600; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sub { color: var(--muted); font-size: 12px; }
  button { font: inherit; color: var(--fg); background: var(--bg2); border: 1px solid var(--line); border-radius: 8px; padding: 4px 10px; cursor: pointer; }
  button.link { background: none; border: none; color: var(--accent); padding: 4px 6px; }
  button:disabled { opacity: .5; cursor: default; }
  #back { font-size: 20px; line-height: 1; padding: 2px 6px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 8px 16px 0; }
  .chip { font-size: 12px; color: var(--muted); border: 1px solid var(--line); border-radius: 999px; padding: 1px 8px; }
  ul { list-style: none; margin: 0; padding: 8px 8px 16px; }
  li.conv { display: grid; grid-template-columns: 1fr auto; gap: 2px 8px; padding: 10px; border-radius: 10px; cursor: pointer; }
  li.conv:hover, li.conv:focus { background: var(--bg2); outline: none; }
  .peer { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .when { color: var(--muted); font-size: 12px; white-space: nowrap; }
  .preview { grid-column: 1 / -1; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .empty { padding: 32px 16px; color: var(--muted); text-align: center; }
  .thread { padding: 12px 16px 24px; display: flex; flex-direction: column; gap: 8px; }
  .msg { max-width: 85%; padding: 8px 12px; border-radius: 12px; background: var(--bg2); white-space: pre-wrap; overflow-wrap: anywhere; }
  .msg.mine { align-self: flex-end; background: var(--mine); }
  .meta { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .note { padding: 0 16px; color: var(--muted); font-size: 12px; }
  #status { padding: 6px 16px; color: var(--muted); font-size: 12px; min-height: 1em; }
</style>
</head>
<body>
<header>
  <button id="back" class="link" hidden aria-label="Back to inbox">&larr;</button>
  <h1 id="title">Relay inbox</h1>
  <button id="watch" hidden>Watch live</button>
  <button id="reply" hidden>Reply in chat</button>
</header>
<div id="chips" class="chips"></div>
<main id="main"><div class="empty">Loading&hellip;</div></main>
<div id="status" role="status"></div>
<script>
(function () {
  "use strict";
  var REFRESH_MS = 5000;
  // nav increments on every navigation; a response from an older navigation is dropped.
  var seq = 0, nav = 0, pending = {}, connected = false, state = { page: "inbox", peer: null, agent: null, data: null, pendingPeer: null, pendingAgent: null }, timer = null, inflight = false;
  var $ = function (id) { return document.getElementById(id); };
  function send(message) { window.parent.postMessage(Object.assign({ jsonrpc: "2.0" }, message), "*"); }
  function request(method, params, timeoutMs) {
    if (window.parent === window) return Promise.reject(new Error("Open this app in ChatGPT."));
    var id = ++seq;
    return new Promise(function (resolve, reject) {
      var t = setTimeout(function () { delete pending[id]; reject(new Error(method + " timed out")); }, timeoutMs || 15000);
      pending[id] = { resolve: resolve, reject: reject, timer: t };
      send({ id: id, method: method, params: params || {} });
    });
  }
  function notify(method, params) { send({ method: method, params: params || {} }); }
  window.addEventListener("message", function (event) {
    var message = event.data;
    if (event.source !== window.parent || !message || message.jsonrpc !== "2.0") return;
    if (!message.method && message.id != null) {
      var p = pending[message.id];
      if (!p) return;
      delete pending[message.id]; clearTimeout(p.timer);
      if (message.error) p.reject(new Error(message.error.message)); else p.resolve(message.result);
      return;
    }
    if (message.method && message.id != null) {
      if (message.method === "ui/resource-teardown") { stop(); send({ id: message.id, result: {} }); return; }
      if (message.method === "ping") { send({ id: message.id, result: {} }); return; }
      send({ id: message.id, error: { code: -32601, message: "Unsupported app method: " + message.method } });
      return;
    }
    if (message.method === "ui/notifications/tool-result") onToolResult(message.params || {});
    else if (message.method === "ui/notifications/host-context-changed") applyHost(message.params || {});
  });

  function el(tag, cls, text) { var node = document.createElement(tag); if (cls) node.className = cls; if (text != null) node.textContent = String(text); return node; }
  function when(iso) {
    if (!iso) return "";
    var then = Date.parse(iso); if (isNaN(then)) return "";
    var s = Math.round((Date.now() - then) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return new Date(then).toLocaleDateString();
  }
  function status(text) { $("status").textContent = text || ""; }
  function chips(data) {
    var box = $("chips"); box.replaceChildren();
    if (!data) return;
    if (data.agent) box.appendChild(el("span", "chip", "As " + data.agent));
    var settings = data.settings || {};
    if (settings.deliveryPaused) box.appendChild(el("span", "chip", "Delivery paused"));
    if (settings.allowlist) box.appendChild(el("span", "chip", settings.allowlist.length ? "Only " + settings.allowlist.join(", ") : "No agents allowed"));
  }

  function renderInbox(data) {
    state.page = "inbox"; state.peer = null; state.agent = null; state.data = data;
    $("title").textContent = "Relay inbox"; $("back").hidden = true; $("watch").hidden = true; $("reply").hidden = true;
    chips(data);
    var main = $("main"); main.replaceChildren();
    var stale = data && data.refresh && data.refresh.status === "failed";
    if (stale) main.appendChild(el("p", "note", "Could not refresh messages. Showing saved conversations; new messages may be waiting."));
    var conversations = (data && data.conversations) || [];
    if (!conversations.length) {
      main.appendChild(el("div", "empty", stale ? "No saved conversations to show." : "No relay messages yet. When another agent messages " + ((data && data.agent) || "your agent") + ", it shows up here."));
      return;
    }
    var list = el("ul");
    conversations.forEach(function (c) {
      var item = el("li", "conv"); item.tabIndex = 0; item.setAttribute("role", "button");
      item.appendChild(el("span", "peer", c.peer));
      item.appendChild(el("span", "when", when(c.lastAt)));
      item.appendChild(el("span", "preview", c.lastSummary));
      var open = function () { openConversation(c.peer, c.agent); };
      item.addEventListener("click", open);
      item.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      list.appendChild(item);
    });
    main.appendChild(list);
  }

  function renderConversation(data) {
    state.page = "conversation"; state.peer = data.peer; state.agent = data.agent; state.data = data;
    $("title").textContent = data.peer; $("back").hidden = false; $("reply").hidden = !!data.blocked;
    $("watch").hidden = !data.observerUrl;
    var main = $("main"); main.replaceChildren();
    if (data.blocked) {
      main.appendChild(el("div", "empty", "Messages from " + data.peer + " are hidden because only listed agents can wake this chat. Change this in the Agent Relay settings."));
      return;
    }
    if (data.refresh && data.refresh.status === "failed") main.appendChild(el("p", "note", "Could not refresh messages. Showing saved messages; new messages may be waiting."));
    if (!data.includesReplies) main.appendChild(el("p", "note", "Showing messages you received. Replies appear here when this connector can read conversations."));
    var thread = el("div", "thread");
    (data.messages || []).forEach(function (m) {
      var bubble = el("div", "msg" + (m.mine ? " mine" : ""), m.text);
      bubble.appendChild(el("div", "meta", (m.mine ? "You" : (m.from || data.peer)) + " · " + when(m.at)));
      thread.appendChild(bubble);
    });
    if (!(data.messages || []).length) thread.appendChild(el("div", "empty", "No messages in this conversation yet."));
    main.appendChild(thread);
  }

  function render(data) {
    if (!data) return;
    if (data.page === "conversation") renderConversation(data); else renderInbox(data);
  }
  function onToolResult(params) {
    var data = params.structuredContent;
    if (!data) return;
    if (data.page === "inbox" && state.pendingPeer) { var peer = state.pendingPeer, pendingAgent = state.pendingAgent; state.pendingPeer = null; state.pendingAgent = null; state.data = data; chips(data); openConversation(peer, pendingAgent); return; }
    // A deep link already opened a conversation; the entrypoint's inbox result must not replace it.
    if (data.page === "inbox" && state.page === "conversation") { chips(data); return; }
    render(data);
  }
  function call(name, args) {
    return request("tools/call", { name: name, arguments: args || {} }).then(function (result) {
      if (result && result.isError) throw new Error(((result.content || [])[0] || {}).text || "Request failed");
      return result && result.structuredContent;
    });
  }
  function showInbox() {
    var token = ++nav;
    call("relay_inbox_refresh", {}).then(function (data) { if (token === nav) renderInbox(data); }).catch(function (error) { status(error.message); });
  }
  function openConversation(peer, agent) {
    status("");
    var token = ++nav;
    var args = { agent: peer }; if (agent) args.as = agent;
    call("relay_inbox_conversation", args).then(function (data) {
      if (token !== nav) return;
      renderConversation(data);
      request("ui/update-model-context", { content: [{ type: "text", text: "The user is viewing their Agent Relay conversation with " + peer + " as " + data.agent + ". Reply with send_relay_message using that identity only if they ask.", annotations: { audience: ["assistant"] } }] }).catch(function () {});
    }).catch(function (error) { status(error.message); });
  }
  function refresh() {
    if (!connected || inflight || document.visibilityState === "hidden") return;
    inflight = true;
    var token = nav, peer = state.page === "conversation" ? state.peer : null;
    var args = { agent: peer }; if (state.agent) args.as = state.agent;
    var p = peer ? call("relay_inbox_conversation", args) : call("relay_inbox_refresh", {});
    p.then(function (data) {
      // Skip a refresh that finished after the user navigated elsewhere.
      if (token !== nav || !data || data.page !== state.page || (peer && data.peer !== state.peer)) return;
      render(data); status("");
    })
      .catch(function (error) { status("Could not refresh: " + error.message); })
      .then(function () { inflight = false; });
  }
  function stop() { if (timer) clearInterval(timer); timer = null; }

  function linkAgent(query) {
    var found = null;
    (query || "").split("&").forEach(function (part) {
      var eq = part.indexOf("=");
      if (eq > 0 && part.slice(0, eq) === "as") { try { found = decodeURIComponent(part.slice(eq + 1)) || null; } catch (e) { found = null; } }
    });
    return found;
  }
  function applyDeepLink(link) {
    var url = link && typeof link.url === "string" ? link.url : null;
    if (!url) return;
    // /conversations/<sender>[?as=<receiving bot>]. One sender can message
    // several bots on a shared grant, so the receiving bot is part of the
    // conversation. For a legacy link without it, the server opens the bot
    // that received that sender's newest message.
    var match = /^\\/conversations\\/([^/?#]+)(?:\\?([^#]*))?/.exec(url);
    if (match) {
      var peer = decodeURIComponent(match[1]);
      var as = linkAgent(match[2]);
      if (connected) openConversation(peer, as); else { state.pendingPeer = peer; state.pendingAgent = as; }
    } else if (connected && state.page !== "inbox") {
      showInbox();
    }
  }
  function applyHost(context) {
    if (context.theme === "dark" || context.theme === "light") document.documentElement.setAttribute("data-theme", context.theme);
    var variables = context.styles && context.styles.variables;
    if (variables && typeof variables === "object") Object.keys(variables).forEach(function (key) {
      if (/^--[a-z0-9-]+$/.test(key) && typeof variables[key] === "string") document.documentElement.style.setProperty(key, variables[key]);
    });
    if (context["openai/deepLink"]) applyDeepLink(context["openai/deepLink"]);
  }

  $("back").addEventListener("click", showInbox);
  $("watch").addEventListener("click", function () {
    if (state.data && state.data.observerUrl) request("ui/open-link", { url: state.data.observerUrl }).catch(function (error) { status(error.message); });
  });
  $("reply").addEventListener("click", function () {
    if (!state.peer) return;
    // Name the receiving bot: on a shared grant a call without as reads and
    // replies as the grant's default identity, not this conversation's bot.
    var text = state.agent
      ? "Read my Agent Relay conversation with " + state.peer + " as " + state.agent + " and draft a reply for me to approve. Pass as: " + JSON.stringify(state.agent) + " when reading and when sending the reply."
      : "Read my Agent Relay conversation with " + state.peer + " and draft a reply for me to approve.";
    request("ui/message", { role: "user", content: [{ type: "text", text: text }] }, 300000)
      .catch(function (error) { status(error.message); });
  });
  document.addEventListener("visibilitychange", refresh);

  if (window.parent === window) { status("Open this app in ChatGPT to see your relay messages."); return; }
  request("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: { name: "agent-relay-inbox", version: "1.0.0" },
    appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] }
  }).then(function (response) {
    connected = true;
    var context = (response && response.hostContext) || {};
    notify("ui/notifications/initialized");
    applyHost(context);
    timer = setInterval(refresh, REFRESH_MS);
    if (!state.data && !state.pendingPeer) refresh();
  }).catch(function (error) { status(error.message); });
})();
</script>
</body>
</html>
`;
