const [role, fragment] = location.hash.slice(1).split("/");
let token = fragment;
if (fragment) history.replaceState(null, "", location.pathname);
let owner = role === "owner";
const $ = id => document.getElementById(id);
const label = provider => provider === "dot" ? "Dot" : "Grok Bot";
const hidden = new Set();
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};
function row(...children) {
  const r = el("div", "", "row");
  r.append(...children);
  return r;
}
function button(text, action, primary = false) {
  const b = el("button", text, primary ? "primary" : "");
  b.onclick = async () => {
    b.disabled = true;
    $("notice").textContent = "";
    try { await action(); }
    catch (err) { $("notice").textContent = err.message; }
    finally { b.disabled = false; }
  };
  return b;
}
async function api(path, body, method = body ? "POST" : "GET") {
  const res = await fetch("/v1/" + path, { method, headers: {
    Authorization: "Bearer " + token, "Content-Type": "application/json",
  }, body: JSON.stringify(body) });
  if (res.status === 401 || res.status === 403) throw Error("Check your sandbox access code.");
  const data = await res.json();
  if (!res.ok) throw Error("Request failed (" + data.error + "). Refresh or retry.");
  return data;
}
function askForm(path, followUp) {
  const box = el("div");
  const input = el("textarea");
  input.setAttribute("aria-label", followUp ? "Follow-up" : "Question");
  input.value = followUp ? "Which time works best?" : "Which two times work for a 30-minute renewal review next week?";
  let payload;
  const send = button(followUp ? "Send follow-up" : "Send question", async () => {
    if (!input.value.trim()) return;
    if (payload?.text !== input.value) payload = {
      idempotencyKey: crypto.randomUUID(), text: input.value, expiresAt: new Date(Date.now()+86400000).toISOString(),
    };
    await api(path + "/requests", payload);
    await render();
  }, true);
  box.append(input, send);
  return box;
}
function requestCard(q, base, active) {
  const item = el("article");
  const path = "me/requests/" + q.id;
  item.append(row(el("small", q.threadId === q.id ? "Renewal review" : "Follow-up"),
    el("mark", q.status, q.status === "answered" ? "" : "quiet")), el("p", q.question));
  if (q.answer) item.append(el("small", "Approved reply"), el("p", q.answer.text));
  if (owner && q.status === "pending" && !hidden.has(q.id)) {
    const preview = button("Review reply", async () => {
      const { draft } = await api(path + "/preview");
      if (!draft) throw Error("No draft yet. Try again shortly.");
      preview.replaceWith(el("small", "Only this text will go to Decent"), el("p", draft.text, "draft"),
        row(button("Approve reply", async () => { await api(path + "/approve", draft); await render(); }, true),
          button("Keep private", async () => { hidden.add(q.id); item.replaceChildren(el("p","Kept private. Nothing was sent.")); })));
    });
    item.append(preview);
  } else if (owner && hidden.has(q.id)) item.append(el("small","Kept private on this page"));
  if (!owner && active && q.id === q.threadId) {
    const more = button("Ask a follow-up", () => more.replaceWith(askForm(base + "/threads/" + q.id, true)));
    item.append(more);
  }
  return item;
}
async function render() {
  const view = document.createDocumentFragment();
  const data = await api(owner ? "me" : "connections");
  $("role").textContent = owner ? "DECENT  /  " + data.userId : "DECENT  /  PARTNER DASHBOARD";
  const grid = el("div", "", "grid");
  if (owner) {
    view.append(el("p","Decent can ask about your renewal review. You choose which replies to share. Only use fictional data here."));
    for (const choice of data.choices) {
      const card = el("section");
      const connected = data.connections.find(c => c.provider === choice.provider);
      card.append(row(el("h2",label(choice.provider)), el("mark",connected ? "Connected" : "Available", connected ? "" : "quiet")));
      if (connected) {
        card.append(el("p","Disconnecting cancels pending requests. Approved replies remain shared."),
          button("Disconnect",async () => { await api("me/connections/" + connected.id, undefined, "DELETE"); await render(); }));
        for (const q of data.requests.filter(q => q.connectionId === connected.id)) card.append(requestCard(q));
      } else {
        card.append(el("p", "Connect this simulated assistant to receive questions from Decent."),
          button("Connect " + label(choice.provider), async () => { await api("me/connections",choice); await render(); }, true));
      }
      grid.append(card);
    }
    view.append(grid);
  } else {
    const filter = el("input");
    filter.placeholder = "Search by customer, assistant or status";
    filter.setAttribute("aria-label", "Search connections");
    view.append(el("p",data.connections.length ? "Select a connection to ask a question or see approved replies." : "No connections yet. Open the customer link and connect an assistant."),filter);
    const list = el("div");
    for (const c of data.connections) {
      const base = "users/" + encodeURIComponent(c.userId);
      const card = el("section");
      const state = c.revokedAt ? "Disconnected" : "Connected";
      const details = el("div");
      const open = button("View activity", async () => {
        if (details.childElementCount) { details.replaceChildren(); open.textContent = "View activity"; return; }
        const { requests } = await api(base + "/requests");
        const current = requests.filter(q => q.connectionId === c.id);
        if (!c.revokedAt) details.append(askForm(base + "/connections/" + c.id, false));
        for (const thread of new Set(current.map(q => q.threadId))) {
          for (const q of current.filter(q => q.threadId === thread).reverse()) details.append(requestCard(q,base,!c.revokedAt));
        }
        open.textContent = "Close activity";
      });
      card.dataset.query = [c.userId,label(c.provider),state].join(" ").toLowerCase();
      card.append(row(el("h2",c.userId + " · " + label(c.provider)),el("mark",state,c.revokedAt ? "quiet" : ""),open),
        el("small","Connected " + new Date(c.connectedAt).toLocaleString()),details);
      list.append(card);
    }
    filter.oninput = () => { for (const c of list.children) c.hidden = !c.dataset.query.includes(filter.value.toLowerCase()); };
    view.append(list);
  }
  $("workspace").replaceChildren(view);
}
$("title").textContent = owner ? "Your personal assistants" : "Assistant connections";
function refresh() {
  $("notice").textContent = "";
  render().catch(e => { $("notice").textContent = e.message; });
}
$("refresh").onclick = refresh;
function signIn() {
  $("refresh").hidden = true;
  $("role").textContent = "DECENT  /  DESIGN PARTNER PILOT";
  const intro = el("p","Use fictional data only. Dot and Grok Bot replies are simulated.");
  const cards = el("div","","grid");
  for (const [mode,title,detail] of [
    ["owner","Test customer","Connect an assistant and decide which replies Decent receives."],
    ["partner","Partner dashboard","View connections, send questions and read approved replies."],
  ]) {
    const panel = el("section");
    const input = el("input");
    input.type = "password";
    input.autocomplete = "off";
    input.placeholder = "Sandbox access code";
    input.setAttribute("aria-label",title + " access code");
    const submit = button("Open " + title.toLowerCase(), async () => {
      token = input.value.trim();
      if (!token) throw Error("Enter a sandbox access code.");
      owner = mode === "owner";
      await render();
      $("title").textContent = owner ? "Your personal assistants" : "Assistant connections";
      $("refresh").hidden = false;
    }, true);
    input.onkeydown = event => { if (event.key === "Enter") submit.click(); };
    panel.append(el("h2",title),el("p",detail),input,submit);
    cards.append(panel);
  }
  $("workspace").replaceChildren(intro,cards);
}
if (token) refresh();
else signIn();
