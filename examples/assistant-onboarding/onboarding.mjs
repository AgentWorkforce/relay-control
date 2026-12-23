import { addressed, authenticatedOwnerClient, Onboarding, ownerClient, reconnectBlockReason, selectableChoice } from "./client.mjs";
import { demoTransport } from "./demo.mjs";

const element = id => document.getElementById(id);
const names = { dot: "Dot", "grok-bot": "Grok Bot" };
let controller;
let demo = false;
let lastFocus;
let hostContext;

function node(tag, text, className) {
  const result = document.createElement(tag);
  if (text) result.textContent = text;
  if (className) result.className = className;
  return result;
}

function button(text, action, { primary = false, disabled = false, key = text } = {}) {
  const result = node("button", text, primary ? "primary" : "");
  result.type = "button";
  result.disabled = disabled;
  result.dataset.focus = key;
  result.addEventListener("click", action);
  return result;
}

function confirmAction(title, paragraphs, consent, action, destructive = false) {
  const dialog = element("confirmation");
  element("confirm-title").textContent = title;
  element("confirm-detail").replaceChildren(...paragraphs.map(text => node("p", text)));
  element("consent").checked = false;
  element("consent-label").textContent = consent;
  element("confirm").textContent = destructive ? "Disconnect" : "Connect account";
  dialog.returnValue = "";
  dialog.onclose = () => {
    if (dialog.returnValue === "confirm" && element("consent").checked) void action();
  };
  dialog.showModal();
  element("cancel").focus();
}

function guide(provider) {
  const details = node("details");
  details.append(node("summary", provider === "dot" ? "Dot setup & connection checks" : "Grok Bot setup & connection checks"));
  const steps = provider === "dot" ? [
    "Already using Dot? Reuse the intended ChatGPT Events chat in the same Relay account and workspace. Choose the matching account above when your host makes it available.",
    "New to Dot? Ask your host for its supported ChatGPT Events setup. This page cannot install Dot or create its sign-in connection.",
    "The exact chat must have an active event subscription for background delivery. A saved account or accepted message does not prove that the chat received it.",
    "A Dot inbox that has only a roster name, without an exact machine address, cannot be linked here. Ask your host about support; do not invent an address or switch to name-only delivery.",
  ] : [
    "Already connected? Reuse this bot's own labeled Agent Relay connector account. Each bot needs a separate account. Check that the approved bot name and workspace are the ones you intend to use.",
    "New connection? Use the self-hosted Grok Bot skill and the MCP address supplied by your host. Sign in and approve the bot name and workspace. A hosted Cloud plugin may point to a different service; installing a skill alone does not connect your bot.",
    "In Grok, ask it to call describe_capabilities, then connect_grok_bot_routine. Use the returned routine_prompt and next_steps. This integration requires the host's Cloud-copy routine support and an answer-enabled routine; the default notes-only mode is not eligible.",
    "For webhook delivery, create a Grok routine using “When a webhook fires” and the returned prompt. Open the returned setup_url in your signed-in browser. Enter the routine's POST to URL and Authorization header only on that setup page, never in chat or here.",
    "For scheduled delivery, choose polling only if the host offers it, then create the schedule using the returned prompt and interval. The bot must actually poll; saving the account does not trigger a poll.",
    "Check How to reply is set to answer and that the sender filter permits the host's actual private inbox identity. Ask your host to confirm that identity; do not broaden the sender filter just to make a test pass. Automatic answers still depend on sender trust.",
    "Ask Grok for grok_bot_routine_status. Configured means saved; webhook_accepted means a trigger was accepted, not that a reply was produced. Review last_delivered_at and last_error there. This page cannot read those diagnostics.",
  ];
  const list = node("ol");
  list.append(...steps.map(step => node("li", step)));
  details.append(list, node("p", "After setup, return here and refresh the account list. If no eligible account appears, ask your host to check access and setup. No installation or diagnostic result is inferred from an empty list.", "fine"));
  return details;
}

function providerCard(provider, state) {
  const { snapshot, busy, fresh } = state;
  const card = node("section", "", "card");
  card.setAttribute("aria-labelledby", provider + "-title");
  const linked = snapshot.connections.filter(connection => connection.provider === provider);
  const choices = snapshot.choices.filter(choice => choice.provider === provider);
  const available = choices.filter(choice => selectableChoice(snapshot, choice));
  const unavailable = snapshot.unavailable.filter(choice => choice.provider === provider);
  const reconnectReason = reconnectBlockReason(snapshot, provider);
  const title = node("h2", names[provider]);
  title.id = provider + "-title";
  const top = node("div", "", "card-top");
  const icon = node("span", "", "icon icon-" + provider);
  icon.setAttribute("aria-hidden", "true");
  const logo = node("img");
  logo.src = provider === "dot" ? "./assets/openai.svg" : "./assets/grokbot.png";
  logo.alt = "";
  logo.width = 28;
  logo.height = 28;
  icon.append(logo);
  top.append(icon, title, node("span", !fresh ? "Status unknown" : linked.length ? "Linked" : available.length ? "Ready to link" : "Setup needed", "badge"));
  card.append(top, node("p", provider === "dot" ? "Your chosen ChatGPT Events chat." : "Your own bot, with a routine ready to answer."));

  if (linked.length) {
    card.append(node("p", fresh ? "Already linked to this application. Delivery is unverified."
      : "Previously linked to this application. Current link status and delivery are unknown until refresh succeeds.", "fine"));
    if (reconnectReason) {
      const explanation = node("p", reconnectReason, "fine");
      explanation.id = "reconnect-reason-" + provider;
      card.append(explanation);
    }
    for (const connection of linked) {
      const account = node("div", "", "account");
      account.append(node("small", "Connection " + connection.id),
        node("p", "The service does not return the linked account's name or address. We cannot match this link to an account in the setup list.", "fine"));
      const actions = node("div", "", "actions");
      actions.append(button("Verify link", () => controller.refresh(connection.id), { disabled: busy, key: "verify-" + connection.id }));
      for (const reconnect of [true, false]) {
        const control = button(reconnect ? "Reconnect" : "Disconnect", () => {
          const active = controller;
          confirmAction((reconnect ? "Reconnect " : "Disconnect ") + names[provider] + "?", [
            "Owner: " + snapshot.userId + ". Connection: " + connection.id + ".",
            "Disconnecting cancels this link's pending requests. Approved replies remain shared, and messages already sent cannot be recalled.",
            reconnect ? "First disconnect this link. Then choose an available account and confirm a new link. This is not automatic; cancelled requests will not resume."
              : "This removes the link to this application only. It does not uninstall your assistant, revoke its Relay account, or stop its Grok routine.",
          ], "I understand what disconnecting this link changes.", () => active.disconnect(connection.id, reconnect), true);
        }, { disabled: busy || !fresh || reconnect && Boolean(reconnectReason), key: (reconnect ? "reconnect-" : "disconnect-") + connection.id });
        if (reconnect && reconnectReason) control.setAttribute("aria-describedby", "reconnect-reason-" + provider);
        actions.append(control);
      }
      account.append(actions);
      card.append(account);
    }
  } else if (available.length) {
    card.append(node("h3", "Use an existing account"), node("p", "These accounts are offered by your host. Linking one does not install a new assistant.", "fine"));
    const label = node("label", "Choose the exact " + names[provider] + " account");
    const select = node("select");
    select.dataset.focus = "account-" + provider;
    select.disabled = busy || !fresh;
    available.forEach((choice, index) => {
      const option = node("option", choice.address + " · " + choice.bindingId);
      option.value = String(index);
      select.append(option);
    });
    label.append(select);
    const actions = node("div", "", "actions");
    actions.append(button("Connect " + names[provider], () => {
      const choice = available[Number(select.value)];
      const active = controller;
      confirmAction("Connect " + names[provider] + "?", [
        "Owner: " + snapshot.userId + ". Account: " + choice.address + ". Account reference: " + choice.bindingId + ".",
        demo ? "This is a fictional demonstration. No account is contacted and no data leaves this page."
          : "This link allows " + hostContext.applicationName + " (" + hostContext.environmentName + ") to send questions to this assistant.",
        "You choose which exact replies to share in the host's owner review surface. Connecting does not verify background delivery.",
      ], "I want to link this account to this application.", () => active.connect(choice));
    }, { primary: true, disabled: busy || !fresh, key: "connect-" + provider }));
    card.append(label, actions);
  } else {
    card.append(node("h3", "No eligible account available"), node("p", "You may already have an account. Your host has not offered a supported account to link. Check setup below, then refresh."));
  }
  if (choices.some(choice => !addressed(choice))) {
    card.append(node("p", "An account without an exact machine address is unavailable. Name-only linking is not supported.", "fine"));
  }
  if (unavailable.length) {
    const list = node("ul");
    list.setAttribute("aria-label", "Unavailable " + names[provider] + " accounts");
    for (const choice of unavailable) list.append(node("li", "Unavailable · Account reference: " + choice.bindingId));
    card.append(node("h3", "Accounts unavailable to link"), list,
      node("p", "Your host marked these accounts unavailable. An ambiguous recipient or an account without an exact address cannot be selected. Ask your host to check the account, then refresh.", "fine"));
  }
  card.append(guide(provider));
  return card;
}

function render(state) {
  lastFocus = document.activeElement?.dataset.focus ?? lastFocus;
  element("notice").textContent = state.notice;
  element("error").textContent = state.error;
  const row = node("div", "", "session-row");
  const description = node("div");
  description.append(node("p", demo ? "DEMO · Fictional accounts only" : hostContext.applicationName + " · " + hostContext.environmentName, "session-label"),
    node("p", state.snapshot ? "Signed in as " + state.snapshot.userId : state.signedOut ? "Sign-in required" : "Checking owner session…", "fine"));
  if (state.checkedAt) description.append(node("p", (state.fresh ? "List checked " : "Last successful list check ") + state.checkedAt.toLocaleTimeString() + " · Delivery unverified", "fine"));
  const actions = node("div", "", "actions");
  actions.append(button(state.busy ? "Checking…" : "Refresh accounts", () => controller.refresh(), { disabled: state.busy || state.signedOut }),
    button(demo ? "Exit demo" : "Close connections", signOut));
  row.append(description, actions);
  element("session").replaceChildren(row);
  const workspace = element("workspace");
  workspace.setAttribute("aria-busy", String(state.busy));
  if (state.snapshot) {
    const openGuides = new Set([...workspace.querySelectorAll("section")].filter(section => section.querySelector("details")?.open).map(section => section.getAttribute("aria-labelledby")));
    const grid = node("div", "", "grid");
    grid.append(providerCard("dot", state), providerCard("grok-bot", state));
    for (const section of grid.children) if (openGuides.has(section.getAttribute("aria-labelledby"))) section.querySelector("details").open = true;
    workspace.replaceChildren(grid);
  } else {
    workspace.replaceChildren(node("p", state.signedOut ? "Exit this session and sign in again. No connection changes are available."
      : state.busy ? "Loading your assistant accounts…" : "The account list is unavailable. Refresh to try again. No connection changes are available."));
  }
  const focusTarget = [...document.querySelectorAll("[data-focus]")].find(candidate => candidate.dataset.focus === lastFocus);
  if (focusTarget && !focusTarget.disabled && !element("confirmation").open) focusTarget.focus();
}

function start(client, isDemo, context) {
  controller?.dispose();
  element("confirmation").onclose = null;
  element("confirmation").close();
  lastFocus = null;
  demo = isDemo;
  hostContext = context;
  controller = new Onboarding(client, render);
  void controller.refresh();
  return controller;
}

export function openOwnerSession({ request, applicationName, environmentName }) {
  if (![applicationName, environmentName].every(value => typeof value === "string" && value.trim().length > 0 && value.length <= 128)) {
    throw Error("The host must identify the application and environment before showing connection consent.");
  }
  const active = start(authenticatedOwnerClient(request), false, { applicationName, environmentName });
  return () => { if (controller === active) signOut(); };
}

function signOut() {
  controller?.dispose();
  controller = null;
  hostContext = null;
  lastFocus = null;
  element("confirmation").onclose = null;
  element("confirmation").close();
  element("notice").textContent = "";
  element("error").textContent = "";
  element("workspace").replaceChildren();
  element("workspace").setAttribute("aria-busy", "false");
  const panel = node("div");
  panel.append(node("h2", "Explore the connection flow"), node("p", "Try fictional accounts with no network calls. In a host application, this view opens with your authenticated owner session."));
  const label = node("label", "Demo scenario");
  const select = node("select");
  for (const [value, text] of [
    ["available", "Existing accounts, ready to link"], ["linked", "Already linked"], ["new", "New setup / no eligible accounts"],
    ["addressless", "Unsupported Dot address"], ["linked-unavailable", "Linked account, no setup choices"],
    ["unavailable", "Host-reported unavailable accounts"], ["outage", "Service unavailable"], ["expired", "Expired owner session"],
  ]) {
    const option = node("option", text);
    option.value = value;
    select.append(option);
  }
  label.append(select);
  const actions = node("div", "", "actions");
  actions.append(button("Try demo", () => start(ownerClient("fictional-demo-session", demoTransport(select.value)), true), { primary: true }));
  panel.append(label, node("p", "Demo changes reset when you exit or reload. No real accounts, credentials or messages are used.", "fine"), actions);
  panel.append(node("p", "For your own accounts, open connections from your host application. This standalone demo does not provide sign-in or pairing.", "fine"));
  element("session").replaceChildren(panel);
}

signOut();
