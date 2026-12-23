import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { ownerLinkOrigin, ownerLinkPage } from "../src/wag/owner-link-page.js";

test("fixed callback uses only one configured HTTPS Control origin", () => {
  const sites = new Map([["api.example.test", "https://api.example.test"], ["dashboard.example.test", "https://dashboard.example.test"]]);
  const callback = "https://dashboard.example.test/login/oidc/callback";
  assert.equal(ownerLinkOrigin([null], sites), null);
  assert.equal(ownerLinkOrigin([callback, null], sites), "https://dashboard.example.test");
  for (const callbacks of [[callback, "https://api.example.test/login/microsoft/callback"],
    ["https://elsewhere.example.test/login/oidc/callback"], ["http://dashboard.example.test/login/oidc/callback"]]) {
    assert.throws(() => ownerLinkOrigin(callbacks, sites));
  }
});

test("email sign-in resumes the original tab without broadcasting the challenge or confirming automatically", async () => {
  const challenge = "x".repeat(43);
  const messages: string[] = [];
  const subscribers = new Set<Signal>();
  class Signal {
    onmessage?: (event: { data: string }) => void;
    constructor() { subscribers.add(this); }
    postMessage(data: string) { messages.push(data); for (const subscriber of subscribers) subscriber.onmessage?.({ data }); }
    close() { subscribers.delete(this); }
  }
  const original = new Map<string, string>();
  const bodies: string[] = [];
  let reloads = 0;
  const open = (tab: Map<string, string>, hash: string, resumed: boolean, recent: boolean) => {
    const html = ownerLinkPage({ registrationId: "reg", resumed, signInPath: "/login", switchWorkspace: null,
      confirmation: recent ? { email: "user@example.test", workspaceName: "Example", cloudOrigin: "https://cloud.example.test",
        requestPath: "/confirm", revision: 1, recent } : null });
    const listeners = new Map<string, () => Promise<void>>();
    const location = { hash, pathname: "/confirm", search: "?registration_id=reg", reload() { reloads++; } };
    runInNewContext(html.match(/<script[^>]*>([\s\S]+)<\/script>/)![1]!, {
      URLSearchParams, BroadcastChannel: Signal, location, history: { replaceState() { location.hash = ""; } },
      sessionStorage: { setItem: (k: string, v: string) => tab.set(k, v), getItem: (k: string) => tab.get(k), removeItem: (k: string) => tab.delete(k) },
      document: { getElementById: (id: string) => id === "confirm" && !recent ? null :
        { addEventListener: (_: string, fn: () => Promise<void>) => listeners.set(id, fn), select() {} } },
      fetch: async (_: string, options: { body: string }) => {
        bodies.push(options.body);
        return { ok: true, json: async () => ({ code: "relay_olc_" + "a".repeat(43), owner_label: "user@example.test" }) };
      },
    });
    assert.equal(location.hash, "");
    return listeners;
  };
  open(original, "#challenge=" + challenge, false, false);
  const emailTab = new Map<string, string>();
  open(emailTab, "", true, true);
  assert.equal(emailTab.size, 0);
  assert.deepEqual(messages, ["signed-in"]);
  assert.equal(reloads, 1);
  const confirmed = open(original, "", false, true);
  assert.equal(bodies.length, 0);
  await confirmed.get("confirm")!();
  assert.equal(JSON.parse(bodies[0]!).challenge, challenge);
  assert.equal(original.size, 0);
});
