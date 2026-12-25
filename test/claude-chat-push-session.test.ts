import assert from "node:assert/strict";
import test from "node:test";
import { claudeChatPushSession, ClaudeChatPushBusy, type ClaudeChatPushStore } from "../src/messaging/claude-chat-push-session.js";
import { DirectWakeCredentialRefused, type DirectWake } from "../src/messaging/claude-chat-direct-wake.js";
import { createClaudeChatObserver } from "../src/messaging/claude-chat-observation.js";

function fixture(options: { busy?: boolean; errors?: Error[]; renew?: boolean | Error | (boolean | Error)[];
  credential?: (abort: AbortController) => void; mint?: (abort: AbortController) => void } = {}) {
  const calls: string[] = [], reasons: string[] = [], refused: (string | undefined)[] = [];
  const abort = new AbortController(); let mints = 0, opens = 0, closed = 0, releases = 0, renews = 0;
  const source: DirectWake = { close() { closed++; }, events: { [Symbol.asyncIterator]() {
    return { next: () => new Promise<IteratorResult<void>>(() => {}) };
  } } };
  const store: ClaudeChatPushStore = {
    async acquire() { calls.push("acquire"); return options.busy ? null : "lease"; },
    async get(_lease, _token, mint, rejected) { calls.push("get"); refused.push(rejected); return mint(); },
    async renew() { calls.push("renew"); const result = Array.isArray(options.renew) ? options.renew[renews++] : options.renew; if (result instanceof Error) throw result; return result ?? true; },
    async release() { calls.push("release"); releases++; },
  };
  const input = { routeId: "route", signal: abort.signal, store,
    observe: (reason: string) => { reasons.push(reason); },
    credential: async () => { calls.push("credential"); options.credential?.(abort); return {
      token: "at_private_fixture",
      async mint() { calls.push("mint"); options.mint?.(abort); return { nodeId: "node_direct_agent", nodeName: "direct", token: `nt_private_${++mints}` }; },
      async open() { calls.push("open"); const error = options.errors?.[opens++]; if (error) throw error; return source; },
    }; },
  };
  return { input, abort, calls, reasons, refused, state: () => ({ mints, opens, closed, releases }) };
}

test("push orchestration acquires first and releases once when the ready stream ends", async () => {
  const f = fixture(), response = await claudeChatPushSession(f.input);
  assert.deepEqual(f.calls, ["acquire", "credential", "get", "renew", "mint", "renew", "open", "renew"]);
  const reader = response.body!.getReader();
  const ready = new TextDecoder().decode((await reader.read()).value);
  assert.match(ready, /event: ready/); assert.doesNotMatch(ready, /private|at_|nt_/);
  f.abort.abort(); await reader.cancel();
  assert.equal(f.state().closed, 1); assert.equal(f.state().releases, 1);
});

test("push contention never loads or rotates a credential", async () => {
  const f = fixture({ busy: true });
  await assert.rejects(claudeChatPushSession(f.input), ClaudeChatPushBusy);
  assert.deepEqual(f.calls, ["acquire"]); assert.equal(f.state().releases, 0);
});

test("abort before or during credential loading never mints", async () => {
  const initial = fixture(); initial.abort.abort();
  await assert.rejects(claudeChatPushSession(initial.input)); assert.deepEqual(initial.calls, []);
  const loading = fixture({ credential: abort => abort.abort() });
  await assert.rejects(claudeChatPushSession(loading.input));
  assert.equal(loading.state().mints, 0); assert.equal(loading.state().releases, 1);
  const minting = fixture({ mint: abort => abort.abort() });
  await assert.rejects(claudeChatPushSession(minting.input));
  assert.equal(minting.state().opens, 0); assert.equal(minting.state().releases, 1);
});

test("one explicit refusal renews once and a second refusal is final", async () => {
  const f = fixture({ errors: [new DirectWakeCredentialRefused()] });
  const response = await claudeChatPushSession(f.input);
  assert.equal(f.state().mints, 2); assert.deepEqual(f.refused, [undefined, "nt_private_1"]);
  await response.body!.cancel(); assert.equal(f.state().releases, 1);
  const twice = fixture({ errors: [new DirectWakeCredentialRefused(), new DirectWakeCredentialRefused()] });
  await assert.rejects(claudeChatPushSession(twice.input), DirectWakeCredentialRefused);
  assert.equal(twice.state().mints, 2); assert.equal(twice.state().releases, 1);
});

test("timeouts, redirects, conflicts and error text cannot authorize token renewal", async () => {
  for (const name of ["TimeoutError", "redirect", "provider_instance_conflict", "node_token_invalid"]) {
    const error = new Error(name); error.name = name;
    const f = fixture({ errors: [error] });
    await assert.rejects(claudeChatPushSession(f.input));
    assert.equal(f.state().mints, 1, name); assert.equal(f.state().opens, 1, name);
    assert.equal(f.state().releases, 1, name);
    if (name === "TimeoutError") assert.ok(f.reasons.includes("upstream_timeout"));
  }
});

test("a refused or failed renew-before-response closes the already-open node", async () => {
  for (const renew of [false, new Error("revoked")]) {
    const f = fixture({ renew: [true, true, renew] });
    await assert.rejects(claudeChatPushSession(f.input));
    assert.equal(f.state().closed, 1); assert.equal(f.state().releases, 1);
  }
});

test("token-free fixed observations count uncertain outcomes and cannot fail delivery", () => {
  const events: unknown[] = [];
  const observe = createClaudeChatObserver(event => events.push(event));
  observe("mint_started"); observe("mint_succeeded"); observe("uncertain", 3);
  assert.deepEqual(events, [
    { event: "claude_chat_delivery", counts: { mint_started: 1 } },
    { event: "claude_chat_delivery", counts: { mint_succeeded: 1 } },
    { event: "claude_chat_delivery", counts: { uncertain: 3 } },
  ]);
  observe("nt_do_not_log" as never); assert.equal(events.length, 3);
  const broken = createClaudeChatObserver(() => { throw new Error("sink failure"); });
  assert.doesNotThrow(() => broken("ack_inline_failed"));
});

 test("an expired setup lease cannot mint or open a node", async () => {
  const beforeMint = fixture({ renew: false });
  await assert.rejects(claudeChatPushSession(beforeMint.input));
  assert.equal(beforeMint.state().mints, 0); assert.equal(beforeMint.state().opens, 0);
  const beforeOpen = fixture({ renew: [true, false] });
  await assert.rejects(claudeChatPushSession(beforeOpen.input));
  assert.equal(beforeOpen.state().opens, 0); assert.equal(beforeOpen.state().releases, 1);
});
