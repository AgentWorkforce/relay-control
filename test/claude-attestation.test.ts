import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import {
  claudeAsyncHandoffSentinel, claudeAttestationFor, ClaudeAttestationError, CLAUDE_ASYNC_HANDOFF_WAIT_MS,
  CLAUDE_IDENTITY_FREE_TOOLS, CLAUDE_TOOL_USE_META, verifyClaudeAttestation, verifyClaudeHandoff, type ClaudeHandoffStore,
} from "../src/mcp/claude-attestation.js";
import { ATTESTATION_ARGUMENT, type AttestationStore } from "../src/mcp/copilot-attestation.js";
import { claudeSigner, toolUseId } from "./support/claude-signer.js";

// Cloud's Claude Code call attestation: Ed25519 JWS over chat (sid), source,
// tool-use id and tool; <=60 s; tool-use id spent once; stripped; counts only
// on desktop-managed calls.

function memoryStore(keys: Record<string, string>): AttestationStore & { spent: Set<string> } {
  const spent = new Set<string>();
  return {
    spent,
    async publicKey({ workspaceId, userId, sourceId, kid }) {
      return keys[`${workspaceId}/${userId}/${sourceId}/${kid}`] ?? null;
    },
    async spend({ workspaceId, userId, toolUseId }) {
      const key = `${workspaceId}/${userId}/${toolUseId}`;
      if (spent.has(key)) return false;
      spent.add(key);
      return true;
    },
  };
}

const auth = { workspaceId: "w1", userId: "u1", tokenFamilyId: "f1" };
const desktopHeaders = new Headers({ "x-agent-relay-desktop": "1" });

async function fixture() {
  const signer = await claudeSigner();
  const src = randomUUID();
  const sid = randomUUID();
  const store = memoryStore({ [`${auth.workspaceId}/${auth.userId}/${src}/${signer.kid}`]: signer.publicKey });
  const call = async (overrides: Partial<Parameters<typeof signer.sign>[0]> & { signWith?: typeof signer; meta?: string } = {}) => {
    const { signWith, meta, ...claims } = overrides;
    const tuid = claims.tuid ?? toolUseId();
    const tool = "send_relay_message";
    const proof = await (signWith ?? signer).sign({ tool, src, sid, ...claims, tuid });
    return {
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: tool, arguments: { to: "peer", text: "hi", [ATTESTATION_ARGUMENT]: proof }, _meta: { [CLAUDE_TOOL_USE_META]: meta ?? tuid } },
    };
  };
  return { signer, src, sid, store, call };
}

async function refused(promise: Promise<unknown>, reason: string) {
  await assert.rejects(promise, (error: unknown) => error instanceof ClaudeAttestationError && error.reason === reason);
}

test("a valid proof on a desktop-managed call verifies and is stripped from the arguments", async () => {
  const { src, sid, store, call } = await fixture();
  const body = await call();
  const result = await claudeAttestationFor(body, desktopHeaders, auth, store);
  assert.deepEqual(result, { nativeSession: { kind: "claude", id: sid }, sourceId: src });
  assert.deepEqual(body.params.arguments, { to: "peer", text: "hi" });
  // A child credential bound to provider "claude" is managed too.
  assert.ok(await claudeAttestationFor(await call(), new Headers(), { ...auth, desktopMcpProvider: "claude" }, store));
});

test("a proof signed by another key, or claiming the registered kid, is refused", async () => {
  const { signer, store, call } = await fixture();
  await refused(claudeAttestationFor(await call({ signWith: await claudeSigner() }), desktopHeaders, auth, store), "unknown key");
  await refused(claudeAttestationFor(await call({ signWith: await claudeSigner(), kid: signer.kid }), desktopHeaders, auth, store), "bad signature");
});

test("a proof checked against another account, workspace or source finds no key", async () => {
  const { store, call } = await fixture();
  await refused(claudeAttestationFor(await call(), desktopHeaders, { ...auth, userId: "u2" }, store), "unknown key");
  await refused(claudeAttestationFor(await call(), desktopHeaders, { ...auth, workspaceId: "w2" }, store), "unknown key");
  await refused(claudeAttestationFor(await call({ src: randomUUID() }), desktopHeaders, auth, store), "unknown key");
});

test("a proof bound to another tool use or tool is refused", async () => {
  const { store, call } = await fixture();
  await refused(claudeAttestationFor(await call({ meta: toolUseId() }), desktopHeaders, auth, store), "tool use mismatch");
  const noMeta = await call();
  delete (noMeta.params as { _meta?: unknown })._meta;
  await refused(claudeAttestationFor(noMeta, desktopHeaders, auth, store), "tool use mismatch");
  const renamed = await call();
  renamed.params.name = "post_relay_channel";
  await refused(claudeAttestationFor(renamed, desktopHeaders, auth, store), "tool mismatch");
});

test("expired, long-lived and future proofs are refused", async () => {
  const { store, call } = await fixture();
  const now = Math.floor(Date.now() / 1000);
  await refused(claudeAttestationFor(await call({ iat: now - 120, exp: now - 60 }), desktopHeaders, auth, store), "expired");
  await refused(claudeAttestationFor(await call({ iat: now, exp: now + 61 }), desktopHeaders, auth, store), "lifetime out of range");
  // Well past the 30 s allowance: the verifier reads the clock again, and a
  // proof only one second over would pass when a second boundary falls between.
  await refused(claudeAttestationFor(await call({ iat: now + 40, exp: now + 70 }), desktopHeaders, auth, store), "issued in the future");
});

test("a replayed tool use is refused", async () => {
  const { store, call } = await fixture();
  const tuid = toolUseId();
  assert.ok(await claudeAttestationFor(await call({ tuid }), desktopHeaders, auth, store));
  await refused(claudeAttestationFor(await call({ tuid }), desktopHeaders, auth, store), "replayed tool use");
});

test("malformed, forged and wrong-shape proofs are refused", async () => {
  const { store, call, signer, src, sid } = await fixture();
  const garbage = await call();
  garbage.params.arguments[ATTESTATION_ARGUMENT] = "not-a-proof";
  await refused(claudeAttestationFor(garbage, desktopHeaders, auth, store), "proof is not a compact JWS");
  const forgedBody = await call();
  const [head, payload] = String(forgedBody.params.arguments[ATTESTATION_ARGUMENT]).split(".");
  forgedBody.params.arguments[ATTESTATION_ARGUMENT] = `${head}.${payload}.${Buffer.alloc(64, 1).toString("base64url")}`;
  await refused(claudeAttestationFor(forgedBody, desktopHeaders, auth, store), "bad signature");
  await refused(claudeAttestationFor(await call({ kind: "copilot" }), desktopHeaders, auth, store), "unexpected payload");
  await refused(claudeAttestationFor(await call({ extra: { workspace: "w1" } }), desktopHeaders, auth, store), "unexpected payload");
  await refused(claudeAttestationFor(await call({ sid: sid.toUpperCase() }), desktopHeaders, auth, store), "unexpected payload");
  await refused(verifyClaudeAttestation({ proof: await signer.sign({ tool: "t", src, sid, tuid: "has:colon" }),
    ...auth, toolUseId: "has:colon", toolName: "t" }, store), "unexpected payload");
});

test("a proof on another provider's credential or in a batch is refused, and still stripped", async () => {
  const { store, call } = await fixture();
  const codex = await call();
  await refused(claudeAttestationFor(codex, new Headers(), { ...auth, desktopMcpProvider: "codex" }, store), "provider mismatch");
  assert.equal(ATTESTATION_ARGUMENT in codex.params.arguments, false);
  const batch = [await call()];
  await refused(claudeAttestationFor(batch, desktopHeaders, auth, store), "batched proof");
  assert.equal(ATTESTATION_ARGUMENT in batch[0]!.params.arguments, false);
});

test("outside desktop management a proof is stripped and ignored; no proof yields nothing", async () => {
  const { store, call } = await fixture();
  const plain = await call();
  assert.equal(await claudeAttestationFor(plain, new Headers(), auth, store), undefined);
  assert.equal(ATTESTATION_ARGUMENT in plain.params.arguments, false);
  assert.equal(store.spent.size, 0);
  const unproven = { method: "tools/call", params: { name: "send_relay_message", arguments: { text: "hi" } } };
  assert.equal(await claudeAttestationFor(unproven, desktopHeaders, auth, store), undefined);
});

test("an uppercase source id resolves to the lowercase source identity sync stored", async () => {
  const { src, sid, store, call } = await fixture();
  const result = await claudeAttestationFor(await call({ src: src.toUpperCase() }), desktopHeaders, auth, store);
  assert.deepEqual(result, { nativeSession: { kind: "claude", id: sid }, sourceId: src });
});

test("Cursor replay keys cannot collide across source/ticket pairs that share a `:` join", async () => {
  // Source `desk` + ticket `one:two` and source `desk:one` + ticket `two` are distinct calls.
  const signer = await claudeSigner();
  const sid = randomUUID();
  const store = memoryStore({
    [`${auth.workspaceId}/${auth.userId}/desk/${signer.kid}`]: signer.publicKey,
    [`${auth.workspaceId}/${auth.userId}/desk:one/${signer.kid}`]: signer.publicKey,
  });
  const args = { to: "peer", text: "hi" };
  for (const [src, tuid] of [["desk", "one:two"], ["desk:one", "two"]] as const) {
    const proof = await signer.sign({ kind: "cursor", tool: "send_relay_message", src, sid, tuid, extra: { args } });
    const result = await verifyClaudeAttestation({ proof, ...auth, toolUseId: undefined, toolName: "send_relay_message",
      args, provider: "cursor" }, store);
    assert.deepEqual(result, { nativeSession: { kind: "cursor", id: sid }, sourceId: src });
  }
  assert.equal(store.spent.size, 2);
});

// The handoff: Desktop posts the hook's proof ahead of the call (so the hook
// never rewrites input) and the route takes it by _meta claudecode/toolUseId.

type MemoryHandoffs = ClaudeHandoffStore & {
  rows: Map<string, string>;
  logs: Record<string, unknown>[];
  use: { store: ClaudeHandoffStore; log: (message: string, fields: Record<string, unknown>) => void };
};

function memoryHandoffs(): MemoryHandoffs {
  const rows = new Map<string, string>();
  const logs: Record<string, unknown>[] = [];
  const key = (input: { workspaceId: string; userId: string; toolUseId: string; tokenFamilyId: string | null }) =>
    `${input.workspaceId}/${input.userId}/${input.toolUseId}/${input.tokenFamilyId}`;
  const self: MemoryHandoffs = {
    rows,
    logs,
    use: undefined as unknown as MemoryHandoffs["use"],
    async put(input) {
      const stored = rows.get(key(input));
      if (stored !== undefined) return stored === input.proof ? "exists" : "conflict";
      rows.set(key(input), input.proof);
      return "stored";
    },
    async take(input) {
      // As the Postgres store: a row deposited with no token family never matches.
      const stored = rows.get(key(input)) ?? null;
      rows.delete(key(input));
      return stored;
    },
    async declareAsync(input) {
      rows.set(key({ ...input, toolUseId: claudeAsyncHandoffSentinel(input.tokenFamilyId) }), "");
    },
    async markUnattested(input) {
      if (rows.has(key(input))) return "exists";
      rows.set(key(input), "");
      return "stored";
    },
    async asyncDeclared(input) {
      return rows.has(key({ ...input, toolUseId: claudeAsyncHandoffSentinel(input.tokenFamilyId) }));
    },
  };
  self.use = { store: self, log: (message, fields) => logs.push({ message, ...fields }) };
  return self;
}

/** Hands a proof off for `tuid` and returns the unchanged call Claude Code then sends. */
async function handedOff(fixtureValue: Awaited<ReturnType<typeof fixture>>, handoffs: ClaudeHandoffStore,
  overrides: { tuid?: string; tool?: string; callTool?: string } = {}) {
  const { signer, src, sid, store } = fixtureValue;
  const tuid = overrides.tuid ?? toolUseId();
  const tool = overrides.tool ?? "send_relay_message";
  const proof = await signer.sign({ tool, src, sid, tuid });
  const verified = await verifyClaudeHandoff({ proof, ...auth }, store);
  assert.equal(verified.toolUseId, tuid);
  await handoffs.put({ ...auth, toolUseId: tuid, proof, expiresAt: verified.expiresAt });
  return {
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: overrides.callTool ?? tool, arguments: { to: "peer", text: "hi" }, _meta: { [CLAUDE_TOOL_USE_META]: tuid } },
  };
}

test("a handed-off proof verifies the call with the matching claudecode/toolUseId; the call is unchanged", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await handedOff(value, handoffs);
  const result = await claudeAttestationFor(body, desktopHeaders, auth, value.store, undefined, handoffs.use);
  assert.deepEqual(result, { nativeSession: { kind: "claude", id: value.sid }, sourceId: value.src });
  assert.deepEqual(body.params.arguments, { to: "peer", text: "hi" });
  assert.equal(handoffs.rows.size, 0, "the handoff was taken");
  assert.deepEqual(handoffs.logs, [{ message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1", tool: "send_relay_message", outcome: "hit" }]);
  assert.equal(value.store.spent.size, 1, "the tool use was spent");
  // A child credential bound to provider "claude" takes a handoff too.
  const child = await handedOff(value, handoffs);
  assert.ok(await claudeAttestationFor(child, new Headers(), { ...auth, desktopMcpProvider: "claude" }, value.store, undefined, handoffs.use));
});

test("a handed-off proof is taken only by a call on the depositing token family", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await handedOff(value, handoffs);
  // Same person and workspace, another session family holding the tool-use id: nothing taken.
  assert.equal(await claudeAttestationFor(structuredClone(body), desktopHeaders, { ...auth, tokenFamilyId: "f2" },
    value.store, undefined, handoffs.use), undefined);
  assert.equal(handoffs.rows.size, 1, "still waiting for its own family");
  // A call with no token family never takes one, and is logged as unbound.
  const { tokenFamilyId: _family, ...unbound } = auth;
  assert.equal(await claudeAttestationFor(structuredClone(body), desktopHeaders, unbound, value.store, undefined, handoffs.use), undefined);
  assert.equal(handoffs.logs.at(-1)!.outcome, "unbound");
  assert.equal(handoffs.rows.size, 1);
  // The depositing family takes it.
  assert.ok(await claudeAttestationFor(structuredClone(body), desktopHeaders, auth, value.store, undefined, handoffs.use));
  assert.equal(handoffs.rows.size, 0);
});

test("a handed-off proof is used once: a repeat call has no attestation, a re-handed-off spent proof is refused", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const tuid = toolUseId();
  const body = await handedOff(value, handoffs, { tuid });
  assert.ok(await claudeAttestationFor(structuredClone(body), desktopHeaders, auth, value.store, undefined, handoffs.use));
  assert.equal(await claudeAttestationFor(structuredClone(body), desktopHeaders, auth, value.store, undefined, handoffs.use), undefined);
  await handedOff(value, handoffs, { tuid });
  await refused(claudeAttestationFor(body, desktopHeaders, auth, value.store, undefined, handoffs.use), "replayed tool use");
});

test("a handed-off proof for another tool is refused at the call", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await handedOff(value, handoffs, { tool: "relay_status", callTool: "send_relay_message" });
  await refused(claudeAttestationFor(body, desktopHeaders, auth, value.store, undefined, handoffs.use), "tool mismatch");
});

test("Cursor and Copilot credentials, unmanaged calls, batches and malformed tool use ids never take a handoff", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await handedOff(value, handoffs);
  for (const provider of ["cursor", "copilot"]) {
    assert.equal(await claudeAttestationFor(structuredClone(body), new Headers(), { ...auth, desktopMcpProvider: provider },
      value.store, undefined, handoffs.use), undefined, provider);
  }
  assert.equal(await claudeAttestationFor(structuredClone(body), new Headers(), auth, value.store, undefined, handoffs.use), undefined);
  assert.equal(await claudeAttestationFor([structuredClone(body)], desktopHeaders, auth, value.store, undefined, handoffs.use), undefined);
  const odd = structuredClone(body);
  (odd.params._meta as Record<string, unknown>)[CLAUDE_TOOL_USE_META] = "has:colon";
  assert.equal(await claudeAttestationFor(odd, desktopHeaders, auth, value.store, undefined, handoffs.use), undefined);
  for (const other of [null, "x", { method: "tools/list" }, { method: "tools/call" }, { method: "tools/call", params: { _meta: null } }]) {
    assert.equal(await claudeAttestationFor(other, desktopHeaders, auth, value.store, undefined, handoffs.use), undefined);
  }
  assert.equal(handoffs.rows.size, 1, "the handoff is still there");
  assert.equal(value.store.spent.size, 0);
});

test("an in-argument proof still wins when handoffs are available", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await value.call();
  assert.ok(await claudeAttestationFor(body, desktopHeaders, auth, value.store, undefined, handoffs.use));
  assert.deepEqual(body.params.arguments, { to: "peer", text: "hi" });
});

test("a handoff is checked for format, kind, key, signature and lifetime, but not bound or spent", async () => {
  const { signer, src, sid, store } = await fixture();
  const tuid = toolUseId();
  const proof = await signer.sign({ tool: "send_relay_message", src, sid, tuid });
  const verified = await verifyClaudeHandoff({ proof, ...auth }, store);
  assert.equal(verified.toolUseId, tuid);
  assert.equal(store.spent.size, 0);
  await refused(verifyClaudeHandoff({ proof: await (await claudeSigner()).sign({ tool: "t", src, sid, tuid }), ...auth }, store), "unknown key");
  const [head, payload] = proof.split(".");
  await refused(verifyClaudeHandoff({ proof: `${head}.${payload}.${Buffer.alloc(64, 1).toString("base64url")}`, ...auth }, store), "bad signature");
  await refused(verifyClaudeHandoff({ proof: "not-a-proof", ...auth }, store), "proof is not a compact JWS");
  await refused(verifyClaudeHandoff({ proof: await signer.sign({ kind: "cursor", tool: "t", src, sid, tuid, extra: { args: {} } }), ...auth }, store),
    "provider mismatch");
  const now = Math.floor(Date.now() / 1000);
  await refused(verifyClaudeHandoff({ proof: await signer.sign({ tool: "t", src, sid, tuid, iat: now - 120, exp: now - 60 }), ...auth }, store), "expired");
  await refused(verifyClaudeHandoff({ proof, ...auth, userId: "u2" }, store), "unknown key");
});

test("a store failure while taking a handoff is logged and leaves the call unattested; verify failures are logged", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const body = await handedOff(value, handoffs);
  const broken = { ...handoffs.use, store: { ...handoffs, take: async () => { throw new TypeError("connection reset"); } } };
  assert.equal(await claudeAttestationFor(structuredClone(body), desktopHeaders, auth, value.store, undefined, broken), undefined);
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "error", error: "TypeError" });
  // A miss is logged too.
  const missing = structuredClone(body);
  (missing.params._meta as Record<string, unknown>)[CLAUDE_TOOL_USE_META] = toolUseId();
  assert.equal(await claudeAttestationFor(missing, desktopHeaders, auth, value.store, undefined, handoffs.use), undefined);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss");
  // A store failure while verifying (the key read) still throws, as for an in-argument proof.
  const failingKeys = { ...value.store, publicKey: async () => { throw new TypeError("connection reset"); } };
  await assert.rejects(claudeAttestationFor(structuredClone(body), desktopHeaders, auth, failingKeys, undefined, handoffs.use), TypeError);
  await assert.rejects(claudeAttestationFor(await value.call(), desktopHeaders, auth, failingKeys), TypeError);
  // A verify failure after a take names only a fixed reason.
  const wrong = await handedOff(value, handoffs, { tool: "relay_status", callTool: "send_relay_message" });
  await refused(claudeAttestationFor(wrong, desktopHeaders, auth, value.store, undefined, handoffs.use), "tool mismatch");
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "verify_failed", reason: "tool_mismatch" });
  const serialized = JSON.stringify(handoffs.logs);
  for (const [tuid] of handoffs.rows) assert.equal(serialized.includes(tuid.split("/").at(-1)!), false);
  assert.equal(serialized.includes(wrong.params._meta[CLAUDE_TOOL_USE_META]), false, "no tool-use id in logs");
});

// Async handoff: an async Desktop deposits the proof in the background, so a
// call may arrive first. A declared token family's call waits a bounded time.

/**
 * A fake clock: sleep advances time and records each delay; `onSleep` runs
 * after each one. A read bound by `timer` that has not settled once pending
 * callbacks have run is cut off, and the clock jumps by the time it was given.
 */
function fakeClock(onSleep: (count: number) => Promise<void> | void = () => undefined) {
  let now = 1_000_000;
  const sleeps: number[] = [];
  return {
    sleeps,
    now: () => now,
    sleep: async (ms: number) => {
      sleeps.push(ms);
      now += ms;
      await onSleep(sleeps.length);
    },
    timer: (ms: number) => {
      let handle: ReturnType<typeof setImmediate> | undefined;
      const elapsed = new Promise<void>(resolve => { handle = setImmediate(() => { now += ms; resolve(); }); });
      return { elapsed, cancel: () => clearImmediate(handle) };
    },
  };
}

/** An unchanged call for `tool` with a fresh tool use, nothing handed off yet. */
function plainCall(tool = "send_relay_message", tuid = toolUseId()) {
  return {
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: tool, arguments: { to: "peer", text: "hi" }, _meta: { [CLAUDE_TOOL_USE_META]: tuid } },
  };
}

test("a marker take is no attestation, is logged unattested and is never verified", async () => {
  const handoffs = memoryHandoffs();
  const body = plainCall();
  const tuid = body.params._meta[CLAUDE_TOOL_USE_META];
  assert.equal(await handoffs.markUnattested({ ...auth, toolUseId: tuid }), "stored");
  // Any key read or spend would mean the marker was verified.
  const untouched = { publicKey: async () => assert.fail("a marker is never verified"),
    spend: async () => assert.fail("a marker is never spent") } as AttestationStore;
  const clock = fakeClock();
  await handoffs.declareAsync(auth);
  assert.equal(await claudeAttestationFor(body, desktopHeaders, auth, untouched, undefined, { ...handoffs.use, ...clock }), undefined);
  assert.deepEqual(clock.sleeps, [], "a marker ends the call at once");
  assert.deepEqual(handoffs.logs, [{ message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "unattested" }]);
  assert.equal(handoffs.rows.size, 1, "the marker was taken; only the sentinel remains");
});

test("a miss with no async declare never waits", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const clock = fakeClock();
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...handoffs.use, ...clock }), undefined);
  assert.deepEqual(clock.sleeps, []);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss");
  // Another family's declare does not count for this call.
  await handoffs.declareAsync({ ...auth, tokenFamilyId: "f2" });
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...handoffs.use, ...clock }), undefined);
  assert.deepEqual(clock.sleeps, []);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss");
});

test("a call awaits a slow take of the proof deposited while checking for an absent declaration", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  const tuid = toolUseId();
  const proof = await value.signer.sign({ tool: "send_relay_message", src: value.src, sid: value.sid, tuid });
  const clock = fakeClock();
  const store = {
    ...handoffs.use.store,
    asyncDeclared: async () => {
      await handoffs.put({ ...auth, toolUseId: tuid, proof, expiresAt: new Date(Date.now() + 60_000) });
      return false;
    },
    async take(input: Parameters<ClaudeHandoffStore["take"]>[0]) {
      const taken = await handoffs.take(input);
      if (taken !== null) await new Promise<void>(resolve => setImmediate(() => setImmediate(resolve)));
      return taken;
    },
  };
  let waits = 0;
  const result = await claudeAttestationFor(plainCall("send_relay_message", tuid), desktopHeaders, auth, value.store, undefined,
    { ...handoffs.use, ...clock, store, onWait: () => { waits++; } });
  assert.deepEqual(result, { nativeSession: { kind: "claude", id: value.sid }, sourceId: value.src });
  assert.equal(handoffs.rows.size, 0);
  assert.equal(value.store.spent.size, 1);
  assert.deepEqual(clock.sleeps, []);
  assert.equal(waits, 1);
});

test("a miss on an identity-free tool never waits, even for a declared family", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  assert.equal(CLAUDE_IDENTITY_FREE_TOOLS.size, 13);
  assert.ok(CLAUDE_IDENTITY_FREE_TOOLS.has("open_artifact"));
  for (const tool of CLAUDE_IDENTITY_FREE_TOOLS) {
    const clock = fakeClock();
    assert.equal(await claudeAttestationFor(plainCall(tool), desktopHeaders, auth, value.store, undefined,
      { ...handoffs.use, ...clock }), undefined, tool);
    assert.deepEqual(clock.sleeps, [], tool);
    assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
      tool, outcome: "miss" });
  }
});

test("a declared family's miss picks up a proof deposited while it waits", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  const tuid = toolUseId();
  const proof = await value.signer.sign({ tool: "send_relay_message", src: value.src, sid: value.sid, tuid });
  // The proof lands after the third delay.
  const clock = fakeClock(async (count) => {
    if (count === 3) await handoffs.put({ ...auth, toolUseId: tuid, proof, expiresAt: new Date(Date.now() + 60_000) });
  });
  const result = await claudeAttestationFor(plainCall("send_relay_message", tuid), desktopHeaders, auth, value.store, undefined,
    { ...handoffs.use, ...clock });
  assert.deepEqual(result, { nativeSession: { kind: "claude", id: value.sid }, sourceId: value.src });
  assert.deepEqual(clock.sleeps, [100, 150, 250]);
  assert.equal(handoffs.logs.at(-1)!.outcome, "hit");
  assert.equal(value.store.spent.size, 1);
  assert.equal(handoffs.rows.size, 1, "the sentinel is read, never taken");

  // A marker deposited while waiting ends the wait with no attestation.
  const marked = toolUseId();
  const markerClock = fakeClock(async (count) => {
    if (count === 2) await handoffs.markUnattested({ ...auth, toolUseId: marked });
  });
  assert.equal(await claudeAttestationFor(plainCall("relay_status", marked), desktopHeaders, auth, value.store, undefined,
    { ...handoffs.use, ...markerClock }), undefined);
  assert.deepEqual(markerClock.sleeps, [100, 150]);
  assert.equal(handoffs.logs.at(-1)!.outcome, "unattested");
  assert.equal(value.store.spent.size, 1, "the marker was not verified");
});

test("a declared family's miss still empty after the wait is no attestation, logged miss_after_wait", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  let takes = 0;
  const counting = { ...handoffs.use, store: { ...handoffs, take: async (input: Parameters<ClaudeHandoffStore["take"]>[0]) => {
    takes++;
    return handoffs.take(input);
  } } };
  const clock = fakeClock();
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...counting, ...clock }), undefined);
  assert.equal(CLAUDE_ASYNC_HANDOFF_WAIT_MS, 10_000);
  assert.deepEqual(clock.sleeps.slice(0, 6), [100, 150, 250, 400, 500, 500]);
  assert.equal(clock.sleeps.reduce((sum, ms) => sum + ms, 0), 10_000, "exactly the 10 s budget");
  assert.ok(clock.sleeps.every(ms => ms > 0 && ms <= 500));
  assert.equal(takes, clock.sleeps.length + 1, "one take after each delay");
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "miss_after_wait" });
});

test("a store error while waiting, or while reading the declare, is no attestation, logged error", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  let takes = 0;
  const failing = { ...handoffs.use, store: { ...handoffs, take: async (input: Parameters<ClaudeHandoffStore["take"]>[0]) => {
    if (++takes === 3) throw new TypeError("connection reset");
    return handoffs.take(input);
  } } };
  const clock = fakeClock();
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...failing, ...clock }), undefined);
  assert.deepEqual(clock.sleeps, [100, 150]);
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "error", error: "TypeError" });
  const brokenDeclare = { ...handoffs.use, store: { ...handoffs, asyncDeclared: async () => { throw new RangeError("down"); } } };
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...brokenDeclare, ...fakeClock() }),
    undefined);
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "error", error: "RangeError" });
});

test("onWait runs once when a declared family's call starts waiting, and never for a call that does not wait", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  let waits = 0;
  const onWait = () => { waits++; };
  // No declare: no wait, no callback.
  await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...handoffs.use, ...fakeClock(), onWait });
  assert.equal(waits, 0);
  await handoffs.declareAsync(auth);
  // An identity-free tool, or a hit on the first take: no wait, no callback.
  await claudeAttestationFor(plainCall("list_relay_agents"), desktopHeaders, auth, value.store, undefined,
    { ...handoffs.use, ...fakeClock(), onWait });
  const handed = await handedOff(value, handoffs);
  assert.ok(await claudeAttestationFor(handed, desktopHeaders, auth, value.store, undefined, { ...handoffs.use, ...fakeClock(), onWait }));
  assert.equal(waits, 0);
  // A wait that finds the proof, and one that runs out: one callback each.
  const tuid = toolUseId();
  const proof = await value.signer.sign({ tool: "send_relay_message", src: value.src, sid: value.sid, tuid });
  const clock = fakeClock(async (count) => {
    if (count === 2) await handoffs.put({ ...auth, toolUseId: tuid, proof, expiresAt: new Date(Date.now() + 60_000) });
  });
  assert.ok(await claudeAttestationFor(plainCall("send_relay_message", tuid), desktopHeaders, auth, value.store, undefined,
    { ...handoffs.use, ...clock, onWait }));
  assert.equal(waits, 1);
  await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...handoffs.use, ...fakeClock(), onWait });
  assert.equal(waits, 2);
});

test("a store read that stalls during the wait is cut off at the 10 s budget: no attestation, miss_after_wait", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  const stalled = new Promise<never>(() => undefined);
  // The third take never answers.
  let takes = 0;
  const stallingTake = { ...handoffs.use, store: { ...handoffs, take: (input: Parameters<ClaudeHandoffStore["take"]>[0]) =>
    ++takes === 3 ? stalled : handoffs.take(input) } };
  const clock = fakeClock();
  const start = clock.now();
  let waits = 0;
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined,
    { ...stallingTake, ...clock, onWait: () => { waits++; } }), undefined);
  assert.deepEqual(clock.sleeps, [100, 150], "no further take after the stalled one");
  assert.equal(takes, 3);
  assert.equal(clock.now() - start, CLAUDE_ASYNC_HANDOFF_WAIT_MS, "the stalled read ended exactly at the budget");
  assert.equal(waits, 1);
  assert.deepEqual(handoffs.logs.at(-1), { message: "claude attestation handoff take", workspace_id: "w1", user_id: "u1",
    tool: "send_relay_message", outcome: "miss_after_wait" });

  // A sentinel read that stalls is cut off the same way, and still re-checks the credential.
  const stallingDeclare = { ...handoffs.use, store: { ...handoffs, asyncDeclared: () => stalled } };
  const declareClock = fakeClock();
  const declareStart = declareClock.now();
  let declareWaits = 0;
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined,
    { ...stallingDeclare, ...declareClock, onWait: () => { declareWaits++; } }), undefined);
  assert.equal(declareClock.now() - declareStart, CLAUDE_ASYNC_HANDOFF_WAIT_MS);
  assert.deepEqual(declareClock.sleeps, []);
  assert.equal(declareWaits, 1);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss_after_wait");

  // A read abandoned at the deadline that fails afterwards changes nothing (and is not an unhandled rejection).
  let fail!: (error: Error) => void;
  const late = new Promise<never>((_, reject) => { fail = reject; });
  const lateFailure = { ...handoffs.use, store: { ...handoffs, asyncDeclared: () => late } };
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined,
    { ...lateFailure, ...fakeClock() }), undefined);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss_after_wait");
  fail(new TypeError("connection reset"));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss_after_wait");
});

test("a slow sentinel read that answers spends the same budget: polling stops 10 s after the first miss", async () => {
  const value = await fixture();
  const handoffs = memoryHandoffs();
  await handoffs.declareAsync(auth);
  const clock = fakeClock();
  const start = clock.now();
  // The lookup answers "declared" after 3 s of the 10 s budget.
  const slowDeclare = { ...handoffs.use, store: { ...handoffs, asyncDeclared: async (input: Parameters<ClaudeHandoffStore["asyncDeclared"]>[0]) => {
    await clock.sleep(3_000);
    return handoffs.asyncDeclared(input);
  } } };
  assert.equal(await claudeAttestationFor(plainCall(), desktopHeaders, auth, value.store, undefined, { ...slowDeclare, ...clock }), undefined);
  const polls = clock.sleeps.slice(1);
  assert.deepEqual(polls.slice(0, 5), [100, 150, 250, 400, 500], "the usual backoff once the lookup answers");
  assert.equal(polls.reduce((sum, ms) => sum + ms, 0), 7_000, "only what is left of the budget");
  assert.equal(clock.now() - start, CLAUDE_ASYNC_HANDOFF_WAIT_MS);
  assert.equal(handoffs.logs.at(-1)!.outcome, "miss_after_wait");
});
