import assert from "node:assert/strict";
import test from "node:test";
import https from "node:https";
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import { postCallback, callbackWasNotSent, CallbackError, CallbackVerifier } from "../src/mcp/chatgpt-events/callback.js";
import { ChatEventsError } from "../src/mcp/chatgpt-events/protocol.js";
import type { LookupOptions } from "node:dns";
import { assertPublicCallbackUrl, chatGptCallbackHost, isPublicIpAddress, validatingCallbackLookup } from "../src/mcp/chatgpt-events/callback-policy.js";

test("Cloud callback address policy rejects special-purpose IPv4 and IPv6", () => {
  for (const address of ["127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "198.18.0.1", "224.0.0.1", "240.0.0.1",
    "::", "::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "2001:10::1", "2002:7f00:1::", "64:ff9b::10.0.0.1", "::ffff:127.0.0.1", "invalid"]) {
    assert.equal(isPublicIpAddress(address), false, address);
  }
  for (const address of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) {
    assert.equal(isPublicIpAddress(address), true, address);
  }
});

function resolveWith(addresses: Array<{ address: string; family: number }>, options: LookupOptions = {}) {
  return new Promise<{ error: NodeJS.ErrnoException | null; address: unknown; family?: number }>(resolve => {
    validatingCallbackLookup(async () => addresses)("connectors.api.openai.com", options,
      (error, address, family) => resolve({ error, address, family }));
  });
}

test("socket lookup rejects mixed DNS answers and pins public IPv6 answers", async () => {
  const publicV4 = { address: "1.1.1.1", family: 4 };
  const publicV6 = { address: "2606:4700:4700::1111", family: 6 };
  for (const addresses of [[], [publicV4, { address: "127.0.0.1", family: 4 }],
    [publicV6, { address: "::ffff:10.0.0.1", family: 6 }]]) {
    assert.equal((await resolveWith(addresses)).error?.code, "EPRIVATEADDRESS");
  }
  assert.deepEqual(await resolveWith([publicV6]), { error: null, address: publicV6.address, family: 6 });
  assert.deepEqual(await resolveWith([publicV4, publicV6], { all: true }), { error: null, address: [publicV4, publicV6], family: undefined });
  assert.equal((await resolveWith([publicV6], { family: 4 })).error?.code, "ENODATA");
});

test("ChatGPT callback host restriction remains independent of public DNS policy", () => {
  for (const host of ["chatgpt.com", "connectors.api.openai.com", "sub.chatgpt.com"]) assert.equal(chatGptCallbackHost(host), true);
  for (const host of ["example.com", "openai.com.evil.example", "evilopenai.com"]) assert.equal(chatGptCallbackHost(host), false);
});


test("private literal and local hosts are refused before any network transport", async () => {
  let called = false;
  const transport: typeof fetch = async () => { called = true; return new Response(); };
  for (const host of ["127.0.0.1", "[::1]", "169.254.169.254", "localhost", "foo.localhost", "host.internal", "host.local", "host.local."]) {
    const url = `https://${host}/callback`;
    await assert.rejects(postCallback(url, {}, "{}", new AbortController().signal, false, transport),
      (error: NodeJS.ErrnoException) => error.code === "EPRIVATEADDRESS");
    await assert.rejects(new CallbackVerifier(transport).verify("grant", "sub", url, "secret"),
      (error: unknown) => error instanceof ChatEventsError && error.code === -32602 && error.data?.stage === "delivery");
  }
  assert.equal(called, false);
  assert.equal(assertPublicCallbackUrl("https://1.1.1.1/callback").hostname, "1.1.1.1");
});

for (const connected of [false, true]) {
  test(`native callback failure retains dispatch evidence only after secure connection=${connected}`, async t => {
    const failure = Object.assign(new Error("fixture connection failure"), { code: connected ? "ETIMEDOUT" : "CERT_HAS_EXPIRED" });
    t.mock.method(https, "request", (() => {
      const req = Object.assign(new EventEmitter(), { end: () => queueMicrotask(() => {
        const socket = new EventEmitter();
        req.emit("socket", socket);
        if (connected) socket.emit("secureConnect");
        req.emit("error", failure);
      }) });
      return req;
    }) as unknown as typeof https.request);
    syncBuiltinESMExports();
    t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
    await assert.rejects(postCallback("https://connectors.api.openai.com/fixture", {}, "{}",
      new AbortController().signal, false), error => {
      assert.equal(error, failure, "verification keeps the original error and code");
      assert.equal(callbackWasNotSent(error), !connected);
      return true;
    });
  });
}

test("verification refusals use Cloud retryability categories without leaking transport errors", async () => {
  const secret = "whsec_" + Buffer.alloc(32, 7).toString("base64");
  for (const [status, reason, retryable] of [[408, "http_4xx", true], [429, "http_4xx", true], [403, "http_4xx", false], [503, "http_5xx", true], [302, "challenge_failed", false]] as const) {
    const verifier = new CallbackVerifier(async () => new Response(null, { status }));
    await assert.rejects(verifier.verify("grant", "sub", "https://openai.com/hook", secret), error => {
      assert.ok(error instanceof ChatEventsError);
      assert.deepEqual(error.data, { reason, retryable, stage: "callback_verification",
        ...(!retryable && status !== 302 ? { fallback: "get_recent_events" } : {}) });
      return true;
    });
  }
  const dns = new CallbackVerifier(async () => { throw Object.assign(new Error("secret-in-error"), { code: "ENOTFOUND" }); });
  await assert.rejects(dns.verify("grant", "sub", "https://openai.com/hook", secret), error => {
    assert.ok(error instanceof CallbackError);
    assert.equal(error.data?.retryable, true);
    assert.equal(error.data?.reason, "connection_refused");
    assert.doesNotMatch(error.message, /secret-in-error/);
    return true;
  });
});

test("callback verification cache shares principal/url/key but rechecks changed keys", async () => {
  let challenges = 0;
  const verifier = new CallbackVerifier(async (_url, init) => {
    challenges++;
    return Response.json({ challenge: JSON.parse(String(init?.body)).challenge });
  });
  const secret = "whsec_" + Buffer.alloc(32, 7).toString("base64");
  await verifier.verify("grant-A", "sub-A", "https://openai.com/hook", secret);
  await verifier.verify("grant-A", "sub-B", "https://openai.com/hook", secret);
  assert.equal(challenges, 1);
  await verifier.verify("grant-B", "sub-A", "https://openai.com/hook", secret);
  await verifier.verify("grant-A", "sub-A", "https://openai.com/hook", "whsec_" + Buffer.alloc(32, 8).toString("base64"));
  assert.equal(challenges, 3);

});
