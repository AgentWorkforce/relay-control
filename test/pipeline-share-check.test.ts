import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import { PipelineShareCheck } from "../src/sessions/pipeline-share-check.js";
import { ShareError } from "../src/sessions/share-service.js";
import type { ControlPlaneStore } from "../src/store.js";
import { close, listen } from "./support/harness.js";

test("the production share adapter mints for the owner and reads only the proven transcript", async t => {
  const owner = { ownerUserId: "owner-user", ownerOrganizationId: "owner-org", ownerWorkspaceId: "owner-ws",
    sessionId: "one-session", source: "codex" };
  const mints: Array<Record<string, unknown>> = [];
  const reads: string[] = [];
  let status = 200;
  let gateRouteMissing = false;
  let refusal: string | null = null;
  let overflow = false;
  let hugeSingle = false;
  let workspaceHeader = owner.ownerWorkspaceId;
  const server = createServer(async (request, response) => {
    if (request.url === "/internal/v1/session-read/sessions") {
      assert.equal(request.headers.authorization, "Bearer issuer-secret");
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      mints.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ sessionId: "read-session", userId: owner.ownerUserId, orgId: owner.ownerOrganizationId,
        workspaceId: owner.ownerWorkspaceId, audience: origin, scopes: ["rth:read"],
        accessToken: "rth_at_read_" + "a".repeat(43), accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        refreshToken: "rth_rt_read_" + "b".repeat(43), refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        tokenType: "Bearer" }));
      return;
    }
    reads.push(request.url ?? "");
    assert.equal(request.headers.authorization, `Bearer rth_at_read_${"a".repeat(43)}`);
    if (status !== 200) {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(gateRouteMissing ? JSON.stringify({ error: { code: "relaygate_route_not_proxied" } }) : "");
      return;
    }
    response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": workspaceHeader });
    if (overflow && Number(new URL(request.url ?? "/", origin).searchParams.get("limit")) > 1) {
      response.end("x".repeat(1_048_600)); return;
    }
    if (hugeSingle && Number(new URL(request.url ?? "/", origin).searchParams.get("limit")) === 1) {
      response.end("x".repeat(4_194_400)); return;
    }
    if (refusal) { response.end(JSON.stringify({ sessionId: owner.sessionId, source: owner.source, eligible: false, reason: refusal })); return; }
    response.end(JSON.stringify({ sessionId: owner.sessionId, source: owner.source, eligible: true, generation: "one",
      uploadState: "unknown", title: null, summary: { short: { status: "not_available" }, long: { status: "not_available" } },
      analysis: { status: "not_available" }, events: [], nextCursor: null }));
  });
  const origin = await listen(server); t.after(() => close(server));
  const config = { relayhistoryUrl: origin, sessionReadApi: { url: origin, publicUrl: origin, secret: "issuer-secret", mintReaderKind: false } } as SelfhostConfig;
  const store = { memberRole: async () => "member" } as unknown as ControlPlaneStore;
  let now = 1_000;
  const check = new PipelineShareCheck(config, store, fetch, () => now);
  assert.equal(check.available(), true);
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "owned_live_readable", attested: owner });
  await check.events(owner, null, owner.ownerUserId);
  assert.equal(mints.length, 2, "each read mints a fresh owner token");
  assert.ok(mints.every(body => body.userId === owner.ownerUserId && body.orgId === owner.ownerOrganizationId &&
    body.workspaceId === owner.ownerWorkspaceId && !Object.hasOwn(body, "reader_kind")));
  assert.ok(reads.every(path => path.startsWith(`/v1/sessions/${owner.sessionId}/share-transcript?`) &&
    path.includes(`workspace=${owner.ownerWorkspaceId}`) && path.includes(`source=${owner.source}`)));
  assert.ok(reads[0]?.includes("limit=1"));
  workspaceHeader = "another-workspace";
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "unavailable" });
  workspaceHeader = owner.ownerWorkspaceId;
  overflow = true;
  const beforeOverflow = reads.length;
  await check.events(owner, null, owner.ownerUserId);
  assert.deepEqual(reads.slice(beforeOverflow).map(path => new URL(path, origin).searchParams.get("limit")),
    ["50", "10", "1"], "an oversized page retries with smaller limits only");
  overflow = false;
  refusal = "not_found";
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "refused", reason: "not_found" });
  refusal = null;
  status = 409;
  await assert.rejects(check.events(owner, "cursor", owner.ownerUserId), (error: unknown) => error instanceof ShareError && error.code === "share_generation_changed");
  const beforeRetries = reads.length;
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "unavailable" });
  assert.equal(reads.length - beforeRetries, 3, "the unstable first page has a bounded restart");
  const beforeInvalid = mints.length;
  for (const sessionId of [".", "..", "a/b", "a\\b", "bad\nline"]) {
    await assert.rejects(check.events({ ...owner, sessionId }, null, owner.ownerUserId),
      (error: unknown) => error instanceof ShareError && error.status === 400);
  }
  assert.equal(mints.length, beforeInvalid, "invalid session IDs cannot mint a read token");
  status = 404;
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "unsupported" });
  assert.equal(check.available(), true, "an upstream 404 does not disable shares process-wide");
  assert.equal(reads.length, 12);
  status = 405;
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "unsupported" });
  assert.equal(check.available(), false, "a missing route method is held briefly");
  now += 60_001;
  assert.equal(check.available(), true, "a missing route is rechecked after the short support hold");
  status = 200;
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "owned_live_readable", attested: owner });
  const kindRequired = new PipelineShareCheck({ ...config, sessionReadApi: { ...config.sessionReadApi!, mintReaderKind: true } }, store);
  assert.equal(kindRequired.available(), true);
  assert.deepEqual(await kindRequired.verify(owner, owner.ownerUserId), { outcome: "owned_live_readable", attested: owner });
  assert.equal(mints.at(-1)?.reader_kind, "share", "only the share checker labels its owner-scoped mint");
  status = 502; gateRouteMissing = true;
  const temporary = new PipelineShareCheck(config, store);
  assert.deepEqual(await temporary.verify(owner, owner.ownerUserId), { outcome: "unavailable" });
  assert.equal(temporary.available(), true, "a 502 is temporary even if its body names an unproxied route");
  status = 404;
  const unproxied = new PipelineShareCheck(config, store);
  assert.deepEqual(await unproxied.verify(owner, owner.ownerUserId), { outcome: "unsupported" });
  assert.equal(unproxied.available(), false);
  status = 200; overflow = true; hugeSingle = true;
  assert.deepEqual(await check.verify(owner, owner.ownerUserId), { outcome: "refused", reason: "too_large" });
  await assert.rejects(check.events(owner, null, owner.ownerUserId), (error: unknown) =>
    error instanceof ShareError && error.status === 422 && error.code === "too_large");
});

test("share read slots cap each reader and the process until bodies finish, then release on every outcome", async t => {
  const owner = { ownerUserId: "slot-owner", ownerOrganizationId: "slot-org", ownerWorkspaceId: "slot-ws",
    sessionId: "slot-session", source: "codex" };
  const issuer = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    const mint = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { userId: string; orgId: string; workspaceId: string };
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ sessionId: "read-session", userId: mint.userId, orgId: mint.orgId,
      workspaceId: mint.workspaceId, audience: origin, scopes: ["rth:read"],
      accessToken: "rth_at_read_" + "a".repeat(43), accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(),
      refreshToken: "rth_rt_read_" + "b".repeat(43), refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      tokenType: "Bearer" }));
  });
  const origin = await listen(issuer); t.after(() => close(issuer));
  const config = { relayhistoryUrl: origin, sessionReadApi: { url: origin, publicUrl: origin,
    secret: "issuer-secret", mintReaderKind: false } } as SelfhostConfig;
  const store = { memberRole: async () => "member" } as unknown as ControlPlaneStore;
  const body = JSON.stringify({ sessionId: owner.sessionId, source: owner.source, eligible: true, generation: "one",
    uploadState: "unknown", title: null,
    summary: { short: { status: "not_available" }, long: { status: "not_available" } },
    analysis: { status: "not_available" }, events: [], nextCursor: null });
  const headers = { "content-type": "application/json", "x-relayhistory-workspace-id": owner.ownerWorkspaceId };
  const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
  let mode: "held" | "success" | "refusal" | "error" | "timeout" = "held";
  const fetchImpl = (async () => {
    if (mode === "timeout") throw new DOMException("timed out", "AbortError");
    if (mode === "error") return new Response("upstream error", { status: 500, headers });
    if (mode === "refusal") return new Response(JSON.stringify({ sessionId: owner.sessionId,
      source: owner.source, eligible: false, reason: "not_found" }), { headers });
    if (mode === "held") return new Response(new ReadableStream<Uint8Array>({
      start(controller) { controllers.push(controller); },
    }), { headers });
    return new Response(body, { headers });
  }) as typeof fetch;
  const check = new PipelineShareCheck(config, store, fetchImpl);
  const waitFor = async (count: number) => {
    for (let attempt = 0; attempt < 200 && controllers.length < count; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.equal(controllers.length, count);
  };
  const sameReader = Array.from({ length: 4 }, () => check.events(owner, null, "reader-a"));
  await waitFor(4);
  const excess = await Promise.allSettled(Array.from({ length: 121 }, () => check.events(owner, null, "reader-a")));
  assert.equal(excess.filter(result => result.status === "rejected" && result.reason instanceof ShareError &&
    result.reason.status === 429).length, 121, "125 parallel reads admit only four for one reader");
  const otherReader = check.events(owner, null, "reader-b");
  await waitFor(5);
  controllers[4]!.enqueue(new TextEncoder().encode(body)); controllers[4]!.close();
  await otherReader;
  for (const controller of controllers.slice(0, 4)) { controller.enqueue(new TextEncoder().encode(body)); controller.close(); }
  await Promise.all(sameReader);
  mode = "success";
  await check.events(owner, null, "reader-a");

  for (const outcome of ["refusal", "error", "timeout"] as const) {
    mode = outcome;
    if (outcome === "refusal") {
      const result = await check.events(owner, null, "reader-a");
      assert.equal((result.data as { eligible?: boolean }).eligible, false);
    } else await assert.rejects(check.events(owner, null, "reader-a"));
    mode = "success";
    await check.events(owner, null, "reader-a");
  }

  mode = "held";
  const ownerReads = [...Array.from({ length: 4 }, () => check.events(owner, null, "owner-reader-a")),
    ...Array.from({ length: 2 }, () => check.events(owner, null, "owner-reader-b"))];
  await waitFor(11);
  await assert.rejects(check.events(owner, null, "owner-reader-c"), (error: unknown) =>
    error instanceof ShareError && error.status === 429);
  for (const controller of controllers.slice(5)) { controller.enqueue(new TextEncoder().encode(body)); controller.close(); }
  await Promise.all(ownerReads);

  const processReads = Array.from({ length: 4 }, (_, user) => Array.from({ length: 4 },
    () => check.events({ ...owner, ownerUserId: `process-owner-${user}` }, null, `process-reader-${user}`))).flat();
  await waitFor(27);
  await assert.rejects(check.events(owner, null, "seventeenth-reader"), (error: unknown) =>
    error instanceof ShareError && error.status === 429);
  for (const controller of controllers.slice(11)) { controller.enqueue(new TextEncoder().encode(body)); controller.close(); }
  await Promise.all(processReads);
  mode = "success";
  await check.events(owner, null, "seventeenth-reader");

  mode = "held";
  const detailProofs = Array.from({ length: 4 }, () => check.verify(owner, "reader-a"));
  await waitFor(31);
  await assert.rejects(check.verify(owner, "reader-a"), (error: unknown) =>
    error instanceof ShareError && error.status === 429);
  for (const controller of controllers.slice(27)) { controller.enqueue(new TextEncoder().encode(body)); controller.close(); }
  assert.ok((await Promise.all(detailProofs)).every(verdict => verdict.outcome === "owned_live_readable"));

  const creates = Array.from({ length: 4 }, (_, user) => check.verify(owner, `creator-${user}`, "create"));
  await waitFor(35);
  await assert.rejects(check.verify(owner, "creator-0", "create"), (error: unknown) =>
    error instanceof ShareError && error.status === 429);
  await assert.rejects(check.verify(owner, "creator-4", "create"), (error: unknown) =>
    error instanceof ShareError && error.status === 429);
  const readAlongsideCreates = check.events(owner, null, "separate-read");
  await waitFor(36);
  controllers[35]!.enqueue(new TextEncoder().encode(body)); controllers[35]!.close();
  await readAlongsideCreates;
  for (const controller of controllers.slice(31, 35)) { controller.enqueue(new TextEncoder().encode(body)); controller.close(); }
  assert.ok((await Promise.all(creates)).every(verdict => verdict.outcome === "owned_live_readable"));
});
