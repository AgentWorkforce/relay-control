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
    if (status !== 200) { response.writeHead(status); response.end(status === 502 ? JSON.stringify({ error: "relaygate_route_not_proxied" }) : ""); return; }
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
  assert.deepEqual(await check.verify(owner), { outcome: "owned_live_readable", attested: owner });
  await check.events(owner, null);
  assert.equal(mints.length, 2, "each read mints a fresh owner token");
  assert.ok(mints.every(body => body.userId === owner.ownerUserId && body.orgId === owner.ownerOrganizationId &&
    body.workspaceId === owner.ownerWorkspaceId && !Object.hasOwn(body, "reader_kind")));
  assert.ok(reads.every(path => path.startsWith(`/v1/sessions/${owner.sessionId}/share-transcript?`) &&
    path.includes(`workspace=${owner.ownerWorkspaceId}`) && path.includes(`source=${owner.source}`)));
  assert.ok(reads[0]?.includes("limit=1"));
  workspaceHeader = "another-workspace";
  assert.deepEqual(await check.verify(owner), { outcome: "unavailable" });
  workspaceHeader = owner.ownerWorkspaceId;
  overflow = true;
  const beforeOverflow = reads.length;
  await check.events(owner, null);
  assert.deepEqual(reads.slice(beforeOverflow).map(path => new URL(path, origin).searchParams.get("limit")),
    ["50", "10", "1"], "an oversized page retries with smaller limits only");
  overflow = false;
  refusal = "not_found";
  assert.deepEqual(await check.verify(owner), { outcome: "refused", reason: "not_found" });
  refusal = null;
  status = 409;
  await assert.rejects(check.events(owner, "cursor"), (error: unknown) => error instanceof ShareError && error.code === "share_generation_changed");
  const beforeRetries = reads.length;
  assert.deepEqual(await check.verify(owner), { outcome: "unavailable" });
  assert.equal(reads.length - beforeRetries, 3, "the unstable first page has a bounded restart");
  status = 404;
  assert.deepEqual(await check.verify(owner), { outcome: "unsupported" });
  assert.equal(check.available(), false);
  assert.equal(reads.length, 12);
  now += 60_001;
  assert.equal(check.available(), true, "a missing route is rechecked after the short support hold");
  status = 200;
  assert.deepEqual(await check.verify(owner), { outcome: "owned_live_readable", attested: owner });
  const kindRequired = new PipelineShareCheck({ ...config, sessionReadApi: { ...config.sessionReadApi!, mintReaderKind: true } }, store);
  assert.equal(kindRequired.available(), false);
  assert.deepEqual(await kindRequired.verify(owner), { outcome: "unsupported" });
  status = 502;
  const unproxied = new PipelineShareCheck(config, store);
  assert.deepEqual(await unproxied.verify(owner), { outcome: "unsupported" });
  assert.equal(unproxied.available(), false);
  status = 200; overflow = true; hugeSingle = true;
  assert.deepEqual(await check.verify(owner), { outcome: "refused", reason: "too_large" });
  await assert.rejects(check.events(owner, null), (error: unknown) =>
    error instanceof ShareError && error.status === 422 && error.code === "too_large");
});
