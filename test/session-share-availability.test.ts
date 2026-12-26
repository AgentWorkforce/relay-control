import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import type { Database } from "../src/database.js";
import { encryptSecret, hashSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { PipelineShareCheck } from "../src/sessions/pipeline-share-check.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

test("Share mints a fixed reader kind only in gate mode and classifies gate refusals", async t => {
  const owner = randomUUID(), organization = randomUUID(), workspace = randomUUID();
  const identity = { ownerUserId: owner, ownerOrganizationId: organization, ownerWorkspaceId: workspace,
    sessionId: "owned-session", source: "codex" };
  const other = { ...identity, ownerUserId: randomUUID(), ownerOrganizationId: randomUUID(), ownerWorkspaceId: randomUUID() };
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const ownerToken = "sh_at_" + "z".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'other@example.test','Other')",
    [owner, other.ownerUserId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Owner org'),($2,'Other org')",
    [organization, other.ownerOrganizationId]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner',$5),($3,$4,'Other workspace','rc-other',$5)`,
    [workspace, organization, other.ownerWorkspaceId, other.ownerOrganizationId, encryptSecret("key", keyring.active)]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member'),($3,$4,'member')",
    [organization, owner, other.ownerOrganizationId, other.ownerUserId]);
  await db.query(`INSERT INTO token_sessions(id,token_family_id,user_id,organization_id,workspace_id,scopes,
    access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at,non_personal_sign_in)
    VALUES ($1,$2,$3,$4,$5,ARRAY['account']::text[],$6,$7,now()+interval '1 day',now()+interval '1 day',false)`,
    [randomUUID(), randomUUID(), owner, organization, workspace, hashSecret(ownerToken), hashSecret(randomUUID())]);
  const mintBodies: Record<string, unknown>[] = [];
  let mintFailure: { status: number; error: string | { code: string }; plain?: boolean } | undefined;
  const issuer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    mintBodies.push(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>);
    res.setHeader("content-type", "application/json");
    if (mintFailure) { res.writeHead(mintFailure.status);
      res.end(mintFailure.plain ? mintFailure.error as string : JSON.stringify({ error: mintFailure.error })); return; }
    const minted = mintBodies.at(-1)!;
    res.end(JSON.stringify({ sessionId: "read-session", userId: minted.userId, orgId: minted.orgId, workspaceId: minted.workspaceId,
      audience: issuerOrigin, scopes: ["rth:read"], accessToken: "rth_at_read_" + "a".repeat(43),
      accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(), refreshToken: "rth_rt_read_" + "b".repeat(43),
      refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tokenType: "Bearer" }));
  });
  const issuerOrigin = await listen(issuer); t.after(() => close(issuer));
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://control.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: issuerOrigin,
    sessionReadApi: { url: issuerOrigin, publicUrl: issuerOrigin, secret: "issuer-secret", mintReaderKind: true },
    relayhistoryPublicUrl: issuerOrigin, bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: null,
    oauthRedirectUrl: "https://control.test/callback", port: 3000, host: "127.0.0.1" };
  const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  let readFailure: { status: number; error: string | { code: string }; plain?: boolean } | undefined;
  const page = JSON.stringify({ sessionId: identity.sessionId, source: identity.source, eligible: true,
    generation: "one", uploadState: "unknown", title: null,
    summary: { short: { status: "not_available" }, long: { status: "not_available" } },
    analysis: { status: "not_available" }, events: [], nextCursor: null });
  const historyFetch = (async (url: string | URL | Request) => readFailure ? new Response(
    readFailure.plain ? readFailure.error as string : JSON.stringify({ error: readFailure.error }),
    { status: readFailure.status }) : new Response(page, { headers: {
      "x-relayhistory-workspace-id": new URL(url instanceof Request ? url.url : String(url)).searchParams.get("workspace")!,
    } })) as typeof fetch;
  const check = new PipelineShareCheck(config, store, historyFetch);
  assert.equal(check.available(), true);
  assert.equal((await check.verify(identity, owner)).outcome, "owned_live_readable");
  assert.deepEqual(mintBodies[0], { userId: owner, orgId: organization, workspaceId: workspace,
    reader_kind: "share", audience: issuerOrigin, scopes: ["rth:read"] });
  config.sessionReadApi!.mintReaderKind = false;
  assert.equal((await check.verify(identity, owner)).outcome, "owned_live_readable");
  assert.deepEqual(mintBodies[1], { userId: owner, orgId: organization, workspaceId: workspace,
    audience: issuerOrigin, scopes: ["rth:read"] });
  config.sessionReadApi!.mintReaderKind = true;
  mintFailure = { status: 403, error: "relaygate_denied", plain: true };
  assert.equal((await check.verify(identity, owner)).outcome, "unsupported");
  mintFailure = undefined;
  assert.equal(check.available(), true, "one person's policy refusal does not disable Share globally");
  assert.equal((await check.verify(other, other.ownerUserId, "create")).outcome, "owned_live_readable");
  assert.equal((await check.events(other, null, other.ownerUserId)).data !== undefined, true);
  mintFailure = { status: 404, error: { code: "relaygate_route_not_proxied" } };
  const missingMintRoute = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await missingMintRoute.verify(identity, owner)).outcome, "unsupported");
  assert.equal(missingMintRoute.available(), false, "missing gate route affects the installation");
  const mintApp = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck: missingMintRoute }));
  const mintOrigin = await listen(mintApp); t.after(() => close(mintApp));
  assert.equal((await request(mintOrigin, "/api/v1/capabilities", { token: ownerToken })).body.capabilities.session_shares, false);
  mintFailure = { status: 404, error: "relaygate_route_not_proxied", plain: true };
  const plainMissingMintRoute = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await plainMissingMintRoute.verify(identity, owner)).outcome, "unsupported");
  assert.equal(plainMissingMintRoute.available(), false);
  mintFailure = { status: 503, error: "temporary" };
  const temporaryMint = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await temporaryMint.verify(identity, owner)).outcome, "unavailable");
  assert.equal(temporaryMint.available(), true);
  mintFailure = undefined;
  const retry = new PipelineShareCheck(config, store, historyFetch);
  readFailure = { status: 403, error: "relaygate_denied", plain: true };
  assert.equal((await retry.verify(identity, owner)).outcome, "unsupported");
  readFailure = undefined;
  assert.equal(retry.available(), true, "one person's read-policy refusal does not disable Share globally");
  assert.equal((await retry.verify(other, other.ownerUserId, "create")).outcome, "owned_live_readable");
  assert.equal((await retry.events(other, null, other.ownerUserId)).data !== undefined, true);
  readFailure = { status: 404, error: { code: "relaygate_route_not_proxied" } };
  const missingReadRoute = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await missingReadRoute.verify(identity, owner)).outcome, "unsupported");
  assert.equal(missingReadRoute.available(), false);
  const readApp = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck: missingReadRoute }));
  const readOrigin = await listen(readApp); t.after(() => close(readApp));
  assert.equal((await request(readOrigin, "/api/v1/capabilities", { token: ownerToken })).body.capabilities.session_shares, false);
  readFailure = { status: 404, error: "relaygate_route_not_proxied", plain: true };
  const plainMissingReadRoute = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await plainMissingReadRoute.verify(identity, owner)).outcome, "unsupported");
  assert.equal(plainMissingReadRoute.available(), false);
  readFailure = { status: 503, error: "temporary" };
  const transient = new PipelineShareCheck(config, store, historyFetch);
  assert.equal((await transient.verify(identity, owner)).outcome, "unavailable");
  assert.equal(transient.available(), true);
});

test("stalled owner membership checks are bounded and release Pipeline read slots", async t => {
  const owner = randomUUID(), organization = randomUUID(), workspace = randomUUID();
  const statements: string[] = [];
  const held: Array<() => void> = [];
  let stall = true;
  const db = {
    transaction: async (run: (tx: { query: (sql: string) => Promise<{ rows: unknown[] }> }) => Promise<unknown>, signal: AbortSignal) => {
      assert.ok(signal, "the same read deadline must reach the database transaction");
      return run({ query: async (sql: string) => {
        statements.push(sql);
        if (sql.includes("organization_memberships")) {
          if (stall) await new Promise<void>((_, reject) => held.push(() => reject(Error("statement timeout"))));
          return { rows: [{ role: "member" }] };
        }
        return { rows: [] };
      } });
    },
  } as unknown as Database;
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const store = new ControlPlaneStore(db, keyring);
  const issuer = createServer(async (req, res) => {
    for await (const _ of req) { /* Drain the mint request. */ }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ sessionId: "read-session", userId: owner, orgId: organization, workspaceId: workspace,
      audience: issuerOrigin, scopes: ["rth:read"], accessToken: "rth_at_read_" + "a".repeat(43),
      accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(), refreshToken: "rth_rt_read_" + "b".repeat(43),
      refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tokenType: "Bearer" }));
  });
  const issuerOrigin = await listen(issuer); t.after(() => close(issuer));
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://control.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: issuerOrigin,
    sessionReadApi: { url: issuerOrigin, publicUrl: issuerOrigin, secret: "issuer-secret", mintReaderKind: false },
    relayhistoryPublicUrl: issuerOrigin, bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: null, oauthRedirectUrl: "https://control.test/callback",
    port: 3000, host: "127.0.0.1" };
  const identity = { ownerUserId: owner, ownerOrganizationId: organization, ownerWorkspaceId: workspace,
    sessionId: "own-session", source: "codex" };
  let payload = JSON.stringify({ sessionId: identity.sessionId, source: identity.source, eligible: true,
    generation: "one", uploadState: "unknown", title: null,
    summary: { short: { status: "not_available" }, long: { status: "not_available" } },
    analysis: { status: "not_available" }, events: [], nextCursor: null });
  const check = new PipelineShareCheck(config, store, (async () => new Response(payload, {
    headers: { "x-relayhistory-workspace-id": workspace },
  })) as typeof fetch);
  const firstFour = Array.from({ length: 4 }, () => check.verify(identity, owner));
  for (let attempt = 0; attempt < 100 && held.length < 4; attempt++) await new Promise(resolve => setTimeout(resolve, 1));
  assert.equal(held.length, 4);
  await assert.rejects(check.verify(identity, owner), (error: unknown) =>
    !!error && typeof error === "object" && (error as { status?: number }).status === 429);
  assert.ok(statements.filter(sql => sql.includes("set_config('lock_timeout', '2s'")).length >= 4,
    "each membership query sets both transaction-local timeouts");
  held.forEach(release => release());
  assert.ok((await Promise.all(firstFour)).every(verdict => verdict.outcome === "unavailable"));
  stall = false;
  assert.deepEqual(await check.verify(identity, owner), { outcome: "owned_live_readable", attested: identity },
    "a later read succeeds after the stalled queries end and their slots are released");
  payload = JSON.stringify({ sessionId: identity.sessionId, source: identity.source,
    eligible: false, reason: "withdrawn" });
  assert.deepEqual(await check.verify(identity, owner), { outcome: "refused", reason: "withdrawn" },
    "the adapter preserves an explicit owner-scoped withdrawal verdict");
  assert.deepEqual((await check.events(identity, null, owner)).data,
    JSON.parse(payload), "the same verdict reaches transcript page reads");
});

test("REST and MCP share saved-page limits while concurrent readers and link holders stay independent", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 9) } };
  const owner = randomUUID(), readerA = randomUUID(), readerB = randomUUID();
  const ownerOrg = randomUUID(), readerOrg = randomUUID(), ownerWs = randomUUID(), readerWs = randomUUID();
  const ownerToken = "sh_at_" + "a".repeat(43), tokenA = "sh_at_" + "b".repeat(43), tokenB = "sh_at_" + "c".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'a@example.test','Reader A'),($3,'b@example.test','Reader B')",
    [owner, readerA, readerB]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Owner org'),($2,'Reader org')", [ownerOrg, readerOrg]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner',$5),($3,$4,'Reader workspace','rc-reader',$5)`,
    [ownerWs, ownerOrg, readerWs, readerOrg, encryptSecret("key", keyring.active)]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member'),($3,$4,'member'),($3,$5,'member')",
    [ownerOrg, owner, readerOrg, readerA, readerB]);
  for (const [user, org, ws, token] of [[owner, ownerOrg, ownerWs, ownerToken],
    [readerA, readerOrg, readerWs, tokenA], [readerB, readerOrg, readerWs, tokenB]] as const) {
    await db.query(`INSERT INTO token_sessions(id,token_family_id,user_id,organization_id,workspace_id,scopes,
      access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at,non_personal_sign_in)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 day',now()+interval '1 day',false)`,
    [randomUUID(), randomUUID(), user, org, ws, ["account", "cli:auth", "rth:read"], hashSecret(token), hashSecret(randomUUID())]);
  }
  const browserToken = "sh_at_" + "d".repeat(43), desktopToken = "sh_at_" + "e".repeat(43);
  const restrictedToken = "sh_at_" + "f".repeat(43);
  for (const [token, scopes] of [[browserToken, ["account"]],
    [desktopToken, ["cli:auth"]], [restrictedToken, ["rth:read"]]] as const) {
    await db.query(`INSERT INTO token_sessions(id,token_family_id,user_id,organization_id,workspace_id,scopes,
      access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at,non_personal_sign_in)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 day',now()+interval '1 day',false)`,
    [randomUUID(), randomUUID(), readerA, readerOrg, readerWs, scopes, hashSecret(token), hashSecret(randomUUID())]);
  }
  const issuer = createServer(async (req, res) => {
    for await (const _ of req) { /* Drain the mint request. */ }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ sessionId: "read-session", userId: owner, orgId: ownerOrg, workspaceId: ownerWs,
      audience: issuerOrigin, scopes: ["rth:read"], accessToken: "rth_at_read_" + "a".repeat(43),
      accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(), refreshToken: "rth_rt_read_" + "b".repeat(43),
      refreshTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tokenType: "Bearer" }));
  });
  const issuerOrigin = await listen(issuer); t.after(() => close(issuer));
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://control.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: issuerOrigin,
    sessionReadApi: { url: issuerOrigin, publicUrl: issuerOrigin, secret: "issuer-secret", mintReaderKind: false },
    relayhistoryPublicUrl: issuerOrigin, bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: null, oauthRedirectUrl: "https://control.test/callback",
    port: 3000, host: "127.0.0.1" };
  const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  const payload = JSON.stringify({ sessionId: "own-session", source: "codex", eligible: true, generation: "one",
    uploadState: "unknown", title: null, summary: { short: { status: "not_available" }, long: { status: "not_available" } },
    analysis: { status: "not_available" }, events: [], nextCursor: null });
  const gates: Array<() => void> = [];
  let held = false, active = 0, maxActive = 0;
  const historyFetch = (async () => {
    const headers = { "content-type": "application/json", "x-relayhistory-workspace-id": ownerWs };
    if (!held) return new Response(payload, { headers });
    return new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        active++; maxActive = Math.max(active, maxActive);
        gates.push(() => { controller.enqueue(new TextEncoder().encode(payload)); controller.close(); active--; });
      },
    }), { headers });
  }) as typeof fetch;
  const app = createServer(createApp({ config, store, sessionSharesEnabled: true,
    shareCheck: new PipelineShareCheck(config, store, historyFetch) }));
  const origin = await listen(app); t.after(() => close(app));
  assert.equal((await request(origin, "/api/v1/session-shares/received", { token: browserToken })).status, 200);
  assert.equal((await request(origin, "/cloud/api/v1/session-shares/received",
    { cookie: `agent_relay_session=${browserToken}` })).status, 200);
  assert.equal((await request(origin, "/api/v1/session-shares/received", { token: desktopToken })).status, 200);
  const restricted = await request(origin, "/api/v1/session-shares/received", { token: restrictedToken });
  assert.equal(restricted.status, 403);
  assert.equal(restricted.body.error, "insufficient_scope");
  const created = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(created.status, 201, created.raw);
  const shareId = created.body.share.id as string, linkToken = (created.body.url as string).split("/").at(-1)!;
  for (const recipientToken of [tokenA, tokenB]) {
    assert.equal((await request(origin, "/api/v1/session-shares/claim", {
      method: "POST", token: recipientToken, body: { token: linkToken },
    })).status, 200);
  }
  const path = `/api/v1/session-shares/received/${shareId}/events`;
  const waitFor = async (count: number) => {
    for (let attempt = 0; attempt < 300 && gates.length < count; attempt++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(gates.length, count);
  };
  held = true;
  const firstFour = Array.from({ length: 4 }, () => request(origin, path, { token: tokenA }));
  await waitFor(4);
  const otherReader = request(origin, path, { token: tokenB });
  await waitFor(5);
  gates[4]!();
  assert.equal((await otherReader).status, 200, "another reader proceeds while four reads are held");
  const excess = await Promise.all(Array.from({ length: 121 }, () => request(origin, path, { token: tokenA })));
  assert.ok(excess.every(result => result.status === 429 && result.body.error === "rate_limited" &&
    Number(result.headers.get("retry-after")) >= 1), "remaining parallel REST reads fail without queueing");
  assert.equal(maxActive, 5, "125 parallel REST reads admit four for the first reader and one for a second");
  for (const gate of gates.slice(0, 4)) gate();
  assert.ok((await Promise.all(firstFour)).every(result => result.status === 200));
  held = false;
  assert.equal((await request(origin, path, { token: tokenB })).status, 200, "slots release after success");
  const mcp = await fetch(`${origin}/api/v1/mcp/shared-sessions`, { method: "POST", headers: {
    authorization: `Bearer ${tokenA}`, "content-type": "application/json", accept: "application/json, text/event-stream",
  }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "open_share",
    arguments: { url: created.body.url, part: "transcript" } } }) });
  assert.equal((await mcp.json() as { result: { structuredContent: { error: string } } }).result.structuredContent.error,
    "rate_limited", "MCP and REST consume one reader page quota");

  const originalProxySetting = process.env.SELFHOST_TRUSTED_PROXIES;
  process.env.SELFHOST_TRUSTED_PROXIES = "1";
  try {
    const preview = (address: string) => request(origin, `/cloud/shared/${linkToken}`, {
      headers: { accept: "application/json", "x-forwarded-for": address },
    });
    for (let count = 0; count < 30; count++) assert.equal((await preview("198.51.100.1")).status, 200);
    assert.equal((await preview("198.51.100.1")).status, 429);
    assert.equal((await preview("198.51.100.2")).status, 200,
      "one address cannot exhaust another address's preview quota for the same link");
  } finally {
    if (originalProxySetting === undefined) delete process.env.SELFHOST_TRUSTED_PROXIES;
    else process.env.SELFHOST_TRUSTED_PROXIES = originalProxySetting;
  }
  for (let count = 0; count < 19; count++) assert.equal((await request(origin, "/api/v1/session-shares/claim", {
    method: "POST", token: tokenA, body: { token: linkToken },
  })).status, 200);
  assert.equal((await request(origin, "/api/v1/session-shares/claim", {
    method: "POST", token: tokenA, body: { token: linkToken },
  })).status, 429);
  assert.equal((await request(origin, "/api/v1/session-shares/claim", {
    method: "POST", token: tokenB, body: { token: linkToken },
  })).status, 200, "one person cannot exhaust another person's claim quota for the same link");
  for (let count = 0; count < 120; count++) assert.equal((await request(origin,
    `/api/v1/session-shares/received/${shareId}`, { token: tokenB })).status, 200);
  const excessiveDetail = await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: tokenB });
  assert.equal(excessiveDetail.status, 429);
  assert.equal(excessiveDetail.body.error, "rate_limited");
  assert.ok(Number(excessiveDetail.headers.get("retry-after")) >= 1);
  for (let count = 0; count < 19; count++) assert.equal((await request(origin,
    `/api/v1/workspaces/${ownerWs}/session-shares`, { method: "POST", token: ownerToken,
      body: { sessionId: "own-session", source: "codex" } })).status, 201);
  const excessiveCreate = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(excessiveCreate.status, 429);
  assert.ok(Number(excessiveCreate.headers.get("retry-after")) >= 1);
  for (let count = 0; count < 30; count++) assert.equal((await request(origin,
    `/api/v1/workspaces/${ownerWs}/session-shares`, { token: ownerToken })).status, 200);
  for (let count = 0; count < 30; count++) assert.equal((await request(origin,
    "/api/v1/session-shares/received", { token: ownerToken })).status, 200);
  const excessiveList = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, { token: ownerToken });
  assert.equal(excessiveList.status, 429);
  assert.equal(excessiveList.body.error, "rate_limited");
});
