import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { encryptSecret, hashSecret } from "../src/crypto.js";
import { NO_FEATURES } from "../src/features.js";
import { migrate } from "../src/migrations.js";
import type { SessionShareCheck, ShareSessionIdentity, ShareCheckVerdict } from "../src/sessions/share-check.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

test("single-session links allow one unrelated org to read only that session and fail closed", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const owner = randomUUID(), recipient = randomUUID(), ownerOrg = randomUUID(), recipientOrg = randomUUID();
  const ownerWs = randomUUID(), recipientWs = randomUUID();
  const ownerToken = "sh_at_" + "a".repeat(43), recipientToken = "sh_at_" + "b".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'recipient@example.test','Recipient')", [owner, recipient]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Owner org'),($2,'Recipient org')", [ownerOrg, recipientOrg]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner',$5),($3,$4,'Recipient workspace','rc-recipient',$5)`,
    [ownerWs, ownerOrg, recipientWs, recipientOrg, encryptSecret("key", keyring.active)]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member'),($3,$4,'member')",
    [ownerOrg, owner, recipientOrg, recipient]);
  for (const [user, org, ws, token] of [[owner, ownerOrg, ownerWs, ownerToken], [recipient, recipientOrg, recipientWs, recipientToken]] as const) {
    await db.query(`INSERT INTO token_sessions(id,token_family_id,user_id,organization_id,workspace_id,scopes,
      access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 day',now()+interval '1 day')`,
      [randomUUID(), randomUUID(), user, org, ws, ["account"], hashSecret(token), hashSecret(randomUUID())]);
  }
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://control.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: "https://history.test",
    sessionReadApi: { url: "https://history.test", publicUrl: "https://history.test", secret: "test-secret-that-is-long-enough" },
    relayhistoryPublicUrl: "https://history.test", bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: "internal-service-token-that-is-long-enough",
    oauthRedirectUrl: "https://control.test/callback", port: 3000, host: "127.0.0.1",
  };
  const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  let erased = false, unavailable = false;
  const seen: ShareSessionIdentity[] = [];
  const check: SessionShareCheck = {
    async verify(identity): Promise<ShareCheckVerdict> {
      seen.push(identity);
      if (unavailable) return { outcome: "unavailable" };
      return !erased && identity.ownerUserId === owner && identity.ownerOrganizationId === ownerOrg &&
        identity.ownerWorkspaceId === ownerWs && identity.sessionId === "own-session" && identity.source === "codex"
        ? { outcome: "owned_live_readable", title: "Own session" } : { outcome: "refused" };
    },
    async summary(_identity, kind) { return { status: "ready", summary: `${kind} summary`, model: "test", builtAt: new Date().toISOString() }; },
    async analysis() { return null; },
    async events(_identity, cursor) { return { error: false, events: [{ eventId: "event-one", ts: new Date().toISOString(),
      source: "codex", sessionId: "own-session", content: "Hello from own-session" }], nextCursor: cursor ? null : "private-upstream-cursor" }; },
  };
  const app = createServer(createApp({ config, store, features: { ...NO_FEATURES, session_shares: true }, shareCheck: check }));
  const origin = await listen(app);
  t.after(() => close(app));
  const created = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(created.status, 201, created.raw);
  assert.match(created.body.url, /\/cloud\/shared\/[A-Za-z0-9_-]{43}$/);
  assert.equal(created.headers.get("cache-control"), "no-store");
  const shareId = created.body.share.id as string;
  const token = created.body.url.split("/").at(-1)!;
  const wrongOwner = await request(origin, `/api/v1/workspaces/${recipientWs}/session-shares`, {
    method: "POST", token: recipientToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(wrongOwner.status, 403);
  const otherSession = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "other-session", source: "codex" },
  });
  assert.equal(otherSession.status, 403);
  const wrongSource = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "claude" },
  });
  assert.equal(wrongSource.status, 403);
  const preview = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } });
  assert.equal(preview.status, 200);
  assert.deepEqual(Object.keys(preview.body).sort(), ["title", "sharedBy", "shortSummary"].sort());
  assert.ok(!preview.raw.includes("own-session"));
  const unknown = await request(origin, `/cloud/shared/${"x".repeat(43)}`, { headers: { accept: "application/json" } });
  assert.equal(unknown.status, 404);
  const csrf = await request(origin, "/cloud/api/v1/session-shares/claim", {
    method: "POST", cookie: `agent_relay_session=${recipientToken}`, body: { token }, headers: { origin: "https://evil.test" },
  });
  assert.equal(csrf.status, 403);
  assert.equal(csrf.body.error, "csrf_rejected");
  const refused = await request(origin, "/api/v1/session-shares/claim", {
    method: "POST", token: "sh_sr_" + "a".repeat(43), body: { token },
  });
  assert.equal(refused.status, 403);
  const readsStart = seen.length;
  const claim = await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token } });
  assert.equal(claim.status, 200, claim.raw);
  assert.equal(claim.body.received.id, shareId);
  assert.equal((await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token } })).status, 200);
  const detail = await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken });
  assert.equal(detail.status, 200, detail.raw);
  assert.equal(detail.body.shortSummary.summary, "short summary");
  const page = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(page.status, 200, page.raw);
  assert.ok(!page.raw.includes("private-upstream-cursor"));
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}/events?cursor=${encodeURIComponent(page.body.nextCursor)}`, { token: recipientToken })).status, 200);
  assert.ok(seen.slice(readsStart).every(identity => identity.ownerUserId === owner && identity.ownerWorkspaceId === ownerWs));
  assert.equal((await request(origin, `/api/v1/session-shares/received/${randomUUID()}`, { token: recipientToken })).status, 404);
  erased = true;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 410);
  erased = false; unavailable = true;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 503);
  unavailable = false;
  await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares/${shareId}`, { method: "DELETE", token: ownerToken });
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 410);
  assert.equal((await request(origin, "/api/v1/session-shares/received", { token: recipientToken })).body.shares[0].status, "revoked");
});

test("session-share routes stay hidden while the feature is off", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const config: SelfhostConfig = { databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://control.test/",
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: "https://history.test",
    sessionReadApi: { url: "https://history.test", publicUrl: "https://history.test", secret: "test-secret-that-is-long-enough" },
    relayhistoryPublicUrl: "https://history.test", bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: null, oauthRedirectUrl: "https://control.test/callback",
    port: 3000, host: "127.0.0.1" };
  const app = createServer(createApp({ config, store: new ControlPlaneStore(db, keyring) }));
  const origin = await listen(app); t.after(() => close(app));
  assert.equal((await request(origin, "/api/v1/session-shares/received")).status, 404);
  assert.equal((await request(origin, `/cloud/shared/${"a".repeat(43)}`)).status, 404);
});
