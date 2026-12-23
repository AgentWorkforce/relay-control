import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { hashSecret, opaqueToken } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { WORKLOAD_OWNER_LINK_REDEEM_PATH } from "../src/wag/owner-links.js";
import { WORKLOAD_OWNER_LOOKUP_PATH } from "../src/wag/owner-lookup.js";
import { loadWorkloadRuntime } from "../src/wag/runtime.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

test("a paired Cloud service redeems one proof from a signed-in Control account", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const workspace = randomUUID();
  const owner = randomUUID();
  const org = randomUUID();
  const relayWorkspace = "relaycast-workspace";
  await db.query("INSERT INTO organizations (id, name) VALUES ($1, 'Example team')", [org]);
  await db.query("INSERT INTO users (id, email, name) VALUES ($1, 'owner@example.test', 'Example owner')", [owner]);
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [org, owner]);
  await db.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Example workspace', $3, 'fixture-binding')`, [workspace, org, relayWorkspace]);

  async function session(scopes: string[], authenticatedAt: "recent" | "expired" | "unknown" = "recent",
    workspaceId = workspace, refreshToken = opaqueToken("sh_rt_")) {
    const id = randomUUID();
    const token = opaqueToken("sh_at_");
    await db.query(`INSERT INTO token_sessions (id, token_family_id, user_id, organization_id, workspace_id, label, scopes,
      access_token_hash, refresh_token_hash, access_token_expires_at, refresh_token_expires_at, browser_authenticated_at, last_refreshed_at, non_personal_sign_in)
      VALUES ($1, $1, $2, $3, $4, 'Example session', $5, $6, $7, now() + interval '1 hour', now() + interval '1 day',
      CASE $8::text WHEN 'recent' THEN now() WHEN 'expired' THEN now() - interval '10 minutes' END, now(), false)`,
    [id, owner, org, workspaceId, scopes, hashSecret(token), hashSecret(refreshToken), authenticatedAt]);
    return token;
  }

  const origin = "https://control.example.test";
  const cloud = "https://cloud.example.test";
  const relaycast = "https://relaycast.example.test";
  const resource = `${relaycast}/v1`;
  const registrationId = randomUUID();
  const revision = 2_147_483_649;
  const lookupToken = opaqueToken("relay_wol_");
  const linkToken = opaqueToken("relay_wlc_");
  const key = String(generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }));
  const readRuntime = (linkDigest: string) => async (file: string) => file === "fixture-key" ? key : JSON.stringify([{
    workspace_id: workspace, signing_key_file: "fixture-key", kid: "current", permission_tier: "message",
    resources: { [resource]: ["relay:message:send"] }, owner_lookup: {
      registration_id: registrationId, registration_revision: revision, relaycast_workspace: relayWorkspace,
      resource, credential_sha256: hashSecret(lookupToken), owner_link: { cloud_origin: cloud, credential_sha256: linkDigest },
    },
  }]);
  const keyring = { active: { id: "fixture-key", key: Buffer.alloc(32, 7) } };
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: origin, relaycastUrl: relaycast, relaycastPublicUrl: relaycast, relaygatePublicUrl: relaycast,
    relayhistoryUrl: "https://history.example.test", relayhistoryPublicUrl: "https://history.example.test",
    sessionReadApi: { url: "https://history.example.test", publicUrl: "https://history.example.test", secret: "fixture-history-secret" },
    introspectSecret: "fixture-introspection-secret", introspectAudiences: [], bootstrapToken: "fixture-bootstrap-token",
    encryptionKeyring: keyring, internalServiceToken: "fixture-service-token", oauthRedirectUrl: `${origin}/callback`,
    dashboardUrl: origin, port: 0, host: "127.0.0.1",
  };
  await assert.rejects(loadWorkloadRuntime("fixture.json", config, db, readRuntime(hashSecret(lookupToken))), /credentials must be separate/);
  const readLink = readRuntime(hashSecret(linkToken));
  await assert.rejects(loadWorkloadRuntime("fixture.json", { ...config, introspectSecret: linkToken }, db, readLink),
    /link credentials must be separate from introspection/);
  const scoped = (credential: string) => async (file: string) => file === "fixture-key" ? key : JSON.stringify({
    issuers: JSON.parse(await readLink(file)),
    introspection_credentials: { [resource]: [hashSecret(credential)] },
  });
  await assert.rejects(loadWorkloadRuntime("fixture.json", config, db, scoped(linkToken)),
    /link credentials must be separate from introspection/);
  const introspection = opaqueToken("relay_wic_");
  const runtime = await loadWorkloadRuntime("fixture.json", config, db, scoped(introspection));
  assert.equal(runtime?.workloadIntrospectionCredentials.audienceFor(introspection), resource);
  assert(runtime?.workloadOwnerLinks);
  const server = createServer(createApp({ config, store: new ControlPlaneStore(db, keyring),
    workloadOwnerLinks: runtime.workloadOwnerLinks, workloadOwnerLookup: runtime.workloadOwnerLookup }));
  const local = await listen(server);
  t.after(() => close(server));

  const account = await session(["account"]);
  const browser = { cookie: `agent_relay_session=${account}`, headers: { origin } };
  const confirmPath = `/cloud/api/v1/workspaces/${workspace}/workload-owner-links/confirm`;
  const fresh = () => ({ registration_id: registrationId, registration_revision: revision, challenge: randomBytes(32).toString("base64url") });
  const proof = fresh();
  const confirm = (body: unknown, options = browser, path = confirmPath) => request(local, path, { method: "POST", body, ...options });
  const redeem = (body: unknown, token = linkToken, path = WORKLOAD_OWNER_LINK_REDEEM_PATH) =>
    request(local, path, { method: "POST", body, token });

  assert.equal((await request(local, confirmPath, { method: "POST", body: proof, token: account })).status, 401);
  assert.equal((await confirm(proof, { ...browser, headers: { origin: cloud } })).status, 403);
  const readOnly = await session(["rth:read"]);
  const delegated = await session(["account"]);
  const { rows: [issuedSession] } = await db.query<{ id: string }>(
    "UPDATE token_sessions SET non_personal_sign_in = true WHERE access_token_hash = $1 RETURNING id", [hashSecret(delegated)]);
  assert(issuedSession);
  assert.equal((await confirm(proof, { ...browser, cookie: `agent_relay_session=${delegated}` })).status, 401);
  // Recheck the stored origin under lock even if the earlier browser check passed.
  const locked = await runtime.workloadOwnerLinks.confirm({
    sessionId: issuedSession.id, userId: owner, workspaceId: workspace, organizationId: org,
    accessHash: hashSecret(delegated),
  }, proof);
  assert.equal(locked.status, 403);
  assert.equal((await confirm(proof, { ...browser, cookie: `agent_relay_session=${readOnly}` })).status, 403);
  assert.equal((await confirm(proof, browser, confirmPath.replace(workspace, randomUUID()))).status, 404);
  assert.equal((await confirm({ ...proof, registration_revision: revision - 1 })).status, 404);
  assert.equal((await confirm({ ...proof, owner_id: randomUUID() })).status, 400);
  for (const freshness of ["expired", "unknown"] as const) {
    const stale = await session(["account"], freshness);
    const rejection = await confirm(proof, { ...browser, cookie: `agent_relay_session=${stale}` });
    assert.equal(rejection.status, 403);
    assert.deepEqual(rejection.body, { error: "recent_authentication_required" });
  }
  // Simulate crossing the five-minute deadline while the browser identity
  // query waits for its session lock. Age this test session in the same
  // transaction after the initial check, without relying on a wall timer.
  const delayed = await session(["account"]);
  const transaction = db.transaction.bind(db);
  let delayedOnce = false;
  db.transaction = run => transaction(tx => run({
    exec: tx.exec,
    async query(sql, params) {
      if (!delayedOnce && sql.includes("INSERT INTO relay_workload_owner_link_codes")) {
        await tx.query(`UPDATE token_sessions SET browser_authenticated_at=clock_timestamp()-interval '301 seconds'
          WHERE access_token_hash=$1`, [hashSecret(delayed)]);
        delayedOnce = true;
      }
      return tx.query(sql, params);
    },
  }));
  try {
    const late = await confirm(proof, { ...browser, cookie: "agent_relay_session=" + delayed });
    assert.equal(delayedOnce, true);
    assert.equal(late.status, 403);
    assert.deepEqual(late.body, { error: "recent_authentication_required" });
    assert.equal((await db.query("SELECT 1 FROM relay_workload_owner_link_codes")).rows.length, 0);
  } finally {
    db.transaction = transaction;
  }
  const screen = await fetch(local + `/cloud/workload-owner-links/confirm?registration_id=${registrationId}`, {
    headers: { cookie: browser.cookie },
  });
  assert.equal(screen.status, 200);
  assert.match(screen.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
  assert.match(screen.headers.get("cache-control") ?? "", /no-store/);
  const content = await screen.text();
  assert.match(content, /owner@example\.test/);
  assert.match(content, /Example workspace/);
  assert.match(content, /cloud\.example\.test/);
  const other = randomUUID();
  await db.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Other workspace', 'other-binding', 'fixture-binding')`, [other, org]);
  const wrongWorkspace = await session(["account"], "recent", other);
  const previewPath = `/cloud/workload-owner-links/confirm?registration_id=${registrationId}`;
  const mismatch = await fetch(local + previewPath, { headers: { cookie: `agent_relay_session=${wrongWorkspace}` } });
  assert.match(await mismatch.text(), /Switch to <strong>Example workspace<\/strong>/);
  const blocked = await fetch(local + previewPath, { headers: { cookie: `agent_relay_session=${delegated}` } });
  assert.doesNotMatch(await blocked.text(), /owner@example\.test|Example workspace/);
  const signedOut = await fetch(local + previewPath);
  assert.doesNotMatch(await signedOut.text(), /Example workspace/);

  const refreshToken = opaqueToken("sh_rt_");
  const stale = await session(["account"], "expired", workspace, refreshToken);
  const timestamp = "SELECT browser_authenticated_at FROM token_sessions WHERE access_token_hash = $1";
  const before = await db.query(timestamp, [hashSecret(stale)]);
  const refreshed = await request(local, "/api/v1/auth/token/refresh", { method: "POST", body: { refreshToken } });
  assert.equal(refreshed.status, 200);
  assert.deepEqual((await db.query(timestamp, [hashSecret(refreshed.body.accessToken)])).rows, before.rows);
  assert.equal((await confirm(proof, { ...browser, cookie: `agent_relay_session=${refreshed.body.accessToken}` })).status, 403);

  const issued = await confirm(proof);
  assert.equal(issued.status, 201);
  assert.match(issued.headers.get("cache-control") ?? "", /no-store/);
  assert.equal(issued.body.expires_in, 120);
  assert.equal(issued.body.cloud_origin, cloud);
  assert.equal(issued.body.owner_label, "owner@example.test");
  const use = { ...proof, code: issued.body.code };
  assert.equal((await confirm(proof)).status, 409);
  assert.equal((await redeem(use, lookupToken)).status, 401);
  assert.equal((await redeem(use, account)).status, 401);
  assert.equal((await redeem(use, linkToken, "/cloud" + WORKLOAD_OWNER_LINK_REDEEM_PATH)).status, 404);
  assert.equal((await redeem(use, linkToken, WORKLOAD_OWNER_LOOKUP_PATH)).status, 401);
  for (const override of [{ registration_id: randomUUID() }, { registration_revision: revision - 1 },
    { challenge: fresh().challenge }, { code: opaqueToken("relay_olc_") }]) {
    assert.deepEqual((await redeem({ ...use, ...override })).body, { error: "invalid_grant" });
  }
  const attempted = await Promise.all([redeem(use), redeem(use)]);
  assert.deepEqual(attempted.map(result => result.status).sort(), [200, 400]);
  const accepted = attempted.find(result => result.status === 200)!;
  assert.match(accepted.headers.get("cache-control") ?? "", /no-store/);
  assert.deepEqual(accepted.body, { ...proof, iss: `${origin}/workload-issuers/${workspace}`, workspace,
    relaycast_workspace: relayWorkspace, cloud_origin: cloud, owner_id: owner, owner_label: "owner@example.test", proof_id: accepted.body.proof_id });
  const persisted = await db.query("SELECT code_hash, challenge_hash FROM relay_workload_owner_link_codes WHERE id = $1", [accepted.body.proof_id]);
  assert.deepEqual(persisted.rows, [{ code_hash: hashSecret(use.code), challenge_hash: hashSecret(proof.challenge) }]);
  const audit = await db.query("SELECT action, actor_id FROM admin_audit_events WHERE target = $1 ORDER BY action", [accepted.body.proof_id]);
  assert.deepEqual(audit.rows, [{ action: "workload_owner_link.confirm", actor_id: owner },
    { action: "workload_owner_link.redeem", actor_id: registrationId }]);

  const expired = fresh();
  const expiring = await confirm(expired);
  assert.equal(expiring.status, 201);
  await db.query("UPDATE relay_workload_owner_link_codes SET expires_at = now() - interval '1 second' WHERE code_hash = $1",
    [hashSecret(expiring.body.code)]);
  assert.deepEqual((await redeem({ ...expired, code: expiring.body.code })).body, { error: "invalid_grant" });
  const outstanding = fresh();
  const unspent = await confirm(outstanding);
  assert.equal(unspent.status, 201);
  await db.query("UPDATE workspaces SET relaycast_workspace_id = 'rebinding' WHERE id = $1", [workspace]);
  assert.deepEqual((await redeem({ ...outstanding, code: unspent.body.code })).body, { error: "invalid_grant" });
  await db.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspace, relayWorkspace]);
  await db.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [org, owner]);
  assert.equal((await confirm(fresh())).status, 403);
  assert.deepEqual((await redeem({ ...outstanding, code: unspent.body.code })).body, { error: "invalid_grant" });
  await db.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [org, owner]);
  assert.deepEqual((await redeem({ ...outstanding, code: unspent.body.code })).body, { error: "invalid_grant" });
});
