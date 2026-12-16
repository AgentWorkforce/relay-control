import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { hashSecret } from "../src/crypto.js";
import { DesktopMcpCredentials } from "../src/auth/desktop-mcp-credentials.js";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { McpOAuthSessions } from "../src/mcp/oauth/sessions.js";
import { defaultMigrationsDirectory, migrate } from "../src/migrations.js";
import { personalShareSignIn } from "../src/sessions/share-personal-signin.js";
import { ControlPlaneStore, DASHBOARD_DEVICE_CLIENT } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";

test("origin schema detection does not wait for a pooled query while transactions hold connections", async () => {
  let releaseOutside: (() => void) | undefined;
  let outsideStarted: (() => void) | undefined;
  const started = new Promise<void>(resolve => { outsideStarted = resolve; });
  const held = new Promise<void>(resolve => { releaseOutside = resolve; });
  const database = { query: async () => { outsideStarted!(); await held; return { rows: [{ present: true }] }; } };
  const store = new ControlPlaneStore(database as never, { active: { id: "test", key: Buffer.alloc(32, 7) } });
  const outside = store.sharePersonalOriginAvailable();
  await started;
  let transactionQueries = 0;
  const transaction = { query: async () => { transactionQueries++; return { rows: [{ present: true }] }; } };
  try {
    const inside = Promise.all(Array.from({ length: 10 }, () => store.sharePersonalOriginAvailable(transaction as never)));
    assert.deepEqual(await Promise.race([inside, new Promise((_, reject) => setTimeout(() => reject(Error("transactions waited for the pooled query")), 1_000))]),
      Array(10).fill(true));
    assert.ok(transactionQueries > 0, "transactions query on their own connection");
  } finally { releaseOutside!(); }
  assert.equal(await outside, true);
});

test("native refresh keeps the enrollment mark and does not promote an issued device", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const userId = randomUUID(), orgId = randomUUID(), workspaceId = randomUUID(), keyId = randomUUID();
  const accessToken = "sh_at_" + "a".repeat(43), refreshToken = "sh_rt_" + "b".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'person@example.test','Person')", [userId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [orgId]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [orgId,userId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Workspace','relay','cipher')",
    [workspaceId,orgId]);
  await db.query(`INSERT INTO workspace_api_tokens
    (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at)
    VALUES ($1,$2,'Enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day')`,
    [keyId,workspaceId,hashSecret(randomUUID()),userId]);
  await db.query(`INSERT INTO token_sessions
    (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,
     access_token_expires_at,refresh_token_expires_at,provisioned_by_token_id)
    VALUES ($1,$2,$3,$4,$5,ARRAY['cli:auth']::text[],$6,$7,now()+interval '1 day',now()+interval '1 day',$8)`,
    [randomUUID(),randomUUID(),userId,orgId,workspaceId,hashSecret(accessToken),hashSecret(refreshToken),keyId]);
  const store = new ControlPlaneStore(db,{ active: { id: "test", key: Buffer.alloc(32,7) } });
  const before = await store.authenticateAccessToken(accessToken);
  assert.equal(before?.provisionedByTokenId,keyId);
  assert.equal(personalShareSignIn(before!,false),false);
  const rotated = await store.refresh(refreshToken);
  assert.ok(rotated);
  const after = await store.authenticateAccessToken(rotated.accessToken);
  assert.equal(after?.sessionId,before?.sessionId);
  assert.equal(after?.provisionedByTokenId,keyId);
  assert.equal(personalShareSignIn(after!,false),false);
});

async function provenanceFixture(t: test.TestContext) {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const userId = randomUUID(), organizationId = randomUUID(), workspaceId = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'origin@example.test','Origin')", [userId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [organizationId]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [organizationId,userId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Workspace','relay','cipher')",
    [workspaceId,organizationId]);
  const store = new ControlPlaneStore(db,{ active: { id: "test", key: Buffer.alloc(32,7) } });
  store.enableSharePersonalOrigin();
  const session = async (mark: boolean, scopes = ["cli:auth", "account", "desktop:workspaces"], desktop = false) => {
    const id = randomUUID(), token = "sh_at_" + randomUUID().replaceAll("-", "").padEnd(43,"a");
    await db.query(`INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,
       access_token_expires_at,refresh_token_expires_at,non_personal_sign_in,desktop_host_name,desktop_verified_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 day',now()+interval '1 day',$9,$10,
        CASE WHEN $11::boolean THEN now() END)`,
      [id,randomUUID(),userId,organizationId,workspaceId,scopes,hashSecret(token),hashSecret("sh_rt_"+randomUUID()),
        mark,desktop ? "Desktop" : null,desktop]);
    return { id, token };
  };
  const principal = async (token: string) => {
    const person = await store.authenticateAccessToken(token);
    assert.ok(person);
    return person;
  };
  return { db,store,userId,organizationId,workspaceId,session,principal };
}

test("device approval retains the approver origin for device and browser tokens", async t => {
  const f = await provenanceFixture(t);
  for (const marked of [true,false]) {
    const parent = await f.session(marked);
    for (const client of ["device","browser"] as const) {
      const started = await f.store.startDeviceAuthorization(client === "browser" ? DASHBOARD_DEVICE_CLIENT : "agent-probe", null,
        client === "browser" ? { reserved:true } : {});
      assert.equal(await f.store.decideDeviceAuthorization({ userCode:started.userCode,approve:true,
        userId:f.userId,workspaceId:f.workspaceId,sessionId:parent.id }),"approved");
      const polled = await f.store.pollDeviceAuthorization(started.deviceCode,client);
      assert.equal(polled.kind,"issued");
      if (polled.kind !== "issued") continue;
      const child = await f.principal(polled.tokens.accessToken);
      assert.equal(child.nonPersonalSignIn,marked);
      assert.equal(personalShareSignIn(child,false),!marked);
    }
  }
});

test("Desktop handoff, exchange, provider credential and workspace switch retain origin", async t => {
  const f = await provenanceFixture(t);
  for (const marked of [true,false]) {
    const parent = await f.session(marked);
    const handoff = await f.store.issueDesktopHandoff({ userId:f.userId,organizationId:f.organizationId,
      workspaceId:f.workspaceId,codeChallenge:"c".repeat(43),consentedHostName:"Desktop",sourceSessionId:parent.id });
    const exchanged = await f.store.exchangeDesktopHandoff(handoff.accessToken, () => true);
    assert.ok(exchanged);
    const desktop = await f.principal(exchanged.accessToken);
    assert.equal(desktop.nonPersonalSignIn,marked);
    const secret = "cld_at_" + (marked ? "q" : "r").repeat(43);
    const credentials = new DesktopMcpCredentials(f.db,true);
    await credentials.issue({parentToken:exchanged.accessToken,workspaceId:f.workspaceId,provider:"copilot",
      installationId:randomUUID(),accessToken:secret});
    const resolved = await credentials.resolve(secret);
    assert.equal(resolved?.principal.nonPersonalSignIn,marked);
    assert.equal(personalShareSignIn(resolved!.principal,false),!marked);
    const browser = await f.session(marked);
    const switched = await f.store.switchAccountSession({sessionId:browser.id,userId:f.userId,workspaceId:f.workspaceId});
    assert.ok(switched);
    assert.equal((await f.principal(switched.accessToken)).nonPersonalSignIn,marked);
  }
});

test("a schema probe changing between source read and issuance never promotes a derived session", async t => {
  const f = await provenanceFixture(t);
  const racingStore = () => {
    const store = new ControlPlaneStore(f.db,{ active: { id: "test", key: Buffer.alloc(32,7) } });
    let probes = 0;
    store.sharePersonalOriginAvailable = async () => ++probes > 1;
    return store;
  };
  const marked = async (token: string) => (await f.db.query<{ non_personal_sign_in: boolean }>(
    "SELECT non_personal_sign_in FROM token_sessions WHERE access_token_hash=$1", [hashSecret(token)])).rows[0]?.non_personal_sign_in;

  const switchSource = await f.session(true);
  const switched = await racingStore().switchAccountSession({ sessionId: switchSource.id, userId: f.userId,
    workspaceId: f.workspaceId });
  assert.ok(switched);
  assert.equal(await marked(switched.accessToken), true, "workspace switch retains unknown source as nonpersonal");

  const desktopSource = await f.session(true);
  const desktop = await racingStore().issueDesktopSession({ userId: f.userId, organizationId: f.organizationId,
    workspaceId: f.workspaceId, tokenFamilyId: randomUUID(), sourceSessionId: desktopSource.id });
  assert.equal(await marked(desktop.accessToken), true, "Desktop issue retains unknown source as nonpersonal");

  const handoffSource = await f.session(true);
  const handoff = await racingStore().issueDesktopHandoff({ userId: f.userId, organizationId: f.organizationId,
    workspaceId: f.workspaceId, codeChallenge: "c".repeat(43), sourceSessionId: handoffSource.id });
  assert.equal(await marked(handoff.accessToken), true, "Desktop handoff retains unknown source as nonpersonal");
  const exchanged = await racingStore().exchangeDesktopHandoff(handoff.accessToken, () => true);
  assert.ok(exchanged);
  assert.equal(await marked(exchanged.accessToken), true, "Desktop exchange retains unknown source as nonpersonal");

  const providerSource = await f.session(true, ["cli:auth", "account", "desktop:workspaces"], true);
  const providerToken = "cld_at_" + "r".repeat(43);
  const issuer = new DesktopMcpCredentials(f.db, true);
  await issuer.issue({ parentToken: providerSource.token, workspaceId: f.workspaceId, provider: "copilot",
    installationId: randomUUID(), accessToken: providerToken });
  let probes = 0;
  const resolver = new DesktopMcpCredentials(f.db, async () => ++probes > 1);
  const resolved = await resolver.resolve(providerToken);
  assert.ok(resolved);
  assert.equal(personalShareSignIn(resolved.principal, false), false,
    "an unread provider parent origin cannot authorize share creation");
});

test("an enrolled approver and a pending handoff cannot mint a personal device session", async t => {
  const f = await provenanceFixture(t);
  const key = "sh_ek_" + "k".repeat(43);
  await f.db.query(`INSERT INTO workspace_api_tokens
    (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at)
    VALUES ($1,$2,'Enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day')`,
    [randomUUID(),f.workspaceId,hashSecret(key),f.userId]);
  const exchanged = await f.store.exchangeEnrollmentKey({key,clientName:"Desktop",desktopHostName:"Desktop",clientIp:"127.0.0.1"});
  assert.equal(exchanged.ok,true);
  if (!exchanged.ok) return;
  const parent = await f.principal(exchanged.tokens.accessToken);
  assert.equal(parent.nonPersonalSignIn,true);
  const handoff = await f.store.issueDesktopHandoff({userId:f.userId,organizationId:f.organizationId,
    workspaceId:f.workspaceId,codeChallenge:"c".repeat(43),sourceSessionId:parent.sessionId});
  for (const sourceSessionId of [parent.sessionId,handoff.sessionId]) {
    const started = await f.store.startDeviceAuthorization("agent-probe");
    assert.equal(await f.store.decideDeviceAuthorization({userCode:started.userCode,approve:true,userId:f.userId,
      workspaceId:f.workspaceId,sessionId:sourceSessionId}),"approved");
    const polled = await f.store.pollDeviceAuthorization(started.deviceCode);
    assert.equal(polled.kind,"issued");
    if (polled.kind === "issued") assert.equal(personalShareSignIn(await f.principal(polled.tokens.accessToken),false),false);
  }
});

test("OAuth device approval records the grant's personal proof", async t => {
  const f = await provenanceFixture(t);
  const clientId = `mcpc_${randomUUID()}`;
  await f.db.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
    [clientId,["https://example.test/callback"]]);
  const grantId = randomUUID();
  await f.db.query(`INSERT INTO mcp_oauth_grants
    (id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
    VALUES ($1,$2,$3,$4,$5,'agent-probe',ARRAY['relay:mcp']::text[],'https://control.test/mcp',$6)`,
    [grantId,clientId,f.userId,f.organizationId,f.workspaceId,randomUUID()]);
  for (const personal of [false,true]) {
    const webSessionId = `cse_${randomUUID().replaceAll("-","")}`;
    const started = await f.store.startDeviceAuthorization("agent-probe",null,{webSessionId});
    const approval = await f.store.approveDeviceFromWebSession({userCode:started.userCode,webSessionId,
      userId:f.userId,organizationId:f.organizationId,workspaceId:f.workspaceId,oauthGrantId:grantId,
      approverPersonalSignIn:personal});
    assert.equal(approval.kind,"approved");
    const polled = await f.store.pollDeviceAuthorization(started.deviceCode);
    assert.equal(polled.kind,"issued");
    if (polled.kind === "issued") assert.equal(personalShareSignIn(await f.principal(polled.tokens.accessToken),false),personal);
  }
});

test("native authentication and device approval still use the old schema while Share is off", async t => {
  const f = await provenanceFixture(t);
  const parent = await f.session(false);
  await f.db.query("ALTER TABLE device_authorizations DROP COLUMN approved_by_personal_sign_in");
  await f.db.query("ALTER TABLE token_sessions DROP COLUMN non_personal_sign_in");
  const store = new ControlPlaneStore(f.db,{active:{id:"test",key:Buffer.alloc(32,7)}});
  const beforeMigration = await store.authenticateAccessToken(parent.token);
  assert.ok(beforeMigration);
  assert.equal(beforeMigration.nonPersonalSignIn, undefined,
    "ordinary dashboard sessions keep pre-migration identity and password flows available");
  const started = await store.startDeviceAuthorization("agent-probe");
  assert.equal(await store.decideDeviceAuthorization({userCode:started.userCode,approve:true,
    userId:f.userId,workspaceId:f.workspaceId,sessionId:parent.id}),"approved");
  assert.equal((await store.pollDeviceAuthorization(started.deviceCode)).kind,"issued");
});

test("migration keeps earlier sessions personal but defaults old-pod inserts to non-personal", async t => {
  const f = await provenanceFixture(t);
  for (const table of ["mcp_oauth_authorization_codes", "mcp_oauth_sessions"]) {
    await f.db.query(`ALTER TABLE ${table} DROP COLUMN personal_sign_in`);
  }
  await f.db.query("ALTER TABLE device_authorizations DROP COLUMN approved_by_personal_sign_in");
  await f.db.query("ALTER TABLE token_sessions DROP COLUMN non_personal_sign_in");
  const oldForm = async (access: string, refresh: string) => {
    await f.db.query(`INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,
       access_token_expires_at,refresh_token_expires_at)
      VALUES ($1,$2,$3,$4,$5,ARRAY['account','cli:auth']::text[],$6,$7,now()+interval '1 day',now()+interval '1 day')`,
      [randomUUID(),randomUUID(),f.userId,f.organizationId,f.workspaceId,hashSecret(access),hashSecret(refresh)]);
  };
  const beforeAccess = "sh_at_" + "u".repeat(43), beforeRefresh = "sh_rt_" + "u".repeat(43);
  await oldForm(beforeAccess,beforeRefresh);
  const sql = await readFile(join(defaultMigrationsDirectory(),"0125_share_oauth_personal_signin.sql"),"utf8");
  await f.db.exec(sql);
  const before = await f.principal(beforeAccess);
  assert.equal(personalShareSignIn(before,false),true);
  const afterAccess = "sh_at_" + "v".repeat(43), afterRefresh = "sh_rt_" + "v".repeat(43);
  await oldForm(afterAccess,afterRefresh);
  const after = await f.principal(afterAccess);
  assert.equal(after.nonPersonalSignIn,true);
  assert.equal(personalShareSignIn(after,false),false);
  const refreshed = await f.store.refresh(afterRefresh);
  assert.ok(refreshed);
  assert.equal((await f.principal(refreshed.accessToken)).nonPersonalSignIn,true);
  const switched = await f.store.switchAccountSession({sessionId:before.sessionId,userId:f.userId,workspaceId:f.workspaceId});
  assert.ok(switched);
  assert.equal(personalShareSignIn(await f.principal(switched.accessToken),false),true);
});

test("approval origin is recorded while Share is off and survives polling on another pod", async t => {
  const f = await provenanceFixture(t);
  const keyring = { active: { id: "test", key: Buffer.alloc(32,7) } };
  const offPod = new ControlPlaneStore(f.db,keyring);
  const onPod = new ControlPlaneStore(f.db,keyring);
  onPod.enableSharePersonalOrigin();
  const parent = await f.session(true);
  for (const [approver, poller] of [[offPod,onPod],[onPod,offPod]] as const) {
    const started = await approver.startDeviceAuthorization("agent-probe");
    assert.equal(await approver.decideDeviceAuthorization({ userCode:started.userCode,approve:true,
      userId:f.userId,workspaceId:f.workspaceId,sessionId:parent.id }),"approved");
    const polled = await poller.pollDeviceAuthorization(started.deviceCode);
    assert.equal(polled.kind,"issued");
    if (polled.kind === "issued") {
      assert.equal((await f.principal(polled.tokens.accessToken)).nonPersonalSignIn,true);
    }
  }
  offPod.enableSharePersonalOrigin();
  assert.equal(await offPod.sharePersonalOriginAvailable(),true);
});

test("a personal sign-in and refresh while Share is off remain personal when it is enabled", async t => {
  const f = await provenanceFixture(t);
  const offPod = new ControlPlaneStore(f.db,{active:{id:"test",key:Buffer.alloc(32,7)}});
  const parent = await f.session(false);
  const started = await offPod.startDeviceAuthorization("agent-probe");
  assert.equal(await offPod.decideDeviceAuthorization({ userCode:started.userCode,approve:true,
    userId:f.userId,workspaceId:f.workspaceId,sessionId:parent.id }),"approved");
  const polled = await offPod.pollDeviceAuthorization(started.deviceCode);
  assert.equal(polled.kind,"issued");
  if (polled.kind !== "issued") return;
  const issued = await f.principal(polled.tokens.accessToken);
  assert.equal(issued.nonPersonalSignIn,false);
  assert.equal(personalShareSignIn(issued,false),true);
  const refreshed = await offPod.refresh(polled.tokens.refreshToken);
  assert.ok(refreshed);
  offPod.enableSharePersonalOrigin();
  const after = await f.principal(refreshed.accessToken);
  assert.equal(after.nonPersonalSignIn,false);
  assert.equal(personalShareSignIn(after,false),true);
});

test("missing approval mark is not treated as personal", async t => {
  const f = await provenanceFixture(t);
  const parent = await f.session(false);
  const started = await f.store.startDeviceAuthorization("agent-probe");
  assert.equal(await f.store.decideDeviceAuthorization({ userCode:started.userCode,approve:true,
    userId:f.userId,workspaceId:f.workspaceId,sessionId:parent.id }),"approved");
  await f.db.query("UPDATE device_authorizations SET approved_by_personal_sign_in=NULL WHERE user_code=$1",[started.userCode]);
  const polled = await f.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(polled.kind,"issued");
  if (polled.kind === "issued") assert.equal((await f.principal(polled.tokens.accessToken)).nonPersonalSignIn,true);
});

test("schema detection retries and native, Desktop MCP and OAuth writers use appearing columns", async t => {
  const f = await provenanceFixture(t);
  for (const table of ["mcp_oauth_authorization_codes", "mcp_oauth_sessions"]) {
    await f.db.query(`ALTER TABLE ${table} DROP COLUMN personal_sign_in`);
  }
  await f.db.query("ALTER TABLE device_authorizations DROP COLUMN approved_by_personal_sign_in");
  await f.db.query("ALTER TABLE token_sessions DROP COLUMN non_personal_sign_in");
  let now = 1_000;
  const store = new ControlPlaneStore(f.db,{active:{id:"test",key:Buffer.alloc(32,7)}},5,{originNow:()=>now});
  const credentials = new DesktopMcpCredentials(f.db,tx=>store.sharePersonalOriginAvailable(tx));
  const oauth = new McpOAuthSessions(f.db,{protocol:createMcpOAuthProtocol({publicOrigin:"https://control.test"}),
    tenancyMode:"single",personalSignInColumn:tx=>store.sharePersonalOriginAvailable(tx)});
  store.enableSharePersonalOrigin();
  assert.equal(await store.sharePersonalOriginAvailable(),false);
  assert.equal((await store.readiness()).ready,false);
  const sql = await readFile(join(defaultMigrationsDirectory(),"0125_share_oauth_personal_signin.sql"),"utf8");
  await f.db.exec(sql);
  assert.equal(await store.sharePersonalOriginAvailable(),false);
  now += 30_001;
  assert.equal(await store.sharePersonalOriginAvailable(),true);
  assert.equal((await store.readiness()).ready,true);
  const parent = await f.session(false,["cli:auth","account","desktop:workspaces"],true);
  const childToken = "cld_at_" + "c".repeat(43);
  await credentials.issue({parentToken:parent.token,workspaceId:f.workspaceId,provider:"copilot",
    installationId:randomUUID(),accessToken:childToken});
  const childMark = await f.db.query<{non_personal_sign_in:boolean}>(`SELECT non_personal_sign_in
    FROM token_sessions WHERE access_token_hash=$1`,[hashSecret(childToken)]);
  assert.equal(childMark.rows[0]?.non_personal_sign_in,false,"Desktop MCP writes the personal mark after migration appears");
  const clientId = `mcpc_${randomUUID()}`, grantId = randomUUID(), tokenFamilyId = randomUUID();
  await f.db.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)",
    [clientId,["https://example.test/callback"]]);
  await f.db.query(`INSERT INTO mcp_oauth_grants
    (id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
    VALUES ($1,$2,$3,$4,$5,'agent-probe',ARRAY['relay:mcp']::text[],'https://control.test/mcp',$6)`,
    [grantId,clientId,f.userId,f.organizationId,f.workspaceId,tokenFamilyId]);
  const issued = await f.db.transaction(tx=>oauth.issue(tx,{grantId,tokenFamilyId,userId:f.userId,
    organizationId:f.organizationId,workspaceId:f.workspaceId,scopes:["relay:mcp"],personalSignIn:true}));
  const oauthMark = await f.db.query<{personal_sign_in:boolean}>(`SELECT personal_sign_in
    FROM mcp_oauth_sessions WHERE id=$1`,[issued.sessionId]);
  assert.equal(oauthMark.rows[0]?.personal_sign_in,true,"OAuth writes the personal mark after migration appears");
});
