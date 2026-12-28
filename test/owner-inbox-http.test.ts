import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { SqlExecutor } from "../src/database.js";
import { openQuestion } from "../src/human-inbox/questions.js";
import { openApprovalRequest } from "../src/delegation/approval-requests.js";
import type { McpContext } from "../src/mcp/context.js";
import { registerOwnerInboxReview } from "../src/mcp/human-inbox.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { NO_FEATURES } from "../src/features.js";
import { close, listen, request } from "./support/harness.js";

/** A consented ios_native session: the ordinary device scopes plus the Owner Inbox marker. */
const IOS_NATIVE_SCOPES = ["cli:auth", "rth:read", "rth:sync", "rth:acquire", "owner-inbox:access"];

test("owner confirmation HTTP admits only the owner's live browser or verified Desktop client", async t => {
  const env = await copilotDesktopSetup(t,{},undefined,{approvalsPageEnabled:true});
  const desktop = await env.desktopSignIn({hostName:"owner-client"});
  const created = await openApprovalRequest(env.database,{workspaceId:env.workspaceId,ownerUserId:env.ownerId,
    authMethod:"mcp",origin:env.origin,requester:{agentId:"requester",name:"Requester"},
    request:{actions:[{class:"merge",target:"acme/web#7",conditions:[{type:"ci_green"}]}]}});
  const path = `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox/requests/${created.request_id}`;
  const json = (suffix:string,body:unknown,cookie=desktop.session,origin=env.origin) => request(env.origin,path+suffix,
    {method:"POST",cookie,body,headers:{origin}});
  assert.equal((await request(env.origin,path)).status,401);
  const cli = await env.deviceLogin();
  assert.equal((await request(env.origin,path,{token:cli})).status,403);
  const card = await request(env.origin,path,{cookie:desktop.session});
  assert.equal(card.status,200,card.raw); assert.match(card.body.action_digest,/^[a-f0-9]{64}$/u);
  assert.equal((await request(env.origin,path.replace(env.workspaceId,env.otherWorkspaceId),{cookie:desktop.session})).status,404);
  const other = await env.addMember("other@example.test"), otherSession = await env.browserSession(other);
  assert.equal((await request(env.origin,path,{cookie:otherSession})).status,404);
  const payload={decision:"approve",action_digest:card.body.action_digest};
  assert.equal((await json("/confirmations",payload,desktop.session,"https://phishing.example.test")).status,403);
  const prepared=await json("/confirmations",payload);assert.equal(prepared.status,201,prepared.raw);
  const c=prepared.body;
  const confirm={confirmation_token:c.confirmation_token,action_digest:c.action_digest};
  const tokenClient=await request(env.origin,path+`/confirmations/${c.confirmation_id}`,{method:"POST",token:desktop.accessToken,body:confirm});
  assert.equal(tokenClient.status,404,tokenClient.raw); // Same person, different verified client.
  const decided=await json(`/confirmations/${c.confirmation_id}`,confirm);assert.equal(decided.status,200,decided.raw);
  assert.equal(decided.body.status,"approved");
  assert.equal((await json(`/confirmations/${c.confirmation_id}`,confirm)).status,409);
  const inbox=await request(env.origin,`/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox?inbox_version=1`,{token:desktop.accessToken});
  assert.equal(inbox.status,200,inbox.raw);assert.equal(inbox.body.items.length,0);
});

test("ordinary device grants reject iOS verifiers without consuming or minting", async t => {
  const env = await copilotDesktopSetup(t);
  const browser = await env.browserSession();
  const started = await request(env.origin, "/api/v1/auth/device/start", { method: "POST",
    body: { client_name: "Ordinary device" } });
  assert.equal(started.status, 201, started.raw);
  const approved = await request(env.origin, "/cloud/api/v1/auth/device/approve", { method: "POST", cookie: browser,
    headers: { origin: env.origin }, body: { action: "approve", user_code: started.body.user_code } });
  assert.equal(approved.status, 200, approved.raw);
  const grant = () => env.database.query(`SELECT status,last_polled_at,api_token_session_id
    FROM device_authorizations WHERE user_code=$1`, [started.body.user_code]);
  const sessions = () => env.database.query("SELECT count(*)::int AS n FROM token_sessions");
  const beforeGrant = (await grant()).rows;
  const beforeSessions = (await sessions()).rows;
  for (const code_verifier of ["v".repeat(43), null, 7]) {
    const refused = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
      body: { device_code: started.body.device_code, code_verifier } });
    assert.equal(refused.status, 400, refused.raw);
    assert.equal(refused.body.error, "invalid_grant");
    assert.deepEqual((await grant()).rows, beforeGrant);
    assert.deepEqual((await sessions()).rows, beforeSessions);
  }
  const ordinary = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: started.body.device_code } });
  assert.equal(ordinary.status, 200, ordinary.raw);
  assert.equal(ordinary.body.client_kind, undefined);
  assert.equal((await grant()).rows[0]!.status, "consumed");
});

test("iOS device grant requires browser approval and its S256 verifier before owner inbox use", async t => {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled: true });
  const browser = await env.browserSession();
  const cli = await env.deviceLogin();
  const codeVerifier = "v".repeat(43);
  const challenge = createHash("sha256").update(codeVerifier).digest("base64url");
  const startPath = "/api/v1/auth/device/start";
  const started = await request(env.origin, startPath, { method: "POST", body: {
    client_kind: "ios_native", code_challenge: challenge, code_challenge_method: "S256", workspace_id: env.workspaceId,
  } });
  assert.equal(started.status, 201, started.raw);
  const approveBody = { action: "approve_ios_native", consent: "workspace_and_owner_inbox", user_code: started.body.user_code };
  await assert.rejects(env.database.query(
    "UPDATE device_authorizations SET status='approved' WHERE user_code=$1", [started.body.user_code],
  ), { code: "23514" }); // An older approver cannot mark a native grant consented.
  const approvePath = "/cloud/api/v1/auth/device/approve";
  const verification = new URL(started.body.verification_uri_complete);
  const page = await request(env.origin, verification.pathname + verification.search, { cookie: browser });
  assert.equal(page.status, 200, page.raw);
  assert.match(page.raw, /Approve workspace and Owner Inbox access/);
  assert.match(page.raw, /same workspace access as a CLI sign-in/);
  assert.match(page.raw, /send and receive messages as you/);
  assert.match(page.raw, /answer questions and approve or deny Owner Inbox requests/);
  assert.match(page.raw, /consent:"workspace_and_owner_inbox"/);
  const ordinaryApproval = await request(env.origin, approvePath, { method: "POST", cookie: browser,
    body: { ...approveBody, action: "approve" }, headers: { origin: env.origin } });
  assert.equal(ordinaryApproval.status, 403, ordinaryApproval.raw);
  assert.equal(ordinaryApproval.body.error, "native_consent_required");
  assert.equal((await request(env.origin, approvePath, { method: "POST", token: cli, body: approveBody })).status, 403);
  assert.equal((await request(env.origin, approvePath, { method: "POST", cookie: browser, body: approveBody,
    headers: { origin: "https://other.example.test" } })).status, 403);
  assert.equal((await request(env.origin, approvePath, { method: "POST", cookie: browser,
    body: { ...approveBody, workspace_id: env.otherWorkspaceId }, headers: { origin: env.origin } })).status, 403);
  for (const field of ["access_token_expires_at", "revoked_at"]) {
    const staleBrowser = await env.browserSession();
    const cookieValue = staleBrowser.split("=")[1]!;
    const staleHash = createHash("sha256").update(cookieValue).digest("hex");
    const original = env.database.transaction.bind(env.database);
    env.database.transaction = <T>(run: (tx: SqlExecutor) => Promise<T>) => original(async tx => {
      await tx.query(`UPDATE token_sessions SET ${field}=clock_timestamp() WHERE access_token_hash=$1`, [staleHash]);
      return run(tx);
    });
    try {
      const stale = await request(env.origin, approvePath, { method: "POST", cookie: staleBrowser, body: approveBody,
        headers: { origin: env.origin } });
      assert.equal(stale.status, 401, stale.raw);
      assert.equal(stale.body.error, "session_revoked");
    } finally {
      env.database.transaction = original;
    }
  }
  const allowed = await request(env.origin, approvePath, { method: "POST", cookie: browser, body: approveBody,
    headers: { origin: env.origin } });
  assert.equal(allowed.status, 200, allowed.raw);
  const cliHash = createHash("sha256").update(cli).digest("hex");
  const readLabel = () => env.database.query("SELECT label FROM token_sessions WHERE access_token_hash=$1", [cliHash]);
  const before = await readLabel();
  await assert.rejects(env.database.transaction(async tx => {
    await tx.query("UPDATE token_sessions SET label='legacy-transaction-write' WHERE access_token_hash=$1", [cliHash]);
    await tx.query(`UPDATE device_authorizations SET status='consumed',
      api_token_session_id=(SELECT id FROM token_sessions WHERE access_token_hash=$2) WHERE user_code=$1`,
    [started.body.user_code, cliHash]);
  }), { code: "23514" });
  assert.deepEqual((await readLabel()).rows, before.rows);
  const exchange = (code_verifier?: string) => request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: started.body.device_code, code_verifier } });
  assert.equal((await exchange()).body.error, "invalid_grant");
  assert.equal((await exchange(challenge)).body.error, "invalid_grant");
  const wrongProofField = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: started.body.device_code, desktop_code_verifier: codeVerifier } });
  assert.equal(wrongProofField.body.error, "invalid_grant", wrongProofField.raw);
  const mixedProofFields = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: started.body.device_code, code_verifier: codeVerifier, desktop_code_verifier: codeVerifier } });
  assert.equal(mixedProofFields.status, 400, mixedProofFields.raw);
  assert.equal(mixedProofFields.body.error, "invalid_request");
  assert.deepEqual(await env.store.pollDeviceAuthorization(started.body.device_code, "browser", undefined, codeVerifier),
    { kind: "error", error: "invalid_grant", intervalSeconds: 0 });
  const redeemed = await exchange(codeVerifier);
  assert.equal(redeemed.status, 200, redeemed.raw);
  assert.equal(redeemed.body.client_kind, "ios_native");
  assert.equal(redeemed.body.workspace_id, env.workspaceId);
  assert.equal((await exchange(codeVerifier)).body.error, "invalid_grant");

  const question = await openQuestion(env.database, { workspaceId: env.workspaceId, ownerUserId: env.ownerId },
    { agentId: "requester", name: "Requester" },
    { question: "Which branch?", severity: "normal", idempotency_key: "ios-fixture" });
  const path = `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox/requests/${question.request_id}`;
  const bearer = String(redeemed.body.access_token);
  assert.deepEqual((await env.store.authenticateAccessToken(bearer))!.scopes, IOS_NATIVE_SCOPES);
  const enrollment = await request(env.origin, "/api/v1/me/enrollment-keys", { method: "POST", token: bearer,
    body: { label: "iOS cannot enroll another device" } });
  assert.equal(enrollment.status, 403, enrollment.raw);
  assert.equal(enrollment.body.error, "insufficient_scope");
  const memberWrite = await request(env.origin, `/api/v1/organizations/${env.orgId}/memberships`, {
    method: "POST", token: bearer, body: { email: "native-cannot-administer@fixture.test", name: "Refused", role: "member" },
  });
  assert.equal(memberWrite.status, 403, memberWrite.raw);
  const who = await request(env.origin, "/api/v1/auth/whoami", { token: bearer });
  assert.equal(who.status, 200, who.raw);
  assert.deepEqual(who.body.scopes, IOS_NATIVE_SCOPES);
  const item = await request(env.origin, path, { token: bearer });
  assert.equal(item.status, 200, item.raw);
  assert.equal((await request(env.origin, path.replace(env.workspaceId, env.otherWorkspaceId), { token: bearer })).status, 404);
  const legacy = `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox/questions/${question.request_id}`;
  assert.equal((await request(env.origin, legacy, { method: "POST", token: bearer, body: { answer: "main" } })).status, 403);
  const prepare = await request(env.origin, path + "/confirmations", { method: "POST", token: bearer,
    body: { decision: "answer", action_digest: item.body.action_digest, answer: "main" } });
  assert.equal(prepare.status, 201, prepare.raw);
  const card = prepare.body;
  const confirm = await request(env.origin, path + `/confirmations/${card.confirmation_id}`, { method: "POST", token: bearer,
    body: { confirmation_token: card.confirmation_token, action_digest: card.action_digest } });
  assert.equal(confirm.status, 200, confirm.raw);
  assert.equal(confirm.body.answer, "main");

  const refreshed = await request(env.origin, "/api/v1/auth/token/refresh", { method: "POST",
    body: { refreshToken: redeemed.body.refresh_token } });
  assert.equal(refreshed.status, 200, refreshed.raw);
  assert.deepEqual((await env.store.authenticateAccessToken(refreshed.body.accessToken))!.scopes, IOS_NATIVE_SCOPES);
  assert.equal((await request(env.origin, `/api/v1/organizations/${env.orgId}/memberships`, {
    method: "POST", token: refreshed.body.accessToken,
    body: { email: "native-refreshed-cannot-administer@fixture.test", name: "Refused", role: "member" },
  })).status, 403);
  assert.equal((await request(env.origin, "/api/v1/me/enrollment-keys", {
    method: "POST", token: refreshed.body.accessToken, body: { label: "Still no enrollment" },
  })).status, 403);
  assert.equal((await request(env.origin, path, { token: bearer })).status, 401);
  assert.equal((await request(env.origin, path, { token: refreshed.body.accessToken })).status, 200);
  const retiredBearer = String(refreshed.body.accessToken);
  await env.database.query("DELETE FROM token_sessions WHERE access_token_hash=$1",
    [createHash("sha256").update(retiredBearer).digest("hex")]);
  const receipt = (await env.database.query(`SELECT status,api_token_session_id,ios_consented_at,ios_verified_at
    FROM device_authorizations WHERE user_code=$1`, [started.body.user_code])).rows[0]!;
  assert.equal(receipt.status, "consumed");
  assert.equal(receipt.api_token_session_id, null);
  assert.ok(receipt.ios_consented_at);
  assert.ok(receipt.ios_verified_at);
  const sessionsAfterRetirement = (await env.database.query("SELECT count(*)::int AS n FROM token_sessions")).rows;
  assert.equal((await exchange(codeVerifier)).body.error, "invalid_grant");
  assert.deepEqual((await env.database.query("SELECT count(*)::int AS n FROM token_sessions")).rows, sessionsAfterRetirement);
  assert.equal((await request(env.origin, path, { token: retiredBearer })).status, 401);
  assert.equal((await request(env.origin, `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox?inbox_version=1`,
    { token: retiredBearer })).status, 401);
  assert.equal((await request(env.origin, path + "/confirmations", { method: "POST", token: retiredBearer,
    body: { decision: "answer", action_digest: item.body.action_digest, answer: "main" } })).status, 401);
});

/**
 * A fake sessions Reader for GET /session-intel/work-groups: the person-bound
 * read-token mint and one attested page for the workspace asked for.
 */
async function fakeWorkGroupsReader(t: TestContext) {
  const page = JSON.parse(readFileSync(
    new URL("./fixtures/session-intel-work-groups/page-one.json", import.meta.url), "utf8")) as Record<string, unknown>;
  const secret = "fake-reader-control-secret-".repeat(2);
  const reader = createServer(async (incoming, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of incoming) chunks.push(Buffer.from(chunk));
    const url = new URL(incoming.url!, "http://reader.test");
    if (url.pathname === "/internal/v1/session-read/sessions") {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        sessionId: "reader-session", userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId,
        audience: body.audience, scopes: ["rth:read"], tokenType: "Bearer", accessToken: `rth_at_read_${"a".repeat(43)}`,
        accessTokenExpiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
        refreshToken: `rth_rt_read_${"n".repeat(43)}`,
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      }));
      return;
    }
    const workspace = url.searchParams.get("workspace")!;
    response.writeHead(200, { "content-type": "application/json", "x-relayhistory-workspace-id": workspace });
    response.end(JSON.stringify({ ...page, workspace }));
  });
  const url = await listen(reader);
  t.after(() => close(reader));
  return {
    relayhistoryUrl: url, relayhistoryPublicUrl: url,
    sessionReadApi: { url, publicUrl: url, secret, mintReaderKind: true }, sessionReadMcpReads: true,
  };
}

/** Starts, browser-consents and S256-redeems an ios_native device grant; returns the issued token body. */
async function mintIosNative(env: Awaited<ReturnType<typeof copilotDesktopSetup>>, browser: string, label: string,
  options: { legacyPodApproval?: boolean; legacyPageSubmission?: boolean } = {}) {
  const codeVerifier = label.padEnd(43, "v");
  const challenge = createHash("sha256").update(codeVerifier).digest("base64url");
  const started = await request(env.origin, "/api/v1/auth/device/start", { method: "POST", body: {
    client_kind: "ios_native", code_challenge: challenge, code_challenge_method: "S256", workspace_id: env.workspaceId,
  } });
  assert.equal(started.status, 201, started.raw);
  const approved = await request(env.origin, "/cloud/api/v1/auth/device/approve", { method: "POST", cookie: browser,
    headers: { origin: env.origin }, body: { action: "approve_ios_native", user_code: started.body.user_code,
      // A form loaded from the earlier Inbox-only page posts no consent version.
      ...(options.legacyPageSubmission ? {} : { consent: "workspace_and_owner_inbox" }) } });
  assert.equal(approved.status, 200, approved.raw);
  const consent = await env.database.query("SELECT client_name FROM device_authorizations WHERE user_code=$1",
    [started.body.user_code]);
  assert.equal(consent.rows[0]!.client_name,
    options.legacyPageSubmission ? "Agent Relay for iOS (Owner Inbox)" : "Agent Relay for iOS");
  if (options.legacyPodApproval) {
    // An approval recorded by the Inbox-only consent page (which left the start
    // name in place), still uncollected at upgrade.
    await env.database.query("UPDATE device_authorizations SET client_name='Agent Relay for iOS (Owner Inbox)' WHERE user_code=$1",
      [started.body.user_code]);
  }
  const redeemed = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: started.body.device_code, code_verifier: codeVerifier } });
  assert.equal(redeemed.status, 200, redeemed.raw);
  assert.equal(redeemed.body.client_kind, "ios_native");
  return redeemed.body as Record<string, any>;
}

test("push registration requires an exact live workspace iOS device session, separately from gateway proof", async t => {
  const env = await copilotDesktopSetup(t);
  const browser = await env.browserSession();
  const issued = await mintIosNative(env, browser, "push-device");
  const token = String(issued.access_token);
  const inboxOnly = await mintIosNative(env, browser, "push-inbox", { legacyPageSubmission: true });
  const path = `/api/v1/workspaces/${env.workspaceId}/mobile/push-device`;
  const body = { installation_id: "cc53323f-c97c-4a61-9d48-bcbb578f4858", generation: 1,
    environment: "sandbox", device_token: "a".repeat(64), apns_topic: "com.agentworkforce.relayipad.alpha",
    consent: "owner_inbox_push_v1" };
  const put = (token: string, target = path) => request(env.origin, target, { method: "PUT", body, token });
  assert.equal((await put(await env.deviceLogin())).status, 403);
  assert.equal((await put(String(inboxOnly.access_token))).status, 403);
  assert.equal((await put(token, path.replace(env.workspaceId, env.otherWorkspaceId))).status, 403);
  assert.equal((await request(env.origin, path, { method: "PUT", cookie: browser, body })).status, 401);
  assert.equal((await request(env.origin, path, { method: "POST", token, body })).status, 401);
  assert.equal((await request(env.origin, path, { method: "PUT", token, body: { ...body, consent: undefined } })).status, 400);
  assert.equal((await request(env.origin, path, { method: "PUT", token, body: { ...body, session_id: "spoofed" } })).status, 400);
  assert.equal((await request(env.origin, path, { method: "PUT", token, body: { padding: "x".repeat(4096) } })).status, 413);
  const noGrant = await put(token);
  assert.equal(noGrant.status, 503, noGrant.raw);
  assert.equal(noGrant.headers.get("cache-control"), "no-store");
  assert.equal((await request(env.origin, path, { method: "DELETE", token, body: { ...body, consent: undefined } })).status, 503);

  const { isLiveIosPushSession } = await import("../src/auth/ios-native-proof.js");
  const row = (await env.database.query<{ id: string; user_id: string }>(
    "SELECT id, user_id FROM token_sessions WHERE 'owner-inbox:access'=ANY(scopes) AND 'cli:auth'=ANY(scopes)")).rows[0]!;
  const live = (workspace = env.workspaceId) => isLiveIosPushSession(env.database, workspace, row.user_id, row.id);
  assert.equal(await live(), true);
  assert.equal(await live(env.otherWorkspaceId), false);
  const { encryptSecret } = await import("../src/crypto.js");
  const grant = {
    version: 2, workspace_id: env.workspaceId, owner_user_id: env.ownerId, scope_id: "mobile_v2_demo",
    gateway_origin: "https://push.test", credential: "mpa_live_" + "a".repeat(43),
    register: "mpd_live_" + "b".repeat(43), verify: "mpv_live_" + "c".repeat(43),
  };
  await env.database.query(`INSERT INTO human_inbox_alert_producers
    (workspace_id, owner_user_id, scope_id, gateway_origin, encrypted_credential, expires_at)
    VALUES ($1, $2, $3, $4, $5, clock_timestamp()+interval '1 hour')`,
    [env.workspaceId, env.ownerId, grant.scope_id, grant.gateway_origin,
      encryptSecret(JSON.stringify(grant), env.config.encryptionKeyring.active)]);
  const fetch = globalThis.fetch;
  t.mock.method(globalThis, "fetch", async (input: string | URL | Request, init?: RequestInit) => {
    if (!String(input).startsWith(grant.gateway_origin)) return fetch(input, init);
    assert.equal(String(input), "https://push.test/v2/mobile/push-device");
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer " + grant.register);
    const forwarded = JSON.parse(String(init?.body));
    assert.equal(forwarded.session_id, row.id);
    assert.equal(forwarded.scope_id, grant.scope_id);
    assert.equal(forwarded.device_token, body.device_token);
    assert.equal(forwarded.generation, init?.method === "DELETE" ? 2 : 1);
    return Response.json({ ok: true, data: { registered: init?.method === "PUT" } });
  });
  assert.deepEqual((await put(token)).body, { ok: true, data: { registered: true } });
  assert.deepEqual((await request(env.origin, path, { method: "DELETE", token, body: { ...body, generation: 2 } })).body,
    { ok: true, data: { registered: false } });
  const question = await openQuestion(env.database, { workspaceId: env.workspaceId, ownerUserId: env.ownerId },
    { agentId: "requester", name: "Requester" },
    { question: "Which branch?", severity: "urgent", idempotency_key: "push-fixture" });
  const outbox = (await env.database.query<{ id: string }>(`UPDATE human_inbox_outbox
    SET transport_scope_id=$1, transport_expires_at=clock_timestamp()+interval '5 minutes', delivered_at=clock_timestamp()
    WHERE request_id=$2 AND destination='mobile' RETURNING id`, [grant.scope_id, question.request_id])).rows[0]!;
  const verify = (secret: string, sessionId = row.id) => request(env.origin, path, { method: "POST", token: secret,
    body: { scope_id: grant.scope_id, session_id: sessionId, owner_user_id: row.user_id,
      request_id: question.request_id, idempotency_key: outbox.id } });
  assert.equal((await verify(grant.credential)).status, 401);
  assert.equal((await verify(grant.register)).status, 401);
  assert.equal((await verify("mpv_live_" + "x".repeat(43))).status, 401);
  assert.deepEqual((await verify(grant.verify)).body, { ok: true, data: { eligible: true } });
  assert.deepEqual((await verify(grant.verify, env.otherWorkspaceId)).body, { ok: true, data: { eligible: false } });
  await env.database.query("UPDATE token_sessions SET revoked_at=clock_timestamp() WHERE id=$1", [row.id]);
  assert.deepEqual((await verify(grant.verify)).body, { ok: true, data: { eligible: false } });
  assert.equal(await live(), false);
  assert.equal((await put(token)).status, 401);
});

// Contract: a consented ios_native S256 session is a full device session (the
// Alpha iOS app's workspace, messaging and work-groups routes), while the
// Owner Inbox still demands the exact native proof for its own workspace.
test("a consented ios_native token reaches device routes and the strictly checked Owner Inbox", async t => {
  const env = await copilotDesktopSetup(t, { features: { ...NO_FEATURES, launch: true } }, undefined,
    { approvalsPageEnabled: true, ...await fakeWorkGroupsReader(t) });
  const browser = await env.browserSession();
  const issued = await mintIosNative(env, browser, "contract");
  const bearer = String(issued.access_token);
  assert.deepEqual(String(issued.scope).split(" ").sort(), [...IOS_NATIVE_SCOPES].sort());

  const who = await request(env.origin, "/api/v1/auth/whoami", { token: bearer });
  assert.equal(who.status, 200, who.raw);
  assert.deepEqual(who.body.scopes, IOS_NATIVE_SCOPES);

  const resolved = await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/resolve`, { token: bearer });
  assert.equal(resolved.status, 200, resolved.raw);
  assert.equal(resolved.body.workspaceId, env.workspaceId);
  // Still bound to the approved workspace.
  assert.notEqual((await request(env.origin, `/api/v1/workspaces/${env.otherWorkspaceId}/resolve`, { token: bearer })).status, 200);

  const credential = await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/messaging/identity/credential`,
    { method: "POST", token: bearer });
  assert.equal(credential.status, 200, credential.raw);
  assert.equal(typeof credential.body.identity.token, "string");

  // Workspace tasks share the person-session gate with enrollment keys, not its native refusal.
  const tasks = await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/tasks/tree`, { token: bearer });
  assert.equal(tasks.status, 200, tasks.raw);
  assert.equal(tasks.body.workspace_id, env.workspaceId);
  assert.equal((await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/spawn-targets`, { token: bearer })).status, 200);

  const workGroups = await request(env.origin, `/api/v1/workspaces/${env.workspaceId}/session-intel/work-groups`, { token: bearer });
  assert.equal(workGroups.status, 200, workGroups.raw);
  assert.equal(workGroups.body.contract, "session-intel-work-groups/1");
  assert.equal(workGroups.body.workspace, env.workspaceId);

  // Consented for this one workspace: no organization-wide routes, no
  // enrolling or approving other devices.
  const memberWrite = await request(env.origin, `/api/v1/organizations/${env.orgId}/memberships`, {
    method: "POST", token: bearer, body: { email: "native-contract@fixture.test", name: "Refused", role: "member" },
  });
  assert.equal(memberWrite.status, 403, memberWrite.raw);
  assert.equal((await request(env.origin, `/api/v1/organizations/${env.orgId}/memberships`, { token: bearer })).status, 403);
  assert.equal((await request(env.origin, `/api/v1/organizations/${env.orgId}/fleet`, { token: bearer })).status, 403);
  const orgList = await request(env.origin, "/api/v1/organizations", { token: bearer });
  assert.equal(orgList.status, 403, orgList.raw);
  assert.equal((await request(env.origin, "/api/v1/organizations", { token: await env.deviceLogin() })).status, 200,
    "an ordinary CLI sign-in still lists its organizations");
  // Native credentials are bearer-only: as the browser session cookie they are
  // no session at all, so they cannot mint a Desktop handoff or reach any route.
  const nativeCookie = `agent_relay_session=${bearer}`;
  assert.equal((await request(env.origin, "/cloud/api/v1/auth/whoami", { cookie: nativeCookie })).status, 401);
  const desktopLogin = await fetch(`${env.origin}/cloud/api/v1/cli/login?${new URLSearchParams({
    redirect_uri: "http://127.0.0.1:5123/callback/STATE1", state: "STATE1", client: "desktop",
    code_challenge: createHash("sha256").update("x".repeat(43)).digest("base64url"), code_challenge_method: "S256",
  })}`, { redirect: "manual", headers: { cookie: nativeCookie } });
  assert.equal(desktopLogin.status, 302, "a native cookie is sent to sign in, never issued a Desktop handoff");
  assert.match(desktopLogin.headers.get("location") ?? "", /^\/login\?next=/);
  // The same request with a real browser session does issue the handoff.
  const browserLogin = await fetch(`${env.origin}/cloud/api/v1/cli/login?${new URLSearchParams({
    redirect_uri: "http://127.0.0.1:5123/callback/STATE1", state: "STATE1", client: "desktop", workspace: env.workspaceId,
    code_challenge: createHash("sha256").update("x".repeat(43)).digest("base64url"), code_challenge_method: "S256",
  })}`, { redirect: "manual", headers: { cookie: browser } });
  assert.equal(browserLogin.status, 307);
  assert.equal((await request(env.origin, "/api/v1/me/enrollment-keys", { method: "POST", token: bearer,
    body: { label: "refused" } })).status, 403);
  const otherDevice = await request(env.origin, "/api/v1/auth/device/start", { method: "POST", body: { client_name: "other" } });
  const approveOther = await request(env.origin, "/api/v1/auth/device/approve", { method: "POST", token: bearer,
    body: { action: "approve", user_code: otherDevice.body.user_code } });
  assert.equal(approveOther.status, 403, approveOther.raw);

  const inboxPath = (workspaceId: string) => `/cloud/api/v1/workspaces/${workspaceId}/delegates/inbox?inbox_version=1`;
  const inbox = await request(env.origin, inboxPath(env.workspaceId), { token: bearer });
  assert.equal(inbox.status, 200, inbox.raw);
  assert.ok(Array.isArray(inbox.body.items));
  // Workspace binding: another workspace of the same person is refused.
  assert.equal((await request(env.origin, inboxPath(env.otherWorkspaceId), { token: bearer })).status, 404);

  // The scope alone grants nothing: an ordinary device session (no native
  // consent, no S256 receipt) that somehow carries owner-inbox:access is refused.
  const ordinary = await env.deviceLogin();
  assert.equal((await request(env.origin, inboxPath(env.workspaceId), { token: ordinary })).status, 403);
  await env.database.query(`UPDATE token_sessions SET scopes = array_append(scopes, 'owner-inbox:access')
    WHERE access_token_hash = $1`, [createHash("sha256").update(ordinary).digest("hex")]);
  assert.equal((await request(env.origin, inboxPath(env.workspaceId), { token: ordinary })).status, 403);
  // An unconsented ios_native grant never yields a token at all.
  const codeVerifier = "u".repeat(43);
  const unconsented = await request(env.origin, "/api/v1/auth/device/start", { method: "POST", body: {
    client_kind: "ios_native", code_challenge: createHash("sha256").update(codeVerifier).digest("base64url"),
    code_challenge_method: "S256", workspace_id: env.workspaceId,
  } });
  assert.equal(unconsented.status, 201, unconsented.raw);
  const refused = await request(env.origin, "/api/v1/auth/device/token", { method: "POST",
    body: { device_code: unconsented.body.device_code, code_verifier: codeVerifier } });
  assert.notEqual(refused.status, 200, refused.raw);
  assert.equal(refused.body.access_token, undefined);
});

for (const [kind, legacy] of [
  ["approved by an old server", { legacyPodApproval: true }],
  ["submitted from the old Inbox-only page to a new server", { legacyPageSubmission: true }],
] as const) test(`an ios_native approval ${kind} stays Inbox-only, through refresh`, async t => {
  const env = await copilotDesktopSetup(t, {}, undefined, { approvalsPageEnabled: true });
  const browser = await env.browserSession();
  const issued = await mintIosNative(env, browser, "legacy", legacy);
  // The issued bearer, then (refresh retires it) the one its refresh returns.
  const bearers = [String(issued.access_token), async () => {
    const refreshed = await request(env.origin, "/api/v1/auth/token/refresh",
      { method: "POST", body: { refreshToken: issued.refresh_token } });
    assert.equal(refreshed.status, 200, refreshed.raw);
    return String(refreshed.body.accessToken);
  }] as const;
  for (const next of bearers) {
    const bearer = typeof next === "string" ? next : await next();
    assert.equal(await env.store.authenticateAccessToken(bearer), null, "generic consumers reject Inbox-only credentials");
    assert.deepEqual((await env.store.authenticateAccessToken(bearer, { allowIosNative: true }))!.scopes, ["owner-inbox:access"]);
    const who = await request(env.origin, "/api/v1/auth/whoami", { token: bearer });
    assert.equal(who.status, 200, who.raw);
    assert.deepEqual(who.body.scopes, ["owner-inbox:access"]);
    for (const [method, path, body] of [
      ["GET", `/api/v1/workspaces/${env.workspaceId}/resolve`, undefined],
      ["POST", `/api/v1/workspaces/${env.workspaceId}/messaging/identity/credential`, undefined],
      ["POST", `/api/v1/organizations/${env.orgId}/memberships`, { email: "legacy@fixture.test", name: "No", role: "member" }],
      ["POST", "/api/v1/me/enrollment-keys", { label: "no" }],
    ] as const) {
      const refused = await request(env.origin, path, { method, token: bearer, ...(body ? { body } : {}) });
      assert.equal(refused.status, 403, `${method} ${path}: ${refused.raw}`);
      // Messaging routes answer { error: message, code }; the rest { error: code, message }.
      assert.equal(refused.body.code ?? refused.body.error, "insufficient_scope", `${method} ${path}`);
    }
    const inbox = await request(env.origin, `/cloud/api/v1/workspaces/${env.workspaceId}/delegates/inbox?inbox_version=1`,
      { token: bearer });
    assert.equal(inbox.status, 200, inbox.raw);
  }
});

test("owner inbox MCP decision links reject the other request kind", async t => {
  const server = new McpServer({ name: "test", version: "1" });
  registerOwnerInboxReview(server, {} as McpContext);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  t.after(async () => { await client.close(); await server.close(); });
  await server.connect(serverSide);
  await client.connect(clientSide);
  for (const [name, request_id] of [
    ["approve_owner_request", "huq_abcdefgh"],
    ["deny_owner_request", "huq_abcdefgh"],
    ["answer_owner_question", "apq_abcdefgh"],
  ]) {
    const result = await client.callTool({ name: name!, arguments: { request_id } });
    assert.equal(result.isError, true, name);
    assert.match(JSON.stringify(result.content), /invalid arguments/i, name);
  }
});
