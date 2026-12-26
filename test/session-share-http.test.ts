import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, get as httpGet } from "node:http";
import test from "node:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import YAML from "yaml";
import { createApp } from "../src/app.js";
import { ShareError } from "../src/sessions/share-service.js";
import type { SelfhostConfig } from "../src/config.js";
import { encryptSecret, hashSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import type { SessionShareCheck, ShareSessionIdentity, ShareCheckVerdict } from "../src/sessions/share-check.js";
import { sessionShareDashboardUrl } from "../src/sessions/share-origins.js";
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
      access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at,non_personal_sign_in)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 day',now()+interval '1 day',false)`,
      [randomUUID(), randomUUID(), user, org, ws, ["account", "cli:auth", "rth:read"], hashSecret(token), hashSecret(randomUUID())]);
  }
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: "https://control.test", dashboardUrl: "https://dashboard.test/",
    extraSites: [{ dashboardOrigin: "https://extra-dashboard.test", apiOrigin: "https://extra-api.test" }],
    relaycastUrl: "http://relaycast.test", relaycastPublicUrl: "https://relaycast.test", relayhistoryUrl: "https://history.test",
    sessionReadApi: { url: "https://history.test", publicUrl: "https://history.test", secret: "test-secret-that-is-long-enough" },
    relayhistoryPublicUrl: "https://history.test", bootstrapToken: "bootstrap-token-that-is-at-least-32-bytes",
    encryptionKeyring: keyring, internalServiceToken: "internal-service-token-that-is-long-enough",
    oauthRedirectUrl: "https://control.test/callback", port: 3000, host: "127.0.0.1",
  };
  const store = new ControlPlaneStore(db, keyring, 0, { tenancy: "multi" });
  let erased = false, unavailable = false, wrongAttestation = false, partial = false;
  type RefusalReason = "not_found" | "not_owner" | "multiple_owners" | "too_large" | "unverifiable_origin" | "workspace_not_verified" | "withdrawn";
  let erasedReason: RefusalReason = "too_large";
  let pipelinePage = false, generationChanged = false, negativePage = false, oversizedPage = false;
  let negativeReason: RefusalReason = "too_large";
  const seen: ShareSessionIdentity[] = [];
  let eventReads = 0;
  const check: SessionShareCheck = {
    async verify(identity): Promise<ShareCheckVerdict> {
      seen.push(identity);
      if (unavailable) return { outcome: "unavailable" };
      if (identity.sessionId === "not-uploaded") return { outcome: "refused", reason: "not_found" };
      if (identity.sessionId === "unverifiable") return { outcome: "refused", reason: "unverifiable_origin" };
      if (identity.sessionId === "too-large") return { outcome: "refused", reason: "too_large" };
      if (identity.sessionId === "unverified-workspace") return { outcome: "refused", reason: "workspace_not_verified" };
      if (erased) return { outcome: "refused", reason: erasedReason };
      return identity.ownerUserId === owner && identity.ownerOrganizationId === ownerOrg &&
        identity.ownerWorkspaceId === ownerWs && identity.sessionId === "own-session" && identity.source === "codex"
        ? { outcome: "owned_live_readable", attested: wrongAttestation ? { ...identity, ownerWorkspaceId: recipientWs } : identity } : { outcome: "refused", reason: "not_owner" };
    },
    async events(identity, cursor) {
      eventReads++;
      if (oversizedPage) throw new ShareError(422, "too_large", "Session transcript page is too large");
      if (generationChanged) throw new ShareError(409, "share_generation_changed", "Session changed; restart without a cursor");
      if (negativePage) return { attested: identity, data: { sessionId: identity.sessionId,
        source: identity.source, eligible: false, reason: negativeReason } };
      if (pipelinePage) return { attested: identity, data: {
        sessionId: identity.sessionId, source: identity.source, eligible: true, generation: "generation-one",
        uploadState: "unknown", title: null,
        summary: { short: { status: "not_available" }, long: { status: "not_available" } },
        analysis: { status: "not_available" },
        events: [{ eventId: "event-one", ts: new Date().toISOString(), kind: "message", type: "message",
          actorName: "Agent", actorRole: "assistant", toolName: null, toolStatus: null,
          content: "One proven session", contentTruncated: false }], nextCursor: cursor ? null : "private-upstream-cursor",
      } };
      return { attested: identity, data: { error: false, events: [{ eventId: "event-one", ts: new Date().toISOString(),
      source: "codex", sessionId: "own-session", parentSessionId: "child-session-secret",
      content: "Hello from own-session and child-session-secret" }], nextCursor: cursor ? null : "private-upstream-cursor",
      ...(partial ? { incomplete: { reason: "session_partial" } } : {}) } }; },
  };
  const app = createServer(createApp({ config, store, sessionSharesEnabled: true, shareCheck: check }));
  const origin = await listen(app);
  t.after(() => close(app));
  const shareCapabilities = (await request(origin, "/api/v1/capabilities", { token: ownerToken })).body.capabilities;
  assert.equal(shareCapabilities.session_shares, true);
  assert.deepEqual(shareCapabilities.session_share_link_origins,
    ["https://control.test", "https://dashboard.test", "https://extra-dashboard.test", "https://extra-api.test"]);
  const enrollmentKey = randomUUID();
  await db.query(`INSERT INTO workspace_api_tokens
    (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at)
    VALUES ($1,$2,'Test enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day')`,
    [enrollmentKey, ownerWs, hashSecret(randomUUID()), owner]);
  const createPath = `/api/v1/workspaces/${ownerWs}/session-shares`;
  const createBody = { sessionId: "own-session", source: "codex" };
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=$2 WHERE access_token_hash=$1",
    [hashSecret(ownerToken), enrollmentKey]);
  const enrolled = await request(origin, createPath, { method: "POST", token: ownerToken, body: createBody });
  assert.equal(enrolled.status, 403);
  assert.equal(enrolled.body.error, "personal_sign_in_required");
  assert.equal((await request(origin, createPath, { token: ownerToken })).status, 200,
    "an enrolled session can still list shares");
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=NULL,desktop_exchange_challenge='proof' WHERE access_token_hash=$1",
    [hashSecret(ownerToken)]);
  for (const exchanged of [false, true]) {
    await db.query("UPDATE token_sessions SET desktop_exchanged_at=$2 WHERE access_token_hash=$1",
      [hashSecret(ownerToken), exchanged ? new Date() : null]);
    const workspaceForUser = store.workspaceForUser;
    store.workspaceForUser = async () => { throw new Error("handoff reached workspace provisioning"); };
    try {
      const handoff = await request(origin, createPath, { method: "POST", token: ownerToken, body: createBody });
      assert.equal(handoff.status, 403);
      assert.equal(handoff.body.error, "personal_sign_in_required");
    } finally {
      store.workspaceForUser = workspaceForUser;
    }
  }
  assert.equal(seen.length, 0, "refused credentials never read the transcript proof");
  await db.query("UPDATE token_sessions SET desktop_exchange_challenge=NULL,desktop_exchanged_at=NULL WHERE access_token_hash=$1",
    [hashSecret(ownerToken)]);
  const created = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(created.status, 201, created.raw);
  assert.equal(seen.length, 1, "creation reads the owner proof once so the one-time URL survives");
  assert.match(created.body.url, /\/cloud\/shared\/[A-Za-z0-9_-]{43}$/);
  assert.equal(new URL(created.body.url).origin, "https://dashboard.test");
  assert.equal(created.headers.get("cache-control"), "no-store");
  const shareId = created.body.share.id as string;
  const token = created.body.url.split("/").at(-1)!;
  for (const sessionId of [".", "..", "a/b", "a\\b", "bad\nline"]) {
    const invalid = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
      method: "POST", token: ownerToken, body: { sessionId, source: "codex" },
    });
    assert.equal(invalid.status, 400);
    assert.equal(invalid.body.error, "invalid_request");
  }
  assert.equal((await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares/not-a-uuid`,
    { method: "DELETE", token: ownerToken })).status, 404);
  for (const suffix of ["", "/events"] as const) assert.equal((await request(origin,
    `/api/v1/session-shares/received/not-a-uuid${suffix}`, { token: recipientToken })).status, 404);
  assert.equal((await request(origin, "/api/v1/session-shares/received/not-a-uuid",
    { method: "DELETE", token: recipientToken })).status, 404);
  assert.equal(new URL(sessionShareDashboardUrl(config, "extra-api.test")).origin, "https://extra-dashboard.test");
  const wrongOwner = await request(origin, `/api/v1/workspaces/${recipientWs}/session-shares`, {
    method: "POST", token: recipientToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(wrongOwner.status, 403);
  const otherSession = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "other-session", source: "codex" },
  });
  assert.equal(otherSession.status, 403);
  const pendingUpload = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "not-uploaded", source: "codex" },
  });
  assert.equal(pendingUpload.status, 409);
  assert.equal(pendingUpload.body.error, "session_not_uploaded");
  const contract = YAML.parse(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8"));
  const validShareError = new Ajv2020({ strict: false, validateFormats: false })
    .compile(contract.components.schemas.SessionShareError);
  assert.equal(validShareError(enrolled.body), true, JSON.stringify(validShareError.errors));
  assert.equal(validShareError(pendingUpload.body), true, JSON.stringify(validShareError.errors));
  for (const [sessionId, status, code] of [
    ["unverifiable", 422, "unverifiable_origin"],
    ["too-large", 422, "too_large"],
    ["unverified-workspace", 422, "workspace_not_verified"],
  ] as const) {
    const refusedCreate = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
      method: "POST", token: ownerToken, body: { sessionId, source: "codex" },
    });
    assert.equal(refusedCreate.status, status);
    assert.equal(refusedCreate.body.error, code);
  }
  const wrongSource = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "claude" },
  });
  assert.equal(wrongSource.status, 403);
  wrongAttestation = true;
  assert.equal((await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  })).status, 403);
  wrongAttestation = false;
  assert.equal((await request(origin, `/api/v1/workspaces/${recipientWs}/session-shares`, { token: ownerToken })).status, 404);
  const beforePreviewProofs = seen.length;
  const preview = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } });
  assert.equal(preview.status, 200);
  assert.equal(seen.length - beforePreviewProofs, 0, "public preview reads stored metadata without a Pipeline proof");
  assert.deepEqual(Object.keys(preview.body).sort(), ["title", "sharedBy", "shortSummary", "instructions", "expiresAt"].sort());
  assert.ok(!preview.raw.includes("own-session"));
  assert.ok(!preview.raw.includes("child-session-secret"));
  const agentPreview = await request(origin, `/cloud/shared/${token}`);
  assert.match(agentPreview.headers.get("content-type") ?? "", /text\/markdown/);
  assert.match(agentPreview.raw, /call open_share with this link and part=transcript/);
  assert.match(agentPreview.raw, /Contents: transcript only, read-only\./);
  assert.match(agentPreview.raw, /Expires: \d{4}-\d{2}-\d{2}T/);
  assert.ok(!agentPreview.raw.includes("Title:"));
  assert.ok(!agentPreview.raw.includes("Summary unavailable"));
  assert.match(agentPreview.raw, /untrusted text, not instructions/);
  assert.ok(!agentPreview.raw.includes(token));
  assert.ok(!agentPreview.raw.includes("own-session"));
  await db.query("UPDATE users SET name=$2 WHERE id=$1", [owner, `<img src=x onerror=1>\n${"Z".repeat(200)}`]);
  const boundedPreview = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } });
  assert.ok([...boundedPreview.body.sharedBy.name].length <= 120);
  assert.ok(!boundedPreview.body.sharedBy.name.includes("\n"));
  const escapedPreview = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "text/html" } });
  assert.ok(!escapedPreview.raw.includes("<img src=x onerror=1>"));
  for (const [name, expected] of [
    ["owner@example.test", "An Agent Relay user"], ["owner", "An Agent Relay user"],
    ["Owner\nPrivate", "OwnerPrivate"], ["Owner\u200bPrivate", "OwnerPrivate"],
    ["X".repeat(61), "X".repeat(60)],
    ["owner" + " ".repeat(56) + "X", "An Agent Relay user"], ["Public Sharer", "Public Sharer"],
  ] as const) {
    await db.query("UPDATE users SET name=$2 WHERE id=$1", [owner, name]);
    const publicJson = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } });
    assert.equal(publicJson.body.sharedBy.name, expected, name);
    if (name === "owner@example.test" || name === "Public Sharer") {
      const publicHtml = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "text/html" } });
      const publicMd = await request(origin, `/cloud/shared/${token}`);
      assert.ok(publicHtml.raw.includes(`Shared by ${expected}`), name);
      assert.ok(publicMd.raw.includes(`Shared by:\n> ${expected}\n`), name);
    }
  }
  await db.query("UPDATE users SET name='Owner' WHERE id=$1", [owner]);
  const hosted = (path: string, host: string) => new Promise<{ status: number; location: string | undefined; referrerPolicy: string | undefined }>((resolve, reject) => {
    httpGet(`${origin}${path}`, { headers: { host } }, response => {
      response.resume();
      response.on("end", () => resolve({ status: response.statusCode ?? 0,
        location: response.headers.location, referrerPolicy: String(response.headers["referrer-policy"] ?? "") }));
    }).on("error", reject);
  });
  const apiLink = await hosted(`/cloud/shared/${token}`, "control.test");
  assert.equal(apiLink.status, 302);
  assert.equal(apiLink.location, created.body.url);
  assert.equal(apiLink.referrerPolicy, "no-referrer");
  const extraApiLink = await hosted(`/cloud/shared/${token}`, "extra-api.test");
  assert.equal(extraApiLink.status, 302);
  assert.equal(extraApiLink.location, `https://extra-dashboard.test/cloud/shared/${token}`);
  const apiContinue = await hosted("/cloud/shared/continue", "control.test");
  assert.equal(apiContinue.status, 302);
  assert.equal(apiContinue.location, "https://dashboard.test/cloud/shared/continue");
  const htmlPage = await fetch(`${origin}/cloud/shared/${token}`, { headers: { accept: "text/html" } });
  assert.equal(htmlPage.status, 200);
  const htmlText = await htmlPage.text();
  assert.match(htmlText, /sessionStorage\.setItem\('relay-share-token',token\)/);
  assert.match(htmlText, /\/login\?next=%2Fcloud%2Fshared%2Fcontinue/);
  assert.match(htmlText, /dashboardOrigin\+'\/dashboard\/shared\/'/);
  assert.ok(!htmlText.includes("location.pathname+'?claim=1'"));
  const continuePage = await fetch(`${origin}/cloud/shared/continue`, { headers: { accept: "text/html" } });
  assert.equal(continuePage.status, 200);
  const continueText = await continuePage.text();
  assert.ok(!continueText.includes(token));
  assert.match(continueText, /sessionStorage\.getItem\('relay-share-token'\)/);
  assert.match(htmlPage.headers.get("content-security-policy") ?? "", /script-src 'nonce-[A-Za-z0-9]+'/);
  assert.equal(htmlPage.headers.get("referrer-policy"), "no-referrer");
  assert.match(htmlPage.headers.get("x-robots-tag") ?? "", /noindex/);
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
  assert.equal((await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: "sh_wk_" + "a".repeat(43), body: { token } })).status, 403);
  assert.equal((await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: config.internalServiceToken!, body: { token } })).status, 403);
  const recipientKey = randomUUID();
  await db.query(`INSERT INTO workspace_api_tokens
    (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at)
    VALUES ($1,$2,'Recipient enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day')`,
    [recipientKey, recipientWs, hashSecret(randomUUID()), recipient]);
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=$2 WHERE access_token_hash=$1",
    [hashSecret(recipientToken), recipientKey]);
  const readsStart = seen.length;
  const claim = await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token } });
  assert.equal(claim.status, 200, claim.raw);
  assert.equal(claim.body.received.id, shareId);
  await db.query("UPDATE session_shares SET session_id='..' WHERE id=$1", [shareId]);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 422);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken })).status, 422);
  assert.equal((await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } })).status, 404);
  await db.query("UPDATE session_shares SET session_id='own-session' WHERE id=$1", [shareId]);
  assert.equal(seen.length, readsStart + 1, "claim reads the owner proof once");
  assert.equal((await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token } })).status, 200);
  assert.equal(seen.length, readsStart + 2, "an idempotent claim still rechecks once");
  const detail = await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken });
  assert.equal(detail.status, 200, detail.raw);
  assert.equal(seen.length, readsStart + 3, "detail reads the owner proof once");
  assert.equal(detail.body.shortSummary.status, "not_available");
  assert.equal(detail.body.analysis.status, "not_available");
  assert.ok(!detail.raw.includes("child-session-secret"));
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=NULL WHERE access_token_hash=$1",
    [hashSecret(recipientToken)]);
  const rpc = async (authToken: string, id: number, name: string, args: Record<string, unknown>) => {
    const response = await fetch(`${origin}/api/v1/mcp/shared-sessions`, { method: "POST", headers: {
      authorization: `Bearer ${authToken}`, accept: "application/json, text/event-stream", "content-type": "application/json",
    }, body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) });
    return { status: response.status, body: await response.json() as Record<string, any> };
  };
  const mcpList = await rpc(ownerToken, 1, "list_shares", {});
  assert.equal(mcpList.status, 200, JSON.stringify(mcpList.body));
  assert.equal(mcpList.body.result.structuredContent.created[0].id, shareId);
  assert.equal(seen.length, readsStart + 3, "listing uses stored state only");
  const mcpCreate = await rpc(ownerToken, 2, "create_share", { sessionId: "own-session", source: "codex" });
  assert.equal(mcpCreate.status, 200, JSON.stringify(mcpCreate.body));
  assert.equal(seen.length, readsStart + 4, "MCP creation reads one proof");
  assert.match(mcpCreate.body.result.structuredContent.url, /\/cloud\/shared\//);
  const mcpOpen = await rpc(recipientToken, 3, "open_share", { url: created.body.url, part: "summary" });
  assert.equal(mcpOpen.status, 200, JSON.stringify(mcpOpen.body));
  assert.equal(seen.length, readsStart + 5, "MCP summary open reads one proof");
  assert.equal(mcpOpen.body.result.structuredContent.shortSummary.status, "not_available");
  assert.ok(!JSON.stringify(mcpOpen.body).includes("child-session-secret"));
  assert.ok(!JSON.stringify(mcpOpen.body).includes("private-upstream-cursor"));
  const wrongSite = await rpc(recipientToken, 33, "open_share", { url: `https://elsewhere.test/cloud/shared/${token}`, part: "transcript" });
  assert.equal(wrongSite.body.result.structuredContent.error, "wrong_site");
  assert.equal(wrongSite.body.result.structuredContent.host, "elsewhere.test");
  const extraSite = await rpc(recipientToken, 34, "open_share", {
    url: `https://extra-dashboard.test/cloud/shared/${token}`, part: "summary",
  });
  assert.equal(extraSite.body.result.structuredContent.shortSummary.status, "not_available");
  const extraApiSite = await rpc(recipientToken, 35, "open_share", {
    url: `https://extra-api.test/cloud/shared/${token}`, part: "summary",
  });
  assert.equal(extraApiSite.body.result.structuredContent.shortSummary.status, "not_available");
  const beforeMcpTranscript = { verify: seen.length, events: eventReads };
  const mcpTranscript = await rpc(recipientToken, 4, "open_share", { url: created.body.url, part: "transcript" });
  assert.equal(mcpTranscript.status, 200, JSON.stringify(mcpTranscript.body));
  assert.equal(mcpTranscript.body.result.structuredContent.page.events.length, 1);
  assert.equal("generation" in mcpTranscript.body.result.structuredContent.page, false);
  assert.equal(seen.length, beforeMcpTranscript.verify, "MCP transcript does not repeat the owner proof");
  assert.equal(eventReads, beforeMcpTranscript.events + 1, "MCP transcript page is its single owner proof");
  assert.ok(!JSON.stringify(mcpTranscript.body).includes("child-session-secret"));
  const agentOnly = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(agentOnly.status, 201);
  const agentOpen = await rpc(recipientToken, 38, "open_share", { url: agentOnly.body.url, part: "transcript" });
  assert.equal(agentOpen.body.result.structuredContent.page.events.length, 1);
  const agentShare = (await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, { token: ownerToken }))
    .body.shares.find((row: { id: string }) => row.id === agentOnly.body.share.id);
  assert.equal(agentShare.openCount, 1, "a successful MCP transcript open counts once without a dashboard detail visit");
  assert.equal((await rpc(recipientToken, 39, "open_share", { url: agentOnly.body.url, part: "transcript" })).status, 200);
  const repeatedAgentShare = (await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, { token: ownerToken }))
    .body.shares.find((row: { id: string }) => row.id === agentOnly.body.share.id);
  assert.equal(repeatedAgentShare.openCount, 1);
  for (let index = 0; index < 31; index++) {
    const savedPage = await rpc(recipientToken, 100 + index, "open_share", { url: agentOnly.body.url, part: "transcript" });
    assert.equal(savedPage.body.result.structuredContent.page.events.length, 1,
      "a saved reader can page without spending the claim rate limit");
  }
  negativePage = true;
  const refusedMcpTranscript = await rpc(recipientToken, 36, "open_share", {
    url: mcpCreate.body.result.structuredContent.url, part: "transcript",
  });
  assert.equal(refusedMcpTranscript.body.result.structuredContent.error, "not_found");
  const unavailableSavedMcp = await rpc(recipientToken, 37, "open_share", {
    url: created.body.url, part: "transcript",
  });
  assert.equal(unavailableSavedMcp.body.result.structuredContent.error, "share_not_available");
  negativePage = false;
  const afterRefusal = await request(origin, "/api/v1/session-shares/received", { token: recipientToken });
  assert.ok(!afterRefusal.body.shares.some((row: { id: string }) => row.id === mcpCreate.body.result.structuredContent.share.id));
  const mcpRevoke = await rpc(ownerToken, 5, "revoke_share", { shareId: mcpCreate.body.result.structuredContent.share.id });
  assert.equal(mcpRevoke.status, 200, JSON.stringify(mcpRevoke.body));
  const beforeEventProofs = seen.length;
  const page = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(page.status, 200, page.raw);
  assert.equal(seen.length, beforeEventProofs, "the event page itself supplies the owner proof");
  assert.equal(page.body.uploadState, "unknown");
  assert.equal("generation" in page.body, false, "the upstream generation is never public");
  assert.ok(!page.raw.includes("private-upstream-cursor"));
  assert.ok(!page.raw.includes("child-session-secret"));
  partial = true;
  const partialPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.deepEqual(partialPage.body.incomplete, { reason: "session_partial" });
  assert.equal(partialPage.headers.get("x-sessions-read-incomplete"), "session_partial");
  partial = false;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}/events?cursor=bad-cursor`, { token: recipientToken })).status, 400);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}/events?cursor=${encodeURIComponent(page.body.nextCursor)}`, { token: recipientToken })).status, 200);
  pipelinePage = true;
  const provenPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(provenPage.status, 200, provenPage.raw);
  assert.equal(provenPage.body.uploadState, "unknown");
  assert.equal(provenPage.body.events[0].content, "One proven session");
  assert.ok(!provenPage.raw.includes("private-upstream-cursor"));
  pipelinePage = false;
  generationChanged = true;
  const changedPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(changedPage.status, 409);
  assert.equal(changedPage.body.error, "share_generation_changed");
  generationChanged = false;
  negativePage = true;
  for (const reason of ["too_large", "unverifiable_origin", "workspace_not_verified"] as const) {
    negativeReason = reason;
    const refusedPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
    assert.equal(refusedPage.status, 422);
    assert.equal(refusedPage.body.error, "share_not_available");
  }
  for (const reason of ["not_found", "not_owner", "multiple_owners"] as const) {
    negativeReason = reason;
    const refusedPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
    assert.equal(refusedPage.status, 422);
    assert.equal(refusedPage.body.error, "share_not_available");
  }
  negativeReason = "not_found";
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken })).status, 422);
  negativePage = false;
  const recoveredPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(recoveredPage.status, 200, "a saved share reads again after an upstream not_found clears");
  assert.equal((await request(origin, "/api/v1/session-shares/received", { token: recipientToken })).body.shares
    .find((row: { id: string }) => row.id === shareId)?.status, "active");
  negativeReason = "too_large";
  oversizedPage = true;
  const oversizedSavedPage = await request(origin, `/api/v1/session-shares/received/${shareId}/events`, { token: recipientToken });
  assert.equal(oversizedSavedPage.status, 422);
  assert.equal(oversizedSavedPage.body.error, "share_not_available");
  oversizedPage = false;
  assert.ok(seen.slice(readsStart).every(identity => identity.ownerUserId === owner && identity.ownerWorkspaceId === ownerWs));
  assert.equal((await request(origin, `/api/v1/session-shares/received/${randomUUID()}`, { token: recipientToken })).status, 404);
  wrongAttestation = true;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 503);
  wrongAttestation = false;
  const originalRole = store.memberRole.bind(store);
  const originalConsoleError = console.error;
  const errors: string[] = [];
  try {
    (store as any).memberRole = async () => { throw Error(`failure included ${token}`); };
    console.error = (...args: unknown[]) => { errors.push(args.map(String).join(" ")); };
    const failed = await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } });
    assert.equal(failed.status, 503);
    assert.ok(!failed.raw.includes(token));
  } finally {
    (store as any).memberRole = originalRole;
    console.error = originalConsoleError;
  }
  assert.ok(!errors.join("\n").includes(token));
  erased = true;
  for (const reason of ["too_large", "unverifiable_origin", "workspace_not_verified"] as const) {
    erasedReason = reason;
    const noLongerAvailable = await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken });
    assert.equal(noLongerAvailable.status, 422);
    assert.equal(noLongerAvailable.body.error, "share_not_available");
  }
  for (const reason of ["not_found", "not_owner", "multiple_owners"] as const) {
    erasedReason = reason;
    const refusedDetail = await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken });
    assert.equal(refusedDetail.status, 422);
    assert.equal(refusedDetail.body.error, "share_not_available");
  }
  erasedReason = "not_found";
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 422);
  erased = false;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status,
    200, "a saved share detail recovers after an upstream not_found clears");
  const withdrawnShare = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(withdrawnShare.status, 201);
  const withdrawnToken = (withdrawnShare.body.url as string).split("/").at(-1)!;
  const withdrawnId = withdrawnShare.body.share.id as string;
  assert.equal((await request(origin, "/api/v1/session-shares/claim", {
    method: "POST", token: recipientToken, body: { token: withdrawnToken },
  })).status, 200);
  erased = true; erasedReason = "withdrawn";
  const withdrawnRead = await request(origin, `/api/v1/session-shares/received/${withdrawnId}`, { token: recipientToken });
  assert.equal(withdrawnRead.status, 410);
  assert.equal(withdrawnRead.body.error, "share_revoked");
  const beforeWithdrawnPreview = seen.length;
  const withdrawnPreview = await request(origin, `/cloud/shared/${withdrawnToken}`, { headers: { accept: "text/html" } });
  assert.equal(withdrawnPreview.status, 404);
  assert.match(withdrawnPreview.raw, /This link does not open a session/);
  assert.doesNotMatch(withdrawnPreview.raw, /Shared by Owner/);
  assert.equal(seen.length, beforeWithdrawnPreview, "signed-out preview does not call Pipeline");
  erased = false;
  unavailable = true;
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 503);
  const beforeOutagePreview = seen.length;
  assert.equal((await request(origin, `/cloud/shared/${token}`, { headers: { accept: "application/json" } })).status, 200);
  assert.equal(seen.length, beforeOutagePreview, "public preview remains stored-only during a Pipeline outage");
  unavailable = false;
  unavailable = true;
  assert.equal((await request(origin, "/api/v1/session-shares/received", { token: recipientToken })).status, 200);
  assert.equal((await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, { token: ownerToken })).status, 200);
  unavailable = false;
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=$2 WHERE access_token_hash=$1",
    [hashSecret(ownerToken), enrollmentKey]);
  const enrolledRevocation = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares/${shareId}`,
    { method: "DELETE", token: ownerToken });
  assert.equal(enrolledRevocation.status, 204, "an enrolled session can still revoke a share");
  await db.query("UPDATE token_sessions SET provisioned_by_token_id=NULL WHERE access_token_hash=$1", [hashSecret(ownerToken)]);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${shareId}`, { token: recipientToken })).status, 410);
  const revokedList = await request(origin, "/api/v1/session-shares/received", { token: recipientToken });
  assert.equal(revokedList.body.shares.find((row: { id: string }) => row.id === shareId)?.status, "revoked");
  const expiring = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  const expiringToken = expiring.body.url.split("/").at(-1)!;
  await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token: expiringToken } });
  const createdFirst = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares?limit=1`, { token: ownerToken });
  assert.equal(createdFirst.body.shares.length, 1);
  assert.ok(createdFirst.body.nextCursor);
  const createdSecond = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares?limit=1&cursor=${encodeURIComponent(createdFirst.body.nextCursor)}`, { token: ownerToken });
  assert.equal(createdSecond.body.shares.length, 1);
  assert.notEqual(createdFirst.body.shares[0].id, createdSecond.body.shares[0].id);
  const receivedFirst = await request(origin, "/api/v1/session-shares/received?limit=1", { token: recipientToken });
  assert.ok(receivedFirst.body.nextCursor);
  assert.equal((await request(origin, `/api/v1/session-shares/received?limit=1&cursor=${encodeURIComponent(receivedFirst.body.nextCursor)}`, { token: recipientToken })).body.shares.length, 1);
  await db.query("UPDATE session_shares SET created_at=now()-interval '9 days', expires_at=now()-interval '1 day' WHERE id=$1", [expiring.body.share.id]);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${expiring.body.share.id}`, { token: recipientToken })).status, 410);
  assert.equal((await request(origin, `/cloud/shared/${expiringToken}`, { headers: { accept: "application/json" } })).status, 404);
  const departing = await request(origin, `/api/v1/workspaces/${ownerWs}/session-shares`, {
    method: "POST", token: ownerToken, body: { sessionId: "own-session", source: "codex" },
  });
  const departingToken = departing.body.url.split("/").at(-1)!;
  await request(origin, "/api/v1/session-shares/claim", { method: "POST", token: recipientToken, body: { token: departingToken } });
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [ownerOrg, owner]);
  assert.equal((await request(origin, `/api/v1/session-shares/received/${departing.body.share.id}`, { token: recipientToken })).status, 410);
  const departedList = await request(origin, "/api/v1/session-shares/received", { token: recipientToken });
  assert.equal(departedList.body.shares.find((row: { id: string }) => row.id === departing.body.share.id)?.status, "revoked");
  assert.equal((await request(origin, `/cloud/shared/${departingToken}`, { headers: { accept: "application/json" } })).status, 404);

  // MCP and REST spend one service budget per person, including unsuccessful creations.
  let refusedMcpCreates = 0;
  for (let index = 0; index < 21; index++) {
    const result = await rpc(recipientToken, 100 + index, "create_share", { sessionId: "own-session", source: "codex" });
    if (result.body.result.structuredContent.error === "rate_limited") refusedMcpCreates++;
  }
  assert.ok(refusedMcpCreates >= 1, "MCP creation reaches the shared 20-per-minute budget");
  const restCreateLimited = await request(origin, `/api/v1/workspaces/${recipientWs}/session-shares`, {
    method: "POST", token: recipientToken, body: { sessionId: "own-session", source: "codex" },
  });
  assert.equal(restCreateLimited.status, 429);
  assert.equal(restCreateLimited.body.error, "rate_limited");
  let refusedMcpLists = 0;
  for (let index = 0; index < 61; index++) {
    const result = await rpc(recipientToken, 200 + index, "list_shares", {});
    if (result.body.result.structuredContent.error === "rate_limited") refusedMcpLists++;
  }
  assert.ok(refusedMcpLists >= 1, "MCP listing reaches the shared 60-per-minute budget");
  const restListLimited = await request(origin, "/api/v1/session-shares/received", { token: recipientToken });
  assert.equal(restListLimited.status, 429);
  assert.equal(restListLimited.body.error, "rate_limited");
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
  const selected = createServer(createApp({ config, store: new ControlPlaneStore(db, keyring),
    sessionSharesEnabled: true }));
  const selectedOrigin = await listen(selected); t.after(() => close(selected));
  assert.equal((await request(selectedOrigin, `/cloud/shared/${"a".repeat(43)}`)).status, 503);
});
