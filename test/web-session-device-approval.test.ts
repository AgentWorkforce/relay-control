import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { s256Challenge } from "../src/auth/desktop-login.js";
import test from "node:test";
import {
  approveDeviceForWebSession,
  PERSON_APPROVALS_PER_WINDOW,
} from "../src/auth/web-session-approval.js";
import { migrate } from "../src/migrations.js";
import { revokeMcpOAuthGrantRows } from "../src/mcp/oauth/revocations.js";
import { REFRESH_TOKEN_TTL_MS, ControlPlaneStore } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { RateLimiter } from "../src/auth/device-approval.js";
import type { WebSessionApprovalResult } from "../src/auth/web-session-approval.js";
import { DEVICE_APPROVAL_TOOL, describeCapabilities, planToolGroups } from "../src/mcp/catalog.js";
import type { McpContext } from "../src/mcp/context.js";
import { DEVICE_APPROVAL_CALLS_PER_WEB_SESSION, registerDeviceApprovalTool, type DeviceApprovalDependencies } from "../src/mcp/device-approval.js";

// Port of AgentWorkforce/cloud#6898 + #6902 tests
// (packages/web/lib/auth/device-authorization.test.ts, web session block).

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const WEB_SESSION = "cse_01D7PTH7QDexampleSession";
const OTHER_WEB_SESSION = "cse_01ATTACKERexampleSession";

async function setup(t: test.TestContext) {
  const database = new PGliteDatabase();
  t.after(() => database.close());
  await migrate(database);
  const store = new ControlPlaneStore(database, KEYRING, 0);
  const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
  const otherWorkspaceId = randomUUID();
  const foreignOrg = randomUUID(), foreignWorkspace = randomUUID();
  await database.query("INSERT INTO users(id,email,name) VALUES ($1,'person@acme.test','Person')", [person.userId]);
  await database.query("INSERT INTO organizations(id,name) VALUES ($1,'Acme'),($2,'Elsewhere')", [person.organizationId, foreignOrg]);
  await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [person.organizationId, person.userId]);
  for (const [id, org, name] of [[person.workspaceId, person.organizationId, "Primary"], [otherWorkspaceId, person.organizationId, "Other"],
    [foreignWorkspace, foreignOrg, "Foreign"]] as const) {
    await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
      VALUES ($1,$2,$3,$4,'x')`, [id, org, name, `rc-${id}`]);
  }
  const clientId = `mcpc_${randomUUID()}`;
  await database.query("INSERT INTO mcp_oauth_clients(client_id,redirect_uris) VALUES ($1,$2)", [clientId, ["https://claude.ai/api/mcp/auth_callback"]]);
  const grantId = randomUUID();
  await database.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,scopes,resource,token_family_id)
    VALUES ($1,$2,$3,$4,$5,'claude-web-01d7pth7qd',$6,'https://control.test/api/v1/mcp/shared-sessions',$7)`,
  [grantId, clientId, person.userId, person.organizationId, person.workspaceId, ["relay:mcp"], randomUUID()]);
  let clock = Date.now();
  const approve = (userCode: string, webSessionId: string | null | undefined = WEB_SESSION, overrides: Partial<typeof person> = {}) =>
    approveDeviceForWebSession(database, { userCode, webSessionId, ...person, ...overrides, oauthGrantId: grantId,
      signedInWindowMs: REFRESH_TOKEN_TTL_MS, now: () => new Date(clock) });
  const start = (webSessionId?: string, requestedWorkspaceId?: string) =>
    store.startDeviceAuthorization("agent-relay-probe", null, { ...(webSessionId ? { webSessionId } : {}), ...(requestedWorkspaceId ? { requestedWorkspaceId } : {}) });
  const row = async (userCode: string) => (await database.query<{ status: string; approved_via: string | null; approved_by_oauth_grant_id: string | null;
    workspace_id: string | null; web_session_contested_at: Date | null }>(
    "SELECT status, approved_via, approved_by_oauth_grant_id, workspace_id, web_session_contested_at FROM device_authorizations WHERE user_code = $1",
    [userCode])).rows[0]!;
  return { database, store, person, otherWorkspaceId, foreignWorkspace, foreignOrg, grantId, approve, start, row,
    advance: (ms: number) => { clock += ms; }, now: () => new Date(clock) };
}

test("approves a pending code started from the same web session; the poll gets device scopes and the approval is audited", async (t) => {
  const e = await setup(t);
  const started = await e.start(WEB_SESSION);
  const result = await e.approve(started.userCode.toLowerCase().replace("-", ""));
  assert.equal(result.kind, "approved");
  assert.deepEqual(await e.row(started.userCode), { status: "approved", approved_via: "mcp_web_session",
    approved_by_oauth_grant_id: e.grantId, workspace_id: e.person.workspaceId, web_session_contested_at: null });
  const polled = await e.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(polled.kind, "issued");
  const audit = await e.database.query<{ action: string; target: string }>(
    "SELECT action, target FROM admin_audit_events WHERE action = 'device.approve_from_web_session'");
  assert.equal(audit.rows.length, 1);
  assert.ok(!audit.rows[0]!.target.includes(started.userCode), "the audit target never carries the code");
  assert.ok(!audit.rows[0]!.target.includes("cse_"), "nor the raw web session id");
});

test("MCP approval never grants Desktop consent; a bound ordinary session still requires its verifier", async (t) => {
  const e = await setup(t);
  const verifier = Buffer.alloc(32, 19).toString("base64url");
  const started = await e.store.startDeviceAuthorization("Desktop", "fixture-host", {
    webSessionId: WEB_SESSION, desktopProof: { challenge: s256Challenge(verifier), hostName: "fixture-host" } });
  assert.equal((await e.approve(started.userCode)).kind, "approved");
  const missing = await e.store.pollDeviceAuthorization(started.deviceCode);
  assert.equal(missing.kind === "error" && missing.error, "invalid_grant");
  const issued = await e.store.pollDeviceAuthorization(started.deviceCode, "device", verifier);
  assert.equal(issued.kind, "issued");
  if (issued.kind !== "issued") return;
  const facts = (await e.database.query<{ host: string | null; verified: Date | null }>(
    "SELECT desktop_host_name AS host,desktop_verified_at AS verified FROM token_sessions WHERE id=$1", [issued.tokens.sessionId])).rows[0];
  assert.deepEqual(facts, { host: null, verified: null });
});

test("refuses without a valid web session on the call, leaving the code pending for the approval page", async (t) => {
  const e = await setup(t);
  const started = await e.start(WEB_SESSION);
  assert.deepEqual(await e.approve(started.userCode, null), { kind: "refused", reason: "web_session_missing" });
  assert.deepEqual(await e.approve(started.userCode, "session_123"), { kind: "refused", reason: "web_session_missing" });
  assert.equal((await e.row(started.userCode)).status, "pending");
  assert.equal(await e.store.decideDeviceAuthorization({ userCode: started.userCode, approve: true, userId: e.person.userId,
    workspaceId: e.person.workspaceId }), "approved");
});

test("refuses a code from another web session (a phished or injected code) and one with no binding", async (t) => {
  const e = await setup(t);
  const attacker = await e.start(OTHER_WEB_SESSION);
  assert.deepEqual(await e.approve(attacker.userCode), { kind: "refused", reason: "web_session_mismatch" });
  const polled = await e.store.pollDeviceAuthorization(attacker.deviceCode);
  assert.equal(polled.kind === "error" && polled.error, "authorization_pending");
  const unbound = await e.start();
  assert.deepEqual(await e.approve(unbound.userCode), { kind: "refused", reason: "device_not_bound" });
});

test("refuses expired, unknown, malformed and already used codes", async (t) => {
  const e = await setup(t);
  const started = await e.start(WEB_SESSION);
  e.advance(11 * 60_000);
  assert.deepEqual(await e.approve(started.userCode), { kind: "refused", reason: "expired" });
  e.advance(-11 * 60_000);
  assert.deepEqual(await e.approve("BCDF-GHJK"), { kind: "refused", reason: "not_found" });
  assert.deepEqual(await e.approve("nope"), { kind: "refused", reason: "invalid_user_code" });
  assert.equal((await e.approve(started.userCode)).kind, "approved");
  assert.deepEqual(await e.approve(started.userCode), { kind: "refused", reason: "already_decided" });
});

test("approves only in the connection's workspace while the person is a member, and honours a requested workspace", async (t) => {
  const e = await setup(t);
  const started = await e.start(WEB_SESSION);
  assert.deepEqual(await e.approve(started.userCode, WEB_SESSION, { workspaceId: e.foreignWorkspace, organizationId: e.foreignOrg }),
    { kind: "refused", reason: "not_member" });
  // A workspace/organization pair that does not match is refused too.
  assert.deepEqual(await e.approve(started.userCode, WEB_SESSION, { organizationId: e.foreignOrg }), { kind: "refused", reason: "not_member" });
  assert.equal((await e.row(started.userCode)).status, "pending");
  const elsewhere = await e.start(OTHER_WEB_SESSION, e.otherWorkspaceId);
  assert.deepEqual(await e.approve(elsewhere.userCode, OTHER_WEB_SESSION), { kind: "refused", reason: "workspace_mismatch" });
  const here = await e.start("cse_01SAMEWORKSPACE", e.person.workspaceId.toUpperCase());
  assert.equal((await e.approve(here.userCode, "cse_01SAMEWORKSPACE")).kind, "approved");
});

test("a second request for the same session contests every pending one, whichever starts first", async (t) => {
  const e = await setup(t);
  const own = await e.start(WEB_SESSION);
  const attacker = await e.start(WEB_SESSION);
  for (const code of [own.userCode, attacker.userCode]) {
    assert.deepEqual(await e.approve(code), { kind: "refused", reason: "web_session_contested" });
    assert.equal((await e.store.findDeviceAuthorization(code))?.contested, true);
  }
  // Nothing is denied: the person can still approve their own code by hand.
  assert.equal(await e.store.decideDeviceAuthorization({ userCode: own.userCode, approve: true, userId: e.person.userId,
    workspaceId: e.person.workspaceId }), "approved");
  const plain = await e.start(OTHER_WEB_SESSION);
  assert.equal((await e.store.findDeviceAuthorization(plain.userCode))?.contested, false);
});

test("a session the person already signed in from is not signed in again from the session, even after revocation", async (t) => {
  const e = await setup(t);
  const first = await e.start(WEB_SESSION);
  assert.equal((await e.approve(first.userCode)).kind, "approved");
  assert.equal((await e.store.pollDeviceAuthorization(first.deviceCode)).kind, "issued");
  await e.database.query("UPDATE token_sessions SET revoked_at = now()");
  const again = await e.start(WEB_SESSION);
  assert.deepEqual(await e.approve(again.userCode), { kind: "refused", reason: "web_session_signed_in" });
  e.advance(REFRESH_TOKEN_TTL_MS + 60_000);
  // Only after the device session's refresh lifetime (on the test clock).
  await e.database.query("UPDATE device_authorizations SET expires_at = $2 WHERE user_code = $1",
    [again.userCode, new Date(e.now().getTime() + 10 * 60_000)]);
  assert.equal((await e.approve(again.userCode)).kind, "approved");
});

test("someone else's sign-in for the same public session id does not block the person", async (t) => {
  const e = await setup(t);
  const outsider = randomUUID();
  await e.database.query("INSERT INTO users(id,email,name) VALUES ($1,'outsider@else.test','Outsider')", [outsider]);
  await e.database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [e.foreignOrg, outsider]);
  const planted = await e.start(WEB_SESSION);
  assert.equal(await e.store.decideDeviceAuthorization({ userCode: planted.userCode, approve: true, userId: outsider,
    workspaceId: e.foreignWorkspace }), "approved");
  assert.equal((await e.store.pollDeviceAuthorization(planted.deviceCode)).kind, "issued");
  const own = await e.start(WEB_SESSION);
  assert.equal((await e.approve(own.userCode)).kind, "approved");
});

test("approves once per web session per person; other people's approvals never use it up; caps per person per day", async (t) => {
  const e = await setup(t);
  // Outsiders' MCP approvals for the same public session id never block the person.
  for (let i = 0; i < 3; i += 1) {
    const started = await e.start(WEB_SESSION);
    const other = randomUUID();
    await e.database.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Other')", [other, `other${i}@acme.test`]);
    await e.database.query(`UPDATE device_authorizations SET status = 'consumed', approved_via = 'mcp_web_session',
      approved_at = $2, approved_by_user_id = $3 WHERE user_code = $1`, [started.userCode, e.now(), other]);
  }
  const own = await e.start(WEB_SESSION);
  assert.equal((await e.approve(own.userCode)).kind, "approved");
  // The person's own second approval for the session is refused.
  await e.database.query("UPDATE device_authorizations SET expires_at = now() - interval '1 second' WHERE user_code = $1", [own.userCode]);
  // Polling a lapsed approval marks it expired. The prior approval still counts.
  const expired = await e.store.pollDeviceAuthorization(own.deviceCode);
  assert.equal(expired.kind === "error" && expired.error, "expired_token");
  const again = await e.start(WEB_SESSION);
  assert.deepEqual(await e.approve(again.userCode), { kind: "refused", reason: "web_session_signed_in" });
  for (let i = 1; i < PERSON_APPROVALS_PER_WINDOW; i += 1) {
    const session = `cse_01PERSONCAP${i}`;
    const started = await e.start(session);
    assert.equal((await e.approve(started.userCode, session)).kind, "approved");
  }
  const extra = await e.start("cse_01PERSONCAPnext");
  assert.deepEqual(await e.approve(extra.userCode, "cse_01PERSONCAPnext"), { kind: "refused", reason: "person_limit" });
});

test("a connector revocation that voided an approval keeps the session signed in; a manual denial does not", async (t) => {
  const e = await setup(t);
  const approved = await e.start(WEB_SESSION);
  await e.approve(approved.userCode);
  await e.database.query("UPDATE device_authorizations SET status = 'denied' WHERE user_code = $1", [approved.userCode]);
  await e.database.query("UPDATE device_authorizations SET expires_at = now() - interval '1 second' WHERE user_code = $1", [approved.userCode]);
  const next = await e.start(WEB_SESSION);
  assert.deepEqual(await e.approve(next.userCode), { kind: "refused", reason: "web_session_signed_in" });
  const denied = await e.start(OTHER_WEB_SESSION);
  await e.store.decideDeviceAuthorization({ userCode: denied.userCode, approve: false, userId: e.person.userId, workspaceId: e.person.workspaceId });
  const after = await e.start(OTHER_WEB_SESSION);
  assert.equal((await e.approve(after.userCode, OTHER_WEB_SESSION)).kind, "approved");
});

test("serializes with connector revocation: a revoked connector cannot approve or be collected", async (t) => {
  const e = await setup(t);
  const pending = await e.start(WEB_SESSION);
  await e.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [e.grantId]);
  assert.deepEqual(await e.approve(pending.userCode), { kind: "refused", reason: "connector_revoked" });
  assert.equal((await e.row(pending.userCode)).status, "pending");
  await e.database.query("UPDATE mcp_oauth_grants SET revoked_at = NULL WHERE id = $1", [e.grantId]);
  assert.equal((await e.approve(pending.userCode)).kind, "approved");
  await e.database.query("UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1", [e.grantId]);
  const polled = await e.store.pollDeviceAuthorization(pending.deviceCode);
  assert.equal(polled.kind === "error" && polled.error, "access_denied");
  assert.equal((await e.row(pending.userCode)).status, "denied");
  const sessions = await e.database.query("SELECT id FROM token_sessions");
  assert.equal(sessions.rows.length, 0);
});

test("revoking the approving OAuth grant revokes the device session and voids an uncollected approval", async (t) => {
  const e = await setup(t);
  const collected = await e.start(WEB_SESSION);
  await e.approve(collected.userCode);
  const issued = await e.store.pollDeviceAuthorization(collected.deviceCode);
  assert.equal(issued.kind, "issued");
  const pending = await e.start(OTHER_WEB_SESSION);
  await e.approve(pending.userCode, OTHER_WEB_SESSION);
  // A sign-in approved by hand never depended on the connector.
  const manual = await e.start();
  await e.store.decideDeviceAuthorization({ userCode: manual.userCode, approve: true, userId: e.person.userId, workspaceId: e.person.workspaceId });
  const manualIssued = await e.store.pollDeviceAuthorization(manual.deviceCode);
  assert.equal(manualIssued.kind, "issued");

  await e.database.transaction(tx => revokeMcpOAuthGrantRows(tx, e.grantId, "user_revoked", new Date()));

  const sessions = await e.database.query<{ id: string; revoked_at: Date | null }>("SELECT id, revoked_at FROM token_sessions");
  const byId = new Map(sessions.rows.map(s => [s.id, s.revoked_at]));
  assert.ok(issued.kind === "issued" && byId.get(issued.tokens.sessionId));
  assert.ok(manualIssued.kind === "issued" && byId.get(manualIssued.tokens.sessionId) === null);
  assert.equal((await e.row(pending.userCode)).status, "denied");
});

// ---------------------------------------------------------------------------
// The MCP tool (port of cloud lib/mcp/device-approval-tool.test.ts)


const IDS = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
function toolContext(overrides: Partial<McpContext> = {}): McpContext {
  return {
    principal: { ...IDS, scopes: ["relay:mcp"] },
    workspace: { id: IDS.workspaceId, organizationId: IDS.organizationId },
    authMode: "oauth",
    endpointUrl: "https://control.test/api/v1/mcp/shared-sessions",
    oauth: { access: { grantId: "grant-1", agentName: "claude-web-01d7pth7qd" }, lock: async () => {} },
    webSessionId: WEB_SESSION,
    ...overrides,
  } as unknown as McpContext;
}

async function callTool(context: McpContext, result: WebSessionApprovalResult | Error = { kind: "approved", id: "row-1", clientName: "agent-relay-probe" },
  limiter = new RateLimiter()) {
  const lines: Record<string, unknown>[] = [];
  const calls: unknown[] = [];
  const deps: DeviceApprovalDependencies = {
    approve: async (input) => { calls.push(input); if (result instanceof Error) throw result; return result; },
    log: line => lines.push(line), limiter,
  };
  const server = new McpServer({ name: "t", version: "1" });
  registerDeviceApprovalTool(server, context, deps);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "c", version: "1" });
  await Promise.all([server.connect(serverSide), client.connect(clientSide)]);
  try {
    const listed = await client.listTools();
    const response = await client.callTool({ name: DEVICE_APPROVAL_TOOL, arguments: { user_code: "ABCD-EFGH" } });
    return { response, structured: response.structuredContent as Record<string, unknown>, lines, calls, description: listed.tools[0]!.description ?? "" };
  } finally { await client.close(); await server.close(); }
}

test("approve_relay_device approves as the OAuth person for this call's web session, logging hashes only", async () => {
  const { structured, lines, calls, description } = await callTool(toolContext());
  assert.equal(structured.status, "approved");
  assert.match(description, /only for the user_code printed by this session's own Agent Relay setup/);
  assert.match(description, /phishing attempt/);
  assert.deepEqual(calls.map(call => { const { fence, ...rest } = call as Record<string, unknown>; void fence; return rest; }),
    [{ userCode: "ABCD-EFGH", webSessionId: WEB_SESSION, ...IDS, oauthGrantId: "grant-1", approverPersonalSignIn: false }]);
  assert.equal(lines[0]!.outcome, "approved");
  assert.doesNotMatch(JSON.stringify(lines), /cse_|ABCD/);
});

test("approve_relay_device never returns a pre-filled link, and no link for a code that is not this session's", async () => {
  for (const reason of ["web_session_mismatch", "device_not_bound", "not_found"] as const) {
    const { structured } = await callTool(toolContext(), { kind: "refused", reason });
    assert.equal(structured.reason, reason);
    assert.equal("manual_approval_url" in structured, false);
  }
  const contested = await callTool(toolContext(), { kind: "refused", reason: "web_session_contested" });
  assert.equal(contested.structured.manual_approval_url, "https://control.test/cloud/api/v1/auth/device/approve");
  const missing = await callTool(toolContext({ webSessionId: undefined }));
  assert.equal(missing.structured.reason, "web_session_missing");
  assert.equal(missing.calls.length, 0);
});

test("approve_relay_device refuses non-OAuth callers, honours the kill switch and audits failures", async () => {
  const cli = await callTool(toolContext({ authMode: "cli_login" as McpContext["authMode"], oauth: undefined }));
  assert.equal(cli.structured.reason, "oauth_required");
  assert.equal(cli.lines[0]!.reason, "oauth_required");
  process.env.MCP_DEVICE_APPROVAL = "off";
  try {
    const off = await callTool(toolContext());
    assert.equal(off.structured.reason, "disabled");
    assert.equal(off.calls.length, 0);
  } finally { delete process.env.MCP_DEVICE_APPROVAL; }
  const failed = await callTool(toolContext(), Object.assign(new Error("db down"), { name: "DatabaseError" }));
  assert.equal(failed.structured.reason, "error");
  assert.equal(failed.lines[0]!.errorName, "DatabaseError");
});

test("approve_relay_device rate limits calls per web session", async () => {
  const limiter = new RateLimiter();
  for (let i = 0; i < DEVICE_APPROVAL_CALLS_PER_WEB_SESSION; i += 1) {
    assert.equal((await callTool(toolContext(), { kind: "refused", reason: "not_found" }, limiter)).structured.reason, "not_found");
  }
  const limited = await callTool(toolContext(), { kind: "refused", reason: "not_found" }, limiter);
  assert.equal(limited.structured.reason, "rate_limited");
  assert.equal(limited.calls.length, 0);
});

test("the catalog lists approve_relay_device only for OAuth with a web session, and describe_capabilities says why", () => {
  const tools = (options: Parameters<typeof planToolGroups>[0]) => planToolGroups(options).flatMap(entry => entry.tools);
  assert.ok(tools({ deviceApproval: true }).includes(DEVICE_APPROVAL_TOOL));
  assert.ok(!tools({}).includes(DEVICE_APPROVAL_TOOL));
  assert.ok(!tools({ deviceApproval: true, agentIdentity: true }).includes(DEVICE_APPROVAL_TOOL));
  const group = (authMode: "oauth" | "cli_login", webSession: boolean) => describeCapabilities({ endpointUrl: "u", authMode, scopes: [],
    workspaceId: "w", role: "member", webSession, providers: [] }).groups.find(item => item.id === "device_approval")!;
  assert.equal(group("oauth", true).status, "available");
  process.env.MCP_DEVICE_APPROVAL = "off";
  try {
    // Still registered, so a cached client gets the disabled refusal, but reported restricted.
    assert.ok(tools({ deviceApproval: true }).includes(DEVICE_APPROVAL_TOOL));
    assert.equal(group("oauth", true).status, "restricted");
  } finally { delete process.env.MCP_DEVICE_APPROVAL; }
  assert.match(String(group("oauth", false).reason), /did not name a Claude Code on the web session/);
  assert.match(String(group("cli_login", true).reason), /Only an OAuth MCP connection/);
});
