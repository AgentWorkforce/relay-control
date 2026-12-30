import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import { configFingerprint, loadConfig, type SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { sessionAccessConfigured } from "../src/sessions/access.js";
import {
  audienceEngineConfig, audienceEngineServes, configForOrganization, expectedHistoryOrigin, newWorkspaceOptions, sessionAccessForOrganization, teamlessAudience,
} from "../src/sessions/gated-organizations.js";
import { readWorkspaceHistory, type HistoryIdentity } from "../src/sessions/history.js";
import { historyReader, type McpWorkspace } from "../src/mcp/context.js";
import { UpstreamError } from "../src/relayhistory.js";
import { ControlPlaneStore, type Principal } from "../src/store.js";
import { HISTORY_UNAVAILABLE_MESSAGE } from "../src/session-read.js";
import { readWorkGroups } from "../src/session-intel-work-groups.js";
import type { Database } from "../src/database.js";
import { renewWorkspaceDirectory } from "../src/sessions/directory-renewal.js";
import { PipelineShareCheck } from "../src/sessions/pipeline-share-check.js";
import { setWorkspaceAudienceSettings, workspaceAudienceSettings } from "../src/teams/directory-sync.js";
import { peopleReport, personSessions, UsagePeopleStore } from "../src/usage/people.js";
import { usageReport } from "../src/usage/routes.js";
import { UsageStore } from "../src/usage/store.js";
import { teamsReport } from "../src/usage/teams.js";
import { backfillTeamSync } from "../src/teams/team-sync-backfill.js";
import { insertWorkspace } from "../src/workspace-create.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

// Every value here is a fake test fixture.
const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const INTROSPECT = "introspect-secret-that-is-at-least-32-bytes";
const SECRET = "session-read-secret-that-is-at-least-32-b";
const DIRECT = "https://history.selfhosted.company";
const GATE = "https://gate-history.selfhosted.company";
const LISTED = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";

const env = {
  DATABASE_URL: "postgres://control:secret@postgres/control",
  SELFHOST_PUBLIC_URL: "https://control.internal.example",
  RELAYCAST_URL: "http://relaycast.relay.svc.cluster.local",
  RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
  SESSION_READ_API_URL: "http://reader.sessions.svc.cluster.local:8080",
  SESSION_READ_API_PUBLIC_URL: DIRECT,
  SESSION_READ_API_SECRET: SECRET,
  RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32),
  SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
  SELFHOST_ENCRYPTION_KEY_ID: "test-key",
  SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
};
const gateEnv = {
  ...env,
  SELFHOST_SESSION_GATE_ORGANIZATIONS: ` ${LISTED.toUpperCase()}, ${LISTED}`,
  SESSION_GATE_READ_API_URL: "http://relaygate.sessions.svc.cluster.local:8081",
  SESSION_GATE_READ_API_PUBLIC_URL: GATE,
};

test("off by default: every organization gets the very same configuration, and gate URLs alone change nothing", () => {
  const config = loadConfig(env);
  assert.equal(config.sessionGate, null);
  assert.equal(configForOrganization(config, LISTED), config);
  assert.equal(audienceEngineConfig(config), config);
  assert.equal(audienceEngineServes(config, OTHER), true);
  const dormant = loadConfig({ ...gateEnv, SELFHOST_SESSION_GATE_ORGANIZATIONS: " ", SESSION_GATE_READ_API_URL: "not a url" });
  assert.equal(dormant.sessionGate, null);
  assert.equal(configFingerprint(dormant), configFingerprint(config));
});

test("a listed organization resolves to the gate; any other keeps the same object", () => {
  const config = loadConfig(gateEnv);
  assert.deepEqual(config.sessionGate?.organizationIds, [LISTED]);
  assert.deepEqual(config.relayhistoryAudiences, [DIRECT, GATE]);
  assert.equal(configForOrganization(config, OTHER), config);
  assert.equal(sessionAccessConfigured(config), false);
  const gated = configForOrganization(config, LISTED);
  assert.equal(configForOrganization(config, LISTED.toUpperCase()), gated);
  assert.equal(configForOrganization(gated, LISTED), gated);
  assert.equal(gated.sessionReadApi.publicUrl, GATE);
  assert.equal(gated.sessionReadApi.mintReaderKind, true);
  assert.equal(gated.sessionReadMintIncludeRole, true);
  assert.equal(sessionAccessForOrganization(config, LISTED), true);
  assert.equal(sessionAccessForOrganization(config, OTHER), false);
  assert.equal(audienceEngineServes(config, OTHER), false);
  assert.notEqual(configFingerprint(config), configFingerprint(loadConfig(env)));
});

test("a listed organization's History origin is the gate's even when another one is stored", () => {
  const config = loadConfig(gateEnv);
  assert.equal(expectedHistoryOrigin(config, LISTED, DIRECT), GATE);
  assert.equal(expectedHistoryOrigin(config, LISTED, null), GATE);
  assert.equal(expectedHistoryOrigin(config, OTHER, null), DIRECT);
  assert.equal(expectedHistoryOrigin(config, OTHER, "https://imported.example"), "https://imported.example");
});

test("startup refuses a gate that would not hold", () => {
  const refuse = (over: Record<string, string | undefined>, message: RegExp) =>
    assert.throws(() => loadConfig({ ...gateEnv, ...over }), message);
  refuse({ SELFHOST_SESSION_GATE_ORGANIZATIONS: "acme" }, /organization UUIDs/);
  refuse({ SELFHOST_SESSION_GATE_ORGANIZATIONS: `${LISTED},` }, /organization UUIDs/);
  refuse({ SESSION_GATE_READ_API_URL: undefined }, /SESSION_GATE_READ_API_URL/);
  refuse({ SESSION_GATE_READ_API_PUBLIC_URL: undefined }, /SESSION_GATE_READ_API_PUBLIC_URL/);
  refuse({ SESSION_GATE_READ_API_PUBLIC_URL: `${GATE}/sessions` }, /must be an origin without/);
  refuse({ SESSION_GATE_READ_API_PUBLIC_URL: DIRECT }, /must differ/);
  refuse({ SESSION_GATE_READ_API_URL: env.SESSION_READ_API_URL }, /must differ/);
  refuse({ SESSION_READ_MINT_INCLUDE_READER_KIND: "true" }, /already behind relaygate/);
  refuse({ SELFHOST_RELAYHISTORY_AUDIENCES: DIRECT }, /must include SESSION_GATE_READ_API_PUBLIC_URL/);
});

/** A reader that records what it is asked; `down` makes it refuse everything. */
async function reader(t: TestContext) {
  const state = { mints: [] as Array<Record<string, unknown>>, reads: [] as string[], down: false, refused: 0 };
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    res.setHeader("content-type", "application/json");
    if (state.down) { state.refused++; res.statusCode = 503; res.end("{}"); return; }
    const url = new URL(req.url ?? "/", "http://localhost");
    if (url.pathname.startsWith("/internal/v1/session-read/sessions")) {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      state.mints.push(body);
      const n = String(state.mints.length);
      res.end(JSON.stringify({
        sessionId: `read-${n}`, userId: body.userId, orgId: body.orgId, workspaceId: body.workspaceId, audience: body.audience,
        scopes: ["rth:read"], accessToken: `rth_at_read_${n.padEnd(43, "a")}`, refreshToken: `rth_rt_read_${n.padEnd(43, "r")}`,
        accessTokenExpiresAt: new Date(Date.now() + 600_000).toISOString(),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString(), tokenType: "Bearer",
      }));
      return;
    }
    state.reads.push(url.pathname);
    res.setHeader("x-relayhistory-workspace-id", url.searchParams.get("workspace") ?? "");
    res.end(JSON.stringify({ sessions: [] }));
  });
  const origin = await listen(server);
  t.after(() => close(server));
  return { origin, state };
}

const identityOf = (who: { org: string; ws: string; user: string; token: string }): HistoryIdentity =>
  ({ organizationId: who.org, workspaceId: who.ws, userId: who.user, role: "owner", callerToken: who.token, readerKind: "browser" });

async function world(t: TestContext) {
  const direct = await reader(t);
  const gate = await reader(t);
  const database = new PGliteDatabase();
  await migrate(database);
  // Listening first: the MCP reader calls Control back at publicBaseUrl.
  let app: ReturnType<typeof createApp>;
  const server = createServer((req, res) => app(req, res));
  const origin = await listen(server);
  const config: SelfhostConfig = {
    ...loadConfig(gateEnv),
    publicBaseUrl: origin,
    bootstrapToken: BOOTSTRAP, introspectSecret: INTROSPECT,
    relayhistoryUrl: direct.origin,
    sessionReadApi: { url: direct.origin, publicUrl: DIRECT, secret: SECRET, mintReaderKind: false },
    sessionGate: { organizationIds: [], url: gate.origin, publicUrl: GATE },
    historyUpload: {
      mode: "on", allowlist: [], bucket: "b", region: "us-east-1", keyRoot: "k", endpoint: null, internalEndpoint: null,
      roleArn: "arn:aws:iam::123456789012:role/test", kmsKeyArn: "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555",
      storeCredentials: null, witnessKey: Buffer.alloc(32, 1), maxObjectBytes: 2_097_152,
    },
  };
  const store = new ControlPlaneStore(database, config.encryptionKeyring, 0, { tenancy: "multi" });
  app = createApp({ config, store });
  t.after(async () => { await close(server); await database.close(); });
  const tenant = async (name: string) => {
    const org = await request(origin, "/api/v1/organizations", { method: "POST", token: BOOTSTRAP, body: { name, ownerEmail: `${name}@example.test`, ownerName: name } });
    assert.equal(org.status, 201);
    const ws = await request(origin, `/api/v1/organizations/${org.body.id}/workspaces`, { method: "POST", token: BOOTSTRAP, body: { name, relaycastApiKey: `rk_${name}` } });
    assert.equal(ws.status, 201);
    const started = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: { client_name: "gate-test" } });
    await request(origin, "/api/v1/auth/device/approve", { method: "POST", token: BOOTSTRAP,
      body: { action: "approve", user_code: started.body.user_code, user_id: org.body.owner.id, workspace_id: ws.body.id } });
    const tokens = await request(origin, "/api/v1/auth/device/token", { method: "POST", body: { device_code: started.body.device_code } });
    assert.equal(tokens.status, 200);
    return { org: org.body.id as string, ws: ws.body.id as string, user: org.body.owner.id as string, token: tokens.body.access_token as string };
  };
  const listed = await tenant("listed");
  const other = await tenant("other");
  config.sessionGate!.organizationIds.push(listed.org);
  const history = (who: typeof listed, mode: string) =>
    request(origin, `/api/v1/workspaces/${who.ws}/relayhistory/session`, { method: "POST", token: who.token, body: { mode } });
  const introspect = async (who: typeof listed, aud: string) =>
    (await request(origin, "/internal/v1/auth/introspect", { method: "POST", token: INTROSPECT, body: { token: who.token, aud } })).body.active;
  return { config, database, origin, direct, gate, listed, other, history, introspect };
}

test("read tokens: the listed organization's come from the gate with kind and role, the other's from the direct reader unchanged", async (t) => {
  const w = await world(t);
  const gated = await w.history(w.listed, "read");
  assert.equal(gated.status, 200, JSON.stringify(gated.body));
  assert.equal(gated.body.baseUrl, GATE);
  assert.equal(w.direct.state.mints.length, 0);
  assert.deepEqual(
    [w.gate.state.mints[0]!.audience, w.gate.state.mints[0]!.role, w.gate.state.mints[0]!.reader_kind], [GATE, "owner", "device"]);
  const plain = await w.history(w.other, "read");
  assert.equal(plain.status, 200, JSON.stringify(plain.body));
  assert.equal(plain.body.baseUrl, DIRECT);
  assert.equal(w.gate.state.mints.length, 1);
  assert.equal(w.direct.state.mints[0]!.audience, DIRECT);
  assert.equal("role" in w.direct.state.mints[0]! || "reader_kind" in w.direct.state.mints[0]!, false);
});

test("a gate that is down is an outage for the listed organization, never a direct read", async (t) => {
  const w = await world(t);
  w.gate.state.down = true;
  assert.ok((await w.history(w.listed, "read")).status >= 500);
  const asked = w.gate.state.refused;
  await assert.rejects(readWorkspaceHistory(w.config, identityOf(w.listed), "/v1/sessions", new URLSearchParams()), UpstreamError);
  assert.ok(w.gate.state.refused > asked);
  assert.deepEqual([w.direct.state.mints.length, w.direct.state.reads.length], [0, 0]);
});

test("dashboard reads go to the organization's own reader", async (t) => {
  const w = await world(t);
  for (const [who, mine, theirs] of [[w.listed, w.gate, w.direct], [w.other, w.direct, w.gate]] as const) {
    const before = theirs.state.reads.length;
    assert.equal((await readWorkspaceHistory(w.config, identityOf(who), "/v1/sessions", new URLSearchParams())).status, "ok");
    assert.ok(mine.state.reads.includes("/v1/sessions"));
    assert.equal(theirs.state.reads.length, before);
  }
});

test("MCP reads of a listed organization go to the gate as mcp, with the role", async (t) => {
  const w = await world(t);
  const read = historyReader(w.config, { userId: w.listed.user, scopes: ["rth:read"] } as Principal,
    { id: w.listed.ws, organizationId: w.listed.org, role: "owner" } as McpWorkspace, w.listed.token);
  // MCP reads use the public origin: stand it in with the stub.
  const real = globalThis.fetch;
  t.after(() => { globalThis.fetch = real; });
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) =>
    real(input instanceof Request ? input : String(input).replace(GATE, w.gate.origin), init)) as typeof fetch;
  assert.deepEqual(await read(`/v1/sessions?workspace=${w.listed.ws}`), { sessions: [] });
  assert.deepEqual([w.gate.state.mints[0]!.reader_kind, w.gate.state.mints[0]!.role], ["mcp", "owner"]);
  assert.deepEqual([w.gate.state.reads, w.direct.state.mints.length, w.direct.state.reads.length], [["/v1/sessions"], 0, 0]);
});

test("session_access, introspection and direct uploads are per organization", async (t) => {
  const w = await world(t);
  const access = async (token: string) => (await request(w.origin, "/api/v1/capabilities", { token })).body.capabilities.session_access;
  assert.equal(await access(w.listed.token), true);
  assert.equal(await access(w.other.token), false);
  assert.equal(await w.introspect(w.listed, GATE), true);
  assert.equal(await w.introspect(w.listed, DIRECT), false);
  assert.equal(await w.introspect(w.other, DIRECT), true);
  assert.equal(await w.introspect(w.other, GATE), false);
  const upload = (who: typeof w.listed) =>
    request(w.origin, `/api/v1/workspaces/${who.ws}/relayhistory/upload-credentials`, { method: "POST", token: who.token, body: {} });
  const refused = await upload(w.listed);
  assert.equal(refused.status, 404);
  assert.match(JSON.stringify(refused.body), /history_upload_direct_off/);
  assert.notEqual((await upload(w.other)).status, 404);
});

test("team sync: new workspaces and the backfill cover listed organizations only", async (t) => {
  const w = await world(t);
  const teamSync = (id: string) => sessionAccessForOrganization(w.config, id);
  const synced = async (id: string) =>
    (await w.database.query<{ team_sync: boolean }>("SELECT team_sync FROM workspace_session_audience WHERE workspace_id = $1", [id])).rows[0]?.team_sync ?? null;
  for (const [org, want] of [[w.listed.org, true], [w.other.org, null]] as const) {
    const id = randomUUID();
    await w.database.transaction((tx) => insertWorkspace(tx, {
      id, organizationId: org, name: `new-${id}`, relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture",
    }, { teamSync }));
    assert.equal(await synced(id), want);
  }
  const result = await backfillTeamSync(w.database, { organizationIds: w.config.sessionGate!.organizationIds });
  assert.deepEqual(result.switched, [w.listed.ws]);
  assert.equal(await synced(w.other.ws), null);
});

test("usage: an owner's browser totals are never answered to their device token", async (t) => {
  const w = await world(t);
  const asked: string[] = [];
  const kinds = new Map<string, string>();
  const real = globalThis.fetch;
  t.after(() => { globalThis.fetch = real; });
  // relaygate opens the private session to the owner's browser only.
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const res = await real(input, init);
    if (url.pathname.endsWith("/session-read/sessions")) {
      const body = await res.clone().json() as { accessToken: string };
      kinds.set(body.accessToken, String(JSON.parse(String(init!.body)).reader_kind));
      return res;
    }
    if (url.pathname !== "/v1/sessions/users") return res;
    const kind = kinds.get(new Headers(init?.headers).get("authorization")!.replace("Bearer ", ""))!;
    asked.push(kind);
    const users = kind === "browser"
      ? [{ userId: w.listed.user, sessions: 7, lastTs: Date.now(), topProjects: [{ name: "private-project", sessions: 7 }] }] : [];
    return Response.json({ users, truncated: false }, { headers: { "x-relayhistory-workspace-id": w.listed.ws } });
  }) as typeof fetch;
  const store = new ControlPlaneStore(w.database, w.config.encryptionKeyring, 0, { tenancy: "multi" });
  const now = new Date();
  const report = (readerKind: "browser" | "device") => peopleReport({
    config: w.config, store, people: { read: async () => new Map() } as never, organizationId: w.listed.org,
    owner: { userId: w.listed.user, token: w.listed.token, readerKind }, days: 7, now,
  });
  const browser = await report("browser");
  assert.equal(browser.members[0]!.sessionsUploaded, 7);
  const device = await report("device");
  assert.equal(device.members[0]!.sessionsUploaded, 0);
  assert.deepEqual(device.members[0]!.topProjects, []);
  await report("browser");
  await report("device");
  assert.deepEqual(asked, ["browser", "device"], "each kind still has its own cache");
});

test("shares: a reader without the share route pauses only its own organizations", async (t) => {
  const w = await world(t);
  const reads: string[] = [];
  let now = 1_000;
  const missing = { gate: true, direct: false };
  const check = new PipelineShareCheck(w.config, { memberRole: async () => "member" } as unknown as ControlPlaneStore, (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    const at = url.origin === w.gate.origin ? "gate" : "direct";
    reads.push(at);
    if (missing[at]) return Response.json({ error: { code: "relaygate_route_not_proxied" } }, { status: 404 });
    return Response.json({ sessionId: "s", source: "codex", eligible: false, reason: "not_found" },
      { headers: { "x-relayhistory-workspace-id": url.searchParams.get("workspace")! } });
  }) as typeof fetch, () => now);
  const share = (who: typeof w.listed) => ({ ownerUserId: who.user, ownerOrganizationId: who.org, ownerWorkspaceId: who.ws, sessionId: "s", source: "codex" });
  const verify = async (who: typeof w.listed) => (await check.verify(share(who), who.user)).outcome;
  const preview = (who: typeof w.listed) => check.previewEvents(share(who)).then(() => "ok", (error: { code: string }) => error.code);
  assert.deepEqual([await preview(w.listed), await preview(w.other)], ["share_unsupported", "ok"]);
  assert.deepEqual([await verify(w.listed), await verify(w.other), await verify(w.listed)], ["unsupported", "refused", "unsupported"]);
  assert.deepEqual(reads, ["gate", "direct", "gate", "direct"], "the paused reader is not asked again, and previews pause apart");
  // What signed-in people are offered follows their own organization's reader.
  const app = createServer(createApp({ config: w.config, store: new ControlPlaneStore(w.database, w.config.encryptionKeyring, 0, { tenancy: "multi" }),
    sessionSharesEnabled: true, shareCheck: check }));
  const origin = await listen(app);
  t.after(() => close(app));
  const offered = async (who: typeof w.listed) => (await request(origin, "/api/v1/capabilities", { token: who.token })).body.capabilities.session_shares;
  assert.deepEqual([await offered(w.listed), await offered(w.other), check.available()], [false, true, true]);
  missing.gate = false; missing.direct = true; now += 60_001;
  assert.deepEqual([await verify(w.other), await verify(w.listed)], ["unsupported", "refused"]);
  assert.deepEqual([await offered(w.listed), await offered(w.other), check.available()], [true, false, true]);
  missing.gate = true;
  assert.equal(await verify(w.listed), "unsupported");
  assert.equal(check.available(), false, "no reader left");
});

test("directory renewal: no query runs outside a cancellable transaction, so a hung one gives its connection back", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.database, w.listed.ws, { teamSync: true });
  await setWorkspaceAudienceSettings(w.database, w.other.ws, { teamSync: true });
  const puts: string[] = [];
  const real = globalThis.fetch;
  t.after(() => { globalThis.fetch = real; });
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.pathname !== "/internal/v1/directory") return real(input, init);
    const body = JSON.parse(String(init?.body ?? "{}"));
    puts.push(url.origin);
    return Response.json({ outcome: "applied", directoryVersion: body.directoryVersion, groups: [] });
  }) as typeof fetch;
  const signals: Array<AbortSignal | undefined> = [];
  const pooled = (hang: boolean): Database => ({
    query: async () => { throw new Error("query outside a transaction"); },
    transaction: (run: never, signal?: AbortSignal) => {
      signals.push(signal);
      return hang
        ? new Promise((_, reject) => signal!.addEventListener("abort", () => reject(new Error("connection destroyed"))))
        : w.database.transaction(run);
    },
  }) as unknown as Database;
  for (const [who, reader] of [[w.listed, w.gate], [w.other, w.direct]] as const) {
    assert.deepEqual(await renewWorkspaceDirectory(pooled(false), w.config, who.ws), { renewed: [who.ws], failed: [] });
    assert.equal(puts.at(-1), reader.origin);
  }
  assert.ok(signals.every((signal) => signal instanceof AbortSignal));
  const sent = puts.length;
  // Holds its queue slot until the connection is destroyed.
  const started = Date.now();
  const keepAlive = setInterval(() => {}, 10);
  assert.deepEqual(await renewWorkspaceDirectory(pooled(true), w.config, w.listed.ws, 60), { renewed: [], failed: [w.listed.ws] });
  clearInterval(keepAlive);
  assert.ok(Date.now() - started >= 50);
  const deleted = randomUUID();
  assert.deepEqual(await renewWorkspaceDirectory(pooled(false), w.config, deleted), { renewed: [], failed: [deleted] });
  assert.equal(puts.length, sent);
});

test("unlisting an organization: turning team sync off is what gives its workspaces Topics back", async (t) => {
  const w = await world(t);
  w.config.directReaderWorkGroups = true;
  w.config.sessionReadMcpReads = true;
  await setWorkspaceAudienceSettings(w.database, w.listed.ws, { teamSync: true });
  w.config.sessionGate!.organizationIds.length = 0;
  const topics = async () => JSON.stringify(await readWorkGroups(w.config, identityOf(w.listed), undefined, 1,
    { teamScoped: async () => (await workspaceAudienceSettings(w.database, w.listed.ws)).teamSync }));
  assert.match(await topics(), /team_scoped_sessions/);
  const off = await request(w.origin, `/api/v1/workspaces/${w.listed.ws}/session-audience`, { method: "PATCH", token: w.listed.token, body: { teamSync: false } });
  assert.equal(off.status, 200);
  assert.doesNotMatch(await topics(), /team_scoped_sessions/);
  assert.ok(w.direct.state.reads.some((path) => /work-groups/.test(path)));
});

/** After `*`, a list with SELFHOST_SESSION_GATE_EVERY_ENDED=true: what it leaves out has no history (docs, "Rolling back"). */
async function endedWorld(t: TestContext) {
  const w = await world(t);
  w.config.sessionGate = {
    ...loadConfig({ ...gateEnv, SELFHOST_SESSION_GATE_ORGANIZATIONS: w.listed.org, SELFHOST_SESSION_GATE_EVERY_ENDED: "true" }).sessionGate!,
    url: w.gate.origin,
  };
  /** Nothing was minted or read anywhere for the unlisted organization. */
  const untouched = () => {
    assert.deepEqual([w.direct.state.mints, w.direct.state.reads], [[], []]);
    assert.deepEqual(w.gate.state.mints.filter((mint) => mint.orgId === w.other.org), []);
  };
  return { ...w, untouched };
}

test("ended with a list: an unlisted organization gets no token, no upload credential and no read, and never the direct reader", async (t) => {
  const w = await endedWorld(t);
  const at = (path: string) => `/api/v1/workspaces/${w.other.ws}${path}`;
  const calls = [
    ["read", await w.history(w.other, "read")],
    ["sync", await w.history(w.other, "sync")],
    ["reader token", await request(w.origin, at("/session-read/session"), { method: "POST", token: w.other.token, body: {} })],
    ["upload credentials", await request(w.origin, at("/relayhistory/upload-credentials"), { method: "POST", token: w.other.token, body: {} })],
    ["origin", await request(w.origin, at("/relayhistory/origin"), { token: w.other.token })],
  ] as const;
  for (const [name, answer] of calls) {
    assert.deepEqual([name, answer.status, answer.body.error], [name, 503, "history_unavailable"]);
    assert.match(answer.body.message, /unavailable for this organization/);
  }
  for (const aud of [DIRECT, GATE]) assert.equal(await w.introspect(w.other, aud), false, aud);
  await assert.rejects(readWorkspaceHistory(w.config, identityOf(w.other), "/v1/sessions", new URLSearchParams()), { code: "history_unavailable" });
  const mcp = historyReader(w.config, { userId: w.other.user, scopes: ["rth:read"] } as Principal,
    { id: w.other.ws, organizationId: w.other.org, role: "owner" } as McpWorkspace, w.other.token);
  await assert.rejects(mcp(`/v1/sessions?workspace=${w.other.ws}`), /unavailable for this organization/);
  assert.equal(new PipelineShareCheck(w.config, {} as ControlPlaneStore).available(w.other.org), false);
  w.untouched();

  // The listed one is served as before.
  assert.equal((await w.history(w.listed, "read")).body.baseUrl, GATE);
  assert.equal(await w.introspect(w.listed, GATE), true);
  assert.equal((await readWorkspaceHistory(w.config, identityOf(w.listed), "/v1/sessions", new URLSearchParams())).status, "ok");
  assert.equal(w.direct.state.mints.length, 0);
});

test("ended with a list: the rest of Control works for an unlisted organization, and what needs history says it is unavailable", async (t) => {
  const w = await endedWorld(t);
  const store = new ControlPlaneStore(w.database, w.config.encryptionKeyring, 0, { tenancy: "multi" });
  const owner = { userId: w.other.user, token: w.other.token, readerKind: "browser" as const };
  const range = { config: w.config, store, organizationId: w.other.org, owner, days: 7, now: new Date() };
  const people = new UsagePeopleStore(w.database);
  assert.deepEqual((await usageReport({ ...range, usage: new UsageStore(w.database) })).unavailable, ["sessionsUploaded", "summaries"]);
  assert.deepEqual((await peopleReport({ ...range, people })).unavailable, ["sessionsUploaded"]);
  assert.deepEqual((await teamsReport({ ...range, people })).unavailable, ["sessions", "spend"]);
  await assert.rejects(personSessions({ ...range, subjectUserId: w.other.user }), { code: "history_unavailable" });
  assert.equal((await request(w.origin, `/api/v1/workspaces/${w.other.ws}/shared-session-read-audit`, { token: w.other.token })).status, 200);
  assert.equal((await request(w.origin, "/api/v1/capabilities", { token: w.other.token })).body.capabilities.session_access, true);
  // Messaging and every other tool share this endpoint with the session tools.
  const tools = await fetch(`${w.origin}/api/v1/mcp/shared-sessions`, { method: "POST",
    headers: { authorization: `Bearer ${w.other.token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) });
  assert.equal(tools.status, 200);
  assert.match(await tools.text(), /send_relay_message/);
  // Desktop Topics keeps its own nested error body; a read that really failed is still its 502.
  const topics = await request(w.origin, `/api/v1/workspaces/${w.other.ws}/session-intel/work-groups`, { token: w.other.token });
  assert.deepEqual([topics.status, topics.body.error.code, topics.body.error.message], [503, "history_unavailable", HISTORY_UNAVAILABLE_MESSAGE]);
  assert.equal((await readWorkGroups({ ...w.config, sessionGate: { ...w.config.sessionGate!, url: "http://127.0.0.1:1" } },
    identityOf(w.listed), undefined, 1)).status, 502);
  w.untouched();
});

test("ended with a list: a workspace made meanwhile starts gated, and its audience stays the gate's to write", async (t) => {
  const w = await endedWorld(t);
  const id = randomUUID();
  await w.database.transaction((tx) => insertWorkspace(tx, {
    id, organizationId: w.other.org, name: id, relaycastWorkspaceId: id, relaycastApiKeyCiphertext: "fixture",
  }, newWorkspaceOptions(w.config)));
  const settings = await workspaceAudienceSettings(w.database, id);
  assert.deepEqual([settings.teamSync, settings.defaultAudience], [true, "all_teams"]);
  assert.equal(teamlessAudience(w.config, w.other.org), "private");
  assert.equal(audienceEngineServes(w.config, w.other.org), true);
});

test("ending the gate for everyone serves both organizations from the direct reader; with * the setting refuses nobody", async (t) => {
  const w = await world(t);
  const gateFor = (more: Record<string, string>) => loadConfig({ ...gateEnv, ...more }).sessionGate ?? null;
  const reads = async (who: typeof w.listed) => {
    const [direct, gate] = [w.direct.state.mints.length, w.gate.state.mints.length];
    const answer = await w.history(who, "read");
    assert.equal(answer.status, 200, JSON.stringify(answer.body));
    return [answer.body.baseUrl, w.direct.state.mints.length - direct, w.gate.state.mints.length - gate];
  };
  w.config.sessionGate = gateFor({ SELFHOST_SESSION_GATE_ORGANIZATIONS: "", SELFHOST_SESSION_GATE_EVERY_ENDED: "everyone-direct" });
  for (const who of [w.listed, w.other]) {
    assert.deepEqual(await reads(who), [DIRECT, 1, 0]);
    assert.equal(await w.introspect(who, DIRECT), true);
    assert.equal(await w.introspect(who, GATE), false);
  }
  w.config.sessionGate = { ...gateFor({ SELFHOST_SESSION_GATE_ORGANIZATIONS: "*", SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS: w.other.org,
    SELFHOST_SESSION_GATE_EVERY_ENDED: "true" })!, url: w.gate.origin };
  assert.deepEqual(await reads(w.listed), [GATE, 0, 1]);
  assert.deepEqual(await reads(w.other), [DIRECT, 1, 0]);
  assert.equal(await w.introspect(w.other, DIRECT), true);
  assert.notEqual(configFingerprint(loadConfig({ ...gateEnv, SELFHOST_SESSION_GATE_EVERY_ENDED: "true" })), configFingerprint(loadConfig(gateEnv)));
});
