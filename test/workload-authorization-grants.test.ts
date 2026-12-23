import { spawnStore } from "../src/mcp/relay-spawn.js";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import type pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { createApp } from "../src/app.js";
import { INTROSPECT_PATH } from "../src/auth/introspect.js";
import type { SelfhostConfig } from "../src/config.js";
import { hashSecret, opaqueToken } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import {
  JWT_BEARER_GRANT, WAG_PROFILE, WAG_TYPE, WORKLOAD_CLAIM, WagIssuer, WagVerifier, localEs256Signer,
} from "../src/wag/assertion.js";
import { WagAuthority } from "../src/wag/authority.js";
import { createWagIntrospectionCredentials } from "../src/wag/introspection-credentials.js";
import { createWagOAuth } from "../src/wag/oauth.js";
import { createWagOwnerLookup, WORKLOAD_OWNER_LOOKUP_PATH } from "../src/wag/owner-lookup.js";
import { PostgresWagStore } from "../src/wag/store.js";
import { createWagSpawnBroker, WORKLOAD_GRANT_PATH } from "../src/wag/spawn-broker.js";
import { ApiTokenStore } from "../src/admin/api-tokens.js";
import { relayNodeCredentials } from "../src/relay-node/credentials.js";
import { loadWorkloadRuntime } from "../src/wag/runtime.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const origin = "https://control.example.test";
const audience = origin + "/oauth/workload";
const workspace = randomUUID();
const issuerUrl = origin + "/workload-issuers/" + workspace;
const resource = "https://relaycast.example.test/v1";
const siblingResource = "https://relaycast.example.test/api";
const legacyResource = "https://legacy.example.test/v1";
const owner = randomUUID();
const spawnId = randomUUID();
const identity = { workspace_id: workspace, owner_id: owner, spawn_id: spawnId, permission_tier: "message" };
const signer = (kid: string) => localEs256Signer(kid, generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey);

test("WAG-01/04/06/07/09/10/12 signed claims, key rotation and trust", async () => {
  const now = Math.floor(Date.now() / 1000);
  const subject = randomUUID();
  const previous = signer("old");
  const current = signer("current");
  const issuer = new WagIssuer(issuerUrl, current, [previous.key]);
  const issued = await issuer.issue({ subject, audience, workload: identity, now, resource });
  const repeated = await issuer.issue({ subject, audience, workload: identity, now, resource });
  const verifier = new WagVerifier(audience, [{ issuer: issuerUrl, workspaceId: workspace, keys: issuer.jwks().keys }]);
  assert.deepEqual(JSON.parse(Buffer.from(issued.split(".")[0]!, "base64url").toString()), {
    typ: WAG_TYPE, alg: "ES256", kid: "current",
  });
  const signed = verifier.verify(issued, now);
  assert.equal(signed?.claims.sub, subject);
  assert.deepEqual(signed?.claims[WORKLOAD_CLAIM], identity);
  assert.equal(signed?.claims.exp, now + 120);
  assert.notEqual(signed?.claims.jti, verifier.verify(repeated, now)?.claims.jti);
  assert.equal(verifier.verify(issued, now + 120), null);
  assert.equal(verifier.verify(issued, now - 6), null);
  async function resign(protectedHeader: Record<string, unknown>, body: unknown) {
    const compact = [protectedHeader, body].map(value => Buffer.from(JSON.stringify(value)).toString("base64url")).join(".");
    const signature = await current.sign(Buffer.from(compact, "ascii"));
    return `${compact}.${signature.toString("base64url")}`;
  }
  const wagHeader = { typ: WAG_TYPE, alg: "ES256", kid: "current" };
  for (const typ of ["APPLICATION/OAuth-WAG+JWT", "OAuth-WAG+JWT"]) {
    assert.equal(verifier.verify(await resign({ ...wagHeader, typ }, signed?.claims), now)?.claims.sub, subject);
  }
  for (const extra of [{ typ: undefined }, { typ: "application/jwt" }, { kid: "unknown" }, { jwk: current.key },
    { jku: "https://keys.test" }, { x5c: ["certificate"] }, { x5u: "https://keys.test/cert" }]) {
    assert.equal(verifier.verify(await resign({ ...wagHeader, ...extra }, signed?.claims), now), null);
  }
  for (const invalid of [{ aud: [audience] }, { aud: audience + "/token" }, { iss: issuerUrl + "?x=1" },
    { iss: issuerUrl + "#" }, { iss: issuerUrl.replace("https", "http") }]) {
    assert.equal(verifier.verify(await resign(wagHeader, { ...signed?.claims, ...invalid }), now), null);
  }
  const nickname = await resign(wagHeader, { ...signed?.claims, nickname: "Fixture owner" });
  assert.deepEqual(verifier.verify(nickname, now)?.claims, signed?.claims);

  assert(!JSON.stringify(issuer.jwks()).includes('"d":'));

  const oldIssuer = new WagIssuer(issuerUrl, previous);
  const old = await oldIssuer.issue({ subject, audience, workload: identity, now, resource });
  assert.equal(verifier.verify(old, now)?.kid, "old");
  const retired = new WagVerifier(audience, [{ issuer: issuerUrl, workspaceId: workspace, keys: [current.key] }]);
  assert.equal(retired.verify(old, now), null);

  const [header, body, signature] = issued.split(".");
  const wrongType = Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256", kid: "current" })).toString("base64url");
  assert.equal(verifier.verify(`${wrongType}.${body}.${signature}`, now), null);
  const substituted = Buffer.from(JSON.stringify({ ...signed?.claims, sub: randomUUID() })).toString("base64url");
  assert.equal(verifier.verify(`${header}.${substituted}.${signature}`, now), null);
  const unexpectedIssuer = new WagIssuer(origin + "/workload-issuers/" + randomUUID(), current);
  assert.equal(verifier.verify(await unexpectedIssuer.issue({ subject, audience, workload: identity, now }), now), null);
  assert.equal(verifier.verify(await issuer.issue({ subject, audience: origin, workload: identity, now }), now), null);
  const otherTenant = { ...identity, workspace_id: randomUUID() };
  assert.equal(verifier.verify(await issuer.issue({ subject, audience, workload: otherTenant, now }), now), null);
  assert.throws(() => new WagVerifier(audience, [
    { issuer: issuerUrl, workspaceId: workspace, keys: [current.key] },
    { issuer: issuerUrl, workspaceId: otherTenant.workspace_id, keys: [current.key] },
  ]), /one registration/);
});

test("WAG-02/03/04/10/11/13/14 Control HTTP exchange and revocable workload tokens", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const organization = randomUUID();
  await db.query("INSERT INTO organizations (id, name) VALUES ($1, 'Fixture org')", [organization]);
  await db.query("INSERT INTO users (id, email, name) VALUES ($1, 'fixture@example.test', 'Fixture owner')", [owner]);
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [organization, owner]);
  await db.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Fixture workspace', 'relay-workspace', 'fixture-binding')`, [workspace, organization]);
  const supervisor = randomUUID();
  await db.query("INSERT INTO users (id, email, name) VALUES ($1, 'supervisor@example.test', 'Node supervisor')", [supervisor]);
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [organization, supervisor]);
  const nodeName = "fixture-node-name";
  const nodeTokens = new ApiTokenStore(db);
  const createNodeToken = () => nodeTokens.create({
    workspaceId: workspace, organizationId: organization, label: nodeName,
    purpose: "relay-node", nodeName, expiryDays: 1, neverExpires: false, actor: { kind: "user", userId: supervisor },
  });
  const node = await createNodeToken();
  const unboundNode = await createNodeToken();
  const keyring = { active: { id: "fixture-key", key: Buffer.alloc(32, 7) } };
  await relayNodeCredentials(db, keyring).save({
    nodeName, workspaceId: workspace, organizationId: organization, relaycastNodeId: "fixture-node",
    apiTokenId: node.id, token: "fixture-node-credential",
  });
  const spawns = spawnStore(db);
  const reserve = async (id: string, nodeId = "fixture-node", workerId = "verified-agent", invocationId = id === spawnId ? "invocation-fixture" : id) => {
    const reservation = await spawns.reserve({
      id, workspaceId: workspace, userId: owner, authorityHash: "fixture-authority",
      relaycastWorkspaceId: "relay-workspace", actorId: "fixture-actor", idempotencyHash: id,
      requestHash: "fixture-request", agentName: "fixture-agent", cli: "codex", nodeId,
      state: "accepted", workerId: null, invocationId: null, workerAddress: null,
      releaseInvocationId: null, taskUnconfirmed: false, revision: 0, audit: [],
    });
    return spawns.update(reservation.row, {
      state: "ready", workerId, workerAddress: "fixture-address",
      invocationId,
    });
  };
  const permittedSpawns = new Set<string>([spawnId]);
  const createReadySpawn = async (id: string, workerId: string, invocationId: string) => {
    await reserve(id, "fixture-node", workerId, invocationId);
    permittedSpawns.add(id);
  };
  const noEnrollment = randomUUID();
  await reserve(noEnrollment, "not-yet-enrolled");
  await reserve(spawnId);
  const member = randomUUID();
  await db.query("INSERT INTO users (id, email, name) VALUES ($1, 'member@example.test', 'Fixture member')", [member]);
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'member')", [organization, member]);
  const session = async (userId: string, scopes: string[], nonPersonalSignIn = false) => {
    const token = opaqueToken("sh_at_");
    await db.query(`INSERT INTO token_sessions (id, token_family_id, user_id, organization_id, workspace_id, label, scopes,
      access_token_hash, refresh_token_hash, access_token_expires_at, refresh_token_expires_at, non_personal_sign_in)
      VALUES ($1, $1, $2, $3, $4, 'Fixture session', $5, $6, $7, now() + interval '1 hour', now() + interval '1 day', $8)`,
    [randomUUID(), userId, organization, workspace, scopes, hashSecret(token), hashSecret(opaqueToken("sh_rt_")), nonPersonalSignIn]);
    return token;
  };
  const store = new PostgresWagStore(db);
  const admit = { nodeTokenId: node.id, issuer: issuerUrl, spawnId, workspaceId: workspace, nodeId: "fixture-node", workerId: "verified-agent", permissionTier: "message",
    scopes: ["relay:message:send", "relay:agent:read"] };
  assert.equal(await store.admitReadySpawn({ ...admit, nodeId: "other-node" }), null);
  assert.equal(await store.admitReadySpawn({ ...admit, nodeId: "not-yet-enrolled", spawnId: noEnrollment }), null);
  const subject = await store.admitReadySpawn(admit);
  assert(subject);
  assert.equal(await store.admitReadySpawn(admit), subject);
  assert.equal(await store.admitReadySpawn({ ...admit, permissionTier: "changed" }), null);
  assert.equal(await store.admitReadySpawn({ ...admit, nodeTokenId: unboundNode.id }), null);
  assert.equal(await store.admitReadySpawn({ ...admit, scopes: ["relay:admin"] }), subject);
  assert.deepEqual((await store.loadActive(issuerUrl, subject))?.scopes, admit.scopes);

  const issuer = new WagIssuer(issuerUrl, signer("current"));
  const verifier = new WagVerifier(audience, [{ issuer: issuerUrl, workspaceId: workspace, keys: issuer.jwks().keys }]);
  let live = ["relay:message:send", "relay:agent:read"];
  let available = true;
  const authority = new WagAuthority({
    store, verifier, resources: new Set([resource, siblingResource, legacyResource]),
    allowedScopes: async () => {
      if (!available) throw Error("test authority unavailable");
      return live;
    },
  });
  const workloadOAuth = createWagOAuth({ authorizationServer: audience, authority, issuers: [issuer] });
  let ceiling = admit.scopes;
  const lookupToken = opaqueToken("relay_wol_");
  const anotherPairToken = opaqueToken("relay_wol_");
  const lookupPair = { registration_id: randomUUID(), registration_revision: 3, relaycast_workspace: "relay-workspace" };
  const lookupRegistration = { ...lookupPair, resource, issuer: issuerUrl, workspaceId: workspace, credential_sha256: hashSecret(lookupToken) };
  const anotherLookupRegistration = {
    ...lookupRegistration, registration_id: randomUUID(), workspaceId: randomUUID(), credential_sha256: hashSecret(anotherPairToken),
  };
  assert.throws(() => createWagOwnerLookup([lookupRegistration, {
    ...anotherLookupRegistration, credential_sha256: lookupRegistration.credential_sha256,
  }], authority), /registrations and credentials must be unique/);
  const workloadOwnerLookup = createWagOwnerLookup([lookupRegistration, anotherLookupRegistration], authority);
  const broker = createWagSpawnBroker({
    store, authority, audience,
    policyFor: async check => check.workspaceId === workspace && permittedSpawns.has(check.spawnId) && check.resource === resource
      ? { issuer, permissionTier: admit.permissionTier, scopes: ceiling }
      : null,
  });
  const mint = { spawn_id: spawnId, worker_id: admit.workerId, resource };
  const secret = "fixture-introspection-secret-long-enough";
  const currentCaller = opaqueToken("relay_wic_");
  const priorCaller = opaqueToken("relay_wic_");
  const siblingCaller = opaqueToken("relay_wic_");
  const workloadIntrospectionCredentials = createWagIntrospectionCredentials({
    [resource]: [hashSecret(currentCaller), hashSecret(priorCaller)],
    [siblingResource]: [hashSecret(siblingCaller)],
  }, new Set([resource, siblingResource, legacyResource]), secret);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: origin,
    relaycastUrl: resource,
    relaycastPublicUrl: resource,
    relaygatePublicUrl: "https://gate.example.test",
    relayhistoryUrl: "https://history.example.test",
    relayhistoryPublicUrl: "https://history.example.test",
    sessionReadApi: { url: "https://history.example.test", publicUrl: "https://history.example.test", secret },
    introspectSecret: secret,
    introspectAudiences: [],
    bootstrapToken: "fixture-bootstrap-token-long-enough",
    encryptionKeyring: keyring,
    internalServiceToken: "fixture-service-token-long-enough",
    oauthRedirectUrl: origin + "/callback",
    dashboardUrl: origin,
    port: 0,
    host: "127.0.0.1",
  };
  const server = createServer(createApp({
    config, store: new ControlPlaneStore(db, keyring), workloadOAuth, workloadOwnerLookup, workloadSpawnBroker: broker,
    revokeWorkloadSpawn: input => store.revokeSpawn({
      ...input, issuer: issuerUrl, permissionTier: admit.permissionTier, scopes: admit.scopes,
    }),
    workloadIntrospectionCredentials,
  }));
  const local = await listen(server);
  t.after(() => close(server));
  const obtainGrant = (body: unknown, token = node.accessToken) => request(local, WORKLOAD_GRANT_PATH, { method: "POST", token, body });
  assert.equal((await obtainGrant(mint, "invalid")).status, 401);
  assert.equal((await obtainGrant(mint, unboundNode.accessToken)).status, 403);
  assert.equal((await obtainGrant({ ...mint, worker_id: "other-worker" })).status, 403);
  assert.equal((await obtainGrant({ ...mint, owner_id: "claimed-owner" })).status, 400);
  assert.equal((await obtainGrant({ ...mint, resource: siblingResource })).status, 403);
  const minted = await obtainGrant(mint);
  assert.equal(minted.status, 200);
  const fromInvocation = await obtainGrant({ invocation_id: "invocation-fixture", worker_id: admit.workerId, resource });
  assert.equal(fromInvocation.status, 200);
  assert.equal(verifier.verify(fromInvocation.body.assertion, Math.floor(Date.now() / 1000))?.claims.sub, subject);
  assert.equal((await obtainGrant({ invocation_id: "another-invocation", worker_id: admit.workerId, resource })).status, 403);
  assert.equal(verifier.verify(minted.body.assertion, Math.floor(Date.now() / 1000))?.claims.sub, subject);

  ceiling = [...admit.scopes, "relay:admin"];
  live = ceiling;
  const renewed = await obtainGrant(mint);
  assert.equal(renewed.status, 200);
  assert.equal(verifier.verify(renewed.body.assertion, Math.floor(Date.now() / 1000))?.claims.scope, admit.scopes.join(" "));
  live = admit.scopes;

  const meta = await request(local, "/.well-known/oauth-authorization-server/oauth/workload");
  assert.equal(meta.status, 200);
  assert.deepEqual(meta.body, {
    issuer: audience, token_endpoint: audience + "/token", response_types_supported: [],
    grant_types_supported: [JWT_BEARER_GRANT], authorization_grant_profiles_supported: [WAG_PROFILE],
    token_endpoint_auth_methods_supported: ["none"],
  });
  const discovery = await request(local, "/.well-known/oauth-authorization-server/workload-issuers/" + workspace);
  assert.deepEqual(discovery.body, { issuer: issuerUrl, jwks_uri: issuerUrl + "/jwks.json" });
  assert.deepEqual((await request(local, new URL(discovery.body.jwks_uri).pathname)).body, issuer.jwks());

  const issue = () => authority.issueForWorkload(issuer, subject, audience, resource);
  const issued = await issue();
  assert(issued);
  const form = new URLSearchParams({ grant_type: JWT_BEARER_GRANT, assertion: issued, resource });
  const exchange = (form: URLSearchParams) => request(local, new URL(meta.body.token_endpoint).pathname, {
    method: "POST", rawBody: String(form), contentType: "application/x-www-form-urlencoded",
  });
  const changed = (params: Record<string, string>) => new URLSearchParams({ ...Object.fromEntries(form), ...params });
  assert.equal((await exchange(changed({ resource: siblingResource }))).body.error, "invalid_target");
  assert.equal((await exchange(changed({ scope: "relay:admin" }))).body.error, "invalid_scope");
  assert.equal((await exchange(changed({ authorization_details: "[]" }))).body.error, "invalid_request");
  const duplicate = new URLSearchParams(form);
  duplicate.append("assertion", issued);
  assert.equal((await exchange(duplicate)).body.error, "invalid_request");
  available = false;
  assert.equal((await exchange(form)).status, 503);
  available = true;

  const both = await Promise.all([exchange(form), exchange(form)]);
  assert.deepEqual(both.map(reply => reply.status).sort(), [200, 400]);
  const success = both.find(reply => reply.status === 200)!;
  const refused = both.find(reply => reply.status === 400)!;
  assert.equal(refused.body.error, "invalid_grant");
  assert.match(refused.body.error_description, /workload platform/);
  assert(!refused.raw.includes(issued));
  assert(success.body.expires_in <= 120);
  assert.match(success.body.access_token, /^relay_wat_/);
  assert.equal(success.body.token_type, "Bearer");
  assert.equal(success.body.refresh_token, undefined);
  assert.match(success.headers.get("cache-control") ?? "", /no-store/);

  const introspect = async (options: Record<string, string> = {}, credentials = currentCaller) => request(local, INTROSPECT_PATH, {
    method: "POST", token: credentials, body: { token: success.body.access_token, aud: resource, ...options },
  });
  assert.equal((await introspect({}, "wrong")).status, 401);
  assert.equal((await introspect({}, secret)).status, 401);
  assert.equal((await introspect({}, siblingCaller)).status, 401);
  assert.equal((await introspect({ aud: siblingResource })).status, 401);
  assert.equal((await introspect({ aud: resource + "/" })).status, 401);
  assert.equal((await introspect({ token: node.accessToken })).status, 401);
  assert.equal((await introspect({ aud: siblingResource }, siblingCaller)).body.active, false);
  assert.equal((await introspect({}, priorCaller)).body.active, true);
  const legacyAssertion = await authority.issueForWorkload(issuer, subject, audience, legacyResource);
  assert(legacyAssertion);
  const legacyGrant = await exchange(changed({ assertion: legacyAssertion, resource: legacyResource }));
  assert.equal(legacyGrant.status, 200);
  const legacyAccess = { aud: legacyResource, token: legacyGrant.body.access_token };
  assert.equal((await introspect(legacyAccess, secret)).body.active, true);
  assert.equal((await introspect(legacyAccess)).status, 401);
  assert.equal((await introspect({ workspace: randomUUID() })).body.active, false);
  const active = await introspect();
  assert.equal(active.body.principal_type, "relay_workload");
  assert.equal(active.body.iss, issuerUrl);
  assert.equal(active.body.sub, subject);
  assert.equal(active.body.relaycast_agent, "verified-agent");
  assert.equal(active.body.owner_id, owner);
  assert.deepEqual(active.body.scopes, live);

  const sender = { ...lookupPair, iss: issuerUrl, sub: subject, relaycast_agent: admit.workerId };
  const lookup = (overrides: Record<string, unknown> = {}, token = lookupToken, path = WORKLOAD_OWNER_LOOKUP_PATH) =>
    request(local, path, { method: "POST", token, body: { ...sender, ...overrides } });
  for (const credential of ["", secret, currentCaller, node.accessToken, success.body.access_token, opaqueToken("relay_wol_")]) {
    assert.equal((await lookup({}, credential)).status, 401);
  }
  assert.equal((await introspect({}, lookupToken)).status, 401);
  assert.equal((await lookup({}, lookupToken, "/cloud" + WORKLOAD_OWNER_LOOKUP_PATH)).status, 404);
  assert.equal((await lookup({ owner_id: owner })).status, 400);
  for (const change of [{ registration_id: randomUUID() }, { registration_revision: 2 },
    { iss: issuerUrl + "-other" }, { sub: randomUUID() }, { relaycast_workspace: "other-workspace" }, { relaycast_agent: "same-name-new-agent" }]) {
    assert.deepEqual((await lookup(change)).body, { active: false });
  }
  assert.deepEqual((await lookup({}, anotherPairToken)).body, { active: false });
  assert.deepEqual((await lookup({ registration_id: anotherLookupRegistration.registration_id }, anotherPairToken)).body, { active: false });
  const verified = await lookup();
  assert.equal(verified.status, 200);
  assert.match(verified.headers.get("cache-control") ?? "", /no-store/);
  const { checked_at, expires_at, ...binding } = verified.body;
  assert(Number.isInteger(checked_at));
  assert.equal(expires_at, checked_at + 30);
  assert.deepEqual(binding, { active: true, ...sender, workspace, owner_id: owner });
  available = false;
  assert.equal((await lookup()).status, 503);
  available = true;
  // A checked-out client can stall even after PostgreSQL accepted the query.
  // The lookup must reject in time for Cloud and discard that connection.
  const statements: string[] = [];
  const releases: boolean[] = [];
  let disconnect!: (error: Error) => void;
  const stall = () => new Promise<never>((_, reject) => {
    const watchdog = setTimeout(() => reject(new Error("test watchdog")), 5_000);
    disconnect = error => {
      clearTimeout(watchdog);
      reject(error);
    };
  });
  const stalled = new PostgresWagStore(new PostgresDatabase({
    query: stall,
    connect: async () => ({
      async query(sql: string) {
        statements.push(sql);
        if (sql.includes("FROM relay_workloads")) return stall();
        return { rows: [] };
      },
      release(destroy: boolean) {
        releases.push(destroy);
        disconnect?.(new Error("disconnected"));
      },
    }),
  } as unknown as pg.Pool));
  const loadActive = store.loadActive;
  try {
    store.loadActive = stalled.loadActive.bind(stalled);
    const outage = await lookup();
    assert.equal(outage.status, 503);
    assert.deepEqual(outage.body, { error: "temporarily_unavailable" });
    assert.deepEqual(releases, [true]);
    assert.equal(statements[0], "BEGIN");
    assert.match(statements[1]!, /SET LOCAL statement_timeout/);
    assert.match(statements[2]!, /FROM relay_workloads/);
  } finally {
    store.loadActive = loadActive;
  }
  assert.equal((await lookup()).body.active, true);
  // A live spawn and a valid supervisor do not confer membership on the owner.
  const pendingGrant = await issue();
  assert(pendingGrant);
  await db.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [organization, owner]);
  assert.equal((await introspect()).body.active, false);
  assert.equal((await obtainGrant(mint)).status, 403);
  assert.deepEqual((await lookup()).body, { active: false });
  assert.equal((await exchange(changed({ assertion: pendingGrant }))).body.error, "invalid_grant");
  assert.equal(await store.admitReadySpawn(admit), null);
  assert.equal(await issue(), null);
  await db.query("UPDATE organization_memberships SET role = 'owner' WHERE organization_id = $1 AND user_id = $2", [organization, owner]);


  live = ["relay:agent:read"];
  assert.deepEqual((await introspect()).body.scopes, live);
  assert.deepEqual((await lookup()).body, { active: false });
  const accessRows = await db.query<{ jti: string; expires_at: Date }>(
    "SELECT jti, expires_at FROM relay_workload_access WHERE audience = $1", [resource]);
  const firstAccess = accessRows.rows[0]!;
  const wagExp = verifier.verify(issued, Math.floor(Date.now() / 1000))?.claims.exp;
  assert(wagExp && firstAccess.expires_at.getTime() / 1000 <= wagExp);
  // Identical opaque identifiers can occur in separate registrations.
  const secondaryIssuer = issuerUrl + "-other";
  await db.query(`INSERT INTO relay_workloads (issuer, subject, spawn_id, workspace_id, owner_id, worker_id, permission_tier, scopes)
    SELECT $1, subject, spawn_id, workspace_id, owner_id, worker_id, permission_tier, scopes
      FROM relay_workloads WHERE issuer = $2`, [secondaryIssuer, issuerUrl]);
  assert.equal(await store.consume("fixture-secondary-token", {
    issuer: secondaryIssuer, subject, kid: "other", jti: firstAccess.jti,
    audience: resource, scopes: live, expiresAt: firstAccess.expires_at.getTime() / 1000,
  }), true);
  const other = randomUUID();
  await reserve(other);
  const attempt = await store.admitReadySpawn({ ...admit, spawnId: other });
  assert(attempt);
  await db.query("UPDATE relay_spawns SET worker_id = 'replacement' WHERE id = $1", [other]);
  assert.equal(await store.loadActive(issuerUrl, attempt), null);
  assert.equal(await store.admitReadySpawn({ ...admit, spawnId: other, workerId: "replacement" }), null);
  const ownerToken = await session(owner, ["account"]);
  const revokePath = `/api/v1/workspaces/${workspace}/workloads/by-spawn/${spawnId}`;
  assert.equal((await request(local, revokePath, { method: "DELETE" })).status, 401);
  assert.equal((await request(local, "/cloud" + revokePath, { method: "DELETE" })).status, 401);
  assert.equal((await request(local, "/cloud" + revokePath, {
    method: "DELETE", cookie: "agent_relay_session=" + ownerToken, headers: { origin: "https://other.example.test" },
  })).status, 403);
  const revokeSpawn = (id: string, token: string, workspaceId = workspace) =>
    request(local, `/api/v1/workspaces/${workspaceId}/workloads/by-spawn/${id}`, { method: "DELETE", token });
  assert.equal((await revokeSpawn(spawnId, success.body.access_token)).status, 401);
  assert.equal((await revokeSpawn(spawnId, await session(member, ["account"]))).status, 403);
  assert.equal((await revokeSpawn(spawnId, await session(owner, ["rth:read"]))).status, 403);
  // Enrollment-derived sign-ins have no provisioning-token ID, but still
  // cannot perform a human account action with an owner's account scope.
  const derivedToken = await session(owner, ["account"], true);
  const derivedBearer = await revokeSpawn(spawnId, derivedToken);
  assert.equal(derivedBearer.status, 403);
  assert.equal(derivedBearer.body.error, "insufficient_scope");
  const derivedCookie = await request(local, "/cloud" + revokePath, {
    method: "DELETE", cookie: "agent_relay_session=" + derivedToken, headers: { origin },
  });
  assert.equal(derivedCookie.status, 403);
  assert.equal(derivedCookie.body.error, "insufficient_scope");
  assert(await store.loadActive(issuerUrl, subject));
  assert.equal((await db.query("SELECT 1 FROM admin_audit_events WHERE action = 'workload.revoke'")).rows.length, 0);
  assert.equal((await revokeSpawn(spawnId, ownerToken, randomUUID())).status, 404);
  assert.equal((await revokeSpawn(randomUUID(), ownerToken)).status, 404);

  const untouchedSpawn = randomUUID();
  await createReadySpawn(untouchedSpawn, "other-verified-agent", "invocation-other");
  const untouchedSubject = await store.admitReadySpawn({ ...admit, spawnId: untouchedSpawn, workerId: "other-verified-agent" });
  assert(untouchedSubject);
  const untouchedGrant = await authority.issueForWorkload(issuer, untouchedSubject, audience, resource);
  assert(untouchedGrant);
  const untouchedAccess = await exchange(changed({ assertion: untouchedGrant }));
  assert.equal(untouchedAccess.status, 200);
  live = ["relay:message:send", "relay:agent:read"];
  const untouchedSender = { sub: untouchedSubject, relaycast_agent: "other-verified-agent" };
  assert.equal((await lookup(untouchedSender)).body.active, true);

  await db.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspace, "new-binding"]);
  assert.deepEqual((await lookup(untouchedSender)).body, { active: false });
  await db.query("UPDATE workspaces SET relaycast_workspace_id = $2 WHERE id = $1", [workspace, lookupPair.relaycast_workspace]);

  const revocations = await Promise.all([revokeSpawn(spawnId, ownerToken), revokeSpawn(spawnId, ownerToken)]);
  assert.deepEqual(revocations.map(result => result.status), [204, 204]);
  const audit = await db.query<{ actor_id: string }>(
    "SELECT actor_id FROM admin_audit_events WHERE action = 'workload.revoke' AND target = $1", [`${issuerUrl}#${subject}`],
  );
  assert.deepEqual(audit.rows, [{ actor_id: owner }]);
  assert.equal(await store.loadActive(secondaryIssuer, subject).then(record => record?.issuer), secondaryIssuer);
  assert.equal((await introspect()).body.active, false);
  assert.equal((await introspect({ token: untouchedAccess.body.access_token })).body.active, true);
  assert.deepEqual((await lookup()).body, { active: false });
  assert.equal((await lookup(untouchedSender)).body.active, true);
  assert.equal((await exchange(changed({ assertion: fromInvocation.body.assertion }))).body.error, "invalid_grant");
  assert.equal(await issue(), null);
  assert.equal(await store.admitReadySpawn(admit), null);
  assert.equal((await obtainGrant(mint)).status, 403);

  const changedIssuer = "https://new-control.example.test/workload-issuers/" + workspace;
  assert.equal(await store.admitReadySpawn({ ...admit, issuer: changedIssuer }), null,
    "a revoked workload cannot be admitted under a new issuer");

  const neverMinted = randomUUID();
  await createReadySpawn(neverMinted, "unminted-agent", "invocation-unminted");
  assert.equal((await revokeSpawn(neverMinted, ownerToken)).status, 204);
  assert.equal((await obtainGrant({ ...mint, spawn_id: neverMinted, worker_id: "unminted-agent" })).status, 403);
  assert.equal(await store.admitReadySpawn({ ...admit, issuer: changedIssuer, spawnId: neverMinted, workerId: "unminted-agent" }), null,
    "a pre-issuance tombstone survives an issuer change");
  assert.equal((await db.query("SELECT 1 FROM relay_workloads WHERE issuer = $1", [changedIssuer])).rows.length, 0);
  assert(await store.admitReadySpawn({ ...admit, issuer: changedIssuer, spawnId: untouchedSpawn, workerId: "other-verified-agent" }),
    "another live spawn can be admitted under the new issuer");

  await db.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [organization, owner]);
  assert.deepEqual((await lookup(untouchedSender)).body, { active: false });
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [organization, owner]);
  assert.equal((await lookup(untouchedSender)).body.active, true);

  // Even when the node name and Relaycast ID survive, the next enrollment
  // must neither inherit a workload nor admit an old spawn for the first time.
  const untouched = randomUUID();
  await reserve(untouched);
  permittedSpawns.add(untouched);
  await relayNodeCredentials(db, keyring).save({
    nodeName, workspaceId: workspace, organizationId: organization, relaycastNodeId: admit.nodeId,
    apiTokenId: unboundNode.id, token: "fixture-replacement-credential",
  });
  assert.equal(await store.loadActive(secondaryIssuer, subject), null);
  assert.deepEqual((await lookup(untouchedSender)).body, { active: false });
  assert.equal((await obtainGrant({ ...mint, spawn_id: untouched }, unboundNode.accessToken)).status, 403);
  assert.equal((await obtainGrant({ invocation_id: untouched, worker_id: admit.workerId, resource }, unboundNode.accessToken)).status, 403);
  assert.equal(await store.admitReadySpawn({ ...admit, spawnId: untouched, nodeTokenId: unboundNode.id }), null);
  assert.equal(await store.admitReadySpawn({ ...admit, spawnId: untouched }), null);
  const fresh = randomUUID();
  await reserve(fresh);
  permittedSpawns.add(fresh);
  assert.equal((await obtainGrant({ ...mint, spawn_id: fresh }, unboundNode.accessToken)).status, 200);
  const replacement = { ...admit, spawnId: fresh, nodeTokenId: unboundNode.id };
  assert(await store.admitReadySpawn(replacement));
  await relayNodeCredentials(db, keyring).save({
    nodeName, workspaceId: workspace, organizationId: organization, relaycastNodeId: admit.nodeId,
    apiTokenId: unboundNode.id, token: "fixture-rotation-in-place",
  });
  assert.equal(await store.admitReadySpawn(replacement), null);
  assert.equal((await obtainGrant({ ...mint, spawn_id: fresh }, unboundNode.accessToken)).status, 403);

  const revoked = randomUUID();
  await reserve(revoked);
  const beforeRevocation = await store.admitReadySpawn({ ...replacement, spawnId: revoked });
  assert(beforeRevocation);
  await db.query("UPDATE workspace_api_tokens SET revoked_at = now() WHERE id = $1", [unboundNode.id]);
  assert.equal(await store.loadActive(issuerUrl, beforeRevocation), null);
  assert.equal(await store.admitReadySpawn({ ...replacement, spawnId: revoked }), null);
});

test("explicit runtime file enables the normal discovery composition with isolated workspace keys", async () => {
  const generated = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const privateKey = generated.privateKey.export({ type: "pkcs8", format: "pem" });
  const workspaceEntry = { workspace_id: workspace.toUpperCase(), signing_key_file: "fixture-key", kid: "current",
    permission_tier: "message", resources: { [resource]: ["relay:message:send"] } };
  const config = { publicBaseUrl: origin, relaygatePublicUrl: "https://gate.example.test", relaycastPublicUrl: resource,
    introspectSecret: "fixture-introspection-secret-long-enough" };
  const unusedDb = new PGliteDatabase();
  try {
    const readText = (entries: unknown) => async (file: string) => file === "fixture-key" ? String(privateKey) : JSON.stringify(entries);
    assert.equal(await loadWorkloadRuntime(undefined, config, unusedDb, readText([])), undefined);
    const runtime = await loadWorkloadRuntime("fixture.json", config, unusedDb, readText([workspaceEntry]));
    await assert.rejects(loadWorkloadRuntime("fixture.json", config, unusedDb,
      readText([workspaceEntry, { ...workspaceEntry, workspace_id: workspace }])), /unique WAG issuer/);
    assert(runtime?.workloadOAuth.metadata(new URL(issuerUrl).pathname + "/jwks.json"));
    assert.equal(runtime?.workloadIntrospectionCredentials.requiredFor(resource), false);
    const resourceCredential = opaqueToken("relay_wic_");
    const nextCredential = opaqueToken("relay_wic_");
    const digest = hashSecret(resourceCredential);
    const loadScoped = (introspection_credentials: Record<string, string[]>) => loadWorkloadRuntime(
      "fixture.json", config, unusedDb, readText({
        issuers: [{ ...workspaceEntry, resources: { ...workspaceEntry.resources, [siblingResource]: ["relay:message:send"] } }],
        introspection_credentials,
      }),
    );
    const scoped = await loadScoped({ [resource]: [digest] });
    assert.equal(scoped?.workloadIntrospectionCredentials.requiredFor(resource), true);
    assert.equal(scoped?.workloadIntrospectionCredentials.audienceFor(resourceCredential), resource);
    const overlapping = await loadScoped({ [resource]: [digest, hashSecret(nextCredential)] });
    assert.deepEqual(overlapping?.workloadIntrospectionCredentials.resourceCounts, [{ audience: resource, count: 2 }]);
    const rotated = await loadScoped({ [resource]: [hashSecret(nextCredential)] });
    assert.deepEqual(rotated?.workloadIntrospectionCredentials.resourceCounts, [{ audience: resource, count: 1 }]);
    assert.equal(rotated?.workloadIntrospectionCredentials.audienceFor(resourceCredential), undefined);
    assert.equal(rotated?.workloadIntrospectionCredentials.audienceFor(nextCredential), resource);
    await assert.rejects(loadScoped({ [resource + "/"]: [digest] }), /exact registered resource/);
    await assert.rejects(loadScoped({ [resource]: [digest, digest] }), /separate and unique/);
    await assert.rejects(loadScoped({ [resource]: [digest], [siblingResource]: [digest] }), /separate and unique/);
    await assert.rejects(loadScoped({ [resource]: [hashSecret(config.introspectSecret)] }), /separate and unique/);

    assert.equal(runtime?.workloadOwnerLookup, undefined);
    assert(await loadWorkloadRuntime("fixture.json", { ...config, relaycastPublicUrl: "" }, unusedDb, readText([workspaceEntry])));
    const lookupToken = opaqueToken("relay_wol_");
    const ownerLookup = { registration_id: randomUUID(), registration_revision: 1, relaycast_workspace: "relay-workspace",
      resource, credential_sha256: hashSecret(lookupToken) };
    const paired = await loadWorkloadRuntime("fixture.json", config, unusedDb, readText([{ ...workspaceEntry, owner_lookup: ownerLookup }]));
    assert.equal(paired?.workloadOwnerLookup?.(lookupToken)?.registrationId, ownerLookup.registration_id);
    await assert.rejects(loadWorkloadRuntime("fixture.json", { ...config, introspectSecret: lookupToken }, unusedDb,
      readText([{ ...workspaceEntry, owner_lookup: ownerLookup }])), /separate from introspection/);
    await assert.rejects(loadWorkloadRuntime("fixture.json", config, unusedDb, readText({
      issuers: [{ ...workspaceEntry, owner_lookup: ownerLookup }],
      introspection_credentials: { [resource]: [ownerLookup.credential_sha256] },
    })), /separate from introspection/);
    const pairedScoped = await loadWorkloadRuntime("fixture.json", config, unusedDb, readText({
      issuers: [{ ...workspaceEntry, owner_lookup: ownerLookup }],
      introspection_credentials: { [resource]: [digest] },
    }));
    assert.equal(pairedScoped?.workloadOwnerLookup?.(lookupToken)?.registrationId, ownerLookup.registration_id);
    assert.equal(pairedScoped?.workloadIntrospectionCredentials.requiredFor(resource), true);
    assert.equal(pairedScoped?.workloadOwnerLookup?.(resourceCredential), null);
    for (const [disallowedResource, scopes] of [[siblingResource, ["relay:agent:read"]],
      ["https://unrelated.example.test/v1", ["relay:message:send"]]] as const) {
      await assert.rejects(loadWorkloadRuntime("fixture.json", config, unusedDb, readText([{
        ...workspaceEntry, resources: { [resource]: ["relay:message:send"], [disallowedResource]: scopes },
        owner_lookup: { ...ownerLookup, resource: disallowedResource },
      }])), /registered RelayCast message-send resource/);
    }
    await assert.rejects(loadWorkloadRuntime("fixture.json", config, unusedDb,
      readText([workspaceEntry, { ...workspaceEntry, workspace_id: randomUUID() }])), /unique to their issuer/);
    await assert.rejects(loadWorkloadRuntime("fixture.json", { ...config, publicBaseUrl: "http://fixture.test" },
      unusedDb, readText([workspaceEntry])), /HTTPS Control origin/);
  } finally {
    await unusedDb.close();
  }
});
