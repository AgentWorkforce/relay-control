import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test from "node:test";
import { createApp } from "../src/app.js";
import { INTROSPECT_PATH } from "../src/auth/introspect.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import {
  JWT_BEARER_GRANT, WAG_PROFILE, WAG_TYPE, WORKLOAD_CLAIM, WagIssuer, WagVerifier, localEs256Signer,
} from "../src/wag/assertion.js";
import { WagAuthority } from "../src/wag/authority.js";
import { createWagOAuth } from "../src/wag/oauth.js";
import { PostgresWagStore } from "../src/wag/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const origin = "https://control.example.test";
const audience = origin + "/oauth/workload";
const workspace = randomUUID();
const issuerUrl = origin + "/workload-issuers/" + workspace;
const resource = "https://relaycast.example.test/v1";
const siblingResource = "https://relaycast.example.test/api";
const owner = randomUUID();
const spawnId = randomUUID();
const identity = { workspace_id: workspace, owner_id: owner, spawn_id: spawnId, permission_tier: "message" };
const signer = (kid: string) => localEs256Signer(kid, generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey);

test("WAG draft-02 issuer and verifier agree on claims, key rotation and trust", async () => {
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

test("live Control routes exchange grants once and introspect scoped, revocable workload tokens", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const organization = randomUUID();
  await db.query("INSERT INTO organizations (id, name) VALUES ($1, 'Fixture org')", [organization]);
  await db.query("INSERT INTO users (id, email, name) VALUES ($1, 'fixture@example.test', 'Fixture owner')", [owner]);
  await db.query("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES ($1, $2, 'owner')", [organization, owner]);
  await db.query(`INSERT INTO workspaces (id, organization_id, name, relaycast_workspace_id, relaycast_api_key_ciphertext)
    VALUES ($1, $2, 'Fixture workspace', 'relay-workspace', 'fixture-binding')`, [workspace, organization]);
  await db.query(`INSERT INTO relay_spawns
    (id, workspace_id, user_id, authority_hash, relaycast_workspace_id, actor_id, idempotency_hash,
     request_hash, agent_name, cli, node_id, state, worker_id, audit)
    VALUES ($1, $2, $3, 'fixture-authority', 'relay-workspace', 'fixture-actor', 'fixture-idempotency',
      'fixture-request', 'fixture-agent', 'codex', 'fixture-node', 'ready', 'verified-agent', '{}')`, [spawnId, workspace, owner]);

  const store = new PostgresWagStore(db);
  const admit = { issuer: issuerUrl, spawnId, workspaceId: workspace, nodeId: "fixture-node", permissionTier: "message",
    scopes: ["relay:message:send", "relay:agent:read"] };
  assert.equal(await store.admitReadySpawn({ ...admit, nodeId: "other-node" }), null);
  const subject = await store.admitReadySpawn(admit);
  assert(subject);
  assert.equal(await store.admitReadySpawn(admit), subject);
  assert.equal(await store.admitReadySpawn({ ...admit, scopes: ["relay:admin"] }), null);

  const issuer = new WagIssuer(issuerUrl, signer("current"));
  const verifier = new WagVerifier(audience, [{ issuer: issuerUrl, workspaceId: workspace, keys: issuer.jwks().keys }]);
  let live = ["relay:message:send", "relay:agent:read"];
  let available = true;
  const authority = new WagAuthority({
    store, verifier, resources: new Set([resource, siblingResource]),
    allowedScopes: async () => {
      if (!available) throw Error("test authority unavailable");
      return live;
    },
  });
  const workloadOAuth = createWagOAuth({ authorizationServer: audience, authority, issuers: [issuer] });
  const keyring = { active: { id: "fixture-key", key: Buffer.alloc(32, 7) } };
  const secret = "fixture-introspection-secret-long-enough";
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: origin,
    relaycastUrl: resource,
    relaycastPublicUrl: resource,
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
  const server = createServer(createApp({ config, store: new ControlPlaneStore(db, keyring), workloadOAuth }));
  const local = await listen(server);
  t.after(() => close(server));

  const meta = await request(local, "/.well-known/oauth-authorization-server/oauth/workload");
  assert.deepEqual(meta.body, {
    issuer: audience, token_endpoint: audience + "/token",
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
  const exchange = (form: URLSearchParams) => request(local, "/oauth/workload/token", {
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
  assert.match(success.body.access_token, /^relay_wat_/);
  assert.equal(success.body.token_type, "Bearer");
  assert.equal(success.body.refresh_token, undefined);
  assert.match(success.headers.get("cache-control") ?? "", /no-store/);

  const introspect = async (options: Record<string, string> = {}, credentials = secret) => request(local, INTROSPECT_PATH, {
    method: "POST", token: credentials, body: { token: success.body.access_token, aud: resource, ...options },
  });
  assert.equal((await introspect({}, "wrong")).status, 401);
  assert.equal((await introspect({ aud: siblingResource })).body.active, false);
  assert.equal((await introspect({ workspace: randomUUID() })).body.active, false);
  const active = await introspect();
  assert.equal(active.body.principal_type, "relay_workload");
  assert.equal(active.body.iss, issuerUrl);
  assert.equal(active.body.sub, subject);
  assert.equal(active.body.relaycast_agent, "verified-agent");
  assert.equal(active.body.owner_id, owner);
  assert.deepEqual(active.body.scopes, live);
  live = ["relay:agent:read"];
  assert.deepEqual((await introspect()).body.scopes, live);
  await store.revoke(issuerUrl, subject);
  assert.equal((await introspect()).body.active, false);
  assert.equal(await issue(), null);
  assert.equal(await store.admitReadySpawn(admit), null);
});
