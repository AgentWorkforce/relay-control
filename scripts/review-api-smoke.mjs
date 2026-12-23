// Copied into a trusted, disposable snapshot by review-native.py.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer, request } from "node:http";
import pg from "pg";
import { createApp } from "./src/app.ts";
import { PostgresDatabase } from "./src/database.ts";
import { migrate } from "./src/migrations.ts";
import { ControlPlaneStore } from "./src/store.ts";

const socketDir = process.argv[2];
assert.match(socketDir, /^\/tmp\/control-[a-zA-Z0-9_-]+$/);
const socketPath = socketDir + "/api.sock";
const database = new PostgresDatabase(new pg.Pool({
  host: socketDir, user: "postgres", database: "postgres", max: 3, connectionTimeoutMillis: 5000,
}));
const keyring = { active: { id: "test", key: randomBytes(32) } };
const origin = "https://api.invalid";
const bootstrap = randomBytes(32).toString("hex");
const config = {
  publicBaseUrl: origin, dashboardUrl: origin + "/", bootstrapToken: bootstrap,
  databaseUrl: "unused", encryptionKeyring: keyring, internalServiceToken: null,
  oauthRedirectUrl: origin + "/callback", host: "127.0.0.1", port: 0,
  relaycastUrl: "http://relay.invalid", relaycastPublicUrl: "https://relay.invalid",
  relayhistoryUrl: "http://history.invalid", relayhistoryPublicUrl: "https://history.invalid",
  sessionReadApi: { url: "http://history.invalid", publicUrl: "https://history.invalid",
    secret: randomBytes(32).toString("hex") },
};
const server = createServer();
async function api(path, expected, body, token) {
  const headers = { host: "api.invalid", "content-type": "application/json" };
  if (token) headers.authorization = "Bearer " + token;
  const req = request({ socketPath, path, method: body ? "POST" : "GET", headers, agent: false });
  const response = once(req, "response");
  req.end(JSON.stringify(body));
  const [res] = await response;
  let data = "";
  for await (const chunk of res) data += chunk;
  assert.equal(res.statusCode, expected, path);
  return JSON.parse(data);
}

try {
  const local = await database.query(`SELECT inet_server_addr() IS NULL
    AND current_setting('listen_addresses') = ''
    AND current_setting('data_directory') = $1 AS isolated`, [socketDir + "/pg"]);
  assert.equal(local.rows[0].isolated, true);
  await migrate(database);
  const store = new ControlPlaneStore(database, keyring, 0);
  server.on("request", createApp({ config, store }));
  server.listen(socketPath);
  await once(server, "listening");
  assert.equal((await api("/healthz", 200)).status, "ok");
  assert.equal((await api("/readyz", 200)).status, "ready");
  const org = await api("/api/v1/organizations", 201,
    { name: "Smoke", ownerName: "Fixture", ownerEmail: "owner@example.test" }, bootstrap);
  const workspace = await api("/api/v1/organizations/" + org.id + "/workspaces", 201,
    { name: "Test", relaycastApiKey: "rk_fixture" }, bootstrap);
  const device = "/api/v1/auth/device/";
  const start = await api(device + "start", 201, { client_name: "Smoke" });
  const poll = { device_code: start.device_code };
  assert.equal((await api(device + "token", 400, poll)).error, "authorization_pending");
  const approved = await api(device + "approve", 200, {
    action: "approve", user_code: start.user_code, user_id: org.owner.id, workspace_id: workspace.id,
  }, bootstrap);
  assert.equal(approved.status, "approved");
  assert.match((await api(device + "token", 200, poll)).access_token, /^sh_at_/);
  assert.equal((await api(device + "token", 400, poll)).error, "invalid_grant");
  const result = await database.query("SELECT count(*)::int AS total FROM control_schema_migrations");
  console.log(JSON.stringify({ migrations: result.rows[0].total, health: true, readiness: true,
    organization: true, workspace: true, pending: true, approved: true, issued: true, replayRefused: true }));
} finally {
  if (server.listening) await new Promise(resolve => server.close(resolve));
  await database.close();
}
