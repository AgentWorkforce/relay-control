import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { connect as tcpConnect, createServer } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { createIntrospectionTlsServer, INTROSPECTION_TLS_PORT } from "../src/auth/introspection-tls.js";

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "control-introspection-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const cert = join(dir, "cert.pem"), key = join(dir, "key.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
    "-keyout", key, "-out", cert], { stdio: "ignore" });
  return { RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE: cert, RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE: key };
}

test("TLS is off by default and refuses partial, unreadable, malformed or mismatched credentials", t => {
  const create = (env: NodeJS.ProcessEnv) => createIntrospectionTlsServer(() => assert.fail(), env);
  assert.equal(INTROSPECTION_TLS_PORT, 8443);
  assert.equal(create({}), undefined);
  const pair = fixture(t);
  for (const name of Object.keys(pair)) {
    assert.throws(() => create({ ...pair, [name]: undefined }), /Set both/);
    assert.throws(() => create({ ...pair, [name]: " " }), /Set both/);
    assert.throws(() => create({ ...pair, [name]: "/nonexistent/control.pem" }), /Could not load/);
  }
  for (const key of [pair.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE, fixture(t).RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE]) {
    assert.throws(() => create({ ...pair, RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE: key }), {
      message: "Could not load a valid Control introspection TLS certificate and private key",
    });
  }
});

test("TLS forwards only exact introspection, membership and session-created POSTs, with original auth and body", async t => {
  const pair = fixture(t);
  const paths = ["/internal/v1/auth/introspect", "/internal/v1/auth/shepherd-history-introspect",
    "/internal/v1/auth/membership", "/internal/v1/events/session-created"];
  const seen: unknown[] = [];
  const listener = createIntrospectionTlsServer((req, res) => {
    let data = "";
    req.setEncoding("utf8");
    req.on("data", chunk => { data += chunk; });
    req.on("end", () => {
      seen.push([req.url, req.headers.authorization, data]);
      res.writeHead(401).end();
    });
  }, pair)!;
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  t.after(() => { if (listener.listening) listener.close(); });
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  const ca = readFileSync(pair.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE);
  const send = (path: string, method = "POST", version: "TLSv1.1" | "TLSv1.2" = "TLSv1.2") =>
    new Promise<number | undefined>((resolve, reject) => {
      const req = request({
        host: "127.0.0.1", port: address.port, servername: "localhost", ca, agent: false,
        method, path, minVersion: version, maxVersion: version, headers: { authorization: "Bearer test" },
      }, res => {
        res.resume();
        res.once("end", () => resolve(res.statusCode));
      });
      req.once("error", reject);
      req.end('{"token":"test"}');
    });
  for (const path of paths) {
    assert.equal(await send(path), 401);
    for (const invalid of [path + "/", path + "?x=1", "/cloud" + path, "/x/.." + path, "https://localhost" + path]) {
      assert.equal(await send(invalid), 404);
    }
    assert.equal(await send(path, "GET"), 404);
  }
  for (const path of ["/healthz", "/readyz", "/admin", "/mcp", "/internal/v1/auth/%69ntrospect"]) {
    assert.equal(await send(path), 404);
  }
  await assert.rejects(send(paths[0]!, "POST", "TLSv1.1"));
  assert.deepEqual(seen, paths.map(path => [path, "Bearer test", '{"token":"test"}']));
  await new Promise<void>(resolve => listener.close(() => resolve()));
  assert.equal(listener.listening, false);
});

test("Control rejects a TLS bind conflict and drains a slow request and handshake on SIGTERM", { timeout: 120_000 }, async t => {
  const pair = fixture(t);
  const host = "127.0.0.1";
  const reserve = createServer().listen(0, host);
  await once(reserve, "listening");
  const address = reserve.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>(resolve => reserve.close(() => resolve()));
  const introspectSecret = randomBytes(32).toString("hex");
  function boot(port: number) {
    const child = spawn(process.execPath, ["--import", "tsx", "test/support/tls-server.ts"], {
      env: {
        ...pair, PATH: process.env.PATH, HOST: host, PORT: String(port),
        DATABASE_URL: "postgres://test@127.0.0.1:1/control",
        SELFHOST_PUBLIC_URL: "https://control.internal.example",
        RELAYCAST_URL: "http://127.0.0.1:1", RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
        SESSION_READ_API_URL: "http://127.0.0.1:1", SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company",
        SESSION_READ_API_SECRET: randomBytes(32).toString("hex"),
        RELAYCONTROL_INTROSPECT_SECRET: introspectSecret,
        SELFHOST_BOOTSTRAP_TOKEN: randomBytes(32).toString("hex"),
        SELFHOST_ENCRYPTION_KEY_ID: "test-key", SELFHOST_ENCRYPTION_KEY: randomBytes(32).toString("hex"),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill("SIGKILL"); });
    let output = "";
    const stopping = new Promise<void>(resolve => child.stdout.on("data", chunk => {
      if (chunk.toString().includes("[selfhost-api] shutting down")) resolve();
    }));
    child.stderr.on("data", chunk => { output += chunk; });
    const exited = once(child, "exit").then(([code]) => code);
    const listening = new Promise<boolean>(resolve => {
      child.stdout.on("data", chunk => {
        output += chunk;
        if (output.includes("[selfhost-api] listening")) resolve(true);
      });
      void exited.then(() => resolve(false));
    });
    return { child, exited, listening, stopping, output: () => output };
  }

  const primary = boot(address.port);
  assert.ok(await primary.listening, "expected Control to start");
  const conflict = boot(address.port);
  assert.equal(await conflict.exited, 1);
  assert.match(conflict.output(), /EADDRINUSE.*8443/);
  assert.equal(await conflict.listening, false);

  const target = { host, port: INTROSPECTION_TLS_PORT };
  const slow = tlsConnect({ ...target, servername: "localhost", ca: readFileSync(pair.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE) });
  const handshake = tcpConnect(target);
  t.after(() => { slow.destroy(); handshake.destroy(); });
  await Promise.all([once(slow, "secureConnect"), once(handshake, "connect")]);
  slow.write("POST /internal/v1/auth/introspect HTTP/1.1\r\nHost: localhost\r\nContent-Length: 512\r\n" +
    "Authorization: Bearer " + introspectSecret + "\r\nExpect: 100-continue\r\n\r\n");
  const [ack] = await once(slow, "data");
  assert.match(ack.toString(), /^HTTP\/1.1 100 Continue/);
  slow.write("{");
  handshake.write(Buffer.from([0x16, 0x03]));
  const started = Date.now();
  primary.child.kill("SIGTERM");
  await primary.stopping;
  // Check a fresh connection during the grace period, before process exit.
  const http = tcpConnect({ host, port: address.port });
  t.after(() => { http.destroy(); });
  await assert.rejects(once(http, "connect"), { code: "ECONNREFUSED" });
  assert.equal(primary.child.exitCode, null);
  assert.equal(await primary.exited, 0);
  assert.ok(Date.now() - started < 9_000, "TLS drain must leave time for database cleanup");
});

test("TLS drain preserves an admitted one-time redemption past the incomplete-request cutoff", { timeout: 15_000 }, async t => {
  const pair = fixture(t);
  let committed!: () => void;
  const redeemed = new Promise<void>(resolve => { committed = resolve; });
  const listener = createIntrospectionTlsServer((req, res) => {
    req.resume();
    req.on("end", () => {
      committed();
      // Simulate a committed enrollment whose active verdict is still in flight.
      setTimeout(() => res.end('{"active":true}'), 2_500);
    });
  }, pair)!;
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  t.after(() => { if (listener.listening) listener.close(); });
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  const target = { host: "127.0.0.1", port: address.port, servername: "localhost",
    ca: readFileSync(pair.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE) };
  const result = new Promise<string>((resolve, reject) => {
    const req = request({ ...target, method: "POST", path: "/internal/v1/auth/introspect" }, res => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", chunk => { body += chunk; });
      res.on("end", () => resolve(body));
    });
    req.on("error", reject);
    req.end('{"token":"synthetic-launch"}');
  });
  await redeemed;
  const [body] = await Promise.all([result, listener.drain()]);
  assert.equal(body, '{"active":true}');
  assert.equal(listener.listening, false);
});

test("mutual TLS requires a trusted named client and binds the verified caller to its request", async t => {
  const { introspectionPeer } = await import("../src/auth/introspection-peer.js");
  const { writeFileSync } = await import("node:fs");
  const server = fixture(t);
  const dir = mkdtempSync(join(tmpdir(), "control-peer-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const run = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
  const newKey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
  run("req", "-x509", ...newKey, "-days", "1", "-subj", "/CN=client-issuer",
    "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.crt");
  writeFileSync(join(dir, "usage"), "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n");
  function client(name: string) {
    run("req", "-new", ...newKey, "-subj", "/CN=" + name, "-keyout", "key", "-out", "csr");
    run("x509", "-req", "-in", "csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
      "-extfile", "usage", "-days", "1", "-out", "client");
    return { cert: readFileSync(join(dir, "client")), key: readFileSync(join(dir, "key")) };
  }
  const env = { ...server, RELAYCONTROL_INTROSPECTION_CLIENT_CA_FILE: join(dir, "ca.crt") };
  assert.throws(() => createIntrospectionTlsServer(() => {}, { ...env, RELAYCONTROL_INTROSPECTION_CLIENT_CA_FILE: "" }));
  const seen: unknown[] = [];
  const listener = createIntrospectionTlsServer((req, res) => {
    seen.push(introspectionPeer(req));
    res.end();
  }, env)!;
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  t.after(() => listener.drain());
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  const send = (pair?: ReturnType<typeof client>) => new Promise<number | undefined>((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: address.port, servername: "localhost", agent: false,
      ca: readFileSync(server.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE), ...pair, method: "POST",
      path: "/internal/v1/auth/introspect", headers: { "x-forwarded-client-cert": "CN=relaygate" } },
    res => { res.resume(); resolve(res.statusCode); });
    req.once("error", reject);
    req.end();
  });
  await assert.rejects(send());
  const rogue = fixture(t);
  await assert.rejects(send({ cert: readFileSync(rogue.RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE),
    key: readFileSync(rogue.RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE) }));
  assert.equal(await send(client("other")), 403);
  assert.equal(await send(client("ingest-edge")), 200);
  assert.equal(await send(client("relaygate")), 200);
  assert.deepEqual(seen, ["ingest", "gate"]);
});
