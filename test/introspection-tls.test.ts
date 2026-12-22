import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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

test("TLS forwards only exact introspection and membership POSTs, with original auth and body", async t => {
  const pair = fixture(t);
  const paths = ["/internal/v1/auth/introspect", "/internal/v1/auth/shepherd-history-introspect",
    "/internal/v1/auth/membership"];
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
