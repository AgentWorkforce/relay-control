import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { INTROSPECTION_TLS_PORT } from "../src/auth/introspection-tls.js";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";

/** The real startup with SELFHOST_SESSION_GATE_ORGANIZATIONS=* (docs/gated-organizations.md, "Rolling back"). Every value is a fake test fixture. */
const url = process.env.TEST_DATABASE_URL;

test("a start that fails before it serves leaves the previous configuration usable, and a rollback works", { skip: !url, timeout: 120_000 }, async (t) => {
  const db = new PostgresDatabase(url!);
  const dir = mkdtempSync(join(tmpdir(), "gate-start-"));
  t.after(async () => { await db.close(); rmSync(dir, { recursive: true, force: true }); });
  await migrate(db);
  const [cert, key] = [join(dir, "tls.crt"), join(dir, "tls.key")];
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=control", "-keyout", key, "-out", cert], { stdio: "ignore" });
  const port = createServer().listen(0, "127.0.0.1");
  await once(port, "listening");
  const free = (port.address() as { port: number }).port;
  await new Promise((resolve) => port.close(resolve));
  const listed = randomUUID();

  /** Starts the server until it serves or exits, then stops it. */
  const start = async (env: Record<string, string>) => {
    const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], { env: {
      PATH: process.env.PATH, HOST: "127.0.0.1", PORT: String(free), DATABASE_URL: url!, SELFHOST_PUBLIC_URL: "https://control.internal.example",
      RELAYCAST_URL: "http://127.0.0.1:1", RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
      SESSION_READ_API_URL: "http://127.0.0.1:1", SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company", SESSION_READ_API_SECRET: "s".repeat(32),
      SESSION_GATE_READ_API_URL: "http://127.0.0.1:2", SESSION_GATE_READ_API_PUBLIC_URL: "https://gate-history.selfhosted.company",
      RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32), SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
      SELFHOST_ENCRYPTION_KEY_ID: "test-key", SELFHOST_ENCRYPTION_KEY: "07".repeat(32), ...env } });
    let output = "";
    const serving = new Promise<boolean>((resolve) => {
      for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => { output += chunk; if (output.includes("[selfhost-api] listening")) resolve(true); });
      child.once("exit", () => resolve(false));
    });
    const served = await serving;
    if (served) { child.kill("SIGTERM"); await once(child, "exit"); }
    return { served, output };
  };
  const every = { SELFHOST_SESSION_GATE_ORGANIZATIONS: "*" }, list = { SELFHOST_SESSION_GATE_ORGANIZATIONS: listed };
  const ended = { SELFHOST_SESSION_GATE_EVERY_ENDED: "true" };
  const serves = async (env: Record<string, string>) => { const run = await start(env); assert.equal(run.served, true, run.output); return run.output; };

  assert.doesNotMatch(await serves(list), /EVERY_ENDED/);
  // The internal listener's port is taken, so this start gets past the checks and fails before it serves.
  const taken = createServer().listen(INTROSPECTION_TLS_PORT, "127.0.0.1");
  await once(taken, "listening");
  const failed = await start({ ...every, RELAYCONTROL_INTROSPECTION_TLS_CERT_FILE: cert, RELAYCONTROL_INTROSPECTION_TLS_KEY_FILE: key });
  await new Promise((resolve) => taken.close(resolve));
  assert.equal(failed.served, false);
  assert.match(failed.output, /startup failed.*EADDRINUSE/s);
  await serves(list);
  // The list variable went missing, and nothing else is set.
  const missing = await start({});
  assert.equal(missing.served, false);
  assert.match(missing.output, /session_gate.*is empty, but 1 organization/s);

  await serves(every);
  const refused = await start(list);
  assert.equal(refused.served, false);
  assert.match(refused.output, /session_gate.*direct reader/s);
  const closed = await serves({ ...list, ...ended });
  // The list left organizations without history. Without the setting they would be on the direct reader.
  const opened = await start(list);
  assert.equal(opened.served, false);
  assert.match(opened.output, /session_gate.*direct reader/s);
  assert.match(closed, /EVERY_ENDED=true with a list.*no session history/s);
  // Nor does a list that went missing open it, with the setting still on.
  for (const lost of [ended, { ...ended, SELFHOST_SESSION_GATE_ORGANIZATIONS: "" }]) {
    const blank = await start(lost);
    assert.equal(blank.served, false);
    assert.match(blank.output, /session_gate.*direct reader/s);
  }
  assert.doesNotMatch(await serves(every), /EVERY_ENDED/);
  // Ending the gate for everyone is the operator's own step, and its own value.
  assert.match(await serves({ SELFHOST_SESSION_GATE_EVERY_ENDED: "everyone-direct" }), /EVERY_ENDED=everyone-direct.*restart once more with it and then remove it/s);
  assert.doesNotMatch(await serves(list), /EVERY_ENDED/);
});
