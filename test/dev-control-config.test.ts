import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readDevControlConfig } from "../scripts/dev-control-config.js";

function fixture(run: (file: string, config: Record<string, unknown>) => void) {
  const directory = mkdtempSync(join(tmpdir(), "control-dev-config-"));
  const file = join(directory, "private.json");
  const config = {
    relaycastOrigin: "http://127.0.0.1:55810/",
    bootstrapToken: randomBytes(32).toString("hex"),
    encryptionKeyHex: randomBytes(32).toString("hex"),
  };
  writeFileSync(file, JSON.stringify(config), { mode: 0o600 });
  try { run(file, config); } finally { rmSync(directory, { recursive: true, force: true }); }
}

test("private development composition reads generated credentials and canonicalizes the Engine origin", () => {
  fixture((file, expected) => {
    const config = readDevControlConfig(file);
    assert.equal(config.relaycastOrigin, "http://127.0.0.1:55810");
    assert.equal(config.bootstrapToken, expected.bootstrapToken);
    assert.equal(config.encryptionKey.toString("hex"), expected.encryptionKeyHex);
  });
});

test("development composition refuses remote destinations, URL credentials and non-origin URLs", () => {
  fixture((file, config) => {
    for (const relaycastOrigin of ["https://cast.agentrelay.com", "http://example.com", "http://user:password@127.0.0.1:55810", "http://127.0.0.1:55810/path", "http://127.0.0.1:55810/?key=secret", "http://127.0.0.1:55810/#secret"]) {
      writeFileSync(file, JSON.stringify({ ...config, relaycastOrigin }));
      assert.throws(() => readDevControlConfig(file), /explicit loopback HTTP origin/);
    }
  });
});

test("development credentials are not accepted from a symlink", { skip: process.platform === "win32" }, () => {
  fixture((file) => {
    const link = `${file}.link`;
    symlinkSync(file, link);
    assert.throws(() => readDevControlConfig(link), /owned private regular file/);
  });
});

test("development credentials must not be readable by other users", { skip: process.platform === "win32" }, () => {
  fixture((file) => {
    chmodSync(file, 0o644);
    assert.throws(() => readDevControlConfig(file), /owned private regular file/);
  });
});

test("malformed or unsupported configuration never echoes credential values", () => {
  fixture((file, config) => {
    writeFileSync(file, `{"bootstrapToken":"${config.bootstrapToken}",`);
    assert.throws(() => readDevControlConfig(file), (error: Error) => error.message === "DEV_CONTROL_CONFIG_FILE must contain valid JSON");
    writeFileSync(file, JSON.stringify({ ...config, userId: "invented-owner" }));
    assert.throws(() => readDevControlConfig(file), /unsupported field/);
    writeFileSync(file, JSON.stringify({ ...config, bootstrapToken: "short" }));
    assert.throws(() => readDevControlConfig(file), /generated 32-64 byte/);
    writeFileSync(file, JSON.stringify({ ...config, encryptionKeyHex: "short" }));
    assert.throws(() => readDevControlConfig(file), /generated 32 byte/);
  });
});
