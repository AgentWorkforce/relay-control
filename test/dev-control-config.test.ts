import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { prepareDevDataDirectory, readDevControlConfig } from "../scripts/dev-control-config.js";

const posixTest = (name: string, run: () => void) => test(name, { skip: process.platform === "win32" }, run);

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

posixTest("private development composition reads generated credentials and canonicalizes the Engine origin", () => {
  fixture((file, expected) => {
    const config = readDevControlConfig(file);
    assert.equal(config.relaycastOrigin, "http://127.0.0.1:55810");
    assert.equal(config.bootstrapToken, expected.bootstrapToken);
    assert.equal(config.encryptionKey.toString("hex"), expected.encryptionKeyHex);
  });
});

posixTest("development composition refuses remote destinations, URL credentials and non-origin URLs", () => {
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

posixTest("malformed or unsupported configuration never echoes credential values", () => {
  fixture((file, config) => {
    const rejectsSafely = (expected: RegExp, values = config) => {
      assert.throws(() => readDevControlConfig(file), (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, expected);
        assert.doesNotMatch(error.message, new RegExp(String(values.bootstrapToken)));
        assert.doesNotMatch(error.message, new RegExp(String(values.encryptionKeyHex)));
        return true;
      });
    };
    writeFileSync(file, `{"bootstrapToken":"${config.bootstrapToken}",`);
    rejectsSafely(/^DEV_CONTROL_CONFIG_FILE must contain valid JSON$/);
    writeFileSync(file, JSON.stringify({ ...config, userId: "invented-owner" }));
    rejectsSafely(/unsupported field/);
    for (const values of [
      { ...config, bootstrapToken: "short" },
      { ...config, bootstrapToken: randomBytes(32).toString("hex") + "a" },
      { ...config, bootstrapToken: "00".repeat(32) },
    ]) {
      writeFileSync(file, JSON.stringify(values));
      rejectsSafely(/generated 32-64 byte/, values);
    }
    for (const values of [
      { ...config, encryptionKeyHex: "short" },
      { ...config, encryptionKeyHex: "11".repeat(32) },
    ]) {
      writeFileSync(file, JSON.stringify(values));
      rejectsSafely(/generated 32 byte/, values);
    }
  });
});

posixTest("a nonempty unmarked fixture database cannot enter real-Engine mode", () => {
  fixture((file) => {
    const directory = `${file}.db`;
    mkdirSync(directory, { mode: 0o700 });
    writeFileSync(join(directory, "fixture-data"), "fixture");
    assert.throws(() => prepareDevDataDirectory(directory, readDevControlConfig(file)), /existing unmarked database/);
  });
});

posixTest("marked HTTP-created tenants survive restart with the same configuration only", () => {
  fixture((file) => {
    const directory = `${file}.db`;
    const config = readDevControlConfig(file);
    prepareDevDataDirectory(directory, config);
    writeFileSync(join(directory, "actual-tenant-data"), "retained");
    assert.doesNotThrow(() => prepareDevDataDirectory(directory, config));
    assert.doesNotThrow(() => prepareDevDataDirectory(`${directory}/`, config));
    assert.doesNotThrow(() => prepareDevDataDirectory(`${directory}/../${directory.split("/").at(-1)}`, config));
    assert.throws(() => prepareDevDataDirectory(directory, { ...config, relaycastOrigin: "http://127.0.0.1:55812" }), /different configuration/);
    assert.throws(() => prepareDevDataDirectory(directory, null), /requires its explicit real-Engine configuration/);
    assert.throws(() => prepareDevDataDirectory(`${directory}/`, null), /requires its explicit real-Engine configuration/);
  });
});

test("real-Engine mode refuses Windows without private-file and reparse-point protections", { skip: process.platform !== "win32" }, () => {
  assert.throws(() => readDevControlConfig("unused"), /Windows is unsupported/);
});
