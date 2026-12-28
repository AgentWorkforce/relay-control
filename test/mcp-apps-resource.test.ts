import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { SHARED_SESSIONS_HTML } from "../src/mcp/generated/shared-sessions-resource.js";

const root = fileURLToPath(new URL("../", import.meta.url));

test("the pinned Cloud MCP App sources and artifact retain their checksums", async () => {
  const manifest = JSON.parse(await readFile(new URL("../mcp-apps/cloud-source.json", import.meta.url), "utf8"));
  assert.match(manifest.source_sha, /^[0-9a-f]{40}$/);
  for (const [path, hash] of Object.entries(manifest.vendored_sha256)) {
    assert.equal(createHash("sha256").update(await readFile(new URL("../" + path, import.meta.url))).digest("hex"), hash, path);
  }
  assert.equal(createHash("sha256").update(SHARED_SESSIONS_HTML).digest("hex"), manifest.html_sha256);
  assert.ok(Buffer.byteLength(SHARED_SESSIONS_HTML) < 64 * 1024);
  const uiContracts = await readFile(new URL("../mcp-apps/src/contracts.ts", import.meta.url), "utf8");
  const serverContracts = await readFile(new URL("../src/mcp/session-lineage-contracts.ts", import.meta.url), "utf8");
  assert.equal(serverContracts.slice(serverContracts.indexOf("\n") + 1), uiContracts.split("export interface SessionEvent")[0]);
  const traversal = (await readFile(new URL("../src/mcp/session-lineage.ts", import.meta.url), "utf8"))
    .replace('"./session-lineage-contracts.js"', '"@cloud/chatgpt-app/contracts"');
  assert.equal(createHash("sha256").update(traversal).digest("hex"), manifest.upstream_sha256["src/mcp/session-lineage.ts"]);
});

test("the MCP App regenerates without drift and its pure contracts pass", { timeout: 300_000 }, async () => {
  const run = promisify(execFile);
  await run(process.execPath, ["mcp-apps/scripts/build.mjs", "--check"], { cwd: root, timeout: 180_000 });
  await run(process.execPath, ["--import", "tsx", "--test", "mcp-apps/tests/context.test.ts", "mcp-apps/tests/history.test.ts", "mcp-apps/tests/packaging.test.ts"], { cwd: root, timeout: 120_000 });
});
