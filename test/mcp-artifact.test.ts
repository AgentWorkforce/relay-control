import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ARTIFACT_APP_MAX_BYTES, ARTIFACT_UI_URI, registerArtifactApp } from "../src/mcp/artifact-app.js";
import { ARTIFACT_EDITOR_HTML } from "../src/mcp/artifact-app-html.js";
import { ARTIFACT_MAX_CONTENT_CHARS, ARTIFACT_MAX_CONTENT_JSON_BYTES, artifactSourceBytes } from "../src/mcp/artifact-limits.js";

test("Artifact UI retains its pinned Cloud source and packaged byte budget", async () => {
  const manifest = JSON.parse(await readFile(new URL("../mcp-apps/artifact-source.json", import.meta.url), "utf8"));
  assert.equal(manifest.source_sha, "48fc9e5f0f150f413afa6b25c4edf9be304c3e01");
  for (const name of ["artifact-app-html.ts", "artifact-limits.ts"]) {
    assert.equal(manifest.vendored_sha256["src/mcp/" + name], manifest.source_sha256["packages/web/lib/mcp-events/" + name]);
  }
  for (const [path, expected] of Object.entries(manifest.vendored_sha256)) {
    assert.equal(createHash("sha256").update(await readFile(new URL("../" + path, import.meta.url))).digest("hex"), expected, path);
  }
  assert.equal(createHash("sha256").update(ARTIFACT_EDITOR_HTML).digest("hex"), manifest.html_sha256);
  assert.ok(Buffer.byteLength(ARTIFACT_EDITOR_HTML) < ARTIFACT_APP_MAX_BYTES);
  assert.equal(ARTIFACT_APP_MAX_BYTES, 64 * 1024);
  assert.doesNotMatch(ARTIFACT_EDITOR_HTML, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|<script\s+src=/);
});

test("Artifact registrar exposes the portable MCP App metadata and exact source fallback", async t => {
  const server = new McpServer({ name: "artifact-test", version: "1" });
  registerArtifactApp(server);
  const client = new Client({ name: "artifact-test", version: "1" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  t.after(async () => { await client.close(); await server.close(); });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const tool = (await client.listTools()).tools[0]!;
  assert.equal(tool.name, "open_artifact");
  assert.equal(tool.title, "Review artifact");
  assert.deepEqual(tool.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
  assert.equal((tool._meta?.ui as { resourceUri: string }).resourceUri, ARTIFACT_UI_URI);
  assert.equal(tool._meta?.["openai/outputTemplate"], ARTIFACT_UI_URI);
  assert.deepEqual(tool.inputSchema.required, ["title", "content"]);
  const listed = (await client.listResources()).resources[0]!;
  assert.equal(listed.uri, ARTIFACT_UI_URI);
  assert.equal(listed.mimeType, "text/html;profile=mcp-app");
  const resource = (await client.readResource({ uri: ARTIFACT_UI_URI })).contents[0]!;
  assert.equal(resource.mimeType, listed.mimeType);
  assert.ok("text" in resource);
  assert.equal(resource.text, ARTIFACT_EDITOR_HTML);
  assert.deepEqual(resource._meta?.["openai/ui"], { preferredDisplayMode: "inline", availableDisplayModes: ["inline", "fullscreen"] });
  assert.deepEqual(resource._meta?.ui, { prefersBorder: true, csp: { connectDomains: [], resourceDomains: [] } });
  assert.equal(resource._meta?.["openai/widgetDomain"], undefined, "self-host uses the host sandbox, not Cloud's verified origin");
  const content = '# Original\r\n<script>never execute</script>\n"\\\u0000界';
  const result = await client.callTool({ name: "open_artifact", arguments: { title: "<img onerror=x>", content } });
  assert.notEqual(result.isError, true);
  assert.deepEqual((result.structuredContent as Record<string, unknown>)?.artifact, { title: "<img onerror=x>", content, artifact_id: "artifact", format: "markdown" });
  const fallback = result.content as Array<{ type: string; text: string }>;
  assert.deepEqual(JSON.parse(fallback[0]!.text), result.structuredContent);
  for (const args of [
    { title: "", content: "x" }, { title: "x".repeat(161), content: "x" },
    { title: "x", content: "x", artifact_id: "../".repeat(43) },
    { title: "x", content: "x", format: "html" },
    ...["界".repeat(17000), '"'.repeat(24576), "\u0000".repeat(8192), "x".repeat(ARTIFACT_MAX_CONTENT_CHARS + 1)].map(value => ({ title: "x", content: value })),
  ]) assert.equal((await client.callTool({ name: "open_artifact", arguments: args })).isError, true);
  const maximum = "x".repeat(ARTIFACT_MAX_CONTENT_CHARS);
  assert.equal(artifactSourceBytes(maximum), ARTIFACT_MAX_CONTENT_JSON_BYTES);
  const maxResult = await client.callTool({ name: "open_artifact", arguments: { title: "max", content: maximum, artifact_id: "../label", format: "text" } });
  assert.deepEqual((maxResult.structuredContent as Record<string, unknown>)?.artifact, { title: "max", content: maximum, artifact_id: "../label", format: "text" });
});
