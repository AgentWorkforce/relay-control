import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parseDocument } from "yaml";

test("the full OpenAPI document parses without syntax or duplicate-key errors", () => {
  const source = readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8");
  const document = parseDocument(source, { uniqueKeys: true });
  assert.deepEqual(document.errors.map(error => error.message), []);
  const value = document.toJS() as Record<string, unknown>;
  assert.equal(value.openapi, "3.1.0");
  assert.ok(value.paths && typeof value.paths === "object");
  assert.ok(value.components && typeof value.components === "object");
});
