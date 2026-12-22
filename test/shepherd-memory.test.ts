import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import { runMemory } from "../src/shepherd/memory.js";
import { PGliteDatabase } from "./support/harness.js";

const input = {
  action: "remember", key: "ci", category: "convention", summary: "Deployments require reviews",
  tags: ["release", "ci", "ci"], sourceRef: "https://github.com/AgentWorkforce/relay-control/pull/567",
};
const now = new Date("2026-12-01T00:00:00.000Z");

async function fixture(t: test.TestContext) {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const userId = randomUUID(), organization = randomUUID(), workspaceId = randomUUID();
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'u@example.test','User')", [userId]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')", [organization]);
  await db.query("INSERT INTO workspaces (id,organization_id,name) VALUES ($1,$2,'W')", [workspaceId, organization]);
  const scope = { workspaceId, userId, repoId: "123", agentId: "987" };
  const run = (args: unknown, changes = {}) => db.transaction(tx => runMemory(tx, { ...scope, ...changes }, args, now));
  return { db, run };
}

test("repo memory follows authorized thread rotation and requires matching scope and revision on changes", async t => {
  const { run } = await fixture(t);
  const { remembered } = await run(input);
  const { revision } = remembered as { revision: string };
  assert.ok(revision);
  const replacement = { ...input, revision, summary: "Updated", provenance: "agent_report" };
  const forget = { action: "forget", key: input.key, revision };
  for (const changes of [{ workspaceId: randomUUID() }, { userId: randomUUID() }, { repoId: "321" }]) {
    assert.deepEqual((await run({ action: "recall" }, changes)).memories, []);
    assert.equal((await run(replacement, changes)).error, "memory_conflict");
    assert.equal((await run(forget, changes)).error, "memory_conflict");
  }
  assert.equal((await run(input)).error, "memory_conflict");
  const rotated = { agentId: "876" };
  assert.deepEqual((await run({ action: "recall", key: "ci" }, rotated)).memories, [{
    key: "ci", category: "convention", summary: input.summary, revision, tags: ["release", "ci"],
    sourceRef: input.sourceRef, recordedAt: now, recordedBy: "987", provenance: "external", truncated: false,
  }]);
  const next = (await run(replacement, rotated)).remembered as { revision: string; recordedBy: string };
  assert.notEqual(next.revision, revision);
  assert.equal(next.recordedBy, rotated.agentId);
  assert.equal((await run(replacement)).error, "memory_conflict");
  assert.equal((await run(forget)).error, "memory_conflict");
  assert.equal((await run({ ...forget, revision: next.revision })).forgotten, "ci");
  assert.deepEqual((await run({ action: "brief" })).memories, []);
  await run(input);
  assert.equal((await run(forget)).error, "memory_conflict");
});

test("bounded recovery briefings, exact key, local stemming, tags and literal searches", async t => {
  const { run } = await fixture(t);
  await run(input);
  await run({ ...input, key: "build", summary: "🧭".repeat(300), category: "decision", tags: ["build"] });
  const brief = await run({ action: "brief", limit: 1 });
  assert.equal(brief.more, true);
  const [first] = brief.memories as { summary: string; truncated: boolean }[];
  assert.equal(first?.truncated, true);
  assert.equal(first.summary, "🧭".repeat(240));
  for (const selector of [{ query: "deployment review" }, { tags: ["release", "ci"] }, { category: "convention" }]) {
    const results = await run({ action: "recall", ...selector });
    assert.deepEqual((results.memories as { key: string }[]).map(r => r.key), ["ci"]);
    assert.equal(results.more, false);
  }
  await run({ ...input, key: "recovery", summary: "Reverting a staging release" });
  const related = await run({ action: "recall", query: "rollback" });
  assert.deepEqual((related.memories as { key: string }[]).map(r => r.key), ["recovery"]);
  assert.deepEqual((await run({ action: "recall", query: "rollback prod" })).memories, []);
  assert.deepEqual((await run({ action: "recall", query: "%" })).memories, []);
  assert.deepEqual((await run({ action: "recall", key: "ci", tags: ["build"] })).memories, []);
});

test("memory rejects credentials and caller-asserted authority, including supersession and forget", async t => {
  const { db, run } = await fixture(t);
  for (const fields of [
    { summary: "Bearer " + "x".repeat(32) }, { sourceRef: "https://example.test/file?token=bad" },
    { key: "mcp_at_" + "x".repeat(32) }, { tags: ["ghp_" + "x".repeat(32)] }, { summary: "API_KEY=example" },
    { summary: "\ud800" }, { sourceRef: "ref\0" }, { provenance: "verified_repository" },
    { provenance: "owner_instruction" }, { workspaceId: randomUUID() }, { repoId: "456" },
  ]) assert.ok((await run({ ...input, ...fields })).error);
  assert.deepEqual((await run({ action: "recall" })).memories, []);
  const { revision } = (await run(input)).remembered as { revision: string };
  for (const kind of ["owner_instruction", "verified_repository"]) {
    await db.query("UPDATE shepherd_memories SET provenance=$1", [kind]);
    assert.equal((await run({ ...input, revision })).error, "memory_conflict");
    assert.equal((await run({ action: "forget", key: "ci", revision })).error, "memory_conflict");
  }
});
