import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createMcpOAuthProtocol } from "../src/mcp/oauth/protocol.js";
import { migrate } from "../src/migrations.js";
import { runShepherdEvidence } from "../src/shepherd/evidence.js";
import { PGliteDatabase } from "./support/harness.js";

test("Events history requires explicit consent and is never added to baseline access", () => {
  const events = "/api/v1/mcp/relay-events", sessions = "/api/v1/mcp/shared-sessions";
  const auth = createMcpOAuthProtocol({ publicOrigin: "https://example.test", enabledResources: [events, sessions] });
  assert.deepEqual(auth.grantedScopesFor(events, "relay:mcp relay:history"), ["relay:mcp", "relay:history"]);
  assert.deepEqual(auth.grantedScopesFor(sessions, "relay:mcp relay:history"), ["relay:mcp", "relay:history"]);
  assert.deepEqual(auth.grantedScopesFor(sessions, undefined), ["relay:mcp"]);
  assert.deepEqual(auth.grantedScopesFor(events, undefined), ["relay:events", "relay:mcp"]);
  assert.throws(() => auth.grantedScopesFor(events, "relay:history"), /invalid_scope/);
});

test("assigned task evidence excludes sessions, unreceipted reports, approvals and hidden field search", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const userId = randomUUID(), org = randomUUID(), workspaceId = randomUUID(), taskId = randomUUID();
  const scope = { userId, workspaceId, repoId: "123", agentId: "shepherd" };
  const run = (input = {}, change = {}) => db.transaction(tx => runShepherdEvidence(tx, { ...scope, ...change }, input));
  await db.query("INSERT INTO users(id,email,name) VALUES($1,'u@example.test','User')", [userId]);
  await db.query("INSERT INTO organizations(id,name) VALUES($1,'Org')", [org]);
  await db.query("INSERT INTO workspaces(id,organization_id,name) VALUES($1,$2,'W')", [workspaceId, org]);
  await db.query(`INSERT INTO relay_tasks(id,workspace_id,created_by_user_id,orchestrator_agent_id,title,session_id,session_source)
    VALUES($1,$2,$3,$4,'Job','forbidden-reference','codex')`, [taskId,workspaceId,userId,scope.agentId]);
  await db.query(`INSERT INTO shepherd_tasks(task_id,repo_id,work_key,state,details)
    VALUES($1,$2,'job','done','{}')`, [taskId,scope.repoId]);
  await db.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,receipt_id,details)
    VALUES ($1,'worker','report',now(),'receipt','{"note":"Build ready","approvalRef":"forbidden-approval","status":"done"}'),
           ($1,'worker','report',now(),NULL,'{"note":"forbidden-report"}'),
           ($1,'shepherd','close',now(),NULL,'{"note":"verified","evidence":["passing CI","token=forbidden"]}')`, [taskId]);
  const result = await run({ taskId });
  assert.equal((result.items as unknown[]).length, 2);
  assert.doesNotMatch(JSON.stringify(result), /forbidden|receipt/);
  assert.deepEqual((await run({ query: "forbidden" })).items, []);
  assert.equal(((await run({ query: "PASSING", kind: "close" })).items as unknown[]).length, 1);
  assert.deepEqual((await run({ taskId: randomUUID() })).items, []);
  for (const key of Object.keys(scope)) assert.deepEqual((await run({}, { [key]: randomUUID() })).items, []);
  await assert.rejects(run({ sessionId: "untrusted" }));
  await db.query(`INSERT INTO shepherd_history(task_id,actor_id,action,recorded_at,details)
    SELECT $1,'shepherd','check',now(),'{}' FROM generate_series(1,11)`, [taskId]);
  assert.equal((await run({ kind: "check", query: "missing" })).nextOffset, 10);
  assert.equal(((await run({ kind: "check", offset: 10 })).items as unknown[]).length, 1);
});
