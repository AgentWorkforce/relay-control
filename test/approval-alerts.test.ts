import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { PostgresDatabase, type Database } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { openApprovalRequest } from "../src/delegation/approval-requests.js";
import { openQuestion } from "../src/human-inbox/questions.js";
import { registerInboxAlertWake } from "../src/human-inbox/alert-wake.js";
import { PGliteDatabase } from "./support/harness.js";

for (const backend of ["pglite", "postgres"] as const) test(`${backend}: approvals alert at every severity only after new creation commits`, {
  skip: backend === "postgres" && !process.env.TEST_DATABASE_URL ? "TEST_DATABASE_URL is not set" : false,
}, async t => {
  const db: Database = backend === "postgres" ? new PostgresDatabase(process.env.TEST_DATABASE_URL!) : new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const owner = { workspaceId: randomUUID(), ownerUserId: randomUUID() }, org = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Owner')", [owner.ownerUserId, `${owner.ownerUserId}@example.test`]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Alerts')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [org,owner.ownerUserId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name) VALUES ($1,$2,'Alerts')", [owner.workspaceId,org]);
  await db.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)", [owner.workspaceId]);
  const transaction = db.transaction.bind(db);
  let committed = false;
  const wakes: boolean[] = [];
  db.transaction = async run => { const value = await transaction(run); committed = true; return value; };
  t.after(registerInboxAlertWake(() => { wakes.push(committed); }));
  const destinations = async (id: string) => (await db.query("SELECT id,destination FROM human_inbox_outbox WHERE request_id=$1 ORDER BY destination", [id])).rows;
  const requester = { agentId: "requester", name: "Requester" };
  for (const severity of [undefined,"normal","urgent","blocking"] as const) {
    const input = { ...owner, authMethod: "mcp", origin: "https://inbox.example.test", requester,
      request: { actions: [{ class: "merge" as const, target: "acme/web#7" }], severity, idempotency_key: `approval-${severity}` } };
    committed = false;
    const before = wakes.length, created = await openApprovalRequest(db,input);
    assert.deepEqual(wakes.slice(before),[true]);
    const rows = await destinations(created.request_id);
    assert.deepEqual(rows.map(row => row.destination),["desktop","mobile"]);
    committed = false;
    assert.equal((await openApprovalRequest(db,input)).request_id,created.request_id);
    assert.deepEqual(await destinations(created.request_id),rows);
    assert.equal(wakes.length,before+1,"replay does not wake or enqueue again");
    committed = false;
    await assert.rejects(openApprovalRequest(db,{...input,request:{...input.request,note:"Changed"}}),{code:"idempotency_conflict"});
    assert.equal(wakes.length,before+1,"failed transaction does not wake");
  }
  for (const severity of ["normal","urgent","blocking"] as const) {
    committed = false;
    const before = wakes.length;
    const question = await openQuestion(db,owner,requester,{question:"Which branch?",severity,idempotency_key:`question-${severity}`,inbox_version:1});
    assert.deepEqual((await destinations(question.request_id)).map(row => row.destination),severity === "normal" ? [] : ["desktop","mobile"]);
    assert.deepEqual(wakes.slice(before),severity === "normal" ? [] : [true]);
  }
});
