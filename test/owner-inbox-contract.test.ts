import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { runOwnerInboxContract } from "../contracts/owner-inbox/v1/suite.mjs";
import { migrate } from "../src/migrations.js";
import { openApprovalRequest } from "../src/delegation/approval-requests.js";
import { answerQuestion, InboxKeyConflict, openQuestion, readQuestion } from "../src/human-inbox/questions.js";
import { ownerInbox } from "../src/human-inbox/requests.js";
import { flushInboxAlerts } from "../src/human-inbox/notifications.js";
import { inboxActionDigest, type InboxActor } from "../src/human-inbox/engine.js";
import { PGliteDatabase } from "./support/harness.js";

test("owner-inbox v1 shared contract, Control adapter and production stores", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const owner = { workspaceId: randomUUID(), ownerUserId: randomUUID() }, org = randomUUID(), other = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'other@example.test','Other')", [owner.ownerUserId, other]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Contract')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner'),($1,$3,'member')", [org,owner.ownerUserId,other]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Contract','contract','unused')", [owner.workspaceId,org]);
  await db.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)", [owner.workspaceId]);
  let time = Date.now(); const origin = "https://inbox.example.test";
  const service = ownerInbox(db,origin,() => new Date(time));
  const revoked = new Set<string>();
  const actor = (name: string): InboxActor => ({ kind: name.includes("requester") ? "requester" : name === "reviewer" ? "reviewer" : "owner",
    authMethod: "test_verified", client: name === "second_client" ? "second-client" : "owner-client",
    agentId: name === "other_requester" ? "another-agent" : "requester", grantId: name === "reviewer" ? "consented-grant" : undefined,
    authorize: async () => !revoked.has(name) });
  const scope = (name: string) => name === "other" ? { ...owner,ownerUserId: other } : owner;
  const f = {
    actionDigest:inboxActionDigest,
    setActions: (id:string, actions:unknown[]) => db.query("UPDATE delegation_approval_requests SET actions=$2::jsonb WHERE id=$1",[id,JSON.stringify(actions)]),
    setPolicy: (enabled:boolean) => db.query("UPDATE delegation_policies SET delegation_enabled=$2 WHERE workspace_id=$1",[owner.workspaceId,enabled]),
    pendingQuestionCount: async () => Number((await db.query<{n:string}>("SELECT count(*)::text n FROM human_inbox_questions WHERE answered_at IS NULL AND cancelled_at IS NULL AND (expires_at IS NULL OR expires_at>$1)",[new Date(time)])).rows[0]!.n),
    origin, now: () => time, advance: (ms: number) => { time += ms; }, revoke: (name: string) => revoked.add(name),
    approval: () => openApprovalRequest(db,{ ...owner,authMethod:"mcp",origin,requester:{agentId:"requester",name:"Requester"},
      request:{actions:[{class:"merge",target:"acme/web#7",conditions:[{type:"ci_green"}]}],severity:"urgent"} },new Date(time)),
    question: (input: Record<string,unknown>, agentId = "requester") => openQuestion(db,owner,{agentId,name:"Requester"},
      {question:"Which branch?",severity:"normal",idempotency_key:randomUUID(),...input},() => new Date(time)),
    isQuestionConflict: (error: unknown) => error instanceof InboxKeyConflict,
    setChoices: (id: string, choices: unknown) => db.query("UPDATE human_inbox_questions SET choices=$2::jsonb WHERE id=$1", [id, JSON.stringify(choices)]),
    pollQuestion: (id: string) => readQuestion(db, owner, "requester", id, () => new Date(time)),
    legacyAnswer: (id: string, body: string | { answer?: string; choice_ids?: string[] }) => answerQuestion(db, owner, id, body, "cookie_session", () => new Date(time)),
    get: (id: string,name: string) => service.get(scope(name),id,actor(name)),
    list: (name: string) => service.list(scope(name),actor(name)),
    prepare: (id: string,name: string,decision: "approve"|"deny"|"answer",action_digest: string,answer?: string,choice_id?: string,choice_ids?: string[]) =>
      service.prepare(scope(name),id,actor(name),{decision,action_digest,answer,choice_id,choice_ids}),
    confirm: (id: string,name: string,c: {confirmation_id:string;confirmation_token:string;action_digest:string}) => service.confirm(scope(name),id,c.confirmation_id,actor(name),c),
    cancel: (id: string,name: string) => service.cancel(scope(name),id,actor(name)),
    approvalCount: async () => Number((await db.query<{n:string}>("SELECT count(*)::text n FROM delegation_approvals")).rows[0]!.n),
    storedTokenEquals: async (token:string) => (await db.query("SELECT id FROM human_inbox_confirmations WHERE token_hash=$1",[token])).rows.length>0,
    audit: async () => (await db.query("SELECT event,data FROM delegation_audit_events ORDER BY id")).rows,
    outboxCount: async (id:string) => Number((await db.query<{n:string}>("SELECT count(*)::text n FROM human_inbox_outbox WHERE request_id=$1",[id])).rows[0]!.n),
  };
  // Rolling upgrade: an older server settled a structured question as free text; an exact replay is accepted, anything else conflicts.
  const legacySettled = await f.question({ inbox_version: 1, choices: [{ id: "a", label: "A" }, { id: "b", label: "B" }] });
  await db.query("UPDATE human_inbox_questions SET answer=$2, answered_at=$3 WHERE id=$1", [legacySettled.request_id, "Legacy text", new Date(time)]);
  const replayed = (await f.legacyAnswer(legacySettled.request_id, { answer: " Legacy text " })) as Record<string, unknown>;
  assert.equal(replayed.answer, "Legacy text"); assert.deepEqual(replayed.choice_ids, []);
  await assert.rejects(f.legacyAnswer(legacySettled.request_id, { answer: "Other text" }), InboxKeyConflict);
  await assert.rejects(f.legacyAnswer(legacySettled.request_id, { choice_ids: ["a"] }), InboxKeyConflict);
  // Rolling upgrade: a card an older server prepared on a structured question (free text, no choice_ids) still confirms.
  const legacyCardQuestion = await f.question({ inbox_version: 1, choices: [{ id: "a", label: "A" }, { id: "b", label: "B" }] });
  const legacyCardItem = await f.get(legacyCardQuestion.request_id, "owner");
  const legacyToken = "c".repeat(64), legacyCardId = `icf_${"d".repeat(32)}`;
  await db.query(`INSERT INTO human_inbox_confirmations
    (id,workspace_id,owner_user_id,request_id,client_binding,action_digest,decision,answer,token_hash,expires_at,created_at)
    VALUES ($1,$2,$3,$4,'owner-client',$5,'answer','typed on the old card',$6,$7,$8)`,
  [legacyCardId, owner.workspaceId, owner.ownerUserId, legacyCardQuestion.request_id, legacyCardItem.action_digest,
    createHash("sha256").update(JSON.stringify(legacyToken)).digest("hex"), new Date(time + 300_000), new Date(time)]);
  const legacyConfirmed = (await f.confirm(legacyCardQuestion.request_id, "owner",
    { confirmation_id: legacyCardId, confirmation_token: legacyToken, action_digest: legacyCardItem.action_digest })) as Record<string, unknown>;
  assert.equal(legacyConfirmed.status, "answered");
  assert.equal(legacyConfirmed.answer, "typed on the old card");
  assert.deepEqual(legacyConfirmed.choice_ids, []);
  // An older server's card on a question using multi_select, allow_other or source carries the old {question, choices} digest.
  for (const extra of [{ multi_select: true }, { allow_other: true }, { source: { harness: "codex" } }]) {
    const flagged = await f.question({ inbox_version: 1, choices: [{ id: "a", label: "A" }, { id: "b", label: "B" }], ...extra });
    const oldDigest = inboxActionDigest({ id: flagged.request_id, workspace_id: owner.workspaceId, owner_user_id: owner.ownerUserId,
      question: "Which branch?", choices: [{ id: "a", label: "A" }, { id: "b", label: "B" }] } as never);
    assert.notEqual(oldDigest, (await f.get(flagged.request_id, "owner")).action_digest);
    const cardId = `icf_${randomUUID().replaceAll("-", "")}`, token = randomUUID().replaceAll("-", "").repeat(2);
    await db.query(`INSERT INTO human_inbox_confirmations
      (id,workspace_id,owner_user_id,request_id,client_binding,action_digest,decision,answer,token_hash,expires_at,created_at)
      VALUES ($1,$2,$3,$4,'owner-client',$5,'answer','old card text',$6,$7,$8)`,
    [cardId, owner.workspaceId, owner.ownerUserId, flagged.request_id, oldDigest,
      createHash("sha256").update(JSON.stringify(token)).digest("hex"), new Date(time + 300_000), new Date(time)]);
    const settled = (await f.confirm(flagged.request_id, "owner", { confirmation_id: cardId, confirmation_token: token, action_digest: oldDigest })) as Record<string, unknown>;
    assert.equal(settled.answer, "old card text", JSON.stringify(extra));
  }
  const checked = await runOwnerInboxContract(f); assert.ok(checked.length >= 12);
  t.diagnostic(checked.join("; "));
  assert.ok((await f.audit()).some(e=>e.event === "human_inbox.confirmation_refused"));
  const legacy=await f.approval();
  await db.query("UPDATE delegation_approval_requests SET single_use=false WHERE id=$1",[legacy.request_id]);
  const legacyItem=await f.get(legacy.request_id,"owner");
  await assert.rejects(f.prepare(legacy.request_id,"owner","approve",legacyItem.action_digest),{code:"replacement_required",status:409});
  const denial=await f.prepare(legacy.request_id,"owner","deny",legacyItem.action_digest);
  assert.equal((await f.confirm(legacy.request_id,"owner",denial)).status,"denied");

  // A final authority check can wait past a card deadline after the first read.
  time+=61*60_000; // Earlier contract fixtures no longer occupy pending caps.
  for(const deadline of ["card","request"] as const) for(const decision of ["approve","deny","answer"] as const) {
    const request=decision==="answer"?await f.question({inbox_version:1}):await f.approval();
    const item=await f.get(request.request_id,"owner"),before=await f.approvalCount();
    const confirmation=await f.prepare(request.request_id,"owner",decision,item.action_digest,decision==="answer"?"private delayed answer":undefined);
    let checks=0;
    const delayed={...actor("owner"),authorize:async()=>{if(++checks===2)time+=deadline==="card"?300_001:3_600_001;return true;}};
    await assert.rejects(service.confirm(owner,request.request_id,confirmation.confirmation_id,delayed,confirmation),{code:"expired",status:409});
    assert.equal(await f.approvalCount(),before);
    assert.equal((await f.get(request.request_id,"owner")).status,deadline==="card"?"pending":"expired");
    assert.equal((await db.query("SELECT consumed_at FROM human_inbox_confirmations WHERE id=$1",[confirmation.confirmation_id])).rows[0]!.consumed_at,null);
  }

  for(const deadline of ["card","request"] as const) {
    const policyRequest=await f.approval(),policyItem=await f.get(policyRequest.request_id,"owner");
    const policyCard=await f.prepare(policyRequest.request_id,"owner","approve",policyItem.action_digest);
    const validate=service.deps.validateApproval,beforePolicy=await f.approvalCount();
    service.deps.validateApproval=async(...args)=>{await validate(...args);time+=deadline==="card"?300_001:3_600_001;};
    try {
      await assert.rejects(service.confirm(owner,policyRequest.request_id,policyCard.confirmation_id,actor("owner"),policyCard),{code:"expired",status:409});
      assert.equal(await f.approvalCount(),beforePolicy);
      assert.equal((await f.get(policyRequest.request_id,"owner")).status,deadline==="card"?"pending":"expired");
    } finally {service.deps.validateApproval=validate;}
  }
  for(const operation of ["prepare","cancel"] as const) {
    const request=await f.question({inbox_version:1,expires_in_minutes:1}),item=await f.get(request.request_id,"owner");
    let checks=0;
    const delayed={...actor(operation==="prepare"?"owner":"requester"),authorize:async()=>{if(++checks===2)time+=60_001;return true;}};
    const run=operation==="prepare"
      ?service.prepare(owner,request.request_id,delayed,{decision:"answer",action_digest:item.action_digest,answer:"private delayed answer"})
      :service.cancel(owner,request.request_id,delayed);
    await assert.rejects(run,{code:"expired",status:409});
    assert.equal((await f.get(request.request_id,"owner")).status,"expired");
    assert.equal((await db.query("SELECT id FROM human_inbox_confirmations WHERE request_id=$1",[request.request_id])).rows.length,0);
  }
  const freshRequest=await f.approval(),freshItem=await f.get(freshRequest.request_id,"owner");
  let prepareChecks=0;
  const slowOwner={...actor("owner"),authorize:async()=>{if(++prepareChecks===2)time+=60_000;return true;}};
  const freshCard=await service.prepare(owner,freshRequest.request_id,slowOwner,{decision:"deny",action_digest:freshItem.action_digest});
  assert.equal(Date.parse(freshCard.expires_at)-time,300_000);
  const accepted = new Set<string>(); let loseAck = true;
  const send = async (alert: Parameters<Parameters<typeof flushInboxAlerts>[1]>[0]) => {
    assert.equal(alert.title,"Needs your input");
    assert.equal(alert.body,"An agent is waiting for you in Agent Relay.");
    assert.deepEqual(Object.keys(alert).sort(),["body","destination","idempotencyKey","ownerUserId","requestId","title","workspaceId"]);
    accepted.add(alert.idempotencyKey);
    if (loseAck) {loseAck=false;throw new Error("lost provider acknowledgement");}
  };
  assert.equal((await flushInboxAlerts(service.deps,send)).deferred,1);
  await db.query("UPDATE human_inbox_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE delivered_at IS NULL");
  await flushInboxAlerts(service.deps,send);
  const delivered=(await db.query<{n:string}>("SELECT count(*)::text n FROM human_inbox_outbox WHERE delivered_at IS NOT NULL")).rows[0]!;
  assert.equal(Number(delivered.n),accepted.size); // Stable id across an ambiguous provider outcome.
  assert.equal((await flushInboxAlerts(service.deps,send)).delivered,0);
});

test("question creation samples time after a delayed quota lock", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const owner = { workspaceId: randomUUID(), ownerUserId: randomUUID() }, org = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'clock@example.test','Owner')", [owner.ownerUserId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Clock')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [org,owner.ownerUserId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name) VALUES ($1,$2,'Clock')", [owner.workspaceId,org]);
  // Model a long wait at the quota lock without sleeping or using a real DB.
  // The clock advances when the lock row is acquired, before time is sampled.
  await db.exec(`SET search_path TO public, pg_catalog;
    SELECT set_config('owner_inbox.test_time','2026-12-09T00:00:00Z',false);
    CREATE FUNCTION public.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS
      $$ SELECT current_setting('owner_inbox.test_time')::timestamptz $$;
    CREATE FUNCTION advance_quota_clock() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
      PERFORM set_config('owner_inbox.test_time','2026-12-09T01:05:00Z',false); RETURN NEW; END $$;
    CREATE TRIGGER delayed_quota BEFORE INSERT ON human_inbox_quota_locks
      FOR EACH ROW EXECUTE FUNCTION advance_quota_clock();`);
  const requester = {agentId:"clock-requester",name:"Requester"};
  const input = {question:"Continue?",severity:"normal" as const,idempotency_key:"clock",inbox_version:1 as const,expires_in_minutes:1};
  const created = await openQuestion(db,owner,requester,input);
  assert.equal(created.created_at,"2026-12-09T01:05:00.000Z");
  assert.equal(created.expires_at,"2026-12-09T01:06:00.000Z");
  assert.equal(created.status,"pending");
  // A replay that expires during the same wait must also use post-lock time.
  await db.query(`UPDATE human_inbox_questions SET created_at='2026-12-08T23:59:30Z',expires_at='2026-12-09T00:00:30Z' WHERE id=$1`,[created.request_id]);
  await db.query("SELECT set_config('owner_inbox.test_time','2026-12-09T00:00:00Z',false)");
  assert.equal((await openQuestion(db,owner,requester,input)).status,"expired");
  await db.query(`INSERT INTO human_inbox_questions
    (id,workspace_id,owner_user_id,requester_agent_id,requester_agent_name,question,severity,idempotency_key,created_at,expires_at)
    SELECT 'huq_clockquota'||n,$1,$2,$3,'Requester','Continue?','normal','quota'||n,
      '2026-12-08T23:59:30Z'::timestamptz,'2026-12-09T00:00:30Z'::timestamptz FROM generate_series(1,20) n`,
    [owner.workspaceId,owner.ownerUserId,requester.agentId]);
  await db.query("SELECT set_config('owner_inbox.test_time','2026-12-09T00:00:00Z',false)");
  assert.equal((await openQuestion(db,owner,requester,{...input,idempotency_key:"after-quota-expiry"})).status,"pending");
});
