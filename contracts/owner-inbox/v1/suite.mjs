import assert from "node:assert/strict";

/** The single executable contract. Adapters supply their service's actual persistence/authority seams. */
export async function runOwnerInboxContract(f) {
  const checked = [];
  async function check(name, run) { await run(); checked.push(name); }
  const error = (code, status) => e => e?.code === code && e?.status === status;
  await check("canonical digest is stable across services and orderings",async()=>{
    const row={id:"apq_contract001",workspace_id:"00000000-0000-4000-8000-000000000001",owner_user_id:"00000000-0000-4000-8000-000000000002",
      actions:[{class:"merge",target:"acme/web#7",conditions:[{type:"head_sha",sha:"a".repeat(40)},{type:"ci_green"}]}]};
    assert.equal(f.actionDigest(row),"4659d8e9440834d60d3d4d8f302b8dae63acd82e3ff0b09a2ff1d340f30f4cb9");
    row.actions[0].conditions.reverse();assert.equal(f.actionDigest(row),"4659d8e9440834d60d3d4d8f302b8dae63acd82e3ff0b09a2ff1d340f30f4cb9");
  });
  const pending = await f.approval();
  const card = await f.get(pending.request_id, "owner");
  await check("safe item shape", async () => {
    assert.equal(card.kind, "approval"); assert.match(card.action_digest, /^[a-f0-9]{64}$/u);
    assert.equal(new URL(card.approve_url).origin, f.origin);
    assert.equal(new URL(card.approve_url).pathname.endsWith(pending.request_id), true);
    assert.equal(new URL(card.approve_url).searchParams.has("token"), false);
    assert.equal(card.single_use, true);
  });
  await check("cross-owner is indistinguishable from missing", async () => {
    await assert.rejects(f.get(pending.request_id,"other"),error("not_found",404));
    await assert.rejects(f.get("apq_missingrequest123","other"),error("not_found",404));
  });
  await check("reviewer/requester cannot prepare a human capability", async () => {
    for(const actor of ["reviewer","requester"])await assert.rejects(f.prepare(pending.request_id,actor,"approve",card.action_digest),error("human_confirmation_required",403));
  });
  await check("stale action digest refused", async () => {
    await assert.rejects(f.prepare(pending.request_id,"owner","approve","0".repeat(64)),error("stale_action",409));
  });
  const confirmation=await f.prepare(pending.request_id,"owner","approve",card.action_digest);
  await check("short-lived server card, not an approval", async () => {
    assert.match(confirmation.confirmation_id,/^icf_[a-f0-9]{32}$/u);
    assert.equal(Date.parse(confirmation.expires_at)-f.now(),300000);
    assert.equal((await f.get(pending.request_id,"owner")).status,"pending");
    assert.equal(await f.approvalCount(),0);
    assert.equal(await f.storedTokenEquals(confirmation.confirmation_token),false);
  });
  await check("token and client binding",async()=>{
    await assert.rejects(f.confirm(pending.request_id,"second_client",confirmation),error("not_found",404));
    await assert.rejects(f.confirm(pending.request_id,"owner",{...confirmation,confirmation_token:"1".repeat(64)}),error("invalid_confirmation",403));
  });
  await check("one atomic decision and replay conflict",async()=>{
    const result=await f.confirm(pending.request_id,"owner",confirmation);
    assert.equal(result.status,"approved");assert.equal(await f.approvalCount(),1);
    await assert.rejects(f.confirm(pending.request_id,"owner",confirmation),error("already_decided",409));
    assert.equal(await f.approvalCount(),1);
  });
  await check("private answers are absent from every reviewer projection",async()=>{
    const q=await f.question({inbox_version:1});const view=await f.get(q.request_id,"owner");
    const c=await f.prepare(q.request_id,"owner","answer",view.action_digest,"private decision text");
    await f.confirm(q.request_id,"owner",c);
    assert.equal((await f.get(q.request_id,"owner")).answer,"private decision text");
    const reviewed=await f.get(q.request_id,"reviewer");assert.equal(reviewed.status,"answered");
    assert.equal(Object.hasOwn(reviewed,"answer"),false);
    assert.equal(JSON.stringify(reviewed).includes("private decision text"),false);
  });
  await check("question lifetime migration",async()=>{
    const legacy=await f.question({});assert.equal(legacy.expires_at,null);
    const week=await f.question({expires_in_minutes:10080});
    assert.equal(Date.parse(week.expires_at)-Date.parse(week.created_at),10080*60000);
    const next=await f.question({inbox_version:1});assert.equal(Date.parse(next.expires_at)-Date.parse(next.created_at),3600000);
    await assert.rejects(f.question({inbox_version:1,expires_in_minutes:1441}),error("invalid_expiry",400));
  });
  await check("cancel is origin-only and invalidates outstanding cards",async()=>{
    const q=await f.question({inbox_version:1});const view=await f.get(q.request_id,"owner");
    const c=await f.prepare(q.request_id,"owner","answer",view.action_digest,"answer");
    await assert.rejects(f.cancel(q.request_id,"other_requester"),error("not_found",404));
    assert.equal((await f.cancel(q.request_id,"requester")).status,"cancelled");
    await assert.rejects(f.confirm(q.request_id,"owner",c),error("already_decided",409));
    assert.equal((await f.list("owner")).items.some(i=>i.request_id===q.request_id),false);
  });
  await check("card expiry does not decide the request",async()=>{
    const q=await f.question({inbox_version:1});const view=await f.get(q.request_id,"owner");
    const c=await f.prepare(q.request_id,"owner","answer",view.action_digest,"answer");
    f.advance(300000);
    await assert.rejects(f.confirm(q.request_id,"owner",c),error("expired",409));
    assert.equal((await f.get(q.request_id,"owner")).status,"pending");
  });
  await check("request expiry and revoked identity stay stopped",async()=>{
    const q=await f.question({inbox_version:1,expires_in_minutes:1});const view=await f.get(q.request_id,"owner");
    const c=await f.prepare(q.request_id,"owner","answer",view.action_digest,"answer");f.advance(60000);
    await assert.rejects(f.confirm(q.request_id,"owner",c),error("expired",409));
    assert.equal((await f.get(q.request_id,"owner")).status,"expired");
    f.revoke("reviewer");await assert.rejects(f.get(q.request_id,"reviewer"),error("not_found",404));
  });
  await check("creation, reviewer reads and terminal events are audited without answers",async()=>{
    const events=await f.audit();
    for(const event of ["human_inbox.requested","human_inbox.read","human_inbox.approved","human_inbox.answered","human_inbox.cancelled","human_inbox.expired"])
      assert.ok(events.some(e=>e.event===event),event);
    assert.ok(events.some(e=>e.data?.actor_kind==="reviewer"));
    assert.equal(JSON.stringify(events).includes("private decision text"),false);
  });
  await check("deny cannot mint authority",async()=>{
    const q=await f.approval(),v=await f.get(q.request_id,"owner"),before=await f.approvalCount();
    const c=await f.prepare(q.request_id,"owner","deny",v.action_digest);
    assert.equal((await f.confirm(q.request_id,"owner",c)).status,"denied");
    assert.equal(await f.approvalCount(),before);
  });
  await check("changed scope and narrowed policy leave confirmation unspent",async()=>{
    const q=await f.approval(),v=await f.get(q.request_id,"owner");
    const c=await f.prepare(q.request_id,"owner","approve",v.action_digest);
    await f.setActions(q.request_id,[{class:"merge",target:"acme/web#8",conditions:[{type:"ci_green"}]}]);
    await assert.rejects(f.confirm(q.request_id,"owner",c),error("stale_action",409));
    await f.setActions(q.request_id,v.actions);
    await f.setPolicy(false);
    await assert.rejects(f.confirm(q.request_id,"owner",c),error("not_enabled",403));
    await f.setPolicy(true);
    assert.equal((await f.confirm(q.request_id,"owner",c)).status,"approved");
  });
  await check("competing verified clients have one decision",async()=>{
    const q=await f.approval(),v=await f.get(q.request_id,"owner"),before=await f.approvalCount();
    const a=await f.prepare(q.request_id,"owner","approve",v.action_digest);
    const b=await f.prepare(q.request_id,"second_client","deny",v.action_digest);
    const results=await Promise.allSettled([f.confirm(q.request_id,"owner",a),f.confirm(q.request_id,"second_client",b)]);
    assert.equal(results.filter(r=>r.status==="fulfilled").length,1);
    const loser=results.find(r=>r.status==="rejected");assert.equal(loser.reason.status,409);
    assert.equal(await f.approvalCount(),before+1);
  });
  await check("revocation between prepare and confirm grants nothing",async()=>{
    const q=await f.approval(),v=await f.get(q.request_id,"owner"),before=await f.approvalCount();
    const c=await f.prepare(q.request_id,"revoked_owner","approve",v.action_digest);f.revoke("revoked_owner");
    await assert.rejects(f.confirm(q.request_id,"revoked_owner",c),error("not_found",404));
    assert.equal(await f.approvalCount(),before);
  });
  await check("outbox deduplication",async()=>{
    const q=await f.question({severity:"blocking",idempotency_key:"deduplicated-question",inbox_version:1});
    const again=await f.question({severity:"blocking",idempotency_key:"deduplicated-question",inbox_version:1});
    assert.equal(q.request_id,again.request_id);assert.equal(await f.outboxCount(q.request_id),2);
  });
  await check("serialized pending caps and replay at the cap",async()=>{
    const input={severity:"normal",idempotency_key:"cap-replay",inbox_version:1};
    const first=await f.question(input,"cap-agent");
    for(let i=1;i<20;i++)await f.question({inbox_version:1},"cap-agent");
    assert.equal((await f.question(input,"cap-agent")).request_id,first.request_id);
    await assert.rejects(f.question({inbox_version:1},"cap-agent"),error("pending_question_limit",429));
    let limited=false;
    for(let i=0;i<201;i++){
      try{await f.question({inbox_version:1},`owner-cap-${Math.floor(i/20)}`);}
      catch(e){assert.ok(error("pending_question_limit",429)(e));limited=true;break;}
    }
    assert.equal(limited,true);assert.equal(await f.pendingQuestionCount(),200);
  });
  return checked;
}
