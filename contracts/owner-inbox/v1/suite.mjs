import assert from "node:assert/strict";
import { createHash } from "node:crypto";

/** The same real-store transport matrix runs through both service adapters. */
export async function runOwnerInboxDeliveryContract(f) {
  const checked=[];
  let current;
  const token="oia_live_"+"a".repeat(43),rotated="oia_live_"+"b".repeat(43);
  const origin="https://receiver.example.test",scope="fixture-scope";
  const payload=(credential=token)=>({version:1,workspace_id:f.owner.workspaceId,owner_user_id:f.owner.ownerUserId,
    scope_id:scope,gateway_origin:origin,credential});
  const accepted=()=>Response.json({ok:true,data:{accepted:true}},{status:202});
  async function bind(value=payload()) {
    const ciphertext=await f.encrypt(JSON.stringify(value));
    await f.query(`INSERT INTO human_inbox_alert_producers
      (workspace_id,owner_user_id,scope_id,gateway_origin,encrypted_credential,expires_at)
      VALUES ($1,$2,$3,$4,$5,clock_timestamp()+interval '1 day')
      ON CONFLICT(workspace_id,owner_user_id) DO UPDATE SET scope_id=$3,gateway_origin=$4,
        encrypted_credential=$5,expires_at=clock_timestamp()+interval '1 day',revoked_at=NULL`,
      [f.owner.workspaceId,f.owner.ownerUserId,scope,origin,ciphertext]);
  }
  async function pending() {
    await f.query("UPDATE human_inbox_outbox SET settled_at=clock_timestamp() WHERE delivered_at IS NULL");
    return f.request();
  }
  async function check(name,run){await run();checked.push(name);}

  await check("only configured mobile work is sent, with fixed strict hints",async()=>{
    const request=await pending();let calls=0;
    const sink=f.sink(f.decrypt,async(url,init)=>{
      calls++;assert.equal(url,origin+"/v1/notifications/owner-inbox");
      // Never follow a redirect. Control (Node) refuses one with redirect "error"; Cloud's Worker cannot, since workerd
      // rejects "error", so it fetches with "manual" and refuses any 3xx itself. Either way a redirect is never accepted
      // (checked below).
      assert.ok(init.redirect==="error"||init.redirect==="manual",`redirect mode ${init.redirect}`);
      assert.equal(init.headers.Authorization,`Bearer ${token}`);
      const body=JSON.parse(init.body);
      assert.deepEqual(Object.keys(body).sort(),["expires_at","idempotency_key","request_id"]);
      assert.equal(body.request_id,request.request_id);assert.ok(body.expires_at>Math.floor(Date.now()/1000));
      assert.equal(init.body.includes("private transport note"),false);
      assert.equal(init.body.includes(f.owner.ownerUserId),false);
      return accepted();
    });
    assert.equal((await f.flush(sink)).delivered,0);assert.equal(calls,0);
    await bind();assert.equal((await f.flush(sink)).delivered,1);assert.equal(calls,1);
    const rows=(await f.query("SELECT destination,delivered_at FROM human_inbox_outbox WHERE request_id=$1",[request.request_id])).rows;
    assert.equal(rows.find(row=>row.destination==="desktop").delivered_at,null);
    assert.ok(rows.find(row=>row.destination==="mobile").delivered_at);
  });
  await check("lost acknowledgement and credential rotation keep the same hint",async()=>{
    await pending();await bind();let firstBody,secondBody;
    assert.equal((await f.flush(f.sink(f.decrypt,async(_url,init)=>{
      firstBody=init.body;throw new Error("lost acknowledgement");
    }))).deferred,1);
    await bind(payload(rotated));
    await f.query("UPDATE human_inbox_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE delivered_at IS NULL AND settled_at IS NULL");
    assert.equal((await f.flush(f.sink(f.decrypt,async(_url,init)=>{
      secondBody=init.body;assert.equal(init.headers.Authorization,`Bearer ${rotated}`);return accepted();
    }))).delivered,1);
    assert.equal(secondBody,firstBody);
  });
  await check("ciphertext copied to another owner or origin cannot send",async()=>{
    for(const change of [{owner_user_id:"another-owner"},{workspace_id:"another-workspace"},{gateway_origin:"https://other.example.test"}]) {
      await pending();await bind({...payload(),...change});let calls=0;
      assert.equal((await f.flush(f.sink(f.decrypt,async()=>{calls++;return accepted();}))).deferred,1);
      assert.equal(calls,0);
    }
  });
  await check("scope replacement cannot redirect a previously attempted hint",async()=>{
    await pending();await bind();let calls=0;
    await f.flush(f.sink(f.decrypt,async()=>{throw new Error("lost acknowledgement");}));
    await f.query("UPDATE human_inbox_alert_producers SET scope_id='replacement-scope'");
    await f.query("UPDATE human_inbox_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE delivered_at IS NULL AND settled_at IS NULL");
    assert.equal((await f.flush(f.sink(f.decrypt,async()=>{calls++;return accepted();}))).deferred,1);
    assert.equal(calls,0);
  });
  await check("wrong acknowledgement and redirect never count as accepted",async()=>{
    for(const response of [()=>Response.json({ok:false},{status:202}),()=>new Response(null,{status:204}),
      ()=>Response.redirect("https://other.example.test",302)]) {
      await pending();await bind();
      assert.equal((await f.flush(f.sink(f.decrypt,async()=>response()))).deferred,1);
    }
  });
  await check("decryption waits cannot outlive revocation, cancellation or lease ownership",async()=>{
    for(const change of [
      ()=>f.query("UPDATE human_inbox_alert_producers SET revoked_at=clock_timestamp()"),
      ()=>f.query("UPDATE human_inbox_alert_producers SET expires_at=clock_timestamp()+interval '10 minutes'"),
      ()=>bind(payload(rotated)),
      ()=>f.query("UPDATE delegation_approval_requests SET cancelled_at=clock_timestamp() WHERE id=$1",[current.request_id]),
      ()=>f.query("UPDATE delegation_approval_requests SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",[current.request_id]),
      ()=>f.query("UPDATE human_inbox_outbox SET attempts=attempts+1 WHERE request_id=$1",[current.request_id]),
      ()=>f.query("UPDATE human_inbox_outbox SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE request_id=$1",[current.request_id]),
    ]) {
      current=await pending();await bind();let calls=0;
      const delayed=async value=>{await change();return f.decrypt(value);};
      await f.flush(f.sink(delayed,async()=>{calls++;return accepted();}));assert.equal(calls,0);
    }
  });
  await check("expired transport is settled while the decision remains pending",async()=>{
    const request=await pending();await bind();let calls=0;
    await f.query("UPDATE human_inbox_outbox SET transport_expires_at=clock_timestamp()-interval '1 second' WHERE request_id=$1",[request.request_id]);
    await f.flush(f.sink(f.decrypt,async()=>{calls++;return accepted();}));assert.equal(calls,0);
    const row=(await f.query("SELECT settled_at FROM human_inbox_outbox WHERE request_id=$1 AND destination='mobile'",[request.request_id])).rows[0];
    assert.ok(row.settled_at);assert.equal((await f.get(request.request_id)).status,"pending");
  });
  await check("job coalesces concurrent wakes and retains its dispatch lifetime",async()=>{
    await pending();await f.request();await f.request();await bind();
    let entered,release;
    const started=new Promise(resolve=>{entered=resolve;}),waiting=new Promise(resolve=>{release=resolve;});
    let calls=0,active=0,maxActive=0;
    const job=f.job(f.decrypt,async()=>{calls++;active++;maxActive=Math.max(maxActive,active);entered();await waiting;active--;return accepted();});
    const first=job.run();await started;const second=job.run();assert.equal(first,second);release();
    const result=await first;assert.equal(result.delivered,3);assert.equal(result.unavailable,false);
    assert.equal(calls,3);assert.ok(maxActive<=4);await job.stop();
    assert.equal((await job.run()).delivered,0);
  });
  await check("job shutdown prevents a send after a delayed secret read",async()=>{
    await pending();await bind();let entered,release,calls=0;
    const started=new Promise(resolve=>{entered=resolve;}),waiting=new Promise(resolve=>{release=resolve;});
    const job=f.job(async value=>{entered();await waiting;return f.decrypt(value);},async()=>{calls++;return accepted();});
    const run=job.run();await started;const stopped=job.stop();release();await stopped;await run;assert.equal(calls,0);
  });
  await check("membership removed during decryption grants no transport",async()=>{
    await pending();await bind();let calls=0;
    await f.flush(f.sink(async value=>{await f.removeMember();return f.decrypt(value);},async()=>{calls++;return accepted();}));
    assert.equal(calls,0);
  });
  assert.equal(JSON.stringify(await f.audit()).includes(token),false);
  assert.equal(JSON.stringify(await f.audit()).includes(rotated),false);
  return checked;
}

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
  await check("structured choices bind the selected IDs and preserve owner privacy", async () => {
    const choices = [{ id: "main", label: "Use main", description: "The default branch" }, { id: "next", label: "Use next" }];
    const source = { harness: "claude", session_id: "sess-1", tool: "AskUserQuestion", cwd_label: "acme/web" };
    const input = { inbox_version: 1, choices, source, idempotency_key: "choice-replay" };
    await assert.rejects(f.question({ choices }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, choices: [choices[0], choices[0]] }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, choices: [choices[0]] }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, multi_select: true }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, allow_other: true }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, choices: [{ ...choices[0], description: "d".repeat(501) }, choices[1]] }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, choices, source: { session_id: "sess-1" } }), error("invalid_choices", 400));
    const q = await f.question(input);
    assert.equal((await f.question(input)).request_id, q.request_id);
    for (const changed of [{ choices: choices.toReversed() }, { multi_select: true }, { allow_other: true }, { source: { ...source, cwd_label: "acme/api" } }]) {
      await assert.rejects(f.question({ ...input, ...changed }), f.isQuestionConflict);
    }
    const item = await f.get(q.request_id, "owner");
    assert.deepEqual(item.choices, choices); assert.deepEqual(item.source, source);
    assert.equal(item.multi_select, false); assert.equal(item.allow_other, false);
    const pending = await f.pollQuestion(q.request_id);
    assert.deepEqual(pending.choices, choices); assert.equal(pending.choice_ids, null); assert.equal(Object.hasOwn(pending, "choice_id"), false);
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, "Use main"), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, "absent"), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, "Use main", "main"), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, undefined, ["main", "next"]), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "deny", item.action_digest, undefined, "main"), error("invalid_decision", 400));
    const first = await f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, "main");
    const second = await f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, undefined, ["next"]);
    assert.equal(first.choice_id, "main"); assert.deepEqual(first.choice_ids, ["main"]);
    assert.equal(first.request.action_digest, item.action_digest);
    assert.equal(first.action_digest, createHash("sha256").update(JSON.stringify(["owner-inbox-v1-choice", item.action_digest, "main"])).digest("hex"));
    assert.notEqual(first.action_digest, second.action_digest);
    await assert.rejects(f.confirm(q.request_id, "owner", { ...first, action_digest: second.action_digest }), error("stale_action", 409));
    await f.setChoices(q.request_id, [{ ...choices[0], label: "Updated" }, choices[1]]);
    await assert.rejects(f.confirm(q.request_id, "owner", first), error("stale_action", 409));
    await f.setChoices(q.request_id, choices);
    const settled = await f.confirm(q.request_id, "owner", first);
    assert.equal(settled.choice_id, "main"); assert.deepEqual(settled.choice_ids, ["main"]);
    assert.equal(settled.answer, "Use main");
    const polled = await f.pollQuestion(q.request_id);
    assert.equal(polled.choice_id, "main"); assert.deepEqual(polled.choice_ids, ["main"]);
    assert.equal(polled.answer, "Use main"); assert.deepEqual(polled.source, source);
    const reviewed = await f.get(q.request_id, "reviewer");
    assert.deepEqual(reviewed.choices, choices);
    for (const hidden of ["choice_id", "choice_ids", "answer", "other"]) assert.equal(Object.hasOwn(reviewed, hidden), false);
    await assert.rejects(f.confirm(q.request_id, "owner", second), error("already_decided", 409));
  });
  await check("multi-select and free-text other settle the exact selection", async () => {
    const choices = [{ id: "a", label: "Alpha" }, { id: "b", label: "Beta" }, { id: "c", label: "Gamma" }];
    const multi = await f.question({ inbox_version: 1, choices, multi_select: true, allow_other: true });
    const item = await f.get(multi.request_id, "owner");
    assert.equal(item.multi_select, true); assert.equal(item.allow_other, true);
    await assert.rejects(f.prepare(multi.request_id, "owner", "answer", item.action_digest, undefined, undefined, ["a", "a"]), error("invalid_choice", 400));
    await assert.rejects(f.prepare(multi.request_id, "owner", "answer", item.action_digest, undefined, undefined, ["a", "zzz"]), error("invalid_choice", 400));
    await assert.rejects(f.prepare(multi.request_id, "owner", "answer", item.action_digest), error("invalid_choice", 400));
    // IDs settle in the question's order, whatever order the client sent.
    const card = await f.prepare(multi.request_id, "owner", "answer", item.action_digest, "ship both", undefined, ["c", "a"]);
    assert.deepEqual(card.choice_ids, ["a", "c"]); assert.equal(card.choice_id, "a"); assert.equal(card.other, "ship both");
    const settled = await f.confirm(multi.request_id, "owner", card);
    assert.deepEqual(settled.choice_ids, ["a", "c"]); assert.equal(settled.other, "ship both");
    assert.equal(settled.answer, "Alpha, Gamma, ship both"); assert.equal(settled.choice_id, "a");
    const polled = await f.pollQuestion(multi.request_id);
    assert.deepEqual(polled.choice_ids, ["a", "c"]); assert.equal(polled.other, "ship both");

    const single = await f.question({ inbox_version: 1, choices, allow_other: true });
    const singleItem = await f.get(single.request_id, "owner");
    await assert.rejects(f.prepare(single.request_id, "owner", "answer", singleItem.action_digest, "typed", "a"), error("invalid_choice", 400));
    const typed = await f.prepare(single.request_id, "owner", "answer", singleItem.action_digest, "  my own answer ");
    assert.deepEqual(typed.choice_ids, []); assert.equal(typed.other, "my own answer");
    assert.notEqual(typed.action_digest, singleItem.action_digest);
    const typedSettled = await f.confirm(single.request_id, "owner", typed);
    assert.equal(typedSettled.answer, "my own answer"); assert.deepEqual(typedSettled.choice_ids, []);

    // The owner's direct answer route takes the same {choice_ids?, answer?} body.
    const direct = await f.question({ inbox_version: 1, choices, multi_select: true });
    await assert.rejects(f.legacyAnswer(direct.request_id, { answer: "free text" }), error("invalid_choice", 400));
    await assert.rejects(f.legacyAnswer(direct.request_id, { choice_ids: ["nope"] }), error("invalid_choice", 400));
    const answered = await f.legacyAnswer(direct.request_id, { choice_ids: ["b", "a"] });
    assert.deepEqual(answered.choice_ids, ["a", "b"]); assert.equal(answered.answer, "Alpha, Beta");
    assert.deepEqual((await f.legacyAnswer(direct.request_id, { choice_ids: ["a", "b"] })).choice_ids, ["a", "b"]);
    await assert.rejects(f.legacyAnswer(direct.request_id, { choice_ids: ["a"] }), f.isQuestionConflict);
    const plain = await f.question({ inbox_version: 1 });
    await assert.rejects(f.legacyAnswer(plain.request_id, { choice_ids: ["a"] }), error("invalid_choice", 400));
    assert.equal((await f.legacyAnswer(plain.request_id, { answer: "plain" })).answer, "plain");
    assert.equal((await f.pollQuestion(plain.request_id)).choice_ids, null);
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

/** No database or network I/O: both services exercise the same stalled-adapter lifetime contract. */
export async function runOwnerInboxJobLifetimeContract(f) {
  const unused=async()=>{throw new Error("unexpected downstream operation");};
  const deps=database=>({database,origin:"https://inbox.example.test",member:unused,audit:unused,validateApproval:unused,approve:unused});
  {
    let release;const gate=new Promise(resolve=>{release=resolve;});let reads=0;
    const database={query:async()=>{reads++;if(reads===1)await gate;return {rows:[]};},transaction:unused};
    const job=f.job(deps(database));const first=job.run();let result;
    void first.then(value=>{result=value;});
    try {
      await f.advance(20_000);
      assert.equal(result?.unavailable,true,"a stalled read must not outlive the public job budget");
      assert.equal(job.run(),first,"a timed-out read retains the one underlying dispatch slot");
      assert.equal(reads,1);
    } finally {release();await first;await f.turn();}
    assert.equal((await job.run()).unavailable,false,"dispatch resumes after the cancelled read drains");
    assert.equal(reads,2);await job.stop();
  }
  {
    let release,enter;const gate=new Promise(resolve=>{release=resolve;}),entered=new Promise(resolve=>{enter=resolve;});
    let followingQueries=0,rolledBack=false;
    const database={
      query:async()=>({rows:[{id:"outbox",workspace_id:"workspace",owner_user_id:"owner",request_id:"apq_00000000",destination:"mobile"}]}),
      transaction:async run=>{
        try{return await run({query:async()=>{followingQueries++;return {rows:[]};}});}
        catch(error){rolledBack=true;throw error;}
      },
    };
    const job=f.job({...deps(database),member:async()=>{enter();await gate;return true;}});
    const running=job.run();await entered;let finished=false;
    const stopped=job.stop().then(()=>{finished=true;});
    let observed;
    try{await f.turn();observed=finished;}
    finally{release();await running;await stopped;await f.turn();}
    assert.equal(observed,true,"shutdown returns without waiting for the stalled authority read");
    assert.equal(followingQueries,0,"cancelled work cannot resume into another SQL operation");
    assert.equal(rolledBack,true,"a resumed cancelled transaction callback rolls back");
    assert.equal((await job.run()).delivered,0);
  }
  {
    let release,enter;const gate=new Promise(resolve=>{release=resolve;}),entered=new Promise(resolve=>{enter=resolve;});
    const row={id:"outbox",workspace_id:"workspace",owner_user_id:"owner",request_id:"apq_00000000",destination:"mobile",attempts:1,
      next_attempt_at:new Date(Date.now()+60_000),transport_scope_id:null,transport_expires_at:null};
    const request={id:row.request_id,workspace_id:row.workspace_id,owner_user_id:row.owner_user_id,created_at:new Date(),expires_at:new Date(Date.now()+60_000)};
    let candidates=0,sourceReads=0,producerReads=0,rolledBack=false;
    const database={
      query:async text=>{
        if(text.includes("ORDER BY next_attempt_at,id")){candidates++;return {rows:candidates===1?[row]:[]};}
        if(text.includes("SELECT clock_timestamp()"))return {rows:[{at:new Date()}]};
        if(text.includes("SELECT * FROM delegation_approval_requests")){
          sourceReads++;if(sourceReads===2){enter();await gate;}return {rows:[request]};
        }
        if(text.includes("FROM human_inbox_alert_producers")){
          producerReads++;return {rows:[{scope_id:"scope",expires_at:new Date(Date.now()+60_000)}]};
        }
        return {rows:[row]};
      },
      transaction:async run=>{try{return await run(database);}catch(error){rolledBack=true;throw error;}},
    };
    const job=f.job({...deps(database),member:async()=>true,audit:async()=>{}});
    const first=job.run();await entered;let result;
    void first.then(value=>{result=value;});
    try{
      await f.advance(10_000);
      assert.equal(result,undefined,"the send timeout must not discard a sink still waiting on SQL");
      assert.equal(job.run(),first,"the pending send retains the job's underlying dispatch slot");
      assert.equal(candidates,1,"a second wake must not start another candidate read");
    }finally{release();await first;await f.turn();await job.stop();}
    assert.equal(producerReads,0,"a send cancelled at ten seconds must not resume into another transport query");
    assert.equal(rolledBack,true);
  }
  return ["bounded stalled read without overlapping work","bounded shutdown and fenced late transaction work","send timeout retains stalled sink and fences its SQL"];
}

/**
 * Task Ledger hooks (docs/owner-inbox-task-ledger-hooks.md). Adapters supply
 * their own migrations, stores and authority seams; errors surface as {code,status}.
 */
export async function runOwnerInboxTaskLedgerContract(f) {
  const checked=[];
  async function check(name,run){await run();checked.push(name);}
  const error=(code,status)=>e=>e?.code===code&&e?.status===status;
  const uuid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,"0")}`;
  let serial=0;const key=()=>`task-ledger-${++serial}`;
  const task=(extra={})=>({task_id:uuid(1000+serial),...extra});
  const pendingQuestions=async()=>Number((await f.query(`SELECT count(*)::text n FROM human_inbox_questions
    WHERE workspace_id=$1 AND owner_user_id=$2`,[f.owner.workspaceId,f.owner.ownerUserId])).rows[0].n);

  await check("lineage is validated before anything is written",async()=>{
    for(const bad of [{task_id:"not-a-uuid"},{task_id:uuid(1),unknown:true},{task_id:uuid(1),orchestrator_id:"bad\u0000id"},
      {task_id:uuid(1),prs:[{repository:"acme/web",number:7,relation:"owner"},{repository:"ACME/web",number:7,relation:"mention"}]},
      {task_id:uuid(1),prs:Array.from({length:21},(_,i)=>({repository:"acme/web",number:i+1,relation:"mention"}))},
      {task_id:uuid(1),prs:[{repository:"acme",number:1,relation:"owner"}]},{task_id:uuid(1),dedupe_key:""},
      {task_id:uuid(1),ledger_origin_session_id:"session-without-source"},{task_id:uuid(1),ledger_origin_source:"claude-code"},
      {task_id:uuid(1),ledger_origin_source:"claude-code",ledger_origin_session_id:"s".repeat(256)},{task_id:uuid(1),work_group_id:"w".repeat(513)}])
      assert.equal(f.parseTask(bad).success,false,JSON.stringify(bad));
    const parsed=f.parseTask({task_id:uuid(1).toUpperCase(),task_group_id:uuid(2)});
    assert.equal(parsed.success,true);assert.equal(parsed.data.task_id,uuid(1));
  });
  await check("claimed ids never become principals and principals cannot be supplied",async()=>{
    for(const key of ["orchestrator_principal_id","origin_principal_id","filer_principal_id","principals"])
      assert.equal(f.parseTask({task_id:uuid(1),[key]:"principal-claim"}).success,false,key);
    const claimed={task_id:uuid(21),orchestrator_id:"claimed-orchestrator",origin_agent_id:"claimed-origin",
      origin_registration_ref:"reg_claimed",ledger_origin_source:"claude-code",ledger_origin_session_id:"session-claimed-22"};
    for(const item of [await f.ask("ledger-agent",{idempotency_key:key(),task:f.parseTask(claimed).data}),
      await f.requestApproval("ledger-agent",{idempotency_key:key(),task:f.parseTask({...claimed,task_id:uuid(23)}).data})]){
      for(const view of [item,await f.get(item.request_id)])
        assert.deepEqual(view.task.principals,{orchestrator_principal_id:null,origin_principal_id:null,filer_principal_id:null});
      const [row]=(await f.query(`SELECT orchestrator_principal_id,origin_principal_id,filer_principal_id FROM human_inbox_task_links
        WHERE request_id=$1`,[item.request_id])).rows;
      assert.deepEqual({...row},{orchestrator_principal_id:null,origin_principal_id:null,filer_principal_id:null});
    }
  });
  await check("legacy items carry no lineage in any projection",async()=>{
    const q=await f.ask("ledger-agent",{idempotency_key:key()});
    assert.equal(Object.hasOwn(q,"task"),false);assert.equal(Object.hasOwn(await f.get(q.request_id),"task"),false);
    assert.equal(Object.hasOwn((await f.list()).items.find(i=>i.request_id===q.request_id),"task"),false);
  });
  await check("lineage round-trips on questions and approvals with work-groups join keys",async()=>{
    const lineage={task_id:uuid(11).toUpperCase(),task_group_id:uuid(12),work_group_id:"wg_explicit_task_"+"c".repeat(32),orchestrator_id:"orchestrator-agent",
      ledger_origin_source:"claude-code",ledger_origin_session_id:"session-contract-13",origin_agent_id:"origin-agent",origin_registration_ref:"reg_contract",
      prs:[{repository:"acme/web",number:7,relation:"owner"},{repository:"acme/api",number:9,relation:"mention"}]};
    const q=await f.ask("ledger-agent",{idempotency_key:key(),task:f.parseTask(lineage).data});
    const a=await f.requestApproval("ledger-agent",{idempotency_key:key(),task:f.parseTask({...lineage,task_id:uuid(14)}).data});
    for(const [item,kind,id] of [[q,"question",uuid(11)],[a,"approval",uuid(14)]]){
      for(const view of [item,await f.get(item.request_id),(await f.list()).items.find(i=>i.request_id===item.request_id),
        (await f.legacyList()).items.find(i=>i.request_id===item.request_id)]){
        assert.equal(view.task.task_id,id);assert.equal(view.task.task_group_id,uuid(12));assert.equal(view.task.work_group_id,"wg_explicit_task_"+"c".repeat(32));
        assert.equal(view.task.orchestrator_id,"orchestrator-agent");assert.equal(view.task.ledger_origin_session_id,"session-contract-13");assert.equal(view.task.ledger_origin_source,"claude-code");
        assert.equal(view.task.origin_agent_id,"origin-agent");assert.equal(view.task.origin_registration_ref,"reg_contract");
        assert.deepEqual(view.task.prs,lineage.prs);assert.equal(view.task.dedupe_key,null);assert.equal(view.task.escalation,null);
        assert.deepEqual(view.task.decisions,[{id:item.request_id,owner:f.owner.ownerUserId,action:kind,status:"pending",resolution:null,evidence:[{kind:"owner_inbox_request",request_id:item.request_id}]}]);
      }
    }
    // The ledger's claim never becomes the verified top-level origin attestation.
    assert.equal((await f.get(q.request_id)).origin_session_id ?? null,null);
    await f.decide(a.request_id,"deny");
    assert.deepEqual((await f.get(a.request_id)).task.decisions,[{id:a.request_id,owner:f.owner.ownerUserId,action:"approval",status:"resolved",resolution:"denied",evidence:[{kind:"owner_inbox_request",request_id:a.request_id}]}]);
  });
  await check("an open dedupe key returns its holder and redacts another identity's item",async()=>{
    const dedupe_key=key(),lineage=task({dedupe_key}),before=await pendingQuestions();
    const first=await f.ask("ledger-agent",{idempotency_key:key(),question:"Holder question?",task:lineage});
    const again=await f.ask("ledger-agent",{idempotency_key:key(),question:"Different text",task:lineage});
    assert.equal(again.request_id,first.request_id);assert.equal(again.deduplicated,true);assert.equal(again.question,"Holder question?");
    const foreign=await f.ask("other-ledger-agent",{idempotency_key:key(),question:"Foreign",task:lineage});
    assert.equal(foreign.request_id,first.request_id);assert.equal(foreign.deduplicated,true);assert.equal(foreign.task.dedupe_key,dedupe_key);
    for(const hidden of ["question","requester","answer"])assert.equal(Object.hasOwn(foreign,hidden),false,hidden);
    assert.equal(await pendingQuestions(),before+1);
    await assert.rejects(f.requestApproval("ledger-agent",{idempotency_key:key(),task:lineage}),error("dedupe_kind_conflict",409));
  });
  await check("a dedupe hit is replayed by the caller's own key after the holder settles",async()=>{
    // Questions: another identity's submission answered by the holder keeps answering with it once it is answered.
    const lineage=task({dedupe_key:key()}),firstKey=key(),secondKey=key();
    const first=await f.ask("ledger-agent",{idempotency_key:firstKey,task:lineage});
    const second=await f.ask("other-agent",{idempotency_key:secondKey,task:lineage});
    assert.equal(second.request_id,first.request_id);assert.equal(second.deduplicated,true);
    await f.decide(first.request_id,"answer","main");
    const retried=await f.ask("other-agent",{idempotency_key:secondKey,task:lineage});
    assert.equal(retried.request_id,first.request_id);assert.equal(retried.deduplicated,true);assert.equal(retried.status,"answered");
    assert.equal(Object.hasOwn(retried,"question"),false);assert.equal(Object.hasOwn(retried,"answer"),false);
    await assert.rejects(f.ask("other-agent",{idempotency_key:secondKey,question:"Which tag?",task:lineage}),error("idempotency_conflict",409));
    const fresh=await f.ask("other-agent",{idempotency_key:key(),task:lineage});
    assert.notEqual(fresh.request_id,first.request_id);assert.notEqual(fresh.deduplicated,true);
    // The holder's own identity under a second key gets its full item back, answer included.
    const own=task({dedupe_key:key()}),ownFirst=await f.ask("ledger-agent",{idempotency_key:key(),task:own}),ownKey=key();
    assert.equal((await f.ask("ledger-agent",{idempotency_key:ownKey,task:own})).request_id,ownFirst.request_id);
    await f.decide(ownFirst.request_id,"answer","release");
    const ownRetry=await f.ask("ledger-agent",{idempotency_key:ownKey,task:own});
    assert.equal(ownRetry.request_id,ownFirst.request_id);assert.equal(ownRetry.answer,"release");assert.equal(ownRetry.deduplicated,true);
    // Approvals: the same, keyed by the caller's idempotency key.
    const approvalLineage=task({dedupe_key:key()}),approvalKey=key();
    const held=await f.requestApproval("ledger-agent",{idempotency_key:key(),task:approvalLineage});
    const hit=await f.requestApproval("other-agent",{idempotency_key:approvalKey,task:approvalLineage});
    assert.equal(hit.request_id,held.request_id);assert.equal(hit.deduplicated,true);
    await f.decide(held.request_id,"deny");
    const again=await f.requestApproval("other-agent",{idempotency_key:approvalKey,task:approvalLineage});
    assert.equal(again.request_id,held.request_id);assert.equal(again.deduplicated,true);assert.equal(again.status,"denied");
    await assert.rejects(f.requestApproval("other-agent",{idempotency_key:approvalKey,expires_in_minutes:30,task:approvalLineage}),
      error("idempotency_conflict",409));
    const next=await f.requestApproval("other-agent",{idempotency_key:key(),task:approvalLineage});
    assert.notEqual(next.request_id,held.request_id);
  });
  await check("idempotent replay resolves before dedupe and compares lineage",async()=>{
    const dedupe_key=key(),idempotency_key=key(),lineage=task({dedupe_key});
    const first=await f.ask("ledger-agent",{idempotency_key,task:lineage});
    const replay=await f.ask("ledger-agent",{idempotency_key,task:lineage});
    assert.equal(replay.request_id,first.request_id);assert.equal(replay.deduplicated,undefined);
    await assert.rejects(f.ask("ledger-agent",{idempotency_key,task:{...lineage,orchestrator_id:"someone-else"}}),error("idempotency_conflict",409));
    await assert.rejects(f.ask("ledger-agent",{idempotency_key}),error("idempotency_conflict",409));
    const approvalKey=key(),approvalLineage=task({dedupe_key:key()});
    const approval=await f.requestApproval("ledger-agent",{idempotency_key:approvalKey,task:approvalLineage});
    const approvalReplay=await f.requestApproval("ledger-agent",{idempotency_key:approvalKey,task:approvalLineage});
    assert.equal(approvalReplay.request_id,approval.request_id);assert.equal(approvalReplay.deduplicated,undefined);
    await assert.rejects(f.requestApproval("ledger-agent",{idempotency_key:approvalKey}),error("idempotency_conflict",409));
  });
  await check("every terminal transition releases the key once",async()=>{
    for(const end of ["answer","approve","deny","cancel","expire"]){
      const dedupe_key=key(),lineage=task({dedupe_key}),approval=end==="approve"||end==="deny";
      const open=lineage=>approval?f.requestApproval("ledger-agent",{idempotency_key:key(),task:lineage,expires_in_minutes:1})
        :f.ask("ledger-agent",{idempotency_key:key(),task:lineage,expires_in_minutes:1});
      const first=await open(lineage);
      if(end==="cancel")await f.cancel(first.request_id,"ledger-agent");
      else if(end==="expire")f.advance(60_001);
      else await f.decide(first.request_id,end,end==="answer"?"private ledger answer":undefined);
      const next=await open(lineage);
      assert.notEqual(next.request_id,first.request_id,end);assert.equal(next.deduplicated,undefined,end);
      const links=(await f.query(`SELECT request_id,dedupe_released_at FROM human_inbox_task_links
        WHERE workspace_id=$1 AND owner_user_id=$2 AND dedupe_key=$3 ORDER BY created_at,request_id`,
      [f.owner.workspaceId,f.owner.ownerUserId,dedupe_key])).rows;
      assert.equal(links.length,2,end);
      assert.ok(links.find(l=>l.request_id===first.request_id).dedupe_released_at,end);
      assert.equal(links.find(l=>l.request_id===next.request_id).dedupe_released_at,null,end);
    }
  });

  // Hook 2: controllers, auto-resolve and dismiss.
  const group=uuid(9001),otherGroup=uuid(9002);
  const resolution=(extra={})=>({resolution:"auto_resolved",reason:"agent_recovered",evidence_ref:"ledger:heartbeat/1",idempotency_key:key(),...extra});
  const linked=(agent="task-agent",extra={})=>f.ask(agent,{idempotency_key:key(),task:task({task_group_id:group,orchestrator_id:"orchestrator",...extra})});
  await check("resolution input requires a reason and evidence",async()=>{
    for(const bad of [{...resolution(),evidence_ref:undefined},{...resolution(),reason:"other"},{...resolution(),reason:"owner_dismissed"},
      {...resolution(),resolution:"approved"},{...resolution(),extra:true}])assert.equal(f.parseResolve(bad).success,false,JSON.stringify(bad));
    assert.equal(f.parseResolve(resolution({reason:"other",reason_detail:"ledger says done"})).success,true);
  });
  await check("controllers are owner-managed, repeat-safe and revocable",async()=>{
    const first=await f.grant("controller-probe","orchestrator",group),again=await f.grant("controller-probe","orchestrator",group);
    assert.equal(again.controller_id,first.controller_id);assert.match(first.controller_id,/^itc_[a-f0-9]{32}$/u);
    assert.ok((await f.controllers()).controllers.some(c=>c.controller_id===first.controller_id));
    assert.ok((await f.revokeController(first.controller_id)).revoked_at);
    assert.equal((await f.controllers()).controllers.some(c=>c.controller_id===first.controller_id),false);
    assert.notEqual((await f.grant("controller-probe","orchestrator",group)).controller_id,first.controller_id);
  });
  await check("only the requester and the owner's scoped controllers may resolve, without an existence oracle",async()=>{
    const q=await linked(),unlinked=await f.ask("task-agent",{idempotency_key:key()});
    for(const agent of ["stranger","orchestrator","reconciler"])await assert.rejects(f.resolve(agent,q.request_id,resolution()),error("not_found",404),agent);
    await assert.rejects(f.resolve("stranger","huq_missingrequest01",resolution()),error("not_found",404));
    await f.grant("orchestrator","orchestrator",otherGroup);
    await assert.rejects(f.resolve("orchestrator",q.request_id,resolution()),error("not_found",404));
    await f.grant("named-elsewhere","orchestrator",group);
    await assert.rejects(f.resolve("named-elsewhere",q.request_id,resolution()),error("not_found",404));
    // Fail-closed (T2273): the card's claimed orchestrator_id confers nothing, even to a registered orchestrator.
    const scoped=await f.grant("orchestrator","orchestrator",group);
    await assert.rejects(f.resolve("orchestrator",q.request_id,resolution()),error("not_found",404));
    const own=await f.ask("orchestrator",{idempotency_key:key(),task:task({task_group_id:group,orchestrator_id:"orchestrator"})});
    assert.equal((await f.resolve("orchestrator",own.request_id,resolution())).resolution.actor_kind,"requester");
    assert.equal((await f.resolve("task-agent",q.request_id,resolution())).resolution.actor_kind,"requester");
    const reconciler=await f.grant("reconciler","reconciler",null),r=await linked();
    await assert.rejects(f.resolve("reconciler",unlinked.request_id,resolution()),error("not_found",404));
    assert.equal((await f.resolve("reconciler",r.request_id,resolution())).resolution.actor_kind,"reconciler");
    assert.equal((await f.resolve("task-agent",unlinked.request_id,resolution())).resolution.actor_kind,"requester");
    await f.revokeController(reconciler.controller_id);await f.revokeController(scoped.controller_id);
    const after=await linked();
    await assert.rejects(f.resolve("reconciler",after.request_id,resolution()),error("not_found",404));
    await assert.rejects(f.resolve("orchestrator",after.request_id,resolution()),error("not_found",404));
    await f.grant("reconciler","reconciler",null);
  });
  await check("a replay returns the recorded outcome and any other replay conflicts",async()=>{
    const q=await linked(),body=resolution();
    const first=await f.resolve("reconciler",q.request_id,body),again=await f.resolve("reconciler",q.request_id,body);
    assert.equal(first.replayed,false);assert.equal(again.replayed,true);assert.deepEqual(again.resolution,first.resolution);
    for(const change of [{evidence_ref:"ledger:other"},{idempotency_key:key()},{resolution:"dismissed"},{reason:"pr_unblocked"}])
      await assert.rejects(f.resolve("reconciler",q.request_id,{...body,...change}),error("resolution_conflict",409));
    await assert.rejects(f.resolve("task-agent",q.request_id,body),error("resolution_conflict",409));
  });
  await check("a human decision, an origin cancel or an expiry is never overwritten",async()=>{
    const answered=await linked();await f.decide(answered.request_id,"answer","private resolution answer");
    await assert.rejects(f.resolve("reconciler",answered.request_id,resolution()),error("already_decided",409));
    assert.equal((await f.get(answered.request_id)).answer,"private resolution answer");
    const approved=await f.requestApproval("task-agent",{idempotency_key:key(),task:task({task_group_id:group})});
    await f.decide(approved.request_id,"approve");
    await assert.rejects(f.resolve("reconciler",approved.request_id,resolution()),error("already_decided",409));
    assert.equal((await f.get(approved.request_id)).status,"approved");
    const cancelled=await linked();await f.cancel(cancelled.request_id,"task-agent");
    await assert.rejects(f.resolve("reconciler",cancelled.request_id,resolution()),error("already_decided",409));
    assert.equal((await f.get(cancelled.request_id)).task.resolution,null);
    assert.equal((await f.get(cancelled.request_id)).task.decisions[0].resolution,"cancelled");
    const expiring=await f.ask("task-agent",{idempotency_key:key(),expires_in_minutes:1,task:task({task_group_id:group})});f.advance(60_001);
    await assert.rejects(f.resolve("reconciler",expiring.request_id,resolution()),error("expired",409));
    assert.equal((await f.get(expiring.request_id)).status,"expired");
  });
  await check("resolution cancels with its reason, mints nothing and spends outstanding cards",async()=>{
    const a=await f.requestApproval("task-agent",{idempotency_key:key(),task:task({task_group_id:group})}),before=await f.approvalCount();
    const card=await f.prepare(a.request_id,"approve");
    const resolved=await f.resolve("reconciler",a.request_id,resolution({reason:"pr_unblocked",evidence_ref:"https://github.example.test/acme/web/pull/7"}));
    assert.equal(resolved.status,"cancelled");assert.equal(resolved.task.resolution.reason,"pr_unblocked");
    await assert.rejects(f.confirm(a.request_id,card),error("already_decided",409));
    assert.equal(await f.approvalCount(),before);
    const view=await f.get(a.request_id);
    assert.equal(view.status,"cancelled");assert.equal(view.approval_id,null);assert.equal(view.task.resolution.resolution,"auto_resolved");
    assert.deepEqual(view.task.decisions,[{id:a.request_id,owner:f.owner.ownerUserId,action:"approval",status:"resolved",resolution:"auto_resolved",evidence:[{kind:"owner_inbox_request",request_id:a.request_id}]}]);
    assert.equal((await f.list()).items.some(i=>i.request_id===a.request_id),false);
  });
  await check("racing human confirmation and resolution have exactly one winner",async()=>{
    for(let i=0;i<4;i++){
      const a=await f.requestApproval("task-agent",{idempotency_key:key(),task:task({task_group_id:group})}),before=await f.approvalCount();
      const card=await f.prepare(a.request_id,"approve");
      const results=await Promise.allSettled([f.confirm(a.request_id,card),f.resolve("reconciler",a.request_id,resolution())]);
      assert.equal(results.filter(r=>r.status==="fulfilled").length,1);
      assert.equal(results.find(r=>r.status==="rejected").reason.status,409);
      const status=(await f.get(a.request_id)).status;
      assert.equal(await f.approvalCount(),before+(status==="approved"?1:0));
      assert.ok(status==="approved"||status==="cancelled");
    }
  });
  await check("origin-only cancel is unchanged and owner dismissal needs no evidence",async()=>{
    const q=await linked();
    await assert.rejects(f.cancel(q.request_id,"reconciler"),error("not_found",404));
    const dismissed=await f.dismiss(q.request_id,{idempotency_key:key(),reason_detail:"not needed"});
    assert.equal(dismissed.resolution.resolution,"dismissed");assert.equal(dismissed.resolution.reason,"owner_dismissed");
    assert.equal(dismissed.resolution.actor_kind,"owner");assert.equal(dismissed.resolution.evidence_ref,null);
  });
  await check("resolutions and controller changes are audited without answers",async()=>{
    const events=await f.audit();
    for(const event of ["human_inbox.auto_resolved","human_inbox.dismissed","human_inbox.task_controller_granted","human_inbox.task_controller_revoked"])
      assert.ok(events.some(e=>e.event===event),event);
    const resolved=events.find(e=>e.event==="human_inbox.auto_resolved");
    assert.equal(resolved.data.before_status,"pending");assert.equal(resolved.data.after_status,"cancelled");
    assert.ok(resolved.data.evidence_ref);assert.ok(resolved.data.reason);assert.ok(resolved.data.actor_kind);
    assert.equal(JSON.stringify(events).includes("private resolution answer"),false);
  });

  // Hook 3: the transactional outbox, leased delivery, dead letter, replay and feed.
  const eventsFor=async id=>(await f.feed("owner",{limit:500})).events.map(e=>e.event).filter(e=>e.request_id===id);
  const busGroup=uuid(9101);
  const busTask=(extra={})=>task({task_group_id:busGroup,orchestrator_id:"bus-orchestrator",...extra});
  await check("every terminal transition emits exactly one keyed event",async()=>{
    const answered=await f.ask("bus-agent",{idempotency_key:key(),question:"private event question",task:busTask()});
    await f.decide(answered.request_id,"answer","private event answer");
    const approved=await f.requestApproval("bus-agent",{idempotency_key:key(),task:busTask()});await f.decide(approved.request_id,"approve");
    const denied=await f.requestApproval("bus-agent",{idempotency_key:key(),task:busTask()});await f.decide(denied.request_id,"deny");
    const cancelled=await f.ask("bus-agent",{idempotency_key:key(),task:busTask()});await f.cancel(cancelled.request_id,"bus-agent");
    const resolved=await f.requestApproval("bus-agent",{idempotency_key:key(),task:busTask()});
    await f.resolve("bus-agent",resolved.request_id,resolution({reason:"delivery_acked",evidence_ref:"ledger:ack/1"}));
    const dismissed=await f.ask("bus-agent",{idempotency_key:key(),task:busTask()});await f.dismiss(dismissed.request_id,{idempotency_key:key()});
    const expired=await f.ask("bus-agent",{idempotency_key:key(),expires_in_minutes:1,task:busTask()});
    const legacyExpired=await f.requestApproval("bus-agent",{idempotency_key:key(),expires_in_minutes:1,task:busTask()});
    const unlinked=await f.ask("bus-agent",{idempotency_key:key()});await f.decide(unlinked.request_id,"answer","unlinked");
    f.advance(60_001);await f.expireLegacy(legacyExpired.request_id);await f.sweep();await f.sweep();
    for(const [item,type,status] of [[answered,"question.answered","answered"],[approved,"approval.decided","approved"],
      [denied,"approval.decided","denied"],[cancelled,"question.cancelled","cancelled"],[resolved,"approval.resolved","cancelled"],
      [dismissed,"question.dismissed","cancelled"],[expired,"question.expired","expired"],[legacyExpired,"approval.expired","expired"]]){
      const events=await eventsFor(item.request_id);
      assert.equal(events.length,1,type);const [event]=events;
      assert.equal(event.type,type);assert.match(event.event_id,/^hie_[a-f0-9]{48}$/u);assert.equal(event.version,1);
      assert.deepEqual(Object.keys(event).sort(),["decision","event_id","item_kind","occurred_at","outcome","owner_user_id","request_id","task","type","version","workspace_id"]);
      assert.equal(event.workspace_id,f.owner.workspaceId);assert.equal(event.owner_user_id,f.owner.ownerUserId);
      assert.equal(new Date(event.occurred_at).toISOString(),event.occurred_at);
      assert.equal(event.outcome.status,status);assert.equal(event.task.task_id,item.task.task_id);assert.equal(event.task.task_group_id,busGroup);
      assert.equal(event.task.orchestrator_id,"bus-orchestrator");assert.equal(event.item_kind,type.split(".")[0]);
      for(const role of ["orchestrator_principal_id","origin_principal_id","filer_principal_id"])assert.equal(event.task[role],null,role);
      assert.deepEqual(event.decision,{id:event.request_id,owner:f.owner.ownerUserId,action:event.item_kind,status:"resolved",
        resolution:event.outcome.resolution?.resolution??status,evidence:[{kind:"owner_inbox_request",request_id:event.request_id}]});
    }
    assert.deepEqual((await eventsFor(resolved.request_id))[0].outcome.resolution,
      {resolution:"auto_resolved",reason:"delivery_acked",evidence_ref:"ledger:ack/1",actor_kind:"requester"});
    assert.equal((await eventsFor(unlinked.request_id)).length,0);
    const all=JSON.stringify((await f.feed("owner",{limit:500})).events);
    for(const secret of ["private event question","private event answer","acme/web#7",(await f.get(approved.request_id)).approval_id])
      assert.equal(all.includes(secret),false,secret);
  });
  await check("an event commits or rolls back with its state change",async()=>{
    const q=await f.ask("bus-agent",{idempotency_key:key(),task:busTask({dedupe_key:key()})});
    await assert.rejects(f.inRollback(tx=>tx.query("UPDATE human_inbox_questions SET answer='rolled back',answered_at=clock_timestamp() WHERE id=$1",[q.request_id])));
    assert.equal((await eventsFor(q.request_id)).length,0);assert.equal((await f.get(q.request_id)).status,"pending");
    assert.equal((await f.query("SELECT dedupe_released_at FROM human_inbox_task_links WHERE request_id=$1",[q.request_id])).rows[0].dedupe_released_at,null);
  });
  const receiver="bus-receiver";
  await f.grant(receiver,"reconciler",null);await f.grant("bus-muted","reconciler",null,false);await f.grant("bus-elsewhere","orchestrator",uuid(9199));
  const emit=async()=>{const q=await f.ask("bus-agent",{idempotency_key:key(),task:busTask()});await f.cancel(q.request_id,"bus-agent");return q;};
  const drain=async agent=>{for(;;){const c=await f.claim(agent,{limit:100});if(!c.deliveries.length)return;await f.ack(agent,{lease_id:c.lease_id,delivery_ids:c.deliveries.map(d=>d.delivery_id),outcome:"delivered"});}};
  await check("deliveries reach only live, scoped, event-receiving controllers",async()=>{
    await drain(receiver);const q=await emit();
    const claimed=await f.claim(receiver,{limit:100});
    assert.deepEqual(claimed.deliveries.map(d=>d.event.request_id),[q.request_id]);
    assert.match(claimed.lease_id,/^ile_[a-f0-9]{32}$/u);assert.match(claimed.deliveries[0].delivery_id,/^hid_[a-f0-9]{48}$/u);
    assert.equal(claimed.deliveries[0].attempt,1);assert.equal(claimed.deliveries[0].event.type,"question.cancelled");
    for(const agent of ["bus-muted","bus-elsewhere","stranger"])assert.equal((await f.claim(agent)).deliveries.length,0,agent);
    await f.ack(receiver,{lease_id:claimed.lease_id,delivery_ids:[claimed.deliveries[0].delivery_id],outcome:"delivered"});
  });
  await check("leases are exclusive, acknowledgements are fenced and retries back off",async()=>{
    await drain(receiver);await emit();
    const first=await f.claim(receiver,{lease_seconds:30});const id=first.deliveries[0].delivery_id;
    assert.equal((await f.claim(receiver)).deliveries.length,0);
    assert.deepEqual((await f.ack(receiver,{lease_id:first.lease_id,delivery_ids:[id],outcome:"retry"})).acknowledged,[id]);
    assert.equal((await f.claim(receiver)).deliveries.length,0);
    f.advance(2_001);const second=await f.claim(receiver,{lease_seconds:30});
    assert.equal(second.deliveries[0].delivery_id,id);assert.equal(second.deliveries[0].attempt,2);
    f.advance(30_000+4_001);const third=await f.claim(receiver,{lease_seconds:30});
    assert.equal(third.deliveries[0].attempt,3);assert.notEqual(third.lease_id,second.lease_id);
    assert.deepEqual((await f.ack(receiver,{lease_id:second.lease_id,delivery_ids:[id],outcome:"delivered"})).ignored,[id]);
    assert.deepEqual((await f.ack(receiver,{lease_id:second.lease_id,delivery_ids:[id],outcome:"retry"})).ignored,[id]);
    assert.deepEqual((await f.ack("stranger",{lease_id:third.lease_id,delivery_ids:[id],outcome:"delivered"})).ignored,[id]);
    assert.deepEqual((await f.ack(receiver,{lease_id:third.lease_id,delivery_ids:[id],outcome:"delivered"})).acknowledged,[id]);
    assert.deepEqual((await f.ack(receiver,{lease_id:third.lease_id,delivery_ids:[id],outcome:"delivered"})).ignored,[id]);
    f.advance(3_600_000);assert.equal((await f.claim(receiver)).deliveries.length,0);
  });
  await check("a delivery is dead-lettered after ten attempts and replay makes it due again",async()=>{
    await drain(receiver);const q=await emit();let id;
    for(let attempt=1;attempt<=10;attempt++){
      const claimed=await f.claim(receiver,{lease_seconds:30});
      assert.equal(claimed.deliveries.length,1,`attempt ${attempt}`);assert.equal(claimed.deliveries[0].attempt,attempt);
      id=claimed.deliveries[0].delivery_id;f.advance(30_000+900_001);
    }
    const dead=await f.claim(receiver);
    assert.deepEqual(dead.dead_lettered,[id]);assert.equal(dead.deliveries.length,0);
    f.advance(3_600_000);assert.equal((await f.claim(receiver)).deliveries.length,0);
    assert.equal((await f.replay("stranger",{})).replayed,0);
    assert.equal((await f.replay(receiver,{delivery_ids:[id]})).replayed,1);
    const again=await f.claim(receiver);assert.equal(again.deliveries[0].event.request_id,q.request_id);assert.equal(again.deliveries[0].attempt,1);
    await f.ack(receiver,{lease_id:again.lease_id,delivery_ids:[id],outcome:"delivered"});
    assert.equal((await f.replay("owner",{delivery_ids:[id]})).replayed,0);
    assert.equal((await f.replay("owner",{delivery_ids:[id],include_delivered:true})).replayed,1);
    assert.equal((await f.claim(receiver)).deliveries[0].delivery_id,id);
    assert.ok((await f.audit()).some(e=>e.event==="human_inbox.task_event_dead_lettered"));
    assert.ok((await f.audit()).some(e=>e.event==="human_inbox.task_events_replayed"));
  });
  await check("a revoked controller receives nothing more",async()=>{
    f.advance(3_600_000);await drain(receiver);await emit();
    const grant=(await f.controllers()).controllers.find(c=>c.agent_id===receiver);
    await f.revokeController(grant.controller_id);
    assert.equal((await f.claim(receiver)).deliveries.length,0);
    assert.equal((await f.feed(receiver)).events.length,0);
    await f.grant(receiver,"reconciler",null);
  });
  await check("a departed owner's deliveries never starve a controller and stay out of its feed",async()=>{
    f.advance(3_600_000);await drain(receiver);
    const before=(await f.feed(receiver,{limit:500})).next_cursor;
    const gone=await f.departedOwner(),at=f.clock(),ws=f.owner.workspaceId,grant=`itc_departed_${serial}`;
    // The departed owner's grant, events and due deliveries, all older than the live owner's next event.
    await f.query(`INSERT INTO human_inbox_task_controllers(id,workspace_id,owner_user_id,agent_id,role,receive_events,granted_by_user_id,created_at)
      VALUES($1,$2,$3,$4,'reconciler',true,$3,$5)`,[grant,ws,gone,receiver,at]);
    const goneRequests=[],goneDeliveries=[];
    for(let i=0;i<3;i++){
      const n=serial*10+i,event=`hie_departed_${n}`,request=`huq_departed${String(n).padStart(8,"0")}`,delivery=`hid_${String(n).padStart(48,"0")}`;
      await f.query(`INSERT INTO human_inbox_events(id,workspace_id,owner_user_id,request_id,type,payload,occurred_at)
        VALUES($1,$2,$3,$4,'question.cancelled',$5::jsonb,$6)`,[event,ws,gone,request,JSON.stringify({event_id:event,request_id:request}),at]);
      await f.query(`INSERT INTO human_inbox_event_deliveries(id,event_id,workspace_id,owner_user_id,subscriber_kind,subscriber_id,next_attempt_at,created_at)
        VALUES($1,$2,$3,$4,'controller',$5,$6,$6)`,[delivery,event,ws,gone,receiver,at]);
      goneRequests.push(request);goneDeliveries.push(delivery);
    }
    const q=await emit();
    // A claim of one still reaches the live owner's event: the departed rows are dead-lettered, not left at the head.
    const claimed=await f.claim(receiver,{limit:1});
    assert.deepEqual(claimed.deliveries.map(d=>d.event.request_id),[q.request_id]);
    assert.deepEqual([...claimed.dead_lettered].sort(),[...goneDeliveries].sort());
    await f.ack(receiver,{lease_id:claimed.lease_id,delivery_ids:[claimed.deliveries[0].delivery_id],outcome:"delivered"});
    assert.equal((await f.claim(receiver)).deliveries.length,0);
    const reasons=(await f.audit()).filter(e=>e.event==="human_inbox.task_event_dead_lettered"&&goneDeliveries.includes(e.data.delivery_id));
    assert.deepEqual(reasons.map(e=>e.data.reason),["owner_not_member","owner_not_member","owner_not_member"]);
    // The controller feed skips the departed owner's events, and paging still moves past them.
    const seen=[];
    for(let cursor=before,more=true;more;){const page=await f.feed(receiver,{after:cursor,limit:1});
      seen.push(...page.events.map(e=>e.event.request_id));cursor=page.next_cursor;more=page.more;}
    assert.deepEqual(seen,[q.request_id]);
    assert.ok((await f.feed("owner",{after:before,limit:500})).events.some(e=>e.event.request_id===q.request_id));
    await f.query("UPDATE human_inbox_task_controllers SET revoked_at=$2,revoked_by_user_id=owner_user_id WHERE id=$1",[grant,at]);
  });
  await check("the feed is ordered, scoped and resumable",async()=>{
    const page=await f.feed("owner",{limit:500});
    assert.equal(new Set(page.events.map(e=>e.event.event_id)).size,page.events.length);
    assert.equal(typeof page.next_cursor,"string");
    const tail=await f.feed("owner",{after:page.next_cursor});assert.equal(tail.events.length,0);
    assert.equal(tail.next_cursor,page.next_cursor);
    const q=await emit();const next=await f.feed("owner",{after:page.next_cursor});
    assert.deepEqual(next.events.map(e=>e.event.request_id),[q.request_id]);
    assert.equal((await f.feed("bus-elsewhere",{limit:500})).events.some(e=>e.event.task.task_group_id===busGroup),false);
    assert.ok((await f.feed(receiver,{limit:500})).events.some(e=>e.event.request_id===q.request_id));
    const limited=await f.feed("owner",{limit:1});assert.equal(limited.events.length,1);assert.equal(limited.more,true);
    const rest=await f.feed("owner",{after:limited.next_cursor,limit:500}),whole=await f.feed("owner",{limit:500});
    assert.deepEqual([...limited.events,...rest.events].map(e=>e.event.event_id),whole.events.map(e=>e.event.event_id));
  });

  // Hook 4: orchestrator-filed escalations.
  const escGroup=uuid(9201);
  const escalation=(extra={},taskExtra={})=>({escalation_kind:"stalled_task",question:"Task stalled: no heartbeat for 30 minutes",severity:"urgent",
    idempotency_key:key(),task:{task_id:uuid(9300+serial),task_group_id:escGroup,ledger_origin_source:"codex",ledger_origin_session_id:"wedged-session-9401",
      origin_agent_id:"wedged-agent",origin_registration_ref:"reg_wedged_foreign_workspace",...taskExtra},...extra});
  await check("only the owner's live controllers for the task's group file escalations",async()=>{
    await assert.rejects(f.file("esc-stranger",escalation()),error("not_a_task_controller",403));
    await f.grant("esc-orchestrator","orchestrator",uuid(9202));
    await assert.rejects(f.file("esc-orchestrator",escalation()),error("not_a_task_controller",403));
    await f.grant("esc-orchestrator","orchestrator",escGroup);
    assert.equal((await f.file("esc-orchestrator",escalation())).kind,"question");
    const revoked=await f.grant("esc-revoked","reconciler",null);await f.revokeController(revoked.controller_id);
    await assert.rejects(f.file("esc-revoked",escalation()),error("not_a_task_controller",403));
    for(const bad of [{...escalation(),escalation_kind:"other"},{...escalation(),task:undefined},{...escalation(),question:""},
      {...escalation(),expires_in_minutes:1441}])assert.equal(f.parseEscalation(bad).success,false);
  });
  await check("the filer is the requester and the unreachable task agent stays lineage only",async()=>{
    const card=await f.file("esc-orchestrator",escalation());
    assert.equal(card.requester.agent_id,"esc-orchestrator");assert.equal(card.status,"pending");
    for(const view of [card,await f.get(card.request_id),(await f.list()).items.find(i=>i.request_id===card.request_id)]){
      assert.equal(view.kind,"question");
      assert.deepEqual(view.task.escalation,{kind:"stalled_task",filed_by:{agent_id:"esc-orchestrator",name:card.requester.name}});
      assert.equal(view.task.origin_agent_id,"wedged-agent");assert.equal(view.task.origin_registration_ref,"reg_wedged_foreign_workspace");
      assert.equal(view.task.ledger_origin_session_id,"wedged-session-9401");assert.equal(view.task.orchestrator_id,"esc-orchestrator");
      assert.equal(view.task.dedupe_key,`stalled_task:${view.task.task_id}`);
      assert.equal(view.task.decisions[0].action,"escalation");
      // The filer is authenticated, but its agent id is not yet a proven principal (T2273).
      assert.deepEqual(view.task.principals,{orchestrator_principal_id:null,origin_principal_id:null,filer_principal_id:null});
    }
    assert.ok(Date.parse(card.expires_at)-Date.parse(card.created_at)===3_600_000);
    await assert.rejects(f.cancel(card.request_id,"wedged-agent"),error("not_found",404));
    await assert.rejects(f.resolve("wedged-agent",card.request_id,resolution()),error("not_found",404));
    const filed=(await f.audit()).filter(e=>e.event==="human_inbox.requested"&&e.data.request_id===card.request_id);
    assert.equal(filed.length,1);assert.equal(filed[0].data.escalation_kind,"stalled_task");
    assert.equal(filed[0].data.filed_by,"esc-orchestrator");assert.equal(filed[0].data.origin_agent_id,"wedged-agent");
    assert.equal(filed[0].data.task_id,card.task.task_id);
  });
  await check("one open card per task and kind, shared with the reconciler",async()=>{
    const first=await f.file("esc-orchestrator",escalation({},{task_id:uuid(9501)}));
    const again=await f.file("esc-orchestrator",escalation({question:"Still stalled"},{task_id:uuid(9501)}));
    assert.equal(again.request_id,first.request_id);assert.equal(again.deduplicated,true);
    const delivery=await f.file("esc-orchestrator",escalation({escalation_kind:"unconfirmed_delivery"},{task_id:uuid(9501)}));
    assert.notEqual(delivery.request_id,first.request_id);
    await f.grant("esc-reconciler","reconciler",null);
    const foreign=await f.file("esc-reconciler",escalation({},{task_id:uuid(9501)}));
    assert.equal(foreign.request_id,first.request_id);assert.equal(foreign.deduplicated,true);assert.equal(Object.hasOwn(foreign,"question"),false);
  });
  await check("a plain question or approval cannot squat or answer an escalation's dedupe key",async()=>{
    const taskId=uuid(9601),stalled=`stalled_task:${taskId}`;
    // The default escalation keys are reserved: a plain item cannot hold one and block or answer the controller's filing.
    for(const dedupe_key of [stalled,`unconfirmed_delivery:${taskId}`]){
      await assert.rejects(f.ask("wedged-agent",{idempotency_key:key(),task:task({task_id:taskId,dedupe_key})}),error("reserved_dedupe_key",409));
      await assert.rejects(f.requestApproval("wedged-agent",{idempotency_key:key(),task:task({task_id:taskId,dedupe_key})}),error("reserved_dedupe_key",409));
    }
    await assert.rejects(f.file("esc-orchestrator",escalation({escalation_kind:"unconfirmed_delivery"},{task_id:taskId,dedupe_key:stalled})),
      error("reserved_dedupe_key",409));
    const card=await f.file("esc-orchestrator",escalation({},{task_id:taskId}));
    assert.notEqual(card.deduplicated,true);assert.equal(card.task.escalation.kind,"stalled_task");assert.equal(card.task.dedupe_key,stalled);
    // A shared custom key answers only the same kind of item, in either order.
    const plainKey=key(),plain=await f.ask("wedged-agent",{idempotency_key:key(),task:task({task_id:uuid(9602),dedupe_key:plainKey})});
    await assert.rejects(f.file("esc-orchestrator",escalation({},{task_id:uuid(9602),dedupe_key:plainKey})),error("dedupe_kind_conflict",409));
    const escKey=key(),esc=await f.file("esc-orchestrator",escalation({},{task_id:uuid(9603),dedupe_key:escKey}));
    await assert.rejects(f.ask("wedged-agent",{idempotency_key:key(),task:task({task_id:uuid(9603),dedupe_key:escKey})}),error("dedupe_kind_conflict",409));
    await assert.rejects(f.file("esc-orchestrator",escalation({escalation_kind:"unconfirmed_delivery"},{task_id:uuid(9603),dedupe_key:escKey})),
      error("dedupe_kind_conflict",409));
    assert.equal((await f.get(plain.request_id)).status,"pending");assert.equal((await f.get(esc.request_id)).status,"pending");
    assert.equal((await f.get(esc.request_id)).task.escalation.kind,"stalled_task");
  });
  await check("escalations follow the question lifecycle and emit escalation events",async()=>{
    await f.grant("esc-listener","reconciler",escGroup);
    const answered=await f.file("esc-orchestrator",escalation());
    await f.decide(answered.request_id,"answer","restart it on another node");
    assert.equal((await f.readQuestion("esc-orchestrator",answered.request_id)).answer,"restart it on another node");
    const recovered=await f.file("esc-orchestrator",escalation({escalation_kind:"unconfirmed_delivery"}));
    await f.resolve("esc-reconciler",recovered.request_id,resolution({reason:"delivery_acked",evidence_ref:"ledger:delivery/9"}));
    const withdrawn=await f.file("esc-orchestrator",escalation());await f.cancel(withdrawn.request_id,"esc-orchestrator");
    const types=Object.fromEntries((await f.claim("esc-listener",{limit:100})).deliveries.map(d=>[d.event.request_id,d.event]));
    assert.equal(types[answered.request_id].type,"escalation.answered");
    assert.equal(types[recovered.request_id].type,"escalation.resolved");
    assert.equal(types[recovered.request_id].task.escalation_kind,"unconfirmed_delivery");
    assert.equal(types[withdrawn.request_id].type,"escalation.cancelled");
    assert.equal(types[answered.request_id].task.origin_agent_id,"wedged-agent");
    assert.equal(JSON.stringify(types).includes("restart it on another node"),false);
  });
  await check("a dedupe replay older than 30 days is kept while its request is pending, and pruned once it settles",async()=>{
    const lineage=task({dedupe_key:key()}),replayKey=key();
    const first=await f.ask("ledger-agent",{idempotency_key:key(),task:lineage});
    assert.equal((await f.ask("other-agent",{idempotency_key:replayKey,task:lineage})).request_id,first.request_id);
    const kept=async()=>(await f.query("SELECT count(*)::int AS n FROM human_inbox_dedupe_replays WHERE request_id=$1",[first.request_id])).rows[0].n;
    // Aged past retention while its holder is still pending: the sweep keeps it, so a retry still replays the holder.
    await f.query("UPDATE human_inbox_dedupe_replays SET created_at=created_at-interval '31 days' WHERE request_id=$1",[first.request_id]);
    await f.sweep();
    assert.equal(await kept(),1);
    assert.equal((await f.ask("other-agent",{idempotency_key:replayKey,task:lineage})).request_id,first.request_id);
    await f.decide(first.request_id,"answer","main");
    await f.sweep();
    assert.equal(await kept(),0);
  });
  // Last: it moves the clock 31 days.
  await check("a dedupe replay is kept 30 days after it is recorded and while its request is pending, then pruned by the sweep",async()=>{
    const lineage=task({dedupe_key:key()}),replayKey=key();
    const first=await f.ask("ledger-agent",{idempotency_key:key(),task:lineage});
    assert.equal((await f.ask("other-agent",{idempotency_key:replayKey,task:lineage})).request_id,first.request_id);
    await f.decide(first.request_id,"answer","main");
    f.advance(29*86_400_000);await f.sweep();
    assert.equal((await f.ask("other-agent",{idempotency_key:replayKey,task:lineage})).request_id,first.request_id);
    f.advance(2*86_400_000);
    const swept=await f.sweep();assert.ok(typeof swept.dedupe_replays_pruned==="number"&&swept.dedupe_replays_pruned>=1);
    const after=await f.ask("other-agent",{idempotency_key:replayKey,task:lineage});
    assert.notEqual(after.request_id,first.request_id);assert.notEqual(after.deduplicated,true);
  });
  return checked;
}
