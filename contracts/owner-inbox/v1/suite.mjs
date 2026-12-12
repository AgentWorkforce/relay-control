import assert from "node:assert/strict";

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
      calls++;assert.equal(url,origin+"/v1/notifications/owner-inbox");assert.equal(init.redirect,"error");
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
  await check("structured choices bind the selected ID and preserve owner privacy", async () => {
    const choices = [{ id: "main", label: "Use main" }, { id: "next", label: "Use next" }];
    const input = { inbox_version: 1, choices, idempotency_key: "choice-replay" };
    await assert.rejects(f.question({ choices }), error("invalid_choices", 400));
    await assert.rejects(f.question({ inbox_version: 1, choices: [choices[0], choices[0]] }), error("invalid_choices", 400));
    const q = await f.question(input);
    assert.equal((await f.question(input)).request_id, q.request_id);
    await assert.rejects(f.question({ ...input, choices: choices.toReversed() }), f.isQuestionConflict);
    const item = await f.get(q.request_id, "owner");
    assert.deepEqual(item.choices, choices);
    await assert.rejects(f.legacyAnswer(q.request_id, "Use main"), error("confirmation_required", 409));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, "Use main"), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, "absent"), error("invalid_choice", 400));
    await assert.rejects(f.prepare(q.request_id, "owner", "answer", item.action_digest, "Use main", "main"), error("invalid_choice", 400));
    const first = await f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, "main");
    const second = await f.prepare(q.request_id, "owner", "answer", item.action_digest, undefined, "next");
    assert.equal(first.choice_id, "main");
    assert.equal(first.request.action_digest, item.action_digest);
    assert.notEqual(first.action_digest, item.action_digest);
    assert.notEqual(first.action_digest, second.action_digest);
    await assert.rejects(f.confirm(q.request_id, "owner", { ...first, action_digest: second.action_digest }), error("stale_action", 409));
    await f.setChoices(q.request_id, [{ ...choices[0], label: "Updated" }, choices[1]]);
    await assert.rejects(f.confirm(q.request_id, "owner", first), error("stale_action", 409));
    await f.setChoices(q.request_id, choices);
    const settled = await f.confirm(q.request_id, "owner", first);
    assert.equal(settled.choice_id, "main");
    assert.equal(settled.answer, "Use main");
    const polled = await f.pollQuestion(q.request_id);
    assert.equal(polled.choice_id, "main");
    assert.equal(polled.answer, "Use main");
    const reviewed = await f.get(q.request_id, "reviewer");
    assert.equal(Object.hasOwn(reviewed, "choice_id"), false);
    assert.equal(Object.hasOwn(reviewed, "answer"), false);
    await assert.rejects(f.confirm(q.request_id, "owner", second), error("already_decided", 409));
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
