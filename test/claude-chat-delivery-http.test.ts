import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { routesFixture } from "./claude-chat-routes.fixture.js";

test("certain non-delivery retries the original quiet inbox message without ACK or stale dispatch authority",async t=>{
  const f=await routesFixture(t),personal=await f.controlStore.issueDesktopSession({...f.controlOwner,tokenFamilyId:randomUUID()});
  const route=await f.routes.bind(f.owner,f.native),message=await f.dm("claude-delivery-test","disposable deferred fixture");
  const prefix=`${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`;
  const headers={authorization:`Bearer ${personal.accessToken}`,"content-type":"application/json"};
  const post=async(action:string,body:unknown)=>{const r=await fetch(`${prefix}/${message.message.id}/${action}`,{method:"POST",headers,body:JSON.stringify(body)});assert.equal(r.status,200);return r.json();};
  const claim=await post("claim",{source_id:"desktop"}),old={source_id:"desktop",attempt_id:claim.claim.attemptId};
  assert.equal((await post("begin",old)).dispatch,true);
  assert.ok(!("timing" in claim));
  const deferred=await post("settle",{...old,outcome:"deferred",includeTiming:true});
  assert.deepEqual(deferred.timing, { transport: "desktop", startedAt: null, acceptedAt: null, fetchedAt: null });
  assert.deepEqual(Object.keys(deferred).sort(),["acknowledged","acknowledgement","retry_at","settled","timing"].sort());
  assert.equal(deferred.settled,true);assert.equal(deferred.acknowledged,false);assert.equal(deferred.acknowledgement,"not_attempted");
  assert.ok(Date.parse(deferred.retry_at)-Date.now()>28_000);
  assert.equal(f.world.pending("claude-delivery-test").length,1);
  assert.equal((await post("begin",old)).dispatch,false);
  assert.equal((await post("settle",{...old,outcome:"delivered"})).settled,false);
  assert.equal((await post("settle",{...old,outcome:"deferred"})).settled,false);
  assert.equal((await post("claim",{source_id:"other"})).claim,null);
  await f.database.query("UPDATE claude_chat_delivery_attempts SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE message_id=$1",[message.message.id]);
  // No new message/wake was added. A finite known-receipt rescan still sees it.
  const page=await fetch(prefix,{headers});assert.equal(page.status,200);
  assert.equal((await page.json()).deliveries[0].message_id,message.message.id);
  const next=await post("claim",{source_id:"other",includeTiming:true});assert.notEqual(next.claim.attemptId,old.attempt_id);
  assert.equal(next.timing.startedAt, null);
  const current={source_id:"other",attempt_id:next.claim.attemptId};assert.equal((await post("begin",current)).dispatch,true);
  assert.equal((await post("settle",{...current,outcome:"uncertain"})).settled,true);
  for(const outcome of ["refused","deferred"])assert.equal((await post("settle",{...current,outcome})).settled,false);
  assert.equal(f.world.pending("claude-delivery-test").length,1);
  const settled = await post("settle", { ...current, outcome: "delivered", includeTiming: true });
  assert.equal(settled.acknowledged, true);
  assert.equal(settled.timing.transport, "desktop");
  assert.ok(settled.timing.startedAt && settled.timing.acceptedAt);
  assert.equal(f.world.pending("claude-delivery-test").length,0);
});

test("delivery can be disabled while retaining identities and routes",async t=>{
  const f=await routesFixture(t),personal=await f.controlStore.issueDesktopSession({...f.controlOwner,tokenFamilyId:randomUUID()});
  await f.routes.bind(f.owner,f.native);
  const url=`${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const get=()=>fetch(url,{headers:{authorization:`Bearer ${personal.accessToken}`}});
  assert.equal((await get()).status,200);
  delete process.env.CLAUDE_CHAT_DELIVERY_ENABLED;
  assert.equal(process.env.CLAUDE_CHAT_IDENTITIES_ENABLED,"true");
  assert.equal((await get()).status,503);
  assert.equal((await f.database.query("SELECT 1 FROM claude_chat_routes")).rows.length,1);
  assert.ok((await f.database.query("SELECT 1 FROM mcp_chat_identities")).rows.length>0);
  process.env.CLAUDE_CHAT_DELIVERY_ENABLED="true";
  assert.equal((await get()).status,200);
});

test("personal unlink remains available while delivery is disabled",async t=>{
  const f=await routesFixture(t),personal=await f.controlStore.issueDesktopSession({...f.controlOwner,tokenFamilyId:randomUUID()});
  const route=await f.routes.bind(f.owner,f.native);
  delete process.env.CLAUDE_CHAT_DELIVERY_ENABLED;
  const url=`${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}`;
  const response=await fetch(url,{method:"DELETE",headers:{authorization:`Bearer ${personal.accessToken}`}});
  assert.equal(response.status,200);
  assert.equal((await f.database.query("SELECT 1 FROM claude_chat_routes")).rows.length,0);
  assert.ok((await f.database.query("SELECT 1 FROM mcp_chat_identities")).rows.length>0);
});

test("inline ACK succeeds after slow credential and route authorization setup", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const msg = await f.dm("claude-delivery-test", "slow setup still acknowledges native delivery");
  const url = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries/${msg.message.id}`;
  const post = async (action: string, body: unknown) => {
    const response = await fetch(url + "/" + action, { method: "POST", headers: {
      authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" }, body: JSON.stringify(body) });
    assert.equal(response.status, 200);
    return response.json();
  };
  const claim = await post("claim", { source_id: "desktop" });
  const attempt = { source_id: "desktop", attempt_id: claim.claim.attemptId };
  assert.equal((await post("begin", attempt)).dispatch, true);
  const query = f.database.query.bind(f.database), transaction = f.database.transaction.bind(f.database);
  let credentials = 0, authorizations = 0;
  f.database.query = (async (sql: string, params?: unknown[]) => {
    if (sql.includes("p.token_ciphertext,p.relaygate_agent_id")) { credentials++; await delay(180); }
    return query(sql, params);
  }) as typeof f.database.query;
  f.database.transaction = async (run, signal) => transaction(async tx => run({ exec: sql => tx.exec(sql),
    query: (async (sql: string, params?: unknown[]) => {
      if (sql.includes("FROM claude_chat_routes") && sql.includes("FOR SHARE")) { authorizations++; await delay(180); }
      return tx.query(sql, params);
    }) as typeof tx.query,
  }), signal);
  f.messaging.onRequest = async path => { if (/\/deliveries\/[^/]+\/ack$/.test(path)) await delay(650); };
  assert.deepEqual(await post("settle", { ...attempt, outcome: "delivered" }), {settled:true,acknowledged:true,acknowledgement:"acknowledged"});
  assert.ok(credentials > 0 && authorizations > 0);
  assert.equal(f.world.pending("claude-delivery-test").length, 0);
});

test("personal Desktop HTTP routing reads only its hosted inbox and fences competing dispatches and acknowledgements", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request = async (method: string, suffix = "", body?: unknown, token = personal.accessToken) => {
    const response = await fetch(f.base + path + suffix, { method, headers: {
      authorization: `Bearer ${token}`, "content-type": "application/json",
    }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const mcp = await f.anotherConnection();
  assert.ok([401, 403].includes((await request("GET", "", undefined, mcp.token)).status));
  process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "false";
  try { assert.equal((await request("GET")).status, 503); }
  finally { process.env.CLAUDE_CHAT_IDENTITIES_ENABLED = "true"; }
  const inventory = await request("GET");
  assert.equal(inventory.status, 200);
  assert.ok(inventory.body.targets.some((target: { identity_id: string }) => target.identity_id === f.target.identity_id));
  assert.deepEqual(inventory.body.routes, []);
  const input = { identity_id: f.target.identity_id, native_organization_id: f.native.nativeOrganizationId,
    native_session_id: f.native.nativeSessionId, confirmed: true };
  assert.equal((await request("PUT", "", { ...input, confirmed: false })).status, 400);
  assert.equal((await request("PUT", "", { ...input, assert_actor: f.scope.relayAgentId })).status, 400);
  const bound = await request("PUT", "", input);
  assert.equal(bound.status, 201, JSON.stringify(bound.body));
  assert.equal((await request("PUT", "", input)).status, 409);
  const route = bound.body.route;
  assert.ok([401,403].includes((await request("GET", `/${route.id}/events`, undefined, mcp.token)).status));
  assert.equal((await request("POST", `/${route.id}/events`, {})).status, 405);
  assert.ok(!JSON.stringify(bound.body).includes("ciphertext"));
  const msg = await f.dm("claude-delivery-test", "native inbox HTTP proof");
  const prefix = `/${route.id}/deliveries`;
  const deliveries = await request("GET", prefix);
  assert.equal(deliveries.status, 200, JSON.stringify(deliveries.body));
  assert.equal(deliveries.body.deliveries[0].message_id, msg.message.id);
  assert.equal(deliveries.body.deliveries[0].text, "native inbox HTTP proof");
  const item = `${prefix}/${msg.message.id}`;
  const a = await request("POST", item + "/claim", { source_id: "desktop-a" });
  assert.equal(a.status, 200, JSON.stringify(a.body));
  assert.equal(a.body.claim.state, "claimed");
  const b = await request("POST", item + "/claim", { source_id: "desktop-b" });
  assert.equal(b.body.claim, null);
  assert.equal(b.body.existing_state, "claimed");
  assert.ok(Date.parse(b.body.retry_at) > Date.now());
  const start = { source_id: "desktop-a", attempt_id: a.body.claim.attemptId };
  assert.equal((await request("POST", item + "/begin", { ...start, source_id: "desktop-b" })).body.dispatch, false);
  assert.equal((await request("POST", item + "/begin", start)).body.dispatch, true);
  assert.equal((await request("POST", item + "/begin", start)).body.dispatch, false);
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "uncertain" })).body.settled, true);
  assert.equal((await request("POST", item + "/claim", { source_id: "desktop-b" })).body.existing_state, "uncertain");
  await request("GET", prefix);
  assert.equal(f.world.pending("claude-delivery-test").length, 1, "uncertain dispatch does not acknowledge or retry");
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "delivered" })).body.settled, true);
  assert.equal(f.world.pending("claude-delivery-test").length, 0);
  assert.equal((await request("POST", item + "/settle", { ...start, outcome: "delivered" })).body.settled, true);
  assert.deepEqual((await request("GET", prefix)).body.deliveries, []);
  await f.database.query("UPDATE token_sessions SET revoked_at=now() WHERE id=$1", [personal.sessionId]);
  assert.equal((await request("GET", prefix)).status, 401);
  assert.equal((await request("GET", `/${route.id}/events`)).status, 401);
});

test("unlink and delegated Desktop credentials cannot turn a delivery association into another authority", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}`;
  const request = async (method: string, suffix = "", body?: unknown) => {
    const response = await fetch(f.base + path + suffix, { method, headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const beforeNative = (await f.database.query("SELECT * FROM desktop_relay_identities")).rows;
  const msg = await f.dm("claude-delivery-test", "must stay hosted after unlink");
  const claim = await request("POST", `/deliveries/${msg.message.id}/claim`, { source_id: "desktop" });
  assert.equal(claim.status, 200, JSON.stringify(claim.body));
  assert.equal((await request("DELETE")).status, 200);
  assert.equal((await request("POST", `/deliveries/${msg.message.id}/begin`, { source_id: "desktop", attempt_id: claim.body.claim.attemptId })).status, 403);
  assert.equal((await request("GET", "/deliveries")).status, 403);
  assert.equal((await request("GET", "/events")).status, 403);
  assert.equal(f.world.pending("claude-delivery-test").length, 1);
  assert.deepEqual((await f.database.query("SELECT * FROM desktop_relay_identities")).rows, beforeNative);
  await f.database.query("UPDATE token_sessions SET non_personal_sign_in=true WHERE id=$1", [personal.sessionId]);
  assert.equal((await request("DELETE")).status, 403);
});

test("relink recovers a lost delivered acknowledgement without granting another dispatch", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request = async (method: string, suffix: string, body?: unknown) => {
    const response = await fetch(f.base + path + suffix, { method, headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const route = await f.routes.bind(f.owner, f.native);
  const msg = await f.dm("claude-delivery-test", "ack recovery across a route generation");
  const prefix = `/${route.id}/deliveries/${msg.message.id}`;
  const a = await request("POST", prefix + "/claim", { source_id: "desktop-a" });
  const attempt = { source_id: "desktop-a", attempt_id: a.body.claim.attemptId };
  assert.equal((await request("POST", prefix + "/begin", attempt)).body.dispatch, true);
  const pending = f.world.pending("claude-delivery-test");
  f.world.failNext("POST", `/v1/deliveries/${pending[0]!.id}/ack`, 503, { code: "internal_error" });
  assert.deepEqual((await request("POST", prefix + "/settle", { ...attempt, outcome: "delivered" })).body, {settled:true,acknowledged:false,acknowledgement:"pending"});
  assert.equal(f.world.pending("claude-delivery-test").length, 1);
  assert.equal((await request("DELETE", `/${route.id}`)).status, 200);
  const rebound = await f.routes.bind(f.owner, f.native);
  assert.notEqual(rebound.id, route.id);
  const recovered = await request("POST", `/${rebound.id}/deliveries/${msg.message.id}/claim`, { source_id: "desktop-b" });
  assert.equal(recovered.status, 200, JSON.stringify(recovered.body));
  assert.equal(recovered.body.claim, null);
  assert.equal(recovered.body.existing_state, "delivered");
  assert.equal(f.world.pending("claude-delivery-test").length, 0);
  assert.equal((await request("POST", prefix + "/begin", attempt)).status, 403);
});

test("listing repairs failed delivered and refused ACKs independently of the terminal cursor", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const path = `/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request = async (method: string, suffix: string, body?: unknown) => {
    const response = await fetch(f.base + path + suffix, { method, headers: { authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() };
  };
  const route = await f.routes.bind(f.owner, f.native);
  for (const outcome of ["delivered", "refused"]) {
    const msg = await f.dm("claude-delivery-test", "terminal ACK restart recovery");
    const prefix = `/${route.id}/deliveries/${msg.message.id}`;
    const a = await request("POST", prefix + "/claim", { source_id: "desktop" });
    const attempt = { source_id: "desktop", attempt_id: a.body.claim.attemptId };
    await request("POST", prefix + "/begin", attempt);
    const id = f.world.pending("claude-delivery-test")[0]!.id;
    f.world.failNext("POST", `/v1/deliveries/${id}/ack`, 503, { code: "internal_error" });
    assert.deepEqual((await request("POST", prefix + "/settle", { ...attempt, outcome })).body, {settled:true,acknowledged:false,acknowledgement:"pending"});
    f.world.failNext("POST", `/v1/deliveries/${id}/ack`, 503, { code: "internal_error" });
    assert.deepEqual((await request("GET", `/${route.id}/deliveries`)).body.deliveries, []);
    assert.equal(f.world.pending("claude-delivery-test").length, 1);
    await f.database.query("UPDATE claude_chat_delivery_attempts SET next_ack_at=clock_timestamp()-interval '1 second'");
    assert.deepEqual((await request("GET", `/${route.id}/deliveries`)).body.deliveries, []);
    assert.equal(f.world.pending("claude-delivery-test").length, 0);
    assert.equal((await f.database.query<{done:boolean}>("SELECT acknowledged_at IS NOT NULL AS done FROM claude_chat_delivery_attempts WHERE message_id=$1",[msg.message.id])).rows[0]!.done,true);
    const calls=f.world.bodies.length;
    assert.deepEqual((await request("POST",prefix+"/settle",{...attempt,outcome})).body,{settled:true,acknowledged:true,acknowledgement:"acknowledged"});
    await request("POST",prefix+"/claim",{source_id:"desktop"});
    assert.equal(f.world.bodies.length,calls,"terminal duplicates must not call upstream again");
  }
  {
    const msg = await f.dm("claude-delivery-test", "exhausted automatic ACK");
    const prefix = `/${route.id}/deliveries/${msg.message.id}`;
    const claim = await request("POST", prefix + "/claim", { source_id: "desktop" });
    const attempt = { source_id: "desktop", attempt_id: claim.body.claim.attemptId };
    await request("POST", prefix + "/begin", attempt);
    const id = f.world.pending("claude-delivery-test")[0]!.id;
    f.world.failNext("POST", `/v1/deliveries/${id}/ack`, 503, { code: "internal_error" });
    const settle = () => request("POST", prefix + "/settle", { ...attempt, outcome: "delivered" });
    assert.equal((await settle()).body.acknowledgement, "pending");
    await f.database.query(
      "UPDATE claude_chat_delivery_attempts SET ack_attempts=12,next_ack_at='infinity' WHERE message_id=$1",
      [msg.message.id]);
    const backlog = async () => (await request("GET", `/${route.id}/deliveries`)).body.acknowledgements;
    const exhausted = await backlog();
    assert.equal(exhausted.pending, 1);
    assert.equal(exhausted.retry_exhausted, 1);
    assert.equal(f.world.pending("claude-delivery-test").length, 1);
    assert.deepEqual((await settle()).body, { settled: true, acknowledged: true, acknowledgement: "acknowledged" });
    assert.equal(f.world.pending("claude-delivery-test").length, 0);
    const cleared = await backlog();
    assert.equal(cleared.pending, 0);
    assert.equal(cleared.retry_exhausted, 0);
  }
  const msg=await f.dm("claude-delivery-test","unavailable ACK is not success"),prefix=`/${route.id}/deliveries/${msg.message.id}`;
  const claim=await request("POST",prefix+"/claim",{source_id:"desktop"}),attempt={source_id:"desktop",attempt_id:claim.body.claim.attemptId};
  await request("POST",prefix+"/begin",attempt);
  const id=f.world.pending("claude-delivery-test")[0]!.id;
  f.world.failNext("POST",`/v1/deliveries/${id}/ack`,404,{code:"delivery_not_found"});
  assert.deepEqual((await request("POST",prefix+"/settle",{...attempt,outcome:"delivered"})).body,
    {settled:true,acknowledged:false,acknowledgement:"unavailable"});
  const calls=f.world.bodies.length;
  assert.deepEqual((await request("POST",prefix+"/settle",{...attempt,outcome:"delivered"})).body,
    {settled:true,acknowledged:false,acknowledgement:"unavailable"});
  assert.equal((await request("POST",prefix+"/claim",{source_id:"desktop"})).body.claim,null);
  assert.equal(f.world.bodies.length,calls);
});

test("a retained first inbox page cannot hide later Claude deliveries", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const transaction = f.database.transaction.bind(f.database);
  let repairs = 0;
  f.database.transaction = async (run, signal) => transaction(async tx => run({ exec: sql => tx.exec(sql),
    query: (async (sql: string, params?: unknown[]) => {
      if (sql.includes("WITH pending AS")) repairs++;
      return tx.query(sql, params);
    }) as typeof tx.query,
  }), signal);
  for (let i = 0; i < 101; i++) await f.dm("claude-delivery-test", `paged message ${i}`);
  const path = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`;
  const request = async (suffix = "", body?: unknown) => {
    const response = await fetch(path + suffix, { method: body ? "POST" : "GET", headers: {
      authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  };
  const first = await request();
  assert.equal(first.body.deliveries.length, 100);
  const cursor = first.body.next_after_seq;
  assert.ok(Number.isSafeInteger(cursor) && cursor > 0);
  const next = await request(`?after_seq=${cursor}`);
  assert.equal(repairs, 1, "a scan repairs only its first page, not every continuation");
  assert.equal(next.body.deliveries.length, 1);
  assert.equal(next.body.deliveries[0].text, "paged message 100");
  const message = next.body.deliveries[0].message_id;
  assert.equal((await request(`/${message}/claim`, { source_id: "desktop" })).status, 409);
  assert.equal((await request(`/${message}/claim`, { source_id: "desktop", after_seq: next.body.next_after_seq })).status, 409,
    "the page-end cursor must not be used to claim an item from that page");
  const claim = await request(`/${message}/claim`, { source_id: "desktop", after_seq: cursor });
  assert.equal(claim.status, 200, JSON.stringify(claim.body));
  assert.ok(claim.body.claim);
  assert.equal((await request(`/${message}/begin`, { source_id: "desktop", attempt_id: claim.body.claim.attemptId, after_seq: cursor })).body.dispatch, true);
  assert.equal((await request(`?after_seq=${next.body.next_after_seq}`)).body.next_after_seq, null);
  assert.equal((await request("?after_seq=-1")).status, 400);
  assert.equal((await request("?after_seq=1&after_seq=2")).status, 400);
  assert.equal(f.world.pending("claude-delivery-test").length, 101, "pagination does not acknowledge skipped or uncertain messages");
});

test("finite rescans filter terminal messages and begin/settle do not reread the inbox", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const messages = [];
  for (let i = 0; i < 201; i++) messages.push(await f.dm("claude-delivery-test", `terminal-prefix-${i}`));
  await f.database.query(`INSERT INTO claude_chat_delivery_attempts
    (user_id,workspace_id,grant_id,participant_id,relay_workspace_id,relay_agent_id,message_id,
     native_organization_id,native_session_id,association_id,desktop_source_id,attempt_id,state,lease_expires_at,created_at,updated_at)
    SELECT $1,$2,$3,$4,$5,$6,id,$7,$8,$9,'seed',gen_random_uuid(),'uncertain',now(),now(),now()
    FROM jsonb_array_elements_text($10::jsonb) AS id`, [route.user_id,route.workspace_id,route.grant_id,
    route.participant_id,route.relay_workspace_id,route.relay_agent_id,route.native_organization_id,
    route.native_session_id,route.id,JSON.stringify(messages.slice(0,200).map(item => item.message.id))]);
  const path = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`;
  const request = async (suffix = "", body?: unknown) => {
    const response = await fetch(path + suffix, { method: body ? "POST" : "GET", headers: {
      authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  };
  const first = await request();
  assert.deepEqual(first.body.deliveries, []);
  assert.ok(first.body.next_after_seq > 0);
  const second = await request(`?after_seq=${first.body.next_after_seq}`);
  assert.deepEqual(second.body.deliveries, []);
  assert.ok(second.body.next_after_seq > first.body.next_after_seq);
  const fresh = await request(`?after_seq=${second.body.next_after_seq}`);
  assert.equal(fresh.body.deliveries.length, 1);
  assert.equal(fresh.body.deliveries[0].message_id, messages[200]!.message.id);
  const restarted = await request();
  assert.deepEqual(restarted.body.deliveries, [], "a new pushed scan starts from zero and filters terminal IDs");
  assert.equal(restarted.body.next_after_seq, first.body.next_after_seq);
  const messageId = messages[200]!.message.id;
  const claim = await request(`/${messageId}/claim`, { source_id: "desktop", after_seq: second.body.next_after_seq });
  assert.equal(claim.status, 200, JSON.stringify(claim.body));
  const attempt = { source_id: "desktop", attempt_id: claim.body.claim.attemptId };
  f.world.failNext("GET", "/v1/deliveries", 503, { code: "inbox_read_forbidden_in_this_phase" });
  assert.equal((await request(`/${messageId}/begin`, attempt)).body.dispatch, true);
  assert.equal((await request(`/${messageId}/settle`, { ...attempt, outcome: "delivered" })).body.settled, true,
    "the saved upstream delivery ID acknowledges a later-page message without after_seq");
  assert.equal(f.world.pending("claude-delivery-test").length, 200, "uncertain messages remain retained");
  assert.notEqual((await request()).status, 200, "the forced read failure was not consumed by begin or settle");
});

async function ackHttpFixture(t: test.TestContext) {
  const f=await routesFixture(t);
  const personal=await f.controlStore.issueDesktopSession({...f.controlOwner,tokenFamilyId:randomUUID()});
  const route=await f.routes.bind(f.owner,f.native);
  const base=`/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes`;
  const request=async(method:string,suffix:string,body?:unknown)=>{
    const response=await fetch(f.base+base+suffix,{method,headers:{authorization:`Bearer ${personal.accessToken}`,"content-type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})});
    return{status:response.status,body:await response.json()};
  };
  return{...f,route,request};
}

test("a hung old ACK cannot hold a fresh inbox page",async t=>{
  const f=await ackHttpFixture(t), old=await f.dm("claude-delivery-test","old terminal"), fresh=await f.dm("claude-delivery-test","fresh");
  const prefix=`/${f.route.id}/deliveries/${old.message.id}`;
  const claimed=(await f.request("POST",prefix+"/claim",{source_id:"desktop"})).body.claim;
  const attempt={source_id:"desktop",attempt_id:claimed.attemptId};
  await f.request("POST",prefix+"/begin",attempt);
  const id=f.world.pending("claude-delivery-test")[0]!.id;
  f.messaging.onRequest=async path=>{if(path===`/v1/deliveries/${id}/ack`)await new Promise<void>(()=>{});};
  assert.deepEqual((await f.request("POST",prefix+"/settle",{...attempt,outcome:"delivered"})).body,{settled:true,acknowledged:false,acknowledgement:"pending"});
  const start=Date.now();const page=await f.request("GET",`/${f.route.id}/deliveries`);
  assert.ok(Date.now()-start<1500);assert.equal(page.status,200);
  assert.deepEqual(page.body.deliveries.map((x:{message_id:string})=>x.message_id),[fresh.message.id]);
});

test("bounded ACK repair passes 100 absent receipts without starving a newer ACK",async t=>{
  const f=await ackHttpFixture(t), s=f.scope;
  await f.database.query(`INSERT INTO claude_chat_delivery_attempts
    (user_id,workspace_id,grant_id,participant_id,relay_workspace_id,relay_agent_id,message_id,delivery_id,
     native_organization_id,native_session_id,association_id,desktop_source_id,attempt_id,state,lease_expires_at,created_at,updated_at)
    SELECT $1,$2,$3,$4,$5,$6,value::text,'gone-'||value::text,$7,$8,$9,'seed',gen_random_uuid(),'refused',now(),now(),now()
    FROM generate_series(1,100) AS value`,[s.userId,s.workspaceId,s.grantId,s.participantId,s.relayWorkspaceId,s.relayAgentId,s.nativeOrganizationId,s.nativeSessionId,f.route.id]);
  const old=await f.dm("claude-delivery-test","repair after prefix"), fresh=await f.dm("claude-delivery-test","fresh while repair runs");
  const prefix=`/${f.route.id}/deliveries/${old.message.id}`;
  const claimed=(await f.request("POST",prefix+"/claim",{source_id:"desktop"})).body.claim;
  const attempt={source_id:"desktop",attempt_id:claimed.attemptId};await f.request("POST",prefix+"/begin",attempt);
  const id=f.world.pending("claude-delivery-test")[0]!.id;
  f.world.failNext("POST",`/v1/deliveries/${id}/ack`,503);
  assert.equal((await f.request("POST",prefix+"/settle",{...attempt,outcome:"delivered"})).body.acknowledged,false);
  let calls=0;const byId=new Map<string,number>();
  f.messaging.onRequest=async path=>{if(/\/deliveries\/[^/]+\/ack$/.test(path)){calls++;byId.set(path,(byId.get(path)??0)+1);}};
  f.world.failNext("POST","/v1/deliveries/gone-1/ack",503);
  // This checks fairness over 26 pages. A busy runner can otherwise
  // spend the 100 ms start window before the fourth ACK. The deadline tests
  // in claude-chat-acknowledgements.test.ts use the real monotonic clock.
  const start = performance.now();
  t.mock.method(performance, "now", () => start);
  for(let round=0;round<26;round++){
    const before=calls;const page=await f.request("GET",`/${f.route.id}/deliveries`);
    assert.equal(page.status,200);assert.ok(calls-before<=4);
    assert.deepEqual(page.body.deliveries.map((x:{message_id:string})=>x.message_id),[fresh.message.id]);
  }
  assert.equal(byId.get('/v1/deliveries/gone-1/ack'),1);
  assert.ok(!f.world.pending("claude-delivery-test").some(x=>x.id===id));
  assert.equal((await f.database.query<{count:number}>("SELECT count(*)::int AS count FROM claude_chat_delivery_attempts WHERE acknowledged_at IS NOT NULL")).rows[0]!.count,1);
  assert.equal((await f.database.query<{count:number}>("SELECT count(*)::int AS count FROM claude_chat_delivery_attempts WHERE ack_unavailable_at IS NOT NULL AND acknowledged_at IS NULL")).rows[0]!.count,99);
});

test("revocation during ACK repair refuses the already-read fresh page",async t=>{
  const f=await ackHttpFixture(t), old=await f.dm("claude-delivery-test","terminal before revocation");
  const prefix=`/${f.route.id}/deliveries/${old.message.id}`;
  const claimed=(await f.request("POST",prefix+"/claim",{source_id:"desktop"})).body.claim;
  const attempt={source_id:"desktop",attempt_id:claimed.attemptId};
  await f.request("POST",prefix+"/begin",attempt);
  const id=f.world.pending("claude-delivery-test")[0]!.id;
  f.world.failNext("POST",`/v1/deliveries/${id}/ack`,503);
  await f.request("POST",prefix+"/settle",{...attempt,outcome:"delivered"});
  await f.dm("claude-delivery-test","fresh page must stay private");
  f.messaging.onRequest=async path=>{
    if(path===`/v1/deliveries/${id}/ack`) await f.database.query("UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1",[f.scope.grantId]);
  };
  const result=await f.request("GET",`/${f.route.id}/deliveries`);
  assert.equal(result.status,403);
  assert.equal(result.body.deliveries,undefined);
});

test("a rotated current grant sees the original uncertain fence even after the old grant is deleted",async t=>{
  const f=await ackHttpFixture(t), msg=await f.dm("claude-delivery-test","uncertain across authorization");
  const prefix=`/${f.route.id}/deliveries/${msg.message.id}`;
  const claimed=(await f.request("POST",prefix+"/claim",{source_id:"desktop"})).body.claim;
  const attempt={source_id:"desktop",attempt_id:claimed.attemptId};await f.request("POST",prefix+"/begin",attempt);
  await f.request("POST",prefix+"/settle",{...attempt,outcome:"uncertain"});
  await f.request("GET",`/${f.route.id}/deliveries`);
  const next=await f.anotherConnection();
  await f.database.query("UPDATE hosted_relay_participants SET chat_grant_id=$1 WHERE id=$2",[next.grantId,f.scope.participantId]);
  await f.database.query("UPDATE mcp_chat_identities SET grant_id=$1 WHERE id=$2",[next.grantId,f.native.identityId]);
  const route=await f.routes.bind(f.owner,f.native);
  await f.database.query("DELETE FROM mcp_oauth_grants WHERE id=$1",[f.controlOwner.grantId]);
  const result=await f.request("POST",`/${route.id}/deliveries/${msg.message.id}/claim`,{source_id:"other-desktop"});
  assert.equal(result.status,200,JSON.stringify(result.body));
  assert.deepEqual(result.body,{claim:null,existing_state:"uncertain",retry_at:null});
  assert.deepEqual((await f.request("GET",`/${route.id}/deliveries`)).body.deliveries,[]);
  assert.equal(f.world.pending("claude-delivery-test").length,1);
});

test("malformed ordered-page contracts return a sanitized 503",async t=>{
  const f=await ackHttpFixture(t);await f.dm("claude-delivery-test","one");await f.dm("claude-delivery-test","two");
  const handle=f.world.handle;
  f.world.handle=async(...args:Parameters<typeof handle>)=>{
    const response=await handle(...args);
    if(args[0]==="GET"&&args[1]==="/v1/deliveries"&&response?.status===200){
      const data=(response.body as {data:Array<{seq:number}>}).data;data[0]!.seq=2;data[1]!.seq=1;
    }
    return response;
  };
  const response=await f.request("GET",`/${f.route.id}/deliveries`);
  assert.equal(response.status,503);assert.equal(response.body.error,"claude_inbox_unavailable");
});

test("a pushed rescan finds an older reactivated delivery after terminal newer messages", async t => {
  const f = await routesFixture(t);
  const personal = await f.controlStore.issueDesktopSession({ ...f.controlOwner, tokenFamilyId: randomUUID() });
  const route = await f.routes.bind(f.owner, f.native);
  const old = await f.dm("claude-delivery-test", "older temporarily unavailable delivery");
  const hidden = f.world.pending("claude-delivery-test").find(row => row.message.id === old.message.id)!;
  hidden.acked = true; // Simulate a failed row outside the active inbox, preserving its sequence.
  const newer = await f.dm("claude-delivery-test", "newer terminal delivery");
  const path = `${f.base}/api/v1/workspaces/${f.owner.workspaceId}/messaging/claude-chat-routes/${route.id}/deliveries`;
  const request = async (suffix = "", body?: unknown) => {
    const response = await fetch(path + suffix, { method: body ? "POST" : "GET", headers: {
      authorization: `Bearer ${personal.accessToken}`, "content-type": "application/json" },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  };
  const claim = (await request(`/${newer.message.id}/claim`, { source_id: "desktop" })).body.claim;
  const attempt = { source_id: "desktop", attempt_id: claim.attemptId };
  await request(`/${newer.message.id}/begin`, attempt);
  await request(`/${newer.message.id}/settle`, { ...attempt, outcome: "uncertain" });
  const first = await request();
  assert.deepEqual(first.body.deliveries, []);
  assert.ok(first.body.next_after_seq > 0);
  hidden.acked = false; // Reactivation does not allocate a new upstream sequence.
  const rescan = await request();
  assert.deepEqual(rescan.body.deliveries.map((item: {message_id: string}) => item.message_id), [old.message.id]);
  assert.ok((await request(`/${old.message.id}/claim`, { source_id: "desktop" })).body.claim);
});
