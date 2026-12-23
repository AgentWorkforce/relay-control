import assert from "node:assert/strict";
import test from "node:test";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { saveBatch } from "../src/shepherd/watch-state.js";
import { eventEnvelope, rotatingWakeFixture } from "./chatgpt-events.fixture.js";

async function setup(t: test.TestContext) {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, "all", "work");
  const b = f.binding;
  b.wakeSubscriptionIds!.push(sub.id);
  b.workflow = "pulls";
  const head = "a".repeat(40);
  await f.database.transaction(tx => saveBatch(tx, b, f.clock(), { scan: { errors: [], wrapped: true, next: {},
    items: [{ key: "pull:7", number: 7, branch:"dev", base:"b".repeat(40), head, ci:"passing",
      failedChecks:[], requested:[], unresolved:0, stale:false, ready:false, errors:[] }] } }));
  let seq = 0;
  async function send(expected: number, body = "Current status", fields: Record<string, unknown> = {},
    commentId = 1, sha = head) {
    f.advance();
    const updatedAt = f.clock().toISOString();
    const id = "edit-" + ++seq;
    assert.deepEqual(await f.post(eventEnvelope(b.workspaceId, {
      sourceId:id, occurredAt:updatedAt, summary:"Updated",
      fields:{ repo:b.repo, pullNumber:7, actor:"reviewer", event:"issue_comment", action:"edited", ...fields },
      detail:{ deliveryId:id, text:body, pullRequest:{number:7,headSha:sha,body,updatedAt},
        ...(fields.event === "pull_request" ? {} : {comment:{id:commentId,body,updatedAt}}) },
    })), [202,{queued:expected}],id);
  }
  return { f, b, send };
}

test("observed redundant edits stay in the bound journal without another wake", async t => {
  const {f,b,send} = await setup(t);
  await send(1);
  await send(1); // default off
  b.coalescePrEdits = true;
  await send(0);
  await send(0);
  const recent = await f.tool("get_recent_events", {}, "work");
  assert.equal(recent.events.filter((e:{name:string})=>e.name==="github.pull_request").length,4);
  assert.equal((await f.get(recent.events.at(-1).eventId,"work")).detail.deliveryId,"edit-4");
  await f.worker.deliver();
  assert.equal(f.callbacks.filter(row=>row.path==="/all").length,2);
  await send(0);
  await send(1,"Changed");
  await send(1); // revert
  await send(1,undefined,{},2);
  await send(1,undefined,{actor:"another"},2);
  await send(1,undefined,{event:"pull_request"});
  await send(0,undefined,{event:"pull_request"});
  await send(1,undefined,{event:"pull_request"},1,"c".repeat(40));
  await send(1,undefined,{event:"pull_request"},1,"c".repeat(40));
  await f.deliver("Ordinary DM");
});

test("edits fail open for stale or faulty watches, explicit filters, and decisive or incomplete facts", async t => {
  const {f,b,send} = await setup(t);
  b.coalescePrEdits = true;
  assert.equal(parseShepherds(JSON.stringify([b]))[0]!.coalescePrEdits,true);
  for (const change of [{mode:"lead"},{workflow:"branches"},{wakeSubscriptionIds:undefined}])
    assert.throws(()=>parseShepherds(JSON.stringify([{...b,...change}])));
  for (const fields of [{action:"created"},{action:"synchronize",event:"pull_request"},
    {action:"merged",event:"pull_request"},{action:"closed",event:"pull_request"},
    {event:"pull_request_review"},{event:"pull_request_review_comment"},{pullNumber:9}]) {
    await send(1,undefined,fields);
    await send(1,undefined,fields);
  }
  await send(1,"shortened…");
  await send(1,"shortened…");
  await send(1,undefined,{},0);
  await send(1,undefined,{},0);
  const focused = await f.sub("github.pull_request",{repo:b.repo,pullNumber:7},"focused","work");
  b.wakeSubscriptionIds!.push(focused.id);
  await send(2);
  await send(1);
  await f.database.query("UPDATE shepherd_watch SET fault='incomplete_github_read'");
  await send(2);
  await f.database.query("UPDATE shepherd_watch SET fault=NULL");
  f.advance(13*60_000);
  await send(2);
  await send(2);
});


test("a failed callback, a different repo watch or an expired duplicate window cannot suppress an edit", async t => {
  const {f,b,send} = await setup(t);
  b.coalescePrEdits = true;
  await send(1);
  await f.database.query("UPDATE mcp_chat_event_deliveries SET status='failed' WHERE subscription_id=$1",
    [b.wakeSubscriptionIds![1]]);
  await send(1);
  f.advance(121_000);
  await send(1);
  await send(0);
  b.repoId = "99";
  await send(1);
  b.repoId = "42";
  await f.database.query(`UPDATE shepherd_observations SET evidence=evidence || '{"terminal":{}}'::jsonb`);
  await send(1);
});
