import assert from "node:assert/strict";
import test from "node:test";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { publishedEnvelope, publishedInput, PUBLISHED_WORKSPACE } from "./support/published-mcp-events.js";
import { checkpoint, saveBatch } from "../src/shepherd/watch-state.js";
import { eventEnvelope, rotatingWakeFixture, WEBHOOK_SECRET, DEFAULT_AGENT } from "./chatgpt-events.fixture.js";

async function setup(t: test.TestContext) {
  const f = await rotatingWakeFixture(t, process.env.TEST_DATABASE_URL);
  const sub = await f.sub("github.pull_request", { repo: f.binding.repo }, "all", "work");
  const b = f.binding;
  b.wakeSubscriptionIds!.push(sub.id);
  b.workflow = "pulls";
  const head = "a".repeat(40);
  const item = { key: "pull:7", number: 7, branch:"dev", base:"b".repeat(40), head, ci:"passing" as const,
    failedChecks:[], requested:[], unresolved:0, stale:false, ready:false, errors:[] };
  await f.database.transaction(tx => saveBatch(tx, b, f.clock(), { scan: { errors: [], wrapped: true, next: {}, items: [item] } }));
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
  return { f, b, send, sub, item };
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

for (const move of [null, "renamed", DEFAULT_AGENT])
test("a suppressed undated edit survives " + (move ? "a move to " + move : "late retries before explicit replay"), async t => {
  const { f, b, sub } = await setup(t);
  b.coalescePrEdits = true;
  const edit = (sourceId: string) => eventEnvelope(b.workspaceId, {
    sourceId, occurredAt: null, summary: "Updated",
    fields: { repo: b.repo, pullNumber: 7, actor: "reviewer", event: "issue_comment", action: "edited" },
    detail: { deliveryId: sourceId, text: "same", comment: { id: 1, body: "same" } },
  });
  f.advance();
  assert.deepEqual(await f.post(edit("first")), [202, {queued: 1}]);
  f.advance();
  const suppressed = edit("suppressed");
  assert.deepEqual(await f.post(suppressed), [202, {queued: 0}]);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, 1);
  const marker = await f.database.query(`SELECT d.status,d.disposition,d.attempts,d.send_started_at
    FROM mcp_chat_event_deliveries d JOIN mcp_chat_events e ON e.id=d.event_id
    WHERE d.subscription_id=$1 AND e.payload#>>'{detail,deliveryId}'='suppressed'`, [sub.id]);
  assert.deepEqual(marker.rows, [{status:"failed",disposition:"coalesced_pr_edit",attempts:0,send_started_at:null}]);
  f.advance(121_000);
  if (move) {
    // Only after unenrollment can the same named chat change participants.
    f.shepherds.length = 0;
    await f.name("work", move);
    assert.equal((await f.status(sub.id)).agent_name, move);
  }
  assert.deepEqual(await f.post(suppressed), [202, {queued: 0}]);
  assert.deepEqual((await f.database.query(`SELECT participant_id FROM mcp_chat_events
    WHERE payload#>>'{detail,deliveryId}'='suppressed'`)).rows,[{participant_id: b.participantId}]);
  const replay = await f.rpc("events/subscribe", { name: "github.pull_request", arguments: { repo: b.repo },
    cursor: "0", delivery: { url: "https://connectors.api.openai.com/all", secret: WEBHOOK_SECRET } }, "work");
  assert.equal(replay.id, sub.id);
  await f.worker.deliver();
  assert.equal(f.callbacks.length, move ? 1 : 2);
  assert.deepEqual(await f.post(edit("new")), [202, {queued: 1}]);
});

test("coalesced edits do not degrade health or trigger missed-event wakes, but transport failures do", async t => {
  const { f, b, send, sub } = await setup(t);
  b.coalescePrEdits = true;
  await send(1);
  await send(0);
  const alerts = async () => (await f.database.query(`SELECT payload->'detail'->'failedProviderEventIds' AS ids
    FROM mcp_chat_events WHERE payload->'detail' ? 'failedProviderEventIds'`)).rows;
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{health: "ok", queued: 0}]);
  assert.deepEqual(await alerts(), []);

  const failed = await f.database.query<{event_id: string}>(`UPDATE mcp_chat_event_deliveries
    SET status='failed', attempts=8 WHERE subscription_id=$1 AND status='pending' RETURNING event_id`, [sub.id]);
  assert.equal(failed.rows.length, 1);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{health: "delivery_failed", queued: 1}]);
  assert.deepEqual(await alerts(), [{ids: [failed.rows[0]!.event_id]}]);
  assert.deepEqual(await f.reconciler.runOnce(f.clock()), [{health: "delivery_failed", queued: 0}]);
});

test("published GitHub edits ignore only delivery-derived fallback IDs and update clocks", async t => {
  const { f, b, item } = await setup(t);
  b.coalescePrEdits = true;
  await f.database.query("UPDATE workspaces SET cloud_relay_workspace_id=$2 WHERE id=$1", [b.workspaceId, PUBLISHED_WORKSPACE]);
  let seq = 0;
  for (const kind of ["pull_request", "issue_comment"]) {
    const post = async (queued: number, body: string, ref?: Record<string,string> | "native") => {
      f.advance();
      const updated_at = f.clock().toISOString();
      const html_url = "https://github.com/acme/repo/pull/7";
      const common = { number: 7, title: "Change", html_url, updated_at, user: { login: "author" } };
      const source = publishedInput(kind + ".edited", {
        action: "edited", repository: { full_name: b.repo }, sender: { login: "reviewer" },
        ...(kind === "issue_comment" ? {
          issue: { ...common, body: "Description", pull_request: { url: html_url } },
          comment: { id: 71, body, updated_at, user: { login: "reviewer" }, html_url: html_url + "#issuecomment-71" },
        } : { pull_request: { ...common, body, head: { sha: item.head }, base: { ref: "main" } } }),
      });
      const deliveryId = "edit-" + ++seq;
      const { wire, entry, event } = await publishedEnvelope("github.pull_request", { ...source, deliveryId });
      assert.equal(wire.recordRef?.id, "github:" + deliveryId);
      assert.equal(wire.recordRef?.path, "/github/record");
      // The package itself currently emits no reference. Also exercise the
      // delivery-based fallback used by the V2 contract fixture.
      const native = entry.projectFields(event.data, event);
      assert.equal(native.recordRef, undefined);
      const envelope = ref === "native" ? { ...wire, fields: native.fields, recordRef: native.recordRef }
        : ref ? { ...wire, recordRef: { ...wire.recordRef, ...ref } } : wire;
      assert.deepEqual(await f.post(envelope), [202, {queued}], kind + " " + deliveryId);
    };
    await post(1, "Original", "native");
    await post(0, "Original", "native");
    await post(1, "Initial", "native");
    await post(1, "Initial");
    await post(0, "Initial");
    await post(1, "Changed");
    await post(0, "Changed");
    await post(1, "Changed", { id: "work-1" });
    await post(1, "Changed", { id: "work-2" });
    await post(1, "Changed", { path: "/github/work" });
    await post(1, "Changed", { path: "/github/work" });
    await post(1, "Changed", { url: "https://github.com/acme/repo/pull/7#other" });
    await post(1, "Changed");
  }
});

test("a clean multi-cycle watch covers fresh earlier pages but not historical, stale or partial observations", async t => {
  const { f, b, send, item } = await setup(t);
  b.coalescePrEdits = true;
  const scan = async (wrapped: boolean, include: boolean) => {
    f.advance();
    await f.database.transaction(async tx => saveBatch(tx, b, f.clock(), {
      prior: await checkpoint(tx, b),
      scan: { errors: [], wrapped, next: wrapped ? {} : { after: "continue" }, items: include ? [item] : [] },
      closures: { checkpoint: { from: +f.clock() - 600_000, since: +f.clock() - 60_000 }, items: [] },
    }));
  };
  await scan(false, true);
  await send(1);
  await send(1);
  f.advance(10 * 60_000);
  await scan(true, false);
  await send(1);
  await send(0);
  f.advance(2 * 60_000);
  await send(1);
  await send(1);
  await scan(true, true);
  await send(0);
  await scan(true, false);
  await send(1);
  await send(1);
});

test("a coalesced edit leaves the preceding PR batch open", async t => {
  const { f, b, send } = await setup(t);
  b.coalescePrEdits = true;
  b.batchPrActivity = true;
  await send(1);
  await send(0);
  await send(1, "Changed");
  await f.worker.deliver();
  const callbacks = f.callbacks.filter(row => row.path === "/all");
  assert.equal(callbacks.length, 1);
  const read = await f.get(callbacks[0]!.eventId, "pool");
  assert.deepEqual(read.relatedPrActivity.map((entry: {detail:{text:string}}) => entry.detail.text), ["Changed"]);
});
