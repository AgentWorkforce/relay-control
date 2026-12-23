import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { digest, sandbox } from "../examples/assistant-pilot/sandbox.js";

test("sandbox binds customers separately and resumes a private review after a restart", async t => {
  const keys = { partner: digest("backend"), operator: digest("operator"), owners: { maya: digest("one"), sam: digest("two") } };
  await assert.rejects(sandbox({ ...keys, operator: keys.partner }), /overlapping/);
  const dir = await mkdtemp(join(tmpdir(), "pilot-"));
  let app = await sandbox(keys, dir);
  t.after(async () => { await app.close(); await rm(dir, {recursive:true, force:true}); });
  async function call(key: string, path: string, body?: unknown, status = 200) {
    const res = await app.handler(new Request("https://example.org/v1/" + path, {
      headers: { authorization: "Bearer " + key, "content-type": "application/json" },
      method: body ? "POST" : "GET", body: JSON.stringify(body),
    }));
    assert.equal(res.status, status, path);
    return res.json();
  }
  await call("unknown", "connections", undefined, 401);
  await call("operator", "me", undefined, 404);
  const maya = await call("one","me");
  const sam = await call("two","me");
  await call("two", "me/connections", maya.choices[0], 404);
  const connection = await call("one","me/connections",maya.choices[0],201);
  await call("two","me/connections",sam.choices[0],201);
  const q = { text: "Two times?", idempotencyKey:"new", expiresAt:new Date(Date.now()+600000).toISOString() };
  const path = "users/maya/connections/" + connection.id + "/requests";
  const request = await call("backend",path,q);
  const review = "me/requests/" + request.id;
  await call("two",review+"/preview",undefined,404);
  await call("backend",review+"/preview",undefined,404);
  const {draft} = await call("one",review+"/preview");
  assert.ok(draft);
  assert.deepEqual((await call("two","me")).requests, []);
  await app.close();
  app = await sandbox(keys,dir);
  assert.deepEqual(await call("backend",path,q),request);
  assert.deepEqual(await call("one",review+"/preview"),{draft});
  await call("one",review+"/approve",draft);
  assert.equal((await call("operator","users/maya/requests/"+request.id)).answer.text, draft.text);
  const next = await call("backend","users/maya/threads/"+request.id+"/requests", {...q,idempotencyKey:"next"});
  assert.equal(next.threadId,request.id);
  assert.ok((await call("one","me/requests/"+next.id+"/preview")).draft);
  assert.deepEqual(await call("backend","users/maya/requests/"+next.id),next);
});
