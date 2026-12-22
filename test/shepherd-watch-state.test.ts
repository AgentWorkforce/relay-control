import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { PGliteDatabase } from "./support/harness.js";
import { migrate } from "../src/migrations.js";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { checkpoint, observations,saveBatch } from "../src/shepherd/watch-state.js";

test("GitHub watch preserves checkpoints, isolates repositories and rejects stale or repeated results",async t=>{
  const db=new PGliteDatabase();
  t.after(()=>db.close());
  await migrate(db);
  const org=randomUUID();
  const b=parseShepherds(JSON.stringify([{workspaceId:randomUUID(),userId:randomUUID(),agentId:"agent",agentName:"pilot",
    grantId:randomUUID(),participantId:randomUUID(),identityId:randomUUID(),repo:"org/one",repoId:"12",workflow:"pulls"}]))[0]!;
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'u@example.test','User')",[b.userId]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')",[org]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES($1,$2,'Workspace','rw','unused')`,[b.workspaceId,org]);
  const item={key:"pull:4",number:4,branch:"feature",head:"1".repeat(40),base:"2".repeat(40),ci:"passing" as const,
    failedChecks:[],requested:[],unresolved:0,stale:false,ready:true,errors:[]};
  const scan={items:[item],next:{},wrapped:true,errors:[]};
  const now=Date.now();
  assert.equal(await saveBatch(db,{...b,repoId:"13"},new Date(now),{scan:{...scan,items:[]}}),undefined);
  const first=await db.transaction(tx=>saveBatch(tx,b,new Date(now),{scan}));
  assert.deepEqual(first?.changed,["pull:4"]);
  const prior=await checkpoint(db,b);
  assert.equal(await saveBatch(db,b,new Date(now+1),{scan,prior}),undefined);
  const failed={...scan,items:[],errors:["provider_unavailable"]};
  assert.equal(await saveBatch(db,b,new Date(now+2),{scan:failed,prior}),undefined);
  const failure=await saveBatch(db,b,new Date(now+3),{scan:failed,prior:await checkpoint(db,b)});
  assert.equal(failure?.fault,"incomplete_github_read");
  assert.equal(await saveBatch(db,b,new Date(now+4),{scan:failed,prior:await checkpoint(db,b)}),undefined);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+1);
  const old=await observations(db,b,{});
  assert.equal(old.items?.length,1);
  assert.equal((await observations(db,{...b,repoId:"13"},{})).items?.length,0);
  const updated={...scan,items:[{...item,head:"3".repeat(40)}]};
  const delta=await saveBatch(db,b,new Date(now+5),{scan:updated,prior:await checkpoint(db,b)});
  assert.deepEqual(delta?.changed,["pull:4"]);
  assert.equal((await observations(db,b,{since:new Date(now+6).toISOString()})).items?.length,0);
  const batch=(n:number,next:typeof scan.next,wrapped:boolean,errors:string[]=[])=>db.transaction(async tx=>
    saveBatch(tx,b,new Date(now+n),{scan:{...updated,next,wrapped,errors},prior:await checkpoint(tx,b)}));
  assert.equal((await batch(7,{after:"more"},false,["partial"]))?.fault,"incomplete_github_read");
  await batch(8,{},true);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+5);
  assert.equal(await batch(9,{after:"more"},false),undefined);
  assert.equal((await checkpoint(db,b))?.fault,"incomplete_github_read");
  assert.equal((await batch(10,{},true))?.fault,null);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+10);
  const blocked={...item,ci:"failing" as const,ready:false};
  const verdictScan=async(n:number,verdicts:string[])=>saveBatch(db,b,new Date(now+n),{
    scan:{...scan,items:[{...blocked,verdicts}]},prior:await checkpoint(db,b)});
  await verdictScan(11,[]);
  assert.deepEqual((await verdictScan(12,["APPROVED@"+item.head]))?.changed,["pull:4"]);
  assert.equal(await verdictScan(13,["APPROVED@"+item.head]),undefined);

  const denied = "shepherd_repo_denied";
  await batch(14,{after:"pending"},false);
  const refuse = async (n:number) => saveBatch(db,b,new Date(now+n),{
    scan:{items:[],errors:[denied],wrapped:false,next:{after:"pending"}},prior:await checkpoint(db,b)});
  assert.equal((await refuse(15))?.fault,denied);
  assert.equal(await refuse(16),undefined);
  assert.deepEqual((await checkpoint(db,b))?.cursor,{});
  assert.equal((await observations(db,b,{})).fault,denied);
  assert.equal((await observations(db,b,{})).items?.length,1);
  assert.equal(await batch(17,{},false,["github_unavailable"]),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(await batch(18,{after:"partial"},false,["graphql_partial"]),undefined);
  assert.equal(await batch(19,{},true),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(await batch(20,{after:"restarted"},false),undefined);
  assert.equal((await checkpoint(db,b))?.fault,denied);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+13);
  assert.equal((await batch(21,{},true))?.fault,null);
  assert.equal((await observations(db,b,{})).fault,null);
  assert.equal(+(await checkpoint(db,b))!.completed_at!,now+21);
});
