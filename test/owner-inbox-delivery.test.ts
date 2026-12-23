import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import test from "node:test";
import {runOwnerInboxDeliveryContract,runOwnerInboxJobLifetimeContract} from "../contracts/owner-inbox/v1/suite.mjs";
import {setImmediate as nextTurn} from "node:timers/promises";
import type {InboxDeps} from "../src/human-inbox/engine.js";
import {grantRuntimeDatabaseRole,migrate} from "../src/migrations.js";
import {encryptSecret,decryptSecret} from "../src/crypto.js";
import {openApprovalRequest} from "../src/delegation/approval-requests.js";
import {ownerInbox} from "../src/human-inbox/requests.js";
import {openQuestion} from "../src/human-inbox/questions.js";
import {registerInboxAlertWake} from "../src/human-inbox/alert-wake.js";
import {createInboxAlertJob} from "../src/human-inbox/alert-job.js";
import {createOwnerInboxAlertSink,type AlertFetch,type DecryptAlertProducer} from "../src/human-inbox/alert-transport.js";
import {flushInboxAlerts,type InboxAlertSink} from "../src/human-inbox/notifications.js";
import {PGliteDatabase} from "./support/harness.js";

test("shared owner inbox delivery contract with Control encryption and stores",async t=>{
  const db=new PGliteDatabase();t.after(()=>db.close());await migrate(db);
  const owner={workspaceId:randomUUID(),ownerUserId:randomUUID()},org=randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'transport@example.test','Owner')",[owner.ownerUserId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Transport')",[org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')",[org,owner.ownerUserId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Transport','fixture','unused')",[owner.workspaceId,org]);
  await db.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)",[owner.workspaceId]);
  // Exercise the service's actual runtime grants, not the migration owner's
  // implicit access to newly added tables. All records here are synthetic.
  await db.exec("CREATE ROLE inbox_alert_runtime NOLOGIN");
  await grantRuntimeDatabaseRole(db,"inbox_alert_runtime");
  await db.exec("SET ROLE inbox_alert_runtime");
  const service=ownerInbox(db,"https://inbox.example.test"),key={id:"fixture",key:Buffer.alloc(32,7)};
  const f={owner,query:db.query.bind(db),
    encrypt:(value:string)=>encryptSecret(value,key),decrypt:(value:string)=>decryptSecret(value,{active:key}),
    request:()=>openApprovalRequest(db,{...owner,authMethod:"mcp",origin:"https://inbox.example.test",requester:{agentId:"requester",name:"Requester"},
      request:{severity:"urgent",note:"private transport note",actions:[{class:"merge",target:"acme/web#7",conditions:[{type:"ci_green"}]}]}}),
    sink:(decrypt:DecryptAlertProducer,fetch:AlertFetch)=>createOwnerInboxAlertSink(service.deps,decrypt,fetch),
    flush:(sink:InboxAlertSink)=>flushInboxAlerts(service.deps,sink,20,{configuredMobileOnly:true}),
    job:(decrypt:DecryptAlertProducer,fetch:AlertFetch)=>createInboxAlertJob(service.deps,decrypt,fetch),
    get:(id:string)=>service.get(owner,id,{kind:"owner",client:"fixture",authMethod:"test_verified",authorize:async()=>true}),
    removeMember:()=>db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",[org,owner.ownerUserId]),
    audit:async()=>(await db.query("SELECT event,data FROM delegation_audit_events")).rows,
  };
  const checked=await runOwnerInboxDeliveryContract(f);assert.equal(checked.length,10);t.diagnostic(checked.join("; "));
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')",[org,owner.ownerUserId]);
  const transaction=db.transaction.bind(db);let committed=false;const observed:boolean[]=[];
  db.transaction=async run=>{const value=await transaction(run);committed=true;return value;};
  const removeWake=registerInboxAlertWake(()=>{observed.push(committed);});
  const input={question:"Choose a branch",severity:"urgent" as const,idempotency_key:randomUUID(),inbox_version:1 as const};
  try {
    committed=false;await openQuestion(db,owner,{agentId:"wake-agent",name:"Requester"},input);
    assert.deepEqual(observed,[true]);
    committed=false;await assert.rejects(openQuestion(db,owner,{agentId:"wake-agent",name:"Requester"},{...input,question:"Changed"}));
    assert.deepEqual(observed,[true]);
  } finally {removeWake();db.transaction=transaction;}
  const brokenWake=registerInboxAlertWake(()=>{throw new Error("transport unavailable");});
  try {assert.equal((await openQuestion(db,owner,{agentId:"wake-agent",name:"Requester"},{...input,idempotency_key:randomUUID()})).status,"pending");}
  finally {brokenWake();}
});

test("shared job lifetime contract with stalled database adapters",async t=>{
  t.mock.timers.enable({apis:["setTimeout"]});
  const unused=async()=>{throw new Error("unexpected transport");};
  const checked=await runOwnerInboxJobLifetimeContract({
    job:(deps:InboxDeps)=>createInboxAlertJob(deps,unused,unused),
    advance:async(ms:number)=>{t.mock.timers.tick(ms);await nextTurn();},
    turn:()=>nextTurn(),
  });
  assert.equal(checked.length,3);
});
