import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import { parseShepherds } from "../src/shepherd/bindings.js";
import { runLedger } from "../src/shepherd/ledger.js";
import { ShepherdReconciler } from "../src/shepherd/reconcile.js";
import { PGliteDatabase } from "./support/harness.js";

test("reconciliation validates subscription, commits a bounded wake atomically, and never impersonates a DM", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID(), client = "mcpc_" + randomUUID(), now = new Date();
  const b = parseShepherds(JSON.stringify([{ workspaceId:randomUUID(), userId:randomUUID(),
    grantId:randomUUID(), participantId:randomUUID(), identityId:randomUUID(), agentName:"shepherd",
    agentId:"remote", repo:"org/repo", repoId:"45" }]))[0]!;
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,'u@example.test','User')",[b.userId]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,'Org')",[org]);
  await db.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,'member')",[org,b.userId]);
  await db.query(`INSERT INTO workspaces (id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Workspace','remote-workspace','unused')`,[b.workspaceId,org]);
  await db.query("INSERT INTO mcp_oauth_clients (client_id,redirect_uris) VALUES ($1,$2)",[client,["https://chatgpt.com/connector_platform_oauth_redirect"]]);
  await db.query(`INSERT INTO mcp_oauth_grants (id,client_id,user_id,organization_id,workspace_id,agent_name,
      scopes,resource,token_family_id,chatgpt_events)
    VALUES ($1,$2,$3,$4,$5,'default',ARRAY['relay:mcp','relay:events'],'https://example.test',$6,true)`,
  [b.grantId,client,b.userId,org,b.workspaceId,randomUUID()]);
  await db.query(`INSERT INTO hosted_relay_participants (id,workspace_id,user_id,relaycast_workspace_id,
      agent_name,agent_remote_id,token_ciphertext,chat_grant_id)
    VALUES ($1,$2,$3,'remote-workspace',$4,$5,'unused',$6)`,[b.participantId,b.workspaceId,b.userId,b.agentName,b.agentId,b.grantId]);
  await db.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
    VALUES ($1,$2,'session',$3,$4,$4)`,[b.identityId,b.grantId,b.participantId,now]);
  const worker = new ShepherdReconciler(db,[b]);
  const unavailable = [{health:"subscription_unavailable",queued:0}];
  assert.deepEqual(await worker.runOnce(now),unavailable);
  await db.query(`INSERT INTO mcp_chat_event_subscriptions (id,grant_id,chat_identity_id,participant_id,agent_name,
      callback_hash,destination_ciphertext,status,created_at,refresh_before,relay_workspace_id)
    VALUES ('sub',$1,$2,$3,$4,'hash','unused','active',$5,$6,'remote-workspace')`,
  [b.grantId,b.identityId,b.participantId,b.agentName,now,new Date(+now+86400000)]);
  await db.transaction(tx => runLedger(tx,b,{action:"create",workKey:"work",title:"private",
    doneWhen:"verified",nextStep:"check",source:"fixture"},now));
  assert.deepEqual(await worker.runOnce(now),[{health:"ok",queued:0}]);
  const later = new Date(+now + 20*60000);
  for (const patch of [{identityId:randomUUID()},{workspaceId:randomUUID()},{agentId:"wrong"},{userId:randomUUID()}]) {
    assert.deepEqual(await new ShepherdReconciler(db,[{...b,...patch}]).runOnce(later),unavailable);
  }
  await db.query("UPDATE mcp_chat_event_subscriptions SET sender_filter='other'");
  assert.deepEqual(await worker.runOnce(later),unavailable);
  await db.query("UPDATE mcp_chat_event_subscriptions SET sender_filter=NULL");
  await db.query("ALTER TABLE mcp_chat_event_deliveries ADD CONSTRAINT test_outage CHECK(false)");
  assert.deepEqual(await worker.runOnce(later),[{health:"sweep_failed",queued:0}]);
  assert.equal((await db.query("SELECT * FROM mcp_chat_events")).rows.length,0);
  await db.query("ALTER TABLE mcp_chat_event_deliveries DROP CONSTRAINT test_outage");
  const scanning=new ShepherdReconciler(db,[{...b,workflow:"pulls"}],{
    token:async()=>null,fetchImpl:async()=>Response.json({id:45,full_name:b.repo}),
  });
  await db.query("ALTER TABLE shepherd_watch ADD CONSTRAINT test_watch_outage CHECK(false)");
  assert.deepEqual(await scanning.runOnce(later),[{health:"sweep_failed",queued:1}]);
  await db.query("ALTER TABLE shepherd_watch DROP CONSTRAINT test_watch_outage");
  // A subscription valid at scan start expired before the result could commit.
  await db.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$1",[new Date(+now+1)]);
  assert.deepEqual(await scanning.runOnce(now),unavailable);
  assert.equal((await db.query("SELECT * FROM shepherd_watch")).rows.length,0);
  await db.query("UPDATE mcp_chat_event_subscriptions SET refresh_before=$1",[new Date(+now+86400000)]);
  assert.deepEqual(await worker.runOnce(later),[{health:"ok",queued:0}]);
  const events = await db.query<{payload:{eventId:string;name:string;data:unknown;detail:{items:unknown[]}}}>(`
    SELECT payload FROM mcp_chat_events e JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    WHERE d.subscription_id='sub' AND d.status='pending'`);
  assert.equal(events.rows.length,1);
  const event = events.rows[0]!.payload;
  assert.equal(event.name,"relay.message");
  assert.deepEqual(event.data,{messageId:event.eventId,agent:b.agentName,from:null,shepherdWake:true,count:1,
    summary:"Repository reconciliation alert. Call get_event and check the ledger. Do not reply."});
  assert.equal(event.detail.items.length,1);
  assert.doesNotMatch(JSON.stringify(event),/private/);
  await db.query("UPDATE mcp_chat_event_deliveries SET status='failed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  await db.query(`INSERT INTO mcp_chat_event_subscriptions (id,grant_id,chat_identity_id,participant_id,agent_name,
      event_name,callback_hash,destination_ciphertext,status,created_at,refresh_before,relay_workspace_id)
    SELECT 'github',grant_id,chat_identity_id,participant_id,agent_name,'github.pull_request','gh','unused',status,created_at,refresh_before,relay_workspace_id
    FROM mcp_chat_event_subscriptions WHERE id='sub'`);
  await db.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload,relay_workspace_id)
    VALUES ('missed',$1,$2,$3,$4,'{"data":{"repo":"org/repo"}}','remote-workspace')`,[b.grantId,b.participantId,b.agentName,later]);
  await db.query("INSERT INTO mcp_chat_event_deliveries VALUES ('missed','github','failed',8,$1)",[later]);
  await db.query("UPDATE mcp_chat_event_deliveries SET status='delivered' WHERE event_id<>'missed'");
  await db.query("UPDATE mcp_chat_events SET relay_workspace_id='another-workspace' WHERE id='missed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"ok",queued:0}],"a failed event from another realm cannot produce an alert");
  await db.query("UPDATE mcp_chat_events SET relay_workspace_id='remote-workspace' WHERE id='missed'");
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  await db.query(`UPDATE mcp_chat_event_subscriptions SET arguments='{"repo":"org/repo"}' WHERE id='github'`);
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:1}]);
  assert.deepEqual(await worker.runOnce(later),[{health:"delivery_failed",queued:0}]);
  // Operator repoints the subscriptions to a new chat on the same participant.
  // The old alert's immutable identity must not be inferred from its current holder.
  const replacement = {...b,identityId:randomUUID()};
  await db.query(`INSERT INTO mcp_chat_identities (id,grant_id,session_hash,participant_id,created_at,last_seen_at)
    VALUES ($1,$2,'replacement-session',$3,$4,$4)`,[replacement.identityId,b.grantId,b.participantId,later]);
  await db.query("UPDATE mcp_chat_event_subscriptions SET chat_identity_id=$1 WHERE grant_id=$2",[replacement.identityId,b.grantId]);
  const moved = new ShepherdReconciler(db,[replacement]);
  assert.deepEqual(await moved.runOnce(later),[{health:"delivery_failed",queued:1}],"the new chat gets its own missed-event alert");
  assert.deepEqual(await moved.runOnce(later),[{health:"delivery_failed",queued:0}]);
  assert.equal((await db.query(`SELECT id FROM mcp_chat_events WHERE payload->'detail' ? 'failedProviderEventIds'`)).rows.length,2);
  assert.deepEqual(await worker.runOnce(new Date(+now+86400000)),unavailable);
  await db.query("UPDATE mcp_oauth_grants SET revoked_at=now()");
  assert.deepEqual(await worker.runOnce(later),unavailable);
  await worker.stop();
  assert.deepEqual(await worker.runOnce(later),[]);
});
