import capturedPreview from "./fixtures/hosted-restore-relaycast-preview.json" with { type: "json" };
import { decryptSecret } from '../src/crypto.js';
import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, randomUUID } from 'node:crypto';
import { createHostedIdentityRestorer, HostedRestoreError, type HostedRestoreScope, type HostedRestoreRemote } from '../src/mcp/hosted-identity-restore.js';
import { chatIdentityForMessaging, chatIdentityForSession, chatIdentityForChannelKey, chatChannelKey, chatListenKey, resolveStickyChatIdentity, type ChatIdentity } from '../src/mcp/chatgpt-events/identities.js';
import { chatSessionHash } from '../src/mcp/chatgpt-events/protocol.js';
import { fixture, KEYRING, DEFAULT_AGENT } from './chatgpt-events.fixture.js';

function previewTargets(scope: HostedRestoreScope) {
  return scope.targets.map(target => {
    const wire = structuredClone(capturedPreview.target);
    const nodeId = `node_direct_${target.agent_id}`;
    wire.agent_id = target.agent_id;
    wire.original_address = `${target.original_name}@${target.original_machine_id}`;
    wire.changes.agents.id = target.agent_id;
    Object.assign(wire.changes.agents.values, { name: target.original_name, canonical_name: target.original_name.toLowerCase(),
      handle: `@${target.original_name}`, location_node_id: nodeId, origin_node_id: nodeId });
    wire.changes.agents.metadata.chat_grant_id = scope.grantId;
    Object.assign(wire.changes.nodes, { id: nodeId, name: `direct-${target.agent_id}`, machine_id: target.original_machine_id });
    Object.assign(wire.changes.agent_node_bindings, { agent_id: target.agent_id, node_id: nodeId });
    Object.assign(wire.changes.dm_participants, { agent_id: target.agent_id, conversation_ids: [...target.conversation_ids] });
    return wire;
  });
}
const previewMutations: Array<[string, (targets: ReturnType<typeof previewTargets>) => unknown[]]> = [
  ["opaque targets", () => [{}, {}, {}]],
  ["missing target", targets => targets.slice(1)],
  ["duplicate actor", targets => [targets[0]!, targets[0]!, targets[2]!]],
  ["wrong actor", targets => { targets[0]!.agent_id = "wrong"; return targets; }],
  ["wrong address", targets => { targets[0]!.original_address = "wrong@machine"; return targets; }],
  ["wrong updated actor", targets => { targets[0]!.changes.agents.id = "wrong"; return targets; }],
  ["wrong name", targets => { targets[0]!.changes.agents.values.name = "wrong"; return targets; }],
  ["wrong canonical name", targets => { targets[0]!.changes.agents.values.canonical_name = "wrong"; return targets; }],
  ["wrong grant", targets => { targets[0]!.changes.agents.metadata.chat_grant_id = randomUUID(); return targets; }],
  ["wrong machine", targets => { targets[0]!.changes.nodes.machine_id = "wrong"; return targets; }],
  ["wrong binding actor", targets => { targets[0]!.changes.agent_node_bindings.agent_id = "wrong"; return targets; }],
  ["wrong membership actor", targets => { targets[0]!.changes.dm_participants.agent_id = "wrong"; return targets; }],
  ["wrong reservations", targets => { targets[0]!.changes.dm_participants.conversation_ids = ["wrong"]; return targets; }],
  ["duplicate reservation", targets => { targets[0]!.changes.dm_participants.conversation_ids.push(targets[0]!.changes.dm_participants.conversation_ids[0]!); return targets; }],
];

async function setup(t: test.TestContext) {
  const f = await fixture(t, undefined, undefined, undefined, true, process.env.HOSTED_RESTORE_TEST_DATABASE_URL);
  await f.tool('join_relay');
  const grant = (await f.database.query('SELECT * FROM mcp_oauth_grants WHERE id=$1', [f.owner.grantId])).rows[0]!;
  const previousGrantId = randomUUID(), operationId = randomUUID();
  const targets = ['original-a','original-b','original-c'].map((name, index) => ({ agent_id: `old-${index}`, original_name: name,
    original_machine_id: `cloud-old-${index}`, released_at: '2026-12-12T14:51:43.914Z', conversation_ids: [`dm-${index}`] }));
  await f.database.query(`INSERT INTO mcp_oauth_grants(id,client_id,user_id,organization_id,workspace_id,agent_name,agent_remote_id,scopes,resource,token_family_id,revoked_at,revoked_reason)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now(),'refresh_token_reused')`,
  [previousGrantId,grant.client_id,f.owner.userId,f.owner.organizationId,f.owner.workspaceId,targets[0]!.original_name,targets[0]!.agent_id,grant.scopes,grant.resource,randomUUID()]);
  const sub = await f.subscribe('existing-s2');
  const subscription = (await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows[0]!;
  assert.ok(sub);
  const scope: HostedRestoreScope = { operationId, workspaceId: f.owner.workspaceId, userId: f.owner.userId, organizationId: f.owner.organizationId,
    grantId: f.owner.grantId, previousGrantId, clientId: grant.client_id as string, resource: grant.resource as string, relayWorkspaceId: 'fake-workspace',
    subscriptionId: subscription.id as string, defaultAgentName: DEFAULT_AGENT, defaultAgentRemoteId: grant.agent_remote_id as string, targets };
  const remoteState = { previewTargets: null as unknown[] | null, phase: 'absent', prepareCalls: 0, activateCalls: 0, failPrepare: false, failActivate: false, commitThenFail: false };
  const issued = targets.map(target => ({ agent_id: target.agent_id, token: `test-restore-${target.agent_id}` }));
  const remoteDigest = 'a'.repeat(64);
  const remote: HostedRestoreRemote = {
    async plan() { return { manifest_digest: remoteDigest, targets: remoteState.previewTargets ?? previewTargets(scope) }; },
    async prepare() { remoteState.prepareCalls++; remoteState.phase='prepared'; if (remoteState.failPrepare) throw new Error('lost prepared response'); return { phase: 'prepared', credentials: issued }; },
    async activate() {
      remoteState.activateCalls++;
      if (remoteState.failActivate) throw new Error('pre-activation failure');
      remoteState.phase='active';
      for (const target of targets) {
        const agent = f.world.addAgent(target.original_name, { source: 'cloud-hosted-mcp', cloud_workspace_id: scope.workspaceId,
          owner_hash: createHash('sha256').update(scope.userId).digest('hex'), chat_grant_id: scope.grantId });
        agent.id=target.agent_id; agent.token=issued.find(value=>value.agent_id===target.agent_id)!.token;
      }
      if (remoteState.commitThenFail) throw new Error('lost activation response');
      return { phase: 'active' };
    },
    async status() { return { phase: remoteState.phase, ...(remoteState.phase==='absent' ? {} : {manifest_digest:remoteDigest}) }; },
    async cancel() { assert.notEqual(remoteState.phase,'active'); remoteState.phase='cancelled'; return {phase:'cancelled'}; },
  };
  const restorer = createHostedIdentityRestorer({ database:f.database, keyring:KEYRING, remote:async()=>remote });
  return { ...f, scope, restorer, remoteState, subscription, grant };
}
const rejectsCode = (code:string) => (error:unknown) => error instanceof HostedRestoreError && error.code===code;

test('read-only preview and replay preserve grants/subscription, restore exact IDs and encrypt durable handoff', async t=>{
  const f=await setup(t), plan=await f.restorer.plan(f.scope);
  assert.equal((await f.database.query('SELECT * FROM hosted_identity_restore_operations')).rows.length,0);
  assert.equal(f.remoteState.prepareCalls,0);
  await f.restorer.apply(plan); await f.restorer.apply(plan);
  assert.equal(f.remoteState.prepareCalls,1); assert.equal(f.remoteState.activateCalls,1);
  const rows=(await f.database.query('SELECT * FROM hosted_relay_participants WHERE chat_grant_id=$1',[f.scope.grantId])).rows;
  assert.deepEqual(rows.map(row=>row.agent_remote_id).sort(), f.scope.targets.map(target=>target.agent_id).sort());
  assert.ok(rows.every(row=>row.token_ciphertext!==`test-restore-${row.agent_remote_id}` && decryptSecret(String(row.token_ciphertext),KEYRING)===`test-restore-${row.agent_remote_id}`));
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_oauth_grants WHERE id=$1',[f.scope.grantId])).rows[0],f.grant);
  await assert.rejects(f.restorer.cancel(f.scope.operationId,plan.manifestDigest),rejectsCode('forward_repair_required'));
});

test('lost prepare reply resumes the same operation without duplicating participants',async t=>{
  const f=await setup(t), plan=await f.restorer.plan(f.scope); f.remoteState.failPrepare=true;
  await assert.rejects(f.restorer.apply(plan));
  assert.equal((await f.restorer.status(f.scope.operationId)).phase,'planned');
  f.remoteState.failPrepare=false; await f.restorer.apply(plan);
  assert.equal((await f.database.query('SELECT id FROM hosted_relay_participants WHERE chat_grant_id=$1',[f.scope.grantId])).rows.length,3);
});

test('pre-activation cancellation removes only the new rows and preserves existing connection',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); f.remoteState.failActivate=true;
  await assert.rejects(f.restorer.apply(plan));
  assert.equal((await f.restorer.status(f.scope.operationId)).phase,'attached');
  await f.restorer.cancel(f.scope.operationId,plan.manifestDigest); await f.restorer.cancel(f.scope.operationId,plan.manifestDigest);
  assert.equal((await f.database.query('SELECT id FROM hosted_relay_participants WHERE chat_grant_id=$1',[f.scope.grantId])).rows.length,0);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
  await assert.rejects(f.restorer.apply(plan),rejectsCode('operation_cancelled'));
});

test('remote activation with lost response cannot be rolled back and reconciles on resume',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); f.remoteState.commitThenFail=true;
  await assert.rejects(f.restorer.apply(plan));
  await assert.rejects(f.restorer.cancel(f.scope.operationId,plan.manifestDigest),rejectsCode('forward_repair_required'));
  f.remoteState.commitThenFail=false; await f.restorer.apply(plan);
  assert.equal((await f.restorer.status(f.scope.operationId)).phase,'active');
});

test('changed subscription or removed membership stops before remote mutation',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope);
  await f.database.query('UPDATE mcp_chat_event_subscriptions SET refresh_before=refresh_before+interval \'1 hour\'');
  await assert.rejects(f.restorer.apply(plan),rejectsCode('before_state_changed'));
  assert.equal(f.remoteState.prepareCalls,0);
  await f.database.query('DELETE FROM organization_memberships');
  await assert.rejects(f.restorer.plan({...f.scope,operationId:randomUUID()}),rejectsCode('workspace_access_changed'));
});

test('pending reservation is neither a chat nor a listen/channel key and cannot be released or claimed',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); f.remoteState.failActivate=true; await assert.rejects(f.restorer.apply(plan));
  const reservation=(await f.database.query<ChatIdentity>(`SELECT i.*,p.agent_name,p.agent_remote_id,p.relaycast_workspace_id FROM mcp_chat_identities i
    JOIN hosted_relay_participants p ON p.id=i.participant_id WHERE i.session_hash LIKE 'restore:%' LIMIT 1`)).rows[0]!;
  assert.equal(await chatIdentityForSession(f.database,f.scope.grantId,reservation.session_hash,f.scope.relayWorkspaceId,new Date()),null);
  assert.equal(await chatIdentityForChannelKey(f.database,f.scope.grantId,f.scope.relayWorkspaceId,null,chatChannelKey(KEYRING,f.scope.grantId,reservation),KEYRING,new Date()),null);
  assert.equal(await resolveStickyChatIdentity(f.database,f.scope.grantId,f.scope.relayWorkspaceId,undefined,null,null,chatListenKey(KEYRING,reservation.session_hash),KEYRING),null);
  const listed=await f.tool('list_relay_identities'); assert.equal(listed.identities[0].status,'restore_pending');
  assert.equal((await f.rpc('tools/call',{name:'use_relay_identity',arguments:{name:reservation.agent_name}},'reconnect')).isError,true);
  assert.equal((await f.rpc('tools/call',{name:'release_relay_identity',arguments:{name:reservation.agent_name}})).isError,true);
});

test('explicit reconnect claims exact restored actor using reads only and preserves S2',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  assert.equal((await f.tool('list_relay_identities')).identities[0].status,'reconnect_required');
  const before=f.world.bodies.length;
  await f.name('customer-reconnected-chat',f.scope.targets[0]!.original_name);
  assert.deepEqual(await f.checks(),[], 'reconnect must not probe or transplant S2');
  assert.ok(f.world.bodies.slice(before).every(call=>call.method==='GET'), 'reconnect must not recover/register/release remotely');
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_identities WHERE session_hash LIKE 'restore:%'")).rows.length,2);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
});

test('restored reconnect honors an explicit messaging default selection',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  await f.name('previous-default','previous-default',true);
  const target=f.scope.targets[0]!;
  const reservation=(await f.database.query("SELECT id FROM mcp_chat_identities WHERE session_hash=$1",[`restore:${f.scope.operationId}:0`])).rows[0]!;
  await f.name('restored-chat',target.original_name,true);
  const session=chatSessionHash({_meta:{'openai/session':'restored-chat'}},new Headers())!;
  const bound=await chatIdentityForSession(f.database,f.scope.grantId,session,f.scope.relayWorkspaceId,new Date());
  assert.equal(bound?.agent_remote_id,target.agent_id);
  assert.notEqual(bound?.id,reservation.id);
  const inherited=await chatIdentityForMessaging(f.database,f.scope.grantId,'fresh-unbound-session',f.scope.relayWorkspaceId,KEYRING,new Date());
  assert.equal(inherited?.id,bound?.id);
  assert.equal(inherited?.agent_remote_id,target.agent_id);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
});

test('restored reconnect clears only its session tombstone and preserves the existing default',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  await f.name('previous-default','previous-default',true);
  const before=(await f.database.query('SELECT chat_identity_default FROM mcp_oauth_grants WHERE id=$1',[f.scope.grantId])).rows[0]!;
  const session=chatSessionHash({_meta:{'openai/session':'restored-chat'}},new Headers())!;
  const other=chatSessionHash({_meta:{'openai/session':'other-pruned-chat'}},new Headers())!;
  const stamp=new Date().toISOString();
  await f.database.query('UPDATE mcp_oauth_grants SET chat_identity_tombstones=$1 WHERE id=$2',[{[session]:stamp,[other]:stamp},f.scope.grantId]);
  await f.name('restored-chat',f.scope.targets[0]!.original_name);
  const after=(await f.database.query('SELECT chat_identity_default,chat_identity_tombstones FROM mcp_oauth_grants WHERE id=$1',[f.scope.grantId])).rows[0]!;
  assert.deepEqual(after.chat_identity_tombstones,{[other]:stamp});
  assert.deepEqual(after.chat_identity_default,before.chat_identity_default);
  assert.equal((await chatIdentityForSession(f.database,f.scope.grantId,session,f.scope.relayWorkspaceId,new Date()))?.agent_remote_id,f.scope.targets[0]!.agent_id);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
});

test('reconnect refuses an existing different chat actor or changed remote immutable ID',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  await f.name('existing-chat','other-chat');
  assert.equal((await f.rpc('tools/call',{name:'use_relay_identity',arguments:{name:f.scope.targets[0]!.original_name}},'existing-chat')).isError,true);
  f.world.agents.get(f.scope.targets[0]!.original_name)!.id='replacement';
  assert.equal((await f.rpc('tools/call',{name:'use_relay_identity',arguments:{name:f.scope.targets[0]!.original_name}},'new-chat')).isError,true);
  assert.equal((await f.database.query("SELECT id FROM mcp_chat_identities WHERE session_hash LIKE 'restore:%'")).rows.length,3);
});

test('completed activation reconciles even after S2 expires or is cancelled',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); f.remoteState.commitThenFail=true;
  await assert.rejects(f.restorer.apply(plan));
  await f.database.query("UPDATE mcp_chat_event_subscriptions SET status='cancelled',refresh_before=$1",[new Date(0)]);
  f.remoteState.commitThenFail=false;
  await f.restorer.apply(plan);
  assert.equal((await f.restorer.status(f.scope.operationId)).phase,'active');
  const row=(await f.database.query('SELECT status,refresh_before FROM mcp_chat_event_subscriptions')).rows[0]!;
  assert.equal(row.status,'cancelled'); assert.equal(new Date(row.refresh_before as string).getTime(),0);
});

test('restore reservations do not displace the sole real keyless callback candidate',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  await f.name('actual-work-chat','ordinary-name');
  f.advance(); // The new callback must be newer than S2, not a UUID tie at the same instant.
  const sub=await f.subscribe('separate-keyless-callback');
  const row=(await f.database.query(`SELECT e.check_identity_id,i.session_hash FROM mcp_chat_events e
    JOIN mcp_chat_identities i ON i.id=e.check_identity_id WHERE e.check_subscription_id=$1`,[sub.id])).rows[0];
  assert.ok(row, 'one actual chat remains a unique candidate alongside three restore reservations');
  assert.ok(!String(row.session_hash).startsWith('restore:'));
});

test('an identity check delivered before reconnect cannot move the preserved S2',async t=>{
  const f=await setup(t); await f.name('ordinary-work-chat','ordinary-name');
  const [check]=await f.checks(); assert.ok(check);
  const plan=await f.restorer.plan(f.scope); await f.restorer.apply(plan);
  await f.name('restored-chat',f.scope.targets[0]!.original_name);
  await f.worker.deliver();
  await f.get(check.id,'restored-chat');
  const after=await f.status(f.scope.subscriptionId);
  assert.equal(after.agent_name,f.subscription.agent_name);
  assert.equal(after.chat_identity_id,f.subscription.chat_identity_id);
});

test('workspace removal cascades its operator journal without a foreign-key blocker',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope); f.remoteState.failPrepare=true;
  await assert.rejects(f.restorer.apply(plan));
  await f.restorer.cancel(f.scope.operationId,plan.manifestDigest);
  await f.database.query('DELETE FROM workspaces WHERE id=$1',[f.scope.workspaceId]);
  assert.equal((await f.database.query('SELECT id FROM hosted_identity_restore_operations')).rows.length,0);
});


test('restore preview refuses a case-variant existing local participant before remote preparation',async t=>{
  const f=await setup(t),target=f.scope.targets[0]!;
  await f.name('case-variant-existing',target.original_name.toUpperCase());
  await assert.rejects(f.restorer.plan(f.scope),rejectsCode('original_binding_exists'));
  assert.equal(f.remoteState.prepareCalls,0);
  assert.equal((await f.database.query('SELECT id FROM hosted_identity_restore_operations')).rows.length,0);
});


test('restore preview rejects mismatched actors addresses and reservations before any write',async t=>{
  const f=await setup(t);
  for(const [label,mutate] of previewMutations){
    f.remoteState.previewTargets=mutate(previewTargets(f.scope));
    await assert.rejects(f.restorer.plan(f.scope),rejectsCode('remote_preview_mismatch'),label);
  }
  assert.equal(f.remoteState.prepareCalls,0);
  assert.equal((await f.database.query('SELECT id FROM hosted_identity_restore_operations')).rows.length,0);
  f.remoteState.previewTargets=previewTargets(f.scope).reverse();
  assert.deepEqual((await f.restorer.plan(f.scope)).preview.remote,f.remoteState.previewTargets,'all preview details remain visible and target order is immaterial');
});

test('cancelled remote restore stops apply without activation or local changes',async t=>{
  const f=await setup(t),plan=await f.restorer.plan(f.scope);
  f.remoteState.failActivate=true; await assert.rejects(f.restorer.apply(plan));
  const before=(await f.database.query('SELECT * FROM hosted_identity_restore_operations')).rows;
  const participants=(await f.database.query('SELECT * FROM hosted_relay_participants ORDER BY id')).rows;
  const chats=(await f.database.query('SELECT * FROM mcp_chat_identities ORDER BY id')).rows;
  const calls=f.remoteState.activateCalls;
  f.remoteState.failActivate=false; f.remoteState.phase='cancelled';
  await assert.rejects(f.restorer.apply(plan),rejectsCode('remote_operation_cancelled'));
  assert.equal(f.remoteState.activateCalls,calls);
  assert.deepEqual((await f.database.query('SELECT * FROM hosted_identity_restore_operations')).rows,before);
  assert.deepEqual((await f.database.query('SELECT * FROM hosted_relay_participants ORDER BY id')).rows,participants);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_identities ORDER BY id')).rows,chats);
  assert.deepEqual((await f.database.query('SELECT * FROM mcp_chat_event_subscriptions')).rows,[f.subscription]);
});


test('accepts the captured Relaycast HTTP preview contract',async t=>{
  const f=await setup(t);
  assert.equal(capturedPreview.source_commit,'d35a34bbd0c5d3e3b6acae3298d5f167a4737810');
  assert.deepEqual((await f.restorer.plan(f.scope)).preview.remote,previewTargets(f.scope));
});
