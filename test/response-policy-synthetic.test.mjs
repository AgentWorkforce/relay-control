import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { canonical, digest } from './fixtures/response-policy/contracts.mjs';
import { SyntheticLedger, SyntheticClock, fencesOf, syntheticHandler } from './fixtures/response-policy/ledger.mjs';

const v = JSON.parse(readFileSync(new URL('./fixtures/response-policy/vector.json',import.meta.url)));
const start = Date.parse(v.claims.issued_at);
const end = Date.parse(v.claims.expires_at);
const proposed = {c:v.claims,n:v.notice,token:v.token,reg:{kid:v.header.kid,public_key:v.public_key}};
const {privateKey,publicKey} = generateKeyPairSync('ed25519');
const localReg = {kid:'local-fixture',public_key:publicKey.export({format:'jwk'}).x};
function signed(c) {
  const segments = [{...v.header,kid:localReg.kid},c].map(x => Buffer.from(canonical(x)).toString('base64url'));
  const input = segments.join('.');
  return input + '.' + sign(null,Buffer.from(input),privateKey).toString('base64url');
}
function variant(id,role='sender') {
  const n = {...v.notice,notice_id:id,message_id:'m-'+id,owner_id:'s',audience:role};
  const c = {...v.claims,host_exporter_id:'local-export',notice_id:id,action_id:id,message_id:n.message_id,
    owner_id:'s',audience_role:role,notice_sha256:digest(canonical(n)),claim_id:'claim-'+id+'-'+role};
  return {n,c,token:signed(c),reg:localReg};
}
async function setup(t) {
  const dir = mkdtempSync(join(tmpdir(),'response-policy-'));
  const file = join(dir,'ledger.sqlite');
  const clock = new SyntheticClock(start);
  const connections = [];
  const connect = (initialize=false) => {
    const db = new SyntheticLedger(file,{initialize,clock});
    connections.push(db);
    return db;
  };
  const a = connect(true), b = connect(), reader = connect();
  t.after(() => {
    for (const conn of connections) if (conn.db.isOpen) conn.db.close();
    rmSync(dir,{recursive:true,force:true});
  });
  const principal = (handle,workspace,actor,role,subject,purpose) =>
    a.run('INSERT INTO principals VALUES(?,?,?,?,?,?)',handle,workspace,actor,role,subject,purpose);
  principal('pub','w','publisher-1',null,null,'publish');
  for (const role of ['sender','owner']) {
    principal(role,'w','s',role,'s','read');
    principal('inspect-'+role,'w','publisher-1',role,'s','response-policy.reconcile.v1');
  }
  const enroll = async (f,gen=1,until=end) => {
    await a.registerExporter(f.c,f.reg);
    await a.recordEpoch(f.c);
    await a.recordIntent(f.c,{replyRequired:true,epochRevision:1});
    await a.grantAudience(f.c);
    await a.enroll(f.c,f.n,gen,until);
  };
  const counts = () => ['receipts','outbox'].map(table => reader.one('SELECT count(*) AS n FROM '+table).n);
  return {a,b,reader,clock,connect,enroll,counts,principal};
}
async function call(db,op,principal,body) {
  const req = new Request('http://fixture/synthetic/response-policy/'+op,{
    method:'POST',headers:{'x-fixture-principal':principal},body:JSON.stringify(body)
  });
  const response = await syntheticHandler(db)(req);
  return {status:response.status,...await response.json()};
}
const publish = (db,f=proposed,gen=1) => call(db,'publish','pub',{claim:f.c.claim_id,generation:gen,token:f.token});
const inspect = (db,f=proposed) => call(db,'reconcile','inspect-'+f.c.audience_role,{claim:f.c.claim_id});
function barrier() {
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  return {entered:entered.promise,release:release.resolve,wait:() => {entered.resolve();return release.promise;}};
}
// The contender has actually observed SQLITE_BUSY before the first COMMIT is released.
async function contend(first,second,winner,contender,whilePaused=async()=>{}) {
  const gate = barrier(), busy = Promise.withResolvers();
  first.hooks.beforeCommit = gate.wait;
  second.hooks.busy = busy.resolve;
  const winning = winner();
  await gate.entered;
  const losing = contender();
  try { await busy.promise; await whilePaused(); }
  finally { gate.release(); }
  return Promise.all([winning,losing]);
}

test('proposed PR99 bytes and signature, durable recovery after response loss and restart',async t => {
  const {a,b,connect,enroll,counts,clock} = await setup(t);
  assert.equal(canonical(v.claims),v.claims_utf8);
  assert.equal(Buffer.byteLength(v.claims_utf8),706);
  assert.equal(digest(v.claims_utf8),'866ed099fbe125f431a916dc02ee663622129824a272e9ee04afd8667b1b6d25');
  assert.equal(digest(canonical(v.notice)),v.expected_digest);
  await enroll(proposed);
  assert.equal((await inspect(a)).outcome,'unknown');
  const [left,right] = await contend(a,b,()=>publish(a),()=>publish(b));
  assert.equal(left.outcome,'committed');
  assert.deepEqual(left,right);
  a.db.close();
  clock.advance(end);
  const recovered = await inspect(connect());
  assert.deepEqual(recovered,left);
  assert.deepEqual(counts(),[1,1]);
  assert.deepEqual((await call(b,'replay','sender',{})).records,[{publication:left.publication,notice:v.notice}]);
});

for (const action of ['close','grant','registration','epoch','enrollment']) {
  for (const publishFirst of [false,true]) test(action+' race, publisher first='+publishFirst,async t => {
    const {a,b,enroll,counts} = await setup(t);
    await enroll(proposed);
    const stop = db => action === 'close' ? db.close(v.claims.workspace_id,v.claims.claim_id) : db.transition(fencesOf(v.claims)[action]);
    const [first,second] = publishFirst
      ? await contend(a,b,()=>publish(a),()=>stop(b))
      : await contend(a,b,()=>stop(a),()=>publish(b));
    assert.equal((publishFirst ? first : second).outcome,publishFirst ? 'committed' : 'refused');
    assert.deepEqual(counts(),publishFirst ? [1,1] : [0,0]);
    const reconciled = await inspect(b);
    assert.equal(reconciled.outcome, action === 'grant' ? 'refused' : publishFirst ? 'committed' :
      action === 'close' ? 'not_sent' : 'unknown');
  });
}

test('rollback leaves neither row, reopening preserves old closure and generation',async t => {
  const {a,b,enroll,counts} = await setup(t);
  const f = variant('reopened');
  await enroll(f);
  a.hooks.beforeCommit = () => { throw new Error('fixture abort'); };
  assert.equal((await publish(a,f)).status,503);
  assert.deepEqual(counts(),[0,0]);
  delete a.hooks.beforeCommit;
  assert.equal((await inspect(b,f)).outcome,'unknown');
  await b.close(f.c.workspace_id,f.c.claim_id);
  const c = {...f.c,claim_id:'next-claim'};
  const next = {...f,c,token:signed(c)};
  await enroll(next,2);
  assert.equal((await publish(b,f)).status,403);
  assert.equal((await publish(b,next,1)).status,403);
  assert.equal((await publish(b,next,2)).outcome,'committed');
  assert.equal((await inspect(b,f)).outcome,'not_sent');
  assert.equal(b.one('SELECT generation FROM receipts').generation,2);
  assert.deepEqual(counts(),[1,1]);
});

test('epoch replacement and independent current role grants',async t => {
  const {a,b,enroll,counts} = await setup(t);
  const sender = variant('both'), owner = variant('both','owner');
  await enroll(sender);
  await enroll(owner);
  assert.equal((await publish(a,sender)).status,200);
  assert.equal((await publish(a,owner)).status,200);
  const page = await call(a,'replay','sender',{});
  assert.equal((await call(b,'replay','owner',{cursor:page.cursor})).status,403);
  assert.equal((await call(a,'reconcile','inspect-sender',{claim:owner.c.claim_id})).status,403);
  await b.transition(fencesOf(owner.c).audience);
  assert.equal((await call(b,'replay','owner',{})).status,403);
  assert.equal((await inspect(b,owner)).status,403);
  assert.deepEqual(await call(b,'replay','sender',{}),page);
  const f = variant('retired');
  await enroll(f);
  const epoch = fencesOf(f.c).epoch;
  await a.transition(epoch);
  await a.transition(epoch,true);
  assert.equal((await publish(b,f)).status,403);
  assert.deepEqual(counts(),[2,2]);
});

for (const when of ['before commit','while waiting','future issuance','rollback','uncertain','claim expiry']) {
  test('authoritative synthetic time: '+when,async t => {
    const {a,b,clock,enroll,counts} = await setup(t);
    const f = variant('clock');
    if (when === 'future issuance') {
      f.c.issued_at = '2026-11-30T00:02:01Z';
      f.token = signed(f.c);
    }
    await enroll(f,1,when === 'claim expiry' ? start+1 : end);
    let result;
    if (when === 'while waiting') {
      [,result] = await contend(a,b,()=>a.transaction(()=>({})),()=>publish(b,f),()=>clock.advance(end));
    } else {
      if (when === 'before commit') b.hooks.beforeCommit = () => clock.advance(end);
      if (when === 'claim expiry') b.hooks.beforeCommit = () => clock.advance(start+1);
      if (when === 'rollback') b.hooks.beforeCommit = () => clock.advance(start-1);
      if (when === 'uncertain') b.clock = undefined;
      result = await publish(b,f);
    }
    assert.equal(result.status,['rollback','uncertain'].includes(when) ? 503 : 403);
    assert.deepEqual(counts(),[0,0]);
    assert.equal((await inspect(a,f)).outcome,'unknown');
  });
}

test('paused publisher, concurrent reader and second publisher preserve stream order through filtered page',async t => {
  const {a,b,reader,enroll,counts} = await setup(t);
  const first = variant('first'), second = variant('second');
  await enroll(first);
  await enroll(second);
  const pages = () => call(reader,'replay','sender',{limit:1});
  const [one,two] = await contend(a,b,()=>publish(a,first),()=>publish(b,second),async () => {
    assert.deepEqual(await pages(),{status:200,records:[],cursor:null});
  });
  assert.deepEqual(counts(),[2,2]);
  assert.equal((await pages()).records[0].publication,one.publication);
  await b.transition(fencesOf(first.c).grant);
  const filtered = await pages();
  assert.deepEqual(filtered.records,[]);
  assert.match(filtered.cursor,/^[a-f0-9-]{36}$/);
  assert.deepEqual(Object.keys(filtered).sort(),['cursor','records','status']);
  const next = await call(reader,'replay','sender',{cursor:filtered.cursor,limit:1});
  assert.deepEqual(next.records,[{publication:two.publication,notice:second.n}]);
});
test('exact signed scope and historical revision are checked against trusted rows',async t => {
  const {a,enroll,counts,principal} = await setup(t);
  const f = variant('historical');
  await enroll(f);
  for (const key of ['issuer','host_exporter_id','publisher_id','intended_verifier','purpose','workspace_id',
    'session_id','message_id','delivery_id','owner_id','audience_role','audience_subject_id','recipient_id',
    'sender_id','notice_sha256','decision_id','action_id','claim_id','contract_version','unknown']) {
    assert.equal((await publish(a,{...f,token:signed({...f.c,[key]:'substitute'})})).status,403,key);
  }
  assert.equal((await publish(a,{...f,token:signed({...f.c,revision:2})})).status,403);
  assert.equal((await publish(a,{...f,token:v.token})).status,403);
  for (const [workspace,actor] of [['other','publisher-1'],['w',f.c.host_exporter_id]]) {
    principal(workspace,workspace,actor,null,null,'publish');
    assert.equal((await call(a,'publish',workspace,{token:f.token,generation:1,claim:f.c.claim_id})).status,403);
  }
  assert.deepEqual(counts(),[0,0]);
  assert.equal((await publish(a,f)).status,200);
  assert.equal((await publish(a,{...f,token:signed({...f.c,notice_sha256:'0'.repeat(64)})})).status,403);
  assert.equal((await call(a,'replay','sender',{})).records[0].notice.decision.revision,1);
  assert.equal((await call(undefined,'publish','pub',{})).status,503);
});

test('transport failure after COMMIT recovers original receipt under fresh read authority',async t => {
  const {a,b,connect,enroll,counts} = await setup(t);
  await enroll(proposed);
  async function loseReply() {
    const res = await publish(a);
    assert.equal(res.outcome,'committed');
    throw new Error('fixture connection lost before reply');
  }
  await assert.rejects(loseReply(),/before reply/);
  a.db.close();
  await b.close(v.claims.workspace_id,v.claims.claim_id);
  const restarted = connect();
  const receipt = await inspect(restarted);
  assert.equal(receipt.publication,b.one('SELECT publication FROM receipts').publication);
  assert.equal(receipt.outcome,'committed');
  assert.equal((await call(restarted,'publish','inspect-sender',{claim:v.claims.claim_id,generation:1,token:v.token})).status,403);
  assert.deepEqual(counts(),[1,1]);
});

test('missing lifecycle ports, immutable authenticated intent, absent grant and changed registration',async t => {
  const {a,enroll,counts} = await setup(t);
  const f = variant('intent');
  await assert.rejects(a.enroll(f.c,f.n,1,end),/unavailable/);
  await a.recordEpoch(f.c);
  await assert.rejects(a.recordIntent(f.c,{replyRequired:false,epochRevision:1}));
  await assert.rejects(a.recordIntent(f.c,{replyRequired:true,epochRevision:2}));
  await a.recordIntent(f.c,{replyRequired:true,epochRevision:1});
  await assert.rejects(a.recordIntent({...f.c,owner_id:'replacement'},{replyRequired:true,epochRevision:1}));
  await a.registerExporter(f.c,f.reg);
  await assert.rejects(a.enroll(f.c,f.n,1,end),/unavailable/);
  await enroll(f);
  await assert.rejects(a.registerExporter(f.c,proposed.reg));
  await a.transition(fencesOf(f.c).epoch,true);
  await assert.rejects(a.recordIntent(f.c,{replyRequired:true,epochRevision:2}));
  assert.deepEqual(counts(),[0,0]);
});

test('signed duplicate keys, altered signature and noncanonical proof encoding are refused',async t => {
  const {a,enroll,counts} = await setup(t);
  const f = variant('encoding');
  await enroll(f);
  const [header,payload,sig] = f.token.split('.');
  const duplicate = canonical(f.c).replace('"revision":1','"revision":1,"revis\\u0069on":1');
  const input = header+'.'+Buffer.from(duplicate).toString('base64url');
  for (const token of [input+'.'+sign(null,Buffer.from(input),privateKey).toString('base64url'),
    header+'.'+payload+'.'+sig+'=',header+'.'+payload+'.'+Buffer.alloc(64).toString('base64url')]) {
    assert.equal((await publish(a,{...f,token})).status,403);
  }
  assert.deepEqual(counts(),[0,0]);
});

test('identical IDs in different workspaces have independent claims, receipts and cursors',async t => {
  const {a,principal,enroll,counts} = await setup(t);
  const f = variant('tenant');
  await enroll(f);
  const n = {...f.n,workspace_id:'w2'};
  const c = {...f.c,workspace_id:'w2',notice_sha256:digest(canonical(n))};
  await enroll({n,c,reg:f.reg});
  principal('second-pub','w2',c.publisher_id,null,null,'publish');
  principal('second-reader','w2','s','sender','s','read');
  assert.equal((await publish(a,f)).status,200);
  assert.equal((await publish(a,{...f,token:signed(c)})).status,403);
  assert.equal((await call(a,'publish','second-pub',{claim:c.claim_id,generation:1,token:signed(c)})).status,200);
  const page = await call(a,'replay','second-reader',{});
  assert.deepEqual(page.records.map(r=>r.notice.workspace_id),['w2']);
  assert.equal((await call(a,'replay','sender',{cursor:page.cursor})).status,403);
  assert.deepEqual(counts(),[2,2]);
  assert.equal((await call(a,'reconcile','inspect-sender',{claim:'absent'})).outcome,'unknown');
});

test('recovered notice keeps its historical decision and evidence, null historical decision is ineligible',async t => {
  const {a,enroll,counts} = await setup(t);
  const f = variant('recovered');
  const n = {...f.n,event:'recovered',evidence:{recovery_id:'recovery',readiness_id:'ready',disposition_id:'done'}};
  const c = {...f.c,breach_id:null,recovery_id:'recovery',notice_sha256:digest(canonical(n))};
  const recovered = {...f,c,n,token:signed(c)};
  const legacy = {...n,decision:null};
  await assert.rejects(enroll({...recovered,n:legacy,c:{...c,notice_sha256:digest(canonical(legacy))}}));
  await enroll(recovered);
  n.decision = {...n.decision,revision:2};
  assert.equal((await publish(a,recovered)).status,200);
  const [record] = (await call(a,'replay','sender',{})).records;
  assert.equal(record.notice.decision.revision,1);
  assert.deepEqual(record.notice.evidence,n.evidence);
  assert.deepEqual(counts(),[1,1]);
});
