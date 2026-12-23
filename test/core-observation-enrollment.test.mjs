import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

const origin = 'https://core.example.invalid';
const bytes = JSON.stringify({
  invocationId: 'inv', revision: 1, serviceOrigin: origin, relaycastWorkspaceId: 'source',
  agentId: 'registered', requesterAgentId: 'requester', launcherAgentId: 'launcher',
  harness: 'codex', harnessSessionId: 'exact-session',
});
const digest = value => createHash('sha256').update(value).digest('hex');

// The proof represents output from a trusted verifier, never client JSON.
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'core-observation-'));
  const path = join(dir, 'fixture.sqlite');
  const db = new DatabaseSync(path);
  const lifecycle = new DatabaseSync(path);
  t.after(() => { lifecycle.close(); db.close(); rmSync(dir, { recursive: true }); });
  db.exec(`
    CREATE TABLE enrollment (producer TEXT PRIMARY KEY, origin TEXT, source TEXT,
      org TEXT, workspace TEXT, generation INTEGER, key_revision INTEGER, active INTEGER,
      UNIQUE(origin, source));
    CREATE TABLE capture (producer TEXT, body_digest TEXT, origin TEXT, source TEXT,
      org TEXT, workspace TEXT, generation INTEGER, PRIMARY KEY(producer, body_digest));
    CREATE TABLE receipt (org TEXT, workspace TEXT, invocation TEXT, revision INTEGER,
      body_digest TEXT, PRIMARY KEY(org, workspace, invocation, revision));
    CREATE TABLE erased (org TEXT, workspace TEXT, session TEXT, PRIMARY KEY(org, workspace, session));
    INSERT INTO enrollment VALUES ('core','https://core.example.invalid','source','org','dest',1,1,1);
  `);
  const proof = { issuer: 'fixture-issuer', audience: 'observation-ingest', capability: 'core-observation',
    producer: 'core', origin, source: 'source', generation: 1, keyRevision: 1, expires: 10, digest: digest(bytes) };
  const destination = { org: 'org', workspace: 'dest' };

  // Trusted capture-time fixture setup. Upload and proof issuance cannot populate this table.
  function observe(producer, body) {
    db.prepare(`INSERT INTO capture
      SELECT producer, ?, origin, source, org, workspace, generation FROM enrollment
      WHERE producer=? AND active=1`).run(digest(body), producer);
  }
  observe('core', bytes);

  function admit({ verified = proof, body = bytes, upload = destination, now = 1, beforeCommit } = {}) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const row = db.prepare('SELECT * FROM enrollment WHERE producer=?').get(verified.producer);
      const event = JSON.parse(body);
      if (!row?.active || verified.issuer !== 'fixture-issuer' || verified.audience !== 'observation-ingest'
          || verified.capability !== 'core-observation' || verified.expires <= now
          || verified.generation !== row.generation || verified.keyRevision !== row.key_revision
          || verified.origin !== row.origin || verified.source !== row.source
          || event.serviceOrigin !== row.origin || event.relaycastWorkspaceId !== row.source
          || verified.digest !== digest(body) || upload.org !== row.org || upload.workspace !== row.workspace
          || 'org' in event || 'workspace' in event) throw Error('refused');
      const captured = db.prepare(`SELECT 1 FROM capture
        WHERE producer=? AND body_digest=? AND origin=? AND source=? AND generation=?
          AND org=? AND workspace=?`).get(row.producer, verified.digest, row.origin, row.source,
          row.generation, row.org, row.workspace);
      if (!captured) throw Error('unproven capture');
      if (db.prepare('SELECT 1 FROM erased WHERE org=? AND workspace=? AND session=?')
          .get(row.org, row.workspace, event.harnessSessionId)) throw Error('refused');
      const key = [row.org, row.workspace, event.invocationId, event.revision];
      const prior = db.prepare('SELECT body_digest FROM receipt WHERE org=? AND workspace=? AND invocation=? AND revision=?').get(...key);
      if (prior && prior.body_digest !== verified.digest) throw Error('conflict');
      if (!prior) db.prepare('INSERT INTO receipt VALUES (?,?,?,?,?)').run(...key, verified.digest);
      beforeCommit?.();
      db.exec('COMMIT');
      return prior ? 'identical' : 'accepted';
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  return { db, lifecycle, proof, admit, observe, count: () => db.prepare('SELECT count(*) AS n FROM receipt').get().n };
}

for (const [field, value] of Object.entries({
  capability: 'history-upload', audience: 'node-broker', issuer: 'unknown',
  producer: 'other', origin: 'https://other.invalid', source: 'foreign', generation: 0,
  keyRevision: 0, expires: 1, digest: 'substituted',
})) {
  test('refuses invalid ' + field, t => {
    const f = fixture(t);
    assert.throws(() => f.admit({ verified: { ...f.proof, [field]: value } }), /refused/);
    assert.equal(f.count(), 0);
  });
}

test('requires both verified destination components; rejects client tenant claims', t => {
  const f = fixture(t);
  for (const upload of [{ org: 'other', workspace: 'dest' }, { org: 'org', workspace: 'other' }])
    assert.throws(() => f.admit({ upload }), /refused/);
  const body = JSON.stringify({ ...JSON.parse(bytes), org: 'org' });
  assert.throws(() => f.admit({ body, verified: { ...f.proof, digest: digest(body) } }), /refused/);
  assert.equal(f.count(), 0);
});

test('remap after proof verification before admission fences outstanding bytes', t => {
  const f = fixture(t);
  f.lifecycle.exec("UPDATE enrollment SET generation=2, workspace='new'");
  assert.throws(() => f.admit(), /refused/);
  assert.equal(f.count(), 0);
});

test('admission first serializes against a competing remap', t => {
  const f = fixture(t);
  const remap = () => f.lifecycle.exec("UPDATE enrollment SET generation=2, workspace='new'");
  assert.equal(f.admit({ beforeCommit: () => assert.throws(remap, /locked/) }), 'accepted');
  remap();
  assert.equal(f.db.prepare('SELECT workspace FROM receipt').get().workspace, 'dest');
  assert.throws(() => f.admit(), /refused/);
});

test('rollover deduplicates under fresh proof; conflicting content refuses', t => {
  const f = fixture(t);
  assert.equal(f.admit(), 'accepted');
  f.lifecycle.exec('UPDATE enrollment SET key_revision=2');
  assert.throws(() => f.admit(), /refused/);
  const verified = { ...f.proof, keyRevision: 2 };
  assert.equal(f.admit({ verified }), 'identical');
  const body = bytes.replace('exact-session', 'other-session');
  f.observe('core', body);
  assert.throws(() => f.admit({ body, verified: { ...verified, digest: digest(body) } }), /conflict/);
  assert.equal(f.count(), 1);
});

for (const action of ['erase', 'revoke']) {
  test(action + ' prevents replay acknowledgment', t => {
    const f = fixture(t);
    f.admit();
    f.lifecycle.exec(action === 'erase' ? "INSERT INTO erased VALUES ('org','dest','exact-session')" : 'UPDATE enrollment SET active=0');
    assert.throws(() => f.admit(), /refused/);
  });
}

test('precommit failure gives no acknowledgment or receipt', t => {
  const f = fixture(t);
  assert.throws(() => f.admit({ beforeCommit: () => { throw Error('store unavailable'); } }), /store unavailable/);
  assert.equal(f.count(), 0);
});

// All bootstrap decisions below represent independently verified authorities.
function issueModelProof(f, bytesToBind, bootstrap, producer = 'core') {
  const hosted = bootstrap.mode === 'hosted' && bootstrap.platformEnrollment === true;
  const selfHosted = bootstrap.mode === 'self-host' && bootstrap.trustedInstallationIssuer === true
    && bootstrap.operatorApprovedMapping === true;
  const row = f.db.prepare('SELECT * FROM enrollment WHERE producer=? AND active=1').get(producer);
  const event = JSON.parse(bytesToBind);
  if ((!hosted && !selfHosted) || bootstrap.authenticatedCore !== producer || !row
      || event.serviceOrigin !== row.origin || event.relaycastWorkspaceId !== row.source) throw Error('refused');
  return { ...f.proof, producer, origin: row.origin, source: row.source, generation: row.generation,
    keyRevision: row.key_revision, digest: digest(bytesToBind) };
}

test('bootstrap requires authenticated Core and the mode-specific independent authority', t => {
  const f = fixture(t);
  for (const bootstrap of [
    { mode: 'hosted', platformEnrollment: true },
    { mode: 'hosted', authenticatedCore: 'core', nodeEnrollment: true },
    { mode: 'self-host', authenticatedCore: 'core', trustedInstallationIssuer: true },
    { mode: 'self-host', authenticatedCore: 'core', operatorApprovedMapping: true },
  ]) assert.throws(() => issueModelProof(f, bytes, bootstrap), /refused/);
  for (const bootstrap of [
    { mode: 'hosted', authenticatedCore: 'core', platformEnrollment: true },
    { mode: 'self-host', authenticatedCore: 'core', trustedInstallationIssuer: true, operatorApprovedMapping: true },
  ]) assert.deepEqual(issueModelProof(f, bytes, bootstrap), f.proof);
});

test('two service origins can reuse a workspace string without crossing destinations', t => {
  const f = fixture(t);
  f.lifecycle.exec("INSERT INTO enrollment VALUES ('second','https://second.invalid','source','org2','dest2',1,1,1)");
  const body = bytes.replace(origin, 'https://second.invalid');
  f.observe('second', body);
  const verified = issueModelProof(f, body, { mode: 'hosted', authenticatedCore: 'second', platformEnrollment: true }, 'second');
  assert.throws(() => f.admit({ body, verified }), /refused/);
  assert.equal(f.admit({ body, verified, upload: { org: 'org2', workspace: 'dest2' } }), 'accepted');
  assert.equal(f.admit(), 'accepted');
  assert.equal(f.count(), 2);
});

test('fresh upload proof cannot reassign an old pending capture after remap', t => {
  const f = fixture(t);
  f.lifecycle.exec("UPDATE enrollment SET generation=2, workspace='new'");
  const bootstrap = { mode: 'hosted', authenticatedCore: 'core', platformEnrollment: true };
  const upload = { org: 'org', workspace: 'new' };
  const verified = issueModelProof(f, bytes, bootstrap);
  assert.equal(verified.generation, 2);
  assert.throws(() => f.admit({ verified, upload }), /unproven capture/);
  assert.equal(f.count(), 0);

  const body = bytes.replace('"revision":1', '"revision":2');
  f.observe('core', body);
  assert.equal(f.admit({ verified: issueModelProof(f, body, bootstrap), body, upload }), 'accepted');
});

test('pre-enrollment capture remains unavailable after enrollment and fresh issuance', t => {
  const f = fixture(t);
  const body = bytes.replace('exact-session', 'pre-enrollment-session');
  f.observe('new-core', body);
  f.lifecycle.exec("DELETE FROM enrollment; INSERT INTO enrollment VALUES ('new-core','https://core.example.invalid','source','org','dest',2,1,1)");
  const verified = issueModelProof(f, body, { mode: 'hosted', authenticatedCore: 'new-core', platformEnrollment: true }, 'new-core');
  assert.throws(() => f.admit({ body, verified }), /unproven capture/);
  assert.equal(f.count(), 0);
});
