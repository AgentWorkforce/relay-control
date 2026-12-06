// Explicitly instantiated fixture database. All lifecycle writers acquire the SQLite
// writer reservation FIRST. No network calls or external authority participate.
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { canonical, Refusal, requireBinding, utc, validateOriginal, verifyExport } from './contracts.mjs';

const schema = `
CREATE TABLE clock_authority(id TEXT PRIMARY KEY);
CREATE TABLE fences(id TEXT PRIMARY KEY, revision INTEGER NOT NULL, active INTEGER NOT NULL);
CREATE TABLE registrations(id TEXT PRIMARY KEY, kid TEXT NOT NULL, public_key TEXT NOT NULL);
CREATE TABLE enrollments(id TEXT PRIMARY KEY, delivery TEXT UNIQUE NOT NULL, registration TEXT NOT NULL, epoch_revision INTEGER NOT NULL);
CREATE TABLE principals(handle TEXT PRIMARY KEY, workspace TEXT, actor TEXT, role TEXT, subject TEXT, purpose TEXT);
CREATE TABLE claims(workspace TEXT NOT NULL, id TEXT NOT NULL, logical TEXT NOT NULL, stream TEXT NOT NULL, expected TEXT NOT NULL,
 notice TEXT NOT NULL, generation INTEGER NOT NULL, expires INTEGER NOT NULL, revisions TEXT NOT NULL,
 closed INTEGER DEFAULT 0, closure TEXT, PRIMARY KEY(workspace,id));
CREATE TABLE receipts(logical TEXT PRIMARY KEY, publication TEXT UNIQUE NOT NULL, workspace TEXT NOT NULL, claim TEXT NOT NULL,
 generation INTEGER NOT NULL, proof TEXT NOT NULL, notice TEXT NOT NULL, UNIQUE(workspace,claim));
CREATE TABLE history(logical TEXT PRIMARY KEY, notice TEXT NOT NULL);
CREATE TABLE outbox(logical TEXT PRIMARY KEY REFERENCES receipts(logical));
CREATE TABLE stream_positions(stream TEXT, position INTEGER, cursor TEXT UNIQUE NOT NULL, logical TEXT UNIQUE NOT NULL,
 PRIMARY KEY(stream,position));
`;
const key = (...parts) => JSON.stringify(parts);
export const streamOf = c => key(c.workspace_id,c.audience_role,c.audience_subject_id);
const logicalOf = c => key(c.workspace_id,c.policy_version,c.notice_id,c.audience_role,c.audience_subject_id);
export function fencesOf(c) {
  const enrollment = key(c.workspace_id,c.policy_version,c.message_id,c.delivery_id,c.sender_id,c.recipient_id,c.session_id,c.owner_id);
  return {
    registration:key('export',c.workspace_id,c.issuer,c.host_exporter_id,c.intended_verifier,c.purpose),
    epoch:key('epoch',c.workspace_id,c.recipient_id,c.session_id),
    enrollment:key('intent',enrollment),
    audience:key('audience',streamOf(c)),
    grant:key('grant',enrollment,streamOf(c))
  };
}
// Logical time advances only through explicit same-isolate fixture steps. SQLite
// COMMIT is synchronous here. A wall clock/remote clock cannot implement this contract.
export class SyntheticClock {
  #id = randomUUID();
  get id() { return this.#id; }
  #time;
  #certain = true;
  constructor(time) { this.advance(time); }
  advance(time) {
    if (!Number.isSafeInteger(time) || time < this.#time) this.#certain = false;
    else this.#time = time;
  }
  now() { return this.#certain ? this.#time : undefined; }
}
export class SyntheticLedger {
  constructor(path, {initialize = false, clock, hooks = {}} = {}) {
    this.db = new DatabaseSync(path);
    this.clock = clock;
    this.hooks = hooks;
    this.db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=0');
    if (initialize) {
      this.db.exec('PRAGMA journal_mode=WAL;' + schema);
      if (clock instanceof SyntheticClock) this.run('INSERT INTO clock_authority VALUES(?)',clock.id);
    }
  }
  one(sql,...args) { return this.db.prepare(sql).get(...args); }
  run(sql,...args) { return this.db.prepare(sql).run(...args); }

  async transaction(work) {
    // Independent fixture connections can make progress while the winner is paused.
    for (let i = 0; ; i++) {
      try { this.db.exec('BEGIN IMMEDIATE'); break; }
      catch (err) {
        if (err.errcode !== 5 || i >= 1000) throw err;
        await this.hooks.busy?.();
        await delay(1);
      }
    }
    try {
      const result = await work();
      await this.hooks.beforeCommit?.();
      result.guard?.(); // Fixture logical time cannot advance during synchronous COMMIT.
      this.db.exec('COMMIT');
      return result.value;
    } catch (err) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK');
      throw err;
    }
  }
  // The fixture owner provisions each lifecycle authority separately. No HTTP
  // operation can create any of them or implicitly re-enable a retired record.
  addFence(id) { this.run('INSERT OR IGNORE INTO fences VALUES(?,1,1)',id); }
  async registerExporter(c, registration) {
    const {registration:id} = fencesOf(c);
    return this.transaction(() => {
      this.run('INSERT OR IGNORE INTO registrations VALUES(?,?,?)',id,registration.kid,registration.public_key);
      const pinned = this.one('SELECT * FROM registrations WHERE id=?',id);
      requireBinding(pinned.kid === registration.kid && pinned.public_key === registration.public_key);
      this.addFence(id);
      return {};
    });
  }
  async recordEpoch(c) {
    return this.transaction(() => { this.addFence(fencesOf(c).epoch); return {}; });
  }
  async recordIntent(c, {replyRequired, epochRevision}) {
    const ids = fencesOf(c);
    return this.transaction(() => {
      requireBinding(replyRequired === true && this.current(ids.epoch,epochRevision));
      const delivery = key(c.workspace_id,c.policy_version,c.message_id,c.delivery_id);
      this.run('INSERT OR IGNORE INTO enrollments VALUES(?,?,?,?)',ids.enrollment,delivery,ids.registration,epochRevision);
      const original = this.one('SELECT * FROM enrollments WHERE delivery=?',delivery);
      requireBinding(original.id === ids.enrollment && original.registration === ids.registration &&
        original.epoch_revision === epochRevision);
      this.addFence(ids.enrollment);
      return {};
    });
  }
  async grantAudience(c) {
    return this.transaction(() => {
      const ids = fencesOf(c);
      requireBinding(this.one('SELECT id FROM enrollments WHERE id=?',ids.enrollment));
      this.addFence(ids.audience);
      this.addFence(ids.grant);
      return {};
    });
  }
  appendPosition(stream,logical) {
    this.run(`INSERT INTO stream_positions SELECT ?,COALESCE(MAX(position),0)+1,?,?
      FROM stream_positions WHERE stream=?`,stream,randomUUID(),logical,stream);
  }
  // Trusted fixture import of an immutable local observation. It occupies an
  // examined position but has neither a publication receipt nor an outbox item.
  async retainLegacyNotice(notice) {
    const bytes = canonical(notice);
    requireBinding(notice.decision === null && ['sender','owner'].includes(notice.audience) &&
      notice.audience_id === notice[notice.audience + '_id']);
    const scope = {...notice,audience_role:notice.audience,audience_subject_id:notice.audience_id};
    const logical = logicalOf(scope);
    return this.transaction(() => {
      requireBinding(this.one('SELECT id FROM enrollments WHERE id=?',fencesOf(scope).enrollment));
      requireBinding(!this.one('SELECT id FROM claims WHERE logical=?',logical));
      this.run('INSERT INTO history VALUES(?,?)',logical,bytes);
      this.appendPosition(streamOf(scope),logical);
      return {};
    });
  }
  async enroll(c, notice, generation, expires) {
    c = structuredClone(c);
    notice = structuredClone(notice);
    validateOriginal(c,notice);
    requireBinding(Number.isSafeInteger(generation) && generation > 0 && Number.isSafeInteger(expires));
    return this.transaction(() => {
      const ids = fencesOf(c);
      const original = this.one('SELECT * FROM enrollments WHERE id=?',ids.enrollment);
      if (!original) throw new Error('unavailable');
      requireBinding(original.registration === ids.registration && this.current(ids.epoch,original.epoch_revision));
      const revisions = {};
      for (const id of Object.values(ids)) {
        const row = this.one('SELECT * FROM fences WHERE id=?',id);
        if (!row) throw new Error('unavailable');
        requireBinding(row.active);
        revisions[id] = row.revision;
      }
      requireBinding(!this.one('SELECT logical FROM history WHERE logical=?',logicalOf(c)));
      const prior = this.one('SELECT * FROM claims WHERE logical=? ORDER BY generation DESC LIMIT 1',logicalOf(c));
      requireBinding(!prior || (prior.closure === 'not_sent' && generation > prior.generation &&
        prior.notice === canonical(notice)));
      this.run('INSERT INTO claims(workspace,id,logical,stream,expected,notice,generation,expires,revisions) VALUES(?,?,?,?,?,?,?,?,?)',
        c.workspace_id,c.claim_id,logicalOf(c),streamOf(c),canonical(c),canonical(notice),generation,expires,JSON.stringify(revisions));
      return {};
    });
  }
  async transition(id, active = false) {
    return this.transaction(() => {
      requireBinding(this.run('UPDATE fences SET active=?,revision=revision+1 WHERE id=?',Number(active),id).changes === 1);
      return {};
    });
  }
  async close(workspace,id) {
    return this.transaction(() => {
      const committed = this.one('SELECT publication FROM receipts WHERE workspace=? AND claim=?',workspace,id);
      const closure = committed ? 'committed' : 'not_sent';
      requireBinding(this.run('UPDATE claims SET closed=1,closure=? WHERE workspace=? AND id=?',closure,workspace,id).changes === 1);
      return {value:closure};
    });
  }
  authorize(handle,purpose) {
    const p = this.one('SELECT * FROM principals WHERE handle=? AND purpose=?',handle,purpose);
    requireBinding(p);
    return p;
  }
  current(id,revision) {
    const fence = this.one('SELECT * FROM fences WHERE id=?',id);
    if (!fence) throw new Error('unavailable');
    return !!fence.active && fence.revision === revision;
  }
  getClaim(workspace,id) {
    const row = this.one('SELECT * FROM claims WHERE workspace=? AND id=?',workspace,id);
    requireBinding(row);
    return row;
  }
  readGrant(row) {
    const c = JSON.parse(row.expected);
    const ids = fencesOf(c);
    const revisions = JSON.parse(row.revisions);
    return [ids.audience,ids.grant].every(id => this.current(id,revisions[id]));
  }
  async publish(handle, {claim, generation, token}) {
    return this.transaction(() => {
      const p = this.authorize(handle,'publish');
      const row = this.getClaim(p.workspace,claim);
      const c = JSON.parse(row.expected);
      requireBinding(p.workspace === c.workspace_id && p.actor === c.publisher_id && generation === row.generation);
      const registration = this.one('SELECT * FROM registrations WHERE id=?',fencesOf(c).registration);
      if (!registration) throw new Error('unavailable');
      const signed = verifyExport(token,c,registration);
      const existing = this.one('SELECT * FROM receipts WHERE logical=?',row.logical);
      requireBinding(Object.entries(JSON.parse(row.revisions)).every(([id,rev]) => this.current(id,rev)));
      // Only a shared, explicitly installed deterministic clock can certify this fixture.
      const checkTime = () => {
        if (!(this.clock instanceof SyntheticClock) ||
            !this.one('SELECT id FROM clock_authority WHERE id=?',this.clock.id)) throw new Error('unavailable');
        const now = this.clock.now();
        if (!Number.isSafeInteger(now)) throw new Error('unavailable');
        requireBinding(utc(signed.issued_at) <= now && now < Math.min(utc(signed.expires_at),row.expires));
        return now;
      };
      const verified = checkTime();
      const guard = () => {
        if (checkTime() < verified) throw new Error('unavailable');
      };
      if (existing) {
        requireBinding(existing.claim === claim && existing.notice === row.notice);
        return {value:{outcome:'committed',publication:existing.publication},guard};
      }
      requireBinding(!row.closed);
      const publication = randomUUID();
      this.run('INSERT INTO receipts VALUES(?,?,?,?,?,?,?)',row.logical,publication,p.workspace,claim,generation,token,row.notice);
      this.run('INSERT INTO outbox VALUES(?)',row.logical);
      this.appendPosition(row.stream,row.logical);
      return {value:{outcome:'committed',publication},guard};
    });
  }
  async reconcile(handle, {claim}) {
    return this.transaction(() => {
      const p = this.authorize(handle,'response-policy.reconcile.v1');
      const row = this.one('SELECT * FROM claims WHERE workspace=? AND id=?',p.workspace,claim);
      if (!row) return {value:{outcome:'unknown'}};
      const c = JSON.parse(row.expected);
      requireBinding(p.workspace === c.workspace_id && p.actor === c.publisher_id && p.role === c.audience_role && p.subject === c.audience_subject_id && this.readGrant(row));
      const receipt = this.one('SELECT publication FROM receipts WHERE workspace=? AND claim=?',p.workspace,claim);
      return {value:receipt ? {outcome:'committed', publication:receipt.publication} :
        {outcome:row.closure === 'not_sent' ? 'not_sent' : 'unknown'}};
    });
  }
  async page(handle, {cursor = null, limit = 50}) {
    return this.transaction(() => {
      const p = this.authorize(handle,'read');
      requireBinding(typeof p.subject === 'string' && p.subject.length && p.subject === p.actor);
      const stream = key(p.workspace,p.role,p.subject);
      requireBinding(this.one('SELECT active FROM fences WHERE id=?',key('audience',stream))?.active);
      requireBinding(cursor === null || typeof cursor === 'string');
      requireBinding(Number.isSafeInteger(limit) && limit >= 1 && limit <= 100);
      let position = 0;
      if (cursor !== null) {
        const previous = this.one('SELECT position FROM stream_positions WHERE stream=? AND cursor=?',stream,cursor);
        requireBinding(previous);
        position = previous.position;
      }
      const rows = this.db.prepare(`SELECT o.cursor,r.publication,c.* FROM stream_positions o
        LEFT JOIN receipts r USING(logical) LEFT JOIN claims c ON c.workspace=r.workspace AND c.id=r.claim
        WHERE o.stream=? AND o.position>? ORDER BY o.position LIMIT ?`).all(stream,position,limit);
      const records = rows.filter(row => row.publication && this.readGrant(row)).map(row =>
        ({publication:row.publication,notice:JSON.parse(row.notice)}));
      return {value:{records,cursor:rows.at(-1)?.cursor ?? cursor}};
    });
  }
}

// In-process Fetch seam for synthetic callers. Never imported by the server.
export function syntheticHandler(store) {
  return async request => {
    const op = new URL(request.url).pathname;
    const method = new Map([['/synthetic/response-policy/publish','publish'],
      ['/synthetic/response-policy/reconcile','reconcile'],['/synthetic/response-policy/replay','page']]).get(op);
    if (!method || request.method !== 'POST') return new Response(null,{status:404});
    try {
      if (!store) throw new Error('unavailable');
      const handle = request.headers.get('x-fixture-principal');
      requireBinding(handle);
      let input;
      try { input = await request.json(); } catch { throw new Refusal(); }
      const allowed = {publish:['claim','generation','token'],reconcile:['claim'],page:['cursor','limit']}[method];
      requireBinding(input && Object.getPrototypeOf(input) === Object.prototype &&
        Object.keys(input).every(k => allowed.includes(k)));
      if (method !== 'page') requireBinding(typeof input.claim === 'string');
      const value = await store[method](handle,input);
      return Response.json(value);
    } catch (err) {
      const refused = err instanceof Refusal;
      return Response.json({outcome:refused ? 'refused' : 'unknown'},{status:refused ? 403 : 503});
    }
  };
}
