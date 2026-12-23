import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { PostgresDatabase, type Database } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import type { AccessTransport } from "../src/sessions/access.js";
import { decideAsOf, type Decision } from "../src/sessions/audience-decision.js";
import { AudienceEngine } from "../src/sessions/audience-engine.js";
import { fencedTransport } from "../src/sessions/audience-fence.js";
import { commitSuppression, revokeStatus, type Key } from "../src/sessions/audience-ledger.js";
import { isPrivate, samePolicy } from "../src/sessions/audience-policy.js";
import type { ServiceWriters } from "../src/sessions/audience-writers.js";
import { acceptSessionCreated, type IntakeAnswer, type SessionCreatedEvent } from "../src/sessions/session-created.js";
import {
  setWorkspaceAudienceSettings,
  syncTeamDirectory,
  teamGroupsFor,
  workspaceAudienceSettings,
  type WorkspaceAudienceSettings,
} from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { backfillTeamSync } from "../src/teams/team-sync-backfill.js";
import { FakeGate, untouched } from "./support/fake-gate.js";
import { isolatedPostgresPool } from "./support/postgres.js";

/**
 * The session-created intake's races (docs/proposals/session-created-v1-control.md, "Race tests")
 * on real PostgreSQL with truly concurrent connections. session-audience.test.ts runs the same
 * design on PGlite, a single connection, where no two transactions ever overlap; here every
 * contender has its own pooled connection, so row locks, ON CONFLICT waits and READ COMMITTED
 * re-reads are PostgreSQL's own. relaygate is the FakeGate model (test/support/fake-gate.ts),
 * with a random delay before and after each call so gate writes interleave with the ledger's
 * transactions; docs/session-audience-fakegate.md compares that model with relaygate main.
 *
 * Each race repeats SESSION_AUDIENCE_RACE_ITERATIONS times (default 40) with random start
 * offsets, and records which order won so a run shows both orders were exercised. The
 * deterministic cases park one transaction on a test-only trigger and check the other waits;
 * they repeat a quarter as often.
 */

const url = process.env.TEST_DATABASE_URL;
const skip = url ? false : "TEST_DATABASE_URL is not set (requires a throwaway PostgreSQL database)";
const ITERATIONS = Math.max(1, Number(process.env.SESSION_AUDIENCE_RACE_ITERATIONS ?? 40) || 40);
/** The parked (deterministic) cases repeat a quarter as often: each one creates and drops a trigger. */
const PARKED = Math.max(1, Math.ceil(ITERATIONS / 4));
const options = { skip, timeout: 600_000 };
const actor = { kind: "bootstrap" } as const;
const PRIVATE = untouched();

/** 0 to `max` ms, so contenders start in either order. */
const jitter = (max = 3) => delay(Math.floor(Math.random() * (max + 1)));

/**
 * Start offsets for two contenders: by turns both near zero, the first held back, or the second
 * held back, so each order (and the overlaps between) is exercised.
 */
const offsets = (i: number): [() => Promise<void>, () => Promise<void>] => {
  const late = () => jitter(12);
  if (i % 3 === 1) return [jitter, late];
  if (i % 3 === 2) return [late, jitter];
  return [jitter, jitter];
};

/** relaygate's service writers behind a variable network: the gate's own step stays atomic. */
function laggy(writers: ServiceWriters): ServiceWriters {
  const lag = <A extends unknown[], R>(call: (...args: A) => Promise<R>) => async (...args: A): Promise<R> => {
    await jitter(2);
    const reply = await call(...args);
    await jitter(2);
    return reply;
  };
  return {
    read: lag(writers.read),
    history: lag(writers.history),
    narrow: lag(writers.narrow),
    tombstone: lag(writers.tombstone),
    writeDefault: lag(writers.writeDefault),
  };
}

function laggyPerson(send: AccessTransport): AccessTransport {
  return async (request) => {
    await jitter(2);
    const reply = await send(request);
    await jitter(2);
    return reply;
  };
}

/** Polls `condition` until it holds; fails after 20 s rather than hanging. */
async function until(condition: () => Promise<boolean>): Promise<void> {
  for (const deadline = Date.now() + 20_000; Date.now() < deadline; await delay(5)) {
    if (await condition()) return;
  }
  throw new Error("timed out waiting for the interleaving");
}

const settled = (promise: Promise<unknown>) =>
  Promise.race([promise.then(() => true, () => true), delay(0).then(() => false)]);

/** One schema per test: its own migrated tables, an 8-connection pool, and an observer pool. */
async function world(t: test.TestContext) {
  const admin = new pg.Pool({ connectionString: url, max: 4 });
  const schema = `audience_race_${randomUUID().replaceAll("-", "")}`;
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const pool = await isolatedPostgresPool(url!, schema, 8);
  const db = new PostgresDatabase(pool);
  const extra: Database[] = [];
  const barriers: pg.PoolClient[] = [];
  t.after(async () => {
    for (const barrier of barriers) {
      await barrier.query("SELECT pg_advisory_unlock_all()").catch(() => undefined);
      barrier.release();
    }
    for (const other of extra) await other.close().catch(() => undefined);
    try {
      await db.close();
    } finally {
      try {
        await admin.query(`DROP SCHEMA "${schema}" CASCADE`);
      } finally {
        await admin.end();
      }
    }
  });
  await migrate(db);
  /** Another replica: its own pool on the same schema. */
  const replica = async (max = 2) => {
    const other = new PostgresDatabase(await isolatedPostgresPool(url!, schema, max));
    extra.push(other);
    return other;
  };

  const org = randomUUID();
  const ws = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'race fixture')", [org]);
  await db.query(
    `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
     VALUES ($1,$2,'workspace',$3,'fixture')`,
    [ws, org, ws],
  );
  const teams = new OrganizationTeams(db);
  const design = await teams.create({ organizationId: org, name: "Design", actor });
  const finance = await teams.create({ organizationId: org, name: "Finance", actor });
  /** A new member of the org, in `team` when given. */
  const person = async (team?: string) => {
    const id = randomUUID();
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'person')", [id, `p-${id}@example.test`]);
    await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [org, id]);
    if (team) await teams.assign({ organizationId: org, teamId: team, userId: id, actor });
    return id;
  };
  const dana = await person(design.id);
  await setWorkspaceAudienceSettings(db, ws, { teamSync: true, defaultAudience: "single_team" });
  await syncTeamDirectory(db, ws);
  const groups = await teamGroupsFor(db, ws);
  const gidOf = new Map<string, number>();
  let next = 1_000_001;
  for (const groupId of groups.values()) gidOf.set(groupId.toLowerCase(), next++);
  const member = await db.query<{ group_id: string }>("SELECT group_id FROM workspace_member_directory_groups WHERE workspace_id = $1", [ws]);
  if (member.rows[0]) gidOf.set(member.rows[0].group_id.toLowerCase(), next++);
  const designGid = gidOf.get(groups.get(design.id)!.toLowerCase())!;

  const gate = new FakeGate();
  const writers = laggy(gate.writers());
  const engine = new AudienceEngine({ db, writers, directory: async () => ({ gidOf, directoryVersion: gate.directoryVersion }) });
  // History time moves on: an event accepted "now" is after every change above.
  await delay(5);

  const event = (overrides: Partial<SessionCreatedEvent> = {}): SessionCreatedEvent => ({
    type: "session.created.v1",
    event_id: randomUUID(),
    org_id: org,
    workspace_id: ws,
    harness: "claude-code",
    canonical_session_id: `s-${randomUUID()}`,
    creator_user_id: dana,
    attribution: "verified",
    source: "live",
    accepted_at: new Date().toISOString(),
    ...overrides,
  });
  const keyOf = (e: SessionCreatedEvent): Key => ({ orgId: e.org_id, workspaceId: e.workspace_id, sessionId: e.canonical_session_id });
  const intent = async (key: Key) =>
    (await db.query<{ state: string; revision: string; event_id: string | null; decision: string | null; decision_inputs: Record<string, unknown> | null; target_policy: unknown }>(
      `SELECT state, revision, event_id, decision, decision_inputs, target_policy FROM session_audience_init
        WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3`,
      [key.orgId, key.workspaceId, key.sessionId],
    )).rows;
  const obligations = async (key: Key) =>
    (await db.query<{ id: string; kind: string; revision: string; proven_at: unknown; superseded_at: unknown; sent_at: unknown }>(
      `SELECT id, kind, revision, proven_at, superseded_at, sent_at FROM session_audience_obligations
        WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3 ORDER BY id`,
      [key.orgId, key.workspaceId, key.sessionId],
    )).rows;
  /** Accept, then drive the armed write the way the route does. */
  const deliver = async (e: SessionCreatedEvent): Promise<IntakeAnswer> => {
    const answer = await acceptSessionCreated(db, e);
    if (answer.armed !== undefined) await engine.driveDefault(answer.armed);
    return answer;
  };
  const manual = (userId: string) =>
    fencedTransport({ db, orgId: org, workspaceId: ws, userId }, laggyPerson(gate.person(userId, ws)));
  const patch = (send: AccessTransport, id: string, body: Record<string, unknown>) =>
    send({ method: "PATCH", path: `/v1/sessions/${encodeURIComponent(id)}/access`, body: { reason: "set by hand", ...body } });
  /** Every due obligation, until nothing is due (backoff is skipped). */
  const recoverAll = async () => {
    for (let i = 0; i < 10; i++) {
      await db.query("UPDATE session_audience_obligations SET next_attempt_at = now() WHERE proven_at IS NULL AND superseded_at IS NULL");
      if (!(await engine.runDue())) return;
    }
  };
  const gateRows = (id: string) => gate.sessions.get(id)?.history ?? [];

  /**
   * Parks whichever transaction fires `event` on `table` (matching `when`) right after its row
   * changed, holding every lock it took, until release(). AFTER ROW triggers run inside the writer's
   * transaction, so the change is made but not committed.
   */
  async function parkAfter(table: string, event: string, when: string) {
    const key = Math.floor(Math.random() * 1_000_000_000);
    const name = `park_${randomUUID().replaceAll("-", "")}`;
    const barrier = await admin.connect();
    barriers.push(barrier);
    await barrier.query("SELECT pg_advisory_lock($1)", [key]);
    await db.exec(`CREATE FUNCTION "${schema}".${name}() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN PERFORM pg_advisory_xact_lock(${key}); RETURN NULL; END $$;
      CREATE TRIGGER ${name} AFTER ${event} ON "${schema}".${table} FOR EACH ROW WHEN (${when}) EXECUTE FUNCTION "${schema}".${name}();`);
    return {
      reached: () => until(async () => (await admin.query(
        "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND objid = $1", [key])).rows.length > 0),
      release: async () => {
        await barrier.query("SELECT pg_advisory_unlock($1)", [key]);
      },
      /** Drops the trigger and hands the barrier connection back (the admin pool is small). */
      drop: async () => {
        await db.exec(`DROP TRIGGER ${name} ON "${schema}".${table}; DROP FUNCTION "${schema}".${name}();`);
        await barrier.query("SELECT pg_advisory_unlock_all()");
        barriers.splice(barriers.indexOf(barrier), 1);
        barrier.release();
      },
    };
  }
  /** Some backend in this database waits on a row or a heavyweight lock. */
  const lockWaiter = async () => (await admin.query(
    `SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
       AND wait_event IN ('transactionid', 'tuple', 'relation')`)).rows.length > 0;

  return {
    db, admin, schema, org, ws, teams, design, finance, dana, designGid, gate, engine, event, keyOf, intent,
    obligations, deliver, manual, patch, recoverAll, gateRows, person, replica, parkAfter, lockWaiter,
  };
}

type World = Awaited<ReturnType<typeof world>>;

/** Counts of each outcome class, reported so a run shows which orders it exercised. */
function tally(iterations = ITERATIONS) {
  const counts = new Map<string, number>();
  return {
    add: (label: string) => counts.set(label, (counts.get(label) ?? 0) + 1),
    report: (t: test.TestContext, name: string) =>
      t.diagnostic(`${name}: ${iterations} iterations; ${[...counts].sort().map(([k, v]) => `${k}=${v}`).join(", ")}`),
  };
}

test("redelivery racing itself on four connections: one claim, one arm, one relaygate write", options, async (t) => {
  const w = await world(t);
  const seen = tally();
  for (let i = 0; i < ITERATIONS; i++) {
    const e = w.event();
    w.gate.create(e.canonical_session_id, w.ws);
    const answers = await Promise.all(Array.from({ length: 4 }, async () => {
      await jitter();
      return w.deliver(e);
    }));
    assert.ok(answers.every((a) => a.status === 200), JSON.stringify(answers));
    assert.equal(answers.filter((a) => a.body.outcome === "decided").length, 1, "exactly one delivery decided");
    assert.equal(answers.filter((a) => a.armed !== undefined).length, 1, "exactly one delivery armed");
    const rows = await w.intent(w.keyOf(e));
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.event_id, e.event_id);
    assert.equal(rows[0]!.state, "applied");
    const owed = await w.obligations(w.keyOf(e));
    assert.equal(owed.filter((o) => o.kind === "default_write").length, 1, "one default_write obligation");
    assert.equal(w.gateRows(e.canonical_session_id).filter((r) => r.actor_name === "svc:session-defaults").length, 1, "one default write");
    assert.deepEqual(w.gate.sessions.get(e.canonical_session_id)!.policy.acl, [{ gid: w.designGid, perm: "r" }]);
    seen.add(`duplicates_${answers.filter((a) => a.body.outcome === "duplicate").length}`);
  }
  // Two different events for one key at once: one claims it, the other is key_claimed, one write.
  for (let i = 0; i < ITERATIONS; i++) {
    const first = w.event();
    const second = w.event({ canonical_session_id: first.canonical_session_id });
    w.gate.create(first.canonical_session_id, w.ws);
    const answers = await Promise.all([first, second].map(async (e) => {
      await jitter();
      return w.deliver(e);
    }));
    assert.equal(answers.filter((a) => a.status === 200 && a.body.outcome === "decided").length, 1, JSON.stringify(answers));
    assert.equal(answers.filter((a) => a.status === 409 && a.body.error === "key_claimed").length, 1, JSON.stringify(answers));
    assert.equal(w.gateRows(first.canonical_session_id).filter((r) => r.actor_name === "svc:session-defaults").length, 1);
    const claimed = (await w.intent(w.keyOf(first)))[0]!.event_id;
    seen.add(claimed === first.event_id ? "key_first" : "key_second");
  }
  seen.report(t, "redelivery");
});

test("a redelivery that waits on the first delivery's fence row answers duplicate, never key_claimed", options, async (t) => {
  // The first look (priorAnswer) misses the uncommitted delivery; the row lock then waits for it
  // and, in READ COMMITTED, reads its committed event_id. That is this event, not another one.
  const w = await world(t);
  for (let i = 0; i < PARKED; i++) {
    const e = w.event();
    const id = e.canonical_session_id;
    w.gate.create(id, w.ws);
    // A manual Private first: a fence with no event yet.
    await w.patch(w.manual(w.dana), id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
    const park = await w.parkAfter("session_audience_init", "UPDATE", `NEW.event_id = '${e.event_id}'`);
    const first = acceptSessionCreated(w.db, e);
    await park.reached();
    const again = acceptSessionCreated(w.db, e);
    await until(w.lockWaiter);
    await park.release();
    const answers = await Promise.all([first, again]);
    await park.drop();
    assert.deepEqual(answers.map((a) => [a.status, a.body.outcome]), [[200, "fenced"], [200, "duplicate"]], JSON.stringify(answers));
    const refused = await w.db.query("SELECT 1 FROM session_audience_refusals WHERE event_id = $1", [e.event_id]);
    assert.equal(refused.rows.length, 0, "the event is not recorded as refused for its own key");
  }
});

test("intake racing a manual Private: the ledger records the manual change and the default never overwrites it", options, async (t) => {
  const w = await world(t);
  const seen = tally();
  for (let i = 0; i < ITERATIONS; i++) {
    const e = w.event();
    const id = e.canonical_session_id;
    w.gate.create(id, w.ws);
    const [intakeAt, personAt] = offsets(i);
    const [answer, reply] = await Promise.all([
      (async () => {
        await intakeAt();
        return w.deliver(e);
      })(),
      (async () => {
        await personAt();
        return w.patch(w.manual(w.dana), id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
      })(),
    ]);
    assert.equal(answer.status, 200, JSON.stringify(answer));
    await w.recoverAll();

    const [row] = await w.intent(w.keyOf(e));
    assert.equal(row!.state, "manual", "the ledger records the manual change");
    assert.equal(row!.event_id, e.event_id, "the event is recorded too");
    assert.ok(samePolicy((row!.target_policy as { policy: typeof PRIVATE }).policy, PRIVATE));
    const owed = await w.obligations(w.keyOf(e));
    const fence = owed.find((o) => o.kind === "fence" && o.revision === row!.revision);
    assert.ok(fence?.proven_at, "the person's fence is proven");
    // A default proven before the person's change stays proven (at an older revision); none is open.
    assert.ok(owed.filter((o) => o.kind === "default_write").every((o) =>
      o.superseded_at || (o.proven_at && Number(o.revision) < Number(row!.revision))), "no default obligation outlives the fence");
    // relaygate's end state: the person's Private, and no default after the person's write.
    assert.deepEqual(w.gate.sessions.get(id)!.policy, PRIVATE);
    const rows = w.gateRows(id);
    const defaults = rows.filter((r) => r.actor_name === "svc:session-defaults");
    assert.ok(defaults.length <= 1);
    assert.ok(defaults.every((r) => r.version === 1), "a default only ever lands first, at version 0");
    assert.notEqual(rows.at(-1)!.actor_name, "svc:session-defaults", "the default never overwrites the manual change");
    seen.add([
      answer.body.outcome === "fenced" ? "fence_first" : "event_first",
      defaults.length ? "default_landed_then_overwritten" : "default_never_landed",
      reply.kind === "response" ? `person_${reply.status}` : `person_${reply.kind}`,
    ].join("/"));
  }
  seen.report(t, "intake vs manual");
});

test("intake parked after its claim: a manual change waits on the row, then wins", options, async (t) => {
  const w = await world(t);
  for (let i = 0; i < PARKED; i++) {
    const e = w.event();
    const id = e.canonical_session_id;
    w.gate.create(id, w.ws);
    const park = await w.parkAfter("session_audience_init", "INSERT", `NEW.canonical_session_id = '${id}'`);
    const intake = w.deliver(e);
    await park.reached();
    const person = w.patch(w.manual(w.dana), id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
    await until(w.lockWaiter);
    assert.equal(await settled(person), false, "the manual change waits for the claim to commit");
    await park.release();
    const [answer, reply] = await Promise.all([intake, person]);
    await park.drop();
    assert.equal(answer.body.outcome, "decided");
    assert.equal(reply.kind === "response" && reply.status, 200);
    await w.recoverAll();
    assert.equal((await w.intent(w.keyOf(e)))[0]!.state, "manual");
    assert.deepEqual(w.gate.sessions.get(id)!.policy, PRIVATE);
    assert.notEqual(w.gateRows(id).at(-1)!.actor_name, "svc:session-defaults");
  }
});

test("intake racing an erase: suppressed, the revoke proven, and private whichever commits first", options, async (t) => {
  const w = await world(t);
  const seen = tally();
  for (let i = 0; i < ITERATIONS; i++) {
    const e = w.event();
    const id = e.canonical_session_id;
    const key = w.keyOf(e);
    // Half the sessions exist in relaygate; the rest are erased before relaygate saw them.
    const inGate = i % 2 === 0;
    if (inGate) w.gate.create(id, w.ws);
    const [intakeAt, eraseAt] = offsets(Math.floor(i / 2));
    const [answer] = await Promise.all([
      (async () => {
        await intakeAt();
        return w.deliver(e);
      })(),
      (async () => {
        await eraseAt();
        const revoke = await commitSuppression(w.db, key);
        await w.engine.recover(revoke.id);
      })(),
    ]);
    assert.equal(answer.status, 200, JSON.stringify(answer));
    await w.recoverAll();
    const [row] = await w.intent(key);
    assert.equal(row!.state, "suppressed");
    assert.equal(await revokeStatus(w.db, key), "proven");
    const owed = await w.obligations(key);
    assert.ok(owed.filter((o) => o.kind === "default_write").every((o) => o.superseded_at || o.proven_at));
    if (inGate) {
      assert.ok(isPrivate(w.gate.sessions.get(id)!.policy), "private in relaygate");
      assert.notEqual(w.gateRows(id).at(-1)!.actor_name, "svc:session-defaults", "no default after the revoke");
    } else {
      assert.ok(w.gate.tombstones.has(`${id}|${w.ws}`), "tombstoned");
      assert.equal(w.gate.sessions.has(id), false);
    }
    const landed = w.gateRows(id).some((r) => r.actor_name === "svc:session-defaults");
    seen.add(`${inGate ? "in_gate" : "unseen"}/${answer.body.outcome}/${landed ? "default_landed_then_revoked" : "no_default"}`);
  }
  seen.report(t, "intake vs erase");
});

test("the team-sync backfill racing explicit settings: an explicit choice is never overwritten", options, async (t) => {
  const w = await world(t);
  const replicas = [await w.replica(), await w.replica()];
  const owners = await w.replica(4);
  const choices: Array<Partial<WorkspaceAudienceSettings>> = [
    { teamSync: false },
    { teamSync: true, defaultAudience: "private" },
    { defaultAudience: "workspace" },
  ];
  const seen = tally();
  for (let i = 0; i < ITERATIONS; i++) {
    const contested: Array<{ id: string; choice: Partial<WorkspaceAudienceSettings> }> = [];
    for (let j = 0; j < 3; j++) {
      const id = randomUUID();
      await w.db.query(
        `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
         VALUES ($1,$2,'contested',$3,'fixture')`,
        [id, w.org, id],
      );
      contested.push({ id, choice: choices[(i + j) % choices.length]! });
    }
    const [passA, passB] = await Promise.all([
      ...replicas.map(async (replica) => {
        await jitter();
        return backfillTeamSync(replica, { batchSize: 2 });
      }),
      ...contested.map(async ({ id, choice }) => {
        await jitter();
        await owners.transaction((tx) => setWorkspaceAudienceSettings(tx, id, choice));
      }),
    ]) as [Awaited<ReturnType<typeof backfillTeamSync>>, Awaited<ReturnType<typeof backfillTeamSync>>];
    const switched = new Set([...passA.switched, ...passB.switched]);
    assert.equal(passA.switched.length + passB.switched.length, switched.size, "no workspace switched twice");
    for (const { id, choice } of contested) {
      const now = await workspaceAudienceSettings(w.db, id);
      for (const [field, value] of Object.entries(choice)) {
        assert.equal(now[field as keyof WorkspaceAudienceSettings], value, `${id}: the explicit ${field} stands`);
      }
      const history = (await w.db.query<{ team_sync: boolean; default_audience: string }>(
        "SELECT team_sync, default_audience FROM workspace_session_audience_history WHERE workspace_id = $1 ORDER BY effective_from, id",
        [id],
      )).rows;
      // The history ends at the explicit choice; the backfill's switch, if any, came before it.
      assert.deepEqual(history.at(-1), { team_sync: now.teamSync, default_audience: now.defaultAudience });
      if (switched.has(id)) {
        assert.deepEqual(history[0], { team_sync: true, default_audience: "single_team" });
        assert.ok(history.length <= 2);
      } else {
        assert.equal(history.length, 1);
      }
      seen.add(switched.has(id) ? "backfill_first_then_explicit" : "explicit_first_backfill_skipped");
    }
  }
  seen.report(t, "backfill vs explicit (3 workspaces per iteration)");
});

test("the backfill parked mid-insert: an explicit choice waits on it, then overwrites the switch", options, async (t) => {
  const w = await world(t);
  const owner = await w.replica(1);
  for (let i = 0; i < PARKED; i++) {
    const id = randomUUID();
    await w.db.query(
      `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
       VALUES ($1,$2,'contested',$3,'fixture')`,
      [id, w.org, id],
    );
    const park = await w.parkAfter("workspace_session_audience", "INSERT", `NEW.workspace_id = '${id}'`);
    const pass = backfillTeamSync(w.db);
    await park.reached();
    const explicit = owner.transaction((tx) => setWorkspaceAudienceSettings(tx, id, { teamSync: false }));
    await until(w.lockWaiter);
    assert.equal(await settled(explicit), false, "the explicit write waits on the backfill's insert");
    await park.release();
    const [result] = await Promise.all([pass, explicit]);
    await park.drop();
    assert.ok(result.switched.includes(id));
    assert.deepEqual(await workspaceAudienceSettings(w.db, id), { teamSync: false, defaultAudience: "single_team" });
  }
});

type Change = {
  name: string;
  /** The history table whose row the change writes (where the deterministic case parks it). */
  history: string;
  setup?: (w: World, userId: string) => Promise<unknown>;
  run: (w: World, userId: string) => Promise<unknown>;
};
const CHANGES: Change[] = [
  { name: "unassign", history: "session_audience_team_history",
    run: (w, userId) => w.teams.unassign({ organizationId: w.org, teamId: w.design.id, userId, actor }) },
  { name: "add_extra", history: "session_audience_team_history",
    run: (w, userId) => w.teams.addAccessMember({ organizationId: w.org, teamId: w.finance.id, userId, actor }) },
  { name: "move", history: "session_audience_team_history",
    run: (w, userId) => w.teams.assign({ organizationId: w.org, teamId: w.finance.id, userId, actor }) },
  { name: "remove_extra", history: "session_audience_team_history",
    setup: (w, userId) => w.teams.addAccessMember({ organizationId: w.org, teamId: w.finance.id, userId, actor }),
    run: (w, userId) => w.teams.removeAccessMember({ organizationId: w.org, teamId: w.finance.id, userId, actor }) },
  { name: "made_guest", history: "session_audience_role_history",
    run: (w, userId) => w.db.query("UPDATE organization_memberships SET role = 'guest' WHERE organization_id = $1 AND user_id = $2", [w.org, userId]) },
];

/** The recorded decision against decideAsOf over the history as it stands once everything committed. */
async function assertReproducible(w: World, e: SessionCreatedEvent): Promise<string> {
  const [row] = await w.intent(w.keyOf(e));
  const again: Decision = await decideAsOf(w.db, { orgId: w.org, workspaceId: w.ws, userId: e.creator_user_id!, at: e.accepted_at });
  const recorded = { decision: row!.decision, teamId: row!.decision_inputs?.teamId ?? null };
  const replayed = { decision: again.decision, teamId: again.decision === "teams" ? again.teamId : null };
  assert.deepEqual(recorded, replayed, `the decision as of ${e.accepted_at} is the one the committed history gives`);
  return recorded.decision === "teams" ? (recorded.teamId === w.design.id ? "design" : "finance") : String(recorded.decision);
}

test("the as-of decision while team membership changes concurrently matches the committed history", options, async (t) => {
  const w = await world(t);
  const seen = tally();
  for (let i = 0; i < ITERATIONS; i++) {
    for (const change of CHANGES) {
      const userId = await w.person(w.design.id);
      await change.setup?.(w, userId);
      await delay(1);
      const changing = change.run(w, userId);
      // accepted_at falls before, during or after the change.
      await jitter(4);
      const e = w.event({ creator_user_id: userId, accepted_at: new Date().toISOString() });
      w.gate.create(e.canonical_session_id, w.ws);
      const [answer] = await Promise.all([w.deliver(e), changing]);
      assert.equal(answer.status, 200);
      seen.add(`${change.name}/${await assertReproducible(w, e)}`);
    }
  }
  seen.report(t, `as-of vs membership change (${CHANGES.length} changes per iteration)`);
});

test("a membership change in flight across accepted_at: the decision waits for it and matches the history", options, async (t) => {
  const w = await world(t);
  const seen = tally(PARKED);
  for (let i = 0; i < PARKED; i++) {
    for (const change of CHANGES) {
      const userId = await w.person(w.design.id);
      await change.setup?.(w, userId);
      await delay(1);
      // Park the change once its history row is written (effective now), before it commits.
      const park = await w.parkAfter(change.history, "INSERT OR UPDATE", `NEW.user_id = '${userId}'`);
      const changing = change.run(w, userId);
      await park.reached();
      await delay(2);
      // The pipeline accepts the session after the change's effective instant.
      const e = w.event({ creator_user_id: userId, accepted_at: new Date().toISOString() });
      w.gate.create(e.canonical_session_id, w.ws);
      await delay(2);
      const intake = w.deliver(e);
      // The intake either waits on the change (a row lock) or has decided without it.
      await until(async () => (await settled(intake)) || (await w.lockWaiter()));
      const waited = !(await settled(intake));
      await park.release();
      const [answer] = await Promise.all([intake, changing]);
      await park.drop();
      assert.equal(answer.status, 200);
      seen.add(`${change.name}/${waited ? "waited" : "did_not_wait"}/${await assertReproducible(w, e)}`);
    }
  }
  seen.report(t, "as-of with the change parked across accepted_at");
});

for (const scenario of ["primary move", "private setting"] as const) {
  test(`the default cannot widen during an in-flight ${scenario}`, options, async (t) => {
    const w = await world(t);
    const move = scenario === "primary move";
    // Stop after the old primary history closes but before the new one opens,
    // or after a private setting is effective but before its update commits.
    const park = move
      ? await w.parkAfter("session_audience_team_history", "UPDATE", `NEW.user_id = '${w.dana}'`)
      : await w.parkAfter("workspace_session_audience_history", "INSERT", `NEW.workspace_id = '${w.ws}'`);
    const changing = move
      ? w.teams.assign({ organizationId: w.org, teamId: w.finance.id, userId: w.dana, actor })
      : setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "private" });
    await park.reached();
    await delay(5);
    const event = w.event();
    w.gate.create(event.canonical_session_id, w.ws);
    const intake = w.deliver(event);
    await until(async () => (await settled(intake)) || (await w.lockWaiter()));
    const waited = !(await settled(intake));
    await park.release();
    const [answer] = await Promise.all([intake, changing]);
    await park.drop();
    assert.equal(answer.status, 200);
    assert.equal(answer.body.decision, "private");
    assert.equal(waited, true);
    assert.equal(await assertReproducible(w, event), "private");
    assert.deepEqual(await w.obligations(w.keyOf(event)), []);
    assert.deepEqual(w.gateRows(event.canonical_session_id), []);
    if (move) {
      // The retained assignment boundaries touch even though the two audience
      // history triggers used different timestamps. A later event is unambiguous.
      await delay(5);
      const later = w.event();
      await acceptSessionCreated(w.db, later);
      assert.equal(await assertReproducible(w, later), "finance");
    }
  });
}

test("accepted_at preserves sub-millisecond privacy boundaries without rounding into the next microsecond", options, async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "workspace" });
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "private" });
  // Put the two transitions in one millisecond, after all the fixture's history.
  const prefix = new Date(Date.now() + 1000).toISOString().slice(0, 19);
  await w.db.query(
    `UPDATE workspace_session_audience_history SET effective_from =
       CASE WHEN default_audience = 'workspace' THEN $2::timestamptz ELSE $3::timestamptz END
     WHERE workspace_id = $1 AND default_audience IN ('workspace', 'private')`,
    [w.ws, prefix + ".123000Z", prefix + ".123400Z"],
  );
  for (const [fraction, expected] of [
    ["123800", "private"],
    ["123400", "private"],
    ["123399999", "workspace"],
    ["122999999", "teams"],
  ] as const) {
    const event = w.event({ accepted_at: prefix + "." + fraction + "Z" });
    const answer = await acceptSessionCreated(w.db, event);
    assert.equal(answer.body.decision, expected, event.accepted_at);
    if (expected === "private") assert.deepEqual(await w.obligations(w.keyOf(event)), []);
  }

  // Compare the history epoch at the same precision as the setting.
  await w.db.query("UPDATE session_audience_history_epoch SET started_at = $1", [prefix + ".123200Z"]);
  for (const [fraction, expected] of [["123199999", "private"], ["123200", "workspace"]] as const) {
    const event = w.event({ accepted_at: prefix + "." + fraction + "Z" });
    const answer = await acceptSessionCreated(w.db, event);
    assert.equal(answer.body.decision, expected, event.accepted_at);
  }
});
