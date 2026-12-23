import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createServer } from "node:http";
import { createApp } from "../src/app.js";
import { loadSessionAudienceConfig, type SelfhostConfig } from "../src/config.js";
import type { Database } from "../src/database.js";
import { ControlPlaneStore } from "../src/store.js";
import { migrate } from "../src/migrations.js";
import type { AccessReply, AccessRequest, AccessTransport } from "../src/sessions/access.js";
import { AudienceEngine } from "../src/sessions/audience-engine.js";
import { fencedTransport } from "../src/sessions/audience-fence.js";
import { commitManual, commitSuppression, revokeStatus, type Key } from "../src/sessions/audience-ledger.js";
import { isSubset, normalize, samePolicy, type Policy } from "../src/sessions/audience-policy.js";
import type { HistoryRow, ServiceReply, ServiceWriters } from "../src/sessions/audience-writers.js";
import { acceptSessionCreated, parseSessionCreated, type SessionCreatedEvent } from "../src/sessions/session-created.js";
import { setWorkspaceAudienceSettings, syncTeamDirectory, teamGroupsFor } from "../src/teams/directory-sync.js";
import { OrganizationTeams } from "../src/teams/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

/**
 * Default audience at session creation (docs/proposals/session-created-v1-control.md): the intake,
 * the ledger, manual fences, recovery and erasure against a model of relaygate's access rules.
 * These are the design's race tests; wiring stays off until they and the relaygate half pass.
 */

type Row = { seq: number; actor_name: string; version: number; reason: string; after: unknown };
type GateSession = {
  version: number;
  runtime: boolean;
  reset: boolean;
  policy: Policy;
  workspace: string | null;
  history: Row[];
};

const OWNER_GID = 100;
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 8) } };
const untouched = (): Policy => ({ mode: "600", acl: [], users: [], gid: OWNER_GID, label: null });

/** relaygate's session access, as the fence, deny-only and defaults designs define it. */
class FakeGate {
  sessions = new Map<string, GateSession>();
  tombstones = new Map<string, number>(); // `${id}|${ws}` -> version
  tombstoneHistory = new Map<string, Row[]>();
  seq = 0;
  directoryVersion = 7;
  /** Hold the next default write until released (it is applied only then). */
  hold: { release: () => void; promise: Promise<void> } | null = null;
  loseNextDefault = false;
  loseNextNarrow = false;
  loseNextPerson = false;
  writes: Array<{ actor: string; kind: string; reason: string }> = [];

  create(id: string, workspace: string) {
    this.sessions.set(id, { version: 0, runtime: false, reset: false, policy: untouched(), workspace, history: [] });
  }

  card(id: string) {
    const s = this.sessions.get(id)!;
    return { runtime: s.runtime, reset: s.reset, access: { sessionId: id, ...s.policy, version: s.version }, features: ["fence"] };
  }

  #write(id: string, actor: string, policy: Policy, reason: string, kind: string, flags: { runtime?: boolean; reset?: boolean } = {}) {
    const s = this.sessions.get(id)!;
    s.version += 1;
    s.policy = normalize(policy);
    s.runtime = flags.runtime ?? true;
    s.reset = flags.reset ?? false;
    s.history.push({ seq: ++this.seq, actor_name: actor, version: s.version, reason, after: { ...s.policy } });
    this.writes.push({ actor, kind, reason });
  }

  #deny(status: number, code: string, extra: Record<string, unknown> = {}): ServiceReply {
    return { kind: "response", status, body: { ok: false, error: { code, message: code }, ...extra } };
  }

  /** The person's transport (their own read token). */
  person(userId: string, workspace: string): AccessTransport {
    return async (request: AccessRequest): Promise<AccessReply> => {
      const match = request.path.match(/^\/v1\/sessions\/([^/]+)\/access(\/reset|\/history)?$/);
      assert.ok(match, request.path);
      const id = decodeURIComponent(match[1]!);
      const s = this.sessions.get(id);
      if (!s) return this.#deny(404, "relaygate_not_found") as AccessReply;
      if (request.method === "GET" && !match[2]) return { kind: "response", status: 200, body: this.card(id) };
      if (request.method === "GET") return { kind: "response", status: 200, body: { rows: s.history } };
      const body = request.body as Record<string, unknown>;
      if (body.expectedVersion !== s.version) return this.#deny(409, "relaygate_conflict", { currentVersion: s.version }) as AccessReply;
      const reason = String(body.reason);
      if (match[2] === "/reset") {
        this.#write(id, `ctl:${userId}`, untouched(), reason, "reset", { runtime: false, reset: true });
      } else if (body.fence === true) {
        assert.equal(body.workspaceId, workspace);
        this.#write(id, `ctl:${userId}`, s.policy, reason, "fence", { runtime: s.runtime, reset: s.reset });
      } else {
        const next = normalize({
          mode: (body.mode as string) ?? s.policy.mode,
          acl: (body.acl as Policy["acl"]) ?? s.policy.acl,
          users: (body.users as Policy["users"]) ?? s.policy.users,
          gid: s.policy.gid,
          label: s.policy.label,
        });
        // relaygate refuses an owner write that changes nothing.
        if (samePolicy(next, s.policy)) return this.#deny(403, "relaygate_denied") as AccessReply;
        this.#write(id, `ctl:${userId}`, next, reason, "patch");
      }
      if (this.loseNextPerson) {
        this.loseNextPerson = false;
        return { kind: "lost" };
      }
      return { kind: "response", status: 200, body: this.card(id) };
    };
  }

  writers(): ServiceWriters {
    const scope = (id: string, ws: string) => {
      const s = this.sessions.get(id);
      if (!s) return "missing";
      return s.workspace === ws ? "in_workspace" : s.workspace === null ? "unscoped" : "other_workspace";
    };
    const scopeDeny = (scoped: string): ServiceReply =>
      scoped === "unscoped" ? this.#deny(409, "relaygate_conflict", { detail: scoped }) : this.#deny(404, "relaygate_not_found", { detail: scoped });
    return {
      read: async (_which, id, ws) => {
        const scoped = scope(id, ws);
        if (scoped === "missing" && this.tombstones.has(`${id}|${ws}`)) {
          return { kind: "response", status: 200, body: { tombstone: true, version: this.tombstones.get(`${id}|${ws}`) } };
        }
        if (scoped !== "in_workspace") return scopeDeny(scoped);
        return { kind: "response", status: 200, body: this.card(id) };
      },
      history: async (_which, id, ws): Promise<HistoryRow[]> => {
        const rows = this.sessions.get(id)?.history ?? this.tombstoneHistory.get(`${id}|${ws}`) ?? [];
        return rows.map((r) => ({ seq: r.seq, actorName: r.actor_name, version: r.version, reason: r.reason, after: r.after }));
      },
      narrow: async (id, body) => {
        const scoped = scope(id, body.workspaceId);
        if (scoped !== "in_workspace") return scopeDeny(scoped);
        const s = this.sessions.get(id)!;
        if (body.expectedVersion !== s.version) return this.#deny(409, "relaygate_conflict", { currentVersion: s.version });
        const next = body.fence ? s.policy : normalize({
          mode: body.mode ?? s.policy.mode,
          acl: (body.acl as Policy["acl"]) ?? s.policy.acl,
          users: (body.users as Policy["users"]) ?? s.policy.users,
          gid: s.policy.gid,
          label: s.policy.label,
        });
        if (!isSubset(next, s.policy)) return this.#deny(403, "relaygate_denied", { detail: "not_a_subset" });
        this.#write(id, "svc:session-recovery", next, body.reason, body.fence ? "fence" : "narrow");
        if (this.loseNextNarrow) {
          this.loseNextNarrow = false;
          return { kind: "lost", why: "network" };
        }
        return { kind: "response", status: 200, body: { ...(body.fence ? { fence: true } : {}), ...this.card(id) } };
      },
      tombstone: async (id, body) => {
        const scoped = scope(id, body.workspaceId);
        if (scoped !== "missing") return this.#deny(409, "relaygate_conflict", { detail: "exists", scope: scoped });
        const k = `${id}|${body.workspaceId}`;
        const current = this.tombstones.get(k) ?? 0;
        if (body.expectedVersion !== current) return this.#deny(409, "relaygate_conflict", { currentVersion: current });
        this.tombstones.set(k, current + 1);
        const rows = this.tombstoneHistory.get(k) ?? [];
        rows.push({ seq: ++this.seq, actor_name: "svc:session-recovery", version: current + 1, reason: body.reason, after: { tombstone: true } });
        this.tombstoneHistory.set(k, rows);
        this.writes.push({ actor: "svc:session-recovery", kind: "tombstone", reason: body.reason });
        return { kind: "response", status: 200, body: { tombstone: true, version: current + 1 } };
      },
      writeDefault: async (id, body) => {
        if (this.hold) await this.hold.promise;
        const scoped = scope(id, body.workspaceId);
        if (scoped === "missing") {
          return this.tombstones.has(`${id}|${body.workspaceId}`) ? this.#deny(409, "relaygate_conflict", { detail: "tombstoned" }) : scopeDeny(scoped);
        }
        if (scoped !== "in_workspace") return scopeDeny(scoped);
        const s = this.sessions.get(id)!;
        if (s.version !== 0) return this.#deny(409, "relaygate_conflict", { currentVersion: s.version });
        if (body.expectedDirectoryVersion !== this.directoryVersion) return this.#deny(409, "relaygate_conflict", { detail: "directory_stale" });
        this.#write(id, "svc:session-defaults", { mode: "600", acl: [{ gid: body.directoryGid, perm: "r" }], users: [], gid: OWNER_GID, label: null }, body.reason, "default");
        if (this.loseNextDefault) {
          this.loseNextDefault = false;
          return { kind: "lost", why: "network" };
        }
        return { kind: "response", status: 200, body: this.card(id) };
      },
    };
  }

  holdDefaults() {
    let release!: () => void;
    const promise = new Promise<void>((resolve) => (release = resolve));
    this.hold = { release: () => { this.hold = null; release(); }, promise };
  }
}

async function world(t: test.TestContext) {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const org = randomUUID();
  const ws = randomUUID();
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'fixture')", [org]);
  await db.query(
    `INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
     VALUES ($1,$2,'workspace',$3,'fixture')`,
    [ws, org, ws],
  );
  const people: Record<string, string> = {};
  for (const [name, role] of [["dana", "member"], ["dual", "member"], ["solo", "member"], ["guest", "guest"], ["eve", "member"]] as const) {
    const id = randomUUID();
    people[name] = id;
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [id, `${name}@example.test`, name]);
    await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [org, id, role]);
  }
  const actor = { kind: "bootstrap" } as const;
  const teams = new OrganizationTeams(db);
  const design = await teams.create({ organizationId: org, name: "Design", actor });
  const finance = await teams.create({ organizationId: org, name: "Finance", actor });
  await teams.assign({ organizationId: org, teamId: design.id, userId: people.dana!, actor });
  await teams.assign({ organizationId: org, teamId: design.id, userId: people.dual!, actor });
  await teams.addAccessMember({ organizationId: org, teamId: finance.id, userId: people.dual!, actor });
  await teams.assign({ organizationId: org, teamId: finance.id, userId: people.eve!, actor });
  await setWorkspaceAudienceSettings(db, ws, { teamSync: true, defaultAudience: "single_team" });
  await syncTeamDirectory(db, ws);
  const groups = await teamGroupsFor(db, ws);
  const gidOf = new Map<string, number>();
  let next = 1_000_001;
  for (const groupId of groups.values()) gidOf.set(groupId.toLowerCase(), next++);
  const member = await db.query<{ group_id: string }>("SELECT group_id FROM workspace_member_directory_groups WHERE workspace_id = $1", [ws]);
  if (member.rows[0]) gidOf.set(member.rows[0].group_id.toLowerCase(), next++);
  const gate = new FakeGate();
  const engine = new AudienceEngine({
    db,
    writers: gate.writers(),
    directory: async () => ({ gidOf, directoryVersion: gate.directoryVersion }),
  });
  const designGid = gidOf.get(groups.get(design.id)!.toLowerCase())!;
  const memberGid = member.rows[0] ? gidOf.get(member.rows[0].group_id.toLowerCase())! : null;
  // History time moves on: an event accepted "now" is after every change above.
  await new Promise((resolve) => setTimeout(resolve, 5));
  const event = (overrides: Partial<SessionCreatedEvent> = {}): SessionCreatedEvent => ({
    type: "session.created.v1",
    event_id: randomUUID(),
    org_id: org,
    workspace_id: ws,
    harness: "claude-code",
    canonical_session_id: `s-${randomUUID()}`,
    creator_user_id: people.dana!,
    attribution: "verified",
    source: "live",
    accepted_at: new Date().toISOString(),
    ...overrides,
  });
  const keyOf = (e: SessionCreatedEvent): Key => ({ orgId: e.org_id, workspaceId: e.workspace_id, sessionId: e.canonical_session_id });
  const intent = async (key: Key) =>
    (await db.query<{ state: string; revision: string; decision: string | null; decision_inputs: Record<string, unknown> | null; reason: string | null }>(
      "SELECT state, revision, decision, decision_inputs, reason FROM session_audience_init WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3",
      [key.orgId, key.workspaceId, key.sessionId],
    )).rows[0];
  const obligations = async (key: Key) =>
    (await db.query<{ id: string; kind: string; revision: string; proven_at: unknown; superseded_at: unknown; share_outcome: string | null; last_error: string | null; needs_admin: string | null }>(
      `SELECT id, kind, revision, proven_at, superseded_at, share_outcome, last_error, needs_admin FROM session_audience_obligations
        WHERE org_id = $1 AND workspace_id = $2 AND canonical_session_id = $3 ORDER BY id`,
      [key.orgId, key.workspaceId, key.sessionId],
    )).rows;
  /** Accept, then drive the armed write the way the route does. */
  const deliver = async (e: SessionCreatedEvent) => {
    const answer = await acceptSessionCreated(db, e);
    if (answer.armed !== undefined) await engine.driveDefault(answer.armed);
    return answer;
  };
  const manual = (userId: string) =>
    fencedTransport({ db, orgId: org, workspaceId: ws, userId }, gate.person(userId, ws));
  const patch = (send: AccessTransport, id: string, body: Record<string, unknown>) =>
    send({ method: "PATCH", path: `/v1/sessions/${encodeURIComponent(id)}/access`, body: { reason: "set by hand", ...body } });
  /** Every due obligation, until nothing is due (backoff is skipped). */
  const recoverAll = async () => {
    for (let i = 0; i < 10; i++) {
      await db.query("UPDATE session_audience_obligations SET next_attempt_at = now() WHERE proven_at IS NULL AND superseded_at IS NULL");
      if (!(await engine.runDue())) return;
    }
  };
  return { db, org, ws, people, design, finance, designGid, memberGid, gate, engine, event, keyOf, intent, obligations, deliver, manual, patch, recoverAll, teams };
}

const policyOf = (gate: FakeGate, id: string) => gate.sessions.get(id)!.policy;
const PRIVATE: Policy = untouched();

test("the intake parses only the RFC's fields, with Idempotency-Key equal to event_id", () => {
  const good = {
    type: "session.created.v1", event_id: randomUUID(), org_id: randomUUID(), workspace_id: randomUUID(), harness: "codex",
    canonical_session_id: "abc", creator_user_id: randomUUID(), attribution: "verified", source: "live", accepted_at: "2026-12-21T10:00:00.123Z",
  };
  const ok = parseSessionCreated(JSON.stringify(good), good.event_id);
  assert.ok(!("status" in ok));
  const reject = (body: unknown, key: string | undefined = good.event_id) => {
    const answer = parseSessionCreated(JSON.stringify(body), key);
    assert.ok("status" in answer && answer.status === 422, JSON.stringify(body));
  };
  reject(good, "");
  reject(good, randomUUID());
  reject({ ...good, extra: 1 });
  reject({ ...good, type: "session.created.v2" });
  reject({ ...good, source: "backfill" });
  reject({ ...good, accepted_at: "2026-12-21 10:00:00" });
  reject({ ...good, accepted_at: "2026-12-21T10:00:00+01:00" });
  reject({ ...good, attribution: "verified", creator_user_id: null });
  reject({ ...good, workspace_id: "" });
  const { harness: _drop, ...missing } = good;
  reject(missing);
  assert.equal((parseSessionCreated("not json", good.event_id) as { status: number }).status, 422);
});

test("a single-team uploader's session gets the team default once; redelivery is a no-op", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const first = await w.deliver(e);
  assert.equal(first.status, 200);
  assert.equal(first.body.decision, "teams");
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id).acl, [{ gid: w.designGid, perm: "r" }]);
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applied");
  const again = await w.deliver(e);
  assert.equal(again.status, 200);
  assert.equal(again.body.outcome, "duplicate");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 1);
  // The decision inputs record the creator checked against the org's members.
  const inputs = (await w.intent(w.keyOf(e)))!.decision_inputs!;
  assert.deepEqual(inputs.creatorMemberNow, { role: "member" });
  assert.deepEqual(inputs.creatorMemberAt, { role: "member" });
});

test("the same event_id with a different body is event_mismatch; another event_id for the key is key_claimed", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  await w.deliver(e);
  const mismatch = await w.deliver({ ...e, harness: "codex" });
  assert.equal(mismatch.status, 409);
  assert.equal(mismatch.body.error, "event_mismatch");
  const other = { ...e, event_id: randomUUID() };
  const claimed = await w.deliver(other);
  assert.equal(claimed.status, 409);
  assert.equal(claimed.body.error, "key_claimed");
  // A retry of the refused event answers the same way.
  assert.equal((await w.deliver(other)).body.error, "key_claimed");
  assert.equal(w.gate.writes.length, 1);
});

test("replay, reconstruction, unknown attribution, two teams, a guest and a non-member stay private with no write", async (t) => {
  const w = await world(t);
  const cases: Array<[Partial<SessionCreatedEvent>, string]> = [
    [{ source: "replay" }, "source_replay"],
    [{ source: "reconstruction" }, "source_reconstruction"],
    [{ source: "legacy_replay" }, "source_legacy_replay"],
    [{ attribution: "unknown", creator_user_id: null }, "attribution_unknown"],
    [{ creator_user_id: w.people.dual! }, "several_teams"],
    [{ creator_user_id: w.people.guest! }, "guest"],
    [{ creator_user_id: randomUUID() }, "creator_not_member"],
    [{ accepted_at: "2020-01-01T00:00:00Z" }, "before_history"],
  ];
  for (const [overrides, reason] of cases) {
    const e = w.event(overrides);
    w.gate.create(e.canonical_session_id, w.ws);
    const answer = await w.deliver(e);
    assert.equal(answer.status, 200);
    assert.equal(answer.body.decision, "private", reason);
    const intent = (await w.intent(w.keyOf(e)))!;
    assert.equal(intent.state, "private");
    assert.equal(intent.reason, reason);
  }
  assert.equal(w.gate.writes.length, 0);
});

test("single_team: an uploader in no team gets the workspace default, recorded with reason no_team", async (t) => {
  const w = await world(t);
  const e = w.event({ creator_user_id: w.people.solo! });
  w.gate.create(e.canonical_session_id, w.ws);
  const answer = await w.deliver(e);
  assert.equal(answer.status, 200);
  assert.equal(answer.body.decision, "workspace");
  const intent = (await w.intent(w.keyOf(e)))!;
  assert.equal(intent.state, "applied");
  assert.equal(intent.decision, "workspace");
  assert.equal(intent.reason, null);
  assert.equal(intent.decision_inputs!.reason, "no_team");
  assert.deepEqual(intent.decision_inputs!.teamsAt, []);
  assert.deepEqual(intent.decision_inputs!.setting, { teamSync: true, defaultAudience: "single_team" });
  // The internal-members group a `workspace` setting writes, and only that.
  assert.ok(w.memberGid !== null && w.memberGid !== w.designGid);
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id).acl, [{ gid: w.memberGid, perm: "r" }]);
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 1);

  // Same result as default_audience `workspace` for the same uploader.
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "workspace" });
  await new Promise((resolve) => setTimeout(resolve, 5));
  const viaWorkspace = w.event({ creator_user_id: w.people.solo! });
  w.gate.create(viaWorkspace.canonical_session_id, w.ws);
  assert.equal((await w.deliver(viaWorkspace)).body.decision, "workspace");
  assert.deepEqual(policyOf(w.gate, viaWorkspace.canonical_session_id), policyOf(w.gate, e.canonical_session_id));
});

test("single_team: one team gives that team, two give private, a guest in no team stays private", async (t) => {
  const w = await world(t);
  const cases: Array<[string, string, string | null]> = [
    [w.people.dana!, "teams", null],
    [w.people.dual!, "private", "several_teams"],
    [w.people.guest!, "private", "guest"],
  ];
  for (const [creator, decision, reason] of cases) {
    const e = w.event({ creator_user_id: creator });
    w.gate.create(e.canonical_session_id, w.ws);
    assert.equal((await w.deliver(e)).body.decision, decision, reason ?? decision);
    const intent = (await w.intent(w.keyOf(e)))!;
    assert.equal(intent.reason, reason);
    if (decision === "teams") assert.deepEqual(policyOf(w.gate, e.canonical_session_id).acl, [{ gid: w.designGid, perm: "r" }]);
    else assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  }
});

test("single_team, in no team: membership as of accepted_at still keeps these private, never the workspace", async (t) => {
  const w = await world(t);
  const later = () => new Promise((resolve) => setTimeout(resolve, 5));
  const join = async (role: string) => {
    const id = randomUUID();
    await w.db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,$3)", [id, `${id}@example.test`, "late"]);
    await w.db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,$3)", [w.org, id, role]);
    return id;
  };
  const expectPrivate = async (creator: string, acceptedAt: string, reason: string) => {
    const e = w.event({ creator_user_id: creator, accepted_at: acceptedAt });
    w.gate.create(e.canonical_session_id, w.ws);
    assert.equal((await w.deliver(e)).body.decision, "private", reason);
    const intent = (await w.intent(w.keyOf(e)))!;
    assert.equal(intent.state, "private", reason);
    assert.equal(intent.reason, reason);
    assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE, reason);
  };

  // (a) A member in no team at accepted_at, removed from the org since.
  const formerAt = new Date().toISOString();
  await later();
  await w.db.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [w.org, w.people.solo!]);
  await expectPrivate(w.people.solo!, formerAt, "creator_not_member");

  // (b) Joined the org (as a member, in no team) only after accepted_at.
  const beforeJoin = new Date().toISOString();
  await later();
  const newcomer = await join("member");
  await expectPrivate(newcomer, beforeJoin, "creator_not_member_at_accepted_at");

  // (c) A guest at accepted_at, a member (in no team) now.
  const promoted = await join("guest");
  await later();
  const asGuest = new Date().toISOString();
  await later();
  await w.db.query("UPDATE organization_memberships SET role = 'member' WHERE organization_id = $1 AND user_id = $2", [w.org, promoted]);
  await expectPrivate(promoted, asGuest, "guest");

  assert.equal(w.gate.writes.length, 0);
});

test("single_team with team sync off: an uploader in no team stays private", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { teamSync: false });
  await new Promise((resolve) => setTimeout(resolve, 5));
  const e = w.event({ creator_user_id: w.people.solo! });
  w.gate.create(e.canonical_session_id, w.ws);
  assert.equal((await w.deliver(e)).body.decision, "private");
  assert.equal((await w.intent(w.keyOf(e)))!.reason, "team_sync_off");
  assert.equal(w.gate.writes.length, 0);
});

test("single_team as of accepted_at: left a team before it gives workspace; joined after it gives workspace", async (t) => {
  const w = await world(t);
  const actor = { kind: "bootstrap" } as const;
  // Dana leaves Design, then the session is accepted: in no team at accepted_at.
  await w.teams.unassign({ organizationId: w.org, teamId: w.design.id, userId: w.people.dana!, actor });
  await new Promise((resolve) => setTimeout(resolve, 5));
  const left = w.event({ creator_user_id: w.people.dana! });
  w.gate.create(left.canonical_session_id, w.ws);
  assert.equal((await w.deliver(left)).body.decision, "workspace");
  assert.equal((await w.intent(w.keyOf(left)))!.decision_inputs!.reason, "no_team");

  // Solo's session is accepted, then solo joins Design: still in no team at accepted_at.
  const acceptedAt = new Date().toISOString();
  await new Promise((resolve) => setTimeout(resolve, 5));
  await w.teams.assign({ organizationId: w.org, teamId: w.design.id, userId: w.people.solo!, actor });
  const joined = w.event({ creator_user_id: w.people.solo!, accepted_at: acceptedAt });
  w.gate.create(joined.canonical_session_id, w.ws);
  assert.equal((await w.deliver(joined)).body.decision, "workspace");
  // A session accepted after joining gets the team.
  await new Promise((resolve) => setTimeout(resolve, 5));
  const later = w.event({ creator_user_id: w.people.solo! });
  w.gate.create(later.canonical_session_id, w.ws);
  assert.equal((await w.deliver(later)).body.decision, "teams");
  assert.deepEqual(policyOf(w.gate, later.canonical_session_id).acl, [{ gid: w.designGid, perm: "r" }]);
});

test("the decision uses the accepted_at snapshot of the setting and team membership", async (t) => {
  const w = await world(t);
  const acceptedAt = new Date().toISOString();
  await new Promise((resolve) => setTimeout(resolve, 5));
  // After accepted_at: dana joins a second team and the workspace default turns private.
  await w.teams.addAccessMember({ organizationId: w.org, teamId: w.finance.id, userId: w.people.dana!, actor: { kind: "bootstrap" } });
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "private" });
  const e = w.event({ accepted_at: acceptedAt });
  w.gate.create(e.canonical_session_id, w.ws);
  const answer = await w.deliver(e);
  assert.equal(answer.body.decision, "teams");
  const later = w.event();
  w.gate.create(later.canonical_session_id, w.ws);
  assert.equal((await w.deliver(later)).body.decision, "private");
});

test("a workspace default goes to the members group; a guest never gets it", async (t) => {
  const w = await world(t);
  await setWorkspaceAudienceSettings(w.db, w.ws, { defaultAudience: "workspace" });
  await new Promise((resolve) => setTimeout(resolve, 5));
  const e = w.event({ creator_user_id: w.people.solo! });
  w.gate.create(e.canonical_session_id, w.ws);
  assert.equal((await w.deliver(e)).body.decision, "workspace");
  assert.equal(policyOf(w.gate, e.canonical_session_id).acl.length, 1);
  const g = w.event({ creator_user_id: w.people.guest! });
  w.gate.create(g.canonical_session_id, w.ws);
  assert.equal((await w.deliver(g)).body.decision, "private");
});

test("a lost response after relaygate applied the default is proven from history and never written twice", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.loseNextDefault = true;
  await w.deliver(e);
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applying");
  await w.recoverAll();
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applied");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 1);
  assert.ok((await w.obligations(w.keyOf(e)))[0]!.proven_at);
});

test("an uncertain default with empty history is not retried, and the intent is unresolved", async (t) => {
  const w = await world(t);
  const e = w.event();
  // relaygate never applied it (the session is created after), and the response was lost.
  const writers = w.gate.writers();
  const lossy = new AudienceEngine({
    db: w.db,
    writers: { ...writers, writeDefault: async () => ({ kind: "lost", why: "network" }) },
    directory: async () => ({ gidOf: new Map([[(await teamGroupsFor(w.db, w.ws)).get(w.design.id)!.toLowerCase(), w.designGid]]), directoryVersion: 7 }),
  });
  w.gate.create(e.canonical_session_id, w.ws);
  const answer = await acceptSessionCreated(w.db, e);
  await lossy.driveDefault(answer.armed!);
  await lossy.driveDefault(answer.armed!); // never sent twice
  await w.recoverAll();
  assert.equal((await w.intent(w.keyOf(e)))!.state, "unresolved");
  assert.equal(w.gate.writes.length, 0);
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
});

test("a manual Private before the event is a fence: the event is recorded with no default", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const reply = await w.patch(w.manual(w.people.dana!), e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  assert.equal(reply.kind === "response" && reply.status, 200);
  // An untouched session is already private: the change goes as a fence and the version advances.
  assert.equal(w.gate.sessions.get(e.canonical_session_id)!.version, 1);
  assert.equal(w.gate.writes[0]!.kind, "fence");
  const answer = await w.deliver(e);
  assert.equal(answer.status, 200);
  assert.equal(answer.body.outcome, "fenced");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 0);
  const [fence] = await w.obligations(w.keyOf(e));
  assert.equal(fence!.kind, "fence");
  assert.ok(fence!.proven_at);
  assert.equal(fence!.share_outcome, "applied");
});

test("manual Private while the default is in flight: the default lands first, the person retries and it ends private", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.holdDefaults();
  const answer = await acceptSessionCreated(w.db, e);
  const inFlight = w.engine.driveDefault(answer.armed!);
  await new Promise((resolve) => setTimeout(resolve, 20));
  // The person reads version 0, the default then lands, and the person's write conflicts.
  const send = w.manual(w.people.dana!);
  const personal = w.gate.person(w.people.dana!, w.ws);
  let released = false;
  const racing: AccessTransport = async (request) => {
    if (request.method === "PATCH" && !released) {
      released = true;
      w.gate.hold!.release();
      await inFlight;
    }
    return personal(request);
  };
  const reply = await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, racing),
    e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  void send;
  assert.equal(reply.kind === "response" && reply.status, 200);
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  const rows = await w.obligations(w.keyOf(e));
  assert.ok(rows.find((r) => r.kind === "default_write")!.superseded_at);
  assert.ok(rows.find((r) => r.kind === "fence")!.proven_at);
});

test("default paused after arm, fence committed, then the default lands with its response lost: recovery ends private", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.holdDefaults();
  w.gate.loseNextDefault = true;
  const answer = await acceptSessionCreated(w.db, e);
  const inFlight = w.engine.driveDefault(answer.armed!);
  await new Promise((resolve) => setTimeout(resolve, 20));
  // The person's fence is committed and sent at version 0 while the default is held: it lands first.
  w.gate.loseNextPerson = true; // and the person's answer is lost too
  await w.patch(w.manual(w.people.dana!), e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  w.gate.hold!.release();
  await inFlight;
  // The default could not land (version 1); recovery proves the fence from history.
  await w.recoverAll();
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 0);
  assert.ok((await w.obligations(w.keyOf(e))).find((r) => r.kind === "fence")!.proven_at);
});

test("a late default landed, then recovery for a manual Private with an expired credential narrows to private", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.holdDefaults();
  const answer = await acceptSessionCreated(w.db, e);
  const inFlight = w.engine.driveDefault(answer.armed!);
  await new Promise((resolve) => setTimeout(resolve, 20));
  // The person's credential is gone: their transport never sends (nothing is written as them).
  const expired: AccessTransport = async (request) =>
    request.method === "GET" ? w.gate.person(w.people.dana!, w.ws)(request) : { kind: "not_sent" };
  await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, expired),
    e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  w.gate.hold!.release();
  await inFlight;
  assert.equal(policyOf(w.gate, e.canonical_session_id).acl.length, 1); // the late default
  await w.recoverAll();
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  assert.ok((await w.obligations(w.keyOf(e))).find((r) => r.kind === "fence")!.proven_at);
  assert.equal(w.gate.writes.at(-1)!.actor, "svc:session-recovery");
});

test("a widening target with an expired credential is never granted: share failed and the intersection is proven", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  await w.deliver(e); // the team default: acl [design r]
  const other = 1_999_999;
  const expired: AccessTransport = async (request) =>
    request.method === "GET" ? w.gate.person(w.people.dana!, w.ws)(request) : { kind: "lost" };
  // Wanted: design kept, plus another group. Recovery cannot grant the other group.
  await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, expired),
    e.canonical_session_id, { expectedVersion: 1, acl: [{ gid: w.designGid, perm: "r" }, { gid: other, perm: "r" }] });
  w.gate.loseNextNarrow = true; // the intersection write's response is lost once
  await w.recoverAll();
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id).acl, [{ gid: w.designGid, perm: "r" }]);
  const fence = (await w.obligations(w.keyOf(e))).find((r) => r.kind === "fence")!;
  assert.equal(fence.share_outcome, "failed");
  assert.ok(fence.proven_at);
  assert.ok(!w.gate.writes.some((x) => x.actor === "svc:session-recovery" && JSON.stringify(policyOf(w.gate, e.canonical_session_id)).includes(String(other))));
});

test("manual A then manual B: A's late answer proves nothing and B's policy wins", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  await w.deliver(e);
  // A is committed and sent, but its answer is held back.
  const personal = w.gate.person(w.people.dana!, w.ws);
  let releaseA!: () => void;
  const heldA = new Promise<void>((resolve) => (releaseA = resolve));
  let first = true;
  const slow: AccessTransport = async (request) => {
    if (request.method === "PATCH" && first) {
      first = false;
      await heldA;
    }
    return personal(request);
  };
  const a = w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, slow),
    e.canonical_session_id, { expectedVersion: 1, acl: [] });
  await new Promise((resolve) => setTimeout(resolve, 20));
  // B commits a newer revision and applies (mode only; it keeps the team).
  const b = await w.patch(w.manual(w.people.dana!), e.canonical_session_id, { expectedVersion: 1, mode: "640" });
  assert.equal(b.kind === "response" && b.status, 200);
  releaseA();
  const late = await a; // A's write now conflicts at version 1 (B is at 2)
  assert.equal(late.kind === "response" && late.status, 409);
  const rows = await w.obligations(w.keyOf(e));
  const fences = rows.filter((r) => r.kind === "fence");
  assert.equal(fences.length, 2);
  assert.ok(fences[0]!.superseded_at && !fences[0]!.proven_at);
  assert.ok(fences[1]!.proven_at);
  assert.equal(policyOf(w.gate, e.canonical_session_id).mode, "640");
});

test("erase before the event: suppressed, tombstoned, and no default lands, even a delayed one", async (t) => {
  const w = await world(t);
  const e = w.event();
  const key = w.keyOf(e);
  const revoke = await commitSuppression(w.db, key);
  await w.engine.recover(revoke.id);
  assert.equal(await revokeStatus(w.db, key), "proven");
  assert.equal(w.gate.writes[0]!.kind, "tombstone");
  const answer = await w.deliver(e);
  assert.equal(answer.body.outcome, "fenced");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 0);
  // A manual request after the erase is refused before anything is sent.
  w.gate.create(e.canonical_session_id, w.ws);
  const refused = await w.patch(w.manual(w.people.dana!), e.canonical_session_id, { expectedVersion: 0, mode: "640" });
  assert.equal(refused.kind === "response" && refused.status, 403);
});

test("erase after a manual share, and an erase whose revoke response is lost: proven from history, then private", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  await w.deliver(e);
  await w.patch(w.manual(w.people.dana!), e.canonical_session_id, { expectedVersion: 1, users: [{ userId: w.people.solo!, perm: "r" }] });
  const key = w.keyOf(e);
  const revoke = await commitSuppression(w.db, key);
  w.gate.loseNextNarrow = true;
  await w.engine.recover(revoke.id);
  assert.equal(await revokeStatus(w.db, key), "pending");
  await w.recoverAll();
  assert.equal(await revokeStatus(w.db, key), "proven");
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  // The earlier fence was superseded by the revoke.
  const rows = await w.obligations(key);
  assert.ok(rows.filter((r) => r.kind === "fence").every((r) => r.proven_at || r.superseded_at));
  // Suppression is idempotent: the same revoke, no new revision.
  assert.equal((await commitSuppression(w.db, key)).id, revoke.id);
});

test("a revoke for a session in another workspace is proven without a write; a fence there waits on an administrator", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, randomUUID());
  const key = w.keyOf(e);
  const revoke = await commitSuppression(w.db, key);
  await w.engine.recover(revoke.id);
  assert.equal(await revokeStatus(w.db, key), "proven");
  assert.equal(w.gate.writes.length, 0);
  // A fence on such a session is not retried: it waits on an administrator.
  const other = w.event();
  w.gate.create(other.canonical_session_id, null as unknown as string);
  w.gate.sessions.get(other.canonical_session_id)!.workspace = null;
  const committed = await commitManual(w.db, w.keyOf(other), { policy: PRIVATE }, w.people.dana!);
  assert.equal(committed.outcome, "committed");
  await w.recoverAll();
  const [fence] = await w.obligations(w.keyOf(other));
  assert.equal(fence!.needs_admin, "unscoped");
  assert.ok(!fence!.proven_at);
  assert.equal(w.gate.writes.length, 0);
});

test("a crash before the claim and decision commit leaves no row; redelivery decides once", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  let crash = true;
  const crashing: Database = {
    query: (sql, params) => w.db.query(sql, params),
    exec: (sql) => w.db.exec(sql),
    close: () => w.db.close(),
    transaction: (run) => w.db.transaction(async (tx) => {
      const result = await run(tx);
      if (crash) {
        crash = false;
        throw new Error("crash before commit");
      }
      return result;
    }),
  };
  await assert.rejects(acceptSessionCreated(crashing, e), /crash before commit/);
  assert.equal(await w.intent(w.keyOf(e)), undefined);
  const answer = await w.deliver(e);
  assert.equal(answer.body.decision, "teams");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 1);
});

test("the intake route: 503 while off, 401 without its bearer, 422 malformed, 200 once decided", async (t) => {
  const w = await world(t);
  const intakeSecret = "i".repeat(40);
  const base = (sessionAudience: SelfhostConfig["sessionAudience"]): SelfhostConfig => ({
    databaseUrl: "unused", publicBaseUrl: "http://127.0.0.1", dashboardUrl: "http://127.0.0.1",
    relaycastUrl: "http://unused-relay.test", relaycastPublicUrl: "https://cast.example.test",
    relayhistoryUrl: "http://unused-history.test", relayhistoryPublicUrl: "https://history.example.test",
    sessionReadApi: { url: "http://unused-history.test", publicUrl: "https://history.example.test", secret: "session-read-secret-".repeat(2) },
    internalServiceToken: null, bootstrapToken: "b".repeat(40), encryptionKeyring: KEYRING,
    oauthRedirectUrl: "http://127.0.0.1/unused", host: "127.0.0.1", port: 3000,
    sessionAudience,
  });
  const serve = async (config: SelfhostConfig) => {
    const store = new ControlPlaneStore(w.db, KEYRING, 0, { tenancy: "multi" });
    const server = createServer(createApp({ config, store, sessionAudienceEngine: config.sessionAudience ? w.engine : null }));
    const url = await listen(server);
    t.after(() => close(server));
    return url;
  };
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const post = (url: string, token: string | undefined, body: unknown, key = e.event_id) =>
    request(url, "/internal/v1/events/session-created", { method: "POST", ...(token ? { token } : {}), body, headers: { "idempotency-key": key } });
  const off = await serve(base(null));
  assert.equal((await post(off, intakeSecret, e)).status, 503);
  const on = await serve(base({ recoverySecret: "r".repeat(40), intake: { secret: intakeSecret, defaultsSecret: "d".repeat(40) } }));
  assert.equal((await post(on, undefined, e)).status, 401);
  assert.equal((await post(on, "x".repeat(40), e)).status, 401);
  assert.equal((await post(on, intakeSecret, { ...e, extra: true })).status, 422);
  assert.equal((await post(on, intakeSecret, e, randomUUID())).status, 422);
  const accepted = await post(on, intakeSecret, e);
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.decision, "teams");
  assert.equal((await post(on, intakeSecret, e)).body.outcome, "duplicate");
  assert.equal((await post(on, intakeSecret, { ...e, event_id: randomUUID() }, undefined)).status, 422);
  for (let i = 0; i < 50 && (await w.intent(w.keyOf(e)))!.state !== "applied"; i++) await new Promise((r) => setTimeout(r, 20));
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applied");
});

test("a defaults refusal for the uploader's membership or a missing session ends private and is not retried", async (t) => {
  const w = await world(t);
  const e = w.event();
  // relaygate has never seen it.
  const answer = await w.deliver(e);
  assert.equal(answer.body.decision, "teams");
  const intent = (await w.intent(w.keyOf(e)))!;
  assert.equal(intent.state, "private");
  assert.equal(intent.reason, "not_in_gate");
  await w.recoverAll();
  assert.equal(w.gate.writes.length, 0);
});

test("a stale directory gets exactly one new attempt", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const answer = await acceptSessionCreated(w.db, e);
  const writers = w.gate.writers();
  let calls = 0;
  const flaky = new AudienceEngine({
    db: w.db,
    writers: {
      ...writers,
      writeDefault: async (id, body) => {
        calls += 1;
        return calls === 1 ? { kind: "response", status: 409, body: { ok: false, error: { code: "relaygate_conflict" }, detail: "directory_stale" } } : writers.writeDefault(id, body);
      },
    },
    directory: async () => ({ gidOf: new Map([[(await teamGroupsFor(w.db, w.ws)).get(w.design.id)!.toLowerCase(), w.designGid]]), directoryVersion: 7 }),
  });
  await flaky.driveDefault(answer.armed!);
  assert.equal(calls, 2);
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applied");
});

test("the config is off by default, needs fences for the intake, and keeps every secret distinct", () => {
  const secret = (c: string) => c.repeat(40);
  assert.equal(loadSessionAudienceConfig({}), null);
  assert.throws(() => loadSessionAudienceConfig({ SESSION_CREATED_INTAKE_ENABLED: "true" }), /SESSION_AUDIENCE_FENCES_ENABLED/);
  assert.throws(() => loadSessionAudienceConfig({ SESSION_AUDIENCE_FENCES_ENABLED: "true" }), /RELAYGATE_SESSION_RECOVERY_SECRET/);
  const fences = loadSessionAudienceConfig({ SESSION_AUDIENCE_FENCES_ENABLED: "true", RELAYGATE_SESSION_RECOVERY_SECRET: secret("r") });
  assert.deepEqual(fences, { recoverySecret: secret("r"), intake: null });
  assert.throws(() => loadSessionAudienceConfig({
    SESSION_AUDIENCE_FENCES_ENABLED: "true", SESSION_CREATED_INTAKE_ENABLED: "true",
    RELAYGATE_SESSION_RECOVERY_SECRET: secret("r"), RELAYGATE_SESSION_DEFAULTS_SECRET: secret("r"), SESSION_CREATED_INTAKE_SECRET: secret("i"),
  }), /differ/);
  assert.throws(() => loadSessionAudienceConfig({
    SESSION_AUDIENCE_FENCES_ENABLED: "true", RELAYGATE_SESSION_RECOVERY_SECRET: secret("s"), SESSION_READ_API_SECRET: secret("s"),
  }), /differ/);
  const full = loadSessionAudienceConfig({
    SESSION_AUDIENCE_FENCES_ENABLED: "true", SESSION_CREATED_INTAKE_ENABLED: "true",
    RELAYGATE_SESSION_RECOVERY_SECRET: secret("r"), RELAYGATE_SESSION_DEFAULTS_SECRET: secret("d"), SESSION_CREATED_INTAKE_SECRET: secret("i"),
  });
  assert.deepEqual(full?.intake, { secret: secret("i"), defaultsSecret: secret("d") });
});

test("a person's retry after a late default never lands once an erase superseded it", async (t) => {
  const w = await world(t);
  const e = w.event();
  const key = w.keyOf(e);
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.holdDefaults();
  const answer = await acceptSessionCreated(w.db, e);
  const inFlight = w.engine.driveDefault(answer.armed!);
  await new Promise((resolve) => setTimeout(resolve, 20));
  const personal = w.gate.person(w.people.dana!, w.ws);
  let first = true;
  const racing: AccessTransport = async (request) => {
    if (request.method === "PATCH" && first) {
      first = false;
      // The default lands, then an erase commits and its revoke is proven, all before A's PATCH arrives.
      w.gate.hold!.release();
      await inFlight;
      const revoke = await commitSuppression(w.db, key);
      await w.engine.recover(revoke.id);
      assert.equal(await revokeStatus(w.db, key), "proven");
    }
    return personal(request);
  };
  const reply = await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, racing),
    e.canonical_session_id, { expectedVersion: 0, users: [{ userId: w.people.solo!, perm: "r" }] });
  assert.equal(reply.kind === "response" && reply.status, 409);
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  assert.equal(w.gate.writes.filter((x) => x.actor === `ctl:${w.people.dana}`).length, 0);
});

test("manual B conflicting with an older manual A that landed stays open, and recovery narrows to B", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const personal = w.gate.person(w.people.dana!, w.ws);
  let releaseA!: () => void;
  const heldA = new Promise<void>((resolve) => (releaseA = resolve));
  let landedA!: () => void;
  const aLanded = new Promise<void>((resolve) => (landedA = resolve));
  const slowA: AccessTransport = async (request) => {
    if (request.method !== "PATCH") return personal(request);
    await heldA;
    const reply = await personal(request);
    landedA();
    return reply;
  };
  const a = w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, slowA),
    e.canonical_session_id, { expectedVersion: 0, users: [{ userId: w.people.solo!, perm: "r" }] });
  await new Promise((resolve) => setTimeout(resolve, 20));
  const lateB: AccessTransport = async (request) => {
    if (request.method === "PATCH") {
      releaseA();
      await aLanded;
    }
    return personal(request);
  };
  const b = await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, lateB),
    e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  await a;
  assert.equal(b.kind === "response" && b.status, 409);
  assert.equal(policyOf(w.gate, e.canonical_session_id).users.length, 1); // A's share landed
  await w.recoverAll();
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  const fences = (await w.obligations(w.keyOf(e))).filter((r) => r.kind === "fence");
  assert.ok(fences[0]!.superseded_at && !fences[0]!.proven_at);
  assert.ok(fences[1]!.proven_at);
});

test("a crash between claim and arm: redelivery arms the decided default once", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  let calls = 0;
  const crashing: Database = {
    query: (sql, params) => w.db.query(sql, params),
    exec: (sql) => w.db.exec(sql),
    close: () => w.db.close(),
    transaction: (run) => w.db.transaction(async (tx) => {
      const result = await run(tx);
      if (++calls === 2) throw new Error("crash before arm commits");
      return result;
    }),
  };
  await assert.rejects(acceptSessionCreated(crashing, e), /crash before arm/);
  assert.equal((await w.intent(w.keyOf(e)))!.state, "pending");
  const again = await w.deliver(e);
  assert.equal(again.status, 200);
  assert.equal(again.body.state, "applying");
  assert.equal((await w.intent(w.keyOf(e)))!.state, "applied");
  assert.equal(w.gate.writes.filter((x) => x.kind === "default").length, 1);
  assert.equal((await w.deliver(e)).body.state, "applied");
});

test("a bare 404 from a gate without the writer routes proves nothing", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, randomUUID());
  const bare = new AudienceEngine({
    db: w.db,
    writers: {
      ...w.gate.writers(),
      read: async () => ({ kind: "response", status: 404, body: null }),
      narrow: async () => ({ kind: "response", status: 404, body: null }),
      tombstone: async () => ({ kind: "response", status: 404, body: null }),
    },
    directory: async () => null,
  });
  const key = w.keyOf(e);
  const revoke = await commitSuppression(w.db, key);
  await bare.recover(revoke.id);
  assert.equal(await revokeStatus(w.db, key), "pending");
});

test("a label-only change is written, not fenced; a long reason fits relaygate's 200 UTF-16 units", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const sent: AccessRequest[] = [];
  const personal = w.gate.person(w.people.dana!, w.ws);
  const spy: AccessTransport = async (request) => {
    sent.push(request);
    return personal(request);
  };
  await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, spy),
    e.canonical_session_id, { expectedVersion: 0, label: "renamed", reason: "\u{1F600}".repeat(120) });
  const write = sent.find((r) => r.method === "PATCH")!;
  assert.equal((write.body as Record<string, unknown>).fence, undefined);
  assert.equal((write.body as Record<string, unknown>).label, "renamed");
  const reason = String((write.body as Record<string, unknown>).reason);
  assert.ok(reason.length <= 200, String(reason.length));
  assert.ok(reason.startsWith("fence:"));
  const last = reason.charCodeAt(reason.length - 1);
  assert.ok(!(last >= 0xd800 && last <= 0xdbff));
});

test("a refused person write at version 0 with a default in flight still denies the late default", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  w.gate.holdDefaults();
  const answer = await acceptSessionCreated(w.db, e);
  const inFlight = w.engine.driveDefault(answer.armed!);
  await new Promise((resolve) => setTimeout(resolve, 20));
  // MCP: relaygate refuses the fence (not a personal credential).
  const personal = w.gate.person(w.people.dana!, w.ws);
  const mcp: AccessTransport = async (request) =>
    request.method === "GET" ? personal(request) : { kind: "response", status: 403, body: { ok: false, error: { code: "relaygate_denied" } } };
  const reply = await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, mcp),
    e.canonical_session_id, { expectedVersion: 0, mode: "600", acl: [], users: [] });
  assert.equal(reply.kind === "response" && reply.status, 403);
  w.gate.hold!.release();
  await inFlight;
  assert.equal(policyOf(w.gate, e.canonical_session_id).acl.length, 1); // the late default landed
  await w.recoverAll();
  assert.deepEqual(policyOf(w.gate, e.canonical_session_id), PRIVATE);
  const fence = (await w.obligations(w.keyOf(e))).find((r) => r.kind === "fence")!;
  assert.ok(fence.proven_at);
  assert.equal(fence.share_outcome, "failed");
});

test("a refused person write with no default sent closes without any relaygate write", async (t) => {
  const w = await world(t);
  const e = w.event();
  w.gate.create(e.canonical_session_id, w.ws);
  const personal = w.gate.person(w.people.dana!, w.ws);
  const refusing: AccessTransport = async (request) =>
    request.method === "GET" ? personal(request) : { kind: "response", status: 403, body: { ok: false, error: { code: "relaygate_denied" } } };
  await w.patch(fencedTransport({ db: w.db, orgId: w.org, workspaceId: w.ws, userId: w.people.dana! }, refusing),
    e.canonical_session_id, { expectedVersion: 0, users: [{ userId: w.people.solo!, perm: "r" }] });
  await w.recoverAll();
  assert.equal(w.gate.writes.length, 0);
  const [fence] = await w.obligations(w.keyOf(e));
  assert.ok(fence!.superseded_at);
  // The ledger fence still blocks any later default for the key.
  assert.equal((await w.deliver(e)).body.outcome, "fenced");
});
