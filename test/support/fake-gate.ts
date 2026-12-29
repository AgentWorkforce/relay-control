import assert from "node:assert/strict";
import type { AccessReply, AccessRequest, AccessTransport } from "../../src/sessions/access.js";
import { isSubset, normalize, samePolicy, type Policy } from "../../src/sessions/audience-policy.js";
import type { HistoryRow, ServiceReply, ServiceWriters } from "../../src/sessions/audience-writers.js";

/*
 * A model of relaygate's session access (the fence, deny-only and defaults designs), shared by
 * test/session-audience.test.ts (PGlite) and test/session-audience-postgres.test.ts (real
 * PostgreSQL). Each rule here mirrors relaygate code; the rule-by-rule comparison with relaygate
 * main, and where this model is simpler, is in docs/session-audience-fakegate.md.
 */

export type Row = { seq: number; actor_name: string; version: number; reason: string; after: unknown };
export type GateSession = {
  version: number;
  runtime: boolean;
  reset: boolean;
  policy: Policy;
  workspace: string | null;
  history: Row[];
};

export const OWNER_GID = 100;
export const untouched = (): Policy => ({ mode: "600", acl: [], users: [], gid: OWNER_GID, label: null });

/** relaygate's session access, as the fence, deny-only and defaults designs define it. */
export class FakeGate {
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
        this.#write(id, "svc:session-defaults", { mode: "600", acl: ("directoryGids" in body ? body.directoryGids : [body.directoryGid]).map((gid: number) => ({ gid, perm: "r" as const })), users: [], gid: OWNER_GID, label: null }, body.reason, "default");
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
