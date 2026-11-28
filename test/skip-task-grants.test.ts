import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { migrate } from "../src/migrations.js";
import type { Principal } from "../src/store.js";
import {
  parseSkipTaskGrantInput, SkipTaskGrantError, SkipTaskGrantStore,
  type RevisionWitness,
} from "../src/skip/task-grants.js";
import { PGliteDatabase } from "./support/harness.js";

function principal(): Principal {
  return {
    sessionId: randomUUID(), tokenFamilyId: randomUUID(), userId: randomUUID(),
    organizationId: randomUUID(), workspaceId: randomUUID(),
    email: "person@example.test", name: "Person", organizationName: "Org",
    workspaceName: "Workspace", role: "owner", scopes: ["desktop:workspaces"],
  };
}

function witness(): RevisionWitness & { heads: Map<string, number> } {
  const heads = new Map<string, number>();
  return {
    heads,
    async floor(key) { return heads.get(key) ?? 0; },
    async advance(key, revision) {
      const prior = heads.get(key) ?? 0;
      if (revision <= prior) throw new Error("nonmonotonic witness");
      heads.set(key, revision);
    },
  };
}

const input = () => ({
  tasks: [{ taskId: "T100", fields: ["summary" as const], sessionRef: false }],
  expiresAt: new Date(Date.now() + 30 * 60_000),
});
const lease = async (_principal: Principal, _tasks: unknown,
  commit: (isCurrent: () => boolean) => Promise<boolean>) => commit(() => true);

async function seeded() {
  const db = new PGliteDatabase();
  await migrate(db);
  const user = principal();
  await db.query("INSERT INTO users (id,email,name) VALUES ($1,$2,$3)",
    [user.userId, user.email, user.name]);
  await db.query("INSERT INTO organizations (id,name) VALUES ($1,$2)",
    [user.organizationId, user.organizationName]);
  await db.query("INSERT INTO organization_memberships (organization_id,user_id,role) VALUES ($1,$2,$3)",
    [user.organizationId, user.userId, user.role]);
  await db.query(
    "INSERT INTO workspaces (id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,$3,$4,$5)",
    [user.workspaceId, user.organizationId, user.workspaceName, `ws_${randomUUID()}`, "ciphertext"],
  );
  await db.query(
    `INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,
       access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now() + interval '1 hour',now() + interval '1 day')`,
    [user.sessionId, user.tokenFamilyId, user.userId, user.organizationId,
      user.workspaceId, user.scopes, randomUUID(), randomUUID()],
  );
  return { db, user };
}

test("grant input allows only explicit bounded task fields", () => {
  const valid = input();
  assert.equal(parseSkipTaskGrantInput({ tasks: valid.tasks, expiresAt: valid.expiresAt.toISOString() }).tasks[0]?.taskId, "T100");
  for (const tasks of [
    [{ taskId: "T100", fields: ["private"], sessionRef: false }],
    [{ taskId: "T100", fields: ["summary", "summary"], sessionRef: false }],
    [valid.tasks[0], valid.tasks[0]],
    [{ taskId: "*", fields: [], sessionRef: false }],
  ]) {
    assert.throws(() => parseSkipTaskGrantInput({ tasks, expiresAt: valid.expiresAt.toISOString() }), SkipTaskGrantError);
  }
  assert.throws(() => parseSkipTaskGrantInput({ tasks: valid.tasks,
    expiresAt: new Date(Date.now() + 2 * 60 * 60_000).toISOString() }), SkipTaskGrantError);
});

test("replacement and revocation advance the witnessed policy head", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const head = witness();
  const store = new SkipTaskGrantStore(db, head, async (_principal, tasks) => tasks[0]?.taskId === "T100", lease);
  assert.equal(await store.replace(user, input()), 1);
  const seen: string[] = [];
  assert.equal(await store.visit(user, async (grant, _deadline, _signal, commitOutput) => {
    commitOutput(() => { seen.push(`${grant.revision}:${grant.tasks[0]?.fields.join(",")}`); });
  }), true);
  assert.deepEqual(seen, ["1:summary"]);
  assert.equal(await store.revoke(user), 2);
  assert.equal(await store.visit(user, async () => { throw new Error("revoked grant published"); }), false);
  assert.equal(await store.replace(user, input()), 3);
  const audit = await db.query<{ action: string }>(
    "SELECT action FROM admin_audit_events WHERE workspace_id=$1 ORDER BY created_at, id",
    [user.workspaceId],
  );
  assert.deepEqual(audit.rows.map((row) => row.action).sort(), [
    "skip_task_grants.replaced", "skip_task_grants.replaced", "skip_task_grants.revoked",
  ]);
  const key = [...head.heads.keys()][0]!;
  head.heads.set(key, 4);
  assert.equal(await store.visit(user, async () => { throw new Error("rolled-back grant published"); }), false);
  await assert.rejects(store.replace(user, input()), (error) =>
    error instanceof SkipTaskGrantError && error.code === "unavailable");
});

test("task access, current membership and Desktop session are required", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const store = new SkipTaskGrantStore(db, witness(), async () => false, lease);
  await assert.rejects(store.replace(user, input()), (error) =>
    error instanceof SkipTaskGrantError && error.code === "denied");
  const allowed = new SkipTaskGrantStore(db, witness(), async () => true, lease);
  await allowed.replace(user, input());
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",
    [user.organizationId, user.userId]);
  assert.equal(await allowed.visit(user, async () => { throw new Error("former member published"); }), false);
  await assert.rejects(allowed.revoke(user), (error) =>
    error instanceof SkipTaskGrantError && error.code === "denied");
  await assert.rejects(allowed.replace({ ...user, handoff: true }, input()), (error) =>
    error instanceof SkipTaskGrantError && error.code === "denied");
});

test("membership rejoin retains revision but cannot resurrect the earlier grant", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const head = witness();
  const store = new SkipTaskGrantStore(db, head, async () => true, lease);
  assert.equal(await store.replace(user, input()), 1);
  const before = await db.query<{ updated_at: Date | string; generation: string }>(
    `SELECT h.updated_at, g.generation FROM skip_task_grant_heads h
       JOIN skip_task_membership_generations g
         ON g.organization_id = h.organization_id AND g.user_id = h.user_id
      WHERE h.workspace_id = $1 AND h.user_id = $2`,
    [user.workspaceId, user.userId],
  );
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",
    [user.organizationId, user.userId]);
  assert.equal(await store.visit(user, async () => { throw new Error("departed member published"); }), false);
  await db.query("INSERT INTO organization_memberships (organization_id,user_id,role,created_at) VALUES ($1,$2,$3,$4)",
    [user.organizationId, user.userId, user.role, before.rows[0]!.updated_at]);
  // Equal timestamps deliberately defeat a timestamp-order generation check.
  const afterMembership = await db.query<{ created_at: Date | string }>(
    "SELECT created_at FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",
    [user.organizationId, user.userId],
  );
  assert.equal(new Date(afterMembership.rows[0]!.created_at).getTime(),
    new Date(before.rows[0]!.updated_at).getTime());
  const rejoined = { ...user, sessionId: randomUUID() };
  await db.query(
    `INSERT INTO token_sessions
      (id,token_family_id,user_id,organization_id,workspace_id,scopes,
       access_token_hash,refresh_token_hash,access_token_expires_at,refresh_token_expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now() + interval '1 hour',now() + interval '1 day')`,
    [rejoined.sessionId, rejoined.tokenFamilyId, rejoined.userId, rejoined.organizationId,
      rejoined.workspaceId, rejoined.scopes, randomUUID(), randomUUID()],
  );
  assert.equal(await store.visit(rejoined, async () => { throw new Error("old grant resurrected"); }), false);
  assert.equal(await store.replace(rejoined, input()), 2);
  const after = await db.query<{ generation: string }>(
    "SELECT generation FROM skip_task_membership_generations WHERE organization_id=$1 AND user_id=$2",
    [user.organizationId, user.userId],
  );
  assert.notEqual(after.rows[0]?.generation, before.rows[0]?.generation);
  let writes = 0;
  assert.equal(await store.visit(rejoined, async (_grant, _deadline, _signal, commitOutput) => {
    commitOutput(() => { writes += 1; return undefined; });
  }), true);
  assert.equal(writes, 1);
});

test("credential expiry during canonical verification refuses publication", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const store = new SkipTaskGrantStore(db, witness(), async () => true,
    async (_principal, _tasks, commit) => {
      await new Promise((resolve) => setTimeout(resolve, 60));
      return commit(() => true);
    });
  await store.replace(user, input());
  await db.query("UPDATE token_sessions SET access_token_expires_at = now() + interval '30 milliseconds' WHERE id=$1",
    [user.sessionId]);
  assert.equal(await store.visit(user, async () => { throw new Error("expired token published"); }), false);
});

test("canonical lease denial and a stalled sink never report a committed grant", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const head = witness();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let revoked = false;
  const store = new SkipTaskGrantStore(db, head, async () => true,
    async (_principal, _tasks, commit, signal) => {
      await gate;
      if (revoked || signal.aborted) return false;
      return commit(() => true);
    });
  await store.replace(user, input());
  const attempted = store.visit(user, async () => { throw new Error("revoked entitlement published"); });
  revoked = true;
  release();
  assert.equal(await attempted, false);

  const blocked = new SkipTaskGrantStore(db, head, async () => true,
    async (_principal, _tasks, commit) => commit(() => true));
  const abort = new AbortController();
  const pending = blocked.visit(user, async (_grant, _deadline, signal) => {
    await new Promise<void>((resolve) => {
      signal.addEventListener("abort", () => resolve(), { once: true });
    });
  }, abort.signal);
  setTimeout(() => abort.abort(), 20);
  assert.equal(await pending, false);
});

for (const exit of ["return", "throw"] as const) test(`early lease ${exit} aborts an in-flight sink before output`, async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const head = witness();
  let sinkEntered!: () => void;
  const entered = new Promise<void>((resolve) => { sinkEntered = resolve; });
  let releaseSink!: () => void;
  const sinkGate = new Promise<void>((resolve) => { releaseSink = resolve; });
  const store = new SkipTaskGrantStore(db, head, async () => true,
    async (_principal, _tasks, commit) => {
      let leaseCurrent = true;
      void commit(() => leaseCurrent); // Faulty lease fails to await publication.
      await entered;
      leaseCurrent = false; // The canonical authority closes its guard before exit.
      if (exit === "throw") throw new Error("lease failed");
      return false;
    });
  await store.replace(user, input());
  let outputs = 0;
  const visit = store.visit(user, async (_grant, _deadline, _signal, commitOutput) => {
    sinkEntered();
    await sinkGate;
    commitOutput(() => { outputs += 1; });
  });
  if (exit === "throw") await assert.rejects(visit, /lease failed/);
  else assert.equal(await visit, false);
  await store.revoke(user);
  releaseSink();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(outputs, 0);
});

test("an immediately released canonical lease closes its write guard before a queued sink runs", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const store = new SkipTaskGrantStore(db, witness(), async () => true,
    async (_principal, _tasks, commit) => {
      let current = true;
      void commit(() => current);
      current = false;
      return false;
    });
  await store.replace(user, input());
  let outputs = 0;
  assert.equal(await store.visit(user, async (_grant, _deadline, _signal, commitOutput) => {
    commitOutput(() => { outputs += 1; return undefined; });
  }), false);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(outputs, 0);
});

test("the synchronous output gate is one-shot even under reentry", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const store = new SkipTaskGrantStore(db, witness(), async () => true, lease);
  await store.replace(user, input());
  let outputs = 0;
  let nested = true;
  assert.equal(await store.visit(user, async (_grant, _deadline, _signal, commitOutput) => {
    assert.equal(commitOutput(() => {
      outputs += 1;
      nested = commitOutput(() => { outputs += 1; return undefined; });
      return undefined;
    }), true);
    if (false) {
      // @ts-expect-error A Promise-returning writer is not a synchronous output primitive.
      commitOutput(async () => undefined);
    }
  }), true);
  assert.equal(nested, false);
  assert.equal(outputs, 1);
});

test("an accepted output remains accepted when lease cleanup later aborts", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const head = witness();
  let outputWritten!: () => void;
  const written = new Promise<void>((resolve) => { outputWritten = resolve; });
  const store = new SkipTaskGrantStore(db, head, async () => true,
    async (_principal, _tasks, commit, signal) => {
      await commit(() => true);
      await new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
      return false;
    });
  await store.replace(user, input());
  let outputs = 0;
  const abort = new AbortController();
  const visited = store.visit(user, async (_grant, _deadline, _signal, commitOutput) => {
    commitOutput(() => { outputs += 1; outputWritten(); });
  }, abort.signal);
  await written;
  abort.abort();
  assert.equal(await visited, true);
  assert.equal(outputs, 1);
});

test("credential expiry while sink waits closes its synchronous output gate", async (t) => {
  const { db, user } = await seeded();
  t.after(() => db.close());
  const store = new SkipTaskGrantStore(db, witness(), async () => true, lease);
  await store.replace(user, input());
  await db.query("UPDATE token_sessions SET access_token_expires_at = now() + interval '250 milliseconds' WHERE id=$1",
    [user.sessionId]);
  let sinkEntered!: () => void;
  const entered = new Promise<void>((resolve) => { sinkEntered = resolve; });
  let releaseSink!: () => void;
  const gate = new Promise<void>((resolve) => { releaseSink = resolve; });
  let outputs = 0;
  const visited = store.visit(user, async (_grant, _deadline, _signal, commitOutput) => {
    sinkEntered();
    await gate;
    commitOutput(() => { outputs += 1; });
  });
  await entered;
  await new Promise((resolve) => setTimeout(resolve, 300));
  releaseSink();
  assert.equal(await visited, false);
  assert.equal(outputs, 0);
});
