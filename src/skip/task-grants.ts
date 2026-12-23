import type { Database, SqlExecutor } from "../database.js";
import type { Principal } from "../store.js";
import { recordAudit } from "../admin/audit.js";

export const SKIP_TASK_AUDIENCE = "skip-task-threads";
export const SKIP_TASK_ACTION = "read";
export const SKIP_TASK_FIELDS = ["summary", "blocker", "next"] as const;
export type SkipTaskField = (typeof SKIP_TASK_FIELDS)[number];
export type SkipTaskGrant = {
  taskId: string;
  fields: SkipTaskField[];
  sessionRef: boolean;
};
export type SkipTaskGrantInput = { tasks: SkipTaskGrant[]; expiresAt: Date };
export type SkipTaskGrantHead = {
  audience: typeof SKIP_TASK_AUDIENCE;
  action: typeof SKIP_TASK_ACTION;
  organizationId: string;
  workspaceId: string;
  userId: string;
  tokenFamilyId: string;
  revision: number;
  tasks: SkipTaskGrant[];
  expiresAt: Date;
};

type Row = {
  revision: string | number;
  tasks: unknown;
  expires_at: Date | string | null;
  revoked_at: Date | string | null;
  membership_generation: string | null;
};

export class SkipTaskGrantError extends Error {
  constructor(readonly code: "invalid" | "denied" | "unavailable", message: string) {
    super(message);
  }
}

/**
 * A witness outside Control's restorable database. It must durably advance a
 * monotonic floor before the DB transaction commits, and report that floor on
 * every publication. If the DB is restored behind it, reads fail closed.
 */
export type RevisionWitness = {
  advance(key: string, revision: number): Promise<void>;
  floor(key: string): Promise<number>;
};

/** Verifies explicit task access using the canonical ledger authority. */
export type VerifyTaskScope = (
  principal: Principal, tasks: readonly SkipTaskGrant[],
) => Promise<boolean>;
/** The canonical ledger authority must retain its entitlement fence until commit returns. */
export type VisitTaskScope = (
  principal: Principal,
  tasks: readonly SkipTaskGrant[],
  /** The lease invalidates this guard synchronously before releasing authority. */
  commit: (isCurrent: () => boolean) => Promise<boolean>,
  signal: AbortSignal,
) => Promise<boolean>;

const TASK_ID = /^[A-Za-z0-9][A-Za-z0-9:._/-]{0,127}$/;
const MAX_TASKS = 100;
const MAX_TTL_MS = 60 * 60 * 1_000;

export function parseSkipTaskGrantInput(value: unknown, now = new Date()): SkipTaskGrantInput {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SkipTaskGrantError("invalid", "Grant must be an object");
  }
  const body = value as Record<string, unknown>;
  if (Object.keys(body).sort().join(",") !== "expiresAt,tasks" ||
      !Array.isArray(body.tasks) || body.tasks.length === 0 || body.tasks.length > MAX_TASKS ||
      typeof body.expiresAt !== "string") {
    throw new SkipTaskGrantError("invalid", "Grant requires explicit tasks and expiry");
  }
  const expiresAt = new Date(body.expiresAt);
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime() ||
      expiresAt.getTime() - now.getTime() > MAX_TTL_MS) {
    throw new SkipTaskGrantError("invalid", "Grant expiry must be within one hour");
  }
  const seen = new Set<string>();
  const tasks: SkipTaskGrant[] = body.tasks.map((candidate: unknown) => {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
      throw new SkipTaskGrantError("invalid", "Task grant must be an object");
    }
    const task = candidate as Record<string, unknown>;
    if (Object.keys(task).sort().join(",") !== "fields,sessionRef,taskId" ||
        typeof task.taskId !== "string" || !TASK_ID.test(task.taskId) || seen.has(task.taskId) ||
        typeof task.sessionRef !== "boolean" || !Array.isArray(task.fields) ||
        task.fields.length > SKIP_TASK_FIELDS.length ||
        !task.fields.every((field) => typeof field === "string" && SKIP_TASK_FIELDS.includes(field as SkipTaskField)) ||
        new Set(task.fields).size !== task.fields.length) {
      throw new SkipTaskGrantError("invalid", "Task grants need unique IDs and allowed fields");
    }
    seen.add(task.taskId);
    return { taskId: task.taskId, fields: [...task.fields] as SkipTaskField[], sessionRef: task.sessionRef };
  });
  return { tasks, expiresAt };
}

function keyFor(principal: Principal): string {
  return ["control-skip-task-grants-v1", principal.organizationId, principal.workspaceId,
    principal.userId, principal.tokenFamilyId].join(":");
}

function admitted(principal: Principal): boolean {
  return !principal.pendingHandoff && !principal.handoff &&
    principal.scopes.includes("desktop:workspaces");
}

async function currentPrincipal(tx: SqlExecutor, principal: Principal): Promise<Date | null> {
  const result = await tx.query<{ expires_at: Date | string }>(
    `SELECT s.access_token_expires_at AS expires_at
       FROM token_sessions s
       JOIN workspaces w ON w.id = s.workspace_id AND w.organization_id = s.organization_id
       JOIN organization_memberships m ON m.organization_id = s.organization_id AND m.user_id = s.user_id AND m.role <> 'guest'
       WHERE s.id = $1 AND s.token_family_id = $2 AND s.user_id = $3
         AND s.organization_id = $4 AND s.workspace_id = $5
         AND s.revoked_at IS NULL AND s.access_token_expires_at > now()
         AND 'desktop:workspaces' = ANY(s.scopes)
         AND s.desktop_exchange_challenge IS NULL
       FOR SHARE OF s, w, m`,
    [principal.sessionId, principal.tokenFamilyId, principal.userId,
      principal.organizationId, principal.workspaceId],
  );
  const expiresAt = result.rows[0]?.expires_at;
  if (!expiresAt) return null;
  const deadline = new Date(expiresAt);
  return deadline.getTime() > Date.now() ? deadline : null;
}

async function membershipGeneration(tx: SqlExecutor, principal: Principal, create: boolean): Promise<string | null> {
  if (create) {
    await tx.query(
      `INSERT INTO skip_task_membership_generations (organization_id, user_id)
       VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [principal.organizationId, principal.userId],
    );
  }
  const result = await tx.query<{ generation: string }>(
    `SELECT generation FROM skip_task_membership_generations
      WHERE organization_id = $1 AND user_id = $2 FOR SHARE`,
    [principal.organizationId, principal.userId],
  );
  return result.rows[0]?.generation ?? null;
}

function asHead(principal: Principal, row: Row): SkipTaskGrantHead | null {
  const revision = Number(row.revision);
  if (!Number.isSafeInteger(revision) || revision <= 0 || row.revoked_at || !row.expires_at) return null;
  const expiresAt = new Date(row.expires_at);
  if (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now()) return null;
  try {
    const parsed = parseSkipTaskGrantInput({ tasks: row.tasks, expiresAt: expiresAt.toISOString() },
      new Date(Math.max(0, expiresAt.getTime() - MAX_TTL_MS)));
    return { audience: SKIP_TASK_AUDIENCE, action: SKIP_TASK_ACTION,
      organizationId: principal.organizationId, workspaceId: principal.workspaceId,
      userId: principal.userId, tokenFamilyId: principal.tokenFamilyId,
      revision, tasks: parsed.tasks, expiresAt };
  } catch {
    return null;
  }
}

export class SkipTaskGrantStore {
  constructor(
    private readonly database: Database,
    private readonly witness: RevisionWitness,
    private readonly verifyTaskScope: VerifyTaskScope,
    private readonly visitTaskScope: VisitTaskScope,
  ) {}

  /** Replacement always advances policy revision, even when fields stay equal. */
  async replace(principal: Principal, input: SkipTaskGrantInput): Promise<number> {
    if (!admitted(principal)) throw new SkipTaskGrantError("denied", "Verified Desktop session required");
    const parsed = parseSkipTaskGrantInput({ tasks: input.tasks, expiresAt: input.expiresAt.toISOString() });
    return this.change(principal, parsed);
  }

  async revoke(principal: Principal): Promise<number> {
    if (!admitted(principal)) throw new SkipTaskGrantError("denied", "Verified Desktop session required");
    return this.change(principal, null);
  }

  private async change(principal: Principal, input: SkipTaskGrantInput | null): Promise<number> {
    return this.database.transaction(async (tx) => {
      const credentialExpiry = await currentPrincipal(tx, principal);
      if (!credentialExpiry) {
        throw new SkipTaskGrantError("denied", "Session or membership is no longer current");
      }
      const generation = await membershipGeneration(tx, principal, true);
      if (!generation) throw new SkipTaskGrantError("denied", "Membership generation is unavailable");
      if (input && !await this.verifyTaskScope(principal, input.tasks)) {
        throw new SkipTaskGrantError("denied", "Task access was not verified");
      }
      if (credentialExpiry.getTime() <= Date.now()) {
        throw new SkipTaskGrantError("denied", "Session expired during task verification");
      }
      await tx.query(
        `INSERT INTO skip_task_grant_heads
          (organization_id, workspace_id, user_id, token_family_id)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
        [principal.organizationId, principal.workspaceId, principal.userId, principal.tokenFamilyId],
      );
      const locked = await tx.query<{ revision: string | number }>(
        `SELECT revision FROM skip_task_grant_heads
          WHERE workspace_id = $1 AND user_id = $2 AND token_family_id = $3 FOR UPDATE`,
        [principal.workspaceId, principal.userId, principal.tokenFamilyId],
      );
      const prior = Number(locked.rows[0]?.revision);
      if (!Number.isSafeInteger(prior) || prior < 0 || prior >= Number.MAX_SAFE_INTEGER) {
        throw new SkipTaskGrantError("unavailable", "Grant revision is invalid");
      }
      const revision = prior + 1;
      const floor = await this.witness.floor(keyFor(principal));
      if (!Number.isSafeInteger(floor) || floor !== prior) {
        throw new SkipTaskGrantError("unavailable", "Grant head is behind its durable witness");
      }
      await this.witness.advance(keyFor(principal), revision);
      await tx.query(
        `UPDATE skip_task_grant_heads
            SET revision = $4, tasks = $5::jsonb, expires_at = $6,
                revoked_at = CASE WHEN $7::boolean THEN now() ELSE NULL END,
                updated_at = now(), membership_generation = $8
          WHERE workspace_id = $1 AND user_id = $2 AND token_family_id = $3`,
        [principal.workspaceId, principal.userId, principal.tokenFamilyId, revision,
          JSON.stringify(input?.tasks ?? []), input?.expiresAt ?? null, input === null, generation],
      );
      await recordAudit(tx, {
        organizationId: principal.organizationId,
        workspaceId: principal.workspaceId,
        actor: { kind: "user", userId: principal.userId },
        action: input ? "skip_task_grants.replaced" : "skip_task_grants.revoked",
        target: principal.userId,
      });
      return revision;
    });
  }

  /**
   * Holds the grant row lock until the sink commits output. A revocation through
   * this store waits for the callback. A future HTTP source must also fence
   * credential, membership and ledger restore changes before using this.
   */
  async visit(
    principal: Principal,
    publish: (
      grant: SkipTaskGrantHead,
      commitBefore: Date,
      signal: AbortSignal,
      commitOutput: (write: () => undefined) => boolean,
    ) => Promise<void>,
    signal?: AbortSignal,
  ): Promise<boolean> {
    if (!admitted(principal)) return false;
    return this.database.transaction(async (tx) => {
      const credentialExpiry = await currentPrincipal(tx, principal);
      if (!credentialExpiry) return false;
      const generation = await membershipGeneration(tx, principal, false);
      if (!generation) return false;
      const result = await tx.query<Row>(
        `SELECT revision, tasks, expires_at, revoked_at, membership_generation FROM skip_task_grant_heads
          WHERE workspace_id = $1 AND user_id = $2 AND token_family_id = $3 FOR UPDATE`,
        [principal.workspaceId, principal.userId, principal.tokenFamilyId],
      );
      const row = result.rows[0];
      if (!row) return false;
      // Removal cascades this separate generation row, not the policy head.
      // A rejoin must receive a new UUID before an explicit replacement.
      if (row.membership_generation !== generation) return false;
      const head = asHead(principal, row);
      if (!head) return false;
      const floor = await this.witness.floor(keyFor(principal));
      if (floor !== head.revision) return false;
      const commitBefore = new Date(Math.min(credentialExpiry.getTime(), head.expiresAt.getTime()));
      if (commitBefore.getTime() <= Date.now()) return false;
      const controller = new AbortController();
      let active = true;
      let committed = false;
      let commitCalled = false;
      let writeAttempted = false;
      const abort = () => controller.abort();
      signal?.addEventListener("abort", abort, { once: true });
      const timer = setTimeout(abort, Math.min(5_000, Math.max(1, commitBefore.getTime() - Date.now())));
      try {
        if (signal?.aborted) return false;
        const lease = this.visitTaskScope(principal, head.tasks, async (isCurrent) => {
          if (commitCalled || !active || controller.signal.aborted || commitBefore.getTime() <= Date.now()) return false;
          commitCalled = true;
          const commitOutput = (write: () => undefined): boolean => {
            if (writeAttempted || !isCurrent() || !active || controller.signal.aborted ||
                commitBefore.getTime() <= Date.now()) return false;
            writeAttempted = true;
            if (write() !== undefined) {
              throw new SkipTaskGrantError("invalid", "Output write must be synchronous");
            }
            committed = true;
            return true;
          };
          const work = Promise.resolve().then(() => publish(head, commitBefore, controller.signal, commitOutput));
          // A faulty lease may return without awaiting commit; absorb its late
          // rejection while the output gate below stays closed after exit.
          void work.catch(() => {});
          await work;
          return committed;
        }, controller.signal);
        const cancelled = new Promise<false>((resolve) => {
          if (controller.signal.aborted) resolve(false);
          else controller.signal.addEventListener("abort", () => resolve(false), { once: true });
        });
        await Promise.race([lease, cancelled]);
        return committed;
      } catch (error) {
        if (committed) return true;
        throw error;
      } finally {
        active = false;
        controller.abort();
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
      }
    });
  }
}
