import { LIVE_RELAY_NODE_TOKEN } from "../admin/api-tokens.js";
import { randomUUID } from "node:crypto";
import { recordAudit } from "../admin/audit.js";
import type { Database, SqlExecutor } from "../database.js";
import type { WagStore, Workload, WorkloadAccess } from "./authority.js";

// Node names and Relaycast IDs can be reused. Match the enrollment that
// existed when Control reserved the spawn, including rotations in place.
const LIVE_ENROLLMENT = `
  JOIN relay_node_credentials n ON n.id = s.wag_enrollment_id AND n.api_token_id = s.wag_node_token_id
    AND n.enrolled_at = s.wag_enrolled_at AND n.workspace_id = s.workspace_id
    AND n.organization_id = w.organization_id AND n.relaycast_node_id = s.node_id
  JOIN workspace_api_tokens t ON t.id = n.api_token_id AND t.workspace_id = s.workspace_id
    AND t.agent_name = n.node_name AND ${LIVE_RELAY_NODE_TOKEN}
`;

const ACTIVE_WORKLOAD = `
  FROM relay_workloads a
  JOIN relay_spawns s ON s.id = a.spawn_id AND s.worker_id = a.worker_id AND s.state = 'ready'
    AND s.workspace_id = a.workspace_id AND s.user_id = a.owner_id
  JOIN workspaces w ON w.id = s.workspace_id AND w.relaycast_workspace_id = s.relaycast_workspace_id
  JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = s.user_id AND m.role <> 'guest'
  ${LIVE_ENROLLMENT}
  WHERE a.issuer = $1 AND a.subject::text = $2 AND a.revoked_at IS NULL
`;

type WorkloadRow = {
  issuer: string;
  subject: string;
  spawn_id: string;
  workspace_id: string;
  user_id: string;
  relaycast_workspace_id: string;
  worker_id: string;
  permission_tier: string;
  scopes: string[];
};

type AccessRow = {
  issuer: string;
  subject: string;
  jti: string;
  kid: string;
  audience: string;
  scopes: string[];
  expires_at: Date;
};

export type WorkloadRevocation = {
  workspaceId: string;
  organizationId: string;
  actorUserId: string;
  spawnId: string;
};

export class PostgresWagStore implements WagStore {
  constructor(private readonly db: Database) {}

  async readySpawnForInvocation(input: {
    invocationId: string; workspaceId: string; nodeId: string; workerId: string;
  }): Promise<string | null> {
    const { rows } = await this.db.query<{ id: string }>(`
      SELECT id FROM relay_spawns
       WHERE workspace_id = $1 AND invocation_id = $2 AND node_id = $3 AND worker_id = $4 AND state = 'ready'
       LIMIT 2
    `, [input.workspaceId, input.invocationId, input.nodeId, input.workerId]);
    return rows.length === 1 ? rows[0]!.id : null;
  }

  /**
   * Only the trusted spawn supervisor calls this. Bind the authority to the
   * verified node and worker on a ready spawn. The tuple stays immutable
   * across retries, and a revoked or replaced worker cannot resurrect it.
   */
  async admitReadySpawn(input: {
    issuer: string; spawnId: string; workspaceId: string; nodeId: string; workerId: string;
    nodeTokenId: string; permissionTier: string; scopes: readonly string[];
  }): Promise<string | null> {
    return this.db.transaction(async tx => {
      const spawn = (await tx.query<{ worker_id: string; user_id: string }>(`
        SELECT s.worker_id, s.user_id
          FROM relay_spawns s
          JOIN workspaces w ON w.id = s.workspace_id AND w.relaycast_workspace_id = s.relaycast_workspace_id
          JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = s.user_id AND m.role <> 'guest'
          ${LIVE_ENROLLMENT}
         WHERE s.id = $1 AND s.workspace_id = $2 AND s.node_id = $3 AND s.state = 'ready'
           AND s.worker_id = $4 AND n.api_token_id = $5
         FOR UPDATE OF s FOR SHARE OF n, t
      `, [input.spawnId, input.workspaceId, input.nodeId, input.workerId, input.nodeTokenId])).rows[0];
      if (!spawn) return null;
      // Revocation belongs to the spawn, even if Control's issuer changes.
      // The spawn lock serializes this check with revokeSpawn's tombstone.
      const revoked = await tx.query(`
        SELECT 1 FROM relay_workloads
         WHERE spawn_id = $1 AND workspace_id = $2 AND revoked_at IS NOT NULL
      `, [input.spawnId, input.workspaceId]);
      if (revoked.rows.length) return null;
      const inserted = await tx.query<{ subject: string }>(`
        INSERT INTO relay_workloads (issuer, subject, spawn_id, worker_id, permission_tier, scopes, workspace_id, owner_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (issuer, spawn_id) DO NOTHING RETURNING subject
      `, [input.issuer, randomUUID(), input.spawnId, spawn.worker_id, input.permissionTier, [...input.scopes], input.workspaceId, spawn.user_id]);
      if (inserted.rows[0]) return inserted.rows[0].subject;

      // Renewal uses the original ceiling intersected with current resource policy.
      return (await tx.query<{ subject: string }>(`
        SELECT subject FROM relay_workloads
         WHERE issuer = $1 AND spawn_id = $2 AND worker_id = $3 AND permission_tier = $4
           AND workspace_id = $5 AND owner_id = $6 AND revoked_at IS NULL
      `, [input.issuer, input.spawnId, spawn.worker_id, input.permissionTier, input.workspaceId, spawn.user_id])).rows[0]?.subject ?? null;
    });
  }

  async loadActive(issuer: string, subject: string, signal?: AbortSignal): Promise<Workload | null> {
    if (!signal) return this.readActive(this.db, issuer, subject);
    return this.db.transaction(async tx => {
      await tx.exec("SET LOCAL statement_timeout = '1s'");
      return this.readActive(tx, issuer, subject);
    }, signal);
  }

  private async readActive(executor: SqlExecutor, issuer: string, subject: string): Promise<Workload | null> {
    const row = (await executor.query<WorkloadRow>(`
      SELECT a.issuer, a.subject, a.spawn_id, s.workspace_id, s.user_id,
             s.relaycast_workspace_id, a.worker_id, a.permission_tier, a.scopes
      ${ACTIVE_WORKLOAD}
    `, [issuer, subject])).rows[0];
    return row ? {
      issuer: row.issuer, subject: row.subject,
      relayWorkspaceId: row.relaycast_workspace_id, relayAgentId: row.worker_id, scopes: row.scopes,
      identity: { owner_id: row.user_id, workspace_id: row.workspace_id, spawn_id: row.spawn_id, permission_tier: row.permission_tier },
    } : null;
  }

  async consume(tokenHash: string, access: WorkloadAccess): Promise<boolean> {
    const { issuer, subject, kid, jti, audience, scopes, expiresAt } = access;
    const result = await this.db.query(`
      WITH active AS (SELECT a.subject ${ACTIVE_WORKLOAD} FOR UPDATE OF a)
      INSERT INTO relay_workload_access (issuer, subject, kid, jti, audience, scopes, expires_at, token_hash)
      SELECT $1, subject, $3, $4, $5, $6, to_timestamp($7), $8 FROM active
       WHERE to_timestamp($7) > statement_timestamp()
      ON CONFLICT (issuer, jti) DO NOTHING
      RETURNING subject
    `, [issuer, subject, kid, jti, audience, [...scopes], expiresAt, tokenHash]);
    return result.rows.length === 1;
  }

  async access(tokenHash: string): Promise<WorkloadAccess | null> {
    const row = (await this.db.query<AccessRow>(`
      SELECT issuer, subject, kid, jti, audience, scopes, expires_at
        FROM relay_workload_access WHERE token_hash = $1 AND expires_at > statement_timestamp()
    `, [tokenHash])).rows[0];
    return row ? {
      issuer: row.issuer, subject: row.subject, kid: row.kid, jti: row.jti,
      audience: row.audience, scopes: row.scopes, expiresAt: Math.floor(row.expires_at.getTime() / 1000),
    } : null;
  }

  async revoke(issuer: string, subject: string, executor: SqlExecutor = this.db): Promise<void> {
    await executor.query(`
      UPDATE relay_workloads SET revoked_at = statement_timestamp()
       WHERE issuer = $1 AND subject::text = $2 AND revoked_at IS NULL
    `, [issuer, subject]);
  }

  async revokeSpawn(input: WorkloadRevocation & {
    issuer: string; permissionTier: string; scopes: readonly string[];
  }): Promise<boolean> {
    return this.db.transaction(async tx => {
      const admin = await tx.query(`
        SELECT 1 FROM workspaces w
        JOIN organization_memberships m ON m.organization_id = w.organization_id
        WHERE w.id = $1 AND w.organization_id = $2 AND m.user_id = $3
          AND m.role IN ('owner', 'admin')
        FOR SHARE OF w, m
      `, [input.workspaceId, input.organizationId, input.actorUserId]);
      if (!admin.rows.length) return false;

      // Share the spawn lock with grant admission so a revoke and first
      // enrollment cannot create different records for the same spawn.
      const spawn = (await tx.query<{ worker_id: string; user_id: string }>(`
        SELECT worker_id, user_id FROM relay_spawns
         WHERE id = $1 AND workspace_id = $2 AND worker_id IS NOT NULL
         FOR UPDATE
      `, [input.spawnId, input.workspaceId])).rows[0];
      if (!spawn) return false;
      const workload = (await tx.query<{ subject: string; revoked_at: Date | null }>(`
        SELECT subject, revoked_at FROM relay_workloads
         WHERE issuer = $1 AND workspace_id = $2 AND spawn_id = $3
         FOR UPDATE
      `, [input.issuer, input.workspaceId, input.spawnId])).rows[0];
      if (workload?.revoked_at) return true;

      const subject = workload?.subject ?? randomUUID();
      if (workload) {
        await this.revoke(input.issuer, subject, tx);
      } else {
        await tx.query(`
          INSERT INTO relay_workloads (issuer, subject, spawn_id, workspace_id, owner_id, worker_id, permission_tier, scopes, revoked_at)
          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, statement_timestamp())
        `, [input.issuer, subject, input.spawnId, input.workspaceId, spawn.user_id, spawn.worker_id,
          input.permissionTier, [...input.scopes]]);
      }
      await recordAudit(tx, {
        organizationId: input.organizationId, workspaceId: input.workspaceId,
        actor: { kind: "user", userId: input.actorUserId },
        action: "workload.revoke", target: `${input.issuer}#${subject}`,
      });
      return true;
    });
  }

  async pruneExpired(): Promise<void> {
    // A tolerated future iat can make the grant expire five seconds after
    // the access token. Keep the replay record through that plus five seconds.
    await this.db.query("DELETE FROM relay_workload_access WHERE expires_at <= statement_timestamp() - interval '10 seconds'");
  }
}
