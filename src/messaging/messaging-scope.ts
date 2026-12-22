import { recordAudit, iso, type AuditActor } from "../admin/audit.js";
import type { Database, SqlExecutor } from "../database.js";

/**
 * Who may message a person's agents (docs/messaging-scope.md).
 *
 * Control stores the settings, validates them and keeps the generation that
 * orders snapshots. With SELFHOST_MESSAGING_POLICY_SYNC=true the sync worker
 * (messaging-policy-sync.ts) pushes `messagingPolicySnapshot`, plus the
 * attested agent owners, to the Relaycast engine, which decides.
 */

export const MESSAGING_SCOPES = ["everyone", "teams", "only"] as const;
export type MessagingScope = (typeof MESSAGING_SCOPES)[number];
export const MESSAGING_DEFAULT_SCOPES = ["everyone", "teams"] as const;
export type MessagingDefaultScope = (typeof MESSAGING_DEFAULT_SCOPES)[number];
export const MESSAGING_MODES = ["off", "audit", "enforce"] as const;
export type MessagingMode = (typeof MESSAGING_MODES)[number];
/** Named people in an `only` setting, after deduplication. */
export const MESSAGING_ALLOW_MAX = 50;
/** Entries accepted before deduplication, to bound the work per request. */
const MESSAGING_ALLOW_INPUT_MAX = 200;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const WIDTH: Record<MessagingScope, number> = { everyone: 2, teams: 1, only: 0 };

export class MessagingScopeError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

/**
 * A person's effective scope: the narrower of their own setting (none means
 * everyone) and the workspace default, ordered everyone > teams > only. The
 * workspace default never widens anyone.
 */
export function effectiveScope(
  own: MessagingScope | null | undefined,
  workspaceDefault: MessagingDefaultScope,
): MessagingScope {
  const mine = own ?? "everyone";
  return WIDTH[mine] <= WIDTH[workspaceDefault] ? mine : workspaceDefault;
}

export type MessagingPolicy = {
  mode: MessagingMode;
  defaultScope: MessagingDefaultScope;
  generation: number;
  updatedAt: string | null;
};

export type PersonMessagingScope = {
  scope: MessagingScope;
  allow: string[];
  updatedAt: string | null;
};

export type MessagingGuestGrant = {
  guestId: string;
  personId: string;
  grantedBy: string | null;
  createdAt: string;
};

export type MessagingPolicySnapshot = {
  workspaceId: string;
  relaycastWorkspaceId: string | null;
  generation: number;
  mode: MessagingMode;
  defaultScope: MessagingDefaultScope;
  people: {
    personId: string;
    scope: MessagingScope;
    allow: string[];
    teams: string[];
    admin: boolean;
    guest: boolean;
  }[];
  guestGrants: { guestId: string; personId: string }[];
};

type PolicyRow = { mode: MessagingMode; default_scope: MessagingDefaultScope; generation: string; updated_at: Date | string };

const POLICY_COLUMNS = "mode, default_scope, generation::text AS generation, updated_at";

function policyFrom(row: PolicyRow | undefined): MessagingPolicy {
  return row
    ? { mode: row.mode, defaultScope: row.default_scope, generation: Number(row.generation), updatedAt: iso(row.updated_at) }
    : { mode: "off", defaultScope: "everyone", generation: 0, updatedAt: null };
}

export async function messagingPolicy(db: SqlExecutor, workspaceId: string): Promise<MessagingPolicy> {
  const { rows } = await db.query<PolicyRow>(
    `SELECT ${POLICY_COLUMNS} FROM workspace_messaging_policy WHERE workspace_id = $1`,
    [workspaceId],
  );
  return policyFrom(rows[0]);
}

/**
 * Advance the workspace's generation by one and return it. The settings writes
 * here call it in their own transaction; team, role and membership changes
 * are bumped by the migration's triggers. Creates the policy row (mode off,
 * default everyone) when there is none.
 */
export async function bumpMessagingGeneration(db: SqlExecutor, workspaceId: string): Promise<number> {
  const { rows } = await db.query<{ generation: string }>(
    `INSERT INTO workspace_messaging_policy (workspace_id, generation) VALUES ($1, 1)
     ON CONFLICT (workspace_id) DO UPDATE
       SET generation = workspace_messaging_policy.generation + 1, updated_at = now()
     RETURNING generation::text AS generation`,
    [workspaceId],
  );
  return Number(rows[0]!.generation);
}

/**
 * Advance the generation of every workspace in an organization, in workspace
 * id order. The migration's triggers call the same SQL function on team,
 * membership and role changes. Returns the number of workspaces bumped.
 */
export async function bumpOrganizationMessagingGenerations(db: SqlExecutor, organizationId: string): Promise<number> {
  const { rows } = await db.query<{ bumped: number }>(
    "SELECT bump_workspace_messaging_generations($1::uuid) AS bumped",
    [organizationId],
  );
  return Number(rows[0]!.bumped);
}

/**
 * The first locks of every settings write. The lock order is: the
 * organization and workspace rows, membership rows, policy rows, then scope
 * and grant rows. Membership removal and demotion take the organization row
 * FOR UPDATE before anything else, and every write here later needs the same
 * row FOR KEY SHARE (the audit row's foreign key), so taking it up front makes
 * such a change wait for this one rather than deadlock with it. The workspace
 * row likewise, for workspace deletion.
 */
async function lockTenantRows(tx: SqlExecutor, organizationId: string, workspaceId: string): Promise<void> {
  const { rows: organization } = await tx.query("SELECT 1 FROM organizations WHERE id = $1 FOR KEY SHARE", [organizationId]);
  const { rows: workspace } = await tx.query(
    "SELECT 1 FROM workspaces WHERE id = $1 AND organization_id = $2 FOR KEY SHARE", [workspaceId, organizationId]);
  if (organization.length === 0 || workspace.length === 0) {
    throw new MessagingScopeError(404, "workspace_not_found", "Workspace not found");
  }
}

/** Create the workspace's policy row if needed and hold it FOR UPDATE until commit. */
async function lockPolicyRow(tx: SqlExecutor, workspaceId: string): Promise<MessagingPolicy> {
  await tx.query("INSERT INTO workspace_messaging_policy (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING", [workspaceId]);
  const { rows: [locked] } = await tx.query<PolicyRow>(
    `SELECT ${POLICY_COLUMNS} FROM workspace_messaging_policy WHERE workspace_id = $1 FOR UPDATE`,
    [workspaceId],
  );
  return policyFrom(locked);
}

/** The workspace and its organization, or null. `workspaceId` must already be a UUID. */
export async function messagingWorkspace(
  db: SqlExecutor,
  workspaceId: string,
): Promise<{ id: string; organizationId: string; relaycastWorkspaceId: string | null } | null> {
  const { rows } = await db.query<{ id: string; organization_id: string; relaycast_workspace_id: string | null }>(
    "SELECT id, organization_id, relaycast_workspace_id FROM workspaces WHERE id = $1",
    [workspaceId],
  );
  const row = rows[0];
  return row ? { id: row.id, organizationId: row.organization_id, relaycastWorkspaceId: row.relaycast_workspace_id } : null;
}

export function isMessagingUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

/**
 * Change the mode and/or default scope. Who may change what is the caller's
 * job (the route): mode is operator only. Writes nothing, audits nothing and
 * keeps the generation when the values are already set.
 */
export async function updateMessagingPolicy(
  db: Database,
  input: {
    workspaceId: string;
    organizationId: string;
    actor: AuditActor;
    mode?: MessagingMode;
    defaultScope?: MessagingDefaultScope;
  },
): Promise<MessagingPolicy> {
  return db.transaction(async (tx) => {
    await lockTenantRows(tx, input.organizationId, input.workspaceId);
    const current = await lockPolicyRow(tx, input.workspaceId);
    const mode = input.mode ?? current.mode;
    const defaultScope = input.defaultScope ?? current.defaultScope;
    if (mode === current.mode && defaultScope === current.defaultScope) return current;
    const { rows: [updated] } = await tx.query<PolicyRow>(
      `UPDATE workspace_messaging_policy
          SET mode = $2, default_scope = $3, generation = generation + 1, updated_at = now()
        WHERE workspace_id = $1
       RETURNING ${POLICY_COLUMNS}`,
      [input.workspaceId, mode, defaultScope],
    );
    const audit = { organizationId: input.organizationId, workspaceId: input.workspaceId, actor: input.actor };
    if (defaultScope !== current.defaultScope) {
      await recordAudit(tx, { ...audit, action: "messaging_policy.default_scope.set",
        target: `${input.workspaceId} defaultScope=${defaultScope} was=${current.defaultScope}` });
    }
    if (mode !== current.mode) {
      await recordAudit(tx, { ...audit, action: "messaging_policy.mode.set",
        target: `${input.workspaceId} mode=${mode} was=${current.mode}` });
    }
    return policyFrom(updated);
  });
}

/** Shape checks for `PUT /messaging-scope/me`; membership is checked when stored. */
export function parseMessagingScopeInput(body: Record<string, unknown>, selfId: string): { scope: MessagingScope; allow: string[] } {
  const unknown = Object.keys(body).find((key) => key !== "scope" && key !== "allow");
  if (unknown) throw new MessagingScopeError(400, "invalid_request", `Unknown field: ${unknown}`);
  if (!MESSAGING_SCOPES.includes(body.scope as MessagingScope)) {
    throw new MessagingScopeError(400, "invalid_request", "scope must be everyone, teams or only");
  }
  const scope = body.scope as MessagingScope;
  if (body.allow === undefined) return { scope, allow: [] };
  if (!Array.isArray(body.allow)) throw new MessagingScopeError(400, "invalid_request", "allow must be an array of user ids");
  if (scope !== "only" && body.allow.length > 0) {
    throw new MessagingScopeError(400, "invalid_request", "allow is only for scope only");
  }
  if (body.allow.length > MESSAGING_ALLOW_INPUT_MAX) {
    throw new MessagingScopeError(400, "invalid_request", `allow may name at most ${MESSAGING_ALLOW_MAX} people`);
  }
  const self = selfId.toLowerCase();
  const allow: string[] = [];
  for (const [index, value] of body.allow.entries()) {
    if (!isMessagingUuid(value)) throw new MessagingScopeError(400, "invalid_request", `allow[${index}] must be a user id`);
    const id = value.toLowerCase();
    // You are always in your own list.
    if (id !== self && !allow.includes(id)) allow.push(id);
  }
  if (allow.length > MESSAGING_ALLOW_MAX) {
    throw new MessagingScopeError(400, "invalid_request", `allow may name at most ${MESSAGING_ALLOW_MAX} people`);
  }
  return { scope, allow };
}

type ScopeRow = { scope: MessagingScope; allow: string[]; updated_at: Date | string };

function scopeFrom(row: ScopeRow | undefined): PersonMessagingScope {
  return row
    ? { scope: row.scope, allow: [...row.allow].sort(), updatedAt: iso(row.updated_at) }
    : { scope: "everyone", allow: [], updatedAt: null };
}

export async function personMessagingScope(db: SqlExecutor, workspaceId: string, userId: string): Promise<PersonMessagingScope> {
  const { rows } = await db.query<ScopeRow>(
    `SELECT scope, allow_user_ids::text[] AS allow, updated_at
       FROM workspace_messaging_scopes WHERE workspace_id = $1 AND user_id = $2`,
    [workspaceId, userId],
  );
  return scopeFrom(rows[0]);
}

/**
 * Store a person's own setting. Every named person must be an internal
 * (non-guest) member of the workspace's organization. A setting equal to the
 * current one (no row counts as everyone) writes nothing.
 */
export async function setPersonMessagingScope(
  db: Database,
  input: { workspaceId: string; organizationId: string; userId: string; scope: MessagingScope; allow: string[] },
): Promise<PersonMessagingScope & { changed: boolean }> {
  return db.transaction(async (tx) => {
    await lockTenantRows(tx, input.organizationId, input.workspaceId);
    // The caller's membership row, held so a concurrent removal or demotion waits.
    const { rows: [member] } = await tx.query<{ role: string }>(
      "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2 FOR SHARE",
      [input.organizationId, input.userId],
    );
    if (!member || member.role === "guest") throw new MessagingScopeError(404, "workspace_not_found", "Workspace not found");
    // Serialize writers on the workspace's policy row, as updateMessagingPolicy
    // does, so two concurrent writes cannot both compare against the same old
    // value. Every writer, the membership trigger included, locks the
    // organization and workspace rows, membership rows, policy rows, then
    // scope and grant rows, so the order is one (lockTenantRows).
    await lockPolicyRow(tx, input.workspaceId);
    if (input.allow.length > 0) {
      const { rows } = await tx.query<{ user_id: string; role: string }>(
        `SELECT user_id::text AS user_id, role FROM organization_memberships
          WHERE organization_id = $1 AND user_id = ANY($2::uuid[])`,
        [input.organizationId, input.allow],
      );
      const roles = new Map(rows.map((row) => [row.user_id.toLowerCase(), row.role]));
      for (const id of input.allow) {
        const role = roles.get(id);
        if (role === undefined) {
          throw new MessagingScopeError(400, "invalid_allow", `${id} is not a member of this organization`);
        }
        if (role === "guest") {
          throw new MessagingScopeError(400, "invalid_allow", `${id} is a guest; give guests a grant instead`);
        }
      }
    }
    const current = await personMessagingScope(tx, input.workspaceId, input.userId);
    const allow = [...input.allow].sort();
    if (current.scope === input.scope && current.allow.join() === allow.join()) return { ...current, changed: false };
    const { rows: [stored] } = await tx.query<ScopeRow>(
      `INSERT INTO workspace_messaging_scopes (workspace_id, organization_id, user_id, scope, allow_user_ids)
       VALUES ($1, $2, $3, $4, $5::uuid[])
       ON CONFLICT (workspace_id, user_id) DO UPDATE
         SET scope = EXCLUDED.scope, allow_user_ids = EXCLUDED.allow_user_ids, updated_at = now()
       RETURNING scope, allow_user_ids::text[] AS allow, updated_at`,
      [input.workspaceId, input.organizationId, input.userId, input.scope, allow],
    );
    await bumpMessagingGeneration(tx, input.workspaceId);
    await recordAudit(tx, {
      organizationId: input.organizationId,
      workspaceId: input.workspaceId,
      actor: { kind: "user", userId: input.userId },
      action: "messaging_scope.set",
      target: `${input.userId} scope=${input.scope} allow=${allow.length}${allow.length ? ` ${JSON.stringify(allow)}` : ""}`,
    });
    return { ...scopeFrom(stored), changed: true };
  });
}

// Grants count only while the guest is still a guest and the person is still
// internal. A guest made a member keeps the row (the membership row stays),
// but it no longer means anything; making them a guest again re-creates the
// membership row, which removes it.
const LIVE_GRANTS = `
  SELECT g.guest_user_id::text AS guest_id, g.person_user_id::text AS person_id,
         g.granted_by_user_id::text AS granted_by, g.created_at
    FROM workspace_messaging_guest_grants g
    JOIN organization_memberships gm ON gm.organization_id = g.organization_id AND gm.user_id = g.guest_user_id AND gm.role = 'guest'
    JOIN organization_memberships pm ON pm.organization_id = g.organization_id AND pm.user_id = g.person_user_id AND pm.role <> 'guest'
   WHERE g.workspace_id = $1`;

type GrantRow = { guest_id: string; person_id: string; granted_by: string | null; created_at: Date | string };

function grantFrom(row: GrantRow): MessagingGuestGrant {
  return { guestId: row.guest_id, personId: row.person_id, grantedBy: row.granted_by, createdAt: iso(row.created_at) };
}

export async function listMessagingGuestGrants(db: SqlExecutor, workspaceId: string): Promise<MessagingGuestGrant[]> {
  const { rows } = await db.query<GrantRow>(`${LIVE_GRANTS} ORDER BY g.guest_user_id, g.person_user_id`, [workspaceId]);
  return rows.map(grantFrom);
}

/** Let a guest message one person's agents. Idempotent: an existing grant is returned unchanged. */
export async function grantMessagingGuest(
  db: Database,
  input: { workspaceId: string; organizationId: string; guestId: string; personId: string; actor: AuditActor },
): Promise<{ grant: MessagingGuestGrant; created: boolean }> {
  const guestId = input.guestId.toLowerCase();
  const personId = input.personId.toLowerCase();
  return db.transaction(async (tx) => {
    await lockTenantRows(tx, input.organizationId, input.workspaceId);
    const { rows } = await tx.query<{ user_id: string; role: string }>(
      `SELECT user_id::text AS user_id, role FROM organization_memberships
        WHERE organization_id = $1 AND user_id = ANY($2::uuid[])
        ORDER BY user_id FOR SHARE`,
      [input.organizationId, [guestId, personId]],
    );
    const roles = new Map(rows.map((row) => [row.user_id.toLowerCase(), row.role]));
    if (roles.get(guestId) !== "guest") {
      throw new MessagingScopeError(400, "invalid_grant", "guestId must be a guest of this organization");
    }
    const personRole = roles.get(personId);
    if (personRole === undefined || personRole === "guest") {
      throw new MessagingScopeError(400, "invalid_grant", "personId must be an internal member of this organization");
    }
    // Lock order: membership rows (above), the policy row, then grant rows.
    await lockPolicyRow(tx, input.workspaceId);
    const inserted = await tx.query<GrantRow>(
      `INSERT INTO workspace_messaging_guest_grants
         (workspace_id, organization_id, guest_user_id, person_user_id, granted_by_user_id)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT DO NOTHING
       RETURNING guest_user_id::text AS guest_id, person_user_id::text AS person_id,
                 granted_by_user_id::text AS granted_by, created_at`,
      [input.workspaceId, input.organizationId, guestId, personId, input.actor.kind === "user" ? input.actor.userId : null],
    );
    if (inserted.rows[0]) {
      await bumpMessagingGeneration(tx, input.workspaceId);
      await recordAudit(tx, {
        organizationId: input.organizationId, workspaceId: input.workspaceId, actor: input.actor,
        action: "messaging_guest_grant.add", target: `guest=${guestId} person=${personId}`,
      });
      return { grant: grantFrom(inserted.rows[0]), created: true };
    }
    const { rows: [existing] } = await tx.query<GrantRow>(
      `SELECT guest_user_id::text AS guest_id, person_user_id::text AS person_id,
              granted_by_user_id::text AS granted_by, created_at
         FROM workspace_messaging_guest_grants
        WHERE workspace_id = $1 AND guest_user_id = $2 AND person_user_id = $3`,
      [input.workspaceId, guestId, personId],
    );
    return { grant: grantFrom(existing!), created: false };
  });
}

/** Revoke a grant. False, with nothing written, when there was none. */
export async function revokeMessagingGuest(
  db: Database,
  input: { workspaceId: string; organizationId: string; guestId: string; personId: string; actor: AuditActor },
): Promise<boolean> {
  const guestId = input.guestId.toLowerCase();
  const personId = input.personId.toLowerCase();
  return db.transaction(async (tx) => {
    await lockTenantRows(tx, input.organizationId, input.workspaceId);
    // Lock order: membership rows, the policy row, then grant rows, as
    // everywhere (a membership change deletes grants after the same two).
    await tx.query(
      `SELECT 1 FROM organization_memberships
        WHERE organization_id = $1 AND user_id = ANY($2::uuid[])
        ORDER BY user_id FOR SHARE`,
      [input.organizationId, [guestId, personId]],
    );
    await lockPolicyRow(tx, input.workspaceId);
    const { rows } = await tx.query(
      `DELETE FROM workspace_messaging_guest_grants
        WHERE workspace_id = $1 AND guest_user_id = $2 AND person_user_id = $3
       RETURNING 1`,
      [input.workspaceId, guestId, personId],
    );
    if (rows.length === 0) return false;
    await bumpMessagingGeneration(tx, input.workspaceId);
    await recordAudit(tx, {
      organizationId: input.organizationId, workspaceId: input.workspaceId, actor: input.actor,
      action: "messaging_guest_grant.revoke", target: `guest=${guestId} person=${personId}`,
    });
    return true;
  });
}

/**
 * The policy Control will push to the Relaycast engine (docs/messaging-scope.md).
 * One consistent read. People are the organization's current members, by id;
 * `scope` is effective; `allow` keeps only current internal members other than
 * the person; `teams` are live teams through the primary assignment or extra
 * access membership, for internal members only. Null for an unknown workspace.
 */
export async function messagingPolicySnapshot(
  db: Database,
  workspaceId: string,
  options: { queryTimeoutMs?: number; signal?: AbortSignal } = {},
): Promise<MessagingPolicySnapshot | null> {
  if (!isMessagingUuid(workspaceId)) return null;
  return db.transaction(async (tx) => {
    await tx.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
    if (options.queryTimeoutMs !== undefined) {
      const deadline = `${options.queryTimeoutMs}ms`;
      await tx.query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)", [deadline]);
    }
    const workspace = await messagingWorkspace(tx, workspaceId);
    if (!workspace) return null;
    const policy = await messagingPolicy(tx, workspace.id);
    const { rows: members } = await tx.query<{ user_id: string; role: string }>(
      "SELECT user_id::text AS user_id, role FROM organization_memberships WHERE organization_id = $1 ORDER BY user_id",
      [workspace.organizationId],
    );
    const { rows: scopes } = await tx.query<{ user_id: string; scope: MessagingScope; allow: string[] }>(
      `SELECT user_id::text AS user_id, scope, allow_user_ids::text[] AS allow
         FROM workspace_messaging_scopes WHERE workspace_id = $1`,
      [workspace.id],
    );
    const { rows: teamRows } = await tx.query<{ user_id: string; team_id: string }>(
      `SELECT DISTINCT p.user_id::text AS user_id, p.team_id::text AS team_id
         FROM (
           SELECT a.team_id, a.user_id FROM organization_team_assignments a
            WHERE a.organization_id = $1 AND a.ends_at IS NULL
           UNION
           SELECT x.team_id, x.user_id FROM organization_team_access_members x
            WHERE x.organization_id = $1
         ) p
         JOIN organization_teams t ON t.id = p.team_id AND t.organization_id = $1 AND t.archived_at IS NULL
         JOIN organization_memberships m ON m.organization_id = $1 AND m.user_id = p.user_id AND m.role <> 'guest'
        ORDER BY 1, 2`,
      [workspace.organizationId],
    );
    const { rows: grants } = await tx.query<GrantRow>(`${LIVE_GRANTS} ORDER BY g.guest_user_id, g.person_user_id`, [workspace.id]);

    const internal = new Set(members.filter((m) => m.role !== "guest").map((m) => m.user_id));
    const own = new Map(scopes.map((row) => [row.user_id, row]));
    const teams = new Map<string, string[]>();
    for (const row of teamRows) teams.set(row.user_id, [...(teams.get(row.user_id) ?? []), row.team_id]);

    return {
      workspaceId: workspace.id,
      relaycastWorkspaceId: workspace.relaycastWorkspaceId,
      generation: policy.generation,
      mode: policy.mode,
      defaultScope: policy.defaultScope,
      people: members.map((member) => {
        const setting = own.get(member.user_id);
        const scope = effectiveScope(setting?.scope, policy.defaultScope);
        const guest = member.role === "guest";
        return {
          personId: member.user_id,
          scope,
          allow: scope === "only"
            ? [...new Set(setting!.allow)].filter((id) => id !== member.user_id && internal.has(id)).sort()
            : [],
          // The teams query keeps only internal members, so a guest has none.
          teams: teams.get(member.user_id) ?? [],
          admin: member.role === "owner" || member.role === "admin",
          guest,
        };
      }),
      guestGrants: grants.map((row) => ({ guestId: row.guest_id, personId: row.person_id })),
    };
  }, options.signal);
}
