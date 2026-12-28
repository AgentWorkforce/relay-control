import { z } from "zod";
import { decryptSecret, encryptSecret, hashSecret, opaqueToken, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { canonicalUuid, controlBearer, MAX_OPTED_OUT_USERS, settings, type Tenant } from "./linear-contract.js";
import { LinearPluginError } from "./linear-provider.js";

const sealed = z.strictObject({
  orgId: canonicalUuid, workspaceId: canonicalUuid, providerOrgId: canonicalUuid,
  token: z.string().min(1).max(1024), webhookSecret: z.string().min(16).max(512),
});
export const installationInput = z.strictObject({
  token: z.string().min(16).max(1024).regex(/^\S+$/u),
  webhookSecret: z.string().min(16).max(512),
  teamIds: z.array(canonicalUuid).min(1).max(50),
});
export const configInput = settings.omit({ optedOutUsers: true });
export const personalInput = z.strictObject({ optedOut: z.boolean() });

type Installation = {
  provider_org_id: string; provider_actor_id: string; encrypted_credentials: string; webhook_id: string;
  team_ids: string[]; enabled: boolean; dry_run: boolean; suggestions: boolean;
  opted_out_teams: string[]; opted_out_issues: string[];
};
type Binding = { custody_token: string | null; retired: boolean; erased: boolean };
const scopeKey = ({ orgId, workspaceId }: Tenant) => [workspaceId, orgId];
const missing = () => new LinearPluginError(404, "linear_plugin_unavailable");
const denied = () => new LinearPluginError(403, "linear_plugin_refused");

export function linearPluginStore(db: Database, keyring: EncryptionKeyring) {
  async function lookup(scope: Tenant, executor: SqlExecutor = db, hash?: string, lock = false): Promise<Installation | undefined> {
    return (await executor.query<Installation>(`
      SELECT i.* FROM linear_plugin_installs AS i JOIN workspaces AS w ON w.id=i.workspace_id
       WHERE w.id::text=$1 AND w.organization_id::text=$2 AND ($3::text IS NULL OR i.runner_hash=$3)
       ${lock ? "FOR UPDATE OF i" : ""}`, [...scopeKey(scope), hash ?? null])).rows[0];
  }

  function credentials(scope: Tenant, install: Installation) {
    let credential: z.infer<typeof sealed>;
    try { credential = sealed.parse(JSON.parse(decryptSecret(install.encrypted_credentials, keyring))); }
    catch { throw new LinearPluginError(503, "linear_plugin_credentials_unavailable"); }
    if (credential.orgId !== scope.orgId || credential.workspaceId !== scope.workspaceId ||
        credential.providerOrgId !== install.provider_org_id)
      throw new LinearPluginError(503, "linear_plugin_credentials_unavailable");
    return credential;
  }

  function config(install: Installation) {
    return {
      enabled: install.enabled, dryRun: install.dry_run, suggestions: install.suggestions,
      optedOutTeams: install.opted_out_teams, optedOutIssues: install.opted_out_issues,
    };
  }

  async function preferences(scope: Tenant, install: Installation) {
    const { rows } = await db.query<{ user_id: string }>(`
      SELECT user_id FROM linear_plugin_user_opt_outs WHERE workspace_id=$1 ORDER BY user_id LIMIT $2`,
    [scope.workspaceId, MAX_OPTED_OUT_USERS + 1]);
    const overflow = rows.length > MAX_OPTED_OUT_USERS;
    return {
      config: { ...config(install), dryRun: install.dry_run || overflow,
        optedOutUsers: rows.slice(0, MAX_OPTED_OUT_USERS).map(({ user_id }) => user_id) },
      optOutListOverflow: overflow,
    };
  }

  return {
    async adminView(scope: Tenant) {
      const row = await lookup(scope);
      return row ? { installed: true, webhookId: row.webhook_id, teamIds: row.team_ids, ...await preferences(scope, row) }
        : { installed: false, config: { enabled: false, dryRun: true, suggestions: true, optedOutTeams: [], optedOutIssues: [], optedOutUsers: [] } };
    },
    async install(scope: Tenant, input: z.infer<typeof installationInput>, provider: { orgId: string; actorId: string }) {
      const runnerBearer = controlBearer.parse(opaqueToken("plg_linear_"));
      const encrypted = encryptSecret(JSON.stringify({
        ...scope, providerOrgId: provider.orgId, token: input.token, webhookSecret: input.webhookSecret,
      }), keyring.active);
      const result = await db.query<{ webhook_id: string }>(`
        INSERT INTO linear_plugin_installs AS i
          (workspace_id,provider_org_id,provider_actor_id,encrypted_credentials,runner_hash,team_ids)
        SELECT id,$3,$4,$5,$6,$7 FROM workspaces WHERE id::text=$1 AND organization_id::text=$2
        ON CONFLICT (workspace_id) DO UPDATE SET encrypted_credentials=excluded.encrypted_credentials,
          runner_hash=excluded.runner_hash,team_ids=excluded.team_ids,enabled=false,dry_run=true
        WHERE i.provider_org_id=excluded.provider_org_id AND i.provider_actor_id=excluded.provider_actor_id
        RETURNING webhook_id`,
      [...scopeKey(scope), provider.orgId, provider.actorId, encrypted, hashSecret(runnerBearer), [...new Set(input.teamIds)]]);
      if (!result.rows[0]) throw new LinearPluginError(409, "linear_plugin_identity_conflict");
      return { runnerBearer, webhookId: result.rows[0].webhook_id };
    },
    async configure(scope: Tenant, input: z.infer<typeof configInput>) {
      return await db.transaction(async (tx) => {
        if (!await lookup(scope, tx, undefined, true)) throw missing();
        await tx.query(`
          UPDATE linear_plugin_installs SET enabled=$2,dry_run=$3,suggestions=$4,opted_out_teams=$5,opted_out_issues=$6
           WHERE workspace_id=$1`, [scope.workspaceId, input.enabled, input.dryRun, input.suggestions,
          [...new Set(input.optedOutTeams)], [...new Set(input.optedOutIssues)]]);
        return input;
      });
    },
    async optOut(scope: Tenant, userId: string, optedOut: boolean) {
      return db.transaction(async (tx) => {
        if (!await lookup(scope, tx, undefined, true)) throw missing();
        if (optedOut) await tx.query(`
          INSERT INTO linear_plugin_user_opt_outs (workspace_id,user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [scope.workspaceId, userId]);
        else await tx.query("DELETE FROM linear_plugin_user_opt_outs WHERE workspace_id=$1 AND user_id=$2", [scope.workspaceId, userId]);
        return { optedOut };
      });
    },
    async authorize(scope: Tenant, bearer: string, tx?: SqlExecutor, lock = false) {
      const row = await lookup(scope, tx, hashSecret(bearer), lock);
      if (!row) throw denied();
      return { row, settings: config(row), credential: () => credentials(scope, row) };
    },
    async runnerConfig(scope: Tenant, row: Installation) {
      return (await preferences(scope, row)).config;
    },
    async optedOut(scope: Tenant, userId: string, tx: SqlExecutor = db) {
      const { rows } = await tx.query(`
        SELECT 1 FROM linear_plugin_user_opt_outs WHERE workspace_id=$1 AND user_id=$2`, [scope.workspaceId, userId]);
      return rows.length > 0;
    },
    async optOutOverflow(scope: Tenant, tx: SqlExecutor) {
      const { rows } = await tx.query(`
        SELECT 1 FROM linear_plugin_user_opt_outs WHERE workspace_id=$1 OFFSET $2 LIMIT 1`,
      [scope.workspaceId, MAX_OPTED_OUT_USERS]);
      return rows.length > 0;
    },
    async webhook(id: string) {
      const found = (await db.query<Installation & { workspace_id: string; organization_id: string }>(`
        SELECT i.*, w.organization_id FROM linear_plugin_installs AS i
          JOIN workspaces AS w ON w.id=i.workspace_id WHERE i.webhook_id=$1`, [id])).rows[0];
      if (!found) throw missing();
      const scope = { orgId: found.organization_id, workspaceId: found.workspace_id };
      return { scope, row: found, credential: credentials(scope, found) };
    },
    async intake(scope: Tenant, issueId: string, observedAt: Date, data: { key: string; title: string } | null) {
      await db.query(`
        INSERT INTO linear_plugin_issue_intake AS i (workspace_id,issue_id,observed_at,issue_key,title)
        VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT (workspace_id,issue_id) DO UPDATE SET observed_at=excluded.observed_at,
          issue_key=excluded.issue_key,title=excluded.title
        WHERE i.observed_at < excluded.observed_at`,
      [scope.workspaceId, issueId, observedAt, data?.key ?? null, data?.title ?? null]);
    },
    async reserve(tx: SqlExecutor, scope: Tenant, issueId: string, commentId: string) {
      const result = await tx.query(`
        INSERT INTO linear_plugin_comment_bindings (workspace_id,issue_id,comment_id,custody_token)
        VALUES ($1,$2,$3,gen_random_uuid()) ON CONFLICT (comment_id) DO NOTHING RETURNING 1`,
      [scope.workspaceId, issueId, commentId]);
      if (!result.rows.length) throw denied();
    },
    async binding(tx: SqlExecutor, scope: Tenant, issueId: string, commentId: string) {
      return (await tx.query<Binding>(`
        SELECT custody_token, retired, erased FROM linear_plugin_comment_bindings
         WHERE workspace_id=$1 AND issue_id=$2 AND comment_id=$3 FOR UPDATE`, [scope.workspaceId, issueId, commentId])).rows[0];
    },
    async retire(tx: SqlExecutor, scope: Tenant, issueId: string, commentId: string) {
      const result = await tx.query<Binding>(`
        INSERT INTO linear_plugin_comment_bindings AS b (workspace_id,issue_id,comment_id,retired)
          VALUES ($1,$2,$3,true)
        ON CONFLICT (comment_id) DO UPDATE SET retired=true
          WHERE b.workspace_id=excluded.workspace_id AND b.issue_id=excluded.issue_id
        RETURNING custody_token, retired, erased`, [scope.workspaceId, issueId, commentId]);
      const binding = result.rows[0];
      if (!binding) throw denied();
      return binding;
    },
    async markErased(tx: SqlExecutor, scope: Tenant, issueId: string, commentId: string) {
      await tx.query(`UPDATE linear_plugin_comment_bindings SET erased=true
        WHERE workspace_id=$1 AND issue_id=$2 AND comment_id=$3 AND retired`, [scope.workspaceId, issueId, commentId]);
    },
  };
}
