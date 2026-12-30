import type { SqlExecutor } from "./database.js";

/**
 * Design G: one installation serves one organisation (`single`, the default
 * and today's behaviour) or many (`multi`, hosted). A request-time gate, not a
 * schema constraint (migration 0014).
 */
export type TenancyMode = "single" | "multi";

export type TenancyConfig = {
  mode: TenancyMode;
  /**
   * Multi mode: a first sign-in with no invite, membership or auto-join
   * creates a personal organisation (false: 403 no_organization). The
   * installation settings column overrides it when not NULL.
   */
  personalOrgOnSignIn: boolean;
  /**
   * Multi mode: instead of creating that organisation silently, ask the
   * person to name it or to get invited (/login/organization). Only applies
   * while personalOrgOnSignIn is effective.
   */
  organizationSetupStep: boolean;
  /**
   * Multi mode: any signed-in user may POST /api/v1/organizations (false:
   * bootstrap bearer only). The installation settings column overrides it.
   */
  selfServeOrganizations: boolean;
};

export const SINGLE_TENANCY: TenancyConfig = {
  mode: "single",
  personalOrgOnSignIn: false,
  organizationSetupStep: false,
  selfServeOrganizations: false,
};

/**
 * The multi-mode defaults, used when the env var is unset. Change them by
 * editing these constants or by setting SELFHOST_PERSONAL_ORG_ON_SIGNIN /
 * SELFHOST_SELF_SERVE_ORGANIZATIONS. Single mode ignores both.
 */
export const DEFAULT_PERSONAL_ORG_ON_SIGNIN = true;
export const DEFAULT_SELF_SERVE_ORGANIZATIONS = true;

type Env = Record<string, string | undefined>;

function optionalFlag(env: Env, name: string, fallback: boolean): boolean {
  const value = env[name]?.trim().toLowerCase();
  if (!value) return fallback;
  if (value === "true" || value === "1" || value === "yes") return true;
  if (value === "false" || value === "0" || value === "no") return false;
  throw new Error(`${name} must be true or false`);
}

export function loadTenancyConfig(env: Env = process.env): TenancyConfig {
  const raw = env.SELFHOST_TENANCY?.trim().toLowerCase() || "single";
  if (raw !== "single" && raw !== "multi") {
    throw new Error(`SELFHOST_TENANCY must be single or multi, got ${JSON.stringify(env.SELFHOST_TENANCY)}`);
  }
  // Single mode ignores the multi-mode flags entirely.
  if (raw === "single") return SINGLE_TENANCY;
  return {
    mode: "multi",
    personalOrgOnSignIn: optionalFlag(env, "SELFHOST_PERSONAL_ORG_ON_SIGNIN", DEFAULT_PERSONAL_ORG_ON_SIGNIN),
    organizationSetupStep: optionalFlag(env, "SELFHOST_ORGANIZATION_SETUP_STEP", false),
    selfServeOrganizations: optionalFlag(env, "SELFHOST_SELF_SERVE_ORGANIZATIONS", DEFAULT_SELF_SERVE_ORGANIZATIONS),
  };
}

/**
 * Advisory lock order for every writer that touches users, memberships or
 * organizations (DG-005, operator review of PR #24). Within one transaction:
 *   1. lockIdentity(email): hashtext('email:' || normalised email), before
 *      the user row is upserted (a new user has no id yet);
 *   2. lockUser(user id): hashtext('user:' || id), once the row exists;
 *   3. lockOrganization(organization id): hashtext('org:' || id), in id
 *      order, when joining or changing an organization's memberships;
 *   4. ORGANIZATION_CREATE_LOCK (1947182642), last, only when creating an
 *      organization that must be unique (single mode, the bootstrap one).
 * No path takes a lock from an earlier step after a later one.
 *
 * Row locks, parents before children:
 *   5. organization rows, then workspace rows (in id order), then
 *      membership rows and the person's password credential;
 *   6. API key rows (workspace_api_tokens), before
 *   7. session rows (token_sessions), then what hangs off a session or a
 *      person (device credentials, device authorizations, MCP grants).
 * A path may skip steps but never goes back to an earlier one, with the
 * exceptions named below. Rows are not ordered against every advisory lock:
 * a path takes a row lock and then an advisory lock only where no holder of
 * that advisory lock waits on that row. The users row is the case that
 * matters: holders of the user lock (2) alone, without the identity lock,
 * update or reference it (the Cloud bridge sign-in updates last_*), so a
 * path that takes the user lock never row-locks an existing person's users
 * row first. The multi-mode sign-in (selectOrganization) and
 * ControlPlaneStore.createOrganization lock an existing person's user (2)
 * before upsertUser's row lock, and a new person's once the inserted row
 * exists (no other transaction can see that row yet). Membership writers
 * that never take the user lock (putMembership, the single-mode sign-in,
 * bootstrap) upsert the row under 1 and 3 (or 4) only. Foreign-key
 * checks and ON DELETE CASCADE take parent and child row locks implicitly,
 * so a transaction that will insert or update a child of an organization,
 * workspace or membership protects those parents first: the organization
 * advisory lock (which removal and membership writers take before any of
 * that organization's rows) and a share lock on the workspace rows (which
 * workspace deletion locks FOR UPDATE). The identity-path writers and where
 * they sit in this order:
 *   - membership addition (sign-in joins, invites, putMembership, the 0112
 *     trigger): 1, 2 (the multi-mode sign-in, selectOrganization, only),
 *     3, 5 (then the trigger's 5-7 on the same person);
 *   - membership removal: 2, 3, 5, then the cascade to 7; the enrollment
 *     keys its hook revokes (6, then 7) come after that cascade, a
 *     suspected pre-existing inversion tracked in relay-control#441;
 *   - password change (PasswordStore.changeOwnPassword, then
 *     revokeForCredentialChange): 1, then 5 (the credential row FOR UPDATE
 *     and the person's password-token rows), then 2, 6 (enrollment keys), 7;
 *   - password reset, emailed or from a reset link (PasswordStore
 *     .completeReset, then revokeAllForUser and
 *     voidPendingAuthorizationsForUser): 1, then 5 (the reset token, the
 *     credential and the password-token rows), then 2, 7 (sessions, MCP
 *     grants, Desktop relay identities, device authorizations, MCP codes); no
 *     keys (relay-control#439);
 *     both take the user lock (2) after those step-5 rows. That is safe
 *     because they hold the identity lock (1) throughout, and no path that
 *     holds the user lock waits on a credential, reset-token or other
 *     password-token row (removal and revokeAllForUser touch none of them);
 *   - reset-link creation: 1, 3, 5 (membership shares), then the token row;
 *   - device approval: 1, 2, 3, 5 (workspace share, membership share), 7
 *     (approving session FOR SHARE), then the device authorization;
 *   - proof-bound device collection: 1, 2, 3, 5 (workspace share), then
 *     the approving OAuth grant (when present) and device authorization.
 *     It rechecks the preflight owner/workspace after locking the device;
 *     its membership read is protected by the organization lock;
 *   - workspace switch: 1, 3 (source and target organizations), 5 (source
 *     and target workspaces share, target membership share), 7 (source
 *     session FOR UPDATE), then the new session and the users row (the
 *     identity lock already serializes every other writer of that row);
 *   - Desktop issuance from a session: 1, 3 (source and target
 *     organizations), 5 (source and target workspaces share), 7 (source
 *     session FOR UPDATE), then the new session. Its membership check
 *     (issueTokens) is a plain read; the organization locks keep a removal
 *     out until it commits;
 *   - ApiTokenStore.revokeIn: 6, 7.
 */
export const ORGANIZATION_CREATE_LOCK = 1947182642;

export async function lockIdentity(tx: SqlExecutor, normalizedEmail: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(hashtext('email:' || $1::text))", [normalizedEmail]);
}

export async function lockUser(tx: SqlExecutor, userId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(hashtext('user:' || $1::text))", [userId]);
}

export async function lockOrganization(tx: SqlExecutor, organizationId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(hashtext('org:' || $1::text))", [organizationId]);
}

export async function lockOrganizationCreate(tx: SqlExecutor): Promise<void> {
  await tx.query(`SELECT pg_advisory_xact_lock(${ORGANIZATION_CREATE_LOCK})`);
}
