import { IOS_NATIVE_CLIENT, IOS_NATIVE_CLIENT_NAME, IOS_NATIVE_DEVICE_CLIENT_NAME, IOS_NATIVE_INBOX_SCOPE, IOS_NATIVE_RECEIPT_SQL, IOS_REVOCATION_TOKEN_PREFIX, iosInboxOnlySession, matchesIosDeviceVerifier, validIosDeviceChallenge } from "./auth/ios-native-proof.js";
import { randomBytes, randomUUID } from "node:crypto";
import { iso, recordAudit, type AuditActor } from "./admin/audit.js";
import { ProvisionError, type RelaycastProvisioner } from "./identity/bootstrap.js";
import { removeCompletedWorkspaceCapyInTx, retireCapyBindingsInTx } from "./capy/lifecycle.js";
import { capturePolicyFromRow, type CapturePolicy } from "./capture-policy.js";
import { consentAttemptKey, DESKTOP_CHALLENGE_PATTERN, type ConsentAttempt } from "./auth/desktop-login.js";
import { desktopDeviceProofMatches, type DesktopDeviceProof } from "./auth/desktop-device-proof.js";
import { sanitizeDesktopHostName } from "./auth/device-approval.js";
import type { Database, SqlExecutor } from "./database.js";
import { runtimeSchemaPresent } from "./runtime-schema.js";
import { revokeMcpOAuthGrantRows } from "./mcp/oauth/store.js";
import { retireChatCallbacks } from "./mcp/chatgpt-events/retire.js";
import {
  approveDeviceForWebSession,
  contestPendingForWebSession,
  lockLiveOauthGrant,
  shortHash,
  type WebSessionApprovalResult,
} from "./auth/web-session-approval.js";
import { closeOpenTeamAssignmentInTx } from "./teams/store.js";
import { removeFromOrganizationDirectoriesInTx } from "./group-directory/store.js";
import { lockRelaycastWorkspace } from "./relaycast-workspace-lock.js";
import { insertWorkspace, type NewWorkspaceOptions } from "./workspace-create.js";
import { retireWorkspaceIdentitiesInTx } from "./replicas/service.js";
import { DASHBOARD_DEVICE_CLIENT, isDeviceReservedClientName } from "./reserved-client-names.js";
import {
  lockIdentity,
  lockOrganization,
  lockOrganizationCreate,
  lockUser,
  type TenancyMode,
} from "./tenancy.js";
import {
  ciphertextKeyReference,
  decryptSecret,
  encryptSecret,
  generateUserCode,
  hashSecret,
  normalizeUserCode,
  opaqueToken,
  secureEqual,
  type EncryptionKeyring,
} from "./crypto.js";

const ACCESS_TOKEN_TTL_MS = 24 * 60 * 60 * 1_000;
export const REFRESH_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1_000;
const DEVICE_CODE_TTL_MS = 10 * 60 * 1_000;
/**
 * Dashboard browser sessions (/login device page, OIDC / email sign-in) start
 * from these; they never carry `rth:acquire`.
 */
const BROWSER_SESSION_SCOPES = ["cli:auth", "rth:read", "rth:sync"];
/**
 * Sessions issued to a device client (the Desktop and CLI device flow, and the
 * Desktop browser handoff and its exchange). `rth:acquire` lets the Desktop
 * acquire sessions through RelayHistory.
 */
const DEVICE_SCOPES = [...BROWSER_SESSION_SCOPES, "rth:acquire"];
/**
 * DG-001: capabilities are issue-time scopes on the token session row, never
 * the transport. ACCOUNT_SCOPE marks a browser sign-in session (cookie under
 * /cloud): it may list the person's workspaces, switch the session, and mint
 * workspace-bound tokens through the desktop picker and device approval.
 * DESKTOP_WORKSPACES_SCOPE marks a Desktop session: it may list workspaces
 * and mint a new bound pair (POST /api/v1/auth/desktop/workspaces). Device,
 * CLI, MCP and service tokens never carry either.
 */
export const ACCOUNT_SCOPE = "account";
export const DESKTOP_WORKSPACES_SCOPE = "desktop:workspaces";
export { DASHBOARD_DEVICE_CLIENT };
/** Browser sign-in sessions: no rth:acquire, plus "account". */
const ACCOUNT_SCOPES = [...BROWSER_SESSION_SCOPES, ACCOUNT_SCOPE];

/**
 * A token_sessions row (unaliased) that a browser sign-in issued, for
 * browser sign-out ($3 = ACCOUNT_SCOPES). There is no kind column, so this
 * needs both a first-party browser label and no device marker:
 * - label: "relay-dashboard" (GET /login, a reserved device client name) or
 *   "Browser sign-in (...)" (OIDC, Microsoft, password, email link, Cloud
 *   bridge); a workspace switch keeps the label;
 * - scopes within the browser set (cli:auth rth:read rth:sync, plus account
 *   once issued after DG-001), so a pre-account browser session still counts
 *   but no CLI or Desktop token (rth:acquire, desktop:workspaces), MCP or iOS
 *   credential does;
 * - no Desktop handoff, enrollment key or Desktop client telemetry.
 */
const BROWSER_SESSION_SQL = `(label = '${DASHBOARD_DEVICE_CLIENT}' OR label LIKE 'Browser sign-in (%')
            AND scopes <@ $3::text[]
            AND desktop_exchange_challenge IS NULL
            AND provisioned_by_token_id IS NULL
            AND client_version IS NULL AND client_platform IS NULL`;
/** Desktop sessions: device scopes (with rth:acquire) plus "desktop:workspaces". */
const DESKTOP_SCOPES = [...DEVICE_SCOPES, DESKTOP_WORKSPACES_SCOPE];
/**
 * Consented, S256-verified ios_native device grants: the ordinary device
 * scopes (workspace, messaging, sessions, work groups, tasks, push), plus the
 * Owner Inbox marker the native Inbox adapter requires alongside its exact
 * live proof (src/delegation/routes.ts iosNativeVerified).
 */
const IOS_NATIVE_SCOPES = [...DEVICE_SCOPES, IOS_NATIVE_INBOX_SCOPE];
/**
 * Control's own short-lived token for relaygate's POST /v1/check on a gate-only
 * launch: no scopes at all (relaygate's check needs none, so the token is
 * useless for /v1/register, uploads or reads even while a cached introspection
 * outlives the revoke).
 */
const LAUNCH_CHECK_SCOPES: string[] = [];
const LAUNCH_CHECK_TTL_MS = 60 * 1_000;
/** desktop-auth lane, browser flow: hosted Cloud's 15-minute loopback handoff. */
const DESKTOP_HANDOFF_TTL_MS = 15 * 60 * 1_000;
/** Longer than Relaycast's 300 s cold-create bound, with room to persist. */
const RELAYCAST_BINDING_CLAIM_TTL_SQL = "interval '6 minutes'";

class RelaycastBindingMoved extends Error {}
export class NamedChatBindingInUse extends Error {}
/** The Desktop consent screen's single-use token lives as long as the screen. */
const DESKTOP_CONSENT_TOKEN_TTL_MS = 10 * 60 * 1_000;
const DESKTOP_SESSION_LABEL = "Agent Relay Desktop";
/**
 * A guest is not told which workspaces an organization has: they are listed
 * only its first one, which a sign-in binds their session to.
 */
const GUEST_WORKSPACE = `(m.role <> 'guest' OR w.id = (
          SELECT first.id FROM workspaces first WHERE first.organization_id = m.organization_id
           ORDER BY first.created_at, first.id LIMIT 1))`;

export type Principal = {
  sessionId: string;
  tokenFamilyId: string;
  userId: string;
  email: string;
  name: string;
  organizationId: string;
  organizationName: string;
  workspaceId: string;
  workspaceName: string;
  role: "owner" | "admin" | "member" | "guest";
  scopes: string[];
  /**
   * A Desktop browser handoff whose PKCE verifier exchange has not happened
   * yet (POST /api/v1/auth/desktop/session). Such a token must not reach the
   * capability routes: whoever intercepted the redirect lacks the verifier.
   */
  pendingHandoff?: boolean;
  /**
   * Any Desktop browser handoff row, exchanged or not. Redeeming the handoff
   * issues a separate PKCE-proven pair; the original redirect token never
   * gains capability-route authority from that exchange.
   */
  handoff?: boolean;
  /**
   * The desktop-enrollment key this session was exchanged from (whoami's
   * `provisioning`); absent for every other session.
   */
  provisionedByTokenId?: string;
  /** Origin of this native session and its derived credentials. */
  nonPersonalSignIn?: boolean;
  /** OAuth only: the grant was consented from the person's own sign-in. */
  personalSignIn?: boolean;
  /**
   * The Desktop host name on the session row: set for an Agent Relay Desktop
   * sign-in with host consent (PKCE handoff and its redeemed pair) and for a
   * desktop-enrollment key exchange; absent for device-code and browser
   * sessions. A pending or original handoff also carries it, so callers that
   * want a redeemed Desktop session check `handoff` too.
   */
  desktopHostName?: string;
};

export type IssuedTokens = {
  sessionId: string;
  accessToken: string;
  accessTokenExpiresAt: string;
  refreshToken: string;
  refreshTokenExpiresAt: string;
  scopes: string[];
};

type SessionBinding = {
  id: string;
  user_id: string;
  organization_id: string;
  workspace_id: string;
};

type IosDeviceSession = {
  id: string;
  client_kind: typeof IOS_NATIVE_CLIENT;
  client_name: string;
  created_at: string;
  last_refreshed_at: string | null;
  is_current: boolean;
};

type IosSessionManagement =
  | { kind: "listed"; sessions: IosDeviceSession[] }
  | { kind: "revoked"; sessionId: string }
  | { kind: "unauthorized" | "forbidden" | "not_found" };

export type EncryptionRotationStatus = {
  activeKeyId: string;
  previousKeyId: string | null;
  rotationInProgress: boolean;
  totalCredentials: number;
  activeKeyCredentials: number;
  previousKeyCredentials: number;
  legacyCredentials: number;
  unknownKeyCredentials: number;
  malformedCredentials: number;
  unreadableCredentials: number;
  retirementSafe: boolean | null;
};

export class MembershipConflictError extends Error {}
export class OrganizationConflictError extends Error {}
export class OrganizationBoundaryError extends Error {}
/**
 * The session a derived session is issued from ended before issuance
 * committed (for example, joining another organization ended a confined
 * password and every session; migration 0112).
 */
export class SourceSessionEnded extends Error {}
/** An imported workspace is unbound and this installation cannot provision it yet. */
export class RelaycastBindingUnavailableError extends Error {
  readonly status = 503;
  readonly code = "relaycast_not_ready";
  readonly retryAfterSeconds = 5;

  constructor(message = "Agent Relay could not provision this workspace yet. Try again shortly.") {
    super(message);
    this.name = "RelaycastBindingUnavailableError";
  }
}
/** A device authorization asked for the reserved dashboard client name. */
export class ReservedClientNameError extends Error {}
/**
 * Multi mode: an organization admin tried to add a person who already has an
 * account (in another organization) directly; they must accept an invitation.
 */
export class InvitationRequiredError extends Error {}
/** A refused fleet node claim or release, with hosted Cloud's status. */
export class NodeClaimError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

/**
 * A Relaycast node id as claimed through POST /api/v1/fleet/nodes/claim and
 * as a machine id presented to token introspection. Shared by app.ts and
 * auth/introspect.ts.
 */
export const NODE_ID_PATTERN = /^[A-Za-z0-9._:-]{1,200}$/;

export type IntrospectedToken = {
  userId: string;
  email: string;
  organizationId: string;
  workspaceId: string;
  /** Hosted Cloud's stable rw_<8hex> identity, when this workspace was imported. */
  cloudRelayWorkspaceId: string | null;
  /** Imported customer-hosted History audience for this workspace, if any. */
  relayhistoryOrigin: string | null;
  role: Principal["role"];
  scopes: string[];
  /** SHA-256 of the access token as stored; never returned to callers. */
  accessTokenHash: string;
  revoked: boolean;
  expired: boolean;
  issuedAt: Date;
  expiresAt: Date;
  /**
   * The organization's capture policy (docs/capture-policy.md) read in the
   * same query, so the sessions pipeline can enforce it without its own copy.
   * Stored form: introspection projects it per caller (capturePolicyForCaller).
   */
  capturePolicy: CapturePolicy;
  /**
   * The workspace policy revision (docs/workspace-policy.md) read in the same
   * query; 1 when the organization never wrote a policy. Optional so callers
   * that build tokens by hand need not set it.
   */
  workspacePolicyRevision?: number;
  /**
   * Whether the session is managed (docs/workspace-policy.md): it was
   * provisioned by a desktop-enrollment key carrying admin policy consent
   * (migration 0074), read in the same query. Optional like the revision.
   */
  managed?: boolean;
};

type TokenContextRow = {
  session_id: string;
  token_family_id: string;
  user_id: string;
  email: string;
  user_name: string;
  organization_id: string;
  organization_name: string;
  workspace_id: string;
  workspace_name: string;
  role: Principal["role"];
  scopes: string[];
  pending_handoff: boolean;
  handoff: boolean;
  provisioned_by_token_id: string | null;
  non_personal_sign_in: boolean;
  desktop_host_name: string | null;
};

/**
 * Ends the per-device messaging credentials bound to sign-in sessions that
 * were just revoked. Call it in the transaction that revokes the sessions;
 * the messaging sweep sends the upstream revoke later.
 */
export async function revokeSessionDeviceCredentials(executor: SqlExecutor, sessionIds: string[]): Promise<void> {
  if (sessionIds.length === 0) return;
  await executor.query(
    `UPDATE person_device_credentials
        SET revoked_at = now(), upstream_revoked_at = NULL, updated_at = now()
      WHERE session_id = ANY($1::uuid[]) AND revoked_at IS NULL`,
    [sessionIds],
  );
}

function cleanName(value: string, field: string): string {
  const cleaned = value.replace(/[\p{C}]/gu, " ").trim().slice(0, 120);
  if (!cleaned) throw new Error(`${field} is required`);
  return cleaned;
}

function normalizeEmail(value: string): string {
  const email = value.trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 320) {
    throw new Error("email is invalid");
  }
  return email;
}

export class ControlPlaneStore {
  constructor(
    readonly database: Database,
    private readonly encryptionKeyring: EncryptionKeyring,
    private readonly devicePollIntervalSeconds = 5,
    options: {
      tenancy?: TenancyMode;
      relaycastProvisioner?: RelaycastProvisioner | null;
      originNow?: () => number;
      /** How a workspace this store creates starts (src/workspace-create.ts). */
      newWorkspace?: NewWorkspaceOptions;
    } = {},
  ) {
    this.tenancy = options.tenancy ?? "single";
    this.relaycastProvisioner = options.relaycastProvisioner ?? null;
    this.newWorkspace = options.newWorkspace ?? {};
    this.originNow = options.originNow ?? Date.now;
  }

  /** SELFHOST_TENANCY: the request-time gate that replaced the schema singleton (0014). */
  readonly tenancy: TenancyMode;
  private readonly relaycastProvisioner: RelaycastProvisioner | null;
  private readonly newWorkspace: NewWorkspaceOptions;
  private readonly originNow: () => number;
  private sharePersonalOriginRequired = false;
  private originColumnsPresent = false;
  private originCheckedAt = 0;
  private originProbe: Promise<boolean> | null = null;
  /** Selection requires schema proof for Share creation and readiness. */
  enableSharePersonalOrigin(): void { this.sharePersonalOriginRequired = true; }
  /** Positive schema detection is sticky; a negative result is retried after 30 seconds. */
  async sharePersonalOriginAvailable(executor: Pick<SqlExecutor, "query"> = this.database): Promise<boolean> {
    if (this.originColumnsPresent) return true;
    if (this.originCheckedAt && this.originNow() - this.originCheckedAt < 30_000) return false;
    // A transaction asks on its own connection. Waiting there for another
    // caller's query can deadlock the pool: that query may need a connection
    // which only the waiting transactions can give back.
    if (executor !== this.database) return this.probeOriginColumns(executor);
    this.originProbe ??= this.probeOriginColumns(executor).finally(() => { this.originProbe = null; });
    return this.originProbe;
  }
  private async probeOriginColumns(executor: Pick<SqlExecutor, "query">): Promise<boolean> {
    const found = await executor.query<{ present: boolean }>(`SELECT count(*) = 4 AS present
      FROM information_schema.columns WHERE table_schema = 'public' AND (
        (table_name = 'token_sessions' AND column_name = 'non_personal_sign_in') OR
        (table_name = 'device_authorizations' AND column_name = 'approved_by_personal_sign_in') OR
        (table_name = 'mcp_oauth_authorization_codes' AND column_name = 'personal_sign_in') OR
        (table_name = 'mcp_oauth_sessions' AND column_name = 'personal_sign_in'))`);
    if (found.rows[0]?.present === true) this.originColumnsPresent = true;
    this.originCheckedAt = this.originNow();
    return this.originColumnsPresent;
  }

  private sharePreviewColumn = false;
  /** Every share query names this column (migration 0129), so Share is not ready without it. */
  private async sharePreviewColumnPresent(): Promise<boolean> {
    if (this.sharePreviewColumn) return true;
    const found = await this.database.query(`SELECT 1 FROM information_schema.columns
      WHERE table_schema='public' AND table_name='session_shares' AND column_name='preview'`);
    this.sharePreviewColumn = found.rows.length === 1;
    return this.sharePreviewColumn;
  }

  async ready(): Promise<boolean> {
    return (await this.readiness()).ready;
  }

  /**
   * Required runtime schema present and the database answers. Single mode also
   * fails with tenancy_mismatch when more than one organization exists (an
   * installation switched back from multi); nothing is ever deleted.
   */
  async readiness(): Promise<{ ready: true } | { ready: false; reason: "schema" | "tenancy_mismatch"; message: string }> {
    try {
      const result = await this.database.query<{ present: boolean; organizations: number }>(
        `SELECT
           to_regclass('public.control_schema_migrations') IS NOT NULL
           AND to_regclass('public.token_sessions') IS NOT NULL
           AND to_regclass('public.workspaces') IS NOT NULL
           AND to_regclass('public.organization_domains') IS NOT NULL
           AND (${runtimeSchemaPresent})
           -- Runtime roles deliberately cannot read the migration ledger.
           -- Check the minimum multi-tenant schema through visible columns.
           AND (
             SELECT count(*) = 5 FROM information_schema.columns
              WHERE table_schema = 'public'
                AND (
                  (table_name = 'users'
                   AND column_name IN ('last_organization_id', 'last_workspace_id'))
                  OR (table_name = 'installation_bootstrap'
                      AND column_name IN ('personal_org_signup_enabled', 'self_serve_organizations_enabled'))
                  OR (table_name = 'telemetry_outbox' AND column_name = 'organization_id')
                )
           ) AS present,
           (SELECT count(*)::int FROM organizations) AS organizations`,
      );
      const row = result.rows[0];
      if (row?.present !== true) {
        return { ready: false, reason: "schema", message: "Database migrations are not applied" };
      }
      if (this.sharePersonalOriginRequired && !await this.sharePersonalOriginAvailable()) {
        return { ready: false, reason: "schema", message: "Share sign-in migration is not applied" };
      }
      if (this.sharePersonalOriginRequired && !await this.sharePreviewColumnPresent()) {
        return { ready: false, reason: "schema", message: "Share preview migration is not applied" };
      }
      if (this.tenancy === "single" && row.organizations > 1) {
        return {
          ready: false,
          reason: "tenancy_mismatch",
          message: `SELFHOST_TENANCY=single but ${row.organizations} organisations exist`,
        };
      }
      return { ready: true };
    } catch {
      return { ready: false, reason: "schema", message: "Database is unreachable or not migrated" };
    }
  }

  /** Whether the organization exists (the 404 boundary for org-scoped routes). */
  async organizationExists(organizationId: string): Promise<boolean> {
    const result = await this.database.query<{ id: string }>(
      "SELECT id FROM organizations WHERE id = $1",
      [organizationId],
    );
    return result.rows.length === 1;
  }

  async createOrganization(input: {
    name: string;
    ownerEmail: string;
    ownerName: string;
  }): Promise<{ id: string; name: string; owner: { id: string; email: string; name: string } }> {
    const id = randomUUID();
    const name = cleanName(input.name, "name");
    const ownerEmail = normalizeEmail(input.ownerEmail);
    return this.database.transaction(async (tx) => {
      // Lock order (src/tenancy.ts): the owner's email lock, then an
      // existing owner's user lock before upsertUser row-locks the users row
      // (paths that hold only the user lock may wait on that row), the
      // organization-creation lock last.
      await lockIdentity(tx, ownerEmail);
      const known = await tx.query<{ id: string }>("SELECT id FROM users WHERE email = $1", [ownerEmail]);
      if (known.rows[0]) await lockUser(tx, known.rows[0].id);
      const owner = await this.upsertUser(tx, ownerEmail, input.ownerName);
      await lockUser(tx, owner.id);
      if (this.tenancy === "single") {
        // Single mode: the advisory lock serialises creators, so the count
        // check is the singleton (0014 dropped the schema constraint).
        await lockOrganizationCreate(tx);
        const existing = await tx.query<{ id: string }>(
          "SELECT id FROM organizations LIMIT 1",
        );
        if (existing.rows.length > 0) {
          throw new OrganizationConflictError(
            "This self-hosted installation already has its organization",
          );
        }
      }
      await tx.query(
        "INSERT INTO organizations (id, name) VALUES ($1, $2)",
        [id, name],
      );
      await tx.query(
        `INSERT INTO organization_memberships
          (organization_id, user_id, role) VALUES ($1, $2, 'owner')`,
        [id, owner.id],
      );
      return { id, name, owner };
    });
  }

  async listOrganizations(userId?: string): Promise<Array<Record<string, unknown>>> {
    const result = await this.database.query<{
      id: string;
      name: string;
      role: Principal["role"] | null;
    }>(
      `SELECT o.id, o.name, m.role
         FROM organizations o
         LEFT JOIN organization_memberships m
           ON m.organization_id = o.id AND m.user_id = $1
        WHERE $1::uuid IS NULL OR m.user_id IS NOT NULL
        ORDER BY o.created_at, o.id`,
      [userId ?? null],
    );
    return result.rows.map((row) => ({
      id: row.id,
      name: row.name,
      ...(row.role ? { role: row.role } : {}),
    }));
  }

  async createWorkspace(input: {
    organizationId: string;
    name: string;
    relaycastWorkspaceId?: string;
    relaycastApiKey: string;
  }): Promise<{ id: string; organizationId: string; name: string; relaycastWorkspaceId: string }> {
    const id = randomUUID();
    const name = cleanName(input.name, "name");
    const relaycastWorkspaceId = input.relaycastWorkspaceId?.trim() || id;
    const apiKey = input.relaycastApiKey.trim();
    if (!apiKey) throw new Error("relaycastApiKey is required");
    await this.database.transaction(async (tx) => {
      await this.requireOrganization(tx, input.organizationId);
      // Rekey rotates every Control workspace bound to one Relaycast
      // workspace as a group. Join the same advisory-lock domain before
      // inserting a new binding, then require the caller's key to match the
      // group after the lock: a create that began with the legacy key while a
      // rotation was in flight waits and fails instead of stranding that row.
      await lockRelaycastWorkspace(tx, relaycastWorkspaceId);
      const existing = await tx.query<{ ciphertext: string }>(
        `SELECT relaycast_api_key_ciphertext AS ciphertext
           FROM workspaces
          WHERE relaycast_workspace_id = $1
          ORDER BY id
          FOR UPDATE`,
        [relaycastWorkspaceId],
      );
      for (const row of existing.rows) {
        const current = decryptSecret(row.ciphertext, this.encryptionKeyring);
        if (!secureEqual(current, apiKey)) {
          throw new Error("relaycastApiKey does not match the existing Relaycast workspace binding");
        }
      }
      await insertWorkspace(tx, {
        id,
        organizationId: input.organizationId,
        name,
        relaycastWorkspaceId,
        relaycastApiKeyCiphertext: encryptSecret(apiKey, this.encryptionKeyring.active),
      }, this.newWorkspace);
    });
    return { id, organizationId: input.organizationId, name, relaycastWorkspaceId };
  }

  /**
   * Replaces a workspace's Relaycast key (and optionally its Relaycast
   * workspace id or name), e.g. after the Relaycast it points at was reset
   * and a new key was minted there. The old ciphertext is overwritten.
   */
  async updateWorkspace(input: {
    organizationId: string;
    workspaceId: string;
    name?: string;
    relaycastWorkspaceId?: string;
    relaycastApiKey?: string;
  }): Promise<{ id: string; organizationId: string; name: string; relaycastWorkspaceId: string } | null> {
    const name = input.name === undefined ? null : cleanName(input.name, "name");
    const relaycastWorkspaceId = input.relaycastWorkspaceId?.trim() || null;
    const apiKey = input.relaycastApiKey?.trim() || null;
    if (input.relaycastApiKey !== undefined && !apiKey) throw new Error("relaycastApiKey is required");
    if (name === null && relaycastWorkspaceId === null && apiKey === null) throw new Error("nothing to update");
    const owned = await this.database.query<{
      relaycast_workspace_id: string | null;
      relaycast_api_key_ciphertext: string | null;
    }>(
      `SELECT relaycast_workspace_id, relaycast_api_key_ciphertext
         FROM workspaces WHERE id = $1 AND organization_id = $2`,
      [input.workspaceId, input.organizationId],
    );
    const current = owned.rows[0];
    if (!current) return null;
    const unbound = current.relaycast_workspace_id === null && current.relaycast_api_key_ciphertext === null;
    if ((current.relaycast_workspace_id === null) !== (current.relaycast_api_key_ciphertext === null)) {
      throw new Error(`Workspace ${input.workspaceId} has an incomplete Relaycast binding`);
    }
    if (unbound && ((relaycastWorkspaceId === null) !== (apiKey === null))) {
      throw new Error("relaycastWorkspaceId and relaycastApiKey are both required for an unbound workspace");
    }
    if (unbound && relaycastWorkspaceId !== null && apiKey !== null) {
      const installed = await this.database.transaction(async (tx) => {
        await this.requireOrganization(tx, input.organizationId);
        await lockRelaycastWorkspace(tx, relaycastWorkspaceId);
        const existing = await tx.query<{ ciphertext: string }>(
          `SELECT relaycast_api_key_ciphertext AS ciphertext
             FROM workspaces
            WHERE relaycast_workspace_id = $1 AND id <> $2
            ORDER BY id
            FOR UPDATE`,
          [relaycastWorkspaceId, input.workspaceId],
        );
        for (const row of existing.rows) {
          if (!secureEqual(decryptSecret(row.ciphertext, this.encryptionKeyring), apiKey)) {
            throw new Error("relaycastApiKey does not match the existing Relaycast workspace binding");
          }
        }
        const result = await tx.query<{ id: string; name: string; relaycast_workspace_id: string }>(
          `UPDATE workspaces
              SET name = COALESCE($3, name),
                  relaycast_workspace_id = $4,
                  relaycast_api_key_ciphertext = $5,
                  relaycast_binding_claim_id = NULL,
                  relaycast_binding_claimed_at = NULL,
                  relaycast_binding_claim_name = NULL,
                  relaycast_binding_idempotency_key_ciphertext = NULL,
                  updated_at = now()
            WHERE id = $1 AND organization_id = $2
              AND relaycast_workspace_id IS NULL
              AND relaycast_api_key_ciphertext IS NULL
            RETURNING id, name, relaycast_workspace_id`,
          [input.workspaceId, input.organizationId, name, relaycastWorkspaceId,
            encryptSecret(apiKey, this.encryptionKeyring.active)],
        );
        return result.rows[0] ?? null;
      });
      if (installed) return {
        id: installed.id,
        organizationId: input.organizationId,
        name: installed.name,
        relaycastWorkspaceId: installed.relaycast_workspace_id,
      };
      // A concurrent lazy bind won. Re-enter the ordinary bound update path.
    } else if (unbound) {
      await this.ensureRelaycastBinding(input.workspaceId);
    }
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await this.database.transaction(async (tx) => {
          await this.requireOrganization(tx, input.organizationId);
          // Read before locking so we can take both advisory locks in sorted
          // order, matching other binding writers. Re-read under the locks;
          // if another update moved the row meanwhile, retry from scratch.
          const beforeResult = await tx.query<{ relaycast_workspace_id: string; ciphertext: string }>(
            `SELECT relaycast_workspace_id, relaycast_api_key_ciphertext AS ciphertext
               FROM workspaces
              WHERE id = $1 AND organization_id = $2`,
            [input.workspaceId, input.organizationId],
          );
          const before = beforeResult.rows[0];
          if (!before) return null;
          const targetRelaycastWorkspaceId = relaycastWorkspaceId ?? before.relaycast_workspace_id;
          for (const id of [...new Set([before.relaycast_workspace_id, targetRelaycastWorkspaceId])].sort()) {
            await lockRelaycastWorkspace(tx, id);
          }
          const lockedResult = await tx.query<{ relaycast_workspace_id: string; ciphertext: string }>(
            `SELECT relaycast_workspace_id, relaycast_api_key_ciphertext AS ciphertext
               FROM workspaces
              WHERE id = $1 AND organization_id = $2
              FOR UPDATE`,
            [input.workspaceId, input.organizationId],
          );
          const locked = lockedResult.rows[0];
          if (!locked) return null;
          if (locked.relaycast_workspace_id !== before.relaycast_workspace_id) throw new RelaycastBindingMoved();

          if (targetRelaycastWorkspaceId !== locked.relaycast_workspace_id) {
            const held = await tx.query(`SELECT 1 FROM hosted_relay_participants
              WHERE workspace_id = $1 AND chat_grant_id IS NOT NULL LIMIT 1`, [input.workspaceId]);
            if (held.rows.length) throw new NamedChatBindingInUse("Release this workspace's named chat identities before changing its Relaycast binding.");
          }
          const effectiveKey = apiKey ?? decryptSecret(locked.ciphertext, this.encryptionKeyring);
          // A same-binding key replacement that waited behind rekey must not
          // put its stale input back after rotation. A deliberate reset made
          // without a concurrent ciphertext change remains supported.
          if (apiKey !== null && targetRelaycastWorkspaceId === locked.relaycast_workspace_id
            && locked.ciphertext !== before.ciphertext
            && !secureEqual(effectiveKey, decryptSecret(locked.ciphertext, this.encryptionKeyring))) {
            throw new Error("relaycastApiKey does not match the current Relaycast workspace binding");
          }
          const existing = await tx.query<{ ciphertext: string }>(
            `SELECT relaycast_api_key_ciphertext AS ciphertext
               FROM workspaces
              WHERE relaycast_workspace_id = $1 AND id <> $2
              ORDER BY id
              FOR UPDATE`,
            [targetRelaycastWorkspaceId, input.workspaceId],
          );
          for (const row of existing.rows) {
            if (!secureEqual(decryptSecret(row.ciphertext, this.encryptionKeyring), effectiveKey)) {
              throw new Error("relaycastApiKey does not match the existing Relaycast workspace binding");
            }
          }

          const result = await tx.query<{ id: string; name: string; relaycast_workspace_id: string }>(
            `UPDATE workspaces
                SET name = COALESCE($3, name),
                    relaycast_workspace_id = COALESCE($4, relaycast_workspace_id),
                    relaycast_api_key_ciphertext = COALESCE($5, relaycast_api_key_ciphertext),
                    updated_at = now()
              WHERE id = $1 AND organization_id = $2
              RETURNING id, name, relaycast_workspace_id`,
            [
              input.workspaceId,
              input.organizationId,
              name,
              relaycastWorkspaceId,
              apiKey === null ? null : encryptSecret(apiKey, this.encryptionKeyring.active),
            ],
          );
          const row = result.rows[0];
          if (!row) return null;
          return {
            id: row.id,
            organizationId: input.organizationId,
            name: row.name,
            relaycastWorkspaceId: row.relaycast_workspace_id,
          };
        });
      } catch (error) {
        if (error instanceof RelaycastBindingMoved && attempt < 2) continue;
        throw error;
      }
    }
  }

  /**
   * Deletes a workspace of this organization. Foreign keys cascade its
   * sessions, tokens, credentials, flows and workspace-scoped audit events;
   * the deletion itself is recorded at organization level so it outlives them.
   * Factory connections/bindings and live MCP OAuth grants or pending cleanup
   * restrict deletion until teardown finishes. Replicas environment-identity
   * bindings are tombstoned and retired by the deletion; Replicas launch and
   * bind records still restrict it. The organization's rows are locked so two concurrent deletes cannot
   * both pass the last-workspace check. The Relaycast workspace is not touched. With queueFlowsDelete, the
   * relayfile-control delete is queued in the same transaction (src/flows-workspace-delete.ts).
   */
  async deleteWorkspace(input: {
    organizationId: string;
    workspaceId: string;
    allowLast: boolean;
    actor: AuditActor;
    /** Queue the same delete for relayfile-control (config.flowsWorkspaceDelete). */
    queueFlowsDelete?: boolean;
  }): Promise<"deleted" | "not_found" | "last_workspace" | "in_use"> {
    try {
      return await this.database.transaction(async (tx) => {
        const rows = await tx.query<{ id: string; name: string }>(
          "SELECT id, name FROM workspaces WHERE organization_id = $1 ORDER BY id FOR UPDATE",
          [input.organizationId],
        );
        const target = rows.rows.find((row) => row.id === input.workspaceId);
        if (!target) return "not_found";
        if (rows.rows.length === 1 && !input.allowLast) return "last_workspace";
        // Keep the workspace key/location until connector cleanup commits.
        // The workspace row lock also fences a new grant's FK insertion;
        // revocation alone must not let CASCADE discard pending remote work.
        const oauth = await tx.query(`SELECT 1 FROM mcp_oauth_grants
          WHERE organization_id=$1 AND workspace_id=$2 AND revoked_at IS NULL
          UNION ALL SELECT 1 FROM mcp_oauth_revocations
          WHERE organization_id=$1 AND workspace_id=$2 AND completed_at IS NULL
          UNION ALL SELECT 1 FROM hosted_relay_participants
          WHERE workspace_id=$2 AND chat_grant_id IS NOT NULL
          LIMIT 1`, [input.organizationId,input.workspaceId]);
        if (oauth.rows.length) return "in_use";
        // Keep the install and its credentials until any plugin comment has
        // been retracted. Lock the install to fence a concurrent reservation.
        await tx.query("SELECT workspace_id FROM linear_plugin_installs WHERE workspace_id=$1 FOR UPDATE", [input.workspaceId]);
        const linear = await tx.query(`SELECT 1 FROM linear_plugin_comment_bindings
          WHERE workspace_id=$1 AND custody_token IS NOT NULL AND NOT erased LIMIT 1`, [input.workspaceId]);
        if (linear.rows.length) return "in_use";
        if (!await removeCompletedWorkspaceCapyInTx(tx,input.organizationId,input.workspaceId)) return "in_use";
        // Environment identities are tombstoned (they stay refused after the
        // workspace is gone) and retired; launch/bind rows still restrict.
        await retireWorkspaceIdentitiesInTx(tx, input.workspaceId);
        await tx.query("DELETE FROM workspaces WHERE id = $1 AND organization_id = $2", [
          input.workspaceId,
          input.organizationId,
        ]);
        if (input.queueFlowsDelete) {
          // Same transaction: the workspace is never gone here while its Flows data is unowed there.
          await tx.query(`INSERT INTO flows_workspace_deletions (workspace_id, organization_id) VALUES ($1, $2)
            ON CONFLICT (workspace_id) DO NOTHING`, [input.workspaceId, input.organizationId]);
        }
        await recordAudit(tx, {
          organizationId: input.organizationId,
          actor: input.actor,
          action: "workspace.deleted",
          target: `${input.workspaceId} (${target.name})`,
        });
        return "deleted";
      });
    } catch (error) {
      if ((error as { code?: string }).code === "23503") return "in_use";
      throw error;
    }
  }

  /**
   * Operator override for connector cleanup that can never finish (for
   * example a Relaycast workspace that no longer exists). Completes every
   * pending MCP OAuth teardown row of the workspace without a remote release,
   * under the workspace row lock that deletion also takes. Live grants are
   * untouched unless `revokeLive` is set: then every live grant of the
   * workspace is revoked first (reason operator_abandoned, through the normal
   * revocation path, so its sessions end and a revocation row is written),
   * and that row is completed in the same transaction. This is the way out
   * when the module is off or unavailable and nobody can disconnect.
   * Returns null for an unknown workspace.
   */
  async abandonMcpOAuthCleanup(input: {
    organizationId: string;
    workspaceId: string;
    actor: AuditActor;
    revokeLive?: boolean;
  }): Promise<{ abandoned: number; revoked: number } | null> {
    for (let attempt = 0; ; attempt += 1) {
      const result = await this.database.transaction(async (tx) => {
        // Revocation needs the tenancy lock order: grant owners (user id
        // order), then the organization, then the workspace row.
        const owners = input.revokeLive ? (await tx.query<{ user_id: string }>(
          `SELECT DISTINCT user_id FROM mcp_oauth_grants
            WHERE organization_id = $1 AND workspace_id = $2 AND revoked_at IS NULL ORDER BY user_id`,
          [input.organizationId, input.workspaceId],
        )).rows.map((row) => row.user_id) : [];
        for (const userId of owners) await lockUser(tx, userId);
        if (input.revokeLive) await lockOrganization(tx, input.organizationId);
        const workspace = await tx.query(
          "SELECT id FROM workspaces WHERE id = $1 AND organization_id = $2 FOR UPDATE",
          [input.workspaceId, input.organizationId],
        );
        if (!workspace.rows.length) return null;
        let revoked = 0;
        if (input.revokeLive) {
          const live = await tx.query<{ id: string; user_id: string }>(
            `SELECT id, user_id FROM mcp_oauth_grants
              WHERE organization_id = $1 AND workspace_id = $2 AND revoked_at IS NULL ORDER BY id`,
            [input.organizationId, input.workspaceId],
          );
          // A grant issued to a new owner after the owner scan: start over
          // so its owner is locked in order too.
          if (live.rows.some((row) => !owners.includes(row.user_id))) return "retry" as const;
          const now = new Date();
          // Unredeemed codes would otherwise mint a fresh grant once the module is on.
          await tx.query(`UPDATE mcp_oauth_authorization_codes SET expires_at = $3
            WHERE organization_id = $1 AND workspace_id = $2 AND expires_at > $3`,
          [input.organizationId, input.workspaceId, now]);
          for (const { id } of live.rows) {
            if (await revokeMcpOAuthGrantRows(tx, id, "operator_abandoned", now)) revoked += 1;
          }
        }
        const abandoned = await tx.query(`UPDATE mcp_oauth_revocations
          SET completed_at = now(), outcome = 'operator_abandoned'
          WHERE organization_id = $1 AND workspace_id = $2 AND completed_at IS NULL RETURNING id`,
        [input.organizationId, input.workspaceId]);
        const abandonedChats = await tx.query<{ id: string; chat_grant_id: string }>(`DELETE FROM hosted_relay_participants p USING mcp_oauth_grants g
          WHERE p.chat_grant_id = g.id AND g.organization_id = $1 AND g.workspace_id = $2 AND g.revoked_at IS NOT NULL
          RETURNING p.id, p.chat_grant_id`, [input.organizationId, input.workspaceId]);
        for (const chat of abandonedChats.rows) await retireChatCallbacks(tx, chat.chat_grant_id, chat.id);
        const abandonedCount = abandoned.rows.length;
        const counts = [`${abandonedCount} pending`];
        if (input.revokeLive) counts.push(`${revoked} live revoked`);
        if (abandonedChats.rows.length) counts.push(`${abandonedChats.rows.length} named actors abandoned`);
        await recordAudit(tx, {
          organizationId: input.organizationId,
          actor: input.actor,
          action: "mcp_oauth.cleanup_abandoned",
          target: `${input.workspaceId} (${counts.join(", ")})`,
        });
        return { abandoned: abandonedCount, revoked };
      });
      if (result !== "retry") return result;
      if (attempt >= 4) throw new Error("MCP OAuth grants kept changing during operator cleanup; retry");
    }
  }

  async listWorkspaces(organizationId: string): Promise<Array<Record<string, unknown>>> {
    const result = await this.database.query<{
      id: string;
      organization_id: string;
      name: string;
      relaycast_workspace_id: string | null;
      runtime_config: unknown;
    }>(
      `SELECT id, organization_id, name, relaycast_workspace_id, runtime_config
         FROM workspaces WHERE organization_id = $1 ORDER BY created_at, id`,
      [organizationId],
    );
    return result.rows.map((row) => ({
      id: row.id,
      organizationId: row.organization_id,
      name: row.name,
      relaycastWorkspaceId: row.relaycast_workspace_id,
      runtime: row.runtime_config,
    }));
  }

  /** `teams` (the teams feature is on): each item also carries its current `teamId` or null. */
  async listMemberships(organizationId: string, options: { teams?: boolean } = {}): Promise<Array<Record<string, unknown>>> {
    const result = await this.database.query<{
      user_id: string;
      email: string;
      name: string;
      role: Principal["role"];
      created_at: Date | string;
      team_id?: string | null;
    }>(
      options.teams
        ? `SELECT u.id AS user_id, u.email, u.name, m.role, m.created_at, a.team_id
             FROM organization_memberships m
             JOIN users u ON u.id = m.user_id
             LEFT JOIN organization_team_assignments a
               ON a.organization_id = m.organization_id AND a.user_id = m.user_id AND a.ends_at IS NULL
            WHERE m.organization_id = $1 ORDER BY u.email`
        : `SELECT u.id AS user_id, u.email, u.name, m.role, m.created_at
         FROM organization_memberships m
         JOIN users u ON u.id = m.user_id
        WHERE m.organization_id = $1 ORDER BY u.email`,
      [organizationId],
    );
    return result.rows.map((row) => ({
      userId: row.user_id,
      email: row.email,
      name: row.name,
      role: row.role,
      joinedAt: new Date(row.created_at).toISOString(),
      ...(options.teams ? { teamId: row.team_id ?? null } : {}),
    }));
  }

  /**
   * `onGuest` runs in the transaction when an existing member is made (or kept)
   * a guest: the same credential cleanup as deleteMembership's `beforeCommit`.
   */
  async putMembership(input: {
    organizationId: string;
    email: string;
    name: string;
    role: Principal["role"];
    /** The installation operator (bootstrap bearer) may add existing people directly. */
    operator?: boolean;
  }, onGuest?: (tx: SqlExecutor, member: { organizationId: string; userId: string }) => Promise<void>): Promise<Record<string, unknown>> {
    if (!["owner", "admin", "member", "guest"].includes(input.role)) {
      throw new Error("role is invalid");
    }
    const email = normalizeEmail(input.email);
    return this.database.transaction(async (tx) => {
      await lockIdentity(tx, email);
      if (input.role === "guest") {
        // onGuest revokes the person's grants, which takes the user lock before the organization's.
        const known = await tx.query<{ id: string }>("SELECT id FROM users WHERE email = $1", [email]);
        if (known.rows[0]) await lockUser(tx, known.rows[0].id);
      }
      await lockOrganization(tx, input.organizationId);
      await this.requireOrganization(tx, input.organizationId);
      if (this.tenancy === "multi" && !input.operator) {
        // Multi mode: a person who already has an account belongs to other
        // organizations too; an admin here may not enrol them (or rename
        // them) without their consent. They accept an invitation instead.
        const found = await tx.query<{ member: boolean }>(
          `SELECT EXISTS (
                    SELECT 1 FROM organization_memberships m
                     WHERE m.organization_id = $2 AND m.user_id = u.id
                  ) AS member
             FROM users u WHERE u.email = $1`,
          [email, input.organizationId],
        );
        if (found.rows[0] && found.rows[0].member !== true) {
          throw new InvitationRequiredError("This person already has an account; invite them instead (POST /api/v1/organizations/{organizationId}/invitations)");
        }
      }
      const user = await this.upsertUser(tx, email, input.name);
      const existing = await tx.query<{ role: Principal["role"]; created_at: Date | string }>(
        `SELECT role, created_at FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2`,
        [input.organizationId, user.id],
      );
      if (existing.rows[0]?.role === "owner" && input.role !== "owner") {
        const owners = await tx.query<{ count: string }>(
          `SELECT count(*)::text AS count FROM organization_memberships
            WHERE organization_id = $1 AND role = 'owner'`,
          [input.organizationId],
        );
        if (Number(owners.rows[0]?.count ?? "0") <= 1) {
          throw new MembershipConflictError("The last owner cannot be demoted");
        }
      }
      if (input.role !== "owner" && input.role !== "admin") await retireCapyBindingsInTx(tx,{organizationId:input.organizationId,userId:user.id},"capy_member_demoted");
      const was = existing.rows[0];
      if (was && (input.role === "guest" || was.role === "guest")) {
        // Guests are never directory members. Becoming one leaves every group of
        // every workspace (explicitly, not only through the row replaced below),
        // and a guest made a member again starts with none: they are re-added.
        await removeFromOrganizationDirectoriesInTx(tx, { organizationId: input.organizationId, userId: user.id });
      }
      if (input.role === "guest" && was) {
        // Making someone a guest is a removal that keeps the person on the list:
        // deleting the row ends everything that cascades from membership (their
        // sign-ins, device approvals, Desktop identities, nodes, directory rows),
        // and refuses a request still waiting to lock it. Shares they received
        // stay: those were given to them explicitly.
        if (was.role !== "guest") {
          await tx.query("DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2", [input.organizationId, user.id]);
        }
        await closeOpenTeamAssignmentInTx(tx, { organizationId: input.organizationId, userId: user.id });
        await tx.query("DELETE FROM session_shares WHERE owner_organization_id=$1 AND owner_user_id=$2", [input.organizationId, user.id]);
        if (was.role !== "guest") {
          // Received shares are listed per workspace, and a guest signs in only to
          // the first one: move those saved in another workspace there. Only on
          // becoming a guest, so a share they remove later stays removed.
          await tx.query(
            `WITH home AS (SELECT id FROM workspaces WHERE organization_id = $1 ORDER BY created_at, id LIMIT 1),
                  moved AS (
                    DELETE FROM session_share_receipts r USING home
                     WHERE r.recipient_organization_id = $1 AND r.recipient_user_id = $2 AND r.recipient_workspace_id <> home.id
                    RETURNING r.share_id, r.saved_at
                  )
             INSERT INTO session_share_receipts (share_id, recipient_user_id, recipient_organization_id, recipient_workspace_id, saved_at)
             SELECT moved.share_id, $2, $1, home.id, min(moved.saved_at) FROM moved CROSS JOIN home
              GROUP BY moved.share_id, home.id
             ON CONFLICT (share_id, recipient_user_id, recipient_workspace_id) DO NOTHING`,
            [input.organizationId, user.id],
          );
        }
        await onGuest?.(tx, { organizationId: input.organizationId, userId: user.id });
      }
      await tx.query(
        `INSERT INTO organization_memberships (organization_id, user_id, role, created_at)
         VALUES ($1, $2, $3, COALESCE($4::timestamptz, now()))
         ON CONFLICT (organization_id, user_id) DO UPDATE
           SET role = EXCLUDED.role, updated_at = now()`,
        [input.organizationId, user.id, input.role, was?.created_at ?? null],
      );
      return { userId: user.id, ...user, role: input.role };
    });
  }

  /**
   * `beforeCommit` runs in the removal transaction after deletion (or an
   * already-absent retry), with user->org locks held. A failure rolls back
   * membership and dependent cleanup together. A remaining last owner never
   * invokes cleanup.
   */
  async deleteMembership(
    organizationId: string,
    userId: string,
    beforeCommit?: (tx: SqlExecutor, member: { organizationId: string; userId: string }) => Promise<void>,
  ): Promise<boolean> {
    return this.database.transaction(async (tx) => {
      // Consent/refresh and rejoin use this same order, before any membership row lock.
      await lockUser(tx, userId);
      await lockOrganization(tx, organizationId);
      await this.requireOrganization(tx, organizationId);
      const result = await tx.query<{ user_id: string }>(
        `DELETE FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2
            AND (
              role <> 'owner' OR
              (SELECT count(*) FROM organization_memberships
                WHERE organization_id = $1 AND role = 'owner') > 1
            )
          RETURNING user_id`,
        [organizationId, userId],
      );
      const deleted=result.rows.length===1;
      // An idempotent retry can repair credentials from an earlier departure;
      // never invoke the hook when a remaining last-owner row blocks deletion.
      if (deleted || !(await tx.query("SELECT user_id FROM organization_memberships WHERE organization_id=$1 AND user_id=$2",
        [organizationId,userId])).rows.length) {
        await retireCapyBindingsInTx(tx,{organizationId,userId},"capy_member_removed");
        // Teams: the open window closes with the membership, feature on or off.
        await closeOpenTeamAssignmentInTx(tx, { organizationId, userId });
        await tx.query("DELETE FROM session_shares WHERE owner_organization_id=$1 AND owner_user_id=$2", [organizationId, userId]);
        await tx.query("DELETE FROM session_share_receipts WHERE recipient_organization_id=$1 AND recipient_user_id=$2", [organizationId, userId]);
        await beforeCommit?.(tx, { organizationId, userId });
      }
      return deleted;
    });
  }

  async memberRole(organizationId: string, userId: string, signal?: AbortSignal): Promise<Principal["role"] | null> {
    const lookup = async (db: SqlExecutor): Promise<Principal["role"] | null> => {
      const result = await db.query<{ role: Principal["role"] }>(
        `SELECT role FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2`,
        [organizationId, userId],
      );
      return result.rows[0]?.role ?? null;
    };
    if (!signal) return lookup(this.database);
    return this.database.transaction(async tx => {
      await tx.query("SELECT set_config('lock_timeout', '2s', true), set_config('statement_timeout', '2s', true)");
      return lookup(tx);
    }, signal);
  }

  async memberRoleByEmail(organizationId: string, email: string): Promise<Principal["role"] | null> {
    const result = await this.database.query<{ role: Principal["role"] }>(
      `SELECT m.role FROM organization_memberships m
         JOIN users u ON u.id = m.user_id
        WHERE m.organization_id = $1 AND u.email = $2`,
      [organizationId, email.trim().toLowerCase()],
    );
    return result.rows[0]?.role ?? null;
  }

  /** How many workspaces the person can reach (whoami's workspaceCount). */
  async memberWorkspaceCount(userId: string): Promise<number> {
    const result = await this.database.query<{ n: number }>(
      `SELECT count(*)::int AS n
         FROM organization_memberships m
         JOIN workspaces w ON w.organization_id = m.organization_id
        WHERE m.user_id = $1 AND ${GUEST_WORKSPACE}`,
      [userId],
    );
    return result.rows[0]?.n ?? 0;
  }

  /** Every workspace the person can use, across all their organizations. */
  async memberWorkspaces(userId: string): Promise<Array<{
    id: string;
    name: string;
    organizationId: string;
    organizationName: string;
    role: Principal["role"];
  }>> {
    const result = await this.database.query<{
      id: string;
      name: string;
      organization_id: string;
      organization_name: string;
      role: Principal["role"];
    }>(
      `SELECT w.id, w.name, w.organization_id, o.name AS organization_name, m.role
         FROM organization_memberships m
         JOIN organizations o ON o.id = m.organization_id
         JOIN workspaces w ON w.organization_id = m.organization_id
        WHERE m.user_id = $1 AND ${GUEST_WORKSPACE}
        ORDER BY o.created_at, o.id, w.created_at, w.id`,
      [userId],
    );
    return result.rows.map((row) => ({
      id: row.id,
      name: row.name,
      organizationId: row.organization_id,
      organizationName: row.organization_name,
      role: row.role,
    }));
  }

  /** Membership metadata that never provisions or reads a Relaycast binding. Null for a guest. */
  async workspaceMembershipForUser(
    workspaceId: string,
    userId: string,
  ): Promise<{
    id: string;
    organizationId: string;
    name: string;
    role: Principal["role"];
  } | null> {
    const result = await this.database.query<{
      id: string;
      organization_id: string;
      name: string;
      role: Principal["role"];
    }>(
      `SELECT w.id, w.organization_id, w.name, m.role
         FROM workspaces w
         JOIN organization_memberships m
           ON m.organization_id = w.organization_id AND m.user_id = $2
        WHERE w.id = $1 AND m.role <> 'guest'`,
      [workspaceId, userId],
    );
    const row = result.rows[0];
    return row ? {
      id: row.id,
      organizationId: row.organization_id,
      name: row.name,
      role: row.role,
    } : null;
  }

  /**
   * A workspace's Relaycast API key when the workspace already has a binding;
   * null when it has none (or no such workspace). Never provisions one.
   */
  async existingRelaycastApiKey(workspaceId: string): Promise<string | null> {
    const result = await this.database.query<{
      relaycast_workspace_id: string | null;
      relaycast_api_key_ciphertext: string | null;
    }>(
      "SELECT relaycast_workspace_id, relaycast_api_key_ciphertext FROM workspaces WHERE id = $1",
      [workspaceId],
    );
    const row = result.rows[0];
    if (!row || row.relaycast_workspace_id === null || row.relaycast_api_key_ciphertext === null) return null;
    return decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring);
  }

  /** A workspace's Relaycast credentials, for services that use Relaycast. */
  async relaycastBinding(workspaceId: string): Promise<{
    relaycastWorkspaceId: string;
    relaycastApiKey: string;
    provisioned: boolean;
  } | null> {
    const result = await this.database.query<{
      name: string;
      relaycast_workspace_id: string | null;
      relaycast_api_key_ciphertext: string | null;
    }>(
      "SELECT name, relaycast_workspace_id, relaycast_api_key_ciphertext FROM workspaces WHERE id = $1",
      [workspaceId],
    );
    const row = result.rows[0];
    if (!row) return null;
    if (row.relaycast_workspace_id !== null && row.relaycast_api_key_ciphertext !== null) {
      return {
        relaycastWorkspaceId: row.relaycast_workspace_id,
        relaycastApiKey: decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring),
        provisioned: false,
      };
    }
    return this.ensureRelaycastBinding(workspaceId);
  }

  /**
   * Binds an imported Cloud workspace on first Relaycast use. A short,
   * committed claim elects one creator; the slow remote call holds neither a
   * transaction nor a pool connection. Waiters fail retryably. Stale claims
   * retry a workspace-stable, encrypted CSPRNG idempotency capability, then
   * one conditional update installs the encrypted pair and clears the claim.
   */
  private async ensureRelaycastBinding(workspaceId: string): Promise<{
    relaycastWorkspaceId: string;
    relaycastApiKey: string;
    provisioned: boolean;
  } | null> {
    const claimId = randomUUID();
    const nextIdempotencyKey = randomBytes(32).toString("base64url");
    const claimed = await this.database.query<{
      claim_name: string;
      idempotency_key_ciphertext: string;
    }>(
      `UPDATE workspaces
          SET relaycast_binding_claim_id = $2,
              relaycast_binding_claimed_at = now(),
              relaycast_binding_claim_name = COALESCE(relaycast_binding_claim_name, name),
              relaycast_binding_idempotency_key_ciphertext = COALESCE(
                relaycast_binding_idempotency_key_ciphertext,
                $3
              ),
              updated_at = now()
        WHERE id = $1
          AND relaycast_workspace_id IS NULL
          AND relaycast_api_key_ciphertext IS NULL
          AND (
            relaycast_binding_claim_id IS NULL
            OR relaycast_binding_claimed_at < now() - ${RELAYCAST_BINDING_CLAIM_TTL_SQL}
          )
        RETURNING relaycast_binding_claim_name AS claim_name,
                  relaycast_binding_idempotency_key_ciphertext AS idempotency_key_ciphertext`,
      [workspaceId, claimId, encryptSecret(nextIdempotencyKey, this.encryptionKeyring.active)],
    );
    if (!claimed.rows[0]) {
      const current = await this.database.query<{
        relaycast_workspace_id: string | null;
        relaycast_api_key_ciphertext: string | null;
      }>(
        "SELECT relaycast_workspace_id, relaycast_api_key_ciphertext FROM workspaces WHERE id = $1",
        [workspaceId],
      );
      const row = current.rows[0];
      if (!row) return null;
      if (row.relaycast_workspace_id !== null && row.relaycast_api_key_ciphertext !== null) {
        return {
          relaycastWorkspaceId: row.relaycast_workspace_id,
          relaycastApiKey: decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring),
          provisioned: false,
        };
      }
      throw new RelaycastBindingUnavailableError("Agent Relay is provisioning this workspace. Try again shortly.");
    }
    if (!this.relaycastProvisioner) {
      await this.clearRelaycastBindingClaim(workspaceId, claimId);
      throw new RelaycastBindingUnavailableError();
    }

    let created: { id: string; apiKey: string };
    try {
      created = await this.relaycastProvisioner.create(
        claimed.rows[0].claim_name,
        decryptSecret(claimed.rows[0].idempotency_key_ciphertext, this.encryptionKeyring),
      );
    } catch (error) {
      // A response-bearing refusal did not create anything. A transport loss
      // may have created the deterministic, idempotency-keyed workspace, so
      // retain the durable claim for the stale-claim retry instead.
      if (!(error instanceof ProvisionError) || !error.outcomeUnknown) {
        await this.clearRelaycastBindingClaim(workspaceId, claimId);
      }
      throw new RelaycastBindingUnavailableError(
        `Agent Relay could not provision this workspace yet. Try again shortly. (${error instanceof Error ? error.message : String(error)})`,
      );
    }

    try {
      const bound = await this.database.query<{ id: string }>(
        `UPDATE workspaces
            SET relaycast_workspace_id = $3,
                relaycast_api_key_ciphertext = $4,
                relaycast_binding_claim_id = NULL,
                relaycast_binding_claimed_at = NULL,
                relaycast_binding_claim_name = NULL,
                relaycast_binding_idempotency_key_ciphertext = NULL,
                updated_at = now()
          WHERE id = $1
            AND relaycast_binding_claim_id = $2
            AND relaycast_workspace_id IS NULL
            AND relaycast_api_key_ciphertext IS NULL
          RETURNING id`,
        [workspaceId, claimId, created.id, encryptSecret(created.apiKey, this.encryptionKeyring.active)],
      );
      if (bound.rows[0]) {
        return {
          relaycastWorkspaceId: created.id,
          relaycastApiKey: created.apiKey,
          provisioned: true,
        };
      }
    } catch (error) {
      // The claim and stable idempotency capability make this recoverable by a later
      // stale-claim pass. Surface the non-secret remote id for operators.
      throw new Error(
        `Relaycast workspace ${created.id} was retained after its Control binding write failed; claim ${claimId} will be reconciled`,
        { cause: error },
      );
    }

    // The claim may have expired or been cleared while create() was in flight.
    // Reconcile under one short row lock: the idempotent create returned the
    // canonical remote pair, so an unbound row with no live foreign claimant
    // must bind it. Deleting it would terminalize the durable key forever.
    const current = await this.reconcileCreatedRelaycastBinding(workspaceId, claimId, created).catch((error) => {
      throw new Error(
        `Relaycast workspace ${created.id} was retained after its Control recovery write failed; claim ${claimId} will be reconciled`,
        { cause: error },
      );
    });
    if (current.kind === "recovered") {
      return {
        relaycastWorkspaceId: created.id,
        relaycastApiKey: created.apiKey,
        provisioned: true,
      };
    }
    if (current.kind === "bound") {
      // Never delete a workspace which another writer bound, even if that
      // writer rotated the key before this request observed the row.
      if (current.binding.relaycastWorkspaceId !== created.id) {
        await this.removeUnusedRelaycastWorkspace(created.id, workspaceId);
      }
      return { ...current.binding, provisioned: false };
    }
    // A stale-claim winner may be creating the same deterministic remote.
    // Its fresh DB-clock lease owns cleanup; deleting here would terminalize
    // the shared idempotency capability and strand the winner.
    if (current.kind === "pending") {
      throw new RelaycastBindingUnavailableError("Agent Relay is provisioning this workspace. Try again shortly.");
    }
    // The local workspace was deleted while the remote create was in flight;
    // no Control row can ever retry this capability, so cleanup is safe.
    await this.removeUnusedRelaycastWorkspace(created.id, workspaceId);
    throw new RelaycastBindingUnavailableError();
  }

  private async reconcileCreatedRelaycastBinding(
    workspaceId: string,
    claimId: string,
    created: { id: string; apiKey: string },
  ): Promise<
    | { kind: "recovered" }
    | { kind: "bound"; binding: { relaycastWorkspaceId: string; relaycastApiKey: string } }
    | { kind: "pending" }
    | { kind: "gone" }
  > {
    return this.database.transaction(async (tx) => {
      const result = await tx.query<{
        relaycast_workspace_id: string | null;
        relaycast_api_key_ciphertext: string | null;
        relaycast_binding_claim_id: string | null;
        claim_live: boolean;
      }>(
        `SELECT relaycast_workspace_id,
                relaycast_api_key_ciphertext,
                relaycast_binding_claim_id,
                relaycast_binding_claim_id IS NOT NULL
                  AND relaycast_binding_claimed_at >= now() - ${RELAYCAST_BINDING_CLAIM_TTL_SQL} AS claim_live
           FROM workspaces
          WHERE id = $1
          FOR UPDATE`,
        [workspaceId],
      );
      const row = result.rows[0];
      if (!row) return { kind: "gone" } as const;
      if (row.relaycast_workspace_id !== null && row.relaycast_api_key_ciphertext !== null) {
        return {
          kind: "bound",
          binding: {
            relaycastWorkspaceId: row.relaycast_workspace_id,
            relaycastApiKey: decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring),
          },
        } as const;
      }
      if (row.claim_live && row.relaycast_binding_claim_id !== claimId) {
        return { kind: "pending" } as const;
      }
      await tx.query(
        `UPDATE workspaces
            SET relaycast_workspace_id = $2,
                relaycast_api_key_ciphertext = $3,
                relaycast_binding_claim_id = NULL,
                relaycast_binding_claimed_at = NULL,
                relaycast_binding_claim_name = NULL,
                relaycast_binding_idempotency_key_ciphertext = NULL,
                updated_at = now()
          WHERE id = $1`,
        [workspaceId, created.id, encryptSecret(created.apiKey, this.encryptionKeyring.active)],
      );
      return { kind: "recovered" } as const;
    });
  }

  private async clearRelaycastBindingClaim(workspaceId: string, claimId: string): Promise<void> {
    await this.database.query(
      `UPDATE workspaces
          SET relaycast_binding_claim_id = NULL,
              relaycast_binding_claimed_at = NULL,
              updated_at = now()
        WHERE id = $1 AND relaycast_binding_claim_id = $2
          AND relaycast_workspace_id IS NULL
          AND relaycast_api_key_ciphertext IS NULL`,
      [workspaceId, claimId],
    );
  }

  /**
   * The workspace's existing Relaycast binding, or null. Unlike
   * relaycastBinding, it never provisions one, so routes that run before any
   * caller is proven (delegation claims/complete, withdraw, gate redeem)
   * cannot cause a persistent change.
   */
  async existingRelaycastBinding(workspaceId: string): Promise<{
    relaycastWorkspaceId: string;
    relaycastApiKey: string;
  } | null> {
    return this.relaycastBindingRow(workspaceId);
  }

  private async relaycastBindingRow(workspaceId: string): Promise<{
    relaycastWorkspaceId: string;
    relaycastApiKey: string;
  } | null> {
    const result = await this.database.query<{
      relaycast_workspace_id: string | null;
      relaycast_api_key_ciphertext: string | null;
    }>("SELECT relaycast_workspace_id, relaycast_api_key_ciphertext FROM workspaces WHERE id = $1", [workspaceId]);
    const row = result.rows[0];
    if (!row || row.relaycast_workspace_id === null || row.relaycast_api_key_ciphertext === null) return null;
    return {
      relaycastWorkspaceId: row.relaycast_workspace_id,
      relaycastApiKey: decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring),
    };
  }

  private async removeUnusedRelaycastWorkspace(relaycastWorkspaceId: string, workspaceId: string): Promise<void> {
    try {
      await this.relaycastProvisioner?.remove(relaycastWorkspaceId);
    } catch (error) {
      console.error("[selfhost-api] lazy Relaycast binding cleanup failed", {
        workspaceId,
        relaycastWorkspaceId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /** Null for a guest unless the caller, serving only what is shared with them, passes `allowGuest`. */
  async workspaceForUser(
    workspaceId: string,
    userId: string,
    options: { allowGuest?: boolean } = {},
  ): Promise<{
    id: string;
    organizationId: string;
    name: string;
    relaycastWorkspaceId: string;
    cloudRelayWorkspaceId: string | null;
    relaycastApiKey: string;
    relaycastProvisioned: boolean;
    relayhistoryOrigin: string | null;
    runtime: unknown;
    role: Principal["role"];
  } | null> {
    const result = await this.database.query<{
      id: string;
      organization_id: string;
      name: string;
      relaycast_workspace_id: string | null;
      cloud_relay_workspace_id: string | null;
      relaycast_api_key_ciphertext: string | null;
      relayhistory_origin: string | null;
      runtime_config: unknown;
      role: Principal["role"];
    }>(
      `SELECT w.id, w.organization_id, w.name, w.relaycast_workspace_id,
              w.cloud_relay_workspace_id,
              w.relaycast_api_key_ciphertext, w.relayhistory_origin, w.runtime_config, m.role
         FROM workspaces w
         JOIN organization_memberships m
           ON m.organization_id = w.organization_id AND m.user_id = $2
        WHERE w.id = $1 AND ($3 OR m.role <> 'guest')`,
      [workspaceId, userId, options.allowGuest ?? false],
    );
    const row = result.rows[0];
    if (!row) return null;
    const binding = row.relaycast_workspace_id !== null && row.relaycast_api_key_ciphertext !== null
      ? {
          relaycastWorkspaceId: row.relaycast_workspace_id,
          relaycastApiKey: decryptSecret(row.relaycast_api_key_ciphertext, this.encryptionKeyring),
          provisioned: false,
        }
      : await this.ensureRelaycastBinding(row.id);
    if (!binding) return null;
    return {
      id: row.id,
      organizationId: row.organization_id,
      name: row.name,
      relaycastWorkspaceId: binding.relaycastWorkspaceId,
      cloudRelayWorkspaceId: row.cloud_relay_workspace_id,
      relaycastApiKey: binding.relaycastApiKey,
      relaycastProvisioned: binding.provisioned,
      relayhistoryOrigin: row.relayhistory_origin,
      runtime: row.runtime_config,
      role: row.role,
    };
  }

  /** Workspace owning one canonical imported History origin, if any. */
  async workspaceIdForRelayhistoryOrigin(origin: string): Promise<string | null> {
    const result = await this.database.query<{ id: string }>(
      "SELECT id FROM workspaces WHERE relayhistory_origin = $1",
      [origin],
    );
    return result.rows[0]?.id ?? null;
  }

  async setRuntime(workspaceId: string, runtime: unknown): Promise<boolean> {
    const result = await this.database.query<{ id: string }>(
      `UPDATE workspaces SET runtime_config = $2::jsonb, updated_at = now()
        WHERE id = $1
        RETURNING id`,
      [workspaceId, JSON.stringify(runtime)],
    );
    return result.rows.length === 1;
  }

  /**
   * The dashboard's own /login flow passes `{ reserved: true }`; any other
   * caller asking for DASHBOARD_DEVICE_CLIENT (after the same cleaning the
   * stored name gets, so invisible characters and padding don't slip past)
   * gets ReservedClientNameError.
   */
  async startDeviceAuthorization(clientName?: string, desktopHostName?: string | null, options: {
    reserved?: boolean;
    /** Validated S256 binding; never inferred from a client name or host alone. */
    desktopProof?: DesktopDeviceProof;
    iosChallenge?: string;
    /** The claude.ai/code session this device runs in (validated by the route), for approve_relay_device. */
    webSessionId?: string | null;
    /** Requested workspace, honored by MCP and proof-bound Desktop approval. */
    requestedWorkspaceId?: string | null;
    /** The caller's IP, only hashed into the contest log line. */
    clientIp?: string | null;
  } = {}): Promise<{
    deviceCode: string;
    userCode: string;
    expiresAt: string;
    intervalSeconds: number;
  }> {
    const desktop = options.desktopProof;
    if (desktop && (!DESKTOP_CHALLENGE_PATTERN.test(desktop.challenge) ||
        desktop.hostName !== sanitizeDesktopHostName(desktop.hostName) || desktop.hostName !== desktopHostName)) {
      throw new Error("Invalid Desktop device proof");
    }
    if (options.iosChallenge !== undefined &&
        (!validIosDeviceChallenge(options.iosChallenge) || desktopHostName || desktop || options.webSessionId || options.reserved)) {
      throw new Error("Invalid iOS device proof");
    }
    const deviceCode = opaqueToken("sh_dc_");
    const expiresAt = new Date(Date.now() + DEVICE_CODE_TTL_MS);
    const client = options.iosChallenge ? IOS_NATIVE_CLIENT_NAME : clientName ? cleanName(clientName, "clientName") : null;
    if (client !== null && isDeviceReservedClientName(client) && !options.reserved) {
      throw new ReservedClientNameError("client_name is reserved");
    }
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const userCode = generateUserCode();
      try {
        const webSessionId = options.webSessionId ?? null;
        const contested = await this.database.transaction(async (tx) => {
          // At most one request per web session is approvable from the session
          // (web-session-approval.ts): a collision contests them all.
          const collided = webSessionId ? await contestPendingForWebSession(tx, webSessionId) : 0;
          await tx.query(
            `INSERT INTO device_authorizations
              (id, device_code_hash, user_code, client_name, interval_seconds, expires_at,
               desktop_host_name, web_session_id, requested_workspace_id, web_session_contested_at,
               desktop_proof_required, desktop_code_challenge, client_kind, ios_code_challenge)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10::boolean THEN now() END, $11, $12, $13, $14)`,
            [
              randomUUID(),
              hashSecret(deviceCode),
              userCode,
              client,
              this.devicePollIntervalSeconds,
              expiresAt,
              desktopHostName ?? null,
              webSessionId,
              options.requestedWorkspaceId ?? null,
              collided > 0,
              Boolean(desktop),
              desktop?.challenge ?? null,
              options.iosChallenge ? IOS_NATIVE_CLIENT : null,
              options.iosChallenge ?? null,
            ],
          );
          return collided;
        });
        if (contested > 0 && webSessionId) {
          // The strongest attack signal this design produces. Hashes only.
          console.warn(JSON.stringify({ event: "device_approval.web_session_contested",
            webSessionHash: shortHash(webSessionId), contestedRequests: contested + 1,
            clientIpHash: options.clientIp ? shortHash(options.clientIp) : null }));
        }
        return {
          deviceCode,
          userCode,
          expiresAt: expiresAt.toISOString(),
          intervalSeconds: this.devicePollIntervalSeconds,
        };
      } catch (error) {
        if (attempt === 4) throw error;
      }
    }
    throw new Error("Unable to allocate device authorization");
  }

  /**
   * What the approval page shows before anyone commits: the code, the client
   * that asked, and its state. Never returns the device code, so a browser
   * cannot complete the poll and impersonate the device.
   */
  async findDeviceAuthorization(input: string): Promise<{
    userCode: string;
    clientName: string | null;
    desktopHostName: string | null;
    clientKind: string | null;
    /** A second request was started for the same Claude Code on the web session while this one was pending. */
    contested: boolean;
    status: "pending" | "approved" | "denied" | "expired" | "consumed";
    expiresAt: string;
  } | null> {
    const userCode = normalizeUserCode(input);
    if (!userCode) return null;
    const found = await this.database.query<{
      user_code: string;
      client_name: string | null;
      desktop_host_name: string | null;
      client_kind: string | null;
      status: "pending" | "approved" | "denied" | "expired" | "consumed";
      expires_at: Date | string;
      web_session_contested_at: Date | string | null;
    }>(
      `SELECT user_code, client_name, desktop_host_name, status, expires_at, web_session_contested_at, client_kind
         FROM device_authorizations WHERE user_code = $1`,
      [userCode],
    );
    const row = found.rows[0];
    if (!row) return null;
    const expiresAt = new Date(row.expires_at);
    const lapsed = expiresAt.getTime() <= Date.now() &&
      (row.status === "pending" || row.status === "approved");
    return {
      userCode: row.user_code,
      clientName: row.client_name,
      desktopHostName: row.desktop_host_name,
      clientKind: row.client_kind,
      contested: !lapsed && row.status === "pending" && Boolean(row.web_session_contested_at),
      status: lapsed ? "expired" : row.status,
      expiresAt: expiresAt.toISOString(),
    };
  }

  /**
   * approve_relay_device (src/auth/web-session-approval.ts): approve this
   * Claude Code on the web session's own pending device request as the OAuth
   * person, in the connection's workspace.
   */
  async approveDeviceFromWebSession(input: {
    userCode: string;
    webSessionId: string | null | undefined;
    userId: string;
    organizationId: string;
    workspaceId: string;
    oauthGrantId: string;
    approverPersonalSignIn?: boolean;
    fence?: (tx: SqlExecutor) => Promise<void>;
  }): Promise<WebSessionApprovalResult> {
    return approveDeviceForWebSession(this.database, { ...input, signedInWindowMs: REFRESH_TOKEN_TTL_MS,
      sharePersonalOriginAvailable: tx => this.sharePersonalOriginAvailable(tx) });
  }

  /**
   * `sessionId` is the approving session (absent for the bootstrap bearer).
   * The decision runs under the approver's identity lock, which every
   * membership addition takes before its insert, and rechecks that session
   * is still live: a join that ends a confined password (migration 0112)
   * either commits first, so the approval sees its session revoked
   * (session_revoked), or after, so its trigger expires the approval.
   */
  async decideDeviceAuthorization(input: {
    userCode: string;
    approve: boolean;
    userId: string;
    workspaceId: string;
    sessionId?: string;
    /** Only the HTTP browser-cookie path may supply this capability. */
    desktopBrowser?: boolean;
    /** Digest of the cookie authenticated by the route, never a replacement credential. */
    desktopBrowserCredentialHash?: string;
    desktopConsentHost?: string | null;
    iosBrowserAccessToken?: string;
    /** The submission came from the page that disclosed device access (IOS_NATIVE_DEVICE_CONSENT). */
    iosDeviceConsent?: boolean;
  }): Promise<"native_consent_required" | "wrong_client_kind" | "workspace_mismatch" | "approved" | "denied" | "not_found" | "expired" | "already_decided" | "not_member" | "session_revoked"> {
    const userCode = normalizeUserCode(input.userCode);
    if (!userCode) return "not_found";
    const found = await this.database.query<{ status: string; expires_at: Date | string;
      client_kind: string | null; requested_workspace_id: string | null }>(
      "SELECT status, expires_at, client_kind, requested_workspace_id FROM device_authorizations WHERE user_code = $1",
      [userCode],
    );
    const current = found.rows[0];
    if (!current) return "not_found";
    if (new Date(current.expires_at).getTime() <= Date.now()) return "expired";
    if (current.status !== "pending") return "already_decided";
    if (input.iosBrowserAccessToken && current.client_kind !== IOS_NATIVE_CLIENT) return "wrong_client_kind";
    const nativeApproval = input.approve && current.client_kind === IOS_NATIVE_CLIENT;
    if (nativeApproval) {
      if (!input.iosBrowserAccessToken || !input.sessionId) return "native_consent_required";
      if (current.requested_workspace_id && current.requested_workspace_id !== input.workspaceId) return "workspace_mismatch";
    }

    return this.database.transaction(async (tx) => {
      const personalColumns = await this.sharePersonalOriginAvailable(tx);
      const person = await tx.query<{ email: string }>("SELECT email FROM users WHERE id = $1", [input.userId]);
      if (!person.rows[0]) return "not_member";
      await lockIdentity(tx, person.rows[0].email);
      await lockUser(tx, input.userId);
      // Parents before the membership share lock and the authorization's
      // foreign keys (lock order: src/tenancy.ts), so a concurrent removal or
      // workspace deletion waits here instead of deadlocking.
      const target = (await tx.query<{ organization_id: string }>(
        "SELECT organization_id FROM workspaces WHERE id = $1", [input.workspaceId])).rows[0];
      if (!target) return "not_member";
      await this.lockSessionParents(tx, [target.organization_id], [input.workspaceId]);
      const membership = await tx.query<{ id: string; organization_id: string }>(
        `SELECT w.id, w.organization_id
           FROM workspaces w
           JOIN organization_memberships m
             ON m.organization_id = w.organization_id AND m.user_id = $2
          WHERE w.id = $1
          FOR SHARE OF m`,
        [input.workspaceId, input.userId],
      );
      const workspace = membership.rows[0];
      if (!workspace) return "not_member";
      let sessionExpiresAt: number | undefined;
      // A direct server-operator approval is an explicit personal source.
      let approverPersonal = input.sessionId === undefined;
      if (input.sessionId !== undefined) {
        const live = await tx.query<{ scopes: string[]; access_token_expires_at: Date | string;
          desktop_exchange_challenge: string | null; access_token_hash: string; personal_source: boolean }>(
          `SELECT scopes, access_token_expires_at, desktop_exchange_challenge, access_token_hash,
            NOT (${personalColumns ? "non_personal_sign_in OR" : ""}
              provisioned_by_token_id IS NOT NULL OR desktop_exchange_challenge IS NOT NULL) AS personal_source
            FROM token_sessions
            WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL FOR SHARE`,
          [input.sessionId, input.userId],
        );
        const session = live.rows[0];
        approverPersonal = personalColumns && session?.personal_source === true;
        sessionExpiresAt = session ? new Date(session.access_token_expires_at).getTime() : undefined;
        if (!session || new Date(session.access_token_expires_at).getTime() <= Date.now() ||
            (input.desktopBrowser && (!session.scopes.includes(ACCOUNT_SCOPE) ||
              session.desktop_exchange_challenge !== null || !input.desktopBrowserCredentialHash ||
              !secureEqual(session.access_token_hash, input.desktopBrowserCredentialHash)))) return "session_revoked";
      }
      if (input.desktopBrowser && !input.sessionId) return "session_revoked";
      // Lock and re-read after all waits: a stale browser lookup is not consent
      // to a changed grant, expired request, or another requested workspace.
      const grant = (await tx.query<{ desktop_proof_required: boolean; desktop_host_name: string | null;
        requested_workspace_id: string | null; expires_at: Date | string; status: string }>(
        `SELECT desktop_proof_required, desktop_host_name, requested_workspace_id, expires_at, status
         FROM device_authorizations WHERE user_code = $1 FOR UPDATE`, [userCode])).rows[0];
      if (sessionExpiresAt !== undefined && sessionExpiresAt <= Date.now()) return "session_revoked";
      if (!grant) return "not_found";
      if (new Date(grant.expires_at).getTime() <= Date.now()) return "expired";
      if (grant.status !== "pending") return "already_decided";
      if (grant.desktop_proof_required && grant.requested_workspace_id &&
          grant.requested_workspace_id !== workspace.id) return "not_member";
      const desktopHost = input.approve && input.desktopBrowser && grant.desktop_proof_required &&
        input.desktopConsentHost === grant.desktop_host_name ? grant.desktop_host_name : null;
      const result = await tx.query<{ id: string; web_session_id: string | null }>(
        `UPDATE device_authorizations
            SET status = $2, approved_at = now(), approved_by_user_id = $3,
                organization_id = $4, workspace_id = $5, updated_at = now(),
                desktop_host_name = CASE WHEN desktop_proof_required THEN $6 ELSE desktop_host_name END,
                desktop_consent_checked_at = CASE WHEN desktop_proof_required THEN clock_timestamp() END,
                ios_consented_at = CASE WHEN client_kind = 'ios_native' AND $2 = 'approved' THEN clock_timestamp() END,
                -- Records that the person approved the device-access consent
                -- page (NULL for an Inbox-only submission: the start name stays).
                client_name = CASE WHEN client_kind = 'ios_native' AND $2 = 'approved' AND $8::text IS NOT NULL
                  THEN $8::text ELSE client_name END
                ${personalColumns ? ", approved_by_personal_sign_in = $9" : ""}
          WHERE user_code = $1 AND status = 'pending' AND expires_at > clock_timestamp()
            AND (client_kind IS DISTINCT FROM 'ios_native' OR $2 = 'denied' OR
              ($7::boolean AND (requested_workspace_id IS NULL OR requested_workspace_id = $5)))
          RETURNING id, web_session_id`,
        [userCode, input.approve ? "approved" : "denied", input.userId, workspace.organization_id, workspace.id,
          desktopHost, nativeApproval, nativeApproval && input.iosDeviceConsent ? IOS_NATIVE_DEVICE_CLIENT_NAME : null,
          ...(personalColumns ? [approverPersonal] : [])],
      );
      if (!result.rows[0]) return "already_decided";
      if (input.approve && result.rows[0].web_session_id) {
        // Preserve the signed-in check if departure later deletes the device.
        await recordAudit(tx, {
          organizationId: workspace.organization_id, workspaceId: workspace.id,
          actor: { kind: "user", userId: input.userId },
          action: "device.approve_bound_manually",
          target: `device:${result.rows[0].id} web_session:${shortHash(result.rows[0].web_session_id)}`,
        });
      }
      if (nativeApproval) {
        const liveBrowser = await tx.query(`SELECT id FROM token_sessions
          WHERE id=$1 AND user_id=$2 AND access_token_hash=$3 AND revoked_at IS NULL
            AND access_token_expires_at > clock_timestamp() AND $4=ANY(scopes)
            AND desktop_exchange_challenge IS NULL`,
        [input.sessionId, input.userId, hashSecret(input.iosBrowserAccessToken!), ACCOUNT_SCOPE]);
        if (liveBrowser.rows.length !== 1) throw new SourceSessionEnded("iOS consent browser session ended");
      }
      return input.approve ? "approved" : "denied";
    }).catch(error => {
      if (error instanceof SourceSessionEnded) return "session_revoked" as const;
      throw error;
    });
  }

  /**
   * `client` is who receives the session: a device client (the default) gets
   * DEVICE_SCOPES; the dashboard's /login page gets ACCOUNT_SCOPES when the
   * attempt was started by GET /login (DASHBOARD_DEVICE_CLIENT), otherwise
   * BROWSER_SESSION_SCOPES. Neither browser case carries rth:acquire.
   */
  async pollDeviceAuthorization(deviceCode: string, client: "device" | "browser" = "device", desktopCodeVerifier?: unknown, iosVerifier?: unknown): Promise<
    | { kind: "issued"; tokens: IssuedTokens; ios?: { workspaceId: string; revocationToken: string } }
    | { kind: "error"; error: string; intervalSeconds: number }
  > {
    return this.database.transaction(async (tx) => {
      const personalColumns = await this.sharePersonalOriginAvailable(tx);
      const proofOwner = (await tx.query<{ user_id: string; email: string; organization_id: string; workspace_id: string }>(
        `SELECT d.approved_by_user_id AS user_id, u.email, d.organization_id, d.workspace_id
         FROM device_authorizations d JOIN users u ON u.id = d.approved_by_user_id
         WHERE d.device_code_hash = $1 AND (d.desktop_proof_required OR d.client_kind = 'ios_native')`, [hashSecret(deviceCode)])).rows[0];
      if (proofOwner) {
        await lockIdentity(tx, proofOwner.email);
        await lockUser(tx, proofOwner.user_id);
        await this.lockSessionParents(tx, [proofOwner.organization_id], [proofOwner.workspace_id]);
      }
      // Lock order is user and organization (the tenancy advisory locks),
      // then grant, then device row, as organization departure and connector
      // revocation take them: departure locks the user and organization,
      // deletes the membership row, then revokes grants; revocation locks the
      // grant, then updates device rows. Issuing tokens checks the membership
      // (and its insert's keys) after this, so without the tenancy locks a
      // poll holding the grant would wait on a departing membership row
      // while the departure waits on the grant: a deadlock. Read who approved
      // this request and through which grant without a lock, take the locks
      // in order, then lock the row and check nothing changed.
      const link = await tx.query<{ grant_id: string | null; user_id: string | null; organization_id: string | null }>(
        `SELECT approved_by_oauth_grant_id AS grant_id, approved_by_user_id AS user_id, organization_id
           FROM device_authorizations WHERE device_code_hash = $1`,
        [hashSecret(deviceCode)],
      );
      const linkedGrant = link.rows[0]?.grant_id ?? null;
      if (linkedGrant && link.rows[0]?.user_id && link.rows[0]?.organization_id) {
        await lockUser(tx, link.rows[0].user_id);
        await lockOrganization(tx, link.rows[0].organization_id);
      }
      const grantLive = linkedGrant ? await lockLiveOauthGrant(tx, linkedGrant) : true;
      const found = await tx.query<{
        id: string;
        status: string;
        client_name: string | null;
        interval_seconds: number;
        last_polled_at: Date | string | null;
        expires_at: Date | string;
        approved_by_user_id: string | null;
        organization_id: string | null;
        workspace_id: string | null;
        approved_by_oauth_grant_id: string | null;
        desktop_proof_required: boolean;
        desktop_code_challenge: string | null;
        desktop_consent_checked_at: Date | string | null;
        desktop_host_name: string | null;
        client_kind: string | null;
        ios_code_challenge: string | null;
        ios_consented_at: Date | string | null;
        approved_by_personal_sign_in: boolean | null;
      }>(
        `SELECT id, status, client_name, interval_seconds, last_polled_at, expires_at,
                approved_by_user_id, organization_id, workspace_id, approved_by_oauth_grant_id,
                desktop_proof_required, desktop_code_challenge, desktop_consent_checked_at, desktop_host_name,
                client_kind, ios_code_challenge, ios_consented_at,
                ${personalColumns ? "approved_by_personal_sign_in" : "false AS approved_by_personal_sign_in"}
           FROM device_authorizations
          WHERE device_code_hash = $1 FOR UPDATE`,
        [hashSecret(deviceCode)],
      );
      const row = found.rows[0];
      if (!row) return { kind: "error", error: "invalid_grant", intervalSeconds: 5 };
      const fail = (error: string, intervalSeconds = row.interval_seconds) =>
        ({ kind: "error" as const, error, intervalSeconds });
      if (desktopCodeVerifier !== undefined && iosVerifier !== undefined) return fail("invalid_grant");
      if (row.desktop_proof_required) {
        if (client !== "device" || !row.desktop_code_challenge ||
            !desktopDeviceProofMatches(row.desktop_code_challenge, desktopCodeVerifier)) return fail("invalid_grant");
      } else if (desktopCodeVerifier !== undefined) {
        // Never downgrade a proof-bearing exchange to an unbound grant.
        return fail("invalid_grant");
      }
      const iosNative = row.client_kind === IOS_NATIVE_CLIENT;
      // A proof-bearing exchange must not collect an unbound request written
      // by an older start handler that ignored the native binding.
      if (!iosNative && iosVerifier !== undefined) return fail("invalid_grant");
      if (iosNative && (row.desktop_proof_required || client !== "device" || !matchesIosDeviceVerifier(row.ios_code_challenge, iosVerifier))) {
        return fail("invalid_grant");
      }
      if (row.status === "consumed") return fail("invalid_grant");
      if (row.status === "denied") return fail("access_denied");
      if (row.status === "expired" || new Date(row.expires_at).getTime() <= Date.now()) {
        await tx.query(
          "UPDATE device_authorizations SET status = 'expired', updated_at = now() WHERE id = $1",
          [row.id],
        );
        return fail("expired_token");
      }
      if (
        row.last_polled_at &&
        Date.now() < new Date(row.last_polled_at).getTime() + row.interval_seconds * 1_000
      ) {
        const interval = Math.min(60, row.interval_seconds + 5);
        await tx.query(
          `UPDATE device_authorizations
              SET interval_seconds = $2, last_polled_at = now(), updated_at = now()
            WHERE id = $1`,
          [row.id, interval],
        );
        return fail("slow_down", interval);
      }
      await tx.query(
        "UPDATE device_authorizations SET last_polled_at = now(), updated_at = now() WHERE id = $1",
        [row.id],
      );
      if (row.status !== "approved") return fail("authorization_pending");
      if (!row.approved_by_user_id || !row.organization_id || !row.workspace_id) {
        return fail("invalid_grant");
      }
      if (row.desktop_proof_required && !row.desktop_consent_checked_at) return fail("invalid_grant");
      if ((row.desktop_proof_required || iosNative) && (!proofOwner ||
          proofOwner.user_id !== row.approved_by_user_id || proofOwner.organization_id !== row.organization_id ||
          proofOwner.workspace_id !== row.workspace_id)) return fail("authorization_pending");
      if (row.desktop_proof_required || iosNative) {
        const member = await tx.query(
          `SELECT 1 FROM organization_memberships m JOIN workspaces w ON w.organization_id=m.organization_id
           WHERE m.user_id=$1 AND m.organization_id=$2 AND w.id=$3`,
          [row.approved_by_user_id, row.organization_id, row.workspace_id]);
        if (!member.rows[0]) return fail("access_denied");
      }
      // A device approve_relay_device approved is collected only while its
      // connector is live, serialized with that connector's revocation. An
      // approval that landed between the unlocked read and the row lock has a
      // grant this transaction did not lock: refuse rather than mint past it.
      if (iosNative && (!row.ios_consented_at || row.approved_by_oauth_grant_id)) return fail("invalid_grant");
      if (row.approved_by_oauth_grant_id !== linkedGrant ||
          (linkedGrant && (link.rows[0]?.user_id !== row.approved_by_user_id ||
            link.rows[0]?.organization_id !== row.organization_id))) return fail("authorization_pending");
      if (row.approved_by_oauth_grant_id && !grantLive) {
        await tx.query("UPDATE device_authorizations SET status = 'denied', updated_at = now() WHERE id = $1 AND status = 'approved'", [row.id]);
        return fail("access_denied");
      }
      const tokens = await this.issueTokens(tx, {
        userId: row.approved_by_user_id,
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
        label: row.client_name,
      }, {
        scopes: client === "browser"
          ? (row.client_name === DASHBOARD_DEVICE_CLIENT ? ACCOUNT_SCOPES : BROWSER_SESSION_SCOPES)
          : iosNative
            // Only a grant approved on the page that disclosed device access
            // gets it; one approved under the Inbox-only page stays Inbox-only.
            ? (row.client_name === IOS_NATIVE_DEVICE_CLIENT_NAME ? IOS_NATIVE_SCOPES : [IOS_NATIVE_INBOX_SCOPE])
            : DEVICE_SCOPES,
        ...(row.desktop_proof_required && row.desktop_host_name
          ? { desktopHostName: row.desktop_host_name, desktopVerified: true } : {}),
        nonPersonalSignIn: row.approved_by_personal_sign_in !== true,
      });
      await tx.query(
        `UPDATE device_authorizations
            SET status = 'consumed', api_token_session_id = $2, updated_at = now(),
                desktop_proof_verified_at = CASE WHEN desktop_proof_required THEN clock_timestamp() END,
                ios_verified_at = CASE WHEN $3::boolean THEN clock_timestamp() END
          WHERE id = $1 AND status = 'approved'`,
        [row.id, tokens.sessionId, iosNative],
      );
      if (!iosNative) return { kind: "issued", tokens };
      const revocationToken = opaqueToken(IOS_REVOCATION_TOKEN_PREFIX);
      await tx.query(
        "INSERT INTO ios_session_revocation_credentials (session_id, token_hash) VALUES ($1, $2)",
        [tokens.sessionId, hashSecret(revocationToken)],
      );
      return { kind: "issued", tokens, ios: { workspaceId: row.workspace_id, revocationToken } };
    });
  }

  /**
   * Called after every successful access-token authentication, whichever
   * route did it (the usage page's active-user counter). Must not throw or block.
   */
  onAuthenticated: ((user: { organizationId: string; userId: string }) => void) | null = null;

  private notifyAuthenticated(user: { organizationId: string; userId: string }): void {
    try {
      this.onAuthenticated?.(user);
    } catch {
      // Usage counters never fail authentication.
    }
  }

  async authenticateAccessToken(
    token: string,
    options: { allowIosNative?: boolean; allowGuest?: boolean } = {},
  ): Promise<Principal | null> {
    const principal = await this.lookupAccessToken(token);
    // Guests are denied by default: a caller that passes allowGuest must
    // confine them itself (src/auth/guest-access.ts).
    if (principal?.role === "guest" && !options.allowGuest) return null;
    // Inbox-only credentials (issued under the Inbox-only consent) must opt
    // into a matching authority adapter. Legacy person routes otherwise treat
    // every authenticated owner/admin as an account-capable session, even
    // when no CLI scope was issued. A native session issued under the device
    // consent carries the device scopes and authenticates like one; Owner
    // Inbox admission stays with the native adapter's exact live proof.
    if (principal && iosInboxOnlySession(principal.scopes) && !options.allowIosNative) return null;
    if (principal) this.notifyAuthenticated(principal);
    return principal;
  }

  private async lookupAccessToken(token: string): Promise<Principal | null> {
    // A staff read grant (sh_sr_) is a credential only on the shared-sessions
    // MCP facade and at introspection; every person-session gate refuses it
    // by shape (docs/staff-read-grants.md).
    if (token.startsWith("sh_sr_")) return null;
    const personalColumns = await this.sharePersonalOriginAvailable();
    const result = await this.database.query<TokenContextRow>(
      `SELECT s.id AS session_id, s.token_family_id, s.user_id, u.email,
              u.name AS user_name, s.organization_id, o.name AS organization_name,
              s.workspace_id, w.name AS workspace_name, m.role, s.scopes,
              (s.desktop_exchange_challenge IS NOT NULL AND s.desktop_exchanged_at IS NULL) AS pending_handoff,
              (s.desktop_exchange_challenge IS NOT NULL) AS handoff,
              s.provisioned_by_token_id, s.desktop_host_name,
              ${personalColumns ? "s.non_personal_sign_in" : "false AS non_personal_sign_in"}
         FROM token_sessions s
         JOIN users u ON u.id = s.user_id
         JOIN organizations o ON o.id = s.organization_id
         JOIN workspaces w
           ON w.id = s.workspace_id AND w.organization_id = s.organization_id
         JOIN organization_memberships m
           ON m.organization_id = s.organization_id AND m.user_id = s.user_id
        WHERE s.access_token_hash = $1
          AND s.revoked_at IS NULL AND s.access_token_expires_at > now()
          -- Desktop-provider MCP credentials authenticate only at the MCP
          -- endpoint (DesktopMcpCredentials.resolve), never at app routes.
          AND NOT ('mcp:desktop' = ANY(s.scopes))`,
      [hashSecret(token)],
    );
    const row = result.rows[0];
    if (!row) return null;
    return {
      sessionId: row.session_id,
      tokenFamilyId: row.token_family_id,
      userId: row.user_id,
      email: row.email,
      name: row.user_name,
      organizationId: row.organization_id,
      organizationName: row.organization_name,
      workspaceId: row.workspace_id,
      workspaceName: row.workspace_name,
      role: row.role,
      scopes: row.scopes,
      pendingHandoff: row.pending_handoff === true,
      handoff: row.handoff === true,
      ...(row.provisioned_by_token_id ? { provisionedByTokenId: row.provisioned_by_token_id } : {}),
      ...(personalColumns ? { nonPersonalSignIn: row.non_personal_sign_in }
        : this.sharePersonalOriginRequired ? { nonPersonalSignIn: true } : {}),
      ...(row.desktop_host_name ? { desktopHostName: row.desktop_host_name } : {}),
    };
  }

  /**
   * The token session behind an access token for introspection, including
   * revoked and expired rows so the caller can say why it is inactive. Same
   * joins as authenticateAccessToken: a session whose membership or workspace
   * no longer holds is not found at all, nor in single tenancy is one on a
   * database that has gained a second organization. The joins bind the answer
   * to the session's own organization in either mode. A Desktop handoff whose
   * PKCE exchange has not happened is not found either: until then, whoever
   * holds it may only have intercepted the redirect.
   */
  async introspectAccessToken(token: string): Promise<IntrospectedToken | null> {
    const result = await this.database.query<{
      user_id: string;
      email: string;
      organization_id: string;
      workspace_id: string;
      cloud_relay_workspace_id: string | null;
      relayhistory_origin: string | null;
      role: Principal["role"];
      scopes: string[];
      access_token_hash: string;
      revoked: boolean;
      expired: boolean;
      issued_at: Date | string;
      expires_at: Date | string;
      policy_revision: number | null;
      policy_settings: unknown;
      policy_sharing_mode_since: Date | string | null;
      policy_workspace_revision: number | null;
      managed: boolean | null;
    }>(
      `SELECT s.user_id, u.email, s.organization_id, s.workspace_id,
              w.cloud_relay_workspace_id, w.relayhistory_origin, m.role, s.scopes,
              s.access_token_hash,
              (s.revoked_at IS NOT NULL OR (
                'mcp:desktop' = ANY(s.scopes) AND NOT EXISTS (
                  SELECT 1
                    FROM desktop_mcp_credentials c
                    JOIN token_sessions p ON p.id = c.parent_session_id
                   WHERE c.token_session_id = s.id
                     AND p.revoked_at IS NULL AND p.refresh_token_expires_at > now()
                     AND p.desktop_verified_at IS NOT NULL
                ))) AS revoked,
              s.access_token_expires_at <= now() AS expired,
              COALESCE(s.last_refreshed_at, s.created_at) AS issued_at,
              s.access_token_expires_at AS expires_at,
              cp.revision AS policy_revision, cp.settings AS policy_settings,
              cp.sharing_mode_since AS policy_sharing_mode_since,
              cp.workspace_revision AS policy_workspace_revision,
              (ek.policy_consent = 'admin') AS managed
         FROM token_sessions s
         JOIN users u ON u.id = s.user_id
         JOIN workspaces w
           ON w.id = s.workspace_id AND w.organization_id = s.organization_id
         JOIN organization_memberships m
           ON m.organization_id = s.organization_id AND m.user_id = s.user_id
         LEFT JOIN capture_policies cp ON cp.organization_id = s.organization_id
         LEFT JOIN workspace_api_tokens ek ON ek.id = s.provisioned_by_token_id
        WHERE s.access_token_hash = $1
          AND NOT (s.desktop_exchange_challenge IS NOT NULL AND s.desktop_exchanged_at IS NULL)
          AND ($2::text = 'multi' OR NOT EXISTS (
            SELECT 1
              FROM organizations other
             WHERE other.id <> s.organization_id
          ))`,
      [hashSecret(token), this.tenancy],
    );
    const row = result.rows[0];
    if (!row) return null;
    // A live token presented to another service (ingest, read API) is use too.
    if (!row.revoked && !row.expired) {
      this.notifyAuthenticated({ organizationId: row.organization_id, userId: row.user_id });
    }
    return {
      userId: row.user_id,
      email: row.email,
      organizationId: row.organization_id,
      workspaceId: row.workspace_id,
      cloudRelayWorkspaceId: row.cloud_relay_workspace_id,
      relayhistoryOrigin: row.relayhistory_origin,
      role: row.role,
      scopes: row.scopes,
      accessTokenHash: row.access_token_hash,
      revoked: row.revoked,
      expired: row.expired,
      issuedAt: new Date(row.issued_at),
      expiresAt: new Date(row.expires_at),
      capturePolicy: capturePolicyFromRow(
        row.policy_revision === null ? null : {
          revision: row.policy_revision,
          settings: row.policy_settings,
          sharing_mode_since: row.policy_sharing_mode_since,
        },
      ),
      workspacePolicyRevision: row.policy_workspace_revision === null ? 1 : Number(row.policy_workspace_revision),
      managed: row.managed === true,
    };
  }

  async refresh(refreshToken: string): Promise<(IssuedTokens & { revocationToken?: string }) | null> {
    const accessToken = opaqueToken("sh_at_");
    const nextRefreshToken = opaqueToken("sh_rt_");
    const revocationToken = opaqueToken(IOS_REVOCATION_TOKEN_PREFIX);
    const accessExpires = new Date(Date.now() + ACCESS_TOKEN_TTL_MS);
    const refreshExpires = new Date(Date.now() + REFRESH_TOKEN_TTL_MS);
    const result = await this.database.query<{
      id: string;
      scopes: string[];
      issued_revocation_token: boolean;
    }>(
      `WITH refreshed AS (
        UPDATE token_sessions AS s
          SET access_token_hash = $2, refresh_token_hash = $3,
              access_token_expires_at = $4, refresh_token_expires_at = $5,
              last_refreshed_at = now(), updated_at = now()
        WHERE refresh_token_hash = $1 AND revoked_at IS NULL
          AND refresh_token_expires_at > now()
        RETURNING s.id, s.scopes, s.user_id, s.organization_id, s.workspace_id,
                  s.desktop_exchange_challenge, s.provisioned_by_token_id
      ), issued_revocation AS (
        INSERT INTO ios_session_revocation_credentials (session_id, token_hash)
        SELECT s.id, $6 FROM refreshed s
         WHERE EXISTS (SELECT 1 FROM device_authorizations d WHERE ${IOS_NATIVE_RECEIPT_SQL})
        ON CONFLICT (session_id) DO NOTHING
        RETURNING session_id
      )
      SELECT s.id, s.scopes, r.session_id IS NOT NULL AS issued_revocation_token
        FROM refreshed s LEFT JOIN issued_revocation r ON r.session_id = s.id`,
      [
        hashSecret(refreshToken),
        hashSecret(accessToken),
        hashSecret(nextRefreshToken),
        accessExpires,
        refreshExpires,
        hashSecret(revocationToken),
      ],
    );
    const row = result.rows[0];
    if (!row) return null;
    return {
      sessionId: row.id,
      accessToken,
      accessTokenExpiresAt: accessExpires.toISOString(),
      refreshToken: nextRefreshToken,
      refreshTokenExpiresAt: refreshExpires.toISOString(),
      scopes: row.scopes,
      ...(row.issued_revocation_token ? { revocationToken } : {}),
    };
  }

  /**
   * The browser sign-in handoff for Agent Relay Desktop: a 15-minute session
   * bound to the app's S256 code_challenge. It authenticates like any access
   * token until it expires; the verifier redeems it once for a renewable pair
   * (exchangeDesktopHandoff). Its refresh token is never handed out.
   * `consentedHostName` is set only when the person approved "Agent Relay
   * Desktop on <host>" on the consent screen; it is what makes the redeemed
   * session a verified Desktop sign-in (desktop MCP provider credentials).
   */
  async issueDesktopHandoff(input: {
    userId: string;
    organizationId: string;
    workspaceId: string;
    codeChallenge: string;
    consentedHostName?: string;
    /** The browser session the handoff is issued from; rechecked under the identity lock. */
    sourceSessionId?: string;
  }): Promise<IssuedTokens> {
    return this.database.transaction(async (tx) => {
      const nonPersonal = input.sourceSessionId !== undefined
        ? await this.fenceSourceSession(tx, input.userId, input.sourceSessionId, input) : false;
      return this.issueTokens(tx, {
        userId: input.userId,
        organizationId: input.organizationId,
        workspaceId: input.workspaceId,
        label: DESKTOP_SESSION_LABEL,
      }, {
        accessTtlMs: DESKTOP_HANDOFF_TTL_MS,
        refreshTtlMs: DESKTOP_HANDOFF_TTL_MS,
        desktopExchangeChallenge: input.codeChallenge,
        scopes: DESKTOP_SCOPES,
        desktopHostName: input.consentedHostName,
        nonPersonalSignIn: nonPersonal,
      });
    });
  }

  /**
   * Takes the person's identity lock, which every membership addition takes
   * before its insert, then requires the source session to be live
   * (SourceSessionEnded otherwise). A session derived from it then either
   * commits before a join whose trigger revokes every session of the person
   * (migration 0112), so the trigger revokes it too, or sees the source
   * session revoked.
   *
   * The source row is then locked FOR UPDATE: a revocation that takes no
   * identity lock (store.revoke, a sign-out) either commits first, and this
   * re-read finds the row revoked, or waits until the derived session has
   * been issued from a source that was still live. Lock order: identity
   * advisory lock, then this one session row; no key row is taken, so it
   * cannot invert #438's key-before-session order.
   */
  private async fenceSourceSession(
    tx: SqlExecutor,
    userId: string,
    sessionId: string,
    target: { organizationId: string; workspaceId: string },
  ): Promise<boolean> {
    const personalColumns = await this.sharePersonalOriginAvailable(tx);
    const person = await tx.query<{ email: string }>("SELECT email FROM users WHERE id = $1", [userId]);
    if (!person.rows[0]) throw new SourceSessionEnded("source session ended");
    await lockIdentity(tx, person.rows[0].email);
    // Parents before the session row (lock order: src/tenancy.ts): a removal
    // of the source or target membership, or a deletion of either workspace,
    // either finishes first or waits for this issuance; it never holds a
    // parent this transaction then needs while waiting on the source row.
    const source = (await tx.query<{ organization_id: string; workspace_id: string }>(
      "SELECT organization_id, workspace_id FROM token_sessions WHERE id = $1 AND user_id = $2", [sessionId, userId])).rows[0];
    if (!source) throw new SourceSessionEnded("source session ended");
    await this.lockSessionParents(tx, [source.organization_id, target.organizationId], [source.workspace_id, target.workspaceId]);
    const live = await tx.query<{ non_personal_sign_in: boolean }>(
      `SELECT (${personalColumns ? "non_personal_sign_in OR" : ""}
          provisioned_by_token_id IS NOT NULL OR desktop_exchange_challenge IS NOT NULL) AS non_personal_sign_in
        FROM token_sessions
        WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND access_token_expires_at > now()
        FOR UPDATE`,
      [sessionId, userId],
    );
    if (!live.rows[0]) throw new SourceSessionEnded("source session ended");
    return !personalColumns || live.rows[0].non_personal_sign_in === true;
  }

  /**
   * Steps 3 and 5 of the lock order (src/tenancy.ts) for a transaction that
   * locks or writes a session: the organization advisory locks in id order,
   * then share locks on the workspace rows in id order. Removal and
   * membership writers take the organization lock before that organization's
   * rows; workspace deletion locks its workspace rows FOR UPDATE.
   */
  private async lockSessionParents(tx: SqlExecutor, organizationIds: string[], workspaceIds: string[]): Promise<void> {
    for (const organizationId of [...new Set(organizationIds)].sort()) await lockOrganization(tx, organizationId);
    await tx.query("SELECT id FROM workspaces WHERE id = ANY($1::uuid[]) ORDER BY id FOR SHARE", [[...new Set(workspaceIds)]]);
  }

  /**
   * A single-use consent token for the "approve Agent Relay Desktop on <host>"
   * screen, bound to one person and one sign-in attempt. It is a shared row
   * (only its hash is stored), so any replica may receive the form post.
   * Expired rows are swept on the way in.
   */
  async issueDesktopConsentToken(attempt: ConsentAttempt): Promise<string> {
    const token = randomBytes(32).toString("base64url");
    await this.database.transaction(async (tx) => {
      await tx.query(`DELETE FROM desktop_consent_tokens WHERE expires_at <= now()`);
      await tx.query(
        `INSERT INTO desktop_consent_tokens (id, token_hash, attempt_key, user_id, expires_at)
         VALUES ($1, $2, $3, $4, now() + ($5::int * interval '1 millisecond'))`,
        [randomUUID(), hashSecret(token), consentAttemptKey(attempt), attempt.userId, DESKTOP_CONSENT_TOKEN_TTL_MS],
      );
    });
    return token;
  }

  /**
   * True once, for the matching attempt; the token is consumed either way.
   * One DELETE claims the row, so across replicas exactly one post wins.
   */
  async consumeDesktopConsentToken(token: unknown, attempt: ConsentAttempt): Promise<boolean> {
    if (typeof token !== "string" || !token) return false;
    const claimed = await this.database.query<{ attempt_key: string; live: boolean }>(
      `DELETE FROM desktop_consent_tokens
        WHERE token_hash = $1
        RETURNING attempt_key, expires_at > now() AS live`,
      [hashSecret(token)],
    );
    const row = claimed.rows[0];
    if (!row || !row.live) return false;
    return secureEqual(row.attempt_key, consentAttemptKey(attempt));
  }

  /**
   * Redeems a handoff once. `challengeMatches` is the S256 check; the row is
   * claimed in one conditional update so a verifier can be used a single
   * time, and the renewable session joins the handoff's token family.
   */
  async exchangeDesktopHandoff(
    accessToken: string,
    challengeMatches: (challenge: string) => boolean,
  ): Promise<IssuedTokens | null> {
    return this.database.transaction(async (tx) => {
      const personalColumns = await this.sharePersonalOriginAvailable(tx);
      const found = await tx.query<{
        id: string;
        user_id: string;
        organization_id: string;
        workspace_id: string;
        token_family_id: string;
        desktop_exchange_challenge: string | null;
        scopes: string[];
        desktop_host_name: string | null;
        non_personal_sign_in: boolean;
      }>(
        `SELECT id, user_id, organization_id, workspace_id, token_family_id,
                desktop_exchange_challenge, scopes, desktop_host_name,
                (${personalColumns ? "non_personal_sign_in OR" : ""}
                  provisioned_by_token_id IS NOT NULL) AS non_personal_sign_in
           FROM token_sessions
          WHERE access_token_hash = $1 AND revoked_at IS NULL
            AND desktop_exchanged_at IS NULL AND desktop_exchange_challenge IS NOT NULL
            AND access_token_expires_at > now()
          FOR UPDATE`,
        [hashSecret(accessToken)],
      );
      const row = found.rows[0];
      if (!row?.desktop_exchange_challenge || !challengeMatches(row.desktop_exchange_challenge)) {
        return null;
      }
      const claimed = await tx.query<{ id: string }>(
        `UPDATE token_sessions
            SET desktop_exchanged_at = now(), updated_at = now()
          WHERE id = $1 AND desktop_exchanged_at IS NULL AND revoked_at IS NULL
          RETURNING id`,
        [row.id],
      );
      if (claimed.rows.length !== 1) return null;
      return this.issueTokens(tx, {
        userId: row.user_id,
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
        label: DESKTOP_SESSION_LABEL,
      }, {
        tokenFamilyId: row.token_family_id,
        // The handoff's own scopes: a handoff minted before desktop:workspaces
        // existed never gains it.
        scopes: row.scopes,
        // Proven: consented host on the handoff plus the S256 verifier now.
        ...(row.desktop_host_name ? { desktopHostName: row.desktop_host_name, desktopVerified: true } : {}),
        nonPersonalSignIn: !personalColumns || row.non_personal_sign_in,
      });
    });
  }

  /**
   * POST /api/v1/auth/enrollment/token (docs/identity.md, "Desktop enrollment
   * keys"): spends one use of a desktop-enrollment key for a device session
   * of its bound member (the user_id bound at mint, on every use). The key
   * row is locked first, so two exchanges of one key serialize and the one
   * that finds use_count = max_uses finds it spent. Each exchange increments
   * use_count and records itself in exchanged_at / exchanged_session_id /
   * exchanged_host_name, so once the key is spent they name the last
   * exchange. Every refusal (unknown, revoked, expired, spent, or the member
   * left: issueTokens re-checks membership) is the same `{ ok: false }`;
   * `keyId` is only for the caller's log line.
   * The session carries the device scopes, label = client name and the host
   * name; it is Desktop-verified only when the minting admin granted MCP
   * consent (`mcp_consent = 'admin'`), and managed only when the key carries
   * policy consent (`policy_consent = 'admin'`). `policyRevision` is the
   * organization's workspace policy revision (1 when unset). Audited
   * `enrollment_key.exchange` as the bound member, with the client IP, host,
   * use number and Desktop client version, never the key.
   */
  async exchangeEnrollmentKey(input: {
    key: string;
    clientName: string;
    desktopHostName: string;
    clientIp: string;
    /** From `User-Agent: AgentRelayDesktop/<version>`; null when absent. */
    clientVersion?: string | null;
  }): Promise<
    | {
        ok: true;
        keyId: string;
        tokens: IssuedTokens;
        organizationId: string;
        workspaceId: string;
        /** The key's bound user. */
        userId: string;
        managed: boolean;
        policyRevision: number;
      }
    | { ok: false; keyId: string | null }
  > {
    return this.database.transaction(async (tx) => {
      const found = await tx.query<{
        id: string;
        workspace_id: string;
        organization_id: string;
        user_id: string | null;
        mcp_consent: string | null;
        policy_consent: string | null;
        max_uses: number;
        use_count: number;
        usable: boolean;
      }>(
        `SELECT t.id, t.workspace_id, w.organization_id, t.user_id, t.mcp_consent,
                t.policy_consent, t.max_uses, t.use_count,
                (t.revoked_at IS NULL AND t.use_count < t.max_uses
                  AND t.expires_at IS NOT NULL AND t.expires_at > now()) AS usable
           FROM workspace_api_tokens t
           JOIN workspaces w ON w.id = t.workspace_id
          WHERE t.token_hash = $1 AND t.purpose = 'desktop-enrollment'
          FOR UPDATE OF t`,
        [hashSecret(input.key)],
      );
      const row = found.rows[0];
      if (!row || !row.usable || !row.user_id) return { ok: false as const, keyId: row?.id ?? null };
      let tokens: IssuedTokens;
      try {
        tokens = await this.issueTokens(tx, {
          userId: row.user_id,
          organizationId: row.organization_id,
          workspaceId: row.workspace_id,
          label: cleanName(input.clientName, "clientName"),
        }, {
          scopes: DEVICE_SCOPES,
          desktopHostName: input.desktopHostName,
          desktopVerified: row.mcp_consent === "admin",
          provisionedByTokenId: row.id,
          nonPersonalSignIn: true,
        });
      } catch (error) {
        if (error instanceof OrganizationBoundaryError) return { ok: false as const, keyId: row.id };
        throw error;
      }
      const used = await tx.query<{ use_count: number }>(
        `UPDATE workspace_api_tokens
            SET exchanged_at = now(), exchanged_session_id = $2, exchanged_host_name = $3,
                last_used_at = now(), use_count = use_count + 1
          WHERE id = $1
          RETURNING use_count`,
        [row.id, tokens.sessionId, input.desktopHostName],
      );
      const useCount = Number(used.rows[0]?.use_count ?? Number(row.use_count) + 1);
      const policy = await tx.query<{ workspace_revision: number | string }>(
        "SELECT workspace_revision FROM capture_policies WHERE organization_id = $1",
        [row.organization_id],
      );
      const policyRevision = policy.rows[0] ? Number(policy.rows[0].workspace_revision) : 1;
      await recordAudit(tx, {
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
        actor: { kind: "user", userId: row.user_id },
        action: "enrollment_key.exchange",
        target: `${row.id} ip=${input.clientIp} host=${input.desktopHostName}`
          + ` use=${useCount}/${Number(row.max_uses)} client=${input.clientVersion ?? "unknown"}`,
      });
      return {
        ok: true as const,
        keyId: row.id,
        tokens,
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
        userId: row.user_id,
        managed: row.policy_consent === "admin",
        policyRevision,
      };
    });
  }

  /**
   * POST /api/v1/auth/desktop/workspaces: a new renewable Desktop pair bound
   * to another workspace the person is a member of (checked live by
   * issueTokens), in the presenting session's token family.
   */
  async issueDesktopSession(input: {
    userId: string;
    organizationId: string;
    workspaceId: string;
    tokenFamilyId: string;
    /** The presenting Desktop session; rechecked under the identity lock. */
    sourceSessionId?: string;
  }): Promise<IssuedTokens> {
    return this.database.transaction(async (tx) => {
      const nonPersonal = input.sourceSessionId !== undefined
        ? await this.fenceSourceSession(tx, input.userId, input.sourceSessionId, input) : false;
      return this.issueTokens(tx, {
        userId: input.userId,
        organizationId: input.organizationId,
        workspaceId: input.workspaceId,
        label: DESKTOP_SESSION_LABEL,
      }, { tokenFamilyId: input.tokenFamilyId, scopes: DESKTOP_SCOPES, nonPersonalSignIn: nonPersonal });
    });
  }

  /**
   * POST /cloud/api/auth/workspace: replaces an account session with a new
   * one bound to the chosen workspace (membership checked live), revokes the
   * old one and remembers the selection in users.last_*.
   */
  async switchAccountSession(input: {
    sessionId: string;
    userId: string;
    workspaceId: string;
  }): Promise<IssuedTokens | null> {
    return this.database.transaction(async (tx) => {
      const personalColumns = await this.sharePersonalOriginAvailable(tx);
      // The person's identity lock first, as every membership addition takes
      // it before its insert: a join whose trigger revokes this person's
      // sessions (migration 0112) then never waits on this session row while
      // this switch waits on the users row that join already locked.
      const person = await tx.query<{ email: string }>("SELECT email FROM users WHERE id = $1", [input.userId]);
      if (!person.rows[0]) return null;
      await lockIdentity(tx, person.rows[0].email);
      // Parents before the session row (lock order: src/tenancy.ts).
      const parents = (await tx.query<{ source_org: string; source_ws: string; target_org: string | null }>(
        `SELECT s.organization_id AS source_org, s.workspace_id AS source_ws,
                (SELECT organization_id FROM workspaces WHERE id = $3) AS target_org
           FROM token_sessions s WHERE s.id = $1 AND s.user_id = $2`,
        [input.sessionId, input.userId, input.workspaceId])).rows[0];
      if (!parents?.target_org) return null;
      await this.lockSessionParents(tx, [parents.source_org, parents.target_org], [parents.source_ws, input.workspaceId]);
      // The target membership (step 5) before the source session (step 7).
      const target = await tx.query<{ organization_id: string }>(
        `SELECT w.organization_id
           FROM workspaces w
           JOIN organization_memberships m
             ON m.organization_id = w.organization_id AND m.user_id = $2
          WHERE w.id = $1 AND ${GUEST_WORKSPACE}
          FOR SHARE OF m`,
        [input.workspaceId, input.userId],
      );
      const organizationId = target.rows[0]?.organization_id;
      if (!organizationId) return null;
      const current = await tx.query<{ label: string | null; token_family_id: string; non_personal_sign_in: boolean }>(
        `SELECT label, token_family_id,
          (${personalColumns ? "non_personal_sign_in OR" : ""}
            provisioned_by_token_id IS NOT NULL OR desktop_exchange_challenge IS NOT NULL) AS non_personal_sign_in
          FROM token_sessions
          WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND $3 = ANY(scopes)
          FOR UPDATE`,
        [input.sessionId, input.userId, ACCOUNT_SCOPE],
      );
      const session = current.rows[0];
      if (!session) return null;
      const tokens = await this.issueTokens(tx, {
        userId: input.userId,
        organizationId,
        workspaceId: input.workspaceId,
        label: session.label,
      }, { scopes: ACCOUNT_SCOPES, nonPersonalSignIn: !personalColumns || session.non_personal_sign_in });
      await tx.query(
        `UPDATE token_sessions
            SET revoked_at = now(), revoked_reason = 'workspace_switch', updated_at = now()
          WHERE id = $1`,
        [input.sessionId],
      );
      await revokeSessionDeviceCredentials(tx, [input.sessionId]);
      await tx.query(
        "UPDATE users SET last_organization_id = $2, last_workspace_id = $3, updated_at = now() WHERE id = $1",
        [input.userId, organizationId, input.workspaceId],
      );
      return tokens;
    });
  }

  /**
   * Records a proven Relaycast node as the claimant's own (hosted Cloud's
   * claimNode). Idempotent for the same person; another owner, or ownership
   * through another workspace or a previous relay binding, is refused.
   */
  async claimNode(input: {
    workspaceId: string;
    organizationId: string;
    relaycastWorkspaceId: string;
    nodeId: string;
    nodeName: string;
    userId: string;
  }): Promise<{ nodeId: string; claimed: boolean }> {
    return this.database.transaction(async (tx) => {
      const member = await tx.query<{ role: string }>(
        `SELECT role FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2 FOR SHARE`,
        [input.organizationId, input.userId],
      );
      if (!member.rows[0] || member.rows[0].role === "guest") {
        throw new NodeClaimError(403, "Only an active member of this workspace's organization can claim its nodes.");
      }
      const existing = await tx.query<{ workspace_id: string; user_id: string; relaycast_workspace_id: string }>(
        `SELECT workspace_id, user_id, relaycast_workspace_id FROM fleet_node_owners
          WHERE (relaycast_workspace_id = $1 AND node_id = $2) OR (workspace_id = $3 AND node_id = $2)
          FOR UPDATE`,
        [input.relaycastWorkspaceId, input.nodeId, input.workspaceId],
      );
      for (const owner of existing.rows) {
        if (owner.relaycast_workspace_id !== input.relaycastWorkspaceId) {
          throw new NodeClaimError(409, "This workspace still owns that node through its previous relay. Release it first, then claim it again.");
        }
        if (owner.workspace_id !== input.workspaceId) {
          throw new NodeClaimError(409, "This node is owned through another workspace that shares its relay. Release it there first.");
        }
        if (owner.user_id === input.userId) return { nodeId: input.nodeId, claimed: false };
        throw new NodeClaimError(409, "Another person owns this node. They, or a workspace owner, must release it first.");
      }
      await tx.query(
        `INSERT INTO fleet_node_owners
          (id, workspace_id, organization_id, relaycast_workspace_id, node_id, node_name, user_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())`,
        [randomUUID(), input.workspaceId, input.organizationId, input.relaycastWorkspaceId,
          input.nodeId, input.nodeName, input.userId],
      );
      return { nodeId: input.nodeId, claimed: true };
    });
  }

  /**
   * Every claim of a node id across the install's workspaces (at most one
   * per workspace), for verifying a machine id inside token introspection.
   * Read-only.
   */
  async nodeClaimsFor(nodeId: string): Promise<Array<{ workspaceId: string; userId: string }>> {
    const result = await this.database.query<{ workspace_id: string; user_id: string }>(
      `SELECT workspace_id, user_id FROM fleet_node_owners WHERE node_id = $1`,
      [nodeId],
    );
    return result.rows.map((row) => ({ workspaceId: row.workspace_id, userId: row.user_id }));
  }

  /** Removes a node's owner: the owner themselves, or an organization owner. */
  async releaseNode(input: {
    workspaceId: string;
    organizationId: string;
    nodeId: string;
    actorUserId: string;
  }): Promise<{ released: true }> {
    return this.database.transaction(async (tx) => {
      const member = await tx.query<{ role: string }>(
        `SELECT role FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2 FOR SHARE`,
        [input.organizationId, input.actorUserId],
      );
      const role = member.rows[0]?.role;
      const existing = await tx.query<{ id: string; user_id: string }>(
        `SELECT id, user_id FROM fleet_node_owners
          WHERE workspace_id = $1 AND node_id = $2 FOR UPDATE`,
        [input.workspaceId, input.nodeId],
      );
      const owner = existing.rows[0];
      if (!owner) throw new NodeClaimError(404, "No one owns that node in this workspace.");
      if (role !== "owner" && !(role && owner.user_id === input.actorUserId)) {
        throw new NodeClaimError(403, "Only the node's owner or a workspace owner can release it.");
      }
      await tx.query("DELETE FROM fleet_node_owners WHERE id = $1", [owner.id]);
      return { released: true as const };
    });
  }

  async revoke(token: string): Promise<boolean> {
    const hash = hashSecret(token);
    return this.database.transaction(async (tx) => {
      const result = await tx.query<{ id: string }>(
        `UPDATE token_sessions AS s
            SET revoked_at = now(), revoked_reason = 'user_requested', updated_at = now()
          WHERE (access_token_hash = $1 OR refresh_token_hash = $1) AND revoked_at IS NULL
          RETURNING id`,
        [hash],
      );
      await revokeSessionDeviceCredentials(tx, result.rows.map((row) => row.id));
      return result.rows.length === 1;
    });
  }

  /** A revoke-only credential keeps its binding even when refresh rotates the sign-in pair. */
  async revokeIosSession(revocationToken: string): Promise<SessionBinding | null> {
    return this.database.transaction(async (tx) => {
      const session = (await tx.query<SessionBinding>(
        `SELECT s.id, s.user_id, s.organization_id, s.workspace_id
           FROM ios_session_revocation_credentials c JOIN token_sessions s ON s.id = c.session_id
          WHERE c.token_hash = $1`,
        [hashSecret(revocationToken)],
      )).rows[0];
      if (!session) return null;

      await lockUser(tx, session.user_id);
      await this.lockSessionParents(tx, [session.organization_id], [session.workspace_id]);
      const revoked = await tx.query(
        `UPDATE token_sessions SET revoked_at = now(), revoked_reason = 'ios_session_revoked', updated_at = now()
          WHERE id = $1 AND revoked_at IS NULL RETURNING id`,
        [session.id],
      );
      if (revoked.rows.length) await this.completeIosSessionRevocation(tx, session, "session.signed_out");
      // A retry can pick up upstream cleanup if the session revoke already committed.
      return session;
    });
  }

  /** Session management is confined to the exact native caller's own workspace and account. */
  async manageIosSessions(
    principal: Principal,
    accessToken: string,
    action: { kind: "list" } | { kind: "revoke"; sessionId: string },
  ): Promise<IosSessionManagement> {
    const { userId, organizationId, workspaceId, sessionId } = principal;
    return this.database.transaction(async (tx) => {
      // Serialize management from two phones owned by the same account. Keep
      // tenancy parents and membership ahead of either session row lock.
      await lockUser(tx, userId);
      await this.lockSessionParents(tx, [organizationId], [workspaceId]);
      const member = (await tx.query<{ role: Principal["role"] }>(
        `SELECT role FROM organization_memberships WHERE user_id = $1 AND organization_id = $2 FOR SHARE`,
        [userId, organizationId],
      )).rows[0];
      if (!member) return { kind: "unauthorized" };
      if (member.role === "guest") return { kind: "forbidden" };

      const binding = [userId, organizationId, workspaceId] as const;
      const caller = await tx.query(
        `SELECT s.id FROM token_sessions s JOIN device_authorizations d ON ${IOS_NATIVE_RECEIPT_SQL}
          WHERE s.user_id = $1 AND s.organization_id = $2 AND s.workspace_id = $3 AND s.id = $4
            AND s.revoked_at IS NULL AND s.access_token_hash = $5 AND s.access_token_expires_at > clock_timestamp()
            AND 'cli:auth' = ANY(s.scopes)
          FOR NO KEY UPDATE OF s FOR SHARE OF d`,
        [...binding, sessionId, hashSecret(accessToken)],
      );
      if (!caller.rows.length) return { kind: "unauthorized" };

      if (action.kind === "list") {
        const result = await tx.query<{
          id: string; label: string | null; created_at: Date | string; last_refreshed_at: Date | string | null;
        }>(
          `SELECT s.id, s.label, s.created_at, s.last_refreshed_at
             FROM token_sessions s JOIN device_authorizations d ON ${IOS_NATIVE_RECEIPT_SQL}
            WHERE s.user_id = $1 AND s.organization_id = $2 AND s.workspace_id = $3
              AND s.revoked_at IS NULL AND s.refresh_token_expires_at > clock_timestamp()
            ORDER BY s.created_at DESC, s.id`,
          [...binding],
        );
        await recordAudit(tx, { organizationId, workspaceId, actor: { kind: "user", userId },
          action: "session.ios_listed", target: `session=${sessionId}` });
        return { kind: "listed", sessions: result.rows.map((row) => ({
          id: row.id,
          client_kind: IOS_NATIVE_CLIENT,
          client_name: row.label ?? IOS_NATIVE_DEVICE_CLIENT_NAME,
          created_at: iso(row.created_at),
          last_refreshed_at: row.last_refreshed_at === null ? null : iso(row.last_refreshed_at),
          is_current: row.id === sessionId,
        })) };
      }

      const revoked = (await tx.query<SessionBinding>(
        `UPDATE token_sessions AS s SET revoked_at = now(), revoked_reason = 'ios_session_revoked', updated_at = now()
          WHERE s.user_id = $1 AND s.organization_id = $2 AND s.workspace_id = $3 AND s.id = $4
            AND s.revoked_at IS NULL AND s.refresh_token_expires_at > clock_timestamp()
            AND EXISTS (SELECT 1 FROM device_authorizations d WHERE ${IOS_NATIVE_RECEIPT_SQL})
          RETURNING s.id, s.user_id, s.organization_id, s.workspace_id`,
        [...binding, action.sessionId],
      )).rows[0];
      if (!revoked) return { kind: "not_found" };
      await this.completeIosSessionRevocation(tx, revoked, "session.revoked");
      return { kind: "revoked", sessionId: revoked.id };
    });
  }

  private async completeIosSessionRevocation(tx: SqlExecutor, session: SessionBinding,
    action: "session.signed_out" | "session.revoked"): Promise<void> {
    await revokeSessionDeviceCredentials(tx, [session.id]);
    await recordAudit(tx, {
      organizationId: session.organization_id,
      workspaceId: session.workspace_id,
      actor: { kind: "user", userId: session.user_id },
      action,
      target: `session=${session.id}`,
    });
  }

  /**
   * POST /cloud/api/auth/logout: ends the one browser session whose access
   * token the cookie carries. The row holds both the access and the refresh
   * hash, so both die together; the person's other sessions (other browsers,
   * CLI, Desktop, MCP grants) are untouched.
   *
   * Only a browser session is revoked (BROWSER_SESSION_SQL). A CLI, Desktop,
   * enrollment or other token presented as the cookie is left alone, so a
   * page cannot end a person's other devices by planting their token.
   *
   * The person's user lock is taken before the revoke, the lock the Cloud
   * bridge sign-in holds while it reads the signed-out fence: a bridge
   * sign-in either commits before this sign-out or sees its fence.
   *
   * Returns null when the token names no live browser session (already
   * signed out, unknown, forged, or not a browser session).
   */
  async revokeBrowserSession(accessToken: string): Promise<{
    sessionId: string;
    userId: string;
    organizationId: string;
    workspaceId: string;
  } | null> {
    const hash = hashSecret(accessToken);
    return this.database.transaction(async (tx) => {
      const owner = await tx.query<{ user_id: string }>(
        "SELECT user_id FROM token_sessions WHERE access_token_hash = $1 AND revoked_at IS NULL",
        [hash],
      );
      const userId = owner.rows[0]?.user_id;
      if (!userId) return null;
      await lockUser(tx, userId);
      const result = await tx.query<{ id: string; user_id: string; organization_id: string; workspace_id: string }>(
        `UPDATE token_sessions
            SET revoked_at = now(), revoked_reason = 'signed_out', updated_at = now()
          WHERE access_token_hash = $1 AND user_id = $2 AND revoked_at IS NULL
            AND ${BROWSER_SESSION_SQL}
          RETURNING id, user_id, organization_id, workspace_id`,
        [hash, userId, ACCOUNT_SCOPES],
      );
      const row = result.rows[0];
      if (!row) return null;
      await revokeSessionDeviceCredentials(tx, [row.id]);
      await recordAudit(tx, {
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
        actor: { kind: "user", userId: row.user_id },
        action: "session.signed_out",
        target: `session=${row.id}`,
      });
      return {
        sessionId: row.id,
        userId: row.user_id,
        organizationId: row.organization_id,
        workspaceId: row.workspace_id,
      };
    });
  }

  /**
   * Revokes every live session of a person (browser, CLI and Desktop token
   * sessions, and MCP OAuth grants) and deletes the Desktop relay identity
   * tokens they synced, e.g. after a password reset. Workspace API keys
   * belong to the workspace, and person messaging identities
   * (person_identities, the person's human agent per workspace)
   * are not sessions, so neither is touched.
   */
  async revokeAllForUser(
    executor: SqlExecutor,
    userId: string,
    reason: string,
    /** One sign-in (token family) to leave signed in: the one that changed the password. */
    keepTokenFamilyId: string | null = null,
  ): Promise<{ sessions: number; mcpGrants: number; desktopRelayIdentities: number }> {
    // The user lock comes first, before any row is changed: it is the lock
    // order (identity, user, organizations in id order) every writer of
    // this person's sessions and grants follows, so nothing for this person
    // commits between the session UPDATE and the grant revocation below.
    await lockUser(executor, userId);
    const sessions = await executor.query<{ id: string }>(
      `UPDATE token_sessions
          SET revoked_at = now(), revoked_reason = $2, updated_at = now()
        WHERE user_id = $1 AND revoked_at IS NULL
          AND ($3::uuid IS NULL OR token_family_id <> $3::uuid)
        RETURNING id`,
      [userId, reason, keepTokenFamilyId],
    );
    await revokeSessionDeviceCredentials(executor, sessions.rows.map((row) => row.id));
    // The web device is shared by all of the person's browser sessions, so it
    // has no session binding; ending every session ends it too.
    await executor.query(
      `UPDATE person_device_credentials
          SET revoked_at = now(), upstream_revoked_at = NULL, updated_at = now()
        WHERE user_id = $1 AND session_id IS NULL AND revoked_at IS NULL`,
      [userId],
    );
    // Desktop relay identity tokens let the MCP endpoint act as the person's
    // Desktop agents. They are deleted (the table has no revoked state), so
    // this server stops using them; Desktop syncs them again after the
    // person signs in. The Relaycast-issued tokens themselves are not
    // revoked at Relaycast (no revocation path exists for them here).
    const desktopRelayIdentities = await executor.query<{ id: string }>(
      "DELETE FROM desktop_relay_identities WHERE user_id = $1 RETURNING id",
      [userId],
    );
    const spawnedClaudeActors = await executor.query<{ agent_id: string }>(
      "DELETE FROM spawned_claude_actors WHERE user_id = $1 RETURNING agent_id",
      [userId],
    );
    const spawnedDesktopActors = await executor.query<{ agent_id: string }>(
      "DELETE FROM spawned_desktop_actors WHERE user_id = $1 RETURNING agent_id",
      [userId],
    );
    // MCP OAuth grants go through the MCP store's revoker so each grant's
    // session family ends and a revocation tombstone (Relaycast teardown)
    // commits with it. That revoker needs user->org locks, taken in the
    // tenancy lock order (user above, then organizations in id order).
    const organizations = await executor.query<{ organization_id: string }>(
      `SELECT DISTINCT organization_id FROM mcp_oauth_grants
        WHERE user_id = $1 AND revoked_at IS NULL ORDER BY organization_id`,
      [userId],
    );
    for (const { organization_id } of organizations.rows) await lockOrganization(executor, organization_id);
    const grants = await executor.query<{ id: string }>(
      `SELECT id FROM mcp_oauth_grants WHERE user_id = $1 AND revoked_at IS NULL ORDER BY id`,
      [userId],
    );
    const now = new Date();
    let mcpGrants = 0;
    for (const { id } of grants.rows) {
      if (await revokeMcpOAuthGrantRows(executor, id, reason, now)) mcpGrants += 1;
    }
    return { sessions: sessions.rows.length, mcpGrants, desktopRelayIdentities: desktopRelayIdentities.rows.length + spawnedDesktopActors.rows.length + spawnedClaudeActors.rows.length };
  }

  /**
   * Ends what a person approved but nobody has collected yet: device and
   * browser authorizations approved by them (CLI, Desktop, dashboard) become
   * expired, and unredeemed MCP OAuth authorization codes are voided. Run
   * with revokeAllForUser so a credential change leaves no way back in.
   */
  async voidPendingAuthorizationsForUser(executor: SqlExecutor, userId: string): Promise<{ deviceAuthorizations: number; mcpCodes: number }> {
    const devices = await executor.query<{ id: string }>(
      `UPDATE device_authorizations
          SET status = 'expired', updated_at = now()
        WHERE approved_by_user_id = $1 AND status = 'approved'
        RETURNING id`,
      [userId],
    );
    // Expired, not consumed: redeeming a consumed code is treated as a
    // replay, which is a different path. The MCP store's membership
    // departure hooks void codes the same way.
    const codes = await executor.query<{ code_hash: string }>(
      `UPDATE mcp_oauth_authorization_codes
          SET expires_at = now()
        WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > now()
        RETURNING code_hash`,
      [userId],
    );
    return { deviceAuthorizations: devices.rows.length, mcpCodes: codes.rows.length };
  }

  /**
   * A credential change (the person changed their own password): ends every
   * session, MCP grant and pending authorization of the person except the
   * calling sign-in (keepTokenFamilyId), including one a concurrent device
   * poll, Desktop handoff exchange or enrollment-key exchange is issuing at
   * this moment. It also revokes every unrevoked Desktop enrollment key bound
   * to the person (self- or admin-minted), so none can mint a session later.
   * Workspace tokens of other purposes are not bound to a person and stay.
   *
   * Such an issuer holds a row lock (the device_authorizations row, or the
   * handoff token_sessions row, or the workspace_api_tokens key row) while it
   * inserts its new session. Keys are revoked first (waiting on a key
   * exchange in flight), then the first pass cannot see an uncommitted poll or
   * handoff insert; voiding the approvals waits on those row locks, so by the
   * time it returns every racing issuer has either committed (its session is
   * visible) or will find the approval expired, the handoff revoked or the key
   * revoked once it gets the lock. The second
   * pass, a new statement, revokes whatever the racers committed. The lock
   * order is key rows, then sessions and grants, then device rows: the same
   * key-before-session order as an explicit key revocation
   * (ApiTokenStore.revokeIn), and no conflict with a poll (grant, then device
   * row) or a key exchange (key row only; the user and identity locks are
   * advisory and neither takes them).
   */
  async revokeForCredentialChange(
    tx: SqlExecutor,
    userId: string,
    reason: string,
    keepTokenFamilyId: string | null,
  ): Promise<{ sessions: number; mcpGrants: number; desktopRelayIdentities: number; deviceAuthorizations: number; mcpCodes: number; enrollmentKeys: number }> {
    // The user lock before any row (lock order: src/tenancy.ts): membership
    // removal holds it while its hook revokes this person's enrollment keys,
    // so taking a key row first and the user lock second (inside
    // revokeAllForUser) would deadlock against a removal.
    await lockUser(tx, userId);
    // Keys first: ApiTokenStore.revokeIn locks a key row, then the sessions it
    // provisioned. Taking sessions before keys here would deadlock against it.
    const keys = await tx.query<{ id: string }>(
      `UPDATE workspace_api_tokens
          SET revoked_at = now(), revoked_by_user_id = $1
        WHERE user_id = $1 AND purpose = 'desktop-enrollment' AND revoked_at IS NULL
        RETURNING id`,
      [userId],
    );
    const first = await this.revokeAllForUser(tx, userId, reason, keepTokenFamilyId);
    const pending = await this.voidPendingAuthorizationsForUser(tx, userId);
    const second = await this.revokeAllForUser(tx, userId, reason, keepTokenFamilyId);
    return {
      sessions: first.sessions + second.sessions,
      mcpGrants: first.mcpGrants + second.mcpGrants,
      desktopRelayIdentities: first.desktopRelayIdentities + second.desktopRelayIdentities,
      ...pending,
      enrollmentKeys: keys.rows.length,
    };
  }

  private async upsertUser(
    tx: SqlExecutor,
    emailInput: string,
    nameInput: string,
  ): Promise<{ id: string; email: string; name: string }> {
    const email = normalizeEmail(emailInput);
    const name = cleanName(nameInput, "name");
    // Multi mode: a person's name is global across organizations, so only an
    // insert sets it; an existing row keeps the name its owner chose.
    const result = await tx.query<{ id: string; email: string; name: string }>(
      this.tenancy === "multi"
        ? `INSERT INTO users (id, email, name) VALUES ($1, $2, $3)
           ON CONFLICT (email) DO UPDATE SET email = users.email
           RETURNING id, email, name`
        : `INSERT INTO users (id, email, name) VALUES ($1, $2, $3)
           ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name, updated_at = now()
           RETURNING id, email, name`,
      [randomUUID(), email, name],
    );
    return result.rows[0]!;
  }

  private async requireOrganization(
    executor: SqlExecutor,
    organizationId: string,
  ): Promise<void> {
    const result = await executor.query<{ id: string }>(
      `SELECT id
         FROM organizations
        WHERE id = $1
        FOR UPDATE`,
      [organizationId],
    );
    if (result.rows.length !== 1) {
      throw new OrganizationBoundaryError("Organization does not exist");
    }
  }

  /**
   * bootstrap-signup lane: a browser session (OIDC or email-link sign-in)
   * issued inside the caller's transaction, after it resolved the membership.
   */
  async issueBrowserSession(
    tx: SqlExecutor,
    input: { userId: string; organizationId: string; workspaceId: string; label: string },
  ): Promise<IssuedTokens> {
    return this.issueTokens(tx, input, { scopes: ACCOUNT_SCOPES });
  }

  /**
   * A one-use, ~60 s access token with which Control itself asks relaygate to
   * check a launch on the launching person's behalf (POST /v1/check). Revoked
   * right after the check. Only the access token is returned.
   */
  async issueLaunchCheckSession(input: {
    userId: string;
    organizationId: string;
    workspaceId: string;
  }): Promise<{ accessToken: string }> {
    const issued = await this.database.transaction((tx) =>
      this.issueTokens(tx, { ...input, label: "relay-launch-check" }, {
        scopes: LAUNCH_CHECK_SCOPES,
        useTransactionTime: true,
        accessTtlMs: LAUNCH_CHECK_TTL_MS,
        refreshTtlMs: LAUNCH_CHECK_TTL_MS,
      }),
    );
    return { accessToken: issued.accessToken };
  }

  private async issueTokens(
    tx: SqlExecutor,
    input: {
      userId: string;
      organizationId: string;
      workspaceId: string;
      label: string | null;
    },
    options: {
      scopes: readonly string[];
      useTransactionTime?: true;
      accessTtlMs?: number;
      refreshTtlMs?: number;
      tokenFamilyId?: string;
      desktopExchangeChallenge?: string;
      desktopHostName?: string;
      desktopVerified?: boolean;
      /** A desktop-enrollment key's id (token_sessions.provisioned_by_token_id). */
      provisionedByTokenId?: string;
      nonPersonalSignIn?: boolean;
    },
  ): Promise<IssuedTokens> {
    const personalColumns = await this.sharePersonalOriginAvailable(tx);
    const context = await tx.query<{ valid: boolean; issued_at: Date | string }>(
      `SELECT true AS valid, now() AS issued_at
         FROM organizations o
         JOIN organization_memberships m
           ON m.organization_id = o.id AND m.user_id = $2
         JOIN workspaces w
           ON w.organization_id = o.id AND w.id = $3
        WHERE o.id = $1`,
      [input.organizationId, input.userId, input.workspaceId],
    );
    if (!context.rows[0]?.valid) {
      throw new OrganizationBoundaryError(
        "Token context is not part of this installation",
      );
    }
    const sessionId = randomUUID();
    const accessToken = opaqueToken("sh_at_");
    const refreshToken = opaqueToken("sh_rt_");
    // A launch check is measured from token_sessions.created_at, which
    // defaults to PostgreSQL transaction time even after a slow admission.
    const issuedAt = options.useTransactionTime ? new Date(context.rows[0].issued_at).getTime() : Date.now();
    const accessExpires = new Date(issuedAt + (options.accessTtlMs ?? ACCESS_TOKEN_TTL_MS));
    const refreshExpires = new Date(issuedAt + (options.refreshTtlMs ?? REFRESH_TOKEN_TTL_MS));
    await tx.query(
      `INSERT INTO token_sessions
        (id, token_family_id, user_id, organization_id, workspace_id, label, scopes,
         access_token_hash, refresh_token_hash, access_token_expires_at, refresh_token_expires_at,
         desktop_exchange_challenge, desktop_host_name, desktop_verified_at,
         provisioned_by_token_id${personalColumns ? ", non_personal_sign_in" : ""})
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
               CASE WHEN $14::boolean THEN now() ELSE NULL END, $15${personalColumns ? ", $16" : ""})`,
      [
        sessionId,
        options.tokenFamilyId ?? randomUUID(),
        input.userId,
        input.organizationId,
        input.workspaceId,
        input.label,
        [...options.scopes],
        hashSecret(accessToken),
        hashSecret(refreshToken),
        accessExpires,
        refreshExpires,
        options.desktopExchangeChallenge ?? null,
        options.desktopHostName ?? null,
        options.desktopVerified === true,
        options.provisionedByTokenId ?? null,
        ...(personalColumns ? [options.nonPersonalSignIn === true] : []),
      ],
    );
    return {
      sessionId,
      accessToken,
      accessTokenExpiresAt: accessExpires.toISOString(),
      refreshToken,
      refreshTokenExpiresAt: refreshExpires.toISOString(),
      scopes: [...options.scopes],
    };
  }
}
