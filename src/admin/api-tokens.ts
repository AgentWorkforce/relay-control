import { randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { hashSecret, opaqueToken } from "../crypto.js";
import { normalizedOrigin } from "../auth/introspect.js";
import { normalizeEmailAddress } from "../identity/config.js";
import { NODE_ID_PATTERN, revokeSessionDeviceCredentials } from "../store.js";
import { lockIdentity, lockOrganization } from "../tenancy.js";
import { iso, recordAudit, type AuditActor } from "./audit.js";
import { agentNameError, RESERVED_AGENT_NAMES } from "../mcp/oauth/agent-name.js";
import { isReservedClientName } from "../reserved-client-names.js";

export const API_TOKEN_PREFIX = "sh_wk_";
/**
 * Desktop enrollment keys (docs/identity.md, "Desktop enrollment keys"). Never
 * `sh_wk_`: every bearer gate and introspection refuse this prefix by its
 * shape, without a lookup. Only POST /api/v1/auth/enrollment/token reads it.
 */
export const ENROLLMENT_KEY_PREFIX = "sh_ek_";
export const MAX_API_TOKEN_EXPIRY_DAYS = 365;
export const MAX_ENROLLMENT_KEY_EXPIRY_DAYS = 30;
export const DEFAULT_ENROLLMENT_KEY_EXPIRY_DAYS = 7;
/** The database bound on workspace_api_tokens.max_uses (migration 0074). */
export const ENROLLMENT_KEY_MAX_USES_LIMIT = 500;

/**
 * Operator ceilings on desktop-enrollment keys (docs/identity.md, "Desktop
 * enrollment keys"), read from the environment on every mint so tests can
 * override them through process.env. Each value is parsed strictly: anything
 * but a positive decimal integer falls back to the default.
 * - SELFHOST_ENROLLMENT_MAX_USES (default 50, clamped to 1..500): the largest
 *   `maxUses` a mint may ask for.
 * - SELFHOST_ENROLLMENT_MAX_DAYS (default 30): the longest `expiryDays` of a
 *   single-use key (max_uses = 1).
 * - SELFHOST_ENROLLMENT_MULTI_USE_MAX_DAYS (default 90): the longest
 *   `expiryDays` of a multi-use key (max_uses > 1).
 * - SELFHOST_ENROLLMENT_SELF_MINT_MAX_DAYS (default 7): the default and
 *   longest `expiryDays` of a member self-minted key (POST
 *   /api/v1/me/enrollment-keys), never above SELFHOST_ENROLLMENT_MAX_DAYS.
 * Day ceilings are clamped to MAX_API_TOKEN_EXPIRY_DAYS.
 */
export type EnrollmentLimits = {
  maxUses: number;
  maxDays: number;
  multiUseMaxDays: number;
  selfMintMaxDays: number;
};

function positiveIntegerEnv(value: string | undefined, fallback: number, max: number): number {
  const trimmed = value?.trim();
  if (!trimmed || !/^[0-9]+$/.test(trimmed)) return fallback;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1) return fallback;
  return Math.min(parsed, max);
}

export function enrollmentLimits(env: NodeJS.ProcessEnv = process.env): EnrollmentLimits {
  return {
    maxUses: positiveIntegerEnv(env.SELFHOST_ENROLLMENT_MAX_USES, 50, ENROLLMENT_KEY_MAX_USES_LIMIT),
    maxDays: positiveIntegerEnv(env.SELFHOST_ENROLLMENT_MAX_DAYS, 30, MAX_API_TOKEN_EXPIRY_DAYS),
    multiUseMaxDays: positiveIntegerEnv(env.SELFHOST_ENROLLMENT_MULTI_USE_MAX_DAYS, 90, MAX_API_TOKEN_EXPIRY_DAYS),
    selfMintMaxDays: positiveIntegerEnv(env.SELFHOST_ENROLLMENT_SELF_MINT_MAX_DAYS, 7, MAX_API_TOKEN_EXPIRY_DAYS),
  };
}

/**
 * Member self-mint of desktop enrollment keys (POST /api/v1/me/enrollment-keys):
 * unexchanged keys (use_count 0, live, unexpired) one person may hold in an
 * organization, admin- and self-minted keys together.
 */
export const MAX_UNEXCHANGED_ENROLLMENT_KEYS = 5;
/** The label of a self-minted enrollment key when the body names none. */
export const SELF_MINTED_ENROLLMENT_KEY_LABEL = "Desktop self-renewal";

/** Member self-mint (gate-only): longest and default relay-node token lifetime. */
export const MAX_SELF_MINTED_RELAY_NODE_EXPIRY_DAYS = 90;
/** Member self-mint: live relay-node tokens one person may hold in a workspace. */
export const MAX_SELF_MINTED_RELAY_NODE_TOKENS = 3;

/** Mirrors hosted lib/auth/api-token-types.ts, plus self-host runtime scopes. */
export const API_TOKEN_PURPOSE_SCOPES = {
  "agent-runtime": ["runtime:env:read", "runtime:integrations:read"],
  workflow: [
    "flows:listeners:write",
    "workflow:invoke:read",
    "workflow:invoke:write",
    "workflow:runs:read",
    "workflow:logs:read",
    "runtime:env:read",
    "runtime:integrations:read",
  ],
  deployment: ["deployments:ci:read", "deployments:ci:write"],
  /**
   * Presented by an agent to relayfile, which verifies it through
   * POST /internal/v1/auth/introspect. Never carries admin scopes.
   */
  "relayfile-agent": ["fs:read", "fs:write", "sync:read", "sync:trigger"],
  /**
   * Presented by an operator service (Backend, Cloud) to RelayHistory, which
   * verifies it through introspection as a `service` principal.
   */
  "acquisition-operator": ["acquisition:operate"],
  /**
   * Presented by an agent-relay-node host to this service's /relay-node/v1
   * broker (docs/relay-node-credential.md) instead of the workspace's
   * Relaycast key. Bound to one node name; never passes the /api/v1 gate.
   */
  "relay-node": ["relay:workspace:read", "relay:nodes:read", "relay:nodes:enroll", "relay:agents:read"],
  /**
   * An `sh_ek_` key bound to one member, exchanged up to its max_uses times
   * for device sessions (POST /api/v1/auth/enrollment/token). The key is never a
   * bearer, so it carries no scopes; the session it yields carries the
   * device scopes.
   */
  "desktop-enrollment": [],
  /**
   * An `sh_wk_` token an MDM script or admin terminal presents to mint,
   * list and revoke its own desktop-enrollment keys without a device
   * sign-in. Accepted only by the three deployment-api-tokens routes
   * (authenticateEnrollmentOperator); every other gate refuses it.
   */
  "enrollment-operator": ["enrollment:mint"],
  /**
   * An `sh_wk_` token that acts as one named agent of the workspace on the
   * hosted MCP server's Relay messaging tools, and nowhere else
   * (docs/identity.md, "Workspace agent identity tokens"). Only the MCP
   * shared-sessions route admits it (authenticateAgentIdentity); every other
   * gate refuses it, and introspection authorizes no service scope for it.
   */
  "agent-identity": ["relay:agent"],
} as const satisfies Record<string, readonly string[]>;

export type ApiTokenPurpose = keyof typeof API_TOKEN_PURPOSE_SCOPES;

export const RELAYFILE_AGENT_PURPOSE = "relayfile-agent" satisfies ApiTokenPurpose;
export const ACQUISITION_OPERATOR_PURPOSE = "acquisition-operator" satisfies ApiTokenPurpose;
export const RELAY_NODE_PURPOSE = "relay-node" satisfies ApiTokenPurpose;

/** The token `t` was self-minted: its mint is audited so, and nothing on the row itself tells it from an admin's. */
const SELF_MINTED = `EXISTS (SELECT 1 FROM admin_audit_events a
   WHERE a.workspace_id = t.workspace_id AND a.action = 'relay_node.token.self_minted'
     AND a.target LIKE t.id::text || ' %')`;

/**
 * A relay-node token `t` (workspace `w`) that the broker and the node socket
 * accept. A self-minted one is its creator's own: it works only while they are
 * a member, whichever way the membership ended. An admin-minted one belongs to
 * the workspace.
 */
export const LIVE_RELAY_NODE_TOKEN = `t.purpose = '${RELAY_NODE_PURPOSE}' AND t.revoked_at IS NULL
   AND (t.expires_at IS NULL OR t.expires_at > now())
   AND (EXISTS (SELECT 1 FROM organization_memberships m
                 WHERE m.organization_id = w.organization_id AND m.user_id = t.created_by_user_id AND m.role <> 'guest')
        OR NOT ${SELF_MINTED})`;
export const DESKTOP_ENROLLMENT_PURPOSE = "desktop-enrollment" satisfies ApiTokenPurpose;
export const ENROLLMENT_OPERATOR_PURPOSE = "enrollment-operator" satisfies ApiTokenPurpose;
export const AGENT_IDENTITY_PURPOSE = "agent-identity" satisfies ApiTokenPurpose;
/** The one scope an agent-identity token carries. */
export const AGENT_IDENTITY_SCOPE = "relay:agent";
/** Longest agent identity name, after trimming. */
export const AGENT_IDENTITY_NAME_MAX_LENGTH = 64;
/** Default lifetime of an agent-identity token; it may never be non-expiring. */
export const DEFAULT_AGENT_IDENTITY_EXPIRY_DAYS = 90;
/** The one desktop-enrollment consent value (docs/identity.md, "MCP consent"). */
export const ENROLLMENT_MCP_CONSENT_ADMIN = "admin";
/** The one desktop-enrollment policy consent value: sessions it provisions are managed. */
export const ENROLLMENT_POLICY_CONSENT_ADMIN = "admin";

export class ApiTokenError extends Error {
  /** When set, the response carries `Retry-After` with this many seconds. */
  readonly retryAfterSeconds?: number;

  constructor(readonly status: number, readonly code: string, message: string, retryAfterSeconds?: number) {
    super(message);
    this.name = "ApiTokenError";
    if (retryAfterSeconds !== undefined) this.retryAfterSeconds = retryAfterSeconds;
  }
}

/**
 * Reads the workspace's Relaycast roster for an agent-identity mint: "free"
 * when the workspace has no Relaycast binding, no roster agent has the name,
 * or the roster agent is the one `ownerRef` registered; "held" when any other
 * agent has it. Throws when the roster cannot be read. It must not provision
 * a Relaycast binding.
 */
export type AgentIdentityRosterCheck = (
  workspaceId: string,
  agentName: string,
  ownerRef: string | null,
) => Promise<"free" | "held">;

/** Owner reference an agent identity registers its Relay participant under. */
export function agentIdentityOwnerRef(identityId: string): string {
  return `agent-identity:${identityId}`;
}

export type ApiTokenRecord = {
  id: string;
  label: string;
  purpose: ApiTokenPurpose;
  scopes: string[];
  tokenPrefix: string;
  createdBy: { id: string; name: string | null; email: string | null } | null;
  createdAt: string;
  accessTokenExpiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  /**
   * `exchanged`: a spent desktop-enrollment key, i.e. useCount reached
   * maxUses (revoked wins over it, it wins over expired).
   */
  status: "active" | "expired" | "revoked" | "exchanged";
  /**
   * relayfile-agent: the agent the token speaks for; relay-node: the node
   * name (same value as nodeName); agent-identity: the workspace agent the
   * token acts as; else null.
   */
  agent_name: string | null;
  /** relay-node only: the node the token is bound to; else null. */
  nodeName: string | null;
  /** relayfile-agent and acquisition-operator: the normalized audience origin; else null. */
  aud: string | null;
  /** desktop-enrollment only: the member the key signs in; else null. */
  userId: string | null;
  userEmail: string | null;
  /** desktop-enrollment only: "admin" when the minting admin granted MCP consent; else null. */
  mcpConsent: "admin" | null;
  /**
   * desktop-enrollment only: when the latest exchange happened, and for which
   * host; once the key is spent, the last exchange.
   */
  exchangedAt: string | null;
  exchangedHostName: string | null;
  /** desktop-enrollment: exchanges the key allows (1 = single-use); 1 on other purposes. */
  maxUses: number;
  /** desktop-enrollment: exchanges so far; 0 on other purposes. */
  useCount: number;
  /** desktop-enrollment only: "admin" when its sessions are managed; else null. */
  policyConsent: "admin" | null;
  /** desktop-enrollment only: the enrollment-operator token that minted the key; else null. */
  mintedByTokenId: string | null;
};

export type ApiTokenPrincipal = {
  tokenId: string;
  workspaceId: string;
  organizationId: string;
  scopes: string[];
};

/** A live enrollment-operator token, as the deployment-api-tokens routes see it. */
export type EnrollmentOperatorPrincipal = {
  tokenId: string;
  workspaceId: string;
  organizationId: string;
};

/** A live relay-node token, as the /relay-node/v1 broker sees it. */
export type RelayNodePrincipal = {
  tokenId: string;
  workspaceId: string;
  organizationId: string;
  nodeName: string;
};

/** A live agent-identity token, as the hosted MCP route sees it. */
export type AgentIdentityPrincipal = {
  tokenId: string;
  workspaceId: string;
  workspaceName: string;
  organizationId: string;
  organizationName: string;
  /** The agent_identities row: stable across token rotation. */
  agentIdentityId: string;
  /** The identity's name as minted (case preserved). */
  agentName: string;
};

/**
 * Name prefixes the hosted MCP relay tools give their own participants: the
 * owner's launcher (launcherName) and Cursor cloud agent runs
 * (cursorCloudParticipantName). An agent identity never takes one.
 */
const RESERVED_AGENT_NAME_PREFIXES = ["launcher-", "cursor-cloud-"];

/**
 * Why an agent identity name is refused, or null when it is accepted. The name
 * is trimmed, at most 64 characters, passes the Relay agent-name rules, and is
 * none of the reserved Relay names in any letter case, and does not start
 * with a prefix the relay tools give their own participants.
 */
export function agentIdentityNameError(value: unknown): string | null {
  if (typeof value !== "string") return "agentName is required.";
  const name = value.trim();
  if (!name) return "agentName is required.";
  if (name.length > AGENT_IDENTITY_NAME_MAX_LENGTH) return `agentName must be at most ${AGENT_IDENTITY_NAME_MAX_LENGTH} characters.`;
  const relayError = agentNameError(name);
  if (relayError) return `Invalid agentName: ${relayError}`;
  const lower = name.toLowerCase();
  for (const reserved of RESERVED_AGENT_NAMES) {
    if (reserved.toLowerCase() === lower) return "Invalid agentName: That name is reserved. Pick another.";
  }
  if (RESERVED_AGENT_NAME_PREFIXES.some(prefix => lower.startsWith(prefix))) return "Invalid agentName: That name is reserved. Pick another.";
  if (isReservedClientName(name)) return "Invalid agentName: That name is reserved. Pick another.";
  return null;
}

type Row = {
  id: string;
  label: string;
  purpose: ApiTokenPurpose;
  scopes: string[];
  token_prefix: string;
  created_by_user_id: string | null;
  creator_name: string | null;
  creator_email: string | null;
  created_at: Date | string;
  expires_at: Date | string | null;
  last_used_at: Date | string | null;
  revoked_at: Date | string | null;
  agent_name: string | null;
  aud: string | null;
  user_id: string | null;
  user_email: string | null;
  mcp_consent: "admin" | null;
  exchanged_at: Date | string | null;
  exchanged_host_name: string | null;
  max_uses: number;
  use_count: number;
  policy_consent: "admin" | null;
  minted_by_token_id: string | null;
};

/** What introspection needs to judge a presented sh_wk_ token. */
export type ApiTokenIntrospection = {
  tokenId: string;
  workspaceId: string;
  cloudRelayWorkspaceId: string | null;
  organizationId: string;
  purpose: ApiTokenPurpose;
  scopes: string[];
  agentName: string | null;
  aud: string | null;
  createdAt: Date;
  expiresAt: Date | null;
  revoked: boolean;
  expired: boolean;
};

function toRecord(row: Row): ApiTokenRecord {
  const expired = row.expires_at !== null && Date.parse(iso(row.expires_at)) <= Date.now();
  return {
    id: row.id,
    label: row.label,
    purpose: row.purpose,
    scopes: row.scopes,
    tokenPrefix: row.token_prefix,
    createdBy: row.created_by_user_id
      ? { id: row.created_by_user_id, name: row.creator_name, email: row.creator_email }
      : null,
    createdAt: iso(row.created_at),
    accessTokenExpiresAt: row.expires_at ? iso(row.expires_at) : null,
    lastUsedAt: row.last_used_at ? iso(row.last_used_at) : null,
    revokedAt: row.revoked_at ? iso(row.revoked_at) : null,
    status: row.revoked_at
      ? "revoked"
      : row.purpose === DESKTOP_ENROLLMENT_PURPOSE && Number(row.use_count) >= Number(row.max_uses)
        ? "exchanged"
        : expired ? "expired" : "active",
    agent_name: row.agent_name,
    nodeName: row.purpose === RELAY_NODE_PURPOSE ? row.agent_name : null,
    aud: row.aud,
    userId: row.user_id,
    userEmail: row.user_email,
    mcpConsent: row.mcp_consent,
    exchangedAt: row.exchanged_at ? iso(row.exchanged_at) : null,
    exchangedHostName: row.exchanged_host_name,
    maxUses: Number(row.max_uses),
    useCount: Number(row.use_count),
    policyConsent: row.policy_consent,
    mintedByTokenId: row.minted_by_token_id,
  };
}

const SELECT = `SELECT t.id, t.label, t.purpose, t.scopes, t.token_prefix, t.created_by_user_id,
         u.name AS creator_name, u.email AS creator_email, t.created_at, t.expires_at,
         t.last_used_at, t.revoked_at, t.agent_name, t.aud, t.user_id, bu.email AS user_email,
         t.mcp_consent, t.exchanged_at, t.exchanged_host_name,
         t.max_uses, t.use_count, t.policy_consent, t.minted_by_token_id
    FROM workspace_api_tokens t
    LEFT JOIN users u ON u.id = t.created_by_user_id
    LEFT JOIN users bu ON bu.id = t.user_id`;

/** A desktop-enrollment key as its bound member sees it (GET /api/v1/me/enrollment-keys). */
export type EnrollmentKeySummary = {
  id: string;
  label: string;
  status: ApiTokenRecord["status"];
  mcpConsent: "admin" | null;
  /** "admin" when the sessions the key provisions are managed; else null. */
  policyConsent: "admin" | null;
  /** Exchanges the key allows (1 = single-use) and exchanges so far. */
  maxUses: number;
  useCount: number;
  createdAt: string;
  expiresAt: string | null;
  exchangedAt: string | null;
  exchangedHostName: string | null;
  mintedBy: { id: string; name: string | null } | null;
};

function toEnrollmentKeySummary(record: ApiTokenRecord): EnrollmentKeySummary {
  return {
    id: record.id,
    label: record.label,
    status: record.status,
    mcpConsent: record.mcpConsent,
    policyConsent: record.policyConsent,
    maxUses: record.maxUses,
    useCount: record.useCount,
    createdAt: record.createdAt,
    expiresAt: record.accessTokenExpiresAt,
    exchangedAt: record.exchangedAt,
    exchangedHostName: record.exchangedHostName,
    mintedBy: record.createdBy ? { id: record.createdBy.id, name: record.createdBy.name } : null,
  };
}

export type CreateApiTokenInput = {
  workspaceId: string;
  organizationId: string;
  label: unknown;
  purpose: unknown;
  expiryDays: unknown;
  neverExpires: unknown;
  agentName?: unknown;
  /** relay-node only (the body's `nodeName`); refused for every other purpose. */
  nodeName?: unknown;
  aud?: unknown;
  /** Any value here (the body's `scope` or `scopes`) is refused. */
  scope?: unknown;
  scopes?: unknown;
  /** desktop-enrollment only (required there): the member the key signs in. */
  email?: unknown;
  /** desktop-enrollment only: "admin" makes the exchanged session Desktop-verified. */
  mcpConsent?: unknown;
  /** desktop-enrollment only: exchanges allowed, 1 (default) to enrollmentLimits().maxUses. */
  maxUses?: unknown;
  /** desktop-enrollment only: "admin" makes every session the key provisions managed. */
  policyConsent?: unknown;
  /**
   * desktop-enrollment only: the enrollment-operator token minting the key
   * (its actor is then `{kind: "token"}`); refused for every other purpose.
   */
  mintedByTokenId?: string;
  actor: MintActor;
};

/** Who mints or revokes: a signed-in owner/admin, or an enrollment-operator token. */
export type MintActor = AuditActor & { kind: "user" | "token" };

export class ApiTokenStore {
  /**
   * `audiences` lists the normalized origins introspection accepts (empty while
   * introspection is disabled); a relayfile-agent or acquisition-operator
   * token's aud must be one.
   */
  constructor(
    private readonly database: Database,
    private readonly audiences: () => string[] = () => [],
  ) {}

  /**
   * The newest 100 tokens of a workspace, optionally of one purpose (so
   * mass-minted enrollment keys cannot push other tokens off the list) and
   * optionally only those one enrollment-operator token minted.
   */
  async list(
    workspaceId: string,
    purpose?: ApiTokenPurpose,
    mintedByTokenId?: string,
  ): Promise<ApiTokenRecord[]> {
    const result = await this.database.query<Row>(
      `${SELECT} WHERE t.workspace_id = $1 AND ($2::text IS NULL OR t.purpose = $2)
          AND ($3::uuid IS NULL OR t.minted_by_token_id = $3)
        ORDER BY t.created_at DESC LIMIT 100`,
      [workspaceId, purpose ?? null, mintedByTokenId ?? null],
    );
    return result.rows.map(toRecord);
  }

  /**
   * Mints one token in its own transaction; see createIn. With `agentRoster`,
   * an agent-identity mint first checks the workspace's Relaycast roster for
   * the name, outside the transaction: a name another agent holds is refused
   * with 409 name_taken, and an unreadable roster with 503 relay_unavailable
   * (Retry-After 5), both before anything is written.
   *
   * The check and the mint are not atomic: an agent can register the name
   * on the roster between the two. The join-time refusal (a roster agent the
   * identity does not own is never attached) is the backstop.
   */
  async create(
    input: CreateApiTokenInput,
    options: { agentRoster?: AgentIdentityRosterCheck } = {},
  ): Promise<ApiTokenRecord & { accessToken: string }> {
    if (options.agentRoster && input.purpose === AGENT_IDENTITY_PURPOSE && agentIdentityNameError(input.agentName) === null) {
      await this.checkAgentRoster(input.workspaceId, (input.agentName as string).trim(), options.agentRoster);
    }
    return this.database.transaction((tx) => this.createIn(tx, input));
  }

  /**
   * The roster half of create(). An existing identity (case-blind) is looked
   * up by the letter case of its first mint and counts its own roster agent
   * as free, so rotation after the identity joined still mints.
   */
  private async checkAgentRoster(
    workspaceId: string,
    agentName: string,
    roster: AgentIdentityRosterCheck,
  ): Promise<void> {
    const existing = await this.database.query<{ id: string; agent_name: string }>(
      `SELECT id, agent_name FROM agent_identities
        WHERE workspace_id = $1 AND lower(agent_name) = lower($2)`,
      [workspaceId, agentName],
    );
    const identity = existing.rows[0];
    let held: "free" | "held";
    try {
      held = await roster(
        workspaceId,
        identity?.agent_name ?? agentName,
        identity ? agentIdentityOwnerRef(identity.id) : null,
      );
    } catch {
      throw new ApiTokenError(
        503,
        "relay_unavailable",
        "The workspace's Relay roster could not be read, so the agent name could not be checked. Try again shortly.",
        5,
      );
    }
    if (held === "held") {
      throw new ApiTokenError(409, "name_taken", "That agent name is already used by an agent on this workspace's Relay.");
    }
  }

  /**
   * Validates, inserts and audits one token on the caller's executor, so a
   * caller can mint inside its own transaction (Factory acquisition
   * enrollment). The plaintext `accessToken` is returned once and is never
   * stored or audited.
   */
  async createIn(
    tx: SqlExecutor,
    input: CreateApiTokenInput,
  ): Promise<ApiTokenRecord & { accessToken: string }> {
    const agentIdentity = input.purpose === AGENT_IDENTITY_PURPOSE;
    if (agentIdentity) {
      const nameError = agentIdentityNameError(input.agentName);
      if (nameError) throw new ApiTokenError(400, "invalid_request", nameError);
      // The label is optional for an agent identity token: it defaults to the name.
      if (input.label === undefined || input.label === null) input = { ...input, label: (input.agentName as string).trim() };
    }
    if (typeof input.label !== "string" || !input.label.trim() || input.label.trim().length > 128) {
      throw new ApiTokenError(400, "invalid_request", "label must be 1-128 characters");
    }
    const label = input.label.replace(/[\p{C}]/gu, " ").trim();
    const purpose = (input.purpose ?? "deployment") as ApiTokenPurpose;
    if (!Object.hasOwn(API_TOKEN_PURPOSE_SCOPES, purpose)) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        `purpose must be one of ${Object.keys(API_TOKEN_PURPOSE_SCOPES).join(", ")}`,
      );
    }
    if (input.scope !== undefined || input.scopes !== undefined) {
      throw new ApiTokenError(400, "invalid_request", "scopes are fixed by purpose");
    }
    let agentName: string | null = null;
    let aud: string | null = null;
    if (purpose === RELAYFILE_AGENT_PURPOSE) {
      if (typeof input.agentName !== "string" || !NODE_ID_PATTERN.test(input.agentName)) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          "agent_name is required: 1-200 characters of letters, digits, '.', '_', ':' or '-'",
        );
      }
      agentName = input.agentName;
    } else if (agentIdentity) {
      // Validated above; the stored name is the identity's (see below).
      agentName = (input.agentName as string).trim();
    } else if (input.agentName !== undefined) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        "agent_name is only accepted for relayfile-agent tokens",
      );
    }
    if (purpose === RELAY_NODE_PURPOSE) {
      if (typeof input.nodeName !== "string" || !NODE_ID_PATTERN.test(input.nodeName)) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          "nodeName is required: 1-200 characters of letters, digits, '.', '_', ':' or '-'",
        );
      }
      // Stored in agent_name. Several live tokens per node are allowed (rotation).
      agentName = input.nodeName;
    } else if (input.nodeName !== undefined) {
      throw new ApiTokenError(400, "invalid_request", "nodeName is only accepted for relay-node tokens");
    }
    if (purpose === RELAYFILE_AGENT_PURPOSE || purpose === ACQUISITION_OPERATOR_PURPOSE) {
      const accepted = this.audiences();
      if (accepted.length === 0) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          `${purpose} tokens need token introspection enabled (RELAYCONTROL_INTROSPECT_SECRET)`,
        );
      }
      const normalized = typeof input.aud === "string" ? normalizedOrigin(input.aud) : null;
      if (normalized === null || !accepted.includes(normalized)) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          `aud must be one of the accepted introspection audiences: ${accepted.join(", ")}`,
        );
      }
      aud = normalized;
    } else if (input.aud !== undefined) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        "aud is only accepted for relayfile-agent and acquisition-operator tokens",
      );
    }
    const enrollment = purpose === DESKTOP_ENROLLMENT_PURPOSE;
    if (input.mintedByTokenId !== undefined && !enrollment) {
      throw new ApiTokenError(400, "invalid_request", "Only desktop-enrollment keys record a minting token");
    }
    if ((input.actor.kind === "token") !== (input.mintedByTokenId !== undefined)) {
      throw new Error("A token actor mints only through mintedByTokenId, and only a token actor sets it");
    }
    let email: string | null = null;
    let mcpConsent: "admin" | null = null;
    if (enrollment) {
      email = typeof input.email === "string" ? normalizeEmailAddress(input.email) : null;
      if (email === null) {
        throw new ApiTokenError(400, "invalid_request", "email is required for desktop-enrollment keys");
      }
      if (input.mcpConsent !== undefined && input.mcpConsent !== null) {
        if (input.mcpConsent !== ENROLLMENT_MCP_CONSENT_ADMIN) {
          throw new ApiTokenError(400, "invalid_request", "mcpConsent must be \"admin\" or absent");
        }
        mcpConsent = ENROLLMENT_MCP_CONSENT_ADMIN;
      }
    } else if (input.email !== undefined || input.mcpConsent !== undefined) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        "email and mcpConsent are only accepted for desktop-enrollment keys",
      );
    }
    // Per-person keys (migration 0074): several machines, policy consent.
    let maxUses = 1;
    let policyConsent: "admin" | null = null;
    const limits = enrollment ? enrollmentLimits() : null;
    if (enrollment) {
      if (input.maxUses !== undefined && input.maxUses !== null) {
        const ceiling = limits!.maxUses;
        if (!Number.isInteger(input.maxUses) || (input.maxUses as number) < 1 || (input.maxUses as number) > ceiling) {
          throw new ApiTokenError(
            400,
            "invalid_request",
            `maxUses must be an integer from 1 to ${ceiling} for desktop-enrollment keys`,
          );
        }
        maxUses = input.maxUses as number;
      }
      if (input.policyConsent !== undefined && input.policyConsent !== null) {
        if (input.policyConsent !== ENROLLMENT_POLICY_CONSENT_ADMIN) {
          throw new ApiTokenError(400, "invalid_request", "policyConsent must be \"admin\" or absent");
        }
        policyConsent = ENROLLMENT_POLICY_CONSENT_ADMIN;
      }
    } else if (input.maxUses !== undefined || input.policyConsent !== undefined) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        "maxUses and policyConsent are only accepted for desktop-enrollment keys",
      );
    }
    let expiresAt: Date | null;
    if (agentIdentity) {
      if (input.neverExpires !== undefined && input.neverExpires !== false) {
        throw new ApiTokenError(400, "invalid_request", "agent-identity tokens always expire");
      }
      const days = input.expiryDays ?? DEFAULT_AGENT_IDENTITY_EXPIRY_DAYS;
      if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > MAX_API_TOKEN_EXPIRY_DAYS) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          `expiryDays must be an integer from 1 to ${MAX_API_TOKEN_EXPIRY_DAYS} for agent-identity tokens`,
        );
      }
      expiresAt = new Date(Date.now() + (days as number) * 24 * 60 * 60 * 1_000);
    } else if (enrollment) {
      if (input.neverExpires !== undefined && input.neverExpires !== false) {
        throw new ApiTokenError(400, "invalid_request", "desktop-enrollment keys always expire");
      }
      const maxDays = maxUses > 1 ? limits!.multiUseMaxDays : limits!.maxDays;
      const days = input.expiryDays ?? Math.min(DEFAULT_ENROLLMENT_KEY_EXPIRY_DAYS, maxDays);
      if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > maxDays) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          `expiryDays must be an integer from 1 to ${maxDays} for ${maxUses > 1 ? "multi-use " : ""}desktop-enrollment keys`,
        );
      }
      expiresAt = new Date(Date.now() + (days as number) * 24 * 60 * 60 * 1_000);
    } else if (input.neverExpires === true) {
      if (input.expiryDays !== undefined) {
        throw new ApiTokenError(400, "invalid_request", "neverExpires cannot be combined with expiryDays");
      }
      if (
        purpose !== "workflow" &&
        purpose !== RELAYFILE_AGENT_PURPOSE &&
        purpose !== ACQUISITION_OPERATOR_PURPOSE
      ) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          "Only workflow, relayfile-agent and acquisition-operator tokens may never expire",
        );
      }
      expiresAt = null;
    } else {
      const days = input.expiryDays ?? 90;
      if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > MAX_API_TOKEN_EXPIRY_DAYS) {
        throw new ApiTokenError(
          400,
          "invalid_request",
          `expiryDays must be an integer from 1 to ${MAX_API_TOKEN_EXPIRY_DAYS}`,
        );
      }
      expiresAt = new Date(Date.now() + (days as number) * 24 * 60 * 60 * 1_000);
    }
    const prefix = enrollment ? ENROLLMENT_KEY_PREFIX : API_TOKEN_PREFIX;
    const accessToken = opaqueToken(prefix);
    const id = randomUUID();
    const userId = enrollment
      ? await this.resolveEnrollmentMember(tx, {
          organizationId: input.organizationId,
          workspaceId: input.workspaceId,
          email: email!,
          actor: input.actor,
        })
      : null;
    const scopes = [...API_TOKEN_PURPOSE_SCOPES[purpose]];
    const duplicate = () =>
      new ApiTokenError(
        409,
        "agent_name_conflict",
        "An active relayfile-agent token already exists for this agent_name; revoke it first",
      );
    const oneLivePerAgent = purpose === RELAYFILE_AGENT_PURPOSE;
    let agentIdentityId: string | null = null;
    if (agentIdentity) {
      const identity = await this.resolveAgentIdentity(tx, {
        workspaceId: input.workspaceId,
        organizationId: input.organizationId,
        agentName: agentName!,
        createdByUserId: input.actor.kind === "user" ? input.actor.userId : null,
      });
      agentIdentityId = identity.id;
      agentName = identity.agentName;
    }
    try {
      if (oneLivePerAgent) {
        const existing = await tx.query(
          `SELECT 1 FROM workspace_api_tokens
            WHERE workspace_id = $1 AND purpose = $2 AND agent_name = $3 AND revoked_at IS NULL`,
          [input.workspaceId, RELAYFILE_AGENT_PURPOSE, agentName],
        );
        if (existing.rows.length > 0) throw duplicate();
      }
      await tx.query(
        `INSERT INTO workspace_api_tokens
           (id, workspace_id, label, purpose, scopes, token_hash, token_prefix,
            created_by_user_id, expires_at, agent_name, aud, user_id, mcp_consent,
            max_uses, policy_consent, minted_by_token_id, agent_identity_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
        [
          id,
          input.workspaceId,
          label,
          purpose,
          scopes,
          hashSecret(accessToken),
          accessToken.slice(0, prefix.length + 4),
          input.actor.kind === "user" ? input.actor.userId : null,
          expiresAt?.toISOString() ?? null,
          agentName,
          aud,
          userId,
          mcpConsent,
          maxUses,
          policyConsent,
          input.mintedByTokenId ?? null,
          agentIdentityId,
        ],
      );
    } catch (error) {
      // A concurrent mint for the same agent loses on the partial unique index.
      if (oneLivePerAgent && String((error as { code?: unknown }).code) === "23505") throw duplicate();
      throw error;
    }
    await recordAudit(tx, {
      organizationId: input.organizationId,
      workspaceId: input.workspaceId,
      actor: input.actor,
      action: "api_token.create",
      target: enrollment
        ? `${id} (desktop-enrollment: user ${userId}${mcpConsent ? ` mcpConsent=${mcpConsent}` : ""}${
            maxUses > 1 ? ` maxUses=${maxUses}` : ""}${policyConsent ? ` policyConsent=${policyConsent}` : ""})`
        : purpose === RELAY_NODE_PURPOSE
        ? `${id} (relay-node: ${agentName})`
        : agentIdentity
        ? `${id} (agent-identity: ${agentName} identity ${agentIdentityId})`
        : agentName !== null
        ? `${id} (${purpose}: ${agentName} -> ${aud})`
        : aud !== null
          ? `${id} (${purpose} -> ${aud})`
          : `${id} (${purpose})`,
    });
    const record = (await tx.query<Row>(`${SELECT} WHERE t.id = $1`, [id])).rows[0]!;
    return { ...toRecord(record), accessToken };
  }

  /**
   * The member a desktop-enrollment key binds (docs/identity.md, "Desktop
   * enrollment keys"). An existing member of the organization is bound as
   * is. An email with no account is pre-created: the user (no password, no
   * verified-email claim; its name is the email's local part) and a `member`
   * membership, audited `membership.provision`. Someone who already has an
   * account but belongs only to other organizations is refused like an admin
   * adding them directly in multi tenancy: they accept an invitation instead.
   * Locks follow the tenancy order (identity, then organization) before any
   * row is read.
   */
  private async resolveEnrollmentMember(
    tx: SqlExecutor,
    input: {
      organizationId: string;
      workspaceId: string;
      email: string;
      actor: MintActor;
    },
  ): Promise<string> {
    await lockIdentity(tx, input.email);
    await lockOrganization(tx, input.organizationId);
    const found = await tx.query<{ id: string; role: string | null; elsewhere: boolean }>(
      `SELECT u.id,
              (SELECT m.role FROM organization_memberships m
                WHERE m.organization_id = $2 AND m.user_id = u.id) AS role,
              EXISTS (SELECT 1 FROM organization_memberships m
                       WHERE m.organization_id <> $2 AND m.user_id = u.id) AS elsewhere
         FROM users u WHERE u.email = $1`,
      [input.email, input.organizationId],
    );
    const existing = found.rows[0];
    if (existing?.role === "guest") {
      throw new ApiTokenError(409, "guest_not_allowed", "This person is a guest. Make them a member before enrolling their desktop");
    }
    if (existing?.role) return existing.id;
    if (existing?.elsewhere) {
      throw new ApiTokenError(
        409,
        "invitation_required",
        "This person already has an account in another organization; invite them first",
      );
    }
    let userId = existing?.id;
    if (!userId) {
      const created = await tx.query<{ id: string }>(
        `INSERT INTO users (id, email, name) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO UPDATE SET email = users.email
         RETURNING id`,
        [randomUUID(), input.email, input.email.slice(0, input.email.indexOf("@"))],
      );
      userId = created.rows[0]!.id;
    }
    await tx.query(
      `INSERT INTO organization_memberships (organization_id, user_id, role)
       VALUES ($1, $2, 'member')
       ON CONFLICT (organization_id, user_id) DO NOTHING`,
      [input.organizationId, userId],
    );
    await recordAudit(tx, {
      organizationId: input.organizationId,
      // The minting workspace, so the row shows in that workspace's audit
      // list beside the key's api_token.create.
      workspaceId: input.workspaceId,
      actor: input.actor,
      action: "membership.provision",
      target: `${userId} ${input.email} role member`,
    });
    return userId;
  }

  /**
   * The desktop-enrollment keys bound to one person in one organization,
   * newest first (GET /api/v1/me/enrollment-keys). Never the key itself.
   */
  async listForUser(input: { organizationId: string; userId: string }): Promise<EnrollmentKeySummary[]> {
    const result = await this.database.query<Row>(
      `${SELECT}
         JOIN workspaces w ON w.id = t.workspace_id
        WHERE t.user_id = $1 AND t.purpose = 'desktop-enrollment' AND w.organization_id = $2
        ORDER BY t.created_at DESC LIMIT 100`,
      [input.userId, input.organizationId],
    );
    return result.rows.map((row) => toEnrollmentKeySummary(toRecord(row)));
  }

  /**
   * POST /api/v1/me/enrollment-keys (docs/identity.md, "Member self-mint"):
   * a signed-in person mints a single-use desktop-enrollment key for
   * themselves, in their session's workspace. The key inherits mcpConsent
   * and policyConsent from the key that provisioned the calling session
   * (`provisionedByTokenId`) and never more: a session no key provisioned,
   * or whose key row is gone or bound to someone else, gets neither.
   * expiryDays defaults to and is capped at enrollmentLimits().selfMintMaxDays
   * (never above maxDays). One transaction under the same identity and
   * organization locks createIn takes, so the cap check (409
   * `self_mint_limit` at MAX_UNEXCHANGED_ENROLLMENT_KEYS unexchanged keys,
   * admin-minted ones included) and the insert cannot interleave with
   * another mint for this person. Audited `api_token.create` (by createIn)
   * and `enrollment_key.self_mint`.
   */
  async selfMint(input: {
    organizationId: string;
    workspaceId: string;
    userId: string;
    email: string;
    provisionedByTokenId: string | null;
    label: unknown;
    expiryDays: unknown;
  }): Promise<ApiTokenRecord & { accessToken: string }> {
    const limits = enrollmentLimits();
    const ceiling = Math.min(limits.selfMintMaxDays, limits.maxDays);
    const days = input.expiryDays ?? ceiling;
    if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > ceiling) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        `expiryDays must be an integer from 1 to ${ceiling} for self-minted desktop-enrollment keys`,
      );
    }
    const email = normalizeEmailAddress(input.email);
    if (email === null) {
      throw new ApiTokenError(400, "invalid_request", "Your account has no usable email address");
    }
    const label = input.label === undefined ? SELF_MINTED_ENROLLMENT_KEY_LABEL : input.label;
    const actor = { kind: "user" as const, userId: input.userId };
    return this.database.transaction(async (tx) => {
      // createIn takes the same locks again (advisory locks are re-entrant
      // within a transaction); taking them first covers the count below.
      await lockIdentity(tx, email);
      await lockOrganization(tx, input.organizationId);
      let mcpConsent: "admin" | null = null;
      let policyConsent: "admin" | null = null;
      if (input.provisionedByTokenId) {
        const source = await tx.query<{ mcp_consent: "admin" | null; policy_consent: "admin" | null }>(
          `SELECT t.mcp_consent, t.policy_consent
             FROM workspace_api_tokens t
             JOIN workspaces w ON w.id = t.workspace_id
            WHERE t.id = $1 AND t.purpose = '${DESKTOP_ENROLLMENT_PURPOSE}'
              AND t.user_id = $2 AND w.organization_id = $3`,
          [input.provisionedByTokenId, input.userId, input.organizationId],
        );
        const row = source.rows[0];
        if (row) {
          mcpConsent = row.mcp_consent === ENROLLMENT_MCP_CONSENT_ADMIN ? ENROLLMENT_MCP_CONSENT_ADMIN : null;
          policyConsent = row.policy_consent === ENROLLMENT_POLICY_CONSENT_ADMIN ? ENROLLMENT_POLICY_CONSENT_ADMIN : null;
        }
      }
      const held = await tx.query<{ count: number | string }>(
        `SELECT count(*) AS count
           FROM workspace_api_tokens t
           JOIN workspaces w ON w.id = t.workspace_id
          WHERE t.user_id = $1 AND t.purpose = '${DESKTOP_ENROLLMENT_PURPOSE}' AND w.organization_id = $2
            AND t.use_count = 0 AND t.revoked_at IS NULL
            AND (t.expires_at IS NULL OR t.expires_at > now())`,
        [input.userId, input.organizationId],
      );
      if (Number(held.rows[0]?.count ?? 0) >= MAX_UNEXCHANGED_ENROLLMENT_KEYS) {
        throw new ApiTokenError(
          409,
          "self_mint_limit",
          `You already hold ${MAX_UNEXCHANGED_ENROLLMENT_KEYS} unexchanged enrollment keys; use or revoke one first`,
        );
      }
      const created = await this.createIn(tx, {
        workspaceId: input.workspaceId,
        organizationId: input.organizationId,
        label,
        purpose: DESKTOP_ENROLLMENT_PURPOSE,
        expiryDays: days,
        neverExpires: undefined,
        email,
        mcpConsent,
        maxUses: 1,
        policyConsent,
        actor,
      });
      if (created.userId !== input.userId) {
        // users.email is unique, so this cannot happen; refuse (and roll back) rather than mint for someone else.
        throw new Error("enrollment self-mint resolved a different user");
      }
      await recordAudit(tx, {
        organizationId: input.organizationId,
        workspaceId: input.workspaceId,
        actor,
        action: "enrollment_key.self_mint",
        target: `${created.id} (desktop-enrollment: user ${input.userId}${mcpConsent ? ` mcpConsent=${mcpConsent}` : ""}${
          policyConsent ? ` policyConsent=${policyConsent}` : ""}${
          input.provisionedByTokenId ? ` from=${input.provisionedByTokenId}` : ""})`,
      });
      return created;
    });
  }

  /**
   * whoami's `provisioning` for a session exchanged from a desktop-enrollment
   * key; null when the key row is gone.
   */
  async enrollmentProvisioning(tokenId: string): Promise<{
    kind: "enrollment_key";
    keyId: string;
    label: string;
    mcpConsent: "admin" | null;
    mintedBy: { id: string; name: string | null } | null;
    mintedAt: string;
    exchangedAt: string | null;
  } | null> {
    const result = await this.database.query<Row>(
      `${SELECT} WHERE t.id = $1 AND t.purpose = 'desktop-enrollment'`,
      [tokenId],
    );
    const row = result.rows[0];
    if (!row) return null;
    const summary = toEnrollmentKeySummary(toRecord(row));
    return {
      kind: "enrollment_key",
      keyId: summary.id,
      label: summary.label,
      mcpConsent: summary.mcpConsent,
      mintedBy: summary.mintedBy,
      mintedAt: summary.createdAt,
      exchangedAt: summary.exchangedAt,
    };
  }

  /**
   * DELETE /api/v1/me/enrollment-keys/{id}: the bound person revokes one of
   * their own live keys (with its sessions, as revokeIn does). False when the
   * key is absent, revoked already, or bound to someone else.
   */
  async revokeForUser(input: { organizationId: string; userId: string; tokenId: string }): Promise<boolean> {
    if (!/^[0-9a-f-]{36}$/i.test(input.tokenId)) return false;
    return this.database.transaction(async (tx) => {
      const found = await tx.query<{ workspace_id: string }>(
        `SELECT t.workspace_id
           FROM workspace_api_tokens t
           JOIN workspaces w ON w.id = t.workspace_id
          WHERE t.id = $1 AND t.user_id = $2 AND t.purpose = 'desktop-enrollment'
            AND w.organization_id = $3`,
        [input.tokenId, input.userId, input.organizationId],
      );
      const row = found.rows[0];
      if (!row) return false;
      return this.revokeIn(tx, {
        workspaceId: row.workspace_id,
        organizationId: input.organizationId,
        tokenId: input.tokenId,
        actor: { kind: "user", userId: input.userId },
      });
    });
  }

  /**
   * Membership removal: revokes every live desktop-enrollment key of the
   * departing person in the organization, exchanged ones included, so the
   * sessions they provisioned (Desktop-verified ones too) are revoked with
   * the membership instead of lying dormant until the person is re-added.
   * One `api_token.revoke` audit row each (target suffix
   * `reason=member_removed`). Runs inside the removal transaction.
   */
  async revokeEnrollmentKeysForMemberIn(
    tx: SqlExecutor,
    input: { organizationId: string; userId: string; actor: AuditActor },
  ): Promise<number> {
    const keys = await tx.query<{ id: string; workspace_id: string }>(
      `SELECT t.id, t.workspace_id
         FROM workspace_api_tokens t
         JOIN workspaces w ON w.id = t.workspace_id
        WHERE t.user_id = $1 AND t.purpose = 'desktop-enrollment' AND w.organization_id = $2
          AND t.revoked_at IS NULL
        ORDER BY t.id`,
      [input.userId, input.organizationId],
    );
    let revoked = 0;
    for (const key of keys.rows) {
      if (await this.revokeIn(tx, {
        workspaceId: key.workspace_id,
        organizationId: input.organizationId,
        tokenId: key.id,
        actor: input.actor,
        reason: "member_removed",
      })) revoked += 1;
    }
    return revoked;
  }

  /**
   * Membership removal or demotion to guest: revokes the person's live
   * self-minted relay-node tokens in the organization, audited like
   * revokeEnrollmentKeysForMemberIn. Tokens they minted as an admin are the
   * workspace's nodes' and stay. Runs inside the membership transaction.
   */
  async revokeSelfMintedRelayNodesForMemberIn(
    tx: SqlExecutor,
    input: { organizationId: string; userId: string; actor: AuditActor },
  ): Promise<number> {
    const tokens = await tx.query<{ id: string; workspace_id: string }>(
      `SELECT t.id, t.workspace_id
         FROM workspace_api_tokens t
         JOIN workspaces w ON w.id = t.workspace_id
        WHERE t.created_by_user_id = $1 AND t.purpose = '${RELAY_NODE_PURPOSE}' AND w.organization_id = $2
          AND t.revoked_at IS NULL AND ${SELF_MINTED}
        ORDER BY t.id`,
      [input.userId, input.organizationId],
    );
    let revoked = 0;
    for (const token of tokens.rows) {
      if (await this.revokeIn(tx, {
        workspaceId: token.workspace_id,
        organizationId: input.organizationId,
        tokenId: token.id,
        actor: input.actor,
        reason: "member_removed",
      })) revoked += 1;
    }
    return revoked;
  }

  /**
   * POST /api/v1/workspaces/{id}/relay-node/self-tokens (gate-only installs,
   * docs/relay-node-credential.md "Member self-mint"): the caller's signed-in
   * Desktop mints a relay-node token for its own node. One transaction under
   * a workspace-scoped lock, so the checks below and the insert cannot
   * interleave with another self-mint: 409 `node_name_taken` when another
   * person holds a live relay-node token for this node name (the same caller
   * may hold several, for rotation), 409 `too_many_tokens` when the caller
   * already holds MAX_SELF_MINTED_RELAY_NODE_TOKENS live relay-node tokens.
   * Audited `api_token.create` (by createIn) and `relay_node.token.self_minted`.
   */
  async createSelfMintedRelayNode(input: {
    workspaceId: string;
    organizationId: string;
    nodeName: unknown;
    label: unknown;
    expiryDays: unknown;
    neverExpires: unknown;
    desktopHostName: string;
    actor: AuditActor & { kind: "user" };
  }): Promise<ApiTokenRecord & { accessToken: string }> {
    if (typeof input.nodeName !== "string" || !NODE_ID_PATTERN.test(input.nodeName)) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        "nodeName is required: 1-200 characters of letters, digits, '.', '_', ':' or '-'",
      );
    }
    if (input.neverExpires !== undefined && input.neverExpires !== false) {
      throw new ApiTokenError(400, "invalid_request", "Self-minted relay-node tokens always expire");
    }
    const days = input.expiryDays ?? MAX_SELF_MINTED_RELAY_NODE_EXPIRY_DAYS;
    if (!Number.isInteger(days) || (days as number) < 1 || (days as number) > MAX_SELF_MINTED_RELAY_NODE_EXPIRY_DAYS) {
      throw new ApiTokenError(
        400,
        "invalid_request",
        `expiryDays must be an integer from 1 to ${MAX_SELF_MINTED_RELAY_NODE_EXPIRY_DAYS} for self-minted relay-node tokens`,
      );
    }
    const nodeName = input.nodeName;
    const label = input.label === undefined ? `desktop ${input.desktopHostName}` : input.label;
    const userId = input.actor.userId;
    return this.database.transaction(async (tx) => {
      // Removal and demotion hold the organization lock, so a mint already past
      // sign-in either commits first and is revoked with the rest, or is refused.
      await lockOrganization(tx, input.organizationId);
      const member = await tx.query(
        `SELECT 1 FROM organization_memberships
          WHERE organization_id = $1 AND user_id = $2 AND role <> 'guest'`,
        [input.organizationId, userId],
      );
      if (member.rows.length === 0) {
        throw new ApiTokenError(403, "forbidden", "Only a member of this organization can mint a relay-node token");
      }
      await tx.query(
        `SELECT pg_advisory_xact_lock(hashtext('relay-node-self-mint:' || $1::text))`,
        [input.workspaceId],
      );
      const live = `workspace_id = $1 AND purpose = '${RELAY_NODE_PURPOSE}' AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > now())`;
      const taken = await tx.query(
        `SELECT 1 FROM workspace_api_tokens
          WHERE ${live} AND agent_name = $2 AND created_by_user_id IS DISTINCT FROM $3
          LIMIT 1`,
        [input.workspaceId, nodeName, userId],
      );
      if (taken.rows.length > 0) {
        throw new ApiTokenError(
          409,
          "node_name_taken",
          "Another member holds a live relay-node token for this nodeName; pick another node name",
        );
      }
      const held = await tx.query<{ count: number | string }>(
        `SELECT count(*) AS count FROM workspace_api_tokens
          WHERE ${live} AND created_by_user_id = $2`,
        [input.workspaceId, userId],
      );
      if (Number(held.rows[0]?.count ?? 0) >= MAX_SELF_MINTED_RELAY_NODE_TOKENS) {
        throw new ApiTokenError(
          409,
          "too_many_tokens",
          `You already hold ${MAX_SELF_MINTED_RELAY_NODE_TOKENS} live relay-node tokens; revoke one first`,
        );
      }
      const created = await this.createIn(tx, {
        workspaceId: input.workspaceId,
        organizationId: input.organizationId,
        label,
        purpose: RELAY_NODE_PURPOSE,
        expiryDays: days,
        neverExpires: undefined,
        nodeName,
        actor: input.actor,
      });
      await recordAudit(tx, {
        organizationId: input.organizationId,
        workspaceId: input.workspaceId,
        actor: input.actor,
        action: "relay_node.token.self_minted",
        target: `${created.id} (relay-node: ${nodeName}) host=${input.desktopHostName}`,
      });
      return created;
    });
  }

  /**
   * GET .../relay-node/self-tokens: the caller's own live relay-node tokens
   * (created by them, not revoked, not expired), newest first. Never a value.
   */
  async listSelfMintedRelayNode(input: { workspaceId: string; userId: string }): Promise<ApiTokenRecord[]> {
    const result = await this.database.query<Row>(
      `${SELECT}
        WHERE t.workspace_id = $1 AND t.purpose = '${RELAY_NODE_PURPOSE}' AND t.created_by_user_id = $2
          AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
        ORDER BY t.created_at DESC LIMIT 100`,
      [input.workspaceId, input.userId],
    );
    return result.rows.map(toRecord);
  }

  /**
   * DELETE .../relay-node/self-tokens/{tokenId}: revokes one of the caller's
   * own live relay-node tokens (audited `api_token.revoke` by revokeIn and
   * `relay_node.token.self_revoked`). False for any other token, so an
   * admin-minted or another member's token reads as absent.
   */
  async revokeSelfMintedRelayNode(input: {
    workspaceId: string;
    organizationId: string;
    tokenId: string;
    desktopHostName: string;
    actor: AuditActor & { kind: "user" };
  }): Promise<boolean> {
    if (!/^[0-9a-f-]{36}$/i.test(input.tokenId)) return false;
    return this.database.transaction(async (tx) => {
      // Before the token row, as membership removal does.
      await lockOrganization(tx, input.organizationId);
      const found = await tx.query<{ agent_name: string | null }>(
        `SELECT agent_name FROM workspace_api_tokens
          WHERE id = $1 AND workspace_id = $2 AND purpose = '${RELAY_NODE_PURPOSE}'
            AND created_by_user_id = $3 AND revoked_at IS NULL
          FOR UPDATE`,
        [input.tokenId, input.workspaceId, input.actor.userId],
      );
      const row = found.rows[0];
      if (!row) return false;
      if (!(await this.revokeIn(tx, input))) return false;
      await recordAudit(tx, {
        organizationId: input.organizationId,
        workspaceId: input.workspaceId,
        actor: input.actor,
        action: "relay_node.token.self_revoked",
        target: `${input.tokenId} (relay-node: ${row.agent_name}) host=${input.desktopHostName}`,
      });
      return true;
    });
  }

  /**
   * DELETE .../deployment-api-tokens/{id}. With `mintedByTokenId` (an
   * enrollment-operator caller) only a desktop-enrollment key that token
   * minted is revoked; any other id reads as absent.
   */
  async revoke(input: {
    workspaceId: string;
    organizationId: string;
    tokenId: string;
    mintedByTokenId?: string;
    actor: MintActor;
  }): Promise<boolean> {
    if (!/^[0-9a-f-]{36}$/i.test(input.tokenId)) return false;
    return this.database.transaction(async (tx) => {
      // Before the token row, as membership removal does. Relay-node tokens only: a password change locks
      // enrollment keys before the organization. A token's purpose never changes, so this read takes no lock.
      const purpose = (await tx.query<{ purpose: string }>("SELECT purpose FROM workspace_api_tokens WHERE id = $1 AND workspace_id = $2",
        [input.tokenId, input.workspaceId])).rows[0]?.purpose;
      if (purpose === RELAY_NODE_PURPOSE) await lockOrganization(tx, input.organizationId);
      if (input.mintedByTokenId !== undefined) {
        const own = await tx.query(
          `SELECT 1 FROM workspace_api_tokens
            WHERE id = $1 AND workspace_id = $2 AND purpose = '${DESKTOP_ENROLLMENT_PURPOSE}'
              AND minted_by_token_id = $3
            FOR UPDATE`,
          [input.tokenId, input.workspaceId, input.mintedByTokenId],
        );
        if (own.rows.length === 0) return false;
      }
      return this.revokeIn(tx, input);
    });
  }

  /**
   * Revokes one active token of the workspace on the caller's executor and
   * audits it. A non-user actor (a background reconciler) leaves
   * revoked_by_user_id null. False when the token is absent or already revoked.
   *
   * A desktop-enrollment key also revokes, in the same transaction, every
   * live session it provisioned and every session in those sessions' token
   * families (Desktop MCP child credentials), with revoked_reason
   * `enrollment_key_revoked`. The audit target names the bound user and the
   * session count. Desktop relay identities are not deleted: they are keyed
   * by person and Desktop source, not by session, and only a live verified
   * session can use them (docs/identity.md, "Desktop enrollment keys").
   */
  async revokeIn(
    tx: SqlExecutor,
    input: {
      workspaceId: string;
      organizationId: string;
      tokenId: string;
      actor: AuditActor;
      /** Appended to the audit target as `reason=<reason>`. */
      reason?: string;
    },
  ): Promise<boolean> {
    if (!/^[0-9a-f-]{36}$/i.test(input.tokenId)) return false;
    const result = await tx.query<{ agent_name: string | null; purpose: ApiTokenPurpose; user_id: string | null }>(
      `UPDATE workspace_api_tokens
          SET revoked_at = now(), revoked_by_user_id = $3
        WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL
        RETURNING id, agent_name, purpose, user_id`,
      [input.tokenId, input.workspaceId, input.actor.kind === "user" ? input.actor.userId : null],
    );
    const revoked = result.rows[0];
    if (!revoked) return false;
    let target = revoked.agent_name === null ? input.tokenId : `${input.tokenId} (${revoked.agent_name})`;
    if (revoked.purpose === DESKTOP_ENROLLMENT_PURPOSE) {
      const sessions = await tx.query<{ id: string }>(
        `UPDATE token_sessions
            SET revoked_at = now(), revoked_reason = 'enrollment_key_revoked', updated_at = now()
          WHERE revoked_at IS NULL
            AND (provisioned_by_token_id = $1
                 OR token_family_id IN (
                   SELECT token_family_id FROM token_sessions WHERE provisioned_by_token_id = $1))
          RETURNING id`,
        [input.tokenId],
      );
      await revokeSessionDeviceCredentials(tx, sessions.rows.map((row) => row.id));
      target = `${input.tokenId} (desktop-enrollment: user ${revoked.user_id}) sessions=${sessions.rows.length}`;
    }
    if (input.reason) target = `${target} reason=${input.reason}`;
    await recordAudit(tx, {
      organizationId: input.organizationId,
      workspaceId: input.workspaceId,
      actor: input.actor,
      action: "api_token.revoke",
      target,
    });
    return true;
  }

  /**
   * The /api/v1 gate (and every "workspace tokens are not a person" check):
   * a live token of any purpose except relay-node, which is valid only at
   * the /relay-node/v1 broker (authenticateRelayNode), and enrollment-operator
   * tokens are refused here outright: only authenticateEnrollmentOperator, on
   * the deployment-api-tokens routes, accepts them.
   */
  async authenticate(token: string): Promise<ApiTokenPrincipal | null> {
    if (!token.startsWith(API_TOKEN_PREFIX)) return null;
    const result = await this.database.query<{
      id: string;
      workspace_id: string;
      organization_id: string;
      scopes: string[];
    }>(
      `UPDATE workspace_api_tokens t
          SET last_used_at = now()
         FROM workspaces w
        WHERE t.token_hash = $1
          AND t.revoked_at IS NULL
          AND (t.expires_at IS NULL OR t.expires_at > now())
          AND t.purpose NOT IN ('relay-node', '${ENROLLMENT_OPERATOR_PURPOSE}')
          AND w.id = t.workspace_id
        RETURNING t.id, t.workspace_id, w.organization_id, t.scopes`,
      [hashSecret(token)],
    );
    const row = result.rows[0];
    return row
      ? {
          tokenId: row.id,
          workspaceId: row.workspace_id,
          organizationId: row.organization_id,
          scopes: row.scopes,
        }
      : null;
  }

  /**
   * A live enrollment-operator token (not revoked, not expired) of the given
   * workspace, recording its use; else null. Only the deployment-api-tokens
   * routes call this.
   */
  async authenticateEnrollmentOperator(
    token: string,
    workspaceId: string,
  ): Promise<EnrollmentOperatorPrincipal | null> {
    if (!token.startsWith(API_TOKEN_PREFIX) || !/^[0-9a-f-]{36}$/i.test(workspaceId)) return null;
    const result = await this.database.query<{ id: string; workspace_id: string; organization_id: string }>(
      `UPDATE workspace_api_tokens t
          SET last_used_at = now()
         FROM workspaces w
        WHERE t.token_hash = $1
          AND t.workspace_id = $2
          AND t.revoked_at IS NULL
          AND (t.expires_at IS NULL OR t.expires_at > now())
          AND t.purpose = '${ENROLLMENT_OPERATOR_PURPOSE}'
          AND w.id = t.workspace_id
        RETURNING t.id, t.workspace_id, w.organization_id`,
      [hashSecret(token), workspaceId],
    );
    const row = result.rows[0];
    return row
      ? { tokenId: row.id, workspaceId: row.workspace_id, organizationId: row.organization_id }
      : null;
  }

  /**
   * Admits a live agent-identity token for the hosted MCP route. Only a row
   * that is unrevoked, has a non-null expiry in the future, has purpose
   * agent-identity, carries exactly the scope relay:agent and names a
   * non-empty agent of an existing identity in the token's own workspace and
   * organization is admitted; anything else returns null. Workspace and
   * organization come only from the token row. Records the use.
   */
  async authenticateAgentIdentity(token: string): Promise<AgentIdentityPrincipal | null> {
    if (!token.startsWith(API_TOKEN_PREFIX)) return null;
    const result = await this.database.query<{
      id: string;
      workspace_id: string;
      workspace_name: string;
      organization_id: string;
      organization_name: string;
      agent_identity_id: string;
      agent_name: string;
    }>(
      `UPDATE workspace_api_tokens t
          SET last_used_at = now()
         FROM workspaces w, organizations o, agent_identities ai
        WHERE t.token_hash = $1
          AND t.revoked_at IS NULL
          AND t.expires_at IS NOT NULL AND t.expires_at > now()
          AND t.purpose = '${AGENT_IDENTITY_PURPOSE}'
          AND t.scopes = ARRAY['${AGENT_IDENTITY_SCOPE}']::text[]
          AND w.id = t.workspace_id
          AND o.id = w.organization_id
          AND ai.id = t.agent_identity_id
          AND ai.workspace_id = t.workspace_id
          AND ai.organization_id = w.organization_id
        RETURNING t.id, t.workspace_id, w.name AS workspace_name, w.organization_id,
                  o.name AS organization_name, ai.id AS agent_identity_id, ai.agent_name`,
      [hashSecret(token)],
    );
    const row = result.rows[0];
    const agentName = row?.agent_name?.trim();
    return row && agentName
      ? {
          tokenId: row.id,
          workspaceId: row.workspace_id,
          workspaceName: row.workspace_name,
          organizationId: row.organization_id,
          organizationName: row.organization_name,
          agentIdentityId: row.agent_identity_id,
          agentName,
        }
      : null;
  }

  /**
   * Finds or creates the workspace agent identity for a name (case-blind), in
   * the minting transaction. A new identity is refused with 409 name_taken
   * when a person's hosted Relay participant or a linked Desktop identity of
   * this workspace already uses the name; an existing identity is reused
   * (rotation), but only while no person's participant has taken the name
   * since. The identity keeps the letter case of its first mint.
   */
  private async resolveAgentIdentity(
    tx: SqlExecutor,
    input: { workspaceId: string; organizationId: string; agentName: string; createdByUserId: string | null },
  ): Promise<{ id: string; agentName: string }> {
    const taken = () => new ApiTokenError(
      409,
      "name_taken",
      "That agent name is already used in this workspace by a person or a linked Desktop agent.",
    );
    const inUse = await tx.query(
      `SELECT 1 FROM hosted_relay_participants
        WHERE workspace_id = $1 AND user_id IS NOT NULL AND lower(agent_name) = lower($2)
       UNION ALL
       SELECT 1 FROM desktop_relay_identities
        WHERE workspace_id = $1 AND lower(agent_name) = lower($2)
       LIMIT 1`,
      [input.workspaceId, input.agentName],
    );
    if (inUse.rows.length > 0) throw taken();
    await tx.query(
      `INSERT INTO agent_identities (id, workspace_id, organization_id, agent_name, created_by_user_id)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (workspace_id, lower(agent_name)) DO NOTHING`,
      [randomUUID(), input.workspaceId, input.organizationId, input.agentName, input.createdByUserId],
    );
    const identity = await tx.query<{ id: string; agent_name: string; organization_id: string }>(
      `SELECT id, agent_name, organization_id FROM agent_identities
        WHERE workspace_id = $1 AND lower(agent_name) = lower($2)
        FOR UPDATE`,
      [input.workspaceId, input.agentName],
    );
    const row = identity.rows[0];
    if (!row || row.organization_id !== input.organizationId) throw taken();
    await tx.query("UPDATE agent_identities SET updated_at = now() WHERE id = $1", [row.id]);
    return { id: row.id, agentName: row.agent_name };
  }

  /** Whether a relay-node token accepted earlier still is; an open node socket asks again as it runs. */
  async relayNodeTokenLive(tokenId: string): Promise<boolean> {
    const result = await this.database.query(
      `SELECT 1 FROM workspace_api_tokens t JOIN workspaces w ON w.id = t.workspace_id
        WHERE t.id = $1 AND ${LIVE_RELAY_NODE_TOKEN}`,
      [tokenId],
    );
    return result.rows.length > 0;
  }

  /** A live relay-node token (LIVE_RELAY_NODE_TOKEN), recording its use; else null. */
  async authenticateRelayNode(token: string): Promise<RelayNodePrincipal | null> {
    if (!token.startsWith(API_TOKEN_PREFIX)) return null;
    const result = await this.database.query<{
      id: string;
      workspace_id: string;
      organization_id: string;
      agent_name: string | null;
    }>(
      `UPDATE workspace_api_tokens t
          SET last_used_at = now()
         FROM workspaces w
        WHERE t.token_hash = $1 AND w.id = t.workspace_id AND ${LIVE_RELAY_NODE_TOKEN}
        RETURNING t.id, t.workspace_id, w.organization_id, t.agent_name`,
      [hashSecret(token)],
    );
    const row = result.rows[0];
    return row && row.agent_name
      ? {
          tokenId: row.id,
          workspaceId: row.workspace_id,
          organizationId: row.organization_id,
          nodeName: row.agent_name,
        }
      : null;
  }

  /**
   * Looks a presented token up for introspection, including revoked and
   * expired rows so the caller can name the reason. Records last use only
   * for a live relayfile-agent or acquisition-operator token.
   */
  async introspect(token: string): Promise<ApiTokenIntrospection | null> {
    if (!token.startsWith(API_TOKEN_PREFIX)) return null;
    const result = await this.database.query<{
      id: string;
      workspace_id: string;
      cloud_relay_workspace_id: string | null;
      organization_id: string;
      purpose: ApiTokenPurpose;
      scopes: string[];
      agent_name: string | null;
      aud: string | null;
      created_at: Date | string;
      expires_at: Date | string | null;
      revoked: boolean;
      expired: boolean;
    }>(
      `SELECT t.id, t.workspace_id, w.cloud_relay_workspace_id, w.organization_id,
              t.purpose, t.scopes, t.agent_name, t.aud,
              t.created_at, t.expires_at,
              t.revoked_at IS NOT NULL AS revoked,
              (t.expires_at IS NOT NULL AND t.expires_at <= now()) AS expired
         FROM workspace_api_tokens t
         JOIN workspaces w ON w.id = t.workspace_id
        WHERE t.token_hash = $1`,
      [hashSecret(token)],
    );
    const row = result.rows[0];
    if (!row) return null;
    if (
      (row.purpose === RELAYFILE_AGENT_PURPOSE || row.purpose === ACQUISITION_OPERATOR_PURPOSE) &&
      !row.revoked && !row.expired
    ) {
      await this.database.query(
        "UPDATE workspace_api_tokens SET last_used_at = now() WHERE id = $1",
        [row.id],
      );
    }
    return {
      tokenId: row.id,
      workspaceId: row.workspace_id,
      cloudRelayWorkspaceId: row.cloud_relay_workspace_id,
      organizationId: row.organization_id,
      purpose: row.purpose,
      scopes: row.scopes,
      agentName: row.agent_name,
      aud: row.aud,
      createdAt: new Date(iso(row.created_at)),
      expiresAt: row.expires_at === null ? null : new Date(iso(row.expires_at)),
      revoked: row.revoked,
      expired: row.expired,
    };
  }
}
