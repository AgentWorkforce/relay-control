import { randomBytes } from "node:crypto";
import { z } from "zod";
import type { Database, SqlExecutor } from "../database.js";
import { base62, classTargetCovered, credentialLeaseTarget, validCredentialLeasePattern, type ReasonCode } from "../delegation/scope.js";
import { loadPolicy, recordDelegationAudit, type DelegationWorkspace } from "../delegation/service.js";
import { logRefused, logUnavailable } from "../delegation/observe.js";
import {
  LEASE_TTL_DEFAULT_SECONDS, LEASE_TTL_MAX_SECONDS, LEASE_TTL_MIN_SECONDS, ProviderUnavailable,
  type LeaseConfig, type LeaseScopeConfig, type MintedCredential, type MinterRegistry,
} from "./providers.js";

/**
 * The credential lease broker (relay-control#676; wire twin of cloud#7285,
 * client relay#2536; docs/credential-leases.md).
 *
 * A worker agent asks for a short-lived credential for one lease target
 * (`<provider>:<env>:<scope>`). A live policy rule that matches the target,
 * the agent and the machine pre-approves a read scope; anything else needs a
 * Tier O owner approval of `{class: "credential_lease", target}` through the
 * ordinary delegation approval-request flow, redeemed (single use) before the
 * credential is minted. Every issued lease is a row in `credential_leases`;
 * the credential itself is only ever in the one HTTP answer.
 */

export const LEASE_ID = /^cls_[A-Za-z0-9]{8,64}$/u;
export const LEASE_POLICY_ID = /^clp_[A-Za-z0-9]{8,64}$/u;
const MAX_LIVE_POLICIES = 200;
const MAX_LIST = 200;

const newId = (prefix: "cls" | "clp") => `${prefix}_${base62(randomBytes(16))}`;

/** A refusal: `{error: {code, message}}` with `status`. Messages never echo tokens or upstream bodies. */
export class LeaseError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
    this.name = "LeaseError";
  }
}

/**
 * The caller-auth seam. Today the route proves the agent with the owner's
 * Desktop-verified bearer plus the agent's own Relaycast token (as the
 * owner-question socket does); once WAG lands (relay-control#443) a
 * `relay_wat_*` workload token produces the same shape. Everything below
 * depends only on this, never on how it was proven.
 */
export type LeaseCaller = {
  /** How the caller was proven: "desktop_agent" today; "wag_workload" once relay-control#443 lands. */
  kind: "desktop_agent" | "wag_workload";
  authMethod: string;
  workspace: DelegationWorkspace;
  /** The agent's owner: the person an approval request goes to. */
  ownerUserId: string;
  agentId: string;
  agentName: string;
  /** Derived from the caller's credential, never taken from the body. */
  machineId: string;
  /** Re-proves the caller's credential inside a transaction (revocation races). */
  stillAuthorized: (executor?: SqlExecutor) => Promise<boolean>;
  /** The delegation approval flow, bound to this caller's proven agent. */
  approvals: LeaseApprovals;
};

export type LeaseApprovalRequest = { request_id: string; status: "pending" | "approved" | "denied" | "expired" | "cancelled";
  approval_id: string | null; expires_at: string; approve_url?: string };
export type LeaseApprovals = {
  /**
   * Why the owner should not be asked at all (the agent's own grant could never redeem the approval), or null.
   * Read before a request is opened; the redeem re-checks under locks.
   */
  precheck(target: string): Promise<ReasonCode | null>;
  /** Opens (or, with the same key, returns) a Tier O approval request for exactly this action. */
  open(input: { target: string; note: string; idempotencyKey?: string }): Promise<LeaseApprovalRequest>;
  /** The caller's own request, or null for anything else. */
  read(requestId: string): Promise<LeaseApprovalRequest | null>;
  /** redeemApproval for `{class: "credential_lease", target}`: single use, consumed on success. */
  redeem(approvalId: string, target: string): Promise<{ ok: true } | { ok: false; reason: ReasonCode }>;
};

export type LeaseDeps = {
  database: Database;
  config: LeaseConfig;
  minters: MinterRegistry;
  /** A multi-tenant install: a target needs an organizations or workspaces allow-list to be leased at all. */
  multiTenant?: boolean;
  now?: () => Date;
};

export const leaseRequestSchema = z.object({
  target: z.string().min(1).max(200),
  ttl_seconds: z.number().int().min(LEASE_TTL_MIN_SECONDS).max(LEASE_TTL_MAX_SECONDS).optional(),
  machine_id: z.string().min(1).max(200).optional(),
  approval_ref: z.string().regex(/^(apq|apv)_[A-Za-z0-9]{8,64}$/u).optional(),
  reason: z.string().trim().min(1).max(280).optional(),
  idempotency_key: z.string().regex(/^[A-Za-z0-9._:-]{8,128}$/u).optional(),
}).strict();
export type LeaseRequest = z.infer<typeof leaseRequestSchema>;

export const leasePolicyCreateSchema = z.object({
  target_pattern: z.string().min(5).max(200).refine(validCredentialLeasePattern,
    "a <provider>:<env>:<scope> pattern; each segment a literal or *"),
  agent: z.string().min(1).max(200).regex(/^[^\s]+$/u).default("*"),
  // A Desktop host name may contain spaces; never control characters.
  machine: z.string().trim().min(1).max(200).regex(/^[^\p{Cc}]+$/u).default("*"),
  max_ttl_seconds: z.number().int().min(LEASE_TTL_MIN_SECONDS).max(LEASE_TTL_MAX_SECONDS).default(LEASE_TTL_DEFAULT_SECONDS),
  note: z.string().trim().min(1).max(280).optional(),
}).strict().refine(body => body.machine === "*" || body.agent !== "*", {
  path: ["agent"],
  // The machine is the Desktop sign-in's host name, which the signing-in member declares: it narrows a rule, but it is
  // no boundary between members, so a rule never pre-approves on a machine name alone.
  message: "a rule that names a machine must also name an agent id",
});

type LeaseRow = {
  id: string; workspace_id: string; owner_user_id: string | null; agent_id: string; machine_id: string; provider: string;
  env: string; scope: string; decision: "policy" | "owner_approval"; policy_id: string | null; approval_id: string | null;
  auth_method: string; ttl_seconds: number; issued_at: Date | string; expires_at: Date | string; upstream_ref: string | null;
  upstream_revocable: boolean; revoked_at: Date | string | null; revoke_reason: string | null;
};
type LeaseRequestRow = { request_id: string; workspace_id: string; owner_user_id: string; agent_id: string; machine_id: string;
  target: string; ttl_seconds: number };
type RevocationRow = { lease_id: string; workspace_id: string; provider: string; upstream_ref: string; locator: Record<string, string>;
  attempts: number };
type PolicyRow = {
  id: string; workspace_id: string; target_pattern: string; agent_pattern: string; machine_pattern: string; max_ttl_seconds: number;
  note: string | null; created_by_user_id: string | null; created_at: Date | string; revoked_at: Date | string | null;
};

const iso = (value: Date | string | null) => value === null ? null : new Date(value).toISOString();

/** A lease as every route shows it. Never a secret: upstream_ref is the provider's public id and is not shown to agents. */
export function leaseView(row: LeaseRow, options: { admin?: boolean } = {}) {
  return {
    lease_id: row.id, target: `${row.provider}:${row.env}:${row.scope}`, provider: row.provider, env: row.env, scope: row.scope,
    agent_id: row.agent_id, machine_id: row.machine_id, ttl_seconds: row.ttl_seconds, issued_at: iso(row.issued_at),
    expires_at: iso(row.expires_at), decision: row.decision, policy_id: row.policy_id, approval_id: row.approval_id,
    revoked_at: iso(row.revoked_at), revoke_reason: row.revoke_reason,
    ...(options.admin ? { owner_id: row.owner_user_id, upstream_ref: row.upstream_ref } : {}),
  };
}

export function leasePolicyView(row: PolicyRow) {
  return { policy_id: row.id, target_pattern: row.target_pattern, agent: row.agent_pattern, machine: row.machine_pattern,
    max_ttl_seconds: row.max_ttl_seconds, note: row.note, created_by: row.created_by_user_id, created_at: iso(row.created_at),
    revoked_at: iso(row.revoked_at) };
}

/**
 * The target's configuration, if this workspace may lease it: a target with an organizations or workspaces
 * allow-list is only for those; on a multi-tenant install a target without one is for nobody. Either way an
 * unknown target and a foreign one answer the same.
 */
function scopeConfigFor(deps: LeaseDeps, workspace: DelegationWorkspace, target: string): LeaseScopeConfig {
  const entry = Object.hasOwn(deps.config.scopes, target) ? deps.config.scopes[target] : undefined;
  const limited = entry && (entry.organizations || entry.workspaces);
  const allowed = entry && (limited
    ? (entry.organizations?.includes(workspace.organizationId) ?? false) || (entry.workspaces?.includes(workspace.id) ?? false)
    : !deps.multiTenant);
  if (!entry || !allowed) throw new LeaseError(404, "unknown_scope", "This broker has no credential configured for that target");
  return entry;
}

/** Retry delay after `attempts` failed upstream revokes: 1, 2, 4, ... minutes, at most 6 hours. */
const revokeBackoffMs = (attempts: number) => Math.min(2 ** Math.min(attempts, 20), 360) * 60_000;

/** Whether a live policy row pre-approves this target for this agent on this machine. */
export function policyMatches(row: Pick<PolicyRow, "target_pattern" | "agent_pattern" | "machine_pattern">,
  target: string, agentId: string, machineId: string): boolean {
  return classTargetCovered("credential_lease", row.target_pattern, target)
    && (row.agent_pattern === "*" || row.agent_pattern === agentId)
    && (row.machine_pattern === "*" || row.machine_pattern === machineId);
}

async function livePolicies(executor: SqlExecutor, workspaceId: string, lock = false): Promise<PolicyRow[]> {
  return (await executor.query<PolicyRow>(
    `SELECT * FROM credential_lease_policies WHERE workspace_id = $1 AND revoked_at IS NULL
      ORDER BY max_ttl_seconds DESC, id LIMIT ${MAX_LIVE_POLICIES} ${lock ? "FOR SHARE" : ""}`,
    [workspaceId],
  )).rows;
}

/**
 * Delegation off, or credential_lease outside the workspace policy's allowed
 * classes: no leases at all. Answers whether the policy requires an owner
 * (Tier O) approval for every lease, in which case no rule pre-approves one.
 */
async function enabledFor(executor: SqlExecutor, workspaceId: string): Promise<{ ownerApprovalRequired: boolean }> {
  const policy = await loadPolicy(executor, workspaceId);
  if (!policy.delegation_enabled || (policy.allowed_classes && !policy.allowed_classes.includes("credential_lease"))) {
    throw new LeaseError(403, "not_enabled", "Credential leases are off for this workspace");
  }
  return { ownerApprovalRequired: policy.require_tier_o.includes("credential_lease") };
}

export type LeaseRequestResult =
  | { status: 200; data: { status: "issued"; lease: ReturnType<typeof leaseView>;
    credential: { kind: MintedCredential["kind"]; token: string; expires_at: string; env: Record<string, string> } } }
  | { status: 202; data: { status: "approval_required"; target: string; request_id: string; approve_url: string | null; expires_at: string } };

const REDEEM_STATUS: Partial<Record<ReasonCode, number>> = { unavailable: 503, condition_unavailable: 503 };

/**
 * POST .../messaging/credential-leases: decide, (redeem,) mint, record.
 *
 * Order matters. The decision is made first (policy, or a redeemed owner
 * approval, which consumes it); the credential is minted second; the ledger
 * row is written last, in a transaction that re-checks the caller and, on the
 * policy path, that the rule is still live. If that transaction fails, a
 * revocable credential is revoked at once and the answer is an error, so no
 * credential leaves without a ledger row.
 */
export async function requestLease(deps: LeaseDeps, caller: LeaseCaller, body: LeaseRequest): Promise<LeaseRequestResult> {
  const now = deps.now ?? (() => new Date());
  const workspaceId = caller.workspace.id;
  const parsed = credentialLeaseTarget(body.target);
  if (!parsed) throw new LeaseError(400, "invalid_request", "target must be <provider>:<env>:<scope>, e.g. gcp:prod:readonly");
  if (body.machine_id !== undefined && body.machine_id !== caller.machineId) {
    logRefused("credential_lease", { workspaceId, reason: "machine_mismatch", agent_id: caller.agentId });
    throw new LeaseError(403, "machine_mismatch", "machine_id does not match the machine this credential was issued to");
  }
  const enabled = await enabledFor(deps.database, workspaceId);
  const scopeConfig = scopeConfigFor(deps, caller.workspace, body.target);
  const minter = deps.minters[parsed.provider];
  if (!minter) throw new LeaseError(503, "provider_unconfigured", `No ${parsed.provider} minter is configured`);
  const requested = body.ttl_seconds ?? LEASE_TTL_DEFAULT_SECONDS;

  let decision: { kind: "policy"; policyId: string; ttl: number } | { kind: "owner_approval"; approvalId: string; ttl: number };
  // A rule pre-approves read scopes only: never when the workspace requires an owner approval for every lease, and never
  // when the caller names an approval itself.
  const rule = scopeConfig.access === "read" && !enabled.ownerApprovalRequired && !body.approval_ref
    ? (await livePolicies(deps.database, workspaceId)).find(row => policyMatches(row, body.target, caller.agentId, caller.machineId))
    : undefined;
  if (rule) {
    decision = { kind: "policy", policyId: rule.id, ttl: Math.min(requested, rule.max_ttl_seconds, scopeConfig.max_ttl_seconds) };
  } else {
    // Only an approval of a lease request this broker opened counts: it is an owner (Tier O) approval by construction,
    // and the request row pins the agent, machine, target and the longest lifetime the owner was shown. A delegate's
    // approval, or an owner approval minted elsewhere, never issues a lease.
    let leaseRequest: LeaseRequestRow;
    if (!body.approval_ref) {
      const refused = await caller.approvals.precheck(body.target);
      if (refused) {
        logRefused("credential_lease", { workspaceId, reason: refused, agent_id: caller.agentId, step: "precheck" });
        throw new LeaseError(403, refused, "This agent's delegation grant does not cover credential_lease, so an owner approval "
          + "could not be redeemed. Add credential_lease to the agent's role or grant first.");
      }
      const ttl = Math.min(requested, scopeConfig.max_ttl_seconds);
      const opened = await caller.approvals.open({ target: body.target, idempotencyKey: body.idempotency_key,
        note: [`Lease ${body.target} for up to ${ttl}s on ${caller.machineId}`, body.reason ? `: ${body.reason}` : ""].join("").slice(0, 500) });
      await deps.database.query(
        `INSERT INTO credential_lease_requests (request_id, workspace_id, owner_user_id, agent_id, machine_id, target, ttl_seconds)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (request_id) DO NOTHING`,
        [opened.request_id, workspaceId, caller.ownerUserId, caller.agentId, caller.machineId, body.target, ttl]);
      leaseRequest = (await leaseRequestFor(deps.database, workspaceId, opened.request_id))!;
    } else {
      const found = await leaseRequestFor(deps.database, workspaceId, body.approval_ref);
      if (!found || found.agent_id !== caller.agentId || found.owner_user_id !== caller.ownerUserId) {
        throw new LeaseError(404, "not_found", "No lease request of this agent matches approval_ref");
      }
      leaseRequest = found;
    }
    if (leaseRequest.target !== body.target) throw new LeaseError(403, "out_of_scope", "The approval names another target");
    if (leaseRequest.machine_id !== caller.machineId) {
      throw new LeaseError(403, "machine_mismatch", "The approval was requested for another machine");
    }
    const request = await caller.approvals.read(leaseRequest.request_id);
    if (!request) throw new LeaseError(404, "not_found", "Approval request not found");
    if (request.status === "denied") throw new LeaseError(403, "approval_denied", "The owner denied this lease");
    if (request.status === "expired" || request.status === "cancelled") {
      throw new LeaseError(410, "approval_expired", "The approval request expired or was cancelled; request the lease again");
    }
    if (request.status !== "approved" || !request.approval_id) {
      return { status: 202, data: { status: "approval_required", target: body.target, request_id: request.request_id,
        approve_url: request.approve_url ?? null, expires_at: request.expires_at } };
    }
    if (body.approval_ref?.startsWith("apv_") && body.approval_ref !== request.approval_id) {
      throw new LeaseError(404, "not_found", "No lease request of this agent matches approval_ref");
    }
    const approvalId = request.approval_id;
    const redeemed = await caller.approvals.redeem(approvalId, body.target);
    if (!redeemed.ok) {
      logRefused("credential_lease", { workspaceId, reason: redeemed.reason, agent_id: caller.agentId, approval_id: approvalId });
      throw new LeaseError(REDEEM_STATUS[redeemed.reason] ?? 403, redeemed.reason, `The approval does not cover this lease: ${redeemed.reason}`);
    }
    // Never longer than the owner was shown, nor than the target allows now.
    decision = { kind: "owner_approval", approvalId,
      ttl: Math.min(body.ttl_seconds ?? leaseRequest.ttl_seconds, leaseRequest.ttl_seconds, scopeConfig.max_ttl_seconds) };
  }

  const leaseId = newId("cls");
  let minted: MintedCredential;
  try {
    minted = await minter.mint({ target: body.target, config: scopeConfig, ttlSeconds: decision.ttl, leaseId, workspaceId,
      agentId: caller.agentId, machineId: caller.machineId });
  } catch (error) {
    logUnavailable("credential_lease", error, { workspaceId, leaseId, provider: parsed.provider });
    if (error instanceof ProviderUnavailable) {
      throw new LeaseError(502, "provider_unavailable", `${parsed.provider} could not issue the credential`);
    }
    throw new LeaseError(503, "unavailable", "The credential broker is unavailable");
  }
  const issuedAt = now();
  // The lease never outlives the credential, and never the decided lifetime.
  const expiresAt = new Date(Math.min(issuedAt.getTime() + decision.ttl * 1000, minted.expiresAt.getTime()));
  let row: LeaseRow;
  try {
    row = await deps.database.transaction(async tx => {
      if (!await caller.stillAuthorized(tx)) throw new LeaseError(403, "forbidden", "The caller's credential is no longer valid");
      const enabledNow = await enabledFor(tx, workspaceId);
      if (decision.kind === "policy") {
        if (enabledNow.ownerApprovalRequired) throw new LeaseError(403, "tier_o_required", "The workspace now requires an owner approval");
        const still = (await tx.query<{ id: string }>(
          "SELECT id FROM credential_lease_policies WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL FOR SHARE",
          [decision.policyId, workspaceId])).rows[0];
        if (!still) throw new LeaseError(403, "revoked", "The policy rule was revoked");
      }
      const inserted = (await tx.query<LeaseRow>(
        `INSERT INTO credential_leases (id, workspace_id, owner_user_id, agent_id, machine_id, provider, env, scope, decision,
           policy_id, approval_id, auth_method, ttl_seconds, issued_at, expires_at, upstream_ref, upstream_revocable)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) RETURNING *`,
        [leaseId, workspaceId, caller.ownerUserId, caller.agentId, caller.machineId, parsed.provider, parsed.env, parsed.scope,
          decision.kind, decision.kind === "policy" ? decision.policyId : null, decision.kind === "owner_approval" ? decision.approvalId : null,
          caller.authMethod, Math.max(LEASE_TTL_MIN_SECONDS, Math.round((expiresAt.getTime() - issuedAt.getTime()) / 1000)),
          issuedAt, expiresAt, minted.upstreamRef, minted.revocable],
      )).rows[0]!;
      if (minted.revocable && minted.upstreamRef) {
        // Queued with the lease, due at its expiry: the sweep revokes it even if the target or the workspace goes away.
        await tx.query(
          `INSERT INTO credential_lease_revocations (lease_id, workspace_id, provider, upstream_ref, locator, next_attempt_at)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
          [leaseId, workspaceId, parsed.provider, minted.upstreamRef, JSON.stringify(minted.revokeLocator ?? {}), expiresAt]);
      }
      await recordDelegationAudit(tx, { workspaceId, event: "credential_lease.issued", actorAgentId: caller.agentId,
        authMethod: caller.authMethod, ownerUserId: caller.ownerUserId,
        approvalId: decision.kind === "owner_approval" ? decision.approvalId : null, recipientAgentId: caller.agentId,
        data: { lease_id: leaseId, target: body.target, machine_id: caller.machineId, decision: decision.kind,
          policy_id: decision.kind === "policy" ? decision.policyId : null, ttl_seconds: inserted.ttl_seconds,
          expires_at: expiresAt.toISOString(), caller_kind: caller.kind } });
      return inserted;
    });
  } catch (error) {
    if (minted.revocable && minted.upstreamRef && minter.revoke) {
      const ref = minted.upstreamRef;
      const locator = minted.revokeLocator ?? {};
      const revoked = await minter.revoke(ref, locator).then(() => true, revokeError => {
        logUnavailable("credential_lease_rollback", revokeError, { workspaceId, leaseId, provider: parsed.provider });
        return false;
      });
      // Not revoked now: queue it, due at once, so the sweep keeps trying (the queue has no foreign keys to fail on).
      if (!revoked) {
        await deps.database.query(
          `INSERT INTO credential_lease_revocations (lease_id, workspace_id, provider, upstream_ref, locator, next_attempt_at)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6) ON CONFLICT (lease_id) DO NOTHING`,
          [leaseId, workspaceId, parsed.provider, ref, JSON.stringify(locator), now()]).catch(queueError =>
          logUnavailable("credential_lease_rollback", queueError, { workspaceId, leaseId, provider: parsed.provider }));
      }
    }
    if (error instanceof LeaseError) throw error;
    logUnavailable("credential_lease", error, { workspaceId, leaseId });
    throw new LeaseError(503, "unavailable", "The credential broker is unavailable");
  }
  return { status: 200, data: { status: "issued", lease: leaseView(row),
    credential: { kind: minted.kind, token: minted.token, expires_at: minted.expiresAt.toISOString(), env: minted.env } } };
}

/** The caller agent's own leases, newest first. */
export async function listAgentLeases(deps: LeaseDeps, caller: Pick<LeaseCaller, "workspace" | "agentId" | "ownerUserId">,
  includeInactive: boolean) {
  const now = (deps.now ?? (() => new Date()))();
  const rows = (await deps.database.query<LeaseRow>(
    `SELECT * FROM credential_leases WHERE workspace_id = $1 AND agent_id = $2 AND owner_user_id = $3
       ${includeInactive ? "" : "AND revoked_at IS NULL AND expires_at > $4"}
      ORDER BY issued_at DESC, id LIMIT ${MAX_LIST}`,
    includeInactive ? [caller.workspace.id, caller.agentId, caller.ownerUserId] : [caller.workspace.id, caller.agentId, caller.ownerUserId, now],
  )).rows;
  return { leases: rows.map(row => leaseView(row)) };
}

/** A workspace's leases for the owner/admin view: admins see every lease, others the leases of their own agents. */
export async function listWorkspaceLeases(deps: LeaseDeps, input: { workspaceId: string; userId: string; admin: boolean;
  includeInactive: boolean }) {
  const now = (deps.now ?? (() => new Date()))();
  const params: unknown[] = [input.workspaceId];
  let where = "workspace_id = $1";
  if (!input.admin) {
    params.push(input.userId);
    where += ` AND owner_user_id = $${params.length}`;
  }
  if (!input.includeInactive) {
    params.push(now);
    where += ` AND revoked_at IS NULL AND expires_at > $${params.length}`;
  }
  const rows = (await deps.database.query<LeaseRow>(
    `SELECT * FROM credential_leases WHERE ${where} ORDER BY issued_at DESC, id LIMIT ${MAX_LIST}`, params)).rows;
  return { leases: rows.map(row => leaseView(row, { admin: input.admin })) };
}

/**
 * Revokes one lease. `who` limits which leases the caller may revoke: an
 * agent only its own, an owner only its own agents', an admin any in the
 * workspace. Another caller's lease is 404, like a missing one. Idempotent:
 * an already revoked lease answers as it is. A revocable upstream credential
 * is revoked at once; if the provider is down, the sweep retries.
 */
export async function revokeLease(deps: LeaseDeps, input: { workspaceId: string; leaseId: string;
  who: { kind: "agent"; agentId: string; ownerUserId: string } | { kind: "owner"; userId: string } | { kind: "admin"; userId: string };
  authMethod: string }) {
  const now = (deps.now ?? (() => new Date()))();
  const reason = input.who.kind;
  const row = await deps.database.transaction(async tx => {
    const found = (await tx.query<LeaseRow>(
      "SELECT * FROM credential_leases WHERE id = $1 AND workspace_id = $2 FOR UPDATE", [input.leaseId, input.workspaceId])).rows[0];
    const visible = found && (input.who.kind === "admin"
      || (input.who.kind === "owner" && found.owner_user_id === input.who.userId)
      || (input.who.kind === "agent" && found.agent_id === input.who.agentId && found.owner_user_id === input.who.ownerUserId));
    if (!visible) throw new LeaseError(404, "not_found", "Lease not found");
    if (found.revoked_at) return found;
    const updated = (await tx.query<LeaseRow>(
      "UPDATE credential_leases SET revoked_at = $3, revoke_reason = $4 WHERE id = $1 AND workspace_id = $2 RETURNING *",
      [input.leaseId, input.workspaceId, now, reason])).rows[0]!;
    // Due now: revoked right after this commits, or by the sweep.
    await tx.query("UPDATE credential_lease_revocations SET next_attempt_at = $2 WHERE lease_id = $1 AND revoked_at IS NULL",
      [input.leaseId, now]);
    await recordDelegationAudit(tx, { workspaceId: input.workspaceId, event: "credential_lease.revoked",
      actorUserId: input.who.kind === "agent" ? null : input.who.userId,
      actorAgentId: input.who.kind === "agent" ? input.who.agentId : null, authMethod: input.authMethod,
      ownerUserId: found.owner_user_id, recipientAgentId: found.agent_id,
      data: { lease_id: found.id, target: `${found.provider}:${found.env}:${found.scope}`, reason } });
    return updated;
  });
  if (row.upstream_revocable) {
    const pending = (await deps.database.query<RevocationRow>(
      "SELECT * FROM credential_lease_revocations WHERE lease_id = $1 AND revoked_at IS NULL", [row.id])).rows[0];
    if (pending) await revokeUpstream(deps, pending);
  }
  return { lease: leaseView(row, { admin: input.who.kind === "admin" }) };
}

async function leaseRequestFor(executor: SqlExecutor, workspaceId: string, ref: string): Promise<LeaseRequestRow | null> {
  return (await executor.query<LeaseRequestRow>(ref.startsWith("apq_")
    ? "SELECT * FROM credential_lease_requests WHERE workspace_id = $1 AND request_id = $2"
    : `SELECT l.* FROM credential_lease_requests l
         JOIN delegation_approval_requests r ON r.id = l.request_id AND r.workspace_id = l.workspace_id
        WHERE l.workspace_id = $1 AND r.approval_id = $2`, [workspaceId, ref])).rows[0] ?? null;
}

async function revokeUpstream(deps: LeaseDeps, row: RevocationRow): Promise<boolean> {
  const now = (deps.now ?? (() => new Date()))();
  const minter = deps.minters[row.provider as keyof MinterRegistry];
  try {
    if (!minter?.revoke) throw new Error("no revocable minter for this provider");
    await minter.revoke(row.upstream_ref, row.locator ?? {});
  } catch (error) {
    logUnavailable("credential_lease_revoke", error, { workspaceId: row.workspace_id, leaseId: row.lease_id, provider: row.provider });
    // Backed off per row, so a revoke that keeps failing never holds up the rest of the queue.
    await deps.database.query(
      "UPDATE credential_lease_revocations SET attempts = attempts + 1, next_attempt_at = $2 WHERE lease_id = $1 AND revoked_at IS NULL",
      [row.lease_id, new Date(now.getTime() + revokeBackoffMs(row.attempts))]).catch(() => undefined);
    return false;
  }
  await deps.database.query("UPDATE credential_lease_revocations SET revoked_at = $2 WHERE lease_id = $1 AND revoked_at IS NULL",
    [row.lease_id, now]);
  return true;
}

/**
 * The revocation sweep: revokes every queued upstream credential that is due
 * (its lease expired or was revoked), oldest due first. PostHog keys never
 * expire by themselves, so this is what ends them. A failure backs that row
 * off. Safe on every replica: each revoke is idempotent upstream and the
 * stamps are conditional.
 */
export async function sweepLeases(deps: LeaseDeps, limit = 100): Promise<{ revoked: number; failed: number }> {
  const now = (deps.now ?? (() => new Date()))();
  const rows = (await deps.database.query<RevocationRow>(
    `SELECT * FROM credential_lease_revocations WHERE revoked_at IS NULL AND next_attempt_at <= $1
      ORDER BY next_attempt_at, lease_id LIMIT $2`, [now, limit])).rows;
  let revoked = 0;
  for (const row of rows) if (await revokeUpstream(deps, row)) revoked += 1;
  return { revoked, failed: rows.length - revoked };
}

export async function listLeasePolicies(database: Database, workspaceId: string) {
  return { policies: (await livePolicies(database, workspaceId)).map(leasePolicyView) };
}

export async function createLeasePolicy(database: Database, input: { workspaceId: string; userId: string; authMethod: string;
  body: z.infer<typeof leasePolicyCreateSchema> }) {
  return database.transaction(async tx => {
    // Serialize rule writers on the workspace row (key-share-compatible, as the delegation policy writer).
    await tx.query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE", [input.workspaceId]);
    const count = Number((await tx.query<{ n: string }>(
      "SELECT count(*) AS n FROM credential_lease_policies WHERE workspace_id = $1 AND revoked_at IS NULL", [input.workspaceId])).rows[0]!.n);
    if (count >= MAX_LIVE_POLICIES) throw new LeaseError(409, "too_many_policies", `At most ${MAX_LIVE_POLICIES} live lease rules`);
    const row = (await tx.query<PolicyRow>(
      `INSERT INTO credential_lease_policies (id, workspace_id, target_pattern, agent_pattern, machine_pattern, max_ttl_seconds, note,
         created_by_user_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
      [newId("clp"), input.workspaceId, input.body.target_pattern, input.body.agent, input.body.machine,
        input.body.max_ttl_seconds, input.body.note ?? null, input.userId])).rows[0]!;
    await recordDelegationAudit(tx, { workspaceId: input.workspaceId, event: "credential_lease_policy.created",
      actorUserId: input.userId, authMethod: input.authMethod, data: { policy: leasePolicyView(row) } });
    return leasePolicyView(row);
  });
}

export async function revokeLeasePolicy(database: Database, input: { workspaceId: string; policyId: string; userId: string;
  authMethod: string }) {
  return database.transaction(async tx => {
    const row = (await tx.query<PolicyRow>(
      `UPDATE credential_lease_policies SET revoked_at = clock_timestamp(), revoked_by_user_id = $3
        WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL RETURNING *`,
      [input.policyId, input.workspaceId, input.userId])).rows[0];
    if (!row) {
      const existing = (await tx.query<PolicyRow>("SELECT * FROM credential_lease_policies WHERE id = $1 AND workspace_id = $2",
        [input.policyId, input.workspaceId])).rows[0];
      if (!existing) throw new LeaseError(404, "not_found", "Lease rule not found");
      return leasePolicyView(existing);
    }
    await recordDelegationAudit(tx, { workspaceId: input.workspaceId, event: "credential_lease_policy.revoked",
      actorUserId: input.userId, authMethod: input.authMethod, data: { policy_id: row.id } });
    return leasePolicyView(row);
  });
}
