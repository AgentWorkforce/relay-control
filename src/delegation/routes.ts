import { IOS_NATIVE_CLIENT, IOS_NATIVE_INBOX_SCOPE } from "../auth/ios-native-proof.js";
import { choiceIdSchema } from "../human-inbox/choices.js";
import { listPendingOwnerRequests } from "../human-inbox/inbox.js";
import { ownerInbox, inboxClientBinding } from "../human-inbox/requests.js";
import { ackInputSchema, claimInputSchema, claimTaskEvents, ackTaskEvents, dismissInputSchema, feedInputSchema, feedTaskEvents,
  controllerOwners, escalationInputSchema, grantTaskController, listTaskControllers, replayInputSchema, replayTaskEvents, resolveInputSchema,
  resolveOwnerRequest, revokeTaskController, taskControllerInputSchema, type TaskActor } from "../human-inbox/task-ledger.js";
import { InboxError, INBOX_REQUEST_ID, INBOX_CONFIRMATION_ID, type InboxActor } from "../human-inbox/engine.js";
import { answerInputSchema, answerQuestion, fileTaskEscalation, InboxKeyConflict, InboxMembershipGone, InboxQuestionExpired,
  InboxQuestionOwnerUnavailable, openQuestion, questionIdSchema, questionInputSchema, readQuestion } from "../human-inbox/questions.js";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { cookieRequestAllowed, RateLimiter } from "../auth/device-approval.js";
import { bearer } from "../auth/bearer.js";
import { controlSessionToken } from "../auth/session-cookie.js";
import { hashSecret, type EncryptionKeyring } from "../crypto.js";
import { randomUUID } from "node:crypto";
import { attestOwnerInput } from "../messaging/owner-input.js";
import type { Database, SqlExecutor } from "../database.js";
import { RelaycastCallError, type RelaycastClient } from "../messaging/relaycast.js";
import { ACCOUNT_SCOPE, type Principal } from "../store.js";
import { DELEGATION_JWKS_PATH, type DelegationSigner } from "./jws.js";
import { GITHUB_ACTIONS_OIDC_ISSUER, OidcKeysUnavailable, type WorkflowClaims } from "./oidc.js";
import { gateAuditData, gateRedeemStatus, gateView, gateWorkflowFile, MAX_GATES_PER_WORKFLOW, qualifiedGateOwner, GithubUnavailable, liveDefaultBranchReader, redeemThroughGate, resolveGateRepository, type GateRow } from "./gates.js";
import type { WorkflowOidcVerifier } from "./oidc.js";
import {
  ACTION_CLASSES,
  LEGACY_RULE_CLASSES,
  validPushPattern,
  validCredentialLeasePattern,
  actionClass,
  APPROVAL_DEFAULT_MS,
  APPROVAL_MAX_MS,
  canonicalAction,
  CLASS_DESCRIPTIONS,
  classTargetCovered,
  configTarget,
  isUndelegableSetting,
  GRANT_DEFAULT_DAYS,
  GRANT_MAX_DAYS,
  highRisk,
  approvalEnvironmentSchema,
  mintActionsSchema,
  sha256Hex,
  validConfigPattern,
  validPromptPattern,
  validReleasePattern,
  validRfc3339,
  validTargetPattern,
  type ActionClass,
  type Scope,
} from "./scope.js";
import { logAuditFenced, logRefused, logUnavailable } from "./observe.js";
import {
  APPROVAL_REQUEST_ID, ApprovalRequestMembershipGone, approvalRequestView, decideApprovalRequest,
  getApprovalRequest, insertOwnerApproval, type ApprovalRequestRecord,
} from "./approval-requests.js";
import {
  attestDelegation,
  AuditCursorError,
  auditView,
  CLAIM_TTL_MS,
  expireLapsed,
  grantFitsPolicy,
  grantView,
  hasNonClaimBinding,
  listAuditPage,
  liveTrustRule,
  putTrustRule,
  revokeTrustRule,
  ruleGrants,
  TrustRuleMembershipGone,
  TrustRuleNotEnabled,
  type TrustRuleRow,
  loadOrgPolicy,
  loadPolicy,
  loadTargetOwners,
  memberRole,
  mintId,
  newClaimCode,
  promptDelegates,
  proveCallerAgent,
  QUOTE_RETENTION_DAYS,
  QUOTE_RETENTION_MAX_DAYS,
  recordDelegationAudit,
  lockGrantAndClaims,
  releaseClaim,
  flushRelaycastRedactions,
  redactExpiredQuotes,
  redactMessageQuotes,
  type RelaycastQuoteRedactor,
  redeemApproval,
  resolveBinding,
  revokeAllGrants,
  revokeGrants,
  excludeFromRule,
  time,
  type DelegationDeps,
  type DelegationPolicy,
  type DelegationWorkspace,
  type GrantRow,
  connectorRootProven, trustProver, approverScopeRefusal, approverScopeRepositories, splitRepository,
} from "./service.js";
import { backfillConnectorRoots } from "./trust-backfill.js";
import {
  CONNECTOR_KINDS, PR_OPS_OPS, PRESETS, PRESET_ROLES, PRINCIPAL_KINDS, REQUIRED_CONDITION_TYPES, ROLES, bindingFields,
  coversNothing, displayRole, isValidBindingTarget, type BindingFields,
} from "./roles.js";
import {
  BindingExists, GroupNotFound, bindingCoverage, bindingState, bindingViewOf, createBinding, createGroup, decideFor, getBinding,
  listBindings, listGroups, listOwnerAgentCandidates, quiesceRoleBindings, revokeBinding, revokeGroup, seedTrustedBindings, updateBinding, updateGroup,
  type GroupRecord, type TrustRuleRow as BindingRow,
} from "./service.js";
import { trustPathFingerprint } from "./trust.js";
import { requesterGrantRefusal } from "./service.js";
import { ApprovalRequestRefused, openApprovalRequest, readApprovalRequest, approveUrl } from "./approval-requests.js";
import {
  LEASE_ID, LEASE_POLICY_ID, LeaseError, createLeasePolicy, leasePolicyCreateSchema, leaseRequestSchema, listAgentLeases,
  listLeasePolicies, listWorkspaceLeases, requestLease, revokeLease, revokeLeasePolicy, type LeaseCaller, type LeaseDeps,
} from "../credential-lease/service.js";
import { secureEqual } from "../crypto.js";

/**
 * HTTP surface for owner-named trusted delegates (relay
 * docs/design/owner-trusted-delegates.md §16.3), the self-hosted twin of
 * Cloud's (cloud#6501): the same paths, bodies, status codes and response
 * shapes, and Cloud's error body `{error: <message>, code}`. See
 * docs/owner-delegates.md.
 *
 * Human-only routes take the browser account session (the /cloud cookie) or
 * a Desktop-verified bearer (a redeemed browser-consent Desktop sign-in). A
 * device-flow CLI login, an enrollment-key session, a workspace API token
 * and any agent token are refused. Either a browser session or a verified
 * Desktop sign-in is enough for every owner action (§4.1, no step-up).
 * Cookie writes need JSON from an allowed Origin (CSRF).
 *
 * Agent routes prove the agent with its own Relaycast token. Attest, redeem
 * and prompt-delegates also take the recipient owner's Desktop-verified
 * bearer, exactly as Cloud's native-authority route does.
 */

const CLAIM_COMPLETE_RATE = { limit: 20, windowMs: 60_000 };
const AGENT_ROUTE_RATE = { limit: 120, windowMs: 60_000 };
const ATTEST_REFUSAL_LOG_RATE = { limit: 30, windowMs: 60_000 };
const MAX_AUDIT_EVENTS = 1000;
const GRANT_ID = /^grt_[A-Za-z0-9]{8,64}$/u;

type JsonWriter = (response: ServerResponse, status: number, body: unknown, noStore?: boolean) => void;

export type DelegationRoutesInput = {
  database: Database;
  credentialKeyring: EncryptionKeyring;
  /** Server-held key for keyed quote digests (§8). */
  quoteKey: Buffer;
  relaycast: RelaycastClient;
  /** Gate-only installs: a client bound to relaygate, whose whoami proves an rg_ agent token. */
  relaygate?: RelaycastClient;
  signer: DelegationSigner | null;
  gateOnly: boolean;
  browserOrigins: readonly string[];
  authenticateAccessToken: (token: string, options?: { allowIosNative?: boolean }) => Promise<Principal | null>;
  workspaceForUser: (workspaceId: string, userId: string) => Promise<{
    id: string; organizationId: string; relaycastWorkspaceId: string; relaycastApiKey: string; role: Principal["role"];
  } | null>;
  json: JsonWriter;
  /** Release gates (§11a.3): the workflow OIDC verifier for gate redeem. */
  workflowOidc: WorkflowOidcVerifier;
  /** GitHub's REST API (gate repository resolution at registration). */
  githubFetch?: typeof fetch;
  /** PR conditions at redeem; absent, they answer condition_unavailable. */
  github?: DelegationDeps["github"];
  /** The workspace's GitHub connection token for this person, or null when it has none. */
  githubToken?: (workspaceId: string, userId: string | null) => Promise<string | null>;
  /* null: the workspace has no GitHub connection (the public API may be asked); throws GithubUnavailable on an outage. */
  /** The issuers that verifier accepts (GitHub Actions first); a gate names one of them. */
  oidcIssuers: readonly string[];
  /** A workspace's organization and Relaycast binding, without a person. */
  relaycastBinding: (workspaceId: string) => Promise<{ relaycastWorkspaceId: string; relaycastApiKey: string } | null>;
  /** Redacts a quote in Relaycast's stored owner_approval; null: redactions stay queued. */
  relaycastRedact?: RelaycastQuoteRedactor;
  rateLimit: (response: ServerResponse, key: string, rule: { limit: number; windowMs: number }) => void;
  clientKey: (request: IncomingMessage) => string;
  now?: () => Date;
  /** SELFHOST_INTERNAL_TOKEN: the service bearer of the trust backfill (null: that route answers 404). */
  internalServiceToken?: string | null;
  /** The credential lease broker (docs/credential-leases.md); null or absent: its routes answer 404 not_enabled. */
  credentialLeases?: Omit<LeaseDeps, "database" | "now"> | null;
  /** Whether the deployed dashboard serves /dashboard/approvals/<id> (SELFHOST_APPROVALS_PAGE); a lease never opens a request it cannot. */
  approvalsPageEnabled?: boolean;
  /** The dashboard origin for the site a request arrived on, for approve links (default: the first browser origin). */
  dashboardOrigin?: (request: IncomingMessage) => string;
};

type AuthMethod = "session" | "desktop_bearer" | "ios_native_bearer";

type Human = {
  principal: Principal;
  workspace: DelegationWorkspace & { role: Principal["role"] };
  authMethod: AuthMethod;
  admin: boolean;
};

type SessionFacts = {
  created_at: Date | string;
  desktop_host_name: string | null;
  desktop_verified_at: Date | string | null;
  desktop_exchange_challenge: string | null;
  provisioned_by_token_id: string | null;
  scopes: string[];
};

/** A refusal rendered as Cloud's delegation error body `{error: <message>, code}`. */
export class DelegationHttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
    this.name = "DelegationHttpError";
  }
}

const fail = (code: string, error: string, status: number): never => {
  throw new DelegationHttpError(status, code, error);
};
const UNAVAILABLE = () => fail("unavailable", "Delegation is unavailable", 503);
const NOT_ENABLED = () => fail("not_enabled", "Delegation is off for this workspace", 403);
const INVALID_CLAIM = () => fail("invalid_code", "Claim code is invalid or expired", 404);
const CLAIM_CONFLICT = () => fail("already_bound", "The claim was used, or this agent is already claimed", 409);

// Request bodies, strict as Cloud's lib/delegation/requests.ts.
const rfc3339 = z.string().max(64).refine(validRfc3339, "must be RFC 3339 with a real date");
const classList = z.array(actionClass).max(ACTION_CLASSES.length);
const scopeSchema = z.object({
  class: actionClass,
  targets: z.array(z.string().max(256)).min(1).max(50),
}).strict().refine(scope => scope.targets.every(target =>
  scope.class === "prompt_approval" ? validPromptPattern(target)
    : scope.class === "config_change" ? validConfigPattern(target)
    : scope.class === "push" ? validPushPattern(target)
    : scope.class === "credential_lease" ? validCredentialLeasePattern(target)
    : scope.class === "release" ? validReleasePattern(target) : validTargetPattern(target)),
"`*` may only stand for a whole segment; prompt_approval and config_change targets are `<agent id>:*` or `*`; " +
  "push targets are `owner/repo` or `owner/*`; " +
  "credential_lease targets are `<provider>:<env>:<scope>`, such as `gcp:prod:*`; " +
  "release targets name release fields, such as `owner/repo:stable:*:*:*` or `owner/*:land:*:*`");
const scopesSchema = z.array(scopeSchema).min(1).max(ACTION_CLASSES.length)
  .refine(scopes => new Set(scopes.map(scope => scope.class)).size === scopes.length, "one scope per class");

/** A GitHub login: 1 to 39 letters, digits or single hyphens, not starting or ending with one; an app's bot login ends in `[bot]`. */
const GITHUB_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?$/u;
const createGrantBody = z.object({
  delegate_principal_id: z.string().regex(/^prn_[0-9]{1,20}$/u).optional(),
  delegate_agent_id: z.string().min(1).max(200),
  scopes: scopesSchema,
  expires_at: rfc3339.optional(),
  require_tier_o: classList.optional(),
  /**
   * `approver` makes the agent a granted approver (cloud#6709, #owner-decisions
   * 251907114153873408): pinned to its agent id and its exact address, never a
   * name. github_logins are the logins it acts as on GitHub; it can never
   * approve a PR one of them authored or committed to.
   */
  kind: z.enum(["delegate", "approver"]).optional(),
  delegate_address: z.string().min(3).max(512).regex(/^[^\s@]+@[^\s@]+$/u).optional(),
  github_logins: z.array(z.string().regex(GITHUB_LOGIN)).max(10).optional(),
}).strict().superRefine((body, ctx) => {
  if (body.kind === "approver") {
    if (!body.delegate_principal_id && !body.delegate_address) ctx.addIssue({ code: "custom", path: ["delegate_address"], message: "an approver requires a principal or legacy address pin" });
    if (!body.github_logins?.length) {
      ctx.addIssue({ code: "custom", path: ["github_logins"], message: "an approver needs at least one GitHub login, so it never approves its own PRs" });
    }
  } else if (body.delegate_principal_id !== undefined || body.delegate_address !== undefined || body.github_logins !== undefined) {
    ctx.addIssue({ code: "custom", path: ["kind"], message: "principal, address and GitHub login pins are for kind approver only" });
  }
});
const patchGrantBody = z.object({
  scopes: scopesSchema.optional(),
  expires_at: rfc3339.optional(),
  require_tier_o: classList.optional(),
}).strict().refine(body => Object.keys(body).length > 0, "nothing to change");
const revokeAllBody = z.object({ all: z.boolean().optional() }).strict();
/** PUT /delegates/trust-rule: turn the owner's rule on, or set which classes still need an owner tap. */
const trustRulePutBody = z.object({ require_tier_o: classList.optional() }).strict();
/** POST /internal/v1/delegation/trust-backfill: a dry run unless `apply` is true; pages by grant id. */
const trustBackfillBody = z.object({
  apply: z.boolean().optional(),
  limit: z.number().int().min(1).max(2000).optional(),
  after: z.string().uuid().optional(),
}).strict();
export const TRUST_BACKFILL_PATH = "/internal/v1/delegation/trust-backfill";
/** POST /internal/v1/delegation/role-seed: a dry run unless `apply` is true; pages by rule id. */
export const ROLE_SEED_PATH = "/internal/v1/delegation/role-seed";
/** POST /internal/v1/delegation/role-quiesce: the rollback step; a dry run unless `apply` is true. */
export const ROLE_QUIESCE_PATH = "/internal/v1/delegation/role-quiesce";
const roleQuiesceBody = z.object({ apply: z.boolean().optional(), limit: z.number().int().min(1).max(5000).optional() }).strict();
const roleSeedBody = z.object({
  apply: z.boolean().optional(),
  limit: z.number().int().min(1).max(500).optional(),
  after: z.string().regex(/^dtr_[A-Za-z0-9]{8,64}$/u).optional(),
}).strict();
const BINDING_ID = /^dtr_[A-Za-z0-9]{8,64}$/u;
const GROUP_ID = /^grp_[A-Za-z0-9]{8,64}$/u;
// Role bindings and groups, the same bodies as Cloud's requests.ts (cloud#6665).
const agentIdField = z.string().min(1).max(200).regex(/^[^\s]+$/u, "an agent id, not a name");
const principalBody = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("relay_agents"), ref: z.null().optional() }).strict(),
  z.object({ kind: z.literal("connector_kind"), ref: z.enum(CONNECTOR_KINDS) }).strict(),
  z.object({ kind: z.literal("group"), ref: z.string().regex(/^grp_[A-Za-z0-9]{8,64}$/u) }).strict(),
  z.object({ kind: z.literal("agent"), ref: agentIdField }).strict(),
]);
const bindingBodyFields = {
  classes: z.array(actionClass).min(1).max(ACTION_CLASSES.length).optional(),
  require_tier_o: classList.optional(),
  pr_ops_limit: z.array(z.enum(PR_OPS_OPS)).min(1).max(PR_OPS_OPS.length).nullable().optional(),
  // Partial: a role names conditions only for the classes it conditions (zod's record over an enum needs every key).
  required_conditions: z.partialRecord(actionClass, z.array(z.object({ type: z.enum(REQUIRED_CONDITION_TYPES) }).strict())
    .max(REQUIRED_CONDITION_TYPES.length)).optional(),
  targets: z.array(z.string().max(256).refine(isValidBindingTarget, "a repo target is `owner/repo` or `owner/*`"))
    .min(1).max(50).nullable().optional(),
  expires_at: rfc3339.nullable().optional(),
};
const createBindingBody = z.object({ principal: principalBody, role: z.enum(ROLES), ...bindingBodyFields,
  all_workspaces: z.boolean().optional() }).strict();
const patchBindingBody = z.object({ role: z.enum(ROLES).optional(), ...bindingBodyFields }).strict()
  .refine(body => Object.keys(body).length > 0, "nothing to change");
const createGroupBody = z.object({ name: z.string().trim().min(1).max(80), agent_ids: z.array(agentIdField).max(200).optional() })
  .strict();
const patchGroupBody = z.object({ name: z.string().trim().min(1).max(80).optional(), add: z.array(agentIdField).max(200).optional(),
  remove: z.array(agentIdField).max(200).optional() }).strict().refine(body => Object.keys(body).length > 0, "nothing to change");
const mintBody = z.object({
  actions: mintActionsSchema,
  expires_at: rfc3339.optional(),
  single_use: z.boolean().optional(),
}).strict();
const decisionBody = z.object({ decision: z.enum(["approve", "deny"]) }).strict();
const policyBody = z.object({
  delegation_enabled: z.boolean(),
  max_expiry_days: z.number().int().min(1).max(GRANT_MAX_DAYS).optional(),
  allowed_classes: classList.nullable().optional(),
  require_tier_o: classList.optional(),
  code_owner_match: z.enum(["any_path", "all_paths"]).optional(),
}).strict();
/** `PUT /orgs/{org}/delegation-policy` (§16.3): org-wide settings no workspace policy overrides. */
const orgPolicyBody = z.object({
  quote_retention_days: z.number().int().min(1).max(QUOTE_RETENTION_MAX_DAYS),
}).strict();
const ORG_POLICY_PATH = /^\/api\/v1\/orgs\/([^/]+)\/delegation-policy$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const targetOwnerSchema = z.object({
  pattern: z.string().min(1).max(256).refine(validTargetPattern, "`*` may only stand for a whole segment"),
  repo: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/u).optional(),
  owner_ids: z.array(z.string().uuid()).min(1).max(50).optional(),
}).strict().refine(entry => Boolean(entry.repo || entry.owner_ids), "an entry names a repo or people");
/** The bare array of §16.3; `{target_owners: [...]}` is also accepted, as in Cloud. */
const targetOwnersBody = z.union([
  z.array(targetOwnerSchema).max(200),
  z.object({ target_owners: z.array(targetOwnerSchema).max(200) }).strict().transform(body => body.target_owners),
]);
const claimCompleteBody = z.object({
  code: z.string().min(16).max(128),
  agent_id: z.string().min(1).max(200),
  agent_token: z.string().min(12).max(512),
}).strict();
const recipientFields = {
  recipient_agent_id: z.string().min(1).max(200),
  recipient_token: z.string().min(12).max(512),
};
const ATTESTATION_TRACE = /^[0-9a-f]{32}$/u;
const attestBody = z.object({
  ...recipientFields,
  message_id: z.string().min(1).max(200),
  accept: z.enum(["code_owners", "own_owner"]).optional(),
}).strict();
const redeemBody = z.object({
  ...recipientFields,
  approval_id: z.string().regex(/^apv_[A-Za-z0-9]{8,64}$/u),
  action: z.object({ class: actionClass, target: z.string().min(1).max(256) }).strict(),
  target_environment: approvalEnvironmentSchema.optional(),
}).strict();
const withdrawBody = z.object({
  delegate_agent_id: z.string().min(1).max(200),
  delegate_token: z.string().min(12).max(512),
  approval_id: z.string().regex(/^apv_[A-Za-z0-9]{8,64}$/u),
}).strict();
const APPROVAL_ID = /^apv_[A-Za-z0-9]{8,64}$/u;
const CLAIM_ID = /^clm_[A-Za-z0-9]{8,64}$/u;
const redactBody = z.object({ message_id: z.string().min(1).max(200) }).strict();
const GATE_REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/u;
/** As Cloud: a workflow file under `.github/workflows/` at a full ref (a tag gate: its `ref_pattern`). */
const WORKFLOW_FILE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}\/\.github\/workflows\/[A-Za-z0-9_.-]{1,200}\.ya?ml@(refs\/(?:heads|tags)\/[^\s*]{1,250}\*?)$/u;
/** A reusable workflow may also be pinned by commit SHA (`…@<40 hex>`), as GitHub reports `uses: …@<sha>`. */
const JOB_WORKFLOW_FILE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}\/\.github\/workflows\/[A-Za-z0-9_.-]{1,200}\.ya?ml@(refs\/(?:heads|tags)\/[^\s*]{1,250}\*?|[0-9a-f]{40})$/u;
/**
 * `POST /delegates/gates` (§11a.3). Every field is matched exactly against
 * the job's OIDC token: `workflow_ref` (the workflow the run started from,
 * in the gate's repo), and `job_workflow_ref` too when the publishing job runs
 * inside a reusable workflow (which may live in another repo).
 */
const gateBody = z.object({
  /** Optional: a self-host issuer from SELFHOST_DELEGATION_OIDC_ISSUERS. Default GitHub Actions. */
  issuer: z.string().max(512).optional(),
  repo: z.string().regex(GATE_REPO),
  workflow_ref: z.string().min(1).max(512),
  job_workflow_ref: z.string().min(1).max(512).optional(),
  ref: z.string().regex(/^refs\/(?:heads|tags)\/[^\s*]{1,250}$/u).optional(),
  /** Tag-triggered workflows: `refs/tags/<literal prefix>*`, a single trailing `*` and nothing else. */
  ref_pattern: z.string().regex(/^refs\/tags\/[^\s*]{1,200}\*$/u).optional(),
  // As Cloud: only events that run the gated ref's own, trusted workflow code
  // (never pull_request* or workflow_run).
  event: z.enum(["push", "workflow_dispatch", "release", "schedule"]),
  target_prefix: z.string().min(1).max(256),
  /**
   * Candidate-run release targets name the candidate's source commit, which a
   * promote workflow may legitimately not be running on. Only then, opt out
   * of requiring the target's sha to be the run's `sha` claim. Land and iOS
   * targets are always bound. As Cloud.
   */
  allow_source_sha_mismatch: z.boolean().optional(),
  /**
   * relay-control only, for a gate on a self-host issuer (whose repositories
   * Control cannot look up on GitHub): the repository's numeric ids, pinned as
   * given. Refused for a GitHub Actions gate, which is resolved on GitHub.
   */
  repository_id: z.string().regex(/^[1-9][0-9]{0,19}$/u).optional(),
  repository_owner_id: z.string().regex(/^[1-9][0-9]{0,19}$/u).optional(),
  /** relay-control only, with repository_id for a self-host issuer: the repository's default branch. */
  default_branch: z.string().regex(/^[^\s*~^:?\[\\]{1,250}$/u).optional(),
}).strict().superRefine((gate, context) => {
  // A tag gate trusts whatever commit a tag is pushed at; only binding the run
  // to the approved commit keeps an unreviewed workflow out. It cannot opt out (as Cloud).
  // An exact tag can be moved too: the opt-out needs an exact branch ref (as Cloud).
  if (gate.allow_source_sha_mismatch === true && (gate.ref_pattern !== undefined || !gate.ref?.startsWith("refs/heads/"))) {
    context.addIssue({ code: "custom", message: "allow_source_sha_mismatch needs an exact branch ref (refs/heads/…)" });
  }
  if ((gate.repository_id === undefined) !== (gate.repository_owner_id === undefined)) {
    context.addIssue({ code: "custom", message: "set repository_id and repository_owner_id together" });
  }
  if (Boolean(gate.ref) === Boolean(gate.ref_pattern)) {
    context.addIssue({ code: "custom", message: "set exactly one of ref and ref_pattern" });
  }
  // The run's own workflow lives in the gate's repository, at the gate's ref
  // (or ref pattern): a file edited on another branch never matches.
  const gateRef = gate.ref ?? gate.ref_pattern;
  const workflow = WORKFLOW_FILE.exec(gate.workflow_ref);
  if (!workflow || !gate.workflow_ref.startsWith(`${gate.repo}/.github/workflows/`) || workflow[1] !== gateRef) {
    context.addIssue({ code: "custom", message: "workflow_ref must be <repo>/.github/workflows/<file>@<the gate's ref or ref_pattern>" });
  }
  // A reusable workflow may live in another repository; its ref must be a full
  // ref, the gate's ref pattern, or (preferred across repositories) a commit SHA.
  if (gate.job_workflow_ref !== undefined) {
    const job = JOB_WORKFLOW_FILE.exec(gate.job_workflow_ref);
    if (!job || (job[1]!.endsWith("*") && job[1] !== gate.ref_pattern)) {
      context.addIssue({ code: "custom", message: "job_workflow_ref must be <owner>/<repo>/.github/workflows/<file>@<ref or commit SHA>" });
    } else {
      // A job_workflow_ref other than the run's own workflow_ref is pinned to
      // a commit SHA (a reusable workflow is matched by name only, and a branch
      // or tag can be moved to an edited workflow). Decided 2026-11-23 (D2): a
      // reusable workflow in the gate's OWN repository at exactly the gate's
      // ref needs no pin, unless the gate opts out of the source-sha binding.
      // GitHub reports a `uses: <repo>/…@<branch>` call like a local one, so a
      // redeem through such a gate also needs the token's job_workflow_sha to
      // be the run's own commit (reusableReadAtRunCommit in gates.ts).
      const jobRepo = gate.job_workflow_ref.slice(0, gate.job_workflow_ref.indexOf("/.github/workflows/"));
      const sameRepoAtGateRef = jobRepo.toLowerCase() === gate.repo.toLowerCase() && gate.ref !== undefined &&
        job[1] === gate.ref && gate.allow_source_sha_mismatch !== true;
      if (gate.job_workflow_ref !== gate.workflow_ref && !sameRepoAtGateRef && !/^[0-9a-f]{40}$/u.test(job[1]!)) {
        context.addIssue({ code: "custom", message: "a job_workflow_ref other than workflow_ref must be pinned to a 40-hex commit SHA, unless it is in the gate's own repository at the gate's ref (without allow_source_sha_mismatch)" });
      }
    }
  }
  // A prefix not anchored to this repository would let one gate redeem another repo's releases.
  // It ends at a segment boundary (`:`), so `repo:stable:` never covers `repo:stable-canary:…`.
  if (!gate.target_prefix.startsWith(`${gate.repo}:`) || !gate.target_prefix.endsWith(":") || /\s|\*/u.test(gate.target_prefix)) {
    context.addIssue({ code: "custom", message: "target_prefix must start with <repo>:, end with : and contain no wildcard" });
  }
});
const gateRedeemBody = z.object({
  approval_id: z.string().regex(/^apv_[A-Za-z0-9]{8,64}$/u),
  action: z.object({ class: actionClass, target: z.string().min(1).max(256) }).strict(),
  target_environment: approvalEnvironmentSchema.optional(),
  dry_run: z.boolean().optional(),
}).strict();
const GATE_ID = /^gate_[A-Za-z0-9]{8,64}$/u;
const GATE_REDEEM_RATE = { limit: 60, windowMs: 60_000 };
const promptDelegatesBody = z.object({
  session_agent_id: z.string().min(1).max(200),
  session_token: z.string().min(12).max(512),
}).strict();

/** The body as JSON, or null when it is empty or not JSON (Cloud's readJson). */
async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  // Past the limit, keep draining without buffering so the stream (and the
  // socket) stays open for the 413 answer.
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size <= 256 * 1024) chunks.push(buffer);
  }
  if (size > 256 * 1024) fail("payload_too_large", "Body exceeds 256 KiB", 413);
  const raw = Buffer.concat(chunks).toString("utf8");
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw.trim() ? null : undefined;
  }
}

function uniqueClasses(values: readonly ActionClass[] | undefined): ActionClass[] {
  return [...new Set(values ?? [])];
}

/** Cloud's policyRefusal: classes the policy does not allow. */
function policyRefusal(classes: readonly ActionClass[], policy: DelegationPolicy): void {
  const refused = policy.allowed_classes ? classes.filter(item => !policy.allowed_classes!.includes(item)) : [];
  if (refused.length) fail("out_of_scope", `Policy does not allow delegating: ${uniqueClasses(refused).join(", ")}`, 403);
}

export function isDelegationPath(path: string): boolean {
  return path === DELEGATION_JWKS_PATH || path === `/cloud${DELEGATION_JWKS_PATH}` || ORG_POLICY_PATH.test(path)
    || /^\/api\/v1\/workspaces\/[^/]+\/messaging\/owner-input\/attest$/.test(path)
    || path === TRUST_BACKFILL_PATH || path === ROLE_SEED_PATH || path === ROLE_QUIESCE_PATH
    || /^\/api\/v1\/workspaces\/[^/]+\/(delegates(\/.*)?|messaging\/delegation(\/redeem|\/prompt-delegates|\/withdraw)?)$/.test(path)
    || OWNER_QUESTION_SOCKET_PATH.test(path) || LEASE_AGENT_PATH.test(path);
}


/**
 * The owner-question socket (relay-node; Cloud's twin, cloud#7058, at the same
 * path and shape). The signed-in Desktop's verified bearer is the owner; the
 * body names the calling registration with {agent_id, agent_token}, which must
 * be the caller's own agent (the token is never logged or stored). One POST:
 * create with question fields, read with request_id, or cancel with
 * request_id and cancel: true.
 */
const OWNER_QUESTION_SOCKET_PATH = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/owner-questions$/;
/** relay-node polls each open question every few seconds; several can be open at once. */
const OWNER_QUESTION_SOCKET_RATE = { limit: 600, windowMs: 60_000 };
const socketAgent = {
  agent_id: z.string().min(1).max(200),
  agent_token: z.string().min(1).max(4096).regex(/^[^\s\p{Cc}]+$/u),
};
const ownerQuestionSocketBody = z.union([
  questionInputSchema.extend({ inbox_version: z.literal(1).default(1), ...socketAgent }).strict(),
  z.object({ request_id: questionIdSchema, cancel: z.literal(true), ...socketAgent }).strict(),
  z.object({ request_id: questionIdSchema, ...socketAgent }).strict(),
]);

/**
 * The credential lease agent routes (docs/credential-leases.md; Cloud's twin
 * cloud#7285 at the same paths and shapes; relay-node's client relay#2536).
 * The caller seam is the owner-question socket's: the owner's Desktop-verified
 * bearer, and {agent_id, agent_token} naming the caller's own agent. Envelope
 * {data} or {error: {code, message}}; never cached.
 */
const LEASE_AGENT_PATH = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/credential-leases(\/list|\/revoke)?$/;
/** relay-node polls a pending approval every few seconds and refreshes leases for several agents. */
const LEASE_AGENT_RATE = { limit: 600, windowMs: 60_000 };
const leaseAgentBodies = {
  request: leaseRequestSchema.extend(socketAgent).strict(),
  list: z.object({ ...socketAgent, include_inactive: z.boolean().optional() }).strict(),
  revoke: z.object({ ...socketAgent, lease_id: z.string().regex(LEASE_ID) }).strict(),
};

export function createDelegationHandler(input: DelegationRoutesInput) {
  const now = input.now ?? (() => new Date());
  const attestRefusalLogs = new RateLimiter(() => now().getTime());
  const deps: DelegationDeps = {
    database: input.database, relaycast: input.relaycast, signer: input.signer, gateOnly: input.gateOnly, now,
    quoteKey: input.quoteKey, ...(input.github ? { github: input.github } : {}),
  };

  /**
   * The live session row behind a token. Inside a transaction, `lock` takes a
   * share lock on it, so a concurrent revocation (an UPDATE of that row)
   * serializes with whatever the transaction commits.
   */
  async function sessionFacts(token: string, executor: SqlExecutor = input.database, lock = false): Promise<SessionFacts | null> {
    return (await executor.query<SessionFacts>(
      `SELECT created_at, desktop_host_name, desktop_verified_at, desktop_exchange_challenge,
              provisioned_by_token_id, scopes
         FROM token_sessions WHERE access_token_hash = $1 AND revoked_at IS NULL AND access_token_expires_at > clock_timestamp()
         ${lock ? "FOR SHARE" : ""}`,
      [hashSecret(token)],
    )).rows[0] ?? null;
  }

  /** A browser-consented and verifier-redeemed grant for this exact live session. */
  async function iosNativeVerified(token: string, executor: SqlExecutor = input.database, lockedPrincipal?: Principal): Promise<boolean> {
    // Removal locks membership before cascading to the session and receipt.
    // Keep this parent lock in the native adapter so other actors retain
    // their existing credential refusal precedence in the shared engine.
    if (lockedPrincipal && !await memberRole(executor, lockedPrincipal.workspaceId, lockedPrincipal.userId, true)) return false;
    const proof = await executor.query(
      `SELECT d.id FROM token_sessions s
        JOIN device_authorizations d ON d.api_token_session_id = s.id
         AND d.approved_by_user_id = s.user_id AND d.workspace_id = s.workspace_id
         AND d.organization_id = s.organization_id
        WHERE s.access_token_hash = $1 AND s.revoked_at IS NULL
          AND s.access_token_expires_at > clock_timestamp() AND s.desktop_exchange_challenge IS NULL
          AND s.provisioned_by_token_id IS NULL AND $3 = ANY(s.scopes)
          AND NOT ('mcp:desktop' = ANY(s.scopes)) AND d.client_kind = $2
          AND d.status = 'consumed' AND d.approved_by_oauth_grant_id IS NULL
          AND d.ios_code_challenge IS NOT NULL AND d.ios_consented_at IS NOT NULL AND d.ios_verified_at IS NOT NULL
          AND (d.requested_workspace_id IS NULL OR d.requested_workspace_id = s.workspace_id)
        ${lockedPrincipal ? "AND s.user_id = $4 AND s.organization_id = $5 AND s.workspace_id = $6 AND s.id = $7" : ""}
        ${lockedPrincipal ? "FOR SHARE OF s, d" : ""}`,
      [hashSecret(token), IOS_NATIVE_CLIENT, IOS_NATIVE_INBOX_SCOPE,
        ...(lockedPrincipal ? [lockedPrincipal.userId, lockedPrincipal.organizationId, lockedPrincipal.workspaceId, lockedPrincipal.sessionId] : [])],
    );
    return proof.rows.length === 1;
  }

  /** A redeemed browser-consent Desktop sign-in (Cloud's isVerifiedDesktopSignInBearer). */
  function desktopVerified(facts: SessionFacts | null, allowProvisioned: boolean): boolean {
    return Boolean(facts && facts.desktop_host_name && facts.desktop_verified_at && !facts.desktop_exchange_challenge
      && facts.scopes.includes("cli:auth") && !facts.scopes.includes("mcp:desktop")
      && (allowProvisioned || !facts.provisioned_by_token_id));
  }

  /**
   * A current member of `workspaceId`, which must be the workspace the
   * credential was issued for (as every other relay-control workspace route
   * requires), or 403 forbidden.
   */
  async function memberWorkspace(principal: Principal, workspaceId: string,
    observe?: { refused: (reason: string) => void; unavailable: (error: unknown) => void }) {
    if (principal.workspaceId !== workspaceId) {
      observe?.refused("desktop_workspace_scope_mismatch");
      return fail("forbidden", "Forbidden", 403);
    }
    const workspace = await input.workspaceForUser(workspaceId, principal.userId).catch((error: unknown) => {
      observe?.unavailable(error);
      return fail("forbidden", "Forbidden", 403);
    });
    if (!workspace || workspace.organizationId !== principal.organizationId) {
      observe?.refused("desktop_workspace_membership_unverified");
      return fail("forbidden", "Forbidden", 403);
    }
    return workspace;
  }

  /**
   * As memberWorkspace, for a read that needs only the workspace's id: the
   * same membership, read without workspaceForUser, which provisions a
   * Relaycast binding for an unbound workspace. A read has no side effect.
   */
  async function memberWorkspaceId(principal: Principal, workspaceId: string): Promise<string> {
    if (principal.workspaceId !== workspaceId) return fail("forbidden", "Forbidden", 403);
    const row = (await input.database.query<{ organization_id: string }>(
      `SELECT w.organization_id FROM workspaces w
         JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = $2
        WHERE w.id = $1`,
      [workspaceId, principal.userId],
    )).rows[0];
    if (!row || row.organization_id !== principal.organizationId) return fail("forbidden", "Forbidden", 403);
    return workspaceId;
  }

  /** Human-only routes: browser account session or Desktop-verified bearer, never an agent or plain CLI token. */
  async function human(request: IncomingMessage, publicPath: string, workspaceId: string,
    options: { write: boolean }): Promise<Human> {
    const { principal, authMethod } = await humanPrincipal(request, publicPath, options);
    const workspace = await memberWorkspace(principal, workspaceId);
    return { principal, workspace, authMethod, admin: workspace.role === "owner" || workspace.role === "admin" };
  }

  /** The credential half of human(): who the caller is, before any workspace lookup. */
  async function humanPrincipal(request: IncomingMessage, publicPath: string,
    options: { write: boolean; allowIosNative?: boolean }): Promise<{ principal: Principal; authMethod: AuthMethod }> {
    const headerToken = bearer(request);
    let principal: Principal | null;
    let authMethod: AuthMethod;
    if (headerToken) {
      // Recognize the credential class before applying this route's native
      // admission flag; other delegation consumers retain the default denial.
      principal = await input.authenticateAccessToken(headerToken, { allowIosNative: true });
      if (!principal) return fail("unauthorized", "Unauthorized", 401);
      if (desktopVerified(await sessionFacts(headerToken), false)) {
        authMethod = "desktop_bearer";
      } else if (options.allowIosNative && await iosNativeVerified(headerToken)) {
        authMethod = "ios_native_bearer";
      } else return fail("forbidden", "Forbidden", 403);
    } else {
      const cookie = publicPath.startsWith("/cloud/") ? controlSessionToken(request.headers.cookie) : null;
      principal = cookie ? await input.authenticateAccessToken(cookie) : null;
      if (!principal) return fail("unauthorized", "Unauthorized", 401);
      if (!principal.scopes.includes(ACCOUNT_SCOPE) || principal.pendingHandoff || principal.handoff) {
        fail("forbidden", "Forbidden", 403);
      }
      if (options.write && !cookieRequestAllowed(request, input.browserOrigins)) {
        fail("csrf_rejected", "Cross-origin request refused", 403);
      }
      authMethod = "session";
    }
    return { principal, authMethod };
  }

  /** Attest, redeem, prompt-delegates: the recipient owner's Desktop-verified bearer (Cloud's desktopBearer). */
  async function desktopCaller(request: IncomingMessage, workspaceId: string, traceId?: string) {
    const trace = traceId ? { workspaceId: UUID.test(workspaceId) ? workspaceId : null, traceId } : undefined;
    function canLog(bearerClass: "unrecognized" | "recognized"): boolean {
      const { limit, windowMs } = ATTEST_REFUSAL_LOG_RATE;
      // Separate fixed buckets keep unauthenticated traffic from spending the
      // budget for recognized sessions. Caller-supplied fields never define a bucket.
      return attestRefusalLogs.consume(bearerClass, limit, windowMs).allowed;
    }
    function logRefusal(reason: string, bearerClass: "unrecognized" | "recognized"): void {
      if (trace && canLog(bearerClass)) logRefused("attest", { ...trace, reason });
    }

    const token = bearer(request);
    if (!token) {
      logRefusal("desktop_bearer_required", "unrecognized");
      return fail("unauthorized", "Unauthorized", 401);
    }
    const principal = await input.authenticateAccessToken(token);
    if (!principal) {
      logRefusal("desktop_bearer_unverified", "unrecognized");
      return fail("unauthorized", "Unauthorized", 401);
    }
    if (!desktopVerified(await sessionFacts(token), true)) {
      logRefusal("desktop_signin_unverified", "recognized");
      return fail("forbidden", "Forbidden", 403);
    }
    const workspace = await memberWorkspace(principal, workspaceId, trace ? {
      refused: (reason) => logRefusal(reason, "recognized"),
      unavailable: (error) => {
        if (canLog("recognized")) {
          logUnavailable("attest", error, { ...trace, reason: "desktop_workspace_lookup_unavailable" });
        }
      },
    } : undefined);
    return { principal, workspace,
      stillAuthorized: async (executor?: SqlExecutor) => desktopVerified(await sessionFacts(token, executor, Boolean(executor)), true) };
  }

  /**
   * The owner-inbox Desktop routes: the same Desktop-verified bearer as
   * desktopCaller, with membership read without provisioning a Relaycast
   * binding, so a gate-only install answers too.
   */
  async function desktopInboxCaller(request: IncomingMessage, workspaceId: string) {
    const token = bearer(request);
    if (!token) return fail("unauthorized", "Unauthorized", 401);
    const principal = await input.authenticateAccessToken(token);
    if (!principal) return fail("unauthorized", "Unauthorized", 401);
    if (!desktopVerified(await sessionFacts(token), true)) fail("forbidden", "Forbidden", 403);
    await memberWorkspaceId(principal, workspaceId);
    return { principal,
      stillAuthorized: async (executor?: SqlExecutor) => desktopVerified(await sessionFacts(token, executor, Boolean(executor)), true) };
  }

  /**
   * The requester is the caller's own agent, proven by its token. A Relaycast
   * install uses the attestation proof (proveCallerAgent: the caller's binding
   * and a token that authenticates as exactly that agent). A gate-only install
   * holds rg_ tokens Relaycast does not accept: the agent must be one of the
   * caller's synced Desktop identities, and relaygate's whoami must name that
   * agent id and name (and the caller, when relaygate reports a user). Null is
   * any refusal, so a foreign agent and a missing one look the same; an
   * upstream outage throws.
   */
  async function proveInboxRequester(principal: Principal, workspaceId: string, agentId: string, token: string):
    Promise<{ agentId: string; name: string } | null> {
    if (!input.gateOnly) {
      const workspace = await memberWorkspace(principal, workspaceId);
      const bound = await proveCallerAgent(deps, { workspace, callerUserId: principal.userId, recipientAgentId: agentId, recipientToken: token });
      return bound && { agentId: bound.agentId, name: bound.name };
    }
    if (!input.relaygate) throw new Error("relaygate client is not configured");
    const rows = (await input.database.query<{ agent_name: string }>(
      `SELECT agent_name FROM desktop_relay_identities WHERE workspace_id = $1 AND user_id = $2 AND agent_remote_id = $3`,
      [workspaceId, principal.userId, agentId])).rows;
    if (rows.length !== 1) return null;
    let who: Awaited<ReturnType<RelaycastClient["whoami"]>>;
    try {
      who = await input.relaygate.whoami(token);
    } catch (error) {
      if (error instanceof RelaycastCallError && [401, 403, 404].includes(error.status)) return null;
      throw error;
    }
    if (who.agentId !== agentId || who.name !== rows[0]!.agent_name || (who.userId !== null && who.userId !== principal.userId)) return null;
    return { agentId, name: who.name };
  }

  /**
   * `/orgs/{org}/delegation-policy` (Cloud's orgAdminCaller): a browser
   * session or a Desktop-verified bearer of an active owner or admin of that
   * org, read now. A token acts only in the organization it was issued for.
   */
  async function orgAdmin(request: IncomingMessage, publicPath: string, organizationId: string,
    write: boolean): Promise<{ userId: string; authMethod: AuthMethod }> {
    const headerToken = bearer(request);
    let principal: Principal | null;
    let authMethod: AuthMethod;
    if (headerToken) {
      principal = await input.authenticateAccessToken(headerToken);
      if (!principal) return fail("unauthorized", "Unauthorized", 401);
      if (!desktopVerified(await sessionFacts(headerToken), false)) fail("forbidden", "Forbidden", 403);
      authMethod = "desktop_bearer";
    } else {
      const cookie = publicPath.startsWith("/cloud/") ? controlSessionToken(request.headers.cookie) : null;
      principal = cookie ? await input.authenticateAccessToken(cookie) : null;
      if (!principal) return fail("unauthorized", "Unauthorized", 401);
      if (!principal.scopes.includes(ACCOUNT_SCOPE) || principal.pendingHandoff || principal.handoff) {
        fail("forbidden", "Forbidden", 403);
      }
      if (write && !cookieRequestAllowed(request, input.browserOrigins)) {
        fail("csrf_rejected", "Cross-origin request refused", 403);
      }
      authMethod = "session";
    }
    const role = (await input.database.query<{ role: string }>(
      `SELECT m.role FROM organization_memberships m JOIN organizations o ON o.id = m.organization_id
        WHERE m.organization_id = $1 AND m.user_id = $2`,
      [organizationId, principal.userId],
    )).rows[0]?.role;
    if (principal.organizationId !== organizationId || (role !== "owner" && role !== "admin")) {
      fail("forbidden", "Only org owners and admins can set org delegation policy", 403);
    }
    return { userId: principal.userId, authMethod };
  }

  async function requireEnabled(workspaceId: string): Promise<DelegationPolicy> {
    const policy = await loadPolicy(input.database, workspaceId);
    if (!policy.delegation_enabled) NOT_ENABLED();
    return policy;
  }

  async function verifyClaim(workspaceId: string, body: z.infer<typeof claimCompleteBody>) {
    if (input.gateOnly || !UUID.test(workspaceId)) return null;

    const claim = (await input.database.query<{ id: string; user_id: string; workspace_id: string }>(
      `SELECT id, user_id, workspace_id FROM delegation_claims
        WHERE workspace_id = $1 AND code_hash = $2
          AND consumed_at IS NULL AND released_at IS NULL AND expires_at > now()`,
      [workspaceId, sha256Hex(body.code)],
    )).rows[0];
    if (!claim || !await memberRole(input.database, claim.workspace_id, claim.user_id)) return null;

    // Check the existing Relaycast binding without provisioning one.
    const binding = await input.relaycastBinding(claim.workspace_id);
    if (!binding) return null;
    const { relaycastWorkspaceId, relaycastApiKey } = binding;
    const agent = await input.relaycast.authenticatedAgent(body.agent_token);
    if (!agent || agent.id !== body.agent_id || (agent.workspaceId && agent.workspaceId !== relaycastWorkspaceId)) {
      return null;
    }
    // Verify the same live agent in this workspace's Relaycast roster.
    const local = await input.relaycast.getRosterAgent(relaycastApiKey, agent.name);
    if (!local || local.id !== agent.id || local.status === "released") return null;
    return { claim, agent, relaycastWorkspaceId };
  }

  function parse<T>(schema: z.ZodType<T>, body: unknown, error: string): T {
    const parsed = schema.safeParse(body);
    return parsed.success ? parsed.data : fail("invalid_request", error, 400);
  }

  function grantExpiry(value: string | undefined, policy: DelegationPolicy, from: Date): Date {
    const maxDays = Math.min(GRANT_MAX_DAYS, policy.max_expiry_days);
    const max = from.getTime() + maxDays * 86_400_000;
    const at = value ? Date.parse(value) : from.getTime() + Math.min(GRANT_DEFAULT_DAYS, maxDays) * 86_400_000;
    if (at <= from.getTime()) fail("invalid_expiry", "expires_at must be in the future", 400);
    if (at > max) fail("invalid_expiry", `expires_at may be at most ${maxDays} days away`, 400);
    return new Date(at);
  }

  async function route(request: IncomingMessage, response: ServerResponse, path: string, publicPath: string,
    method: string): Promise<boolean> {
    if (path === DELEGATION_JWKS_PATH || path === `/cloud${DELEGATION_JWKS_PATH}`) {
      if (method !== "GET") fail("method_not_allowed", "Method not allowed", 405);
      // As Cloud: a non-empty key set is cached for 5 minutes; an empty one (no
      // key configured yet) is not, so verifiers pick up a new key at once.
      // The keys come from memory, so there is no read failure to answer 503 for.
      const jwks = input.signer ? input.signer.jwks() : { keys: [] };
      response.setHeader("cache-control", jwks.keys.length ? "public, max-age=300" : "no-store");
      input.json(response, 200, jwks);
      return true;
    }
    if (path === TRUST_BACKFILL_PATH) {
      // Service-authenticated (SELFHOST_INTERNAL_TOKEN) and off without it: an
      // operator's one-shot run, never a person's or an agent's.
      const token = bearer(request);
      if (!input.internalServiceToken) return fail("not_found", "Route not found", 404);
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      if (!token || !secureEqual(token, input.internalServiceToken)) return fail("unauthorized", "Unauthorized", 401);
      const raw = await readJson(request);
      const body = parse(trustBackfillBody, raw === undefined ? {} : raw, "Invalid request");
      let report;
      try {
        report = await backfillConnectorRoots(input.database, { apply: body.apply === true, limit: body.limit, after: body.after });
      } catch (error) {
        logUnavailable("trust_backfill", error, {});
        return UNAVAILABLE();
      }
      input.json(response, 200, report, true);
      return true;
    }
    if (path === ROLE_QUIESCE_PATH) {
      // The rollback step for role bindings (docs/owner-delegates.md, "Rolling back role bindings"): before
      // rolling back below the build that added roles, every role binding ends with its grants. Service-
      // authenticated (SELFHOST_INTERNAL_TOKEN), off without it, and a DRY RUN unless `{"apply": true}`.
      // Every owner with a role binding loses all their rules, legacy included. At most `limit` owners per call:
      // rerun until a dry run lists nothing, with writes stopped first.
      const token = bearer(request);
      if (!input.internalServiceToken) return fail("not_found", "Route not found", 404);
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      if (!token || !secureEqual(token, input.internalServiceToken)) return fail("unauthorized", "Unauthorized", 401);
      const raw = await readJson(request);
      const body = parse(roleQuiesceBody, raw === undefined ? {} : raw, "Invalid request");
      let report;
      try {
        report = await quiesceRoleBindings(input.database, { apply: body.apply === true, limit: body.limit ?? 1000 });
      } catch (error) {
        logUnavailable("role_quiesce", error, {});
        return UNAVAILABLE();
      }
      input.json(response, 200, report, true);
      return true;
    }
    if (path === ROLE_SEED_PATH) {
      // The role seed (Khaliq, answer 9): every live legacy trust rule becomes
      // a Relay agents binding with the Trusted preset. Service-authenticated
      // (SELFHOST_INTERNAL_TOKEN), off without it, and a DRY RUN unless the
      // body says `{"apply": true}`. Idempotent.
      const token = bearer(request);
      if (!input.internalServiceToken) return fail("not_found", "Route not found", 404);
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      if (!token || !secureEqual(token, input.internalServiceToken)) return fail("unauthorized", "Unauthorized", 401);
      const raw = await readJson(request);
      const body = parse(roleSeedBody, raw === undefined ? {} : raw, "Invalid request");
      let report;
      try {
        report = await seedTrustedBindings(input.database, { apply: body.apply === true, limit: body.limit ?? 100,
          after: body.after ?? null, trusted: bindingFields({ role: "trusted" }, "relay_agents", null, now()) as BindingFields });
      } catch (error) {
        logUnavailable("role_seed", error, {});
        return UNAVAILABLE();
      }
      input.json(response, 200, report, true);
      return true;
    }
    const orgMatch = ORG_POLICY_PATH.exec(path);
    if (orgMatch) {
      if (method !== "GET" && method !== "PUT") fail("method_not_allowed", "Method not allowed", 405);
      let organizationId: string;
      try {
        organizationId = decodeURIComponent(orgMatch[1]!);
      } catch {
        return fail("not_found", "Organization not found", 404);
      }
      if (!UUID.test(organizationId)) fail("not_found", "Organization not found", 404);
      const caller = await orgAdmin(request, publicPath, organizationId, method === "PUT");
      if (method === "GET") {
        input.json(response, 200, await loadOrgPolicy(input.database, organizationId), true);
        return true;
      }
      const body = parse(orgPolicyBody, await readJson(request), "quote_retention_days must be an integer from 1 to 3650");
      const policy = { quote_retention_days: body.quote_retention_days };
      await input.database.transaction(async (tx) => {
        const before = await loadOrgPolicy(tx, organizationId);
        await tx.query(
          `INSERT INTO delegation_org_policies (organization_id, quote_retention_days, updated_by, updated_at)
           VALUES ($1, $2, $3, now())
           ON CONFLICT (organization_id) DO UPDATE SET quote_retention_days = EXCLUDED.quote_retention_days,
             updated_by = EXCLUDED.updated_by, updated_at = now()`,
          [organizationId, policy.quote_retention_days, caller.userId],
        );
        // Logged as org_policy.updated in each of the org's workspaces, as Cloud.
        const workspaces = (await tx.query<{ id: string }>(
          "SELECT id FROM workspaces WHERE organization_id = $1", [organizationId],
        )).rows;
        for (const workspace of workspaces) {
          await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "org_policy.updated",
            actorUserId: caller.userId, authMethod: caller.authMethod,
            data: { organization_id: organizationId, before, after: policy } });
        }
      });
      input.json(response, 200, policy, true);
      return true;
    }
    const socketQuestion = OWNER_QUESTION_SOCKET_PATH.exec(path);
    if (socketQuestion) {
      // Cloud's owner-question socket route (cloud#7058), byte-for-byte in shape: {data: view} or {error: {code, message}}.
      const reply = (status: number, body: unknown) => { input.json(response, status, body, true); return true; };
      const refuse = (code: string, message: string, status: number) => reply(status, { error: { code, message } });
      if (method !== "POST") return refuse("method_not_allowed", "Method not allowed", 405);
      let workspaceId: string;
      try {
        workspaceId = decodeURIComponent(socketQuestion[1]!);
      } catch {
        return refuse("invalid_request", "Malformed path", 400);
      }
      const caller = await desktopInboxCaller(request, workspaceId);
      input.rateLimit(response, `owner-question-socket:${caller.principal.userId}`, OWNER_QUESTION_SOCKET_RATE);
      const parsed = ownerQuestionSocketBody.safeParse(await readJson(request));
      if (!parsed.success) {
        return refuse("invalid_owner_question", "Supply a question, severity and key; or a request_id to read; or a request_id with cancel: true.", 400);
      }
      const { agent_id: agentId, agent_token: agentToken, ...body } = parsed.data;
      let agent: { agentId: string; name: string } | null;
      try {
        agent = await proveInboxRequester(caller.principal, workspaceId, agentId, agentToken);
      } catch (error) {
        logUnavailable("owner_question", error, { workspaceId });
        return refuse("unavailable", "Workspace messaging is unavailable.", 503);
      }
      if (!agent) return refuse("invalid_agent", "The agent credential does not match this workspace and agent.", 403);
      // The Desktop session is re-proven under the owner's membership lock before anything is written or read.
      const owner = { workspaceId, ownerUserId: caller.principal.userId,
        verifyCustody: (tx: SqlExecutor) => caller.stillAuthorized(tx) };
      try {
        if ("question" in body) {
          return reply(200, { data: await openQuestion(input.database, owner, { agentId: agent.agentId, name: agent.name }, body, input.now) });
        }
        if ("cancel" in body) {
          const configuredOrigin = input.browserOrigins[0];
          if (!configuredOrigin) return refuse("unavailable", "The owner inbox is unavailable.", 503);
          const actor: InboxActor = { kind: "requester", authMethod: "desktop_agent", client: inboxClientBinding(bearer(request) ?? ""),
            agentId: agent.agentId, authorize: async tx => caller.stillAuthorized(tx as SqlExecutor) };
          await ownerInbox(input.database, configuredOrigin, input.now).cancel(owner, body.request_id, actor);
        }
        const found = await readQuestion(input.database, owner, agent.agentId, body.request_id, input.now);
        if (!found) return refuse("not_found", "Owner question not found.", 404);
        if (found.status === "cancelled" && !("cancel" in body)) return refuse("question_cancelled", "The owner question was cancelled.", 410);
        return reply(200, { data: found });
      } catch (error) {
        if (error instanceof InboxError) {
          if (error.status === 429) response.setHeader("retry-after", "60");
          return refuse(error.code, error.code === "invalid_choices"
            ? "Invalid choices: send 2-10 choices with unique ids and inbox_version 1; multi_select and allow_other need choices."
            : error.code === "not_found" ? "Owner question not found." : "The owner inbox refused the question.", error.status);
        }
        if (error instanceof InboxKeyConflict) return refuse("idempotency_conflict", "This key was used for a different question, severity, choices, source or lifetime.", 409);
        if (error instanceof InboxMembershipGone || error instanceof InboxQuestionOwnerUnavailable) {
          return refuse("owner_unavailable", "An eligible owner is unavailable for this question.", 403);
        }
        throw error;
      }
    }
    const leasePath = LEASE_AGENT_PATH.exec(path);
    if (leasePath) {
      const reply = (status: number, body: unknown) => { input.json(response, status, body, true); return true; };
      if (method !== "POST") return fail("method_not_allowed", "Method not allowed", 405);
      let workspaceId: string;
      try {
        workspaceId = decodeURIComponent(leasePath[1]!);
      } catch {
        return fail("invalid_request", "Malformed path", 400);
      }
      const leases = input.credentialLeases;
      // Gate-only installs have no redeem path (proveCallerAgent refuses), so no leases either.
      if (!leases || input.gateOnly) return fail("not_enabled", "Credential leases are not enabled on this install", 404);
      const token = bearer(request);
      const caller = await desktopCaller(request, workspaceId);
      input.rateLimit(response, `credential-lease:${caller.principal.userId}`, LEASE_AGENT_RATE);
      const raw = await readJson(request);
      const op = leasePath[2] === "/list" ? "list" : leasePath[2] === "/revoke" ? "revoke" : "request";
      const parsed = leaseAgentBodies[op].safeParse(raw);
      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        return fail("invalid_request", `Invalid request at ${issue?.path.join(".") || "body"}`, 400);
      }
      const body = parsed.data as { agent_id: string; agent_token: string };
      let agent: Awaited<ReturnType<typeof proveCallerAgent>>;
      try {
        agent = await proveCallerAgent(deps, { workspace: caller.workspace, callerUserId: caller.principal.userId,
          recipientAgentId: body.agent_id, recipientToken: body.agent_token });
      } catch (error) {
        logUnavailable("credential_lease", error, { workspaceId });
        return fail("unavailable", "Workspace messaging is unavailable", 503);
      }
      if (!agent) return fail("invalid_agent", "The agent credential does not match this workspace and agent", 403);
      // The machine is the one this Desktop sign-in was issued to, never a body field.
      const machineId = (token && (await sessionFacts(token))?.desktop_host_name) || null;
      if (!machineId) return fail("forbidden", "Forbidden", 403);
      const leaseDeps: LeaseDeps = { ...leases, database: input.database, now };
      const origin = input.dashboardOrigin?.(request) ?? input.browserOrigins[0];
      const bound = agent;
      // The Desktop session and the agent's binding to this owner, both re-read on the deciding transaction.
      const custody = async (tx?: SqlExecutor) => {
        if (!await caller.stillAuthorized(tx)) return false;
        const binding = await resolveBinding(tx ?? input.database, caller.workspace.id, caller.workspace.relaycastWorkspaceId,
          bound.agentId, false);
        return binding?.userId === caller.principal.userId && binding.agentId === bound.agentId;
      };
      const leaseCaller: LeaseCaller = {
        kind: "desktop_agent", authMethod: "desktop_agent", workspace: caller.workspace, ownerUserId: caller.principal.userId,
        agentId: agent.agentId, agentName: agent.name, machineId, stillAuthorized: custody,
        approvals: {
          precheck: target => requesterGrantRefusal(deps, caller.workspace, caller.principal.userId, bound.agentId,
            { class: "credential_lease", target }),
          open: async ({ target, note, idempotencyKey }) => {
            // As request_owner_approval: never open a request whose approve link leads nowhere.
            if (!input.approvalsPageEnabled) {
              throw new LeaseError(403, "approvals_unavailable", "Owner approval requests aren't available on this install, so a "
                + "lease that needs one cannot be requested. Nothing was requested.");
            }
            if (!origin) throw new LeaseError(503, "unavailable", "The owner inbox is unavailable");
            try {
              const opened = await openApprovalRequest(input.database, { workspaceId, ownerUserId: caller.principal.userId,
                authMethod: "desktop_agent", requester: { agentId: agent!.agentId, name: agent!.name }, verifyCustody: custody,
                request: { actions: [{ class: "credential_lease", target }], note, single_use: true,
                  ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}) }, origin });
              return { request_id: opened.request_id, status: opened.status, expires_at: opened.expires_at,
                approval_id: "approval_id" in opened ? opened.approval_id : null,
                approve_url: approveUrl(origin, workspaceId, opened.request_id) };
            } catch (error) {
              if (error instanceof ApprovalRequestRefused) {
                throw new LeaseError(error.code === "idempotency_conflict" ? 409 : 403, error.code, error.message);
              }
              if (error instanceof ApprovalRequestMembershipGone) throw new LeaseError(403, "forbidden", "Forbidden");
              if (error instanceof InboxError) throw new LeaseError(error.status, error.code, "The owner inbox refused the request");
              throw error;
            }
          },
          read: async requestId => {
            const found = await readApprovalRequest(input.database, { workspaceId, ownerUserId: caller.principal.userId,
              requestId, requesterAgentId: agent!.agentId, verifyCustody: custody });
            return found && { ...found, ...(origin ? { approve_url: approveUrl(origin, workspaceId, found.request_id) } : {}) };
          },
          redeem: async (approvalId, target) => {
            const result = await redeemApproval(deps, { workspace: caller.workspace, callerUserId: caller.principal.userId,
              recipientAgentId: agent!.agentId, recipientToken: body.agent_token, approvalId,
              action: { class: "credential_lease", target }, authMethod: "desktop_bearer", stillAuthorized: caller.stillAuthorized });
            return result.ok ? { ok: true as const } : { ok: false as const, reason: result.reason };
          },
        },
      };
      if (op === "list") {
        return reply(200, { data: await listAgentLeases(leaseDeps, leaseCaller,
          (parsed.data as { include_inactive?: boolean }).include_inactive === true) });
      }
      if (op === "revoke") {
        return reply(200, { data: await revokeLease(leaseDeps, { workspaceId, leaseId: (parsed.data as { lease_id: string }).lease_id,
          who: { kind: "agent", agentId: agent.agentId, ownerUserId: caller.principal.userId }, authMethod: "desktop_agent" }) });
      }
      const { agent_id: _agentId, agent_token: _agentToken, ...leaseBody } = parsed.data as z.infer<typeof leaseAgentBodies.request>;
      const result = await requestLease(leaseDeps, leaseCaller, leaseBody);
      return reply(result.status, { data: result.data });
    }
    const match = /^\/api\/v1\/workspaces\/([^/]+)\/(delegates(?:\/(.*))?|messaging\/delegation(\/redeem|\/prompt-delegates|\/withdraw)?)$/.exec(path);
    if (!match) return false;
    let workspaceId: string;
    try {
      workspaceId = decodeURIComponent(match[1]!);
    } catch {
      return fail("invalid_request", "Malformed path", 400);
    }
    const sub = match[3];
    const json = (status: number, body: unknown) => input.json(response, status, body, true);

    // Agent routes ------------------------------------------------------
    if (match[4] === "/withdraw") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      input.rateLimit(response, `delegation-withdraw:${input.clientKey(request)}`, CLAIM_COMPLETE_RATE);
      const body = parse(withdrawBody, await readJson(request), "Invalid request");
      json(200, await withdrawApproval(body.approval_id, body.delegate_agent_id, body.delegate_token, workspaceId));
      return true;
    }
    if (match[2]!.startsWith("messaging/delegation")) {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const trace = request.headers["x-agent-relay-attestation-trace"];
      const traceId = !match[4] && typeof trace === "string" && ATTESTATION_TRACE.test(trace) ? trace : undefined;
      const caller = await desktopCaller(request, workspaceId, traceId);
      input.rateLimit(response, `delegation-attest:${caller.principal.userId}`, AGENT_ROUTE_RATE);
      const common = { workspace: caller.workspace, callerUserId: caller.principal.userId };
      if (match[4] === "/prompt-delegates") {
        const body = parse(promptDelegatesBody, await readJson(request), "Invalid request");
        let result;
        try {
          result = await promptDelegates(deps, { ...common, recipientAgentId: body.session_agent_id,
            recipientToken: body.session_token });
        } catch {
          return UNAVAILABLE();
        }
        if (!result) fail("forbidden", "The session is not yours", 403);
        json(200, result);
        return true;
      }
      if (match[4] === "/redeem") {
        const body = parse(redeemBody, await readJson(request), "Invalid request");
        json(200, await redeemApproval(deps, { ...common, recipientAgentId: body.recipient_agent_id,
          recipientToken: body.recipient_token, approvalId: body.approval_id, action: body.action,
          targetEnvironment: body.target_environment,
          authMethod: "desktop_bearer", stillAuthorized: caller.stillAuthorized }));
        return true;
      }
      const body = parse(attestBody, await readJson(request), "Invalid request");
      json(200, await attestDelegation(deps, { ...common, recipientAgentId: body.recipient_agent_id,
        recipientToken: body.recipient_token, messageId: body.message_id, accept: body.accept ?? "code_owners",
        authMethod: "desktop_bearer", traceId, stillAuthorized: caller.stillAuthorized }));
      return true;
    }

    if (sub === "gates/redeem") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      input.rateLimit(response, `delegation-gate:${input.clientKey(request)}`, GATE_REDEEM_RATE);
      const token = bearer(request);
      if (!token) return fail("unauthorized", "A GitHub Actions OIDC token is required", 401);
      const body = parse(gateRedeemBody, await readJson(request), "Invalid request");
      const dryRun = body.dry_run === true;
      // Authenticate before anything about the workspace: whether it exists,
      // has delegation on or a messaging binding is never answered to a caller
      // no trusted issuer signed for (#278 review). The verified claims are
      // handed on, so a valid token is verified once.
      let claims: WorkflowClaims;
      try {
        claims = await input.workflowOidc(token);
      } catch (error) {
        // The issuer's keys could not be read: an outage, not a forged token.
        const keysDown = error instanceof OidcKeysUnavailable;
        if (keysDown) logUnavailable("gate_redeem", error, {});
        const refused = { ok: false as const, reason: keysDown ? "unavailable" as const : "oidc_invalid" as const,
          ...(dryRun ? { dry_run: true as const } : {}) };
        json(gateRedeemStatus(refused), refused);
        return true;
      }
      const verified = claims;
      const row = (await input.database.query<{ id: string; organization_id: string }>(
        "SELECT id, organization_id FROM workspaces WHERE id::text = $1", [workspaceId],
      )).rows[0];
      if (!row) {
        // As Cloud: a workspace that does not exist has no gate for the token.
        const refused = { ok: false as const, reason: "gate_unknown" as const, ...(dryRun ? { dry_run: true as const } : {}) };
        json(gateRedeemStatus(refused), refused);
        return true;
      }
      const binding = await input.relaycastBinding(row.id);
      const workspace: DelegationWorkspace = { id: row.id, organizationId: row.organization_id,
        relaycastWorkspaceId: binding?.relaycastWorkspaceId ?? "", relaycastApiKey: binding?.relaycastApiKey ?? "" };
      // Status codes fail closed for a plain `curl -f` step (gateRedeemStatus); the body is unchanged.
      const result = await redeemThroughGate({ ...deps, gateOnly: deps.gateOnly || !binding }, {
        workspace, verifyOidc: async () => verified, oidcToken: token, approvalId: body.approval_id, action: body.action,
        targetEnvironment: body.target_environment, dryRun,
        liveDefaultBranch: liveDefaultBranchFor(row.id),
      });
      json(gateRedeemStatus(result), result);
      return true;
    }

    if (sub === "claims/complete") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      input.rateLimit(response, `delegation-claim:${input.clientKey(request)}`, CLAIM_COMPLETE_RATE);
      const body = parse(claimCompleteBody, await readJson(request), "Invalid claim");
      // Keep the same refusal for any incomplete proof, including unavailable
      // Relaycast verification. Report policy only once both proofs pass.
      const proof = await verifyClaim(workspaceId, body).catch(() => null);
      if (!proof) return INVALID_CLAIM();
      const { claim, agent, relaycastWorkspaceId } = proof;

      await input.database.transaction(async (tx) => {
        if (!await memberRole(tx, claim.workspace_id, claim.user_id, true)) return INVALID_CLAIM();
        // Serialize claim completion with policy changes.
        if (!(await loadPolicy(tx, claim.workspace_id, true)).delegation_enabled) return NOT_ENABLED();
        if (await hasNonClaimBinding(tx, claim.workspace_id, relaycastWorkspaceId, agent.id)) {
          return fail("already_bound", "This agent already has a workspace binding", 409);
        }
        const consumed = (await tx.query(
          `UPDATE delegation_claims SET consumed_at = now(), agent_id = $2
            WHERE id = $1 AND consumed_at IS NULL AND released_at IS NULL AND expires_at > now() RETURNING id`,
          [claim.id, agent.id],
        )).rows[0];
        if (!consumed) return CLAIM_CONFLICT();
        const binding = (await tx.query(
          `INSERT INTO delegation_agent_bindings (workspace_id, relaycast_workspace_id, agent_id, agent_name, user_id, claim_id)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (relaycast_workspace_id, agent_id) DO NOTHING RETURNING agent_id`,
          [claim.workspace_id, relaycastWorkspaceId, agent.id, agent.name, claim.user_id, claim.id],
        )).rows[0];
        // Rolling back here keeps the pending code usable after a competing claim.
        if (!binding) return CLAIM_CONFLICT();
        await recordDelegationAudit(tx, {
          workspaceId: claim.workspace_id, event: "delegate.claimed", ownerUserId: claim.user_id, actorAgentId: agent.id,
          authMethod: "agent_token", data: { agent_id: agent.id, claim_method: "code", claim_id: claim.id },
        });
      });
      json(200, { claim_id: claim.id, agent_id: agent.id, owner_id: claim.user_id });
      return true;
    }

    // Human-only routes ------------------------------------------------
    // GET /delegates/policy: read-only, for any member of the workspace (the
    // same credentials as the other human routes). The stored policy, or the
    // defaults when none is stored. Membership is read without provisioning a
    // Relaycast binding, so an unbound workspace answers too.
    if (sub === "policy" && method === "GET") {
      const { principal } = await humanPrincipal(request, publicPath, { write: false });
      json(200, await loadPolicy(input.database, await memberWorkspaceId(principal, workspaceId)));
      return true;
    }
    // GET /delegates/approver-candidates (cloud#6790, #6810): Cloud lists the agents an approver grant can be
    // pinned to. relay-control grants no approvers (it reads no CODEOWNERS, so POST kind=approver always
    // refuses), so it has none to list: a definite 404 `approver_grants_unavailable`, which relay-web shows as
    // "Approver grants aren't available on this install" (#owner-decisions 252314445629317120). Resolved before
    // human(), like the policy GET: membership is read without workspaceForUser, so it provisions no Relaycast
    // binding and needs no provisioner. It reads nothing else.
    if (sub === "approver-candidates" && method === "GET") {
      const { principal } = await humanPrincipal(request, publicPath, { write: false });
      await memberWorkspaceId(principal, workspaceId);
      return fail("approver_grants_unavailable", "Approver grants aren't available on this install", 404);
    }
    if (sub?.startsWith("inbox/requests/")) {
      const parts = sub.slice("inbox/requests/".length).split("/");
      const requestId = parts[0]!;
      if (!INBOX_REQUEST_ID.test(requestId)) fail("not_found", "Not found", 404);
      const configuredOrigin = input.browserOrigins[0];
      if (!configuredOrigin) fail("unavailable", "Owner inbox origin is not configured", 503);
      const service = ownerInbox(input.database, configuredOrigin!, input.now);
      // Task Ledger hook 2: a requester, or the owner's registered orchestrator or reconciler, clears a
      // still-pending request with a recorded reason. Anyone else is answered as if it did not exist.
      if (parts.length === 2 && parts[1] === "resolve" && method === "POST") {
        const token = bearer(request);
        if (!token) fail("unauthorized", "Unauthorized", 401);
        input.rateLimit(response, `owner-inbox-resolve:${input.clientKey(request)}`, AGENT_ROUTE_RATE);
        const identity = await input.relaycast.authenticatedAgent(token!);
        const binding = await input.relaycastBinding(workspaceId);
        if (!binding || identity.workspaceId !== binding.relaycastWorkspaceId) fail("not_found", "Not found", 404);
        const body = parse(resolveInputSchema, await readJson(request), "Invalid resolution");
        const source = requestId.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
        const row = (await input.database.query<{ owner_user_id: string }>(`SELECT owner_user_id::text FROM ${source}
          WHERE workspace_id=$1 AND id=$2`, [workspaceId, requestId])).rows[0];
        if (!row) fail("not_found", "Not found", 404);
        const actor: TaskActor = { kind: "agent", authMethod: "agent_token", client: inboxClientBinding(token!), agentId: identity.id,
          authorize: async () => { const live = await input.relaycast.authenticatedAgent(token!);
            return live.id === identity.id && live.workspaceId === binding!.relaycastWorkspaceId; } };
        try { json(200, await resolveOwnerRequest(service.deps, { workspaceId, ownerUserId: row!.owner_user_id }, requestId, actor, body)); }
        catch (error) { if (error instanceof InboxError) fail(error.code, error.message, error.status); throw error; }
        return true;
      }
      if (parts.length === 2 && parts[1] === "cancel" && method === "POST") {
        const token = bearer(request);
        if (!token) fail("unauthorized", "Unauthorized", 401);
        input.rateLimit(response, `owner-inbox-cancel:${input.clientKey(request)}`, AGENT_ROUTE_RATE);
        const identity = await input.relaycast.authenticatedAgent(token!);
        const binding = await input.relaycastBinding(workspaceId);
        if (!binding || identity.workspaceId !== binding.relaycastWorkspaceId) fail("not_found", "Not found", 404);
        const source = requestId.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
        const row = (await input.database.query<{ owner_user_id: string }>(`SELECT owner_user_id::text FROM ${source}
          WHERE workspace_id=$1 AND id=$2 AND requester_agent_id=$3`, [workspaceId, requestId, identity.id])).rows[0];
        if (!row) fail("not_found", "Not found", 404);
        const owner = { workspaceId, ownerUserId: row!.owner_user_id };
        const actor: InboxActor = { kind: "requester", authMethod: "agent_token", client: inboxClientBinding(token!), agentId: identity.id,
          authorize: async () => { const live = await input.relaycast.authenticatedAgent(token!);
            return live.id === identity.id && live.workspaceId === binding!.relaycastWorkspaceId; } };
        try { json(200, await service.cancel(owner, requestId, actor)); }
        catch (error) { if (error instanceof InboxError) {if (error.status === 429) response.setHeader("retry-after","60");fail(error.code,error.message,error.status);} throw error; }
        return true;
      }
      const { principal, authMethod } = await humanPrincipal(request, publicPath, { write: method !== "GET", allowIosNative: true });
      if (principal.workspaceId !== workspaceId) fail("not_found", "Not found", 404);
      const token = bearer(request) ?? controlSessionToken(request.headers.cookie) ?? "";
      const actor: InboxActor = { kind: "owner", authMethod, client: inboxClientBinding(token),
        authorize: async tx => {
          if (authMethod === "ios_native_bearer") return iosNativeVerified(token, tx as SqlExecutor, principal);
          const facts = await sessionFacts(token, tx as SqlExecutor, true);
          return authMethod === "desktop_bearer" ? desktopVerified(facts, false)
            : Boolean(facts?.scopes.includes(ACCOUNT_SCOPE));
        } };
      const owner = { workspaceId, ownerUserId: principal.userId };
      try {
        if (parts.length === 1 && method === "GET") json(200, await service.get(owner, requestId, actor));
        else if (parts.length === 2 && parts[1] === "confirmations" && method === "POST") {
          const body = parse(z.object({ decision: z.enum(["approve", "deny", "answer"]), action_digest: z.string().regex(/^[a-f0-9]{64}$/u),
            answer: z.string().trim().min(1).max(4000).optional(), choice_id: choiceIdSchema.optional(),
            choice_ids: z.array(choiceIdSchema).min(1).max(10).optional() }).strict(), await readJson(request), "Invalid confirmation");
          json(201, await service.prepare(owner, requestId, actor, body));
        } else if (parts.length === 2 && parts[1] === "dismiss" && method === "POST") {
          // The owner clears a card without deciding it. Nothing is approved or answered.
          const body = parse(dismissInputSchema, await readJson(request), "Invalid dismissal");
          json(200, await resolveOwnerRequest(service.deps, owner, requestId, { kind: "owner", authMethod, client: actor.client,
            authorize: actor.authorize }, { resolution: "dismissed", reason: "owner_dismissed", reason_detail: body.reason_detail,
            idempotency_key: body.idempotency_key }));
        } else if (parts.length === 3 && parts[1] === "confirmations" && method === "POST" && INBOX_CONFIRMATION_ID.test(parts[2]!)) {
          const body = parse(z.object({ confirmation_token: z.string().regex(/^[a-f0-9]{64}$/u),
            action_digest: z.string().regex(/^[a-f0-9]{64}$/u) }).strict(), await readJson(request), "Invalid confirmation");
          json(200, await service.confirm(owner, requestId, parts[2]!, actor, body));
        } else fail("method_not_allowed", "Method not allowed", 405);
      } catch (error) {
        if (error instanceof InboxError) {if (error.status === 429) response.setHeader("retry-after","60");fail(error.code,error.message,error.status);}
        throw error;
      }
      return true;
    }
    if (sub?.startsWith("inbox/reviewers/")) {
      if (method !== "PUT") fail("method_not_allowed", "Method not allowed", 405);
      const { principal, authMethod } = await humanPrincipal(request, publicPath, { write: true });
      await memberWorkspaceId(principal, workspaceId);
      const grantId = sub.slice("inbox/reviewers/".length);
      if (!z.uuid().safeParse(grantId).success) fail("not_found", "Connection not found", 404);
      const { enabled } = parse(z.object({ enabled: z.boolean() }).strict(), await readJson(request), "Invalid inbox consent");
      const changed = await input.database.transaction(async tx => {
        if (!await memberRole(tx, workspaceId, principal.userId, true)) fail("forbidden", "Forbidden", 403);
        const match = `id = $1 AND workspace_id = $2 AND user_id = $3 AND revoked_at IS NULL
           AND resource ~ '^https?://[^/]+(/cloud/api/v1/mcp/shared-sessions|/mcp)$'`;
        const params = [grantId, workspaceId, principal.userId];
        const [grant] = (await tx.query<{ owner_inbox_read: boolean }>(
          `SELECT owner_inbox_read FROM mcp_oauth_grants WHERE ${match} FOR UPDATE`, params)).rows;
        if (!grant) return false;
        if (grant.owner_inbox_read === enabled) return true;
        await tx.query("UPDATE mcp_oauth_grants SET owner_inbox_read = $2 WHERE id = $1", [grantId, enabled]);
        await recordDelegationAudit(tx, { workspaceId, event: "human_inbox.reviewer_changed", actorUserId: principal.userId,
          ownerUserId: principal.userId, authMethod, data: { oauth_grant_id: grantId, enabled } });
        return true;
      });
      if (!changed) fail("not_found", "Connection not found", 404);
      json(200, { grant_id: grantId, enabled });
      return true;
    }
    // Task Ledger hook 4: an owner's registered orchestrator or reconciler files a stalled-task or
    // unconfirmed-delivery card for a task's agent. The owner is one who granted this agent.
    if (sub === "inbox/escalations") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const token = bearer(request);
      if (!token) fail("unauthorized", "Unauthorized", 401);
      input.rateLimit(response, `owner-inbox-escalations:${input.clientKey(request)}`, AGENT_ROUTE_RATE);
      const identity = await input.relaycast.authenticatedAgent(token!);
      const binding = await input.relaycastBinding(workspaceId);
      if (!binding || identity.workspaceId !== binding.relaycastWorkspaceId) fail("not_found", "Not found", 404);
      const body = parse(escalationInputSchema, await readJson(request), "Invalid escalation");
      const owners = await controllerOwners(input.database, workspaceId, identity.id);
      const ownerUserId = body.owner_user_id ?? (owners.length === 1 ? owners[0] : undefined);
      if (!owners.length || (body.owner_user_id && !owners.includes(body.owner_user_id))) fail("not_a_task_controller", "This agent is not a task controller for that owner", 403);
      if (!ownerUserId) fail("owner_required", "This agent is a task controller for more than one owner; set owner_user_id", 400);
      try {
        json(200, await fileTaskEscalation(input.database, { workspaceId, ownerUserId: ownerUserId! }, { agentId: identity.id, name: identity.name },
          body, input.now));
      } catch (error) {
        if (error instanceof InboxError) { if (error.status === 429) response.setHeader("retry-after", "60"); fail(error.code, error.message, error.status); }
        if (error instanceof InboxKeyConflict) fail("idempotency_conflict", "This request key was used for a different escalation", 409);
        if (error instanceof InboxMembershipGone) fail("not_found", "Not found", 404);
        throw error;
      }
      return true;
    }
    // Task Ledger hook 3: a controller agent leases, acknowledges, replays and reads its task events.
    if (sub?.startsWith("inbox/events/")) {
      const action = sub.slice("inbox/events/".length);
      if (!["claim", "ack", "replay", "feed"].includes(action)) fail("not_found", "Not found", 404);
      if (method !== (action === "feed" ? "GET" : "POST")) fail("method_not_allowed", "Method not allowed", 405);
      const token = bearer(request);
      if (!token) fail("unauthorized", "Unauthorized", 401);
      input.rateLimit(response, `owner-inbox-events:${input.clientKey(request)}`, AGENT_ROUTE_RATE);
      const identity = await input.relaycast.authenticatedAgent(token!);
      const binding = await input.relaycastBinding(workspaceId);
      if (!binding || identity.workspaceId !== binding.relaycastWorkspaceId) fail("not_found", "Not found", 404);
      const configuredOrigin = input.browserOrigins[0];
      if (!configuredOrigin) fail("unavailable", "Owner inbox origin is not configured", 503);
      const deps = ownerInbox(input.database, configuredOrigin!, input.now).deps;
      const actor: TaskActor & { kind: "agent" } = { kind: "agent", authMethod: "agent_token", client: inboxClientBinding(token!),
        agentId: identity.id, authorize: async () => { const live = await input.relaycast.authenticatedAgent(token!);
          return live.id === identity.id && live.workspaceId === binding!.relaycastWorkspaceId; } };
      try {
        if (action === "feed") {
          const query = new URL(request.url ?? "/", "http://localhost").searchParams;
          const feed = parse(feedInputSchema, { ...(query.has("after") ? { after: query.get("after") } : {}),
            ...(query.has("limit") ? { limit: Number(query.get("limit")) } : {}) }, "Invalid event feed query");
          json(200, await feedTaskEvents(deps, { workspaceId, actor }, feed));
        } else if (action === "claim") json(200, await claimTaskEvents(deps, workspaceId, actor, parse(claimInputSchema, await readJson(request), "Invalid claim")));
        else if (action === "ack") json(200, await ackTaskEvents(deps, workspaceId, actor, parse(ackInputSchema, await readJson(request), "Invalid acknowledgement")));
        else json(200, await replayTaskEvents(deps, { workspaceId, actor }, parse(replayInputSchema, await readJson(request), "Invalid replay")));
      } catch (error) { if (error instanceof InboxError) fail(error.code, error.message, error.status); throw error; }
      return true;
    }
    // The owner's own task event feed and replay.
    if (sub === "inbox/owner-events" || sub === "inbox/owner-events/replay") {
      const replay = sub.endsWith("/replay");
      if (method !== (replay ? "POST" : "GET")) fail("method_not_allowed", "Method not allowed", 405);
      const { principal, authMethod } = await humanPrincipal(request, publicPath, { write: replay });
      if (principal.workspaceId !== workspaceId) fail("not_found", "Not found", 404);
      const credential = bearer(request) ?? controlSessionToken(request.headers.cookie) ?? "";
      const actor: TaskActor & { kind: "owner" } = { kind: "owner", authMethod, client: inboxClientBinding(credential),
        authorize: async tx => {
          const facts = await sessionFacts(credential, tx as SqlExecutor, true);
          return authMethod === "desktop_bearer" ? desktopVerified(facts, false) : Boolean(facts?.scopes.includes(ACCOUNT_SCOPE));
        } };
      const configuredOrigin = input.browserOrigins[0];
      if (!configuredOrigin) fail("unavailable", "Owner inbox origin is not configured", 503);
      const deps = ownerInbox(input.database, configuredOrigin!, input.now).deps;
      const owner = { workspaceId, ownerUserId: principal.userId };
      try {
        if (replay) json(200, await replayTaskEvents(deps, { owner, actor }, parse(replayInputSchema, await readJson(request), "Invalid replay")));
        else {
          const query = new URL(request.url ?? "/", "http://localhost").searchParams;
          const feed = parse(feedInputSchema, { ...(query.has("after") ? { after: query.get("after") } : {}),
            ...(query.has("limit") ? { limit: Number(query.get("limit")) } : {}) }, "Invalid event feed query");
          json(200, await feedTaskEvents(deps, { owner, actor }, feed));
        }
      } catch (error) { if (error instanceof InboxError) fail(error.code, error.message, error.status); throw error; }
      return true;
    }
    // Task Ledger hook 2: the owner's registry of agents allowed to act as orchestrator or reconciler.
    if (sub === "inbox/task-controllers" || sub?.startsWith("inbox/task-controllers/")) {
      const controllerId = sub === "inbox/task-controllers" ? null : sub.slice("inbox/task-controllers/".length);
      if (controllerId === null ? method !== "GET" && method !== "POST" : method !== "DELETE") fail("method_not_allowed", "Method not allowed", 405);
      if (controllerId !== null && !/^itc_[a-f0-9]{32}$/u.test(controllerId)) fail("not_found", "Not found", 404);
      const { principal, authMethod } = await humanPrincipal(request, publicPath, { write: method !== "GET" });
      if (principal.workspaceId !== workspaceId) fail("not_found", "Not found", 404);
      const credential = bearer(request) ?? controlSessionToken(request.headers.cookie) ?? "";
      const actor: TaskActor & { kind: "owner" } = { kind: "owner", authMethod, client: inboxClientBinding(credential),
        authorize: async tx => {
          const facts = await sessionFacts(credential, tx as SqlExecutor, true);
          return authMethod === "desktop_bearer" ? desktopVerified(facts, false) : Boolean(facts?.scopes.includes(ACCOUNT_SCOPE));
        } };
      const configuredOrigin = input.browserOrigins[0];
      if (!configuredOrigin) fail("unavailable", "Owner inbox origin is not configured", 503);
      const deps = ownerInbox(input.database, configuredOrigin!, input.now).deps;
      const owner = { workspaceId, ownerUserId: principal.userId };
      try {
        if (method === "GET") {
          json(200, await listTaskControllers(deps, owner, actor,
            new URL(request.url ?? "/", "http://localhost").searchParams.get("include_revoked") === "1"));
        } else if (method === "POST") {
          const body = parse(taskControllerInputSchema, await readJson(request), "Invalid task controller");
          const granted = await grantTaskController(deps, owner, actor, body);
          json(granted.created ? 201 : 200, granted.controller);
        } else json(200, await revokeTaskController(deps, owner, actor, controllerId!));
      } catch (error) { if (error instanceof InboxError) fail(error.code, error.message, error.status); throw error; }
      return true;
    }
    if (sub === "inbox" || sub?.startsWith("inbox/questions/")) {
      if (method !== (sub === "inbox" ? "GET" : "POST")) fail("method_not_allowed", "Method not allowed", 405);
      const versionedInbox = sub === "inbox" && new URL(request.url ?? "/", "http://localhost").searchParams.get("inbox_version") === "1";
      const { principal, authMethod } = await humanPrincipal(request, publicPath, { write: method === "POST", allowIosNative: versionedInbox });
      if (versionedInbox) {
        if (principal.workspaceId !== workspaceId) fail("not_found", "Not found", 404);
      } else await memberWorkspaceId(principal, workspaceId);
      const owner = { workspaceId, ownerUserId: principal.userId };
      const at = now();
      if (sub === "inbox") {
        const parameters = new URL(request.url ?? "/", "http://localhost").searchParams;
        const limit = parse(z.coerce.number().int().min(1).max(200),
          parameters.get("limit") ?? 100, "Invalid inbox limit");
        if (parameters.get("inbox_version") === "1") {
          const credential = bearer(request) ?? controlSessionToken(request.headers.cookie) ?? "";
          const actor: InboxActor = { kind: "owner", authMethod, client: inboxClientBinding(credential),
            authorize: async tx => {
              if (authMethod === "ios_native_bearer") return iosNativeVerified(credential, tx as SqlExecutor, principal);
              const facts = await sessionFacts(credential, tx as SqlExecutor, true);
              return authMethod === "desktop_bearer" ? desktopVerified(facts, false) : Boolean(facts?.scopes.includes(ACCOUNT_SCOPE));
            } };
          try { json(200, await ownerInbox(input.database, input.browserOrigins[0]!, input.now).list(owner, actor, limit)); }
          catch (error) { if (error instanceof InboxError) fail(error.code,error.message,error.status); throw error; }
          return true;
        }
        const inbox = await input.database.transaction(async tx => {
          if (!await memberRole(tx, workspaceId, principal.userId, true)) fail("forbidden", "Forbidden", 403);
          return listPendingOwnerRequests(tx, owner, limit, at, input.now);
        });
        json(200, inbox);
        return true;
      }

      const questionId = sub.slice("inbox/questions/".length);
      if (!questionIdSchema.safeParse(questionId).success) fail("not_found", "Question not found", 404);
      const body = parse(answerInputSchema, await readJson(request), "Invalid answer");
      const result = await answerQuestion(input.database, owner, questionId, body, authMethod, input.now).catch((error: unknown) => {
        if (error instanceof InboxKeyConflict) return fail("already_answered", "This question was already answered", 409);
        if (error instanceof InboxError) return fail(error.code, error.code === "invalid_choice"
          ? "Pick one of this question's choice_ids (several only when multi_select; free text only when allow_other)" : "Invalid answer", error.status);
        if (error instanceof InboxQuestionExpired) {
          logRefused("owner_question", { reason: "expired", requestId: questionId });
          return fail("expired", "This question has expired", 409);
        }
        if (error instanceof InboxMembershipGone) return fail("forbidden", "Forbidden", 403);
        throw error;
      });
      if (!result) fail("not_found", "Question not found", 404);
      json(200, result);
      return true;
    }
    const caller = await human(request, publicPath, workspaceId, { write: method !== "GET" });
    const { principal, workspace } = caller;
    const actor = { actorUserId: principal.userId, authMethod: caller.authMethod };

    // Credential lease rules and the lease ledger (docs/credential-leases.md). Rules: any member reads, owners and
    // admins write. Leases: admins see and revoke every lease, a member those of their own agents.
    if (sub === "credential-lease-policies" || sub?.startsWith("credential-lease-policies/")
      || sub === "credential-leases" || sub?.startsWith("credential-leases/")) {
      const leases = input.credentialLeases;
      if (!leases || input.gateOnly) return fail("not_enabled", "Credential leases are not enabled on this install", 404);
      const leaseDeps: LeaseDeps = { ...leases, database: input.database, now };
      const run = async <T>(work: () => Promise<T>): Promise<T> => {
        try {
          return await work();
        } catch (error) {
          if (error instanceof LeaseError) return fail(error.code, error.message, error.status);
          throw error;
        }
      };
      if (sub === "credential-lease-policies") {
        if (method === "GET") {
          json(200, await listLeasePolicies(input.database, workspace.id));
          return true;
        }
        if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
        if (!caller.admin) fail("forbidden", "Only org owners and admins can set credential lease rules", 403);
        const body = parse(leasePolicyCreateSchema, await readJson(request), "Invalid lease rule");
        json(201, await run(() => createLeasePolicy(input.database, { workspaceId: workspace.id, userId: principal.userId,
          authMethod: caller.authMethod, body })));
        return true;
      }
      if (sub.startsWith("credential-lease-policies/")) {
        const policyId = sub.slice("credential-lease-policies/".length);
        if (!LEASE_POLICY_ID.test(policyId)) fail("not_found", "Lease rule not found", 404);
        if (method !== "DELETE") fail("method_not_allowed", "Method not allowed", 405);
        if (!caller.admin) fail("forbidden", "Only org owners and admins can set credential lease rules", 403);
        json(200, await run(() => revokeLeasePolicy(input.database, { workspaceId: workspace.id, policyId, userId: principal.userId,
          authMethod: caller.authMethod })));
        return true;
      }
      if (sub === "credential-leases") {
        if (method !== "GET") fail("method_not_allowed", "Method not allowed", 405);
        const query = new URL(request.url ?? "/", "http://localhost").searchParams;
        const all = query.get("all") === "1";
        if (all && !caller.admin) fail("forbidden", "Only org owners and admins can list every lease", 403);
        json(200, await listWorkspaceLeases(leaseDeps, { workspaceId: workspace.id, userId: principal.userId, admin: all,
          includeInactive: query.get("include_inactive") === "1" }));
        return true;
      }
      const revokePath = /^credential-leases\/([^/]+)\/revoke$/u.exec(sub);
      if (!revokePath || !LEASE_ID.test(revokePath[1]!)) fail("not_found", "Not found", 404);
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      json(200, await run(() => revokeLease(leaseDeps, { workspaceId: workspace.id, leaseId: revokePath![1]!,
        who: caller.admin ? { kind: "admin", userId: principal.userId } : { kind: "owner", userId: principal.userId },
        authMethod: caller.authMethod })));
      return true;
    }

    if (sub === undefined) {
      if (method === "GET") {
        const all = new URL(request.url ?? "/", "http://localhost").searchParams.get("all") === "1";
        if (all && !caller.admin) fail("forbidden", "Only org owners and admins can list every grant", 403);
        const rows = (await input.database.query<GrantRow>(
          `SELECT * FROM delegation_grants WHERE workspace_id = $1 AND ($2::boolean OR owner_user_id = $3)
            ORDER BY created_at DESC`,
          [workspace.id, all, principal.userId],
        )).rows;
        const at = now();
        json(200, { grants: rows.map(row => grantView(row, at)) });
        return true;
      }
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const body = parse(createGrantBody, await readJson(request), "Invalid grant");
      const policy = await requireEnabled(workspace.id);
      const scopes: Scope[] = body.scopes.map(scope => ({ class: scope.class, targets: [...new Set(scope.targets)] }));
      policyRefusal(scopes.map(scope => scope.class), policy);
      const expiresAt = grantExpiry(body.expires_at, policy, now());
      // The delegate must have exactly one Control binding, owned by this
      // person. A name is never accepted, only the immutable agent id.
      const binding = await resolveBinding(input.database, workspace.id, workspace.relaycastWorkspaceId,
        body.delegate_agent_id, true);
      if (!binding || binding.userId !== principal.userId) {
        fail("not_delegate", "The agent must be bound to you; claim it first", 403);
      }
      // A connected assistant (hosted participant) must prove out as the owner's connector root, as in Cloud.
      if (binding!.source === "hosted" && !await connectorRootProven(trustProver(deps, workspace, false), principal.userId, binding!.agentId)) {
        fail("not_delegate", "The agent must be bound to you; claim it first", 403);
      }
      // A granted approver is pinned to the exact identity bound to the owner
      // now: its agent id (above) and the address that binding has.
      const approver = body.kind === "approver" ? { address: body.delegate_address!,
        githubLogins: [...new Set((body.github_logins ?? []).map(login => login.toLowerCase()))] } : null;
      // Every refused approver grant is logged (delegation.refused, op approver_grant): ids and reasons only, as Cloud.
      const refuseApprover = (reason: string, extra: Record<string, string> = {}) =>
        logRefused("approver_grant", { workspaceId: workspace.id, reason, agentId: binding!.agentId, ...extra });
      if (approver && body.delegate_principal_id) {
        const live = await input.relaycast.getRosterAgent(workspace.relaycastApiKey, binding!.name);
        if (!live || live.id !== binding!.agentId || live.name !== binding!.name || live.status === "released" ||
            live.principalId !== body.delegate_principal_id) {
          refuseApprover("identity_mismatch");
          fail("identity_mismatch", "The owner-bound agent does not have the selected Relay principal", 403);
        }
      } else if (approver && !binding!.address) {
        // A claimed agent carries no address, so it cannot be pinned.
        refuseApprover("identity_unpinnable");
        fail("identity_mismatch", "An approver must be an agent Control knows the exact address of (a desktop or hosted identity); a claimed agent has none", 403);
      }
      if (approver && !body.delegate_principal_id && binding!.address !== approver.address) {
        refuseApprover("identity_mismatch");
        fail("identity_mismatch", "delegate_address is not the address this agent is bound at", 403);
      }
      if (approver) {
        // Granted per repository, by a code owner of each: never more than the granter could approve
        // themselves (Cloud's twin, cloud#6730). Cloud reads CODEOWNERS fresh on every governing branch
        // (the default branch and the repository's configured merge targets); relay-control reads no
        // GitHub, so it cannot confirm that and refuses. A definite refusal, not an outage: nothing here
        // would succeed on retry.
        const repos = approverScopeRepositories(scopes);
        if (!repos) {
          refuseApprover("approver_target_not_repo");
          fail("approver_target_not_repo", "Every approver scope target must name an exact owner/repo", 400);
        }
        // Release class only, in a repository with an approver allow-list, as Cloud (cloud#6789): refused before the
        // code-owner check, which relay-control always refuses.
        const scopeRefused = approverScopeRefusal(scopes, repos!);
        if (scopeRefused) {
          refuseApprover(scopeRefused.code);
          fail(scopeRefused.code, scopeRefused.error, 400);
        }
        const repo = repos![0]!;
        // As Cloud: a name that is not exactly owner/repo (an owner with `_` or `.`, a `.` or `..` name) has
        // no governing branches, so it is `unconfigured`.
        if (!splitRepository(repo)) {
          refuseApprover("unconfigured", { repo, merge_targets: "unconfigured" });
          fail("not_code_owner", `${repo} has no configured merge targets, so its governing branches are unknown; approvers can't be granted for it yet`, 403);
        }
        refuseApprover("codeowners_unreadable", { repo });
        fail("not_code_owner", `relay-control cannot read CODEOWNERS, so it cannot confirm you are a code owner of all of ${repo
        }; approver grants are unavailable on this install`, 403);
      }
      const requireTierO = uniqueClasses(body.require_tier_o);
      let row: GrantRow;
      try {
        row = await input.database.transaction(async (tx) => {
          // Serialize with policy writers: lock the policy row and check the
          // committed policy, so a concurrent policy change cannot miss this grant.
          const locked = (await tx.query("SELECT 1 FROM delegation_policies WHERE workspace_id = $1 FOR UPDATE",
            [workspace.id])).rows.length > 0;
          const current = await loadPolicy(tx, workspace.id);
          if (!locked || !current.delegation_enabled) NOT_ENABLED();
          policyRefusal(scopes.map(scope => scope.class), current);
          // As Cloud: the grant must fit the policy as it stands inside the
          // creating transaction (403 out_of_scope otherwise).
          if (!grantFitsPolicy({ scopes, expires_at: expiresAt, created_at: now() }, current)) {
            fail("out_of_scope", "The grant does not fit the workspace policy", 403);
          }
          await lockGrantAndClaims(tx, workspace.id, principal.userId, binding!.agentId);
          // Re-proved under those locks, on this transaction (as Cloud): a
          // claim release that committed first refuses the grant; one that
          // waits re-reads the grants once it has the claim and revokes this one.
          const bound = await resolveBinding(tx, workspace.id, workspace.relaycastWorkspaceId, binding!.agentId, true);
          if (!bound || bound.userId !== principal.userId) {
            fail("not_delegate", "The agent must be bound to you; claim it first", 403);
          }
          if (approver && bound!.address !== approver.address) {
            refuseApprover("identity_mismatch");
            fail("identity_mismatch", "delegate_address is not the address this agent is bound at", 403);
          }
          await expireLapsed(tx, workspace.id, principal.userId, binding!.agentId);
          const existing = (await tx.query<GrantRow>(
            `SELECT * FROM delegation_grants
              WHERE workspace_id = $1 AND owner_user_id = $2 AND delegate_agent_id = $3 AND status = 'active'`,
            [workspace.id, principal.userId, binding!.agentId],
          )).rows[0];
          // The owner's own grant wins over the trust rule (#owner-decisions
          // 251241083284656128 answer 1): a rule-backed grant for the pair gives way.
          if (existing?.trust_rule_id) {
            await revokeGrants(tx, { workspaceId: workspace.id, grantIds: [existing.id], actorUserId: principal.userId,
              reason: "superseded_by_grant", authMethod: caller.authMethod });
          } else if (existing) throw new GrantConflict();
          const created = (await tx.query<GrantRow>(
            `INSERT INTO delegation_grants
               (id, workspace_id, organization_id, owner_user_id, delegate_agent_id, delegate_agent_name,
                scopes, require_tier_o, expires_at, created_auth_method, kind, delegate_address, approver_github_logins)
             VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13) RETURNING *`,
            [mintId("grt"), workspace.id, workspace.organizationId, principal.userId, binding!.agentId, binding!.name,
              JSON.stringify(scopes), requireTierO, expiresAt, caller.authMethod, approver ? "approver" : "delegate",
              approver?.address ?? null, approver?.githubLogins ?? []],
          )).rows[0]!;
          await recordDelegationAudit(tx, {
            workspaceId: workspace.id, event: "grant.created", ...actor, ownerUserId: principal.userId, grantId: created.id,
            data: { delegate_agent_id: binding!.agentId, scope_diff: { added: scopes, removed: [] },
              require_tier_o: requireTierO, expires_at: expiresAt.toISOString(),
              ...(approver ? { kind: "approver", delegate_address: approver.address, approver_github_logins: approver.githubLogins } : {}) },
          });
          return created;
        });
      } catch (error) {
        if (error instanceof DelegationHttpError) throw error;
        if (error instanceof GrantConflict || (error as { code?: string })?.code === "23505") {
          return fail("grant_exists", "This agent already has an active grant; narrow it or revoke it first", 409);
        }
        throw error;
      }
      json(201, grantView(row, now()));
      return true;
    }

    if (sub === "gates") {
      return await gateRegistry().catch((error: unknown) => {
        // A refusal is answered as is; anything else is an outage, logged (op gate_registry), as Cloud.
        const known = error as { status?: unknown; code?: unknown };
        if (!(error instanceof DelegationHttpError) && !(typeof known?.status === "number" && typeof known.code === "string")) {
          logUnavailable("gate_registry", error, { workspaceId: workspace.id });
        }
        throw error;
      });
    }
    async function gateRegistry(): Promise<boolean> {
      if (method === "GET") {
        const all = new URL(request.url ?? "/", "http://localhost").searchParams.get("all") === "1";
        if (all && !caller.admin) fail("forbidden", "Only org owners and admins can list every gate", 403);
        const rows = (await input.database.query<GateRow>(
          `SELECT * FROM delegation_gates WHERE workspace_id = $1 AND deleted_at IS NULL
             AND ($2::boolean OR owner_user_id = $3) ORDER BY created_at`,
          [workspace.id, all, principal.userId],
        )).rows;
        json(200, { gates: rows.map(gateView) });
        return true;
      }
      if (method === "POST") {
        const body = parse(gateBody, await readJson(request), "Invalid gate");
        const issuer = (body.issuer ?? input.oidcIssuers[0]!).replace(/\/+$/, "");
        if (!input.oidcIssuers.includes(issuer)) fail("invalid_request", "issuer must be GitHub Actions or a configured issuer", 400);
        await requireEnabled(workspace.id);
        // D5 (#owner-decisions 250887862744305664): only an org owner or admin may own a gate.
        if (!caller.admin) fail("gate_owner_unqualified", "Only an org owner or admin may register a release gate", 403);
        // As Cloud: the gate is pinned to the repository's GitHub ids at
        // registration (the workspace's GitHub connection, else the public
        // API; the canonical name must match). Redeem never pins.
        let repository: { repositoryId: string; repositoryOwnerId: string; defaultBranch: string };
        if (issuer === GITHUB_ACTIONS_OIDC_ISSUER) {
          if (body.repository_id !== undefined || body.default_branch !== undefined) {
            fail("invalid_request", "repository_id and default_branch are resolved on GitHub for a GitHub Actions gate", 400);
          }
          let resolved;
          try {
            resolved = await resolveGateRepository({ repo: body.repo, fetchImpl: input.githubFetch ?? globalThis.fetch,
              token: input.githubToken ? await input.githubToken(workspace.id, principal.userId) : null });
          } catch (error) {
            if (!(error instanceof GithubUnavailable)) throw error;
            logUnavailable("gate_registry", error, { workspaceId: workspace.id });
            return fail("unavailable", "GitHub could not be reached to resolve the repository", 503);
          }
          if (!resolved) {
            return fail("repository_unresolved", "GitHub knows no repository by that name that this workspace can see", 422);
          }
          repository = resolved;
        } else {
          // A self-host issuer's repositories are not on github.com: the owner
          // names the ids and the default branch (relay-control only).
          if (body.repository_id === undefined || body.default_branch === undefined) {
            fail("invalid_request", "A gate on a self-host issuer needs repository_id, repository_owner_id and default_branch", 400);
          }
          repository = { repositoryId: body.repository_id!, repositoryOwnerId: body.repository_owner_id!,
            defaultBranch: body.default_branch! };
        }
        // As Cloud: the source-sha opt-out is only for a gate on the repository's default branch.
        if (body.allow_source_sha_mismatch === true && body.ref !== `refs/heads/${repository.defaultBranch}`) {
          fail("invalid_request", "allow_source_sha_mismatch needs ref to be the repository's default branch", 400);
        }
        const row = await input.database.transaction(async (tx) => {
          // Held until commit, as Cloud: a departure cannot finish between the
          // caller's membership check and this insert and leave a live gate.
          const role = await memberRole(tx, workspace.id, principal.userId, true);
          if (!role) fail("forbidden", "Forbidden", 403);
          if (!qualifiedGateOwner(role)) fail("gate_owner_unqualified", "Only an org owner or admin may register a release gate", 403);
          // As every delegation write: delegation turned off after the check
          // above refuses the gate (the policy row is share-locked until
          // commit, after the membership row, as decideUnderLocks takes them).
          if (!(await loadPolicy(tx, workspace.id, true)).delegation_enabled) NOT_ENABLED();
          // At most MAX_GATES_PER_WORKFLOW live gates per (workspace, repository,
          // workflow file without its @ref, so all tag patterns share one cap),
          // counted under an advisory lock so concurrent registrations cannot
          // both slip under the limit.
          const workflowFile = gateWorkflowFile(body.workflow_ref);
          await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            [`delegation-gates:${workspace.id}:${body.repo.toLowerCase()}:${workflowFile}`]);
          const live = (await tx.query<{ workflow_ref: string }>(
            `SELECT workflow_ref FROM delegation_gates
              WHERE workspace_id = $1 AND lower(repo) = lower($2) AND deleted_at IS NULL`,
            [workspace.id, body.repo])).rows.filter(item => gateWorkflowFile(item.workflow_ref) === workflowFile).length;
          if (live >= MAX_GATES_PER_WORKFLOW) {
            fail("gate_limit", `At most ${MAX_GATES_PER_WORKFLOW} live gates per repository and workflow`, 409);
          }
          const created = (await tx.query<GateRow>(
            `INSERT INTO delegation_gates
               (id, workspace_id, owner_user_id, issuer, repo, workflow_ref, job_workflow_ref, ref, ref_pattern, event,
                target_prefix, allow_source_sha_mismatch, repository_id, repository_owner_id, default_branch,
                created_auth_method)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) RETURNING *`,
            [mintId("gate"), workspace.id, principal.userId, issuer, body.repo, body.workflow_ref, body.job_workflow_ref ?? null,
              body.ref ?? null, body.ref_pattern ?? null, body.event, body.target_prefix, body.allow_source_sha_mismatch === true,
              repository.repositoryId, repository.repositoryOwnerId, repository.defaultBranch, caller.authMethod],
          )).rows[0]!;
          await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "gate.registered", ...actor,
            ownerUserId: principal.userId, data: gateView(created) });
          // The pin is visible to the owner: which repository this gate trusts, and from when.
          await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "gate.pinned", ...actor,
            ownerUserId: principal.userId, data: { gate_id: created.id, repo: created.repo,
              repository_id: created.repository_id, repository_owner_id: created.repository_owner_id, source: "registration" } });
          return created;
        }).catch((error: unknown) => {
          if ((error as { code?: string })?.code === "23505") fail("gate_exists", "You already registered this gate", 409);
          throw error;
        });
        json(201, gateView(row));
        return true;
      }
      if (method === "DELETE") {
        // `?gate_id=` or `{gate_id}`, as Cloud.
        const raw = await readJson(request) as { gate_id?: unknown } | null | undefined;
        const gateId = new URL(request.url ?? "/", "http://localhost").searchParams.get("gate_id")
          ?? (typeof raw?.gate_id === "string" ? raw.gate_id : "");
        if (!GATE_ID.test(gateId)) fail("not_found", "Gate not found", 404);
        const gate = (await input.database.query<GateRow>(
          "SELECT * FROM delegation_gates WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL", [gateId, workspace.id],
        )).rows[0];
        if (!gate || (gate.owner_user_id !== principal.userId && !caller.admin)) fail("not_found", "Gate not found", 404);
        const deleted = await input.database.transaction(async (tx) => {
          const updated = (await tx.query<{ id: string }>(
            "UPDATE delegation_gates SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL RETURNING id", [gateId],
          )).rows[0];
          if (!updated) return false;
          // The full gate, so the log alone shows what stopped serving (as Cloud).
          await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "gate.deleted", ...actor,
            ownerUserId: gate!.owner_user_id, reason: "deleted", data: gateAuditData(gate!) });
          return true;
        });
        if (!deleted) fail("not_found", "Gate not found", 404);
        json(200, { gate_id: gateId, deleted: true });
        return true;
      }
      return fail("method_not_allowed", "Method not allowed", 405);
    }

    // Any other method on approver-candidates: an explicit 405, ahead of the /{grant_id} branch, so the path is
    // never read as a grant id. (GET is answered before human(), above.)
    if (sub === "approver-candidates") return fail("method_not_allowed", "Method not allowed", 405);

    // Role bindings, groups, the agents picker and the presets (Cloud's
    // delegates/bindings, groups, agents and roles routes, cloud#6665;
    // #owner-decisions 251526750352171008). People only, like every route
    // here. An admin may act on another owner's bindings and groups with
    // `?owner=<user id>`; a POST is always the caller's own.
    if (sub === "roles" || sub === "bindings" || sub === "groups" || sub === "agents" ||
        sub?.startsWith("bindings/") || sub?.startsWith("groups/")) {
      const requested = new URL(request.url ?? "/", "http://localhost").searchParams.get("owner");
      let ownerUserId = principal.userId;
      if (requested && requested.toLowerCase() !== principal.userId.toLowerCase()) {
        if (!UUID.test(requested)) fail("invalid_request", "Invalid owner", 400);
        if (!caller.admin) fail("forbidden", "Only org owners and admins can manage another owner's delegates", 403);
        ownerUserId = requested.toLowerCase();
      }
      const prove = trustProver(deps, workspace, true);
      const groupNames = async () => new Map((await listGroups(input.database, workspace.id, ownerUserId))
        .map(group => [group.id, group.name] as const));
      const proveAll = async (agentIds: readonly string[]) => new Map(await Promise.all([...new Set(agentIds)]
        .map(async agentId => [agentId, await prove(ownerUserId, agentId)] as const)));

      if (sub === "roles") {
        if (method !== "GET") fail("method_not_allowed", "Method not allowed", 405);
        json(200, {
          presets: PRESET_ROLES.map(role => {
            const preset = PRESETS[role];
            return { role, label: preset.label, description: preset.description, classes: preset.classes,
              require_tier_o: preset.requireTierO, pr_ops_limit: preset.prOpsLimit, required_conditions: preset.requiredConditions };
          }),
          classes: ACTION_CLASSES.map(item => ({ class: item, description: CLASS_DESCRIPTIONS[item] })), pr_ops_ops: PR_OPS_OPS, required_condition_types: REQUIRED_CONDITION_TYPES,
          principal_kinds: PRINCIPAL_KINDS.filter(kind => kind !== "all_agents"), connector_kinds: CONNECTOR_KINDS,
        });
        return true;
      }

      if (sub === "agents") {
        if (method !== "GET") fail("method_not_allowed", "Method not allowed", 405);
        // The owner's agents by immutable id, each proven by ownership chain, never by name, with who decides for it now.
        const candidates = await listOwnerAgentCandidates(input.database, workspace, ownerUserId);
        const proofs = await proveAll(candidates);
        const state = await bindingState(input.database, workspace.id, ownerUserId);
        const at = now();
        const active = (await input.database.query<GrantRow>(
          `SELECT * FROM delegation_grants WHERE workspace_id = $1 AND owner_user_id = $2 AND status = 'active' AND expires_at > $3`,
          [workspace.id, ownerUserId, at],
        )).rows;
        const agents = candidates.flatMap(agentId => {
          const proof = proofs.get(agentId);
          if (!proof) return [];
          const root = proof.path.root;
          const groups = [...(proof.path.hops.length ? [] : ["relay_agents",
            ...(root.kind === "connector" ? [`connector:${root.connector}`] : [])]), ...state.groupsOf(agentId)];
          const own = active.find(grant => grant.delegate_agent_id === agentId && !grant.trust_rule_id);
          const system = active.find(grant => grant.delegate_agent_id === agentId && grant.trust_rule_id);
          const decision = decideFor(state, agentId, proof.path, at);
          // A combination of custom groups, or a launched agent's default, shows the authority it amounts to; one
          // that grants nothing (disjoint groups) shows no access (as Cloud, review of cloud#6672).
          const combined = decision.kind === "covered" && (decision.source === "group" || decision.source === "spawn_default");
          const effective = own ? { binding_id: null, role: "custom", source: "explicit_grant", grant_id: own.id } :
            decision.kind === "covered" && coversNothing(decision.authority) ?
              { binding_id: null, role: null, source: "none", grant_id: null } :
            decision.kind === "covered" ? { binding_id: decision.binding.id,
              role: combined ? displayRole(decision.authority) : decision.binding.role ?? "legacy", source: decision.source,
              grant_id: system?.trust_rule_id === decision.binding.id ? system.id : null } :
            decision.kind === "excluded" ? { binding_id: decision.binding.id, role: "excluded", source: "agent", grant_id: null } :
            { binding_id: null, role: null, source: "none", grant_id: null };
          return [{ agent_id: agentId, name: proof.name, root_kind: root.kind,
            connector: root.kind === "connector" ? root.connector : null, spawned: proof.path.hops.length > 0,
            launched_by: proof.path.hops.at(-1)?.actor_id ?? null, groups, effective }];
        });
        json(200, { agents });
        return true;
      }

      if (sub === "groups") {
        if (method === "GET") {
          const groups = await listGroups(input.database, workspace.id, ownerUserId);
          const proofs = await proveAll(groups.flatMap(group => group.members.map(member => member.agent_id))).catch(() => null);
          json(200, { groups: [...builtinGroupsView(), ...groups.map(group => groupView(group, proofs))] });
          return true;
        }
        if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
        // A group only ever grants through a binding, but creating one in another owner's name is still theirs to do.
        if (ownerUserId !== principal.userId) fail("forbidden", "An admin cannot create a group in another owner's name", 403);
        const body = parse(createGroupBody, await readJson(request), "Invalid group");
        await requireEnabled(workspace.id);
        const agentIds = [...new Set(body.agent_ids ?? [])];
        const proofs = await proveAll(agentIds);
        const notOwned = agentIds.filter(agentId => !proofs.get(agentId));
        if (notOwned.length) {
          json(422, { error: "These agents are not proven to be yours", code: "not_owned", agent_ids: notOwned });
          return true;
        }
        let group;
        try {
          group = await createGroup(input.database, { workspaceId: workspace.id, ownerUserId, ...actor, name: body.name, agentIds });
        } catch (error) {
          if (error instanceof TrustRuleMembershipGone) fail("forbidden", "Forbidden", 403);
          throw error;
        }
        json(201, { group: groupView(group!, proofs) });
        return true;
      }

      if (sub.startsWith("groups/")) {
        const groupId = sub.slice("groups/".length);
        if (!GROUP_ID.test(groupId)) fail("not_found", "Group not found", 404);
        // Acting for another owner, an admin never changes their groups: removing a member or a group can
        // widen an agent's authority through precedence (review on cloud#6665).
        if (ownerUserId !== principal.userId) fail("forbidden", "An admin can only exclude another owner's agent", 403);
        if (method === "DELETE") {
          const revoked = await revokeGroup(input.database, { workspaceId: workspace.id, ownerUserId, groupId, ...actor });
          if (!revoked) fail("not_found", "Group not found", 404);
          json(200, { revoked: groupId, revoked_bindings: revoked!.revokedBindings, revoked_grants: revoked!.revokedGrants });
          return true;
        }
        if (method !== "PATCH") fail("method_not_allowed", "Method not allowed", 405);
        const body = parse(patchGroupBody, await readJson(request), "Invalid group change");
        const add = [...new Set(body.add ?? [])];
        let proofs: Map<string, Awaited<ReturnType<typeof prove>>> | undefined;
        if (add.length) {
          // Adding grants authority: delegation must be on, and every new member must prove out as the owner's.
          await requireEnabled(workspace.id);
          proofs = await proveAll(add);
          const notOwned = add.filter(agentId => !proofs!.get(agentId));
          if (notOwned.length) {
            json(422, { error: "These agents are not proven to be yours", code: "not_owned", agent_ids: notOwned });
            return true;
          }
        }
        const group = await updateGroup(input.database, { workspaceId: workspace.id, ownerUserId, groupId, ...actor,
          ...(body.name !== undefined ? { name: body.name } : {}), add, remove: body.remove ?? [] });
        if (!group) fail("not_found", "Group not found", 404);
        json(200, { group: groupView(group!, proofs ?? null) });
        return true;
      }

      if (sub === "bindings") {
        if (method === "GET") {
          const [bindings, names, coverage, policy] = await Promise.all([listBindings(input.database, workspace.id, ownerUserId),
            groupNames(), bindingCoverage(input.database, workspace.id, ownerUserId), loadPolicy(input.database, workspace.id)]);
          const relayAgents = bindings.some(binding => binding.principal_kind === "relay_agents");
          json(200, {
            bindings: bindings.map(binding => bindingView(binding, { covered: coverage.get(binding.id) ?? 0, policy, groupNames: names })),
            // One click: Trusted for every Relay agent, offered while none is set and delegation is on. With a
            // legacy rule, `binding_id` names it: apply with PATCH {role: "trusted"} on it, not with POST.
            recommendation: !relayAgents && policy.delegation_enabled ? { principal: { kind: "relay_agents", ref: null },
              role: "trusted", label: "Give your Relay agents Trusted",
              binding_id: bindings.find(binding => (binding.principal_kind ?? "all_agents") === "all_agents" &&
                (binding.role ?? null) === null)?.id ?? null } : null,
          });
          return true;
        }
        if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
        // An admin may create for another owner with ?owner=; the binding is that owner's, and the admin is the actor.
        const { principal: target, all_workspaces: everywhere, ...body } = parse(createBindingBody, await readJson(request),
          "Invalid binding");
        if (everywhere && ownerUserId !== principal.userId) {
          fail("invalid_request", "Every workspace applies only to your own bindings", 400);
        }
        // Delegation is the owner's own consent: an admin acting for another owner (?owner=) may only narrow it,
        // here by excluding one of that owner's agents. Nothing that grants is created in someone else's name (review B1 on cloud#6665).
        if (ownerUserId !== principal.userId && body.role !== "excluded") {
          fail("forbidden", "An admin can only exclude another owner's agent, never grant in their name", 403);
        }
        const fields = bindingFields(body, target.kind, null, now());
        if (typeof fields === "string") fail("invalid_request", fields, 400);
        if (everywhere && (target.kind === "group" || target.kind === "agent")) {
          fail("invalid_request", "Only built-in groups can be bound in every workspace", 400);
        }
        const create = async (targetWorkspaceId: string): Promise<TrustRuleRow | { skipped: string }> => {
          // An exclusion only removes authority: allowed while delegation is off, as revoking is.
          if ((fields as BindingFields).role !== "excluded" &&
              !(await loadPolicy(input.database, targetWorkspaceId)).delegation_enabled) return { skipped: "not_enabled" };
          // An agent principal must prove out as the caller's, by ownership chain, never by name.
          if (target.kind === "agent" && !await prove(ownerUserId, target.ref)) return { skipped: "not_owned" };
          try {
            return await createBinding(input.database, { workspaceId: targetWorkspaceId, ownerUserId, ...actor,
              principalKind: target.kind, principalRef: target.ref ?? null, fields: fields as BindingFields });
          } catch (error) {
            if (error instanceof BindingExists) return { skipped: `binding_exists:${error.bindingId}` };
            if (error instanceof GroupNotFound) return { skipped: "group_not_found" };
            if (error instanceof TrustRuleMembershipGone) return { skipped: "forbidden" };
            throw error;
          }
        };
        if (!everywhere) {
          const made = await create(workspace.id);
          if (!("skipped" in made)) {
            json(201, { binding: bindingView(made, { covered: 0, policy: await loadPolicy(input.database, workspace.id),
              groupNames: await groupNames() }) });
            return true;
          }
          const [code, existing] = made.skipped.split(":");
          if (code === "not_enabled") NOT_ENABLED();
          if (code === "not_owned") fail("not_owned", "That agent is not proven to be yours", 422);
          if (code === "group_not_found") fail("not_found", "Group not found", 404);
          if (code === "forbidden") fail("forbidden", "Forbidden", 403);
          json(409, { error: "A binding for this principal already exists", code: "binding_exists", binding_id: existing });
          return true;
        }
        // "All workspaces" is one binding per workspace (Khaliq, answer 11): the caller's workspaces in this
        // workspace's organization only. A bearer is proven for one workspace, so it never writes to others:
        // every workspace needs a browser session.
        if (caller.authMethod !== "session") fail("invalid_request", "Every workspace needs a browser session", 400);
        const workspaces = (await input.database.query<{ id: string }>(
          `SELECT w.id::text AS id FROM workspaces w
             JOIN organization_memberships m ON m.organization_id = w.organization_id AND m.user_id = $1
            WHERE w.organization_id = $3
            ORDER BY (w.id = $2) DESC, w.id`,
          [principal.userId, workspace.id, workspace.organizationId],
        )).rows.map(row => row.id);
        const bindings: unknown[] = [];
        const skipped: Array<{ workspace_id: string; reason: string }> = [];
        for (const targetWorkspaceId of workspaces) {
          // One workspace that cannot be written to (`unavailable`, outcome unknown: retry it) never hides the
          // bindings already created in the others.
          let made: Awaited<ReturnType<typeof create>>;
          try {
            made = await create(targetWorkspaceId);
          } catch (error) {
            logUnavailable("bindings", error, { workspaceId: targetWorkspaceId });
            skipped.push({ workspace_id: targetWorkspaceId, reason: "unavailable" });
            continue;
          }
          if ("skipped" in made) skipped.push({ workspace_id: targetWorkspaceId, reason: made.skipped.split(":")[0]! });
          else bindings.push({ workspace_id: targetWorkspaceId, ...bindingView(made, { covered: 0,
            policy: await loadPolicy(input.database, targetWorkspaceId), groupNames: new Map() }) });
        }
        json(201, { bindings, skipped });
        return true;
      }

      // bindings/{binding_id}
      const bindingId = sub.slice("bindings/".length);
      if (!BINDING_ID.test(bindingId)) fail("not_found", "Binding not found", 404);
      if (method === "GET") {
        const binding = await getBinding(input.database, workspace.id, ownerUserId, bindingId);
        if (!binding) fail("not_found", "Binding not found", 404);
        // Each agent it decides for now, its chain read now (writing nothing).
        const covered = await Promise.all((await ruleGrants(input.database, workspace.id, bindingId)).map(async grant => {
          let chain: "proven" | "broken" | "unknown" = "unknown";
          if (grant.trust_path) {
            const proof = await prove(grant.owner_user_id, grant.delegate_agent_id).catch(() => undefined);
            chain = proof === undefined ? "unknown" :
              proof && trustPathFingerprint(proof.path) === trustPathFingerprint(grant.trust_path) ? "proven" : "broken";
          }
          const root = grant.trust_path?.root;
          return { grant_id: grant.id, delegate_agent_id: grant.delegate_agent_id, chain, root_kind: root?.kind ?? null,
            connector: root?.kind === "connector" ? root.connector : null, spawned: (grant.trust_path?.hops.length ?? 0) > 0,
            created_at: new Date(grant.created_at).toISOString() };
        }));
        json(200, { binding: bindingView(binding!, { covered: covered.length, policy: await loadPolicy(input.database, workspace.id),
          groupNames: await groupNames() }), covered });
        return true;
      }
      if (method === "DELETE") {
        // Removing a binding can widen through precedence (an agent falls to a broader binding), so an admin
        // acting for another owner cannot; they exclude the agent instead (review on cloud#6665).
        if (ownerUserId !== principal.userId) fail("forbidden", "An admin can only exclude another owner's agent", 403);
        // Allowed while delegation is off.
        const revoked = await revokeBinding(input.database, { workspaceId: workspace.id, ownerUserId, bindingId, ...actor,
          reason: ownerUserId === principal.userId ? "owner_revoked" : "admin_revoked" });
        if (!revoked) fail("not_found", "Binding not found", 404);
        json(200, { revoked: revoked!.binding.id, revoked_grants: revoked!.revokedGrants.length });
        return true;
      }
      if (method !== "PATCH") fail("method_not_allowed", "Method not allowed", 405);
      const body = parse(patchBindingBody, await readJson(request), "Invalid binding change");
      // An admin acting for another owner may only narrow: an exclusion, with nothing else in the body.
      if (ownerUserId !== principal.userId && (body.role !== "excluded" || Object.keys(body).length !== 1)) {
        fail("forbidden", "An admin can only exclude another owner's agent or remove their binding", 403);
      }
      // Narrowing to an exclusion is always allowed; anything that can grant needs delegation on.
      if (body.role !== "excluded") await requireEnabled(workspace.id);
      // Fields the body omits are taken from the binding as locked inside the update, never from an earlier read.
      const at = now();
      let updated: BindingRow | string | null;
      try {
        updated = await updateBinding(input.database, { workspaceId: workspace.id, ownerUserId, bindingId, ...actor,
          resolve: current => {
            const view = bindingViewOf(current);
            const stored: BindingFields | null = view.role === null ? null : { role: view.role, classes: view.classes ?? [],
              requireTierO: view.requireTierO, prOpsLimit: view.prOpsLimit, requiredConditions: view.requiredConditions,
              targets: view.targets, expiresAt: view.expiresAt };
            return bindingFields(body, view.principalKind, stored, at);
          } });
      } catch (error) {
        // A legacy rule becomes the Relay agents binding: refused while the owner already has one.
        if (error instanceof BindingExists) {
          json(409, { error: "A binding for this principal already exists", code: "binding_exists", binding_id: error.bindingId });
          return true;
        }
        throw error;
      }
      if (!updated) fail("not_found", "Binding not found", 404);
      if (typeof updated === "string") fail("invalid_request", updated, 400);
      json(200, { binding: bindingView(updated as BindingRow, { covered: (await ruleGrants(input.database, workspace.id, bindingId)).length,
        policy: await loadPolicy(input.database, workspace.id), groupNames: await groupNames() }) });
      return true;
    }

    if (sub === "trust-rule") {
      // The owner's set-once trust rule (docs/owner-delegates.md, "Trust rule"):
      // people only, like every route here. An admin may read or revoke another
      // owner's rule with `?owner=<user id>`; a PUT is always the caller's own.
      const requested = new URL(request.url ?? "/", "http://localhost").searchParams.get("owner");
      let ownerUserId = principal.userId;
      if (requested && requested.toLowerCase() !== principal.userId.toLowerCase()) {
        if (method === "PUT") fail("invalid_request", "A trust rule is only ever turned on by its owner", 400);
        if (!UUID.test(requested)) fail("invalid_request", "Invalid owner", 400);
        if (!caller.admin) fail("forbidden", "Only org owners and admins can manage another owner's trust rule", 403);
        ownerUserId = requested.toLowerCase();
      }
      if (method === "GET") {
        const rule = await liveTrustRule(input.database, workspace.id, ownerUserId);
        const at = now();
        // Agents with a live grant of the owner's own: that grant wins over the rule for them.
        const shadowed = rule ? (await input.database.query<GrantRow>(
          `SELECT * FROM delegation_grants WHERE workspace_id = $1 AND owner_user_id = $2 AND trust_rule_id IS NULL
              AND status = 'active' AND expires_at > $3 ORDER BY created_at`,
          [workspace.id, ownerUserId, at],
        )).rows.map(grant => ({ grant_id: grant.id, delegate_agent_id: grant.delegate_agent_id,
          expires_at: new Date(grant.expires_at).toISOString() })) : [];
        // Each covered agent's chain is read now, writing nothing: `broken` when
        // it no longer proves out on the records its grant was created on (its
        // next use revokes it), `unknown` when it cannot be read right now.
        const prove = trustProver(deps, workspace, true);
        const covered = rule ? await Promise.all((await ruleGrants(input.database, workspace.id, rule.id)).map(async grant => {
          if (!grant.trust_path) return coveredView(grant, "unknown");
          const proof = await prove(grant.owner_user_id, grant.delegate_agent_id).catch(() => undefined);
          return coveredView(grant, proof === undefined ? "unknown" :
            proof && trustPathFingerprint(proof.path) === trustPathFingerprint(grant.trust_path) ? "proven" : "broken");
        })) : [];
        json(200, { rule: rule ? trustRuleView(rule) : null, covered, shadowed });
        return true;
      }
      if (method === "PUT") {
        const raw = await readJson(request);
        const body = parse(trustRulePutBody, raw === undefined ? {} : raw, "Invalid trust rule");
        try {
          const { rule, created } = await putTrustRule(input.database, { workspaceId: workspace.id, ownerUserId,
            requireTierO: uniqueClasses(body.require_tier_o), authMethod: caller.authMethod });
          json(created ? 201 : 200, { rule: trustRuleView(rule) });
        } catch (error) {
          if (error instanceof TrustRuleNotEnabled) NOT_ENABLED();
          if (error instanceof TrustRuleMembershipGone) fail("forbidden", "Forbidden", 403);
          if (error instanceof BindingExists) {
            json(409, { error: "A Relay agents binding already replaces the trust rule", code: "binding_exists",
              binding_id: error.bindingId });
            return true;
          }
          throw error;
        }
        return true;
      }
      if (method === "DELETE") {
        // One-click revoke, allowed while delegation is off: revoking only removes authority.
        const revoked = await revokeTrustRule(input.database, { workspaceId: workspace.id, ownerUserId,
          actorUserId: principal.userId, authMethod: caller.authMethod,
          reason: ownerUserId === principal.userId ? "owner_revoked" : "admin_revoked" });
        if (!revoked) fail("not_found", "No trust rule is on", 404);
        json(200, { revoked: revoked!.rule.id, revoked_grants: revoked!.revokedGrants.length,
          revoked_grant_ids: revoked!.revokedGrants });
        return true;
      }
      return fail("method_not_allowed", "Method not allowed", 405);
    }

    if (sub === "revoke-all") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const raw = await readJson(request);
      const body = parse(revokeAllBody, raw === undefined ? {} : raw, "Invalid request");
      if (body.all && !caller.admin) fail("forbidden", "Only org owners and admins can revoke every grant", 403);
      const revoked = await input.database.transaction(tx => revokeAllGrants(tx, {
        workspaceId: workspace.id, ownerUserId: body.all ? null : principal.userId, actorUserId: principal.userId,
        reason: body.all ? "admin_revoke_all" : "owner_revoke_all", authMethod: caller.authMethod,
      }));
      json(200, { revoked });
      return true;
    }

    if (sub === "claims") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      await requireEnabled(workspace.id);
      const id = mintId("clm");
      const code = newClaimCode();
      const expiresAt = new Date(now().getTime() + CLAIM_TTL_MS);
      await input.database.query(
        `INSERT INTO delegation_claims (id, workspace_id, user_id, code_hash, expires_at) VALUES ($1, $2, $3, $4, $5)`,
        [id, workspace.id, principal.userId, sha256Hex(code), expiresAt],
      );
      json(201, { claim_id: id, code, expires_at: expiresAt.toISOString() });
      return true;
    }

    // DELETE /delegates/claims/{claim_id}, as Cloud: release a claimed agent,
    // or cancel a pending claim code (§4.1). Its owner, or any org owner or
    // admin, may. The owner's active grants to that agent are revoked with it.
    // Allowed while delegation is off: releasing only removes authority.
    if (sub?.startsWith("claims/") && sub !== "claims/complete" && !sub.slice(7).includes("/")) {
      if (method !== "DELETE") fail("method_not_allowed", "Method not allowed", 405);
      const claimId = sub.slice(7);
      if (!CLAIM_ID.test(claimId)) fail("not_found", "Claim not found", 404);
      const released = await releaseClaim(input.database, { workspaceId: workspace.id, claimId,
        actorUserId: principal.userId, admin: caller.admin, authMethod: caller.authMethod });
      if (!released) fail("not_found", "Claim not found", 404);
      json(200, { claim_id: released!.claimId, released: true, revoked_grants: released!.revokedGrants });
      return true;
    }

    if (sub?.startsWith("approvals/") && !sub.slice(10).includes("/")) {
      if (method !== "DELETE") fail("method_not_allowed", "Method not allowed", 405);
      const approvalId = sub.slice(10);
      if (!APPROVAL_ID.test(approvalId)) fail("not_found", "Approval not found", 404);
      // Revoking one approval (tier D or tier O): its owner, or an org owner or
      // admin. Allowed while delegation is off; revoking only narrows.
      const approval = (await input.database.query<{ id: string; owner_user_id: string; invalidated_at: Date | null }>(
        "SELECT id, owner_user_id, invalidated_at FROM delegation_approvals WHERE id = $1 AND workspace_id = $2",
        [approvalId, workspace.id],
      )).rows[0];
      if (!approval || (approval.owner_user_id !== principal.userId && !caller.admin)) fail("not_found", "Approval not found", 404);
      await input.database.transaction(async (tx) => {
        const updated = (await tx.query(
          "UPDATE delegation_approvals SET invalidated_at = now() WHERE id = $1 AND invalidated_at IS NULL RETURNING id",
          [approvalId],
        )).rows.length > 0;
        if (updated) {
          await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "approval.revoked", ...actor,
            ownerUserId: approval!.owner_user_id, approvalId,
            reason: approval!.owner_user_id === principal.userId ? "owner_revoked" : "admin_revoked" });
        }
      });
      json(200, { approval_id: approvalId, status: "revoked" });
      return true;
    }

    if (sub === "quotes/redact") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const body = parse(redactBody, await readJson(request), "Invalid request");
      const redacted = await redactMessageQuotes(input.database, { workspaceId: workspace.id, messageId: body.message_id,
        actorUserId: principal.userId, authMethod: caller.authMethod, asAdmin: caller.admin });
      if (!redacted) fail("not_found", "No quote of yours for that message", 404);
      // Only this message's row in this workspace (as Cloud): an owner's request
      // never drives other tenants' Relaycast redactions (the sweep does those).
      const relaycast = await flushRelaycastRedactions(input.database, { redact: input.relaycastRedact ?? null,
        relaycastBinding: input.relaycastBinding, scope: { workspaceId: workspace.id, messageId: body.message_id } })
        .catch(() => ({ redacted: 0, pending: 1 }));
      json(200, { message_id: body.message_id, redacted_events: redacted,
        relaycast: relaycast.pending === 0 ? "redacted" : "queued" });
      return true;
    }

    if (sub === "approvals") {
      if (method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const body = parse(mintBody, await readJson(request), "Invalid approval");
      const policy = await requireEnabled(workspace.id);
      const actions = body.actions.map(canonicalAction);
      // The recipient's own delegation settings are never delegable (§5.3); checked first, as Cloud.
      if (actions.some(action => action.class === "config_change" &&
          isUndelegableSetting(configTarget(action.target)?.setting ?? ""))) {
        fail("out_of_scope", "Delegation settings themselves are never delegable", 403);
      }
      policyRefusal(actions.map(action => action.class), policy);
      const from = now().getTime();
      const expiresAt = body.expires_at ? Date.parse(body.expires_at) : from + APPROVAL_DEFAULT_MS;
      if (expiresAt <= from) fail("invalid_expiry", "expires_at must be in the future", 400);
      if (expiresAt > from + APPROVAL_MAX_MS) fail("invalid_expiry", "expires_at may be at most 24 hours away", 400);
      // The approval-wide flag is the owner's explicit choice only; high-risk
      // actions are single use per action at redeem.
      const singleUse = body.single_use === true;
      const id = await input.database.transaction(tx => insertOwnerApproval(tx, { workspaceId: workspace.id,
        ownerUserId: principal.userId, actions, singleUse, expiresAt: new Date(expiresAt), ...actor }));
      json(201, { approval_id: id });
      return true;
    }

    // GET/POST /delegates/approval-requests/{id}: one-tap Tier O approval
    // requests (approval-requests.ts, Cloud's twin cloud#6704). Human-only,
    // like POST delegates/approvals above. Only the request's owner sees or
    // decides it; anyone else gets 404. Approving mints exactly the requested
    // actions as a Tier O approval through this human session, so the policy
    // is checked again now; denying always works. A request is decided once.
    if (sub?.startsWith("approval-requests/")) {
      const requestId = sub.slice("approval-requests/".length);
      if (method !== "GET" && method !== "POST") fail("method_not_allowed", "Method not allowed", 405);
      const decision = method === "POST" ? parse(decisionBody, await readJson(request), "Invalid decision").decision : null;
      if (!APPROVAL_REQUEST_ID.test(requestId)) fail("not_found", "Not found", 404);
      const at = now();
      const found = await getApprovalRequest(input.database, workspace.id, requestId, at);
      if (!found || found.ownerUserId !== principal.userId) fail("not_found", "Not found", 404);
      if (decision === null) {
        json(200, approvalRequestView(found!));
        return true;
      }
      // The policy is checked inside the deciding transaction, under a share lock on its row.
      const decided = await decideApprovalRequest(input.database, { workspaceId: workspace.id, requestId,
        userId: principal.userId, authMethod: caller.authMethod, decision }, at).catch((error: unknown) => {
        if (error instanceof ApprovalRequestMembershipGone) fail("forbidden", "Forbidden", 403);
        throw error;
      });
      if (!decided.ok) {
        if (decided.reason === "not_found") fail("not_found", "Not found", 404);
        else if (decided.reason === "refused") fail(decided.code, decided.error, 403);
        else {
          json(409, { error: decided.reason === "expired" ? "This request has expired" : "This request was already decided",
            code: decided.reason, request: approvalRequestView(decided.request) });
          return true;
        }
      }
      json(200, approvalRequestView((decided as { request: ApprovalRequestRecord }).request));
      return true;
    }

    if (sub === "audit") {
      if (method !== "GET") fail("method_not_allowed", "Method not allowed", 405);
      const params = new URL(request.url ?? "/", "http://localhost").searchParams;
      const since = params.get("since");
      if (since && !Number.isFinite(Date.parse(since))) fail("invalid_request", "since must be a timestamp", 400);
      const grantId = params.get("grant_id");
      if (grantId && !GRANT_ID.test(grantId)) fail("invalid_request", "Invalid grant_id", 400);
      // As Cloud: the first page (no after_id, or 0) lists every committed
      // event. To page, pass after_id=<next_after_id> (JSONL:
      // X-Audit-Next-After-Id), not the last event's id. A paged read lists
      // only events whose transaction is older than every one still running,
      // so paging never skips a late commit; events after the cursor may
      // repeat. `complete` (X-Audit-Complete) is false while the page is full
      // or an event was held back. An unknown after_id is invalid_request.
      const after = params.get("after_id");
      if (after !== null && !/^(0|[1-9][0-9]{0,15})$/.test(after)) fail("invalid_request", "after_id must be an event id", 400);
      const format = params.get("format") ?? "json";
      if (format !== "json" && format !== "jsonl") fail("invalid_request", "format is json or jsonl", 400);
      const limit = Math.min(MAX_AUDIT_EVENTS,
        Math.max(1, Number.parseInt(params.get("limit") ?? `${MAX_AUDIT_EVENTS}`, 10) || MAX_AUDIT_EVENTS));
      await redactExpiredQuotes(input.database);
      const page = await listAuditPage(input.database, {
        workspaceId: workspace.id, all: caller.admin, viewerUserId: principal.userId, since: since || null,
        grantId: grantId || null, limit, afterId: after,
      }).catch((error: unknown) => {
        if (error instanceof AuditCursorError) return fail("invalid_request", "after_id must be an event id", 400);
        throw error;
      });
      if (page.heldBack > 0) logAuditFenced({ workspaceId: workspace.id, held_back: page.heldBack });
      const events = page.events.map(auditView);
      if (format === "jsonl") {
        response.writeHead(200, { "content-type": "application/x-ndjson; charset=utf-8", "cache-control": "no-store",
          "x-audit-complete": String(page.complete), ...(page.nextAfterId ? { "x-audit-next-after-id": page.nextAfterId } : {}) });
        response.end(events.map(event => JSON.stringify(event)).join("\n") + (events.length ? "\n" : ""));
        return true;
      }
      json(200, { events, next_after_id: page.nextAfterId, complete: page.complete });
      return true;
    }

    if (sub === "policy") {
      // GET is answered above, before human().
      if (method !== "PUT") fail("method_not_allowed", "Method not allowed", 405);
      if (!caller.admin) fail("forbidden", "Only org owners and admins can set delegation policy", 403);
      const body = parse(policyBody, await readJson(request), "Invalid policy");
      // As Cloud: the PUT sets the fields given and keeps every other field at
      // its stored value (the default when no policy row exists yet), so a PUT
      // that only flips delegation_enabled never resets require_tier_o or
      // allowed_classes to the permissive defaults. `allowed_classes: null`
      // still means every class.
      const given: Partial<DelegationPolicy> = {
        delegation_enabled: body.delegation_enabled,
        ...(body.max_expiry_days !== undefined ? { max_expiry_days: body.max_expiry_days } : {}),
        ...(body.allowed_classes !== undefined
          ? { allowed_classes: body.allowed_classes === null ? null : uniqueClasses(body.allowed_classes) } : {}),
        ...(body.require_tier_o !== undefined ? { require_tier_o: uniqueClasses(body.require_tier_o) } : {}),
        ...(body.code_owner_match !== undefined ? { code_owner_match: body.code_owner_match } : {}),
      };
      let next!: DelegationPolicy;
      const revoked = await input.database.transaction(async (tx) => {
        // Serialize policy writers and grant creation on the workspace row
        // (this also covers the first insert of the policy row).
        // FOR NO KEY UPDATE: serializes policy writers without blocking the
        // key-share lock a grant insert takes on the workspace for its foreign
        // key (FOR UPDATE would conflict with it and could deadlock).
        await tx.query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE", [workspace.id]);
        await tx.query("SELECT 1 FROM delegation_policies WHERE workspace_id = $1 FOR UPDATE", [workspace.id]);
        const before = await loadPolicy(tx, workspace.id);
        next = { ...before, ...given };
        await tx.query(
          `INSERT INTO delegation_policies
             (workspace_id, delegation_enabled, max_expiry_days, allowed_classes, require_tier_o, code_owner_match,
              updated_by, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now())
           ON CONFLICT (workspace_id) DO UPDATE SET delegation_enabled = EXCLUDED.delegation_enabled,
             max_expiry_days = EXCLUDED.max_expiry_days, allowed_classes = EXCLUDED.allowed_classes,
             require_tier_o = EXCLUDED.require_tier_o, code_owner_match = EXCLUDED.code_owner_match,
             updated_by = EXCLUDED.updated_by, updated_at = now()`,
          [workspace.id, next.delegation_enabled, next.max_expiry_days, next.allowed_classes, next.require_tier_o,
            next.code_owner_match, principal.userId],
        );
        await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "policy.updated", ...actor,
          data: { before, after: next } });
        // §7: an active grant the new policy no longer admits is revoked.
        const active = (await tx.query<GrantRow>(
          "SELECT * FROM delegation_grants WHERE workspace_id = $1 AND status = 'active' FOR UPDATE", [workspace.id],
        )).rows;
        // grantFitsPolicy: a rule-backed grant (no scopes, exempt from the expiry cap by its rule link) always fits.
        const misfits = active.filter(grant => !grantFitsPolicy(grant, next));
        return revokeGrants(tx, { workspaceId: workspace.id, grantIds: misfits.map(grant => grant.id),
          actorUserId: principal.userId, reason: "policy_changed", authMethod: caller.authMethod });
      });
      json(200, { ...next, revoked_grants: revoked.map(row => row.id) });
      return true;
    }

    if (sub === "target-owners") {
      if (method !== "GET" && method !== "PUT") fail("method_not_allowed", "Method not allowed", 405);
      if (!caller.admin) {
        fail("forbidden", `Only org owners and admins can ${method === "GET" ? "read" : "set"} target owners`, 403);
      }
      if (method === "GET") {
        json(200, await loadTargetOwners(input.database, workspace.id));
        return true;
      }
      const entries = parse(targetOwnersBody, await readJson(request), "Invalid target owners")
        .map(entry => ({ pattern: entry.pattern, ...(entry.repo ? { repo: entry.repo } : {}),
          ...(entry.owner_ids ? { owner_ids: [...new Set(entry.owner_ids)] } : {}) }));
      await requireEnabled(workspace.id);
      await input.database.transaction(async (tx) => {
        await tx.query("DELETE FROM delegation_target_owners WHERE workspace_id = $1", [workspace.id]);
        for (const [position, entry] of entries.entries()) {
          await tx.query(
            `INSERT INTO delegation_target_owners (workspace_id, position, pattern, repo, owner_ids, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [workspace.id, position, entry.pattern, entry.repo ?? null, entry.owner_ids ?? null, principal.userId],
          );
        }
        await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "target_owners.updated", ...actor,
          data: { entries } });
      });
      json(200, entries);
      return true;
    }

    // /delegates/{grant_id}: PATCH and DELETE, as Cloud.
    if (sub !== undefined && !sub.includes("/")) {
      if (method === "DELETE") {
        if (!GRANT_ID.test(sub)) fail("not_found", "Grant not found", 404);
        const grant = await grantFor(workspace.id, sub);
        if (!grant || (grant.owner_user_id !== principal.userId && !caller.admin)) fail("not_found", "Grant not found", 404);
        const own = grant!.owner_user_id === principal.userId;
        // A person revoking one system grant excludes that agent from the rule:
        // it is not covered again by the same rule (excludeFromRule, of the agent, not the row).
        await input.database.transaction(async tx => {
          if (grant!.trust_rule_id) {
            await excludeFromRule(tx, { workspaceId: workspace.id, grant: grant!, actorUserId: principal.userId,
              authMethod: caller.authMethod });
            return;
          }
          await revokeGrants(tx, { workspaceId: workspace.id, grantIds: [grant!.id], actorUserId: principal.userId,
            reason: own ? "owner_revoked" : "admin_revoked", authMethod: caller.authMethod });
        });
        json(200, grantView((await grantFor(workspace.id, grant!.id)) ?? grant!, now()));
        return true;
      }
      if (method !== "PATCH") fail("method_not_allowed", "Method not allowed", 405);
      const body = patchGrantBody.safeParse(await readJson(request));
      if (!body.success || !GRANT_ID.test(sub)) fail("invalid_request", "Invalid grant change", 400);
      const patch = body.data!;
      // Allowed while delegation is off, as Cloud: narrowing only removes
      // authority, so nothing comes back when delegation is turned on again.
      const row = await input.database.transaction(async (tx) => {
        // Lock and reread the grant, so concurrent changes apply to the
        // current row and can never restore a narrowed scope or expiry.
        const grant = (await tx.query<GrantRow>(
          "SELECT * FROM delegation_grants WHERE id = $1 AND workspace_id = $2 FOR UPDATE", [sub, workspace.id],
        )).rows[0];
        if (!grant || grant.owner_user_id !== principal.userId) return fail("not_found", "Grant not found", 404);
        // A system grant follows its trust rule; it is narrowed by revoking it (which excludes that agent from the rule).
        if (grant.trust_rule_id) {
          fail("trust_rule_grant", "This grant comes from your trust rule. Revoke it to exclude this agent, or create your own grant for it", 409);
        }
        const at = now();
        if (grant.status !== "active" || time(grant.expires_at) <= at.getTime()) {
          fail("not_active", "Only an active grant can be changed", 409);
        }
        const scopes: Scope[] | undefined = patch.scopes?.map(scope => ({ class: scope.class, targets: [...new Set(scope.targets)] }));
        const expiresAt = patch.expires_at ? new Date(patch.expires_at) : undefined;
        if (expiresAt && expiresAt.getTime() <= at.getTime()) fail("invalid_expiry", "expires_at must be in the future", 400);
        const requireTierO = patch.require_tier_o ? uniqueClasses(patch.require_tier_o) : undefined;
        narrowingRefusal(grant, { scopes, expiresAt, requireTierO });
        const nextScopes = scopes ?? grant.scopes;
        const nextTierO = requireTierO ?? grant.require_tier_o;
        const nextExpiry = expiresAt ?? new Date(grant.expires_at);
        const updated = (await tx.query<GrantRow>(
          `UPDATE delegation_grants SET scopes = $3::jsonb, expires_at = $4, require_tier_o = $5, updated_at = now()
            WHERE id = $1 AND workspace_id = $2 AND status = 'active' AND expires_at > now() RETURNING *`,
          [grant.id, workspace.id, JSON.stringify(nextScopes), nextExpiry, nextTierO],
        )).rows[0];
        if (!updated) return null;
        const key = (scope: Scope) => scope.targets.map(target => `${scope.class} ${target}`);
        const before = new Set(grant.scopes.flatMap(key));
        const after = new Set(nextScopes.flatMap(key));
        await recordDelegationAudit(tx, {
          workspaceId: workspace.id, event: "grant.updated", ...actor, ownerUserId: grant.owner_user_id, grantId: grant.id,
          data: {
            scope_diff: { removed: [...before].filter(item => !after.has(item)), added: [...after].filter(item => !before.has(item)) },
            require_tier_o: { before: grant.require_tier_o, after: nextTierO },
            expires_at: { before: new Date(grant.expires_at).toISOString(), after: nextExpiry.toISOString() },
          },
        });
        return updated;
      });
      if (!row) fail("not_active", "Only an active grant can be changed", 409);
      json(200, grantView(row!, now()));
      return true;
    }
    return fail("not_found", "Route not found", 404);
  }

  /**
   * POST .../messaging/delegation/withdraw (§7): the delegate that sent an
   * approval withdraws it, proven by its own Relaycast token (and its presence
   * in this workspace's relay), so the next attest or redeem is `revoked`.
   * Withdrawing only ever narrows, so no person's credential is needed, as for
   * claims/complete.
   */
  async function withdrawApproval(approvalId: string, delegateAgentId: string, delegateToken: string, workspaceId: string) {
    const workspace = (await input.database.query<{ id: string }>(
      "SELECT id FROM workspaces WHERE id::text = $1", [workspaceId],
    )).rows[0];
    if (!workspace) return fail("not_found", "Approval not found", 404);
    // Allowed while delegation is off, as every other revocation is (as
    // Cloud): withdrawing only narrows, so an approval cannot come back when
    // delegation is turned on again.
    // As Cloud: the approval must exist before anything is asked of Relaycast,
    // so an unauthenticated body cannot drive Relaycast calls for made-up ids.
    const exists = (await input.database.query(
      "SELECT 1 FROM delegation_approvals WHERE id = $1 AND workspace_id = $2", [approvalId, workspace.id],
    )).rows.length > 0;
    if (!exists) return fail("not_found", "Approval not found", 404);
    const binding = await input.relaycastBinding(workspace.id);
    if (input.gateOnly || !binding) return UNAVAILABLE();
    let agent;
    try {
      agent = await input.relaycast.authenticatedAgent(delegateToken);
    } catch (error) {
      if (!(error instanceof RelaycastCallError) || ![401, 403, 404].includes(error.status)) return UNAVAILABLE();
      agent = null;
    }
    // A token that proves nothing answers the same 404 as an unknown approval,
    // so the route never tells an unauthenticated caller an approval exists (as Cloud).
    if (!agent || agent.id !== delegateAgentId) return fail("not_found", "Approval not found", 404);
    const local = await input.relaycast.getRosterAgent(binding.relaycastApiKey, agent.name).catch(() => null);
    if (!local || local.id !== agent.id) return fail("not_found", "Approval not found", 404);
    // Only an approval this delegate sent, as Cloud's approvalSentBy: one minted
    // under its grant (tier D), or one attested from it.
    const sent = (await input.database.query<{ owner_user_id: string }>(
      `SELECT a.owner_user_id FROM delegation_approvals a
        WHERE a.id = $1 AND a.workspace_id = $2
          AND (EXISTS (SELECT 1 FROM delegation_grants g WHERE g.id = a.grant_id AND g.delegate_agent_id = $3)
            OR EXISTS (SELECT 1 FROM delegation_attestations t WHERE t.approval_id = a.id AND t.delegate_agent_id = $3))`,
      [approvalId, workspace.id, agent.id],
    )).rows[0];
    if (!sent) return fail("not_found", "Approval not found", 404);
    await input.database.transaction(async (tx) => {
      const updated = (await tx.query(
        "UPDATE delegation_approvals SET invalidated_at = now() WHERE id = $1 AND invalidated_at IS NULL RETURNING id",
        [approvalId],
      )).rows.length > 0;
      if (updated) {
        await recordDelegationAudit(tx, { workspaceId: workspace.id, event: "approval.withdrawn", actorAgentId: agent!.id,
          authMethod: "agent_token", ownerUserId: sent.owner_user_id, approvalId, reason: "delegate_withdrew" });
      }
    });
    return { ok: true };
  }

  async function grantFor(workspaceId: string, grantId: string): Promise<GrantRow | null> {
    return (await input.database.query<GrantRow>(
      "SELECT * FROM delegation_grants WHERE id = $1 AND workspace_id = $2", [grantId, workspaceId],
    )).rows[0] ?? null;
  }

  /**
   * Every route answers a refusal as Cloud does: `{error: <message>, code}`
   * with no-store, and an unexpected failure as 503 `unavailable`.
   */
  // One reader per workspace: the public-API answers are cached per repository id.
  const branchReaders = new Map<string, ReturnType<typeof liveDefaultBranchReader>>();
  function liveDefaultBranchFor(workspaceId: string) {
    let reader = branchReaders.get(workspaceId);
    if (!reader) {
      if (branchReaders.size >= 1000) branchReaders.clear();
      reader = liveDefaultBranchReader({ fetchImpl: input.githubFetch ?? globalThis.fetch, now,
        connectionToken: async () => input.githubToken ? input.githubToken(workspaceId, null) : null });
      branchReaders.set(workspaceId, reader);
    }
    return reader;
  }

  const ownerInputBody = z.object({ owner_user_id:z.string().min(1).max(200), sender_agent_id:z.string().min(1).max(200),
    recipient_agent_id:z.string().min(1).max(200), recipient_session_id:z.string().min(1).max(200),
    message_id:z.string().min(1).max(200) }).strict();

  async function ownerInputRoute(request: IncomingMessage, response: ServerResponse, path: string,
    publicPath: string, method: string): Promise<boolean> {
    const requestId = randomUUID();
    response.setHeader("X-Request-ID",requestId);
    let stage = "authentication", reason = "authentication";
    const signal = (event: string, extra: Record<string, string | number>) => {
      try { console.info("[owner-input-attest]",{event,requestId,stage,...extra}); } catch { /* No routing effect. */ }
    };
    const reply = (status:number, body: unknown, verdict:string) => {
      signal("verdict",{count:1,status,verdict,reason}); input.json(response,status,body,true); return true;
    };
    try {
      if (method !== "POST") fail("method_not_allowed","Method not allowed",405);
      const encoded = /^\/api\/v1\/workspaces\/([^/]+)\/messaging\/owner-input\/attest$/.exec(path)![1]!;
      let workspaceId: string;
      try { workspaceId=decodeURIComponent(encoded); } catch { return fail("invalid_request","Malformed path",400); }
      const token = bearer(request);
      if (!token) fail("unauthorized","Unauthorized",401);
      // Only a human's redeemed Desktop sign-in: no browser cookie,
      // provisioned machine session, plain CLI, MCP credential or agent token.
      const { principal } = await humanPrincipal(request, publicPath, {write:false});
      stage="rate_limit";
      // One bucket per verified owner, before arbitrary workspace paths can
      // cause membership queries or create separate rate-limit buckets.
      try {
        input.rateLimit(response,`owner-input:${hashSecret(principal.userId)}`,AGENT_ROUTE_RATE);
      } catch (error) {
        const limited = error as {status?:unknown;code?:unknown};
        if (limited?.status===429 && limited.code==="rate_limited") fail("rate_limited","Too many owner input requests",429);
        throw error;
      }
      if (!z.string().uuid().safeParse(workspaceId).success) fail("invalid_request","Invalid request",400);
      stage="membership";
      await memberWorkspaceId(principal,workspaceId);
      stage="request_validation";
      const body = parse(ownerInputBody,await readJson(request),"Invalid request");
      if (body.owner_user_id !== principal.userId) { reason="owner_mismatch";return reply(403,{verdict:"refused"},"refused"); }
      stage="relay";
      if (input.gateOnly) fail("owner_input_unavailable","Owner input verification is unavailable",503);
      const relay = await input.relaycastBinding(workspaceId);
      if (!relay) fail("owner_input_unavailable","Owner input verification is unavailable",503);
      const workspace = {id:workspaceId,organizationId:principal.organizationId,
        relaycastWorkspaceId:relay!.relaycastWorkspaceId,relaycastApiKey:relay!.relaycastApiKey};
      const verdict = await attestOwnerInput({database:input.database,keyring:input.credentialKeyring,
        relaycast:input.relaycast,now,observe:(next,why)=>{stage=next;if(why)reason=why;}},workspace,
      {workspace_id:workspaceId,owner_user_id:principal.userId,sender_agent_id:body.sender_agent_id,
        recipient_agent_id:body.recipient_agent_id,session_id:body.recipient_session_id,message_id:body.message_id});
      stage="authorization_recheck";
      const fresh = await input.authenticateAccessToken(token!);
      if (!fresh || fresh.userId!==principal.userId || fresh.tokenFamilyId!==principal.tokenFamilyId ||
          fresh.workspaceId!==principal.workspaceId || fresh.organizationId!==principal.organizationId ||
          !desktopVerified(await sessionFacts(token!),false)) {
        reason="authorization_changed";return reply(403,{verdict:"refused"},"refused");
      }
      await memberWorkspaceId(fresh,workspaceId);
      const currentRelay = await input.relaycastBinding(workspaceId);
      if (!currentRelay || currentRelay.relaycastWorkspaceId!==relay!.relaycastWorkspaceId ||
          currentRelay.relaycastApiKey!==relay!.relaycastApiKey) {
        reason="relay_changed";return reply(403,{verdict:"refused"},"refused");
      }
      if (verdict.verdict==="owner_bot") reason="verified";
      else if (verdict.verdict==="not_owner_bot") reason="ordinary_peer";
      return reply(200,verdict,verdict.verdict);
    } catch (error) {
      // Only this route's refusals are terminal. A Relaycast 401/403/429
      // describes a dependency fault, not the Desktop caller's authority.
      const status = error instanceof DelegationHttpError && [400,401,403,405,413,429].includes(error.status) ? error.status : 503;
      const code = error instanceof DelegationHttpError ? error.code : "unavailable";
      signal("verdict",{count:1,status,verdict:status===503?"unavailable":code,reason:code});
      if (status===503) {
        const name = error instanceof Error && ["TypeError","SyntaxError","RelaycastCallError"].includes(error.name) ? error.name : "OtherError";
        signal("unavailable",{errorName:name});
        fail("owner_input_unavailable","Owner input verification is unavailable",503);
      }
      throw error;
    }
  }

  return async function handleDelegation(request: IncomingMessage, response: ServerResponse,
    path: string, publicPath: string, method: string): Promise<boolean> {
    if (!isDelegationPath(path)) return false;
    try {
      if (/\/messaging\/owner-input\/attest$/.test(path)) return await ownerInputRoute(request,response,path,publicPath,method);
      return await route(request, response, path, publicPath, method);
    } catch (error) {
      if (response.headersSent) throw error;
      // DelegationHttpError, and the app's rate limiter (429 rate_limited).
      const known = error as { status?: unknown; code?: unknown; message?: unknown };
      // The owner-question socket keeps Cloud's envelope ({error: {code, message}}) for every failure, auth and limits included.
      const socket = OWNER_QUESTION_SOCKET_PATH.test(path) || LEASE_AGENT_PATH.test(path);
      if (error instanceof DelegationHttpError || (typeof known?.status === "number" && typeof known.code === "string")) {
        input.json(response, known.status as number, socket ? { error: { code: known.code, message: String(known.message) } }
          : { error: String(known.message), code: known.code }, true);
        return true;
      }
      input.json(response, 503, socket ? { error: { code: "unavailable", message: LEASE_AGENT_PATH.test(path)
        ? "The credential broker is unavailable." : "The owner inbox is unavailable." } }
        : { error: "Delegation is unavailable", code: "unavailable" }, true);
      return true;
    }
  };
}

class GrantConflict extends Error {}

/** The owner's trust rule as the API shows it (as Cloud's ruleJson). */
function trustRuleView(rule: TrustRuleRow) {
  return { trust_rule_id: rule.id, owner_id: rule.owner_user_id, require_tier_o: rule.require_tier_o,
    created_at: new Date(rule.created_at).toISOString(), updated_at: new Date(rule.updated_at).toISOString() };
}

/** An agent the rule covers now, with the root it was proven through, so revoking that connector or claim is easy to find. */
function coveredView(grant: GrantRow, chain: "proven" | "broken" | "unknown") {
  const root = grant.trust_path?.root;
  return { grant_id: grant.id, chain, delegate_agent_id: grant.delegate_agent_id, created_at: new Date(grant.created_at).toISOString(),
    root_kind: root?.kind ?? null, connector: root?.kind === "connector" ? root.connector : null,
    root_agent_id: root?.agent_id ?? null, launched_by: grant.trust_path?.hops.at(-1)?.actor_id ?? null,
    hops: grant.trust_path?.hops.length ?? 0 };
}

/**
 * PATCH may only narrow (Cloud's narrowingRefusal): every new pattern sits
 * inside an old pattern of the same class, expiry does not move later, and
 * Tier O requirements are only added.
 */
function narrowingRefusal(grant: GrantRow, patch: { scopes?: Scope[]; expiresAt?: Date; requireTierO?: ActionClass[] }): void {
  const widen = (error: string) => fail("widening_not_allowed", error, 400);
  for (const scope of patch.scopes ?? []) {
    const old = grant.scopes.find(item => item.class === scope.class);
    if (!old) widen(`Grant does not cover class ${scope.class}; create a new grant to widen`);
    for (const target of scope.targets) {
      if (!old!.targets.some(pattern => classTargetCovered(scope.class, pattern, target, true))) {
        widen(`Target ${target} is not inside the grant; create a new grant to widen`);
      }
    }
  }
  if (patch.expiresAt && patch.expiresAt.getTime() > time(grant.expires_at)) widen("expires_at may only move earlier");
  if (patch.requireTierO && grant.require_tier_o.some(item => !patch.requireTierO!.includes(item))) {
    widen("require_tier_o may only gain classes");
  }
}

/** The built-in principals' display names (Cloud's PRINCIPAL_NAMES). */
const PRINCIPAL_NAMES: Record<string, string> = {
  all_agents: "All my agents",
  relay_agents: "Relay agents",
  "connector:grok-bot": "Grok bots",
  "connector:chatgpt": "ChatGPT",
  "connector:cursor-cloud": "Cursor cloud agents",
  "connector:muse": "Muse",
  "connector:mcp": "Other MCP clients",
};

function principalName(binding: ReturnType<typeof bindingViewOf>, groupNames: Map<string, string>): string {
  switch (binding.principalKind) {
    case "connector_kind": return PRINCIPAL_NAMES[`connector:${binding.principalRef}`] ?? binding.principalRef ?? "";
    case "group": return groupNames.get(binding.principalRef ?? "") ?? "Removed group";
    case "agent": return binding.principalRef ?? "";
    default: return PRINCIPAL_NAMES[binding.principalKind] ?? binding.principalKind;
  }
}

/**
 * A binding as the API shows it (Cloud's bindingJson). A legacy rule (no
 * role) reads as role `legacy` with every class, until the role seed or a
 * PATCH makes it a role binding.
 */
function bindingView(row: BindingRow, input: { covered: number; policy: DelegationPolicy; groupNames: Map<string, string> }) {
  const binding = bindingViewOf(row);
  const classes: ActionClass[] = binding.role === null ? [...LEGACY_RULE_CLASSES] : binding.classes ?? [];
  return {
    binding_id: binding.id, owner_id: row.owner_user_id,
    principal: { kind: binding.principalKind, ref: binding.principalRef, name: principalName(binding, input.groupNames) },
    role: binding.role ?? "legacy", classes, require_tier_o: binding.requireTierO, pr_ops_limit: binding.prOpsLimit,
    required_conditions: binding.requiredConditions, targets: binding.targets,
    expires_at: binding.expiresAt?.toISOString() ?? null, created_at: new Date(row.created_at).toISOString(),
    updated_at: new Date(row.updated_at).toISOString(), covered: input.covered,
    clipped_by_policy: input.policy.allowed_classes ? classes.filter(item => !input.policy.allowed_classes!.includes(item)) : [],
  };
}

function groupView(group: GroupRecord, proofs: Map<string, { name: string } | null> | null) {
  return {
    group_id: group.id, kind: "custom" as const, name: group.name, created_at: new Date(group.created_at).toISOString(),
    members: group.members.map(member => {
      const proof = proofs?.get(member.agent_id);
      return { agent_id: member.agent_id, name: proof?.name ?? null,
        proven: proofs && proofs.has(member.agent_id) ? Boolean(proof) : null, added_at: new Date(member.added_at).toISOString() };
    }),
  };
}

/** The built-in groups, always listed: membership is proven per agent, so they carry no member list. */
function builtinGroupsView() {
  return [
    { group_id: "relay_agents", kind: "builtin" as const, name: PRINCIPAL_NAMES.relay_agents, members: null },
    ...CONNECTOR_KINDS.map(kind => ({ group_id: `connector:${kind}`, kind: "builtin" as const,
      name: PRINCIPAL_NAMES[`connector:${kind}`], members: null })),
  ];
}
