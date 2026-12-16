import { randomUUID } from "node:crypto";
import { z } from "zod";
import { iso, recordAudit, type AuditActor } from "./admin/audit.js";
import type { SelfhostConfig } from "./config.js";
import type { Database } from "./database.js";

type ErasureApi = NonNullable<SelfhostConfig["sessionErasureApi"]>;

/** A session is only unique within its organization, workspace and source. */
export type ErasureTarget = {
  organizationId: string;
  workspaceId: string;
  source: string;
  sessionId: string;
};

/**
 * Who the erase is for. An operator (owner/admin or the bootstrap bearer)
 * erases any session through the pipeline's operator route. A member erases
 * only a session they own: Control always sends the caller's own user id on the
 * pipeline's owner-only route, which proves ownership itself and has no
 * operator fallback (docs/session-erasure.md, "Delete your own session").
 */
export type ErasureScope = { kind: "operator" } | { kind: "owner"; userId: string };

export const OPERATOR_SCOPE: ErasureScope = Object.freeze({ kind: "operator" });

const MAX_RECEIPT_BYTES = 16_384;
/** A 5xx error body is only read to recognise one fixed refusal shape. */
const MAX_ERROR_BYTES = 4_096;
const MAX_IDENTITY = 512;
const CONTROL = /[\u0000-\u001f\u007f]/;
const code = z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/);
const timestamp = z.iso.datetime({ offset: true });

/** The stores a completed receipt must account for, exactly. */
const ARTIFACT_KEYS = [
  "transcriptObjects", "stagedObjects", "bufferedBatches", "bufferedRows", "pointerRows", "ledgerRows",
  "directoryRows", "catalogRows", "largeReadJobs", "searchDocuments", "briefDocuments", "summaries", "briefs",
  "replayPublications", "analysisPublications", "historyDerivedObjects",
];

// Unknown fields are stripped and artifact values are counts and states, so
// nothing but ids, categories and numbers can be relayed to the operator.
const receiptSchema = z.object({
  orgId: z.string().min(1).max(MAX_IDENTITY),
  workspaceId: z.string().min(1).max(MAX_IDENTITY),
  source: z.string().min(1).max(MAX_IDENTITY),
  sessionId: z.string().min(1).max(MAX_IDENTITY),
  requestId: z.string().min(1).max(MAX_IDENTITY),
  status: z.enum(["in_progress", "completed", "failed", "erased_unverified"]),
  verificationClass: z.enum(["legacy_unverified", "verified"]).optional(),
  legacyResidual: z.literal("unverified").nullable().optional(),
  sweepEndsAt: timestamp.nullable().optional(),
  sweepExpired: z.boolean().optional(),
  failedPasses: z.number().int().min(0).max(9).optional(),
  requestedAt: timestamp,
  completedAt: timestamp.nullable(),
  artifacts: z.record(code, z.object({
    count: z.number().int().nonnegative(),
    state: z.enum(["done", "pending", "not_applicable"]),
  })),
  uploadsFenced: z.boolean(),
  unreadable: z.boolean(),
  unreadableAt: timestamp.nullable(),
  bytesErased: z.boolean(),
  bytesErasedAt: timestamp.nullable(),
  legacyScope: code,
  failure: z.object({ step: code, code, retryable: z.boolean() }).nullable(),
});

export type ErasureReceipt = z.infer<typeof receiptSchema>;

export type ErasureAudit = {
  action: "session.hard_deleted";
  actorKind: string;
  actorId: string | null;
  recordedAt: string;
};

export type ErasureResult = ErasureReceipt & { audit: ErasureAudit | null };

/** Fixed metadata only: never carries upstream bodies or the service secret. */
export class SessionErasureError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 501 | 502 | 503,
    readonly code: string,
    message: string,
    readonly erasure?: ErasureResult,
  ) {
    super(message);
  }
}

/** The pipeline's id rules: 1-512 UTF-8 bytes, no control characters. */
function validIdentity(value: string): boolean {
  return Boolean(value.trim()) && value === value.trim() && Buffer.byteLength(value) <= MAX_IDENTITY && !CONTROL.test(value);
}

/** Resolves the required `workspaceId` and `source` query parameters. */
export async function erasureTarget(
  database: Database,
  organizationId: string,
  sessionId: string,
  query: URLSearchParams,
): Promise<ErasureTarget> {
  if (!validIdentity(sessionId)) {
    throw new SessionErasureError(400, "invalid_session_id", "Session id is not valid");
  }
  const workspaceId = query.get("workspaceId") ?? "";
  const source = query.get("source") ?? "";
  if (!validIdentity(workspaceId) || !validIdentity(source)) {
    throw new SessionErasureError(400, "invalid_session_target", "workspaceId and source are required");
  }
  const workspace = await database.query(
    `SELECT 1 FROM workspaces WHERE id::text = $1 AND organization_id = $2`,
    [workspaceId, organizationId],
  );
  if (workspace.rows.length === 0) {
    throw new SessionErasureError(404, "workspace_not_found", "Workspace not found");
  }
  return { organizationId, workspaceId, source, sessionId };
}

export function requireErasureApi(config: SelfhostConfig): ErasureApi {
  if (!config.sessionErasureApi) throw notImplemented();
  return config.sessionErasureApi;
}

/** A member's own-session erase on a pipeline that does not offer it. */
export function ownerEraseUnavailable(): SessionErasureError {
  return notImplemented();
}

function notImplemented(): SessionErasureError {
  return new SessionErasureError(501, "not_implemented", "Session erasure is not configured for this installation");
}

function unavailable(): SessionErasureError {
  return new SessionErasureError(503, "session_erasure_unavailable", "The session pipeline is unavailable; retry the request");
}

/**
 * The pipeline cannot erase this session with its current storage or ingest
 * state. Repeating the request will not help, so no retry hint is given.
 */
function unsupportedStorage(): SessionErasureError {
  return new SessionErasureError(
    503,
    "session_erasure_unsupported_storage",
    "This session cannot be erased with the current storage or ingest configuration.",
  );
}

/** Every ownership refusal looks the same: it never says whether the session exists. */
function notSessionOwner(): SessionErasureError {
  return new SessionErasureError(403, "not_session_owner", "You can only delete sessions you own");
}

function invalid(): SessionErasureError {
  return new SessionErasureError(502, "invalid_session_erasure_response", "The session pipeline returned an invalid response");
}

function erasePath(target: ErasureTarget, scope: ErasureScope = OPERATOR_SCOPE): string {
  const enc = encodeURIComponent;
  const path = `/internal/v1/session-erase/organizations/${enc(target.organizationId)}/workspaces/${enc(target.workspaceId)}/sources/${enc(target.source)}/sessions/${enc(target.sessionId)}`;
  return scope.kind === "owner" ? `${path}/owners/${enc(scope.userId)}` : path;
}

/** The pipeline's ownership refusal: exactly 403 not_session_owner for session_erase. */
function isNotSessionOwner(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const { error, feature } = value as { error?: unknown; feature?: unknown };
  return error === "not_session_owner" && feature === "session_erase";
}

async function callPipeline(
  api: ErasureApi,
  method: "GET" | "POST",
  target: ErasureTarget,
  scope: ErasureScope,
  body?: unknown,
): Promise<{ status: number; value: unknown }> {
  let response: Response;
  try {
    response = await fetch(new URL(erasePath(target, scope), api.url), {
      method,
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: `Bearer ${api.secret}`,
        accept: "application/json",
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw unavailable();
  }
  if (response.status >= 500) {
    if (response.status === 501) {
      await response.body?.cancel();
      throw notImplemented();
    }
    if (response.status === 503) {
      // readJson cancels the reader itself, including on an oversized body.
      const value = await readJson(response, MAX_ERROR_BYTES).catch(() => null);
      throw isUnsupportedStorage(value) ? unsupportedStorage() : unavailable();
    }
    await response.body?.cancel();
    throw unavailable();
  }
  if (scope.kind === "owner" && (response.status === 403 || response.status === 404)) {
    const value = await readJson(response, MAX_ERROR_BYTES).catch(() => null);
    if (response.status === 403) {
      // Anything but the exact refusal is untrusted, and still no erase.
      if (isNotSessionOwner(value)) throw notSessionOwner();
      throw invalid();
    }
    // A pipeline without the owner route answers its unknown-path 404. Never
    // fall back to the operator route: a member's erase is simply unavailable.
    if (upstreamError(value) !== "erasure_not_found") throw notImplemented();
    return { status: 404, value };
  }
  try {
    return { status: response.status, value: await readJson(response, MAX_RECEIPT_BYTES) };
  } catch {
    throw invalid();
  }
}

/** Reads at most `limit` bytes of JSON, cancelling the reader on every path. */
async function readJson(response: Response, limit: number): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("empty");
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > limit) throw new Error("too large");
      chunks.push(chunk.value);
    }
  } finally {
    await reader.cancel();
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

/** Exactly the pipeline's authenticated, non-retryable erase refusal. */
function isUnsupportedStorage(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const { error, feature } = value as { error?: unknown; feature?: unknown };
  return error === "unsupported_storage" && feature === "session_erase";
}

/**
 * Every receipt must name this exact target. A completed one is only believed
 * when it has a completion time, confirms late uploads are fenced, the session
 * is unreadable, its bytes are verified erased, and every store is accounted
 * for with nothing pending. Anything less is an error: the route must never
 * report an erase that did not happen.
 */
function parseReceipt(value: unknown, target: ErasureTarget): ErasureReceipt {
  const parsed = receiptSchema.safeParse(value);
  if (!parsed.success) throw invalid();
  const receipt = parsed.data;
  if (
    receipt.orgId !== target.organizationId || receipt.workspaceId !== target.workspaceId ||
    receipt.source !== target.source || receipt.sessionId !== target.sessionId
  ) throw invalid();
  const classificationFields = [receipt.legacyResidual, receipt.sweepEndsAt, receipt.sweepExpired, receipt.failedPasses];
  const classified = receipt.verificationClass !== undefined;
  if (classificationFields.some(field => (field !== undefined) !== classified) ||
      (receipt.legacyResidual === "unverified") !== (receipt.status === "erased_unverified") ||
      (receipt.verificationClass === "legacy_unverified" && receipt.bytesErased)) throw invalid();
  if (receipt.status === "completed" || receipt.status === "erased_unverified") {
    const keys = Object.keys(receipt.artifacts);
    if (!receipt.uploadsFenced || !receipt.unreadable || keys.length !== ARTIFACT_KEYS.length ||
        !ARTIFACT_KEYS.every((key) => keys.includes(key)) ||
        Object.values(receipt.artifacts).some((artifact) => artifact.state === "pending")) throw invalid();
  }
  if (receipt.status === "completed" &&
      (!receipt.completedAt || !receipt.bytesErased || receipt.verificationClass === "legacy_unverified" ||
       receipt.legacyResidual === "unverified")) throw invalid();
  if (receipt.status === "erased_unverified" &&
      (receipt.verificationClass !== "legacy_unverified" || receipt.legacyResidual !== "unverified" ||
       receipt.sweepEndsAt == null || receipt.legacyScope !== "excluded" || !receipt.unreadableAt || receipt.completedAt !== null ||
       receipt.bytesErased || receipt.bytesErasedAt !== null || receipt.failure !== null)) throw invalid();
  return receipt;
}

function upstreamError(value: unknown): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const error = (value as { error?: unknown }).error;
  return typeof error === "string" ? error : null;
}

function auditFrom(row: { actor_kind: string; actor_id: string | null; completed_at: Date | string | null }): ErasureAudit | null {
  if (!row.completed_at) return null;
  return {
    action: "session.hard_deleted",
    actorKind: row.actor_kind,
    actorId: row.actor_id,
    recordedAt: iso(row.completed_at),
  };
}

function actorFrom(kind: string, id: string | null): AuditActor {
  if (kind === "user" && id) return { kind: "user", userId: id };
  if (kind === "service" && id) return { kind: "service", subject: id };
  return { kind: "bootstrap" };
}

function auditTarget(target: ErasureTarget, requestId: string): string {
  return `session:${target.sessionId} source=${target.source} request=${requestId}`;
}

type ErasureRow = {
  request_id: string;
  actor_kind: string;
  actor_id: string | null;
  completed_at: Date | string | null;
};

const TARGET_WHERE = "organization_id = $1 AND workspace_id::text = $2 AND source = $3 AND session_id = $4";

/**
 * Audits a completed erase exactly once, attributed to whoever first asked for
 * it, and returns the ledger's audit view. Safe to call on every read: the
 * `completed_at IS NULL` claim makes concurrent callers race for one insert. A
 * receipt for another request id is not this erase, so it is never audited as one.
 * A provisional (member, not yet accepted) attribution is never credited: the
 * completion audit waits until an accepted request confirms who asked.
 */
async function withAudit(database: Database, target: ErasureTarget, receipt: ErasureReceipt): Promise<ErasureResult> {
  const key = [target.organizationId, target.workspaceId, target.source, target.sessionId];
  const row = await database.transaction(async (tx) => {
    if (receipt.status === "completed" || receipt.status === "erased_unverified") {
      await tx.query(`DELETE FROM session_shares
        WHERE owner_organization_id=$1 AND owner_workspace_id=$2 AND source=$3 AND session_id=$4`, key);
    }
    if (receipt.status === "completed") {
      const claimed = await tx.query<ErasureRow>(
        `UPDATE session_erasures SET completed_at = now()
          WHERE ${TARGET_WHERE} AND completed_at IS NULL AND request_id::text = $5 AND NOT actor_pending
          RETURNING request_id, actor_kind, actor_id, completed_at`,
        [...key, receipt.requestId],
      );
      const first = claimed.rows[0];
      if (first) {
        await recordAudit(tx, {
          organizationId: target.organizationId,
          workspaceId: target.workspaceId,
          actor: actorFrom(first.actor_kind, first.actor_id),
          action: "session.hard_deleted",
          target: auditTarget(target, first.request_id),
        });
        return first;
      }
    }
    const existing = await tx.query<ErasureRow>(
      `SELECT request_id, actor_kind, actor_id, completed_at FROM session_erasures WHERE ${TARGET_WHERE}`,
      key,
    );
    return existing.rows[0] ?? null;
  });
  if (receipt.status === "erased_unverified") {
    if (row && row.request_id !== receipt.requestId) throw invalid();
    return { ...receipt, audit: null };
  }
  return { ...receipt, audit: row ? auditFrom(row) : null };
}

/**
 * The pipeline just authorized this member on its owner-only route, so the
 * member owns the session: take over a provisional attribution (which may name
 * an earlier, refused member). A confirmed one (an operator's) stays. Only an
 * authorized owner-route answer may call this.
 */
async function confirmOwner(database: Database, target: ErasureTarget, userId: string): Promise<void> {
  await database.query(
    `UPDATE session_erasures SET actor_kind = 'user', actor_id = $5, actor_pending = false
      WHERE ${TARGET_WHERE} AND actor_pending AND completed_at IS NULL`,
    [target.organizationId, target.workspaceId, target.source, target.sessionId, userId],
  );
}

/**
 * Asks the pipeline to erase one session. The attempt is audited before any
 * data is touched, so an erase can never run without a trail. Idempotent: the
 * request id is stable per session and the pipeline repeats its receipt.
 */
export async function eraseSession(
  database: Database,
  api: ErasureApi,
  target: ErasureTarget,
  actor: AuditActor,
  scope: ErasureScope = OPERATOR_SCOPE,
): Promise<ErasureResult> {
  const key = [target.organizationId, target.workspaceId, target.source, target.sessionId];
  const actorId = actor.kind === "user" ? actor.userId : actor.kind === "service" ? actor.subject : null;
  if (scope.kind === "owner" && (actor.kind !== "user" || actor.userId !== scope.userId)) {
    // A member's erase is only ever for the member's own sessions.
    throw notSessionOwner();
  }
  const owner = scope.kind === "owner";
  // One durable request id per target, claimed before any dispatch by member
  // and operator alike, so concurrent, retried and crash-recovered requests
  // always correlate. A member's attribution is provisional (actor_pending)
  // until the pipeline accepts that member's request.
  const requestId = await database.transaction(async (tx) => {
    await tx.query(
      `INSERT INTO session_erasures
         (organization_id, workspace_id, source, session_id, request_id, actor_kind, actor_id, actor_pending)
       VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (organization_id, workspace_id, source, session_id) DO NOTHING`,
      [...key, randomUUID(), actor.kind, actorId, owner],
    );
    if (!owner) {
      // An operator asked for this erase outright: it takes over attribution
      // a member has not yet earned (the member may yet be refused).
      await tx.query(
        `UPDATE session_erasures SET actor_kind = $5, actor_id = $6, actor_pending = false
          WHERE ${TARGET_WHERE} AND actor_pending AND completed_at IS NULL`,
        [...key, actor.kind, actorId],
      );
    }
    const row = await tx.query<{ request_id: string }>(
      `SELECT request_id FROM session_erasures WHERE ${TARGET_WHERE}`,
      key,
    );
    const id = row.rows[0]!.request_id;
    await recordAudit(tx, {
      organizationId: target.organizationId,
      workspaceId: target.workspaceId,
      actor,
      action: "session.hard_delete.requested",
      target: auditTarget(target, id),
    });
    return id;
  });

  const { status, value } = await callPipeline(api, "POST", target, scope, {
    requestId,
    // The pipeline requires a non-empty actor id; the bootstrap bearer has none.
    actor: { kind: actor.kind, id: actorId ?? "bootstrap" },
  });
  if (status !== 200 && status !== 202) throw invalid();
  const receipt = parseReceipt(value, target);
  if (receipt.status === "erased_unverified" && receipt.requestId !== requestId) throw invalid();
  if (scope.kind === "owner") await confirmOwner(database, target, scope.userId);
  const result = await withAudit(database, target, receipt);
  if (result.status === "failed") {
    throw new SessionErasureError(502, "session_erasure_failed", "The session could not be fully erased; retry the request", result);
  }
  return result;
}

/** Reads the pipeline's receipt. Records the completion audit if it is due. */
export async function readSessionErasure(
  database: Database,
  api: ErasureApi,
  target: ErasureTarget,
  scope: ErasureScope = OPERATOR_SCOPE,
): Promise<ErasureResult> {
  const { status, value } = await callPipeline(api, "GET", target, scope);
  if (status === 404 && upstreamError(value) === "erasure_not_found") {
    throw new SessionErasureError(404, "erasure_not_found", "No erasure exists for this session");
  }
  if (status !== 200) throw invalid();
  const receipt = parseReceipt(value, target);
  // An owner-route receipt is the pipeline's proof that this member owns the session.
  if (scope.kind === "owner") await confirmOwner(database, target, scope.userId);
  // While attribution is still provisional (no accepted request confirmed it),
  // withAudit records no completion: a pending actor is never credited.
  return withAudit(database, target, receipt);
}

/**
 * A key no real session can have: no Control organization id contains a colon.
 * The pipeline's GET only reads a receipt, so probing it never fences, erases
 * or records anything.
 */
export const ERASE_PROBE_TARGET: Readonly<ErasureTarget> = Object.freeze({
  organizationId: "relay-control:capability-probe",
  workspaceId: "relay-control:capability-probe",
  source: "relay-control:capability-probe",
  sessionId: "relay-control:capability-probe",
});

/** The pipeline's non-mutating feature read for the erase service. */
export const ERASE_CAPABILITIES_PATH = "/internal/v1/session-erase/capabilities";

export type ErasureProbeOptions = {
  /**
   * `erase` (default): the operator erase route is live (`session_delete`).
   * `owner`: the pipeline reports its owner-only erase ready
   * (`session_delete_own`), from GET {@link ERASE_CAPABILITIES_PATH} answering
   * 200 `{features:{session_delete_own:true}}`. Nothing else counts; in
   * particular a 403 on the owner route proves neither the POST nor the
   * pipeline's ownership safeguards.
   */
  feature?: "erase" | "owner";
  fetch?: typeof fetch;
  /** Milliseconds since the epoch; tests inject a clock. */
  now?: () => number;
  /** How long a live answer is trusted. */
  liveTtlMs?: number;
  /** How long a not-live answer is trusted; shorter, so turning erase on shows up quickly. */
  deadTtlMs?: number;
  /** Upper bound on one probe, and so on how long a capabilities read can wait. */
  timeoutMs?: number;
  /** Called when the verdict changes: the status code or failure kind only, never the URL or secret. */
  log?: (message: string, fields: Record<string, unknown>) => void;
};

/**
 * Whether the pipeline's erase endpoint is live for Control's credential, so
 * `capabilities.session_delete` is only advertised when a DELETE can succeed.
 *
 * The probe is a GET for {@link ERASE_PROBE_TARGET} with the real bearer. Per
 * the pipeline contract (flag off or secret unset: 501 before auth; flag on:
 * bearer, then path validation, then the receipt read), only two answers
 * prove the route is enabled, accepts this secret and has a service bound:
 * 404 `erasure_not_found` (the expected one) and 200 with a valid receipt for
 * the sentinel key. Everything
 * else is not live: 501 (off, or hosted/unbound), 401 (wrong secret, so every
 * DELETE would fail), 400/404 `not_found`/405 (not the erase route as Control
 * calls it), 5xx, timeouts and network errors.
 *
 * Results are cached (`liveTtlMs`/`deadTtlMs`) and concurrent reads share one
 * probe. Once any verdict exists, an expired one is served while a refresh
 * runs in the background, so only reads made before the first verdict wait,
 * for at most `timeoutMs`.
 */
export class SessionErasureProbe {
  readonly #api: ErasureApi;
  readonly #feature: "erase" | "owner";
  readonly #fetch: typeof fetch;
  readonly #now: () => number;
  readonly #liveTtlMs: number;
  readonly #deadTtlMs: number;
  readonly #timeoutMs: number;
  readonly #log: (message: string, fields: Record<string, unknown>) => void;
  #value: boolean | null = null;
  #expiresAt = 0;
  #inflight: Promise<boolean> | null = null;
  /** The last probe's status code, or `timeout`/`unreachable`; logged on a verdict change. */
  #lastResult: number | "timeout" | "unreachable" | "none" = "none";

  constructor(api: ErasureApi, options: ErasureProbeOptions = {}) {
    this.#api = api;
    this.#feature = options.feature ?? "erase";
    this.#fetch = options.fetch ?? ((input, init) => fetch(input, init));
    this.#now = options.now ?? Date.now;
    this.#liveTtlMs = options.liveTtlMs ?? 60_000;
    this.#deadTtlMs = options.deadTtlMs ?? 10_000;
    this.#timeoutMs = options.timeoutMs ?? 2_000;
    this.#log = options.log ?? (() => {});
  }

  /**
   * The current verdict. With `wait` false (readiness checks) nothing ever
   * waits: before the first probe finishes the answer is false.
   */
  async live(wait = true): Promise<boolean> {
    if (this.#value !== null && this.#now() < this.#expiresAt) return this.#value;
    const refresh = this.#refresh();
    if (this.#value !== null || !wait) return this.#value ?? false;
    return refresh;
  }

  #refresh(): Promise<boolean> {
    this.#inflight ??= this.#probe().then((live) => {
      if (live !== this.#value) this.#log("session erase probe", { feature: this.#feature, live, result: this.#lastResult });
      this.#value = live;
      this.#expiresAt = this.#now() + (live ? this.#liveTtlMs : this.#deadTtlMs);
      return live;
    }).finally(() => {
      this.#inflight = null;
    });
    return this.#inflight;
  }

  /** Never throws: any failure is "not live". */
  async #probe(): Promise<boolean> {
    let response: Response;
    try {
      const path = this.#feature === "owner" ? ERASE_CAPABILITIES_PATH : erasePath(ERASE_PROBE_TARGET);
      response = await this.#fetch(new URL(path, this.#api.url), {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: { authorization: `Bearer ${this.#api.secret}`, accept: "application/json" },
      });
    } catch (error) {
      this.#lastResult = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError") ? "timeout" : "unreachable";
      return false;
    }
    this.#lastResult = response.status;
    try {
      if (this.#feature === "owner") {
        if (response.status !== 200) {
          await response.body?.cancel();
          return false;
        }
        const value = await readJson(response, MAX_ERROR_BYTES).catch(() => null);
        const features = value && typeof value === "object" && !Array.isArray(value)
          ? (value as { features?: unknown }).features
          : null;
        return Boolean(features && typeof features === "object" && !Array.isArray(features) &&
          (features as { session_delete_own?: unknown }).session_delete_own === true);
      }
      if (response.status === 404) {
        const value = await readJson(response, MAX_ERROR_BYTES).catch(() => null);
        return upstreamError(value) === "erasure_not_found";
      }
      if (response.status === 200) {
        // Only a valid receipt for the sentinel key, never an HTML or other fallback page.
        const value = await readJson(response, MAX_RECEIPT_BYTES).catch(() => null);
        parseReceipt(value, ERASE_PROBE_TARGET);
        return true;
      }
      await response.body?.cancel();
    } catch {
      return false;
    }
    return false;
  }
}
