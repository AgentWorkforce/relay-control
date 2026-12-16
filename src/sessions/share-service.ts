import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import { RateLimiter } from "../auth/device-approval.js";
import type { ControlPlaneStore } from "../store.js";
import { projectShareAnalysis, projectShareEvent, projectShareSummary, redactShareText, foreignSessionIds } from "./share-egress.js";
import type { SessionShareCheck, ShareSessionIdentity } from "./share-check.js";
import { SessionShareStore, shareStatus, shareTokenHash, type ReceiptRow, type ShareRow } from "./share-store.js";

export class ShareError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }
}

const absent = () => new ShareError(404, "not_found", "Share not found");
const unavailable = () => new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
const ended = (status: "expired" | "revoked") => new ShareError(410, `share_${status}`, "This share has ended");
const iso = (value: Date): string => value.toISOString();
class AttestationMismatch extends Error {}

/** A stored share row is the sole source of the owner and session identity. */
export class SessionShareService {
  readonly rows: SessionShareStore;
  private readonly claimLimiter = new RateLimiter();
  constructor(private readonly deps: {
    store: ControlPlaneStore; check: SessionShareCheck; keyring: EncryptionKeyring;
    publicBaseUrl: string; now?: () => Date;
  }) { this.rows = new SessionShareStore(deps.store.database); }

  private now(): Date { return this.deps.now?.() ?? new Date(); }
  private identity(row: ShareRow): ShareSessionIdentity {
    return { ownerUserId: row.owner_user_id, ownerOrganizationId: row.owner_organization_id,
      ownerWorkspaceId: row.owner_workspace_id, sessionId: row.session_id, source: row.source };
  }
  private matches(expected: ShareSessionIdentity, actual: ShareSessionIdentity | undefined): boolean {
    return !!actual && actual.ownerUserId === expected.ownerUserId &&
      actual.ownerOrganizationId === expected.ownerOrganizationId &&
      actual.ownerWorkspaceId === expected.ownerWorkspaceId &&
      actual.sessionId === expected.sessionId && actual.source === expected.source;
  }
  private async checkedRead<T>(identity: ShareSessionIdentity, call: Promise<{ attested: ShareSessionIdentity; data: T }>): Promise<T> {
    const result = await call;
    if (!this.matches(identity, result.attested)) throw new AttestationMismatch();
    return result.data;
  }
  private async live(row: ShareRow, saved = false): Promise<void> {
    const status = shareStatus(row, this.now());
    if (status !== "active") throw saved ? ended(status) : absent();
    const role = await this.deps.store.memberRole(row.owner_organization_id, row.owner_user_id);
    if (!role) throw saved ? ended("revoked") : absent();
    let verdict: Awaited<ReturnType<SessionShareCheck["verify"]>>;
    try { verdict = await this.deps.check.verify(this.identity(row)); }
    catch { throw unavailable(); }
    if (verdict.outcome === "unavailable") throw unavailable();
    if (verdict.outcome !== "owned_live_readable" || !this.matches(this.identity(row), verdict.attested)) {
      throw saved ? ended("revoked") : absent();
    }
  }

  private async effectiveStatus(row: ShareRow): Promise<"active" | "expired" | "revoked"> {
    const status = shareStatus(row, this.now());
    if (status !== "active") return status;
    try { await this.live(row, true); return "active"; }
    catch (error) {
      if (error instanceof ShareError && error.status === 410) return "revoked";
      throw error;
    }
  }

  async create(owner: { userId: string; organizationId: string; workspaceId: string }, input: {
    sessionId: string; source: string; expiresInDays: number;
  }): Promise<{ share: Record<string, unknown>; url: string }> {
    const identity: ShareSessionIdentity = { ownerUserId: owner.userId, ownerOrganizationId: owner.organizationId,
      ownerWorkspaceId: owner.workspaceId, sessionId: input.sessionId, source: input.source };
    let verdict: Awaited<ReturnType<SessionShareCheck["verify"]>>;
    try { verdict = await this.deps.check.verify(identity); } catch { throw unavailable(); }
    if (verdict.outcome === "unavailable") throw unavailable();
    if (verdict.outcome !== "owned_live_readable" || !this.matches(identity, verdict.attested)) {
      throw new ShareError(403, "not_session_owner", "Cannot share this session");
    }
    const { share, token } = await this.rows.create({ ownerUserId: owner.userId,
      ownerOrganizationId: owner.organizationId, ownerWorkspaceId: owner.workspaceId,
      sessionId: input.sessionId, source: input.source, title: redactShareText(verdict.title), expiresInDays: input.expiresInDays });
    return { share: await this.createdRow(share), url: new URL(`/cloud/shared/${token}`, this.deps.publicBaseUrl).toString() };
  }

  private async createdRow(row: ShareRow): Promise<Record<string, unknown>> {
    return { id: row.id, sessionId: row.session_id, source: row.source, title: redactShareText(row.title),
      createdAt: iso(row.created_at), expiresAt: iso(row.expires_at), revokedAt: row.revoked_at ? iso(row.revoked_at) : null,
      status: await this.effectiveStatus(row), ...await this.rows.opens(row.id), savedBy: await this.rows.savedBy(row.id) };
  }

  async listCreated(userId: string, workspaceId: string, sessionId?: string): Promise<Record<string, unknown>[]> {
    return Promise.all((await this.rows.listCreated(userId, workspaceId, sessionId)).map(row => this.createdRow(row)));
  }
  async revoke(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.rows.revoke(shareId, userId, workspaceId);
  }

  private async receivedRow(row: ReceiptRow): Promise<Record<string, unknown>> {
    const name = await this.rows.ownerName(row.owner_user_id);
    return { id: row.id, title: redactShareText(row.title), source: row.source,
      sharedBy: { name: redactShareText(name ?? "Unknown") }, sharedAt: iso(row.created_at), savedAt: iso(row.saved_at),
      expiresAt: iso(row.expires_at), status: await this.effectiveStatus(row) };
  }
  async listReceived(userId: string, workspaceId: string): Promise<Record<string, unknown>[]> {
    return Promise.all((await this.rows.listReceived(userId, workspaceId)).map(row => this.receivedRow(row)));
  }
  async claim(token: string, recipient: { userId: string; organizationId: string; workspaceId: string }): Promise<Record<string, unknown>> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const byToken = this.claimLimiter.consume(`share-token:${shareTokenHash(token)}`, 30, 60_000);
    const byUser = this.claimLimiter.consume(`share-user:${recipient.userId}`, 60, 60_000);
    if (!byToken.allowed || !byUser.allowed) throw new ShareError(429, "rate_limited", "Too many claim attempts");
    const row = await this.rows.findByToken(token);
    if (!row) throw absent();
    await this.live(row);
    const saved = await this.rows.claim(row, { userId: recipient.userId, organizationId: recipient.organizationId, workspaceId: recipient.workspaceId });
    if (!saved) throw absent();
    const received = await this.receivedRow(saved);
    if (received.status !== "active") throw absent();
    return received;
  }
  async removeReceived(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.rows.removeReceived(shareId, userId, workspaceId);
  }
  private async saved(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow> {
    const row = await this.rows.findReceived(shareId, userId, workspaceId);
    if (!row) throw absent();
    await this.live(row, true);
    return row;
  }
  async detail(shareId: string, userId: string, workspaceId: string): Promise<Record<string, unknown>> {
    const row = await this.saved(shareId, userId, workspaceId);
    const identity = this.identity(row);
    const [short, long, analysis] = await Promise.allSettled([
      this.checkedRead(identity, this.deps.check.summary(identity, "short")),
      this.checkedRead(identity, this.deps.check.summary(identity, "long")),
      this.checkedRead(identity, this.deps.check.analysis(identity)),
    ]);
    if ([short, long, analysis].some(result => result.status === "rejected" && result.reason instanceof AttestationMismatch)) throw unavailable();
    const foreign = new Set<string>([
      ...short.status === "fulfilled" ? foreignSessionIds(short.value, row.session_id) : [],
      ...long.status === "fulfilled" ? foreignSessionIds(long.value, row.session_id) : [],
      ...analysis.status === "fulfilled" ? foreignSessionIds(analysis.value, row.session_id) : [],
    ]);
    const shortSummary = short.status === "fulfilled" ? projectShareSummary(short.value, foreign, row.session_id) : { status: "unavailable" };
    const longSummary = long.status === "fulfilled" ? projectShareSummary(long.value, foreign, row.session_id) : { status: "unavailable" };
    const projectedAnalysis = analysis.status === "fulfilled" ? projectShareAnalysis(analysis.value, identity) : { status: "unavailable" };
    // A revoke, erasure or departure during Pipeline reads ends this response.
    await this.saved(shareId, userId, workspaceId);
    // Mark only a successful signed-in detail view, once per recipient.
    await this.rows.markOpened(row.id, userId, workspaceId);
    const received = await this.receivedRow(row);
    if (received.status === "expired" || received.status === "revoked") throw ended(received.status);
    return { received, shortSummary, longSummary, analysis: projectedAnalysis };
  }

  private decodeCursor(value: string | null, shareId: string, userId: string): string | null {
    if (!value) return null;
    if (value.length > 8192) throw new ShareError(400, "invalid_request", "Invalid cursor");
    try {
      const payload = JSON.parse(decryptSecret(value, this.deps.keyring)) as { shareId?: string; userId?: string; cursor?: unknown };
      if (payload.shareId !== shareId || payload.userId !== userId || typeof payload.cursor !== "string") throw Error();
      return payload.cursor;
    } catch { throw new ShareError(400, "invalid_request", "Invalid cursor"); }
  }
  async events(shareId: string, userId: string, workspaceId: string, cursor: string | null): Promise<Record<string, unknown>> {
    const row = await this.saved(shareId, userId, workspaceId);
    const identity = this.identity(row);
    const upstreamCursor = this.decodeCursor(cursor, shareId, userId);
    let raw: unknown;
    try { raw = await this.checkedRead(identity, this.deps.check.events(identity, upstreamCursor)); }
    catch (error) {
      if (error instanceof ShareError && error.status === 409 && error.code === "share_generation_changed") throw error;
      throw unavailable();
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw unavailable();
    const page = raw as { events?: unknown; nextCursor?: unknown; error?: unknown; incomplete?: unknown;
      eligible?: unknown; reason?: unknown; sessionId?: unknown; source?: unknown; uploadState?: unknown;
      title?: unknown; summary?: unknown; analysis?: unknown };
    if (page.eligible === false) {
      if (["not_found", "not_owner", "multiple_owners"].includes(String(page.reason))) throw ended("revoked");
      throw unavailable();
    }
    const pipelinePage = page.eligible === true;
    if (pipelinePage && (page.sessionId !== row.session_id || page.source !== row.source ||
        page.uploadState !== "unknown" || page.title !== null ||
        !page.summary || typeof page.summary !== "object" ||
        (page.summary as { short?: { status?: unknown }; long?: { status?: unknown } }).short?.status !== "not_available" ||
        (page.summary as { short?: { status?: unknown }; long?: { status?: unknown } }).long?.status !== "not_available" ||
        !page.analysis || typeof page.analysis !== "object" ||
        (page.analysis as { status?: unknown }).status !== "not_available")) throw unavailable();
    if (!pipelinePage && page.error !== false) throw unavailable();
    if (!Array.isArray(page.events) ||
        (page.nextCursor !== null && page.nextCursor !== undefined && typeof page.nextCursor !== "string")) throw unavailable();
    const incomplete = page.incomplete;
    if (incomplete !== undefined && (!incomplete || typeof incomplete !== "object" || Array.isArray(incomplete) ||
        !["session_partial", "session_partial_unbounded"].includes((incomplete as { reason?: string }).reason ?? ""))) throw unavailable();
    const foreign = foreignSessionIds(page.events, row.session_id);
    const events = page.events.map(value => projectShareEvent(value, identity, foreign));
    if (events.some(value => value === null)) throw unavailable();
    const nextCursor = page.nextCursor ? encryptSecret(JSON.stringify({ shareId, userId, cursor: page.nextCursor }), this.deps.keyring.active) : null;
    await this.saved(shareId, userId, workspaceId);
    return { events, error: false, nextCursor, uploadState: "unknown",
      ...(incomplete ? { incomplete: { reason: (incomplete as { reason: string }).reason } } : {}) };
  }

  async preview(token: string): Promise<{ title: string; sharedBy: { name: string }; shortSummary: string | null; instructions: string }> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const row = await this.rows.findByToken(token);
    if (!row) throw absent();
    await this.live(row);
    const identity = this.identity(row);
    let short: unknown;
    try { short = await this.checkedRead(identity, this.deps.check.summary(identity, "short")); }
    catch (error) { if (error instanceof AttestationMismatch) throw unavailable(); short = null; }
    const latest = await this.rows.findByToken(token);
    if (!latest) throw absent();
    await this.live(latest);
    const name = await this.rows.ownerName(row.owner_user_id);
    const summary = projectShareSummary(short, foreignSessionIds(short, row.session_id), row.session_id);
    return { title: redactShareText(row.title), sharedBy: { name: redactShareText(name ?? "Unknown") },
      shortSummary: summary.status === "ready" ? summary.summary : null,
      instructions: "Sign in or connect an Agent Relay account to read the full session." };
  }
}
