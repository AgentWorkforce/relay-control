import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import { RateLimiter } from "../auth/device-approval.js";
import type { ControlPlaneStore } from "../store.js";
import { projectShareEvent, redactShareText, foreignSessionIds } from "./share-egress.js";
import { previewMessages, type SharePreviewMessage } from "./share-preview.js";
import { validShareSessionId, type SessionShareCheck, type ShareSessionIdentity } from "./share-check.js";
import { publicDisplayName } from "../public-display-name.js";
import { SessionShareStore, ShareOwnerGone, ShareSessionErased, shareStatus, shareTokenHash, type ReceiptRow, type ShareRow } from "./share-store.js";

export class ShareError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }
}

const absent = () => new ShareError(404, "not_found", "Share not found");
const unavailable = () => new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
const rateLimited = (error: unknown): error is ShareError => error instanceof ShareError && error.status === 429;
const ended = (status: "expired" | "revoked") => new ShareError(410, `share_${status}`, "This share has ended");
const proofRefusal = () => new ShareError(422, "share_not_available", "This session cannot be shared now");
const iso = (value: Date): string => value.toISOString();
const displayName = (name: string | null): string => Array.from(redactShareText(name ?? "Unknown")
  .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, " ")
  .replace(/\s+/g, " ").trim()).slice(0, 120).join("") || "Unknown";
class AttestationMismatch extends Error {}

/** A stored share row is the sole source of the owner and session identity. */
export class SessionShareService {
  readonly rows: SessionShareStore;
  private readonly claimLimiter = new RateLimiter();
  private readonly savedPageLimiter = new RateLimiter();
  private readonly createLimiter = new RateLimiter();
  private readonly listLimiter = new RateLimiter();
  constructor(private readonly deps: {
    store: ControlPlaneStore; check: SessionShareCheck; keyring: EncryptionKeyring;
    dashboardUrl: string; now?: () => Date;
  }) { this.rows = new SessionShareStore(deps.store.database); }

  private now(): Date { return this.deps.now?.() ?? new Date(); }
  /** Membership checks on content paths must not strand a request on a stalled database. */
  private async ownerActive(row: ShareRow): Promise<boolean> {
    try {
      const role = await this.deps.store.memberRole(row.owner_organization_id, row.owner_user_id, AbortSignal.timeout(3_000));
      return role !== null && role !== "guest";
    }
    catch { throw unavailable(); }
  }
  private async byToken(token: string): Promise<ShareRow | null> {
    try { return await this.rows.findByToken(token); }
    catch { throw unavailable(); }
  }
  private async received(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow | null> {
    try { return await this.rows.findReceived(shareId, userId, workspaceId); }
    catch { throw unavailable(); }
  }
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
  /** Only an explicit, owner-scoped withdrawal verdict may end a stored link. */
  private async endWithdrawn(row: ShareRow, saved: boolean): Promise<never> {
    try { await this.rows.revoke(row.id, row.owner_user_id, row.owner_workspace_id); }
    catch { throw unavailable(); }
    throw saved ? ended("revoked") : absent();
  }
  private async live(row: ShareRow, saved = false, readerUserId = row.owner_user_id): Promise<void> {
    if (!validShareSessionId(row.session_id)) throw saved ? proofRefusal() : absent();
    const status = shareStatus(row, this.now());
    if (status !== "active") throw saved ? ended(status) : absent();
    if (!await this.ownerActive(row)) throw saved ? ended("revoked") : absent();
    let verdict: Awaited<ReturnType<SessionShareCheck["verify"]>>;
    try { verdict = await this.deps.check.verify(this.identity(row), readerUserId); }
    catch (error) { if (rateLimited(error)) throw error; throw unavailable(); }
    if (verdict.outcome === "unsupported") throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
    if (verdict.outcome === "unavailable") throw unavailable();
    if (verdict.outcome === "refused" && verdict.reason === "withdrawn") await this.endWithdrawn(row, saved);
    if (verdict.outcome === "refused") throw saved ? proofRefusal() : absent();
    if (!this.matches(this.identity(row), verdict.attested)) throw unavailable();
  }

  async create(owner: { userId: string; organizationId: string; workspaceId: string }, input: {
    sessionId: string; source: string; expiresInDays: number;
    /** People without an account may read a short preview. The caller has told its person. */
    preview: boolean;
  }, linkBaseUrl = this.deps.dashboardUrl): Promise<{ share: Record<string, unknown>; url: string }> {
    if (!this.createLimiter.consume(`share-create-user:${owner.userId}`, 20, 60_000).allowed) {
      throw new ShareError(429, "rate_limited", "Too many share links created. Try again shortly.");
    }
    if (!validShareSessionId(input.sessionId)) throw new ShareError(400, "invalid_request", "Invalid session ID");
    const identity: ShareSessionIdentity = { ownerUserId: owner.userId, ownerOrganizationId: owner.organizationId,
      ownerWorkspaceId: owner.workspaceId, sessionId: input.sessionId, source: input.source };
    let verdict: Awaited<ReturnType<SessionShareCheck["verify"]>>;
    try { verdict = await this.deps.check.verify(identity, owner.userId, "create"); } catch (error) { if (rateLimited(error)) throw error; throw unavailable(); }
    if (verdict.outcome === "unsupported") throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
    if (verdict.outcome === "unavailable") throw unavailable();
    if (verdict.outcome === "refused" && verdict.reason === "not_found") {
      throw new ShareError(409, "session_not_uploaded", "This session has not been uploaded for sharing yet");
    }
    if (verdict.outcome === "refused" && verdict.reason === "unverifiable_origin") {
      throw new ShareError(422, "unverifiable_origin", "This session cannot be verified for sharing");
    }
    if (verdict.outcome === "refused" && verdict.reason === "too_large") {
      throw new ShareError(422, "too_large", "This session is too large to share");
    }
    if (verdict.outcome === "refused" && verdict.reason === "workspace_not_verified") {
      throw new ShareError(422, "workspace_not_verified", "This workspace is not verified for session sharing");
    }
    if (verdict.outcome !== "owned_live_readable" || !this.matches(identity, verdict.attested)) {
      throw new ShareError(403, "not_session_owner", "Cannot share this session");
    }
    let created: Awaited<ReturnType<SessionShareStore["create"]>>;
    try { created = await this.rows.create({ ownerUserId: owner.userId,
      ownerOrganizationId: owner.organizationId, ownerWorkspaceId: owner.workspaceId,
      sessionId: input.sessionId, source: input.source, expiresInDays: input.expiresInDays, preview: input.preview }); }
    catch (error) {
      if (error instanceof ShareSessionErased) throw absent();
      if (error instanceof ShareOwnerGone) throw new ShareError(403, "not_session_owner", "Cannot share this session");
      throw error;
    }
    const { share, token } = created;
    return { share: await this.createdRow(share, {
      opens: { openCount: 0, lastOpenedAt: null }, savedBy: [],
    }), url: new URL(`/cloud/shared/${token}`, linkBaseUrl).toString() };
  }

  private async createdRow(row: ShareRow, extras?: {
    opens: { openCount: number; lastOpenedAt: string | null };
    savedBy: Array<{ userId: string; name: string; savedAt: string }>;
  }): Promise<Record<string, unknown>> {
    return { id: row.id, sessionId: row.session_id, source: redactShareText(row.source), title: null,
      createdAt: iso(row.created_at), expiresAt: iso(row.expires_at), revokedAt: row.revoked_at ? iso(row.revoked_at) : null,
      status: shareStatus(row, this.now()), preview: row.preview, ...(extras?.opens ?? await this.rows.opens(row.id)),
      savedBy: (extras?.savedBy ?? await this.rows.savedBy(row.id)).map(person => ({ ...person,
        name: displayName(person.name) })) };
  }

  private listCursor(value: string | null, kind: "created" | "received", userId: string, workspaceId: string, sessionId?: string): { at: string; id: string } | undefined {
    if (!value) return undefined;
    if (value.length > 2048) throw new ShareError(400, "invalid_request", "Invalid cursor");
    try {
      const parsed = JSON.parse(decryptSecret(value, this.deps.keyring)) as Record<string, unknown>;
      if (parsed.kind !== kind || parsed.userId !== userId || parsed.workspaceId !== workspaceId ||
          parsed.sessionId !== (sessionId ?? null) || typeof parsed.at !== "string" ||
          !Number.isFinite(Date.parse(parsed.at)) || typeof parsed.id !== "string" ||
          !/^[0-9a-f-]{36}$/i.test(parsed.id)) throw Error();
      return { at: parsed.at, id: parsed.id };
    } catch { throw new ShareError(400, "invalid_request", "Invalid cursor"); }
  }
  private nextListCursor(kind: "created" | "received", userId: string, workspaceId: string,
    at: string, id: string, sessionId?: string): string {
    return encryptSecret(JSON.stringify({ kind, userId, workspaceId, sessionId: sessionId ?? null,
      at, id }), this.deps.keyring.active);
  }
  private listBudget(userId: string): void {
    if (!this.listLimiter.consume(`share-list-user:${userId}`, 60, 60_000).allowed) {
      throw new ShareError(429, "rate_limited", "Too many share lists. Try again shortly.");
    }
  }
  async listCreated(userId: string, workspaceId: string, sessionId?: string,
    limit = 25, cursor: string | null = null): Promise<{ shares: Record<string, unknown>[]; nextCursor: string | null }> {
    this.listBudget(userId);
    return this.listCreatedUnmetered(userId, workspaceId, sessionId, limit, cursor);
  }
  private async listCreatedUnmetered(userId: string, workspaceId: string, sessionId?: string,
    limit = 25, cursor: string | null = null): Promise<{ shares: Record<string, unknown>[]; nextCursor: string | null }> {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new ShareError(400, "invalid_request", "Invalid limit");
    const rows = await this.rows.listCreated(userId, workspaceId, sessionId, limit + 1,
      this.listCursor(cursor, "created", userId, workspaceId, sessionId));
    const page = rows.slice(0, limit);
    const extras = await this.rows.createdListExtras(page.map(row => row.id));
    return { shares: await Promise.all(page.map(row => this.createdRow(row, {
      opens: extras.opens.get(row.id) ?? { openCount: 0, lastOpenedAt: null },
      savedBy: extras.savedBy.get(row.id) ?? [],
    }))),
      nextCursor: rows.length > limit && page.length ? this.nextListCursor("created", userId, workspaceId,
        page.at(-1)!.cursor_at, page.at(-1)!.id, sessionId) : null };
  }
  async revoke(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.rows.revoke(shareId, userId, workspaceId);
  }

  private async receivedRow(row: ReceiptRow, person?: { name: string; ownerActive: boolean }): Promise<Record<string, unknown>> {
    const name = person?.name ?? await this.rows.ownerName(row.owner_user_id);
    const storedStatus = shareStatus(row, this.now());
    const status = storedStatus === "active" &&
      !(person ? person.ownerActive : await this.ownerActive(row)) ? "revoked" : storedStatus;
    return { id: row.id, title: null, source: redactShareText(row.source),
      sharedBy: { name: displayName(name) }, sharedAt: iso(row.created_at), savedAt: iso(row.saved_at),
      expiresAt: iso(row.expires_at), status };
  }
  async listReceived(userId: string, workspaceId: string,
    limit = 25, cursor: string | null = null): Promise<{ shares: Record<string, unknown>[]; nextCursor: string | null }> {
    this.listBudget(userId);
    return this.listReceivedUnmetered(userId, workspaceId, limit, cursor);
  }
  private async listReceivedUnmetered(userId: string, workspaceId: string,
    limit = 25, cursor: string | null = null): Promise<{ shares: Record<string, unknown>[]; nextCursor: string | null }> {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new ShareError(400, "invalid_request", "Invalid limit");
    const rows = await this.rows.listReceived(userId, workspaceId, limit + 1,
      this.listCursor(cursor, "received", userId, workspaceId));
    const page = rows.slice(0, limit);
    const people = await this.rows.receivedListPeople(page.map(row => row.id));
    return { shares: await Promise.all(page.map(row => this.receivedRow(row,
      people.get(row.id) ?? { name: "Unknown", ownerActive: false }))),
      nextCursor: rows.length > limit && page.length ? this.nextListCursor("received", userId, workspaceId,
        page.at(-1)!.cursor_at, page.at(-1)!.id) : null };
  }
  async listBoth(userId: string, workspaceId: string, sessionId?: string, limit = 25,
    createdCursor: string | null = null, receivedCursor: string | null = null) {
    this.listBudget(userId);
    const [created, received] = await Promise.all([
      this.listCreatedUnmetered(userId, workspaceId, sessionId, limit, createdCursor),
      this.listReceivedUnmetered(userId, workspaceId, limit, receivedCursor),
    ]);
    return { created, received };
  }
  private async claimCandidate(token: string, recipient: { userId: string; organizationId: string; workspaceId: string }): Promise<ShareRow> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const byToken = this.claimLimiter.consume(`share-token-user:${shareTokenHash(token)}:${recipient.userId}`, 30, 60_000);
    const byUser = this.claimLimiter.consume(`share-user:${recipient.userId}`, 60, 60_000);
    if (!byToken.allowed || !byUser.allowed) throw new ShareError(429, "rate_limited", "Too many claim attempts");
    const row = await this.byToken(token);
    if (!row) throw absent();
    if (shareStatus(row, this.now()) !== "active" || !await this.ownerActive(row)) throw absent();
    return row;
  }
  async claim(token: string, recipient: { userId: string; organizationId: string; workspaceId: string }): Promise<Record<string, unknown>> {
    const row = await this.claimCandidate(token, recipient);
    await this.live(row, false, recipient.userId);
    const saved = await this.rows.claim(row, { userId: recipient.userId, organizationId: recipient.organizationId, workspaceId: recipient.workspaceId });
    if (!saved) throw absent();
    const received = await this.receivedRow(saved);
    if (received.status !== "active") throw absent();
    return received;
  }
  async removeReceived(shareId: string, userId: string, workspaceId: string): Promise<void> {
    await this.rows.removeReceived(shareId, userId, workspaceId);
  }
  private async storedSaved(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow> {
    const row = await this.received(shareId, userId, workspaceId);
    if (!row) throw absent();
    const status = shareStatus(row, this.now());
    if (status !== "active") throw ended(status);
    if (!await this.ownerActive(row)) throw ended("revoked");
    return row;
  }
  private async saved(shareId: string, userId: string, workspaceId: string): Promise<ReceiptRow> {
    const row = await this.storedSaved(shareId, userId, workspaceId);
    await this.live(row, true, userId);
    return row;
  }
  async detail(shareId: string, userId: string, workspaceId: string): Promise<Record<string, unknown>> {
    const permitted = this.savedPageLimiter.consume(`share-detail-user:${userId}`, 120, 60_000);
    if (!permitted.allowed) throw new ShareError(429, "rate_limited", "Too many share details");
    const row = await this.saved(shareId, userId, workspaceId);
    const prepared = await this.receivedRow(row);
    if (prepared.status === "expired" || prepared.status === "revoked") throw ended(prepared.status);
    // Complete awaited preparation before counting; the last stored read also
    // catches a revoked share or removed receipt while the proof was in flight.
    await this.rows.markOpened(row.id, userId, workspaceId);
    const latest = await this.storedSaved(shareId, userId, workspaceId);
    const received = await this.receivedRow(latest, {
      name: (prepared.sharedBy as { name: string }).name, ownerActive: true,
    });
    return { received, shortSummary: { status: "not_available" },
      longSummary: { status: "not_available" }, analysis: { status: "not_available" } };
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
  private async readPage(row: ShareRow, userId: string, cursor: string | null, saved = true): Promise<Record<string, unknown>> {
    if (!validShareSessionId(row.session_id)) throw saved ? proofRefusal() : absent();
    const shareId = row.id;
    const identity = this.identity(row);
    const upstreamCursor = this.decodeCursor(cursor, shareId, userId);
    let raw: unknown;
    try { raw = await this.checkedRead(identity, this.deps.check.events(identity, upstreamCursor, userId)); }
    catch (error) {
      if (rateLimited(error)) throw error;
      if (error instanceof ShareError && error.code === "too_large") throw saved ? proofRefusal() : absent();
      if (error instanceof ShareError &&
          ((error.status === 409 && error.code === "share_generation_changed") || error.code === "share_unsupported")) throw error;
      throw unavailable();
    }
    if (raw && typeof raw === "object" && "eligible" in raw && raw.eligible === false && "reason" in raw && raw.reason === "withdrawn") await this.endWithdrawn(row, saved);
    const page = this.checkedPage(row, raw, saved);
    const incomplete = page.incomplete;
    const foreign = foreignSessionIds(page.events, row.session_id);
    const events = page.events.map(value => projectShareEvent(value, identity, foreign));
    if (events.some(value => value === null)) throw unavailable();
    const nextCursor = page.nextCursor ? encryptSecret(JSON.stringify({ shareId, userId, cursor: page.nextCursor }), this.deps.keyring.active) : null;
    return { events, error: false, nextCursor, uploadState: "unknown",
      ...(incomplete ? { incomplete: { reason: incomplete.reason } } : {}) };
  }
  /** The reader's answer, if it is a page of exactly this session. */
  private checkedPage(row: ShareRow, raw: unknown, saved: boolean): {
    events: unknown[]; nextCursor: string | null; incomplete?: { reason: string }; eligible: boolean;
  } {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw unavailable();
    const page = raw as { events?: unknown; nextCursor?: unknown; error?: unknown; incomplete?: unknown;
      eligible?: unknown; reason?: unknown; sessionId?: unknown; source?: unknown; uploadState?: unknown;
      title?: unknown; summary?: unknown; analysis?: unknown };
    if (page.eligible === false) throw saved ? proofRefusal() : absent();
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
    return { events: page.events, nextCursor: page.nextCursor || null, eligible: pipelinePage,
      ...(incomplete ? { incomplete: incomplete as { reason: string } } : {}) };
  }
  async events(shareId: string, userId: string, workspaceId: string, cursor: string | null): Promise<Record<string, unknown>> {
    const lookup = this.savedPageLimiter.consume(`share-link-lookup:${userId}`, 120, 60_000);
    if (!lookup.allowed) throw new ShareError(429, "rate_limited", "Too many share pages");
    const row = await this.storedSaved(shareId, userId, workspaceId);
    const permitted = this.savedPageLimiter.consume(`share-saved-page:${row.id}:${userId}`, 120, 60_000);
    if (!permitted.allowed) throw new ShareError(429, "rate_limited", "Too many share pages");
    const page = await this.readPage(row, userId, cursor);
    await this.storedSaved(shareId, userId, workspaceId);
    return page;
  }

  /** Claim and project the transcript from a single owner-scoped proof read. */
  async openTranscript(token: string, recipient: { userId: string; organizationId: string; workspaceId: string }, cursor: string | null): Promise<{
    received: Record<string, unknown>; page: Record<string, unknown>;
  }> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const lookup = this.savedPageLimiter.consume(`share-link-lookup:${recipient.userId}`, 120, 60_000);
    if (!lookup.allowed) throw new ShareError(429, "rate_limited", "Too many share opens");
    const matching = await this.byToken(token);
    if (!matching) throw absent();
    const existing = await this.received(matching.id, recipient.userId, recipient.workspaceId);
    if (existing) {
      const row = await this.storedSaved(existing.id, recipient.userId, recipient.workspaceId);
      const permitted = this.savedPageLimiter.consume(`share-saved-page:${row.id}:${recipient.userId}`, 120, 60_000);
      if (!permitted.allowed) throw new ShareError(429, "rate_limited", "Too many share pages");
      const page = await this.readPage(row, recipient.userId, cursor);
      const latest = await this.storedSaved(row.id, recipient.userId, recipient.workspaceId);
      const received = await this.receivedRow(latest);
      if (received.status !== "active") throw ended("revoked");
      await this.rows.markOpened(latest.id, recipient.userId, recipient.workspaceId);
      await this.storedSaved(latest.id, recipient.userId, recipient.workspaceId);
      return { received, page };
    }
    const row = await this.claimCandidate(token, recipient);
    const page = await this.readPage(row, recipient.userId, cursor, false);
    const latest = await this.byToken(token);
    if (!latest || shareStatus(latest, this.now()) !== "active" || !await this.ownerActive(latest)) throw absent();
    const saved = await this.rows.claim(latest, recipient);
    if (!saved) throw absent();
    const received = await this.receivedRow(saved);
    if (received.status !== "active" || !await this.ownerActive(saved)) throw absent();
    await this.rows.markOpened(saved.id, recipient.userId, recipient.workspaceId);
    await this.storedSaved(saved.id, recipient.userId, recipient.workspaceId);
    return { received, page };
  }

  /** The stored share behind a public link, while it still opens and its owner is still a member. */
  private async liveByToken(token: string): Promise<ShareRow> {
    const row = await this.byToken(token);
    if (!row || !validShareSessionId(row.session_id)) throw absent();
    if (shareStatus(row, this.now()) !== "active" || !await this.ownerActive(row)) throw absent();
    // It may have expired during the membership lookup.
    if (shareStatus(row, this.now()) !== "active") throw absent();
    return row;
  }
  /**
   * The sharer's first messages for a viewer without an account. A dead link is
   * absent. For every other doubt the answer is an empty list, so the viewer
   * keeps the plain page. Nothing is stored and no open is counted.
   */
  async previewContent(token: string): Promise<SharePreviewMessage[]> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const row = await this.liveByToken(token);
    if (!row.preview || !this.deps.check.previewEvents) return [];
    const identity = this.identity(row);
    let messages: SharePreviewMessage[];
    try {
      const page = this.checkedPage(row, await this.checkedRead(identity, this.deps.check.previewEvents(identity)), true);
      if (!page.eligible || page.incomplete) return [];
      messages = previewMessages(page.events, identity);
    } catch { return []; }
    // The link may have ended, or the owner left, while the transcript was read.
    const latest = await this.liveByToken(token);
    return latest.id === row.id && latest.preview ? messages : [];
  }

  async preview(token: string): Promise<{ title: null; sharedBy: { name: string }; shortSummary: null; instructions: string; expiresAt: string }> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const row = await this.byToken(token);
    if (!row) throw absent();
    if (!validShareSessionId(row.session_id)) throw absent();
    if (shareStatus(row, this.now()) !== "active" || !await this.ownerActive(row)) throw absent();
    const latest = await this.byToken(token);
    if (!latest) throw absent();
    if (shareStatus(latest, this.now()) !== "active" || !await this.ownerActive(latest)) throw absent();
    const owner = await this.rows.ownerPublicIdentity(row.owner_user_id);
    return { title: null, sharedBy: { name: publicDisplayName(owner?.name, owner?.email) },
      shortSummary: null, expiresAt: iso(latest.expires_at),
      instructions: "Connect Agent Relay with a personal account, then call open_share with this link and part=transcript to check whether the stored session is still available." };
  }
}
