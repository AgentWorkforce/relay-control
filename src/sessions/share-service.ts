import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import type { ControlPlaneStore } from "../store.js";
import { projectShareAnalysis, projectShareEvent, projectShareSummary, redactShareText, foreignSessionIds } from "./share-egress.js";
import type { SessionShareCheck, ShareSessionIdentity } from "./share-check.js";
import { SessionShareStore, shareStatus, type ReceiptRow, type ShareRow } from "./share-store.js";

export class ShareError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }
}

const absent = () => new ShareError(404, "not_found", "Share not found");
const unavailable = () => new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
const ended = (status: "expired" | "revoked") => new ShareError(410, `share_${status}`, "This share has ended");
const iso = (value: Date): string => value.toISOString();

/** A stored share row is the sole source of the owner and session identity. */
export class SessionShareService {
  readonly rows: SessionShareStore;
  constructor(private readonly deps: {
    store: ControlPlaneStore; check: SessionShareCheck; keyring: EncryptionKeyring;
    publicBaseUrl: string; now?: () => Date;
  }) { this.rows = new SessionShareStore(deps.store.database); }

  private now(): Date { return this.deps.now?.() ?? new Date(); }
  private identity(row: ShareRow): ShareSessionIdentity {
    return { ownerUserId: row.owner_user_id, ownerOrganizationId: row.owner_organization_id,
      ownerWorkspaceId: row.owner_workspace_id, sessionId: row.session_id, source: row.source };
  }
  private async live(row: ShareRow, saved = false): Promise<void> {
    const status = shareStatus(row, this.now());
    if (status !== "active") throw saved ? ended(status) : absent();
    const membership = await this.deps.store.workspaceForUser(row.owner_workspace_id, row.owner_user_id);
    if (!membership || membership.organizationId !== row.owner_organization_id) throw saved ? ended("revoked") : absent();
    let verdict: Awaited<ReturnType<SessionShareCheck["verify"]>>;
    try { verdict = await this.deps.check.verify(this.identity(row)); }
    catch { throw unavailable(); }
    if (verdict.outcome === "unavailable") throw unavailable();
    if (verdict.outcome !== "owned_live_readable") throw saved ? ended("revoked") : absent();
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
    if (verdict.outcome !== "owned_live_readable") throw new ShareError(403, "not_session_owner", "Cannot share this session");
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
    const row = await this.rows.findByToken(token);
    if (!row) throw absent();
    await this.live(row);
    const saved = await this.rows.claim(row, { userId: recipient.userId, organizationId: recipient.organizationId, workspaceId: recipient.workspaceId });
    if (!saved) throw absent();
    return this.receivedRow(saved);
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
      this.deps.check.summary(identity, "short"), this.deps.check.summary(identity, "long"), this.deps.check.analysis(identity),
    ]);
    const foreign = new Set<string>([
      ...short.status === "fulfilled" ? foreignSessionIds(short.value, row.session_id) : [],
      ...long.status === "fulfilled" ? foreignSessionIds(long.value, row.session_id) : [],
      ...analysis.status === "fulfilled" ? foreignSessionIds(analysis.value, row.session_id) : [],
    ]);
    const shortSummary = short.status === "fulfilled" ? projectShareSummary(short.value, foreign) : { status: "unavailable" };
    const longSummary = long.status === "fulfilled" ? projectShareSummary(long.value, foreign) : { status: "unavailable" };
    const projectedAnalysis = analysis.status === "fulfilled" ? projectShareAnalysis(analysis.value, identity) : { status: "unavailable" };
    // Mark only a successful signed-in detail view, once per recipient.
    await this.rows.markOpened(row.id, userId, workspaceId);
    return { received: await this.receivedRow(row), shortSummary, longSummary, analysis: projectedAnalysis };
  }

  private decodeCursor(value: string | null, shareId: string, userId: string): string | null {
    if (!value) return null;
    if (value.length > 4096) throw new ShareError(400, "invalid_request", "Invalid cursor");
    try {
      const payload = JSON.parse(decryptSecret(value, this.deps.keyring)) as { shareId?: string; userId?: string; cursor?: unknown };
      if (payload.shareId !== shareId || payload.userId !== userId || typeof payload.cursor !== "string") throw Error();
      return payload.cursor;
    } catch { throw new ShareError(400, "invalid_request", "Invalid cursor"); }
  }
  async events(shareId: string, userId: string, workspaceId: string, cursor: string | null): Promise<Record<string, unknown>> {
    const row = await this.saved(shareId, userId, workspaceId);
    const identity = this.identity(row);
    let raw: unknown;
    try { raw = await this.deps.check.events(identity, this.decodeCursor(cursor, shareId, userId)); } catch { throw unavailable(); }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw unavailable();
    const page = raw as { events?: unknown; nextCursor?: unknown; error?: unknown; incomplete?: unknown };
    if (page.error !== false || !Array.isArray(page.events) ||
        (page.nextCursor !== null && page.nextCursor !== undefined && typeof page.nextCursor !== "string")) throw unavailable();
    if (page.incomplete) throw unavailable();
    const foreign = foreignSessionIds(page.events, row.session_id);
    const events = page.events.map(value => projectShareEvent(value, identity, foreign));
    if (events.some(value => value === null)) throw unavailable();
    const nextCursor = page.nextCursor ? encryptSecret(JSON.stringify({ shareId, userId, cursor: page.nextCursor }), this.deps.keyring.active) : null;
    return { events, error: false, nextCursor };
  }

  async preview(token: string): Promise<{ title: string; sharedBy: { name: string }; shortSummary: unknown }> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw absent();
    const row = await this.rows.findByToken(token);
    if (!row) throw absent();
    await this.live(row);
    const identity = this.identity(row);
    let short: unknown;
    try { short = await this.deps.check.summary(identity, "short"); } catch { short = null; }
    const name = await this.rows.ownerName(row.owner_user_id);
    return { title: redactShareText(row.title), sharedBy: { name: redactShareText(name ?? "Unknown") },
      shortSummary: projectShareSummary(short, foreignSessionIds(short, row.session_id)) };
  }
}
