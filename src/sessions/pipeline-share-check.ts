import { audienceEngineConfig, configForOrganization } from "./gated-organizations.js";
import type { SelfhostConfig } from "../config.js";
import { readSessionRefusalCode, requestReadSession, SessionReadError } from "../session-read.js";
import type { ControlPlaneStore } from "../store.js";
import { ShareError } from "./share-service.js";
import { validShareSessionId, type SessionShareCheck, type ShareCheckVerdict, type ShareSessionIdentity } from "./share-check.js";

class SharePageOverflow extends Error {}
const inFlightByUser = new Map<string, number>();
const inFlightByOwner = new Map<string, number>();
let inFlightTotal = 0;
const inFlightCreatesByUser = new Map<string, number>();
let inFlightCreatesTotal = 0;
const inFlightPreviewsByOwner = new Map<string, number>();
let inFlightPreviewsTotal = 0;
const PAGE_BYTES = 1_048_576;
const SINGLE_EVENT_BYTES = 4_194_304;
const PREVIEW_PAGE_BYTES = 524_288;
const PREVIEW_DEADLINE_MS = 8_000;
type Purpose = "read" | "create" | "preview";

function reserveRead(userId: string, ownerUserId: string, purpose: Purpose): () => void {
  if (purpose === "preview") {
    // Viewers without an account never take a signed-in reader's slot.
    const previews = inFlightPreviewsByOwner.get(ownerUserId) ?? 0;
    if (previews >= 2 || inFlightPreviewsTotal >= 4) throw new ShareError(429, "rate_limited", "Too many share previews");
    inFlightPreviewsByOwner.set(ownerUserId, previews + 1);
    inFlightPreviewsTotal++;
    return () => {
      const remaining = (inFlightPreviewsByOwner.get(ownerUserId) ?? 1) - 1;
      if (remaining) inFlightPreviewsByOwner.set(ownerUserId, remaining);
      else inFlightPreviewsByOwner.delete(ownerUserId);
      inFlightPreviewsTotal--;
    };
  }
  if (purpose === "create") {
    if ((inFlightCreatesByUser.get(userId) ?? 0) >= 1 || inFlightCreatesTotal >= 4) {
      throw new ShareError(429, "rate_limited", "Too many session share creations");
    }
    inFlightCreatesByUser.set(userId, 1);
    inFlightCreatesTotal++;
    return () => { inFlightCreatesByUser.delete(userId); inFlightCreatesTotal--; };
  }
  const count = inFlightByUser.get(userId) ?? 0;
  const ownerCount = inFlightByOwner.get(ownerUserId) ?? 0;
  if (count >= 4 || ownerCount >= 6 || inFlightTotal >= 16) {
    throw new ShareError(429, "rate_limited", "Too many session share reads");
  }
  inFlightByUser.set(userId, count + 1);
  inFlightByOwner.set(ownerUserId, ownerCount + 1);
  inFlightTotal++;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const remaining = (inFlightByUser.get(userId) ?? 1) - 1;
    if (remaining) inFlightByUser.set(userId, remaining);
    else inFlightByUser.delete(userId);
    const ownerRemaining = (inFlightByOwner.get(ownerUserId) ?? 1) - 1;
    if (ownerRemaining) inFlightByOwner.set(ownerUserId, ownerRemaining);
    else inFlightByOwner.delete(ownerUserId);
    inFlightTotal--;
  };
}

/** One owner-scoped Pipeline read per call. No credential or proof is cached. */
export class PipelineShareCheck implements SessionShareCheck {
  /** Per reader: an organization behind relaygate and one on the direct reader never pause each other. */
  private readonly pausedUntil = new WeakMap<SelfhostConfig, { shares: number; previews: number }>();
  constructor(private readonly config: SelfhostConfig, private readonly store: ControlPlaneStore,
    private readonly fetchImpl: typeof fetch = fetch, private readonly now: () => number = Date.now) {}

  /** Whether this organization's reader can serve shares; without one (readiness), whether any reader can. */
  available(organizationId?: string): boolean {
    if (organizationId !== undefined) return this.serves(configForOrganization(this.config, organizationId));
    return this.serves(this.config) || this.serves(audienceEngineConfig(this.config));
  }

  private paused(reader: SelfhostConfig): { shares: number; previews: number } {
    let paused = this.pausedUntil.get(reader);
    if (!paused) this.pausedUntil.set(reader, paused = { shares: 0, previews: 0 });
    return paused;
  }

  private serves(reader: SelfhostConfig): boolean {
    const api = reader.sessionReadApi;
    return this.now() >= this.paused(reader).shares && !!reader.relayhistoryUrl && !!api?.url && !!api.publicUrl && !!api.secret && !api.unavailable;
  }

  /** Someone without an account can start a preview read, so what it finds pauses only previews. */
  private pause(reader: SelfhostConfig, purpose: Purpose): void {
    this.paused(reader)[purpose === "preview" ? "previews" : "shares"] = this.now() + 60_000;
  }

  private async page(identity: ShareSessionIdentity, cursor: string | null, limit: number, readerUserId: string,
    purpose: Purpose, deadline: AbortSignal): Promise<unknown> {
    if (!validShareSessionId(identity.sessionId)) throw new ShareError(400, "invalid_request", "Invalid session ID");
    const reader = configForOrganization(this.config, identity.ownerOrganizationId);
    if (!this.serves(reader) || (purpose === "preview" && this.now() < this.paused(reader).previews)) throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
    if (deadline.aborted) throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    const release = reserveRead(readerUserId, identity.ownerUserId, purpose);
    try { return await this.fetchPage(reader, identity, cursor, limit, purpose, deadline,
      purpose === "preview" ? PREVIEW_PAGE_BYTES : limit === 1 ? SINGLE_EVENT_BYTES : PAGE_BYTES); }
    finally { release(); }
  }

  private async fetchPage(config: SelfhostConfig, identity: ShareSessionIdentity, cursor: string | null, limit: number, purpose: Purpose, deadline: AbortSignal, maxBytes: number): Promise<unknown> {
    let role: Awaited<ReturnType<ControlPlaneStore["memberRole"]>>;
    try { role = await this.store.memberRole(identity.ownerOrganizationId, identity.ownerUserId, deadline); }
    catch { throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable"); }
    if (deadline.aborted) throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    if (!role || role === "guest") return { eligible: false, reason: "not_owner" };
    const api = config.sessionReadApi!;
    // The owner identity is reconstructed solely from the stored row. When
    // mintReaderKind is false, no reader_kind field is sent to the issuer.
    let pair: Awaited<ReturnType<typeof requestReadSession>>;
    try {
      pair = await requestReadSession(api, {
        userId: identity.ownerUserId, orgId: identity.ownerOrganizationId,
        workspaceId: identity.ownerWorkspaceId, role, readerKind: "share",
      }, {}, { includeRole: config.sessionReadMintIncludeRole, signal: deadline, shareCheck: true });
    } catch (error) {
      if (error instanceof SessionReadError &&
          (error.code === "relaygate_denied" || error.code === "relaygate_route_not_proxied")) {
        if (error.code === "relaygate_route_not_proxied") this.pause(config, purpose);
        throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
      }
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    const url = new URL(`/v1/sessions/${encodeURIComponent(identity.sessionId)}/share-transcript`, config.relayhistoryUrl);
    url.searchParams.set("workspace", identity.ownerWorkspaceId);
    url.searchParams.set("source", identity.source);
    url.searchParams.set("limit", String(limit));
    if (cursor) url.searchParams.set("cursor", cursor);
    let response: Response;
    try {
      response = await this.fetchImpl(url, { redirect: "error", signal: deadline,
        headers: { authorization: `Bearer ${pair.accessToken}`, accept: "application/json", "cache-control": "no-store" } });
    } catch { throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable"); }
    if (response.status === 404 || response.status === 405 || response.status === 501) {
      const routeMissing = response.status === 404 && await readSessionRefusalCode(response) === "relaygate_route_not_proxied";
      if (response.status !== 404 || routeMissing) this.pause(config, purpose);
      if (response.status !== 404) await response.body?.cancel();
      throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
    }
    if (response.status === 409) {
      await response.body?.cancel();
      throw new ShareError(409, "share_generation_changed", "Session changed; restart without a cursor");
    }
    if (!response.ok) {
      if (response.status === 403 && await readSessionRefusalCode(response) === "relaygate_denied") {
        throw new ShareError(503, "share_unsupported", "Session sharing is not supported by this installation");
      }
      if (response.status !== 403) await response.body?.cancel();
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    if (response.headers.get("x-relayhistory-workspace-id") !== identity.ownerWorkspaceId) {
      await response.body?.cancel();
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    let body: unknown;
    try {
      const reader = response.body?.getReader();
      if (!reader) throw Error();
      const chunks: Uint8Array[] = [];
      let size = 0;
      try {
        for (;;) {
          const item = await reader.read();
          if (item.done) break;
          size += item.value.byteLength;
          if (size > maxBytes) {
            if (limit === 1) throw new ShareError(422, "too_large", "Session transcript page is too large");
            throw new SharePageOverflow();
          }
          chunks.push(item.value);
        }
      } finally { await reader.cancel(); }
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch (error) {
      if (error instanceof SharePageOverflow ||
          (error instanceof ShareError && error.code === "too_large")) throw error;
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    const result = body as Record<string, unknown>;
    if (result.sessionId !== identity.sessionId || result.source !== identity.source || typeof result.eligible !== "boolean") {
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    if (result.eligible === true) {
      const summary = result.summary as Record<string, unknown> | undefined;
      if (typeof result.generation !== "string" || !result.generation || result.uploadState !== "unknown" ||
          result.title !== null || !summary || typeof summary !== "object" || Array.isArray(summary) ||
          (summary.short as { status?: unknown } | undefined)?.status !== "not_available" ||
          (summary.long as { status?: unknown } | undefined)?.status !== "not_available" ||
          (result.analysis as { status?: unknown } | undefined)?.status !== "not_available" ||
          !Array.isArray(result.events) ||
          (result.nextCursor !== null && typeof result.nextCursor !== "string")) {
        throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
      }
    } else if (!["not_found", "not_owner", "multiple_owners", "unverifiable_origin", "too_large", "workspace_not_verified", "withdrawn"].includes(String(result.reason))) {
      throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
    }
    return result;
  }

  async verify(identity: ShareSessionIdentity, readerUserId: string, purpose: "read" | "create" = "read"): Promise<ShareCheckVerdict> {
    let page: Record<string, unknown>;
    try { page = await this.firstPage(identity, 1, readerUserId, purpose, AbortSignal.timeout(15_000)) as Record<string, unknown>; }
    catch (error) {
      if (error instanceof ShareError && error.code === "share_unsupported") return { outcome: "unsupported" };
      if (error instanceof ShareError && error.code === "too_large") return { outcome: "refused", reason: "too_large" };
      if (error instanceof ShareError && error.status === 429) throw error;
      return { outcome: "unavailable" };
    }
    if (page.eligible !== true) return { outcome: "refused", reason: page.reason as
      "not_found" | "not_owner" | "multiple_owners" | "unverifiable_origin" | "too_large" | "workspace_not_verified" | "withdrawn" };
    return { outcome: "owned_live_readable", attested: identity };
  }

  async events(identity: ShareSessionIdentity, cursor: string | null, readerUserId: string): Promise<{ attested: ShareSessionIdentity; data: unknown }> {
    const deadline = AbortSignal.timeout(15_000);
    for (const limit of [50, 10, 1]) {
      try {
        return { attested: identity, data: cursor ? await this.page(identity, cursor, limit, readerUserId, "read", deadline) : await this.firstPage(identity, limit, readerUserId, "read", deadline) };
      } catch (error) {
        if (!(error instanceof SharePageOverflow)) throw error;
      }
    }
    throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
  }

  async previewEvents(identity: ShareSessionIdentity): Promise<{ attested: ShareSessionIdentity; data: unknown }> {
    const deadline = AbortSignal.timeout(PREVIEW_DEADLINE_MS);
    for (const limit of [20, 5]) {
      try { return { attested: identity, data: await this.firstPage(identity, limit, identity.ownerUserId, "preview", deadline) }; }
      catch (error) { if (!(error instanceof SharePageOverflow)) throw error; }
    }
    throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
  }

  private async firstPage(identity: ShareSessionIdentity, limit: number, readerUserId: string,
    purpose: Purpose, deadline: AbortSignal): Promise<unknown> {
    for (let attempt = 0; attempt < 3; attempt++) {
      try { return await this.page(identity, null, limit, readerUserId, purpose, deadline); }
      catch (error) {
        if (!(error instanceof ShareError) || error.code !== "share_generation_changed") throw error;
      }
    }
    throw new ShareError(503, "session_shares_unavailable", "Session shares are temporarily unavailable");
  }
}
