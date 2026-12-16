/**
 * Authoritative, read-only Pipeline seam. Production does not provide this
 * adapter until Pipeline can prove the complete owner tuple and live state.
 * Tests inject a fake. A read error is an outage, never an ownership verdict.
 */
export type ShareSessionIdentity = {
  ownerUserId: string;
  ownerOrganizationId: string;
  ownerWorkspaceId: string;
  sessionId: string;
  source: string;
};

export type ShareCheckVerdict =
  | { outcome: "owned_live_readable"; title: string }
  | { outcome: "refused" }
  | { outcome: "unavailable" };

export interface SessionShareCheck {
  verify(identity: ShareSessionIdentity): Promise<ShareCheckVerdict>;
  summary(identity: ShareSessionIdentity, kind: "short" | "long"): Promise<unknown>;
  analysis(identity: ShareSessionIdentity): Promise<unknown>;
  events(identity: ShareSessionIdentity, cursor: string | null): Promise<unknown>;
}
