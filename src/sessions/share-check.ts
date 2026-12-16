/** An owner-scoped read. A read error is an outage, never ownership proof. */
export type ShareSessionIdentity = {
  ownerUserId: string;
  ownerOrganizationId: string;
  ownerWorkspaceId: string;
  sessionId: string;
  source: string;
};

export type ShareCheckVerdict =
  | { outcome: "owned_live_readable"; attested: ShareSessionIdentity }
  | { outcome: "refused" }
  | { outcome: "unavailable" }
  | { outcome: "unsupported" };

export interface SessionShareCheck {
  available?(): boolean;
  verify(identity: ShareSessionIdentity): Promise<ShareCheckVerdict>;
  events(identity: ShareSessionIdentity, cursor: string | null): Promise<{ attested: ShareSessionIdentity; data: unknown }>;
}
