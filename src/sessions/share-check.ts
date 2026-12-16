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
  | { outcome: "refused"; reason?: "not_found" | "not_owner" | "multiple_owners" | "unverifiable_origin" | "too_large" | "workspace_not_verified" }
  | { outcome: "unavailable" }
  | { outcome: "unsupported" };

export interface SessionShareCheck {
  available?(): boolean;
  verify(identity: ShareSessionIdentity, readerUserId: string): Promise<ShareCheckVerdict>;
  events(identity: ShareSessionIdentity, cursor: string | null, readerUserId: string): Promise<{ attested: ShareSessionIdentity; data: unknown }>;
}
