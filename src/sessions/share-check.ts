/** An owner-scoped read. A read error is an outage, never ownership proof. */
export type ShareSessionIdentity = {
  ownerUserId: string;
  ownerOrganizationId: string;
  ownerWorkspaceId: string;
  sessionId: string;
  source: string;
};

/** A canonical session ID must stay one path segment at every read. */
export function validShareSessionId(value: string): boolean {
  return value.length > 0 && value.length <= 512 && value !== "." && value !== ".." &&
    !/[\/\\\u0000-\u001f\u007f]/.test(value);
}

export type ShareCheckVerdict =
  | { outcome: "owned_live_readable"; attested: ShareSessionIdentity }
  | { outcome: "refused"; reason?: "not_found" | "not_owner" | "multiple_owners" | "unverifiable_origin" | "too_large" | "workspace_not_verified" | "withdrawn" }
  | { outcome: "unavailable" }
  | { outcome: "unsupported" };

export interface SessionShareCheck {
  available?(organizationId?: string): boolean;
  verify(identity: ShareSessionIdentity, readerUserId: string, purpose?: "read" | "create"): Promise<ShareCheckVerdict>;
  events(identity: ShareSessionIdentity, cursor: string | null, readerUserId: string): Promise<{ attested: ShareSessionIdentity; data: unknown }>;
  /** The first page for a viewer without an account: smaller, shorter and with its own slots. Absent means no previews. */
  previewEvents?(identity: ShareSessionIdentity): Promise<{ attested: ShareSessionIdentity; data: unknown }>;
}
