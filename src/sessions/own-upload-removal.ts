import { createHash } from "node:crypto";
import { WORKSPACE_ATTESTATION_HEADER } from "./history.js";

/** The pipeline owns the per-member fence and all uploaded-copy cleanup. */
export class OwnUploadRemovalUnavailable extends Error {
  constructor(
    readonly reason: "upstream" | "attestation" | "acknowledgement",
    readonly retryAfterSeconds: number | null = null,
  ) {
    super("Uploaded copy removal is unavailable");
  }
}

function retryAfterSeconds(value: string | null): number | null {
  if (!value) return null;
  const seconds = /^\d+$/.test(value) ? Number(value) :
    Math.ceil((Date.parse(value) - Date.now()) / 1_000);
  return Number.isSafeInteger(seconds) && seconds > 0 && seconds <= 300 ? seconds : null;
}

export function deliveryAccountId(organizationId: string, workspaceId: string): string {
  return `relayhistory:${createHash("sha256").update(JSON.stringify([organizationId, workspaceId])).digest("hex")}`;
}

/** Forward only the acting member's server-held Control token, never a service or read token. */
export async function removeOwnUploadedCopy(
  destination: string,
  input: { organizationId: string; workspaceId: string; token: string; source: string; sessionId: string },
): Promise<void> {
  const url = new URL("/v1/delivery/sessions/own-removal", destination);
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: `Bearer ${input.token}`,
        accept: "application/json",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        account_id: deliveryAccountId(input.organizationId, input.workspaceId),
        source: input.source,
        session_id: input.sessionId,
      }),
    });
  } catch {
    throw new OwnUploadRemovalUnavailable("upstream");
  }
  if (response.status !== 200) {
    const retryAfter = response.status === 503
      ? retryAfterSeconds(response.headers.get("retry-after")) : null;
    await response.body?.cancel().catch(() => {});
    throw new OwnUploadRemovalUnavailable("upstream", retryAfter);
  }
  if (response.headers.get(WORKSPACE_ATTESTATION_HEADER) !== input.workspaceId) {
    await response.body?.cancel().catch(() => {});
    throw new OwnUploadRemovalUnavailable("attestation");
  }
  if (!response.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    await response.body?.cancel().catch(() => {});
    throw new OwnUploadRemovalUnavailable("acknowledgement");
  }
  const body: unknown = await response.json().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      (body as Record<string, unknown>).updated !== true) {
    throw new OwnUploadRemovalUnavailable("acknowledgement");
  }
}
