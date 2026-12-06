import { z } from "zod";
import { UpstreamError } from "../relayhistory.js";

/** Public coverage metadata carries a controlled reason only, never excluded scope IDs/counts. */
export const ReadIncompleteSchema = z.object({
  reason: z.enum(["session_partial", "session_partial_unbounded"]),
});
export const READ_INCOMPLETE_HEADER = "x-sessions-read-incomplete";

/** Validate before shaping: an unknown/malformed indicator must not become a complete page. */
export function normalizeReadIncomplete(
  body: Record<string, unknown>,
  header: string | null = null,
): Record<string, unknown> {
  const present = Object.hasOwn(body, "incomplete");
  const parsed = present ? ReadIncompleteSchema.safeParse(body.incomplete) : undefined;
  const headerReason = header === null ? undefined : ReadIncompleteSchema.safeParse({ reason: header });
  if ((parsed && !parsed.success) || (headerReason && !headerReason.success)) {
    throw new UpstreamError("read", undefined, "History returned invalid incomplete metadata");
  }
  const incomplete = parsed?.success ? parsed.data : headerReason?.success ? headerReason.data : undefined;
  if (parsed?.success && headerReason?.success && parsed.data.reason !== headerReason.data.reason) {
    throw new UpstreamError("read", undefined, "History returned conflicting incomplete metadata");
  }
  // Preserve the exact complete-page shape. Valid legacy metadata may contain
  // sessions/count fields; deliberately project only the allowlisted reason.
  return incomplete ? { ...body, incomplete } : body;
}
