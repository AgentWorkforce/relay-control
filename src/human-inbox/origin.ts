/** Server-derived session attribution. Never populated from owner-request arguments or MCP transport IDs. */
export type OwnerRequestOrigin = {
  sessionId: string;
  sessionKind: string;
  runId?: string;
  threadId?: string;
};

export function ownerRequestOriginView(row: {
  origin_session_id?: unknown; origin_session_kind?: unknown; origin_run_id?: unknown; origin_thread_id?: unknown;
}) {
  const text = (value: unknown) => typeof value === "string" ? value : null;
  return {
    origin_session_id: text(row.origin_session_id),
    origin_session_kind: text(row.origin_session_kind),
    origin_run_id: text(row.origin_run_id),
    origin_thread_id: text(row.origin_thread_id),
  };
}
