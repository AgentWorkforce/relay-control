export const MUSE_EVENT_RESPONSE_FORMAT = "muse-v1";

/**
 * Model-facing Muse event data. Apply only at the two MCP tool boundaries:
 * stored events and the inbox app still need their optional Watch link.
 */
export function museEventView(event: { data: Record<string, unknown>; [key: string]: unknown }) {
  const { observerUrl: _url, observerExpiresAt: _expiresAt, ...data } = event.data;
  const { contains_secret: _containsSecret, nextSteps: _steps, reply, ...view } = event;
  // eventView's contains_secret describes only its generated observer URL.
  // That capability is now absent; this is not a claim that peer text is safe.
  const route = reply && typeof reply === "object" && !Array.isArray(reply)
    ? reply as { tool?: unknown; arguments?: unknown } : null;
  return { ...view, data,
    ...(route ? { reply: { tool: route.tool, arguments: route.arguments } } : {}) };
}
