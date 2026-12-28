// Vendored pure graph/replay contracts from Cloud; provenance in mcp-apps/cloud-source.json.
/** Side-effect-free contracts shared with the dashboard client bundle; no browser globals or credentials. */
/** Provider-scoped identity shared by the dashboard and the MCP history view. */
export function sessionGraphKey(source: string, sessionId: string): string {
  return JSON.stringify([source, sessionId]);
}

/** Recorded relationships; timestamps, titles and repository names imply none. */
export const SESSION_GRAPH_RELATIONSHIPS = [
  "delegated",
  "materialized_local",
  "continuation",
  "fork",
  "resume",
  "unknown",
] as const;

export type SessionGraphRelationship = typeof SESSION_GRAPH_RELATIONSHIPS[number];

/** Shared raw replay ID decoding; never infers correlation from timing or tool names. */
function stringValue(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

const CORRELATION_KEYS = [
  "toolUseId",
  "tool_use_id",
  "callId",
  "call_id",
  "toolCallId",
  "tool_call_id",
] as const;

const CORRELATION_CONTAINERS = [
  "toolCall", "tool_call", "functionCall", "function_call",
  "output", "result", "item", "params",
] as const;

export function replayToolCorrelationId(
  value: unknown,
  allowPlainId = false,
  depth = 0,
): string | null {
  if (depth > 4) return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const id = replayToolCorrelationId(item, true, depth + 1);
      if (id) return id;
    }
    return null;
  }
  if (!isRecord(value)) return null;
  for (const key of CORRELATION_KEYS) {
    const id = stringValue(value[key]);
    if (id) return id;
  }
  if (allowPlainId) {
    const id = stringValue(value.id);
    if (id) return id;
  }
  for (const key of CORRELATION_CONTAINERS) {
    const id = replayToolCorrelationId(value[key], false, depth + 1);
    if (id) return id;
  }
  return null;
}

/** Collect every supported metadata branch; unresolved call branches preserve ambiguity. */
function collectReplayToolIds(value: unknown, ids: Set<string | null>, allowPlainId = false, depth = 0): void {
  if (depth > 4) { ids.add(null); return; }
  if (Array.isArray(value)) {
    for (const item of value) {
      const nested = new Set<string | null>();
      collectReplayToolIds(item, nested, true, depth + 1);
      if (nested.size === 0) ids.add(null);
      for (const id of nested) ids.add(id);
    }
    return;
  }
  if (!isRecord(value)) return;
  const native = CORRELATION_KEYS.map(key => stringValue(value[key])).filter((id): id is string => id !== null);
  for (const id of native) ids.add(id);
  const plain = native.length === 0 && allowPlainId ? stringValue(value.id) : null;
  if (plain) ids.add(plain);
  const anchored = native.length > 0 || plain !== null;
  for (const key of CORRELATION_CONTAINERS.filter(key => key in value)) {
    const nested = new Set<string | null>();
    collectReplayToolIds(value[key], nested, false, depth + 1);
    // An identified call's ordinary arguments/result are not extra unknown calls.
    if (nested.size === 0 && !anchored) ids.add(null);
    for (const id of nested) ids.add(id);
  }
}

/** A projected event may contain several calls; only a unique recorded ID is usable. */
export function recordedReplayToolId(event: unknown): string | null {
  if (!isRecord(event)) return null;
  const native = new Set(CORRELATION_KEYS.map(key => stringValue(event[key])).filter((id): id is string => id !== null));
  if (native.size) return native.size === 1 ? [...native][0]! : null;
  const ids = new Set<string | null>();
  collectReplayToolIds(event.toolCalls, ids, true);
  return ids.size === 1 ? [...ids][0] ?? null : null;
}

