import type { IncomingHttpHeaders } from "node:http";
import type { ConnectorKind } from "./oauth/connector-kind.js";

const object = (value: unknown): Record<string, unknown> | undefined =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;

/** Explicit opt-in; all other values, including "false" and "0", stay off. */
export const mcpDiagnosticKeysEnabled = () => process.env.RELAY_MCP_DIAGNOSTIC_KEYS_LOG === "1";

type MetaKey = { path: string; type: string; string_length?: number };

/** Incoming JSON only. Iterative traversal also handles deeply nested metadata. */
function metaKeys(meta: Record<string, unknown> | undefined): MetaKey[] {
  const keys: MetaKey[] = [];
  const pending = meta ? [{ path: "", value: meta }] : [];
  while (pending.length) {
    const parent = pending.pop()!;
    for (const key of Object.keys(parent.value).sort()) {
      const value = parent.value[key];
      const path = parent.path ? `${parent.path}.${key}` : key;
      const type = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
      keys.push({ path, type, ...(typeof value === "string" ? { string_length: value.length } : {}) });
      if (value !== null && typeof value === "object") {
        pending.push({ path, value: value as Record<string, unknown> });
      }
    }
  }
  return keys.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

/** Never pass headers, metadata values, RPC IDs or tool arguments to the sink. */
export function logMcpRequestContextKeys(headers: IncomingHttpHeaders, body: unknown, kind: ConnectorKind | null): void {
  if (!mcpDiagnosticKeysEnabled()) return;
  for (const message of Array.isArray(body) ? body : [body]) {
    const call = object(message);
    const params = object(call?.params);
    if (call?.method !== "tools/call" || typeof params?.name !== "string") continue;
    const meta = object(params._meta);
    console.info(JSON.stringify({
      event: "mcp_request_context_keys",
      header_names: [...new Set(Object.keys(headers).map(name => name.toLowerCase()))].sort(),
      meta_keys: metaKeys(meta),
      tool: params.name,
      oauth_connector_kind: kind,
      has_openai_session: meta !== undefined && Object.hasOwn(meta, "openai/session"),
      has_claudecode_tool_use_id: meta !== undefined && Object.hasOwn(meta, "claudecode/toolUseId"),
    }));
  }
}
