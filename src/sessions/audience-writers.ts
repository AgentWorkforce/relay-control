import { isRecord } from "./history.js";

/**
 * relaygate's service writers for session access (relaygate docs/contract.md), on its internal
 * sessions listener (`SESSION_READ_API_URL`):
 * - the deny-only recovery writer, `svc:session-recovery`, Bearer RELAYGATE_SESSION_RECOVERY_SECRET;
 * - the defaults writer, `svc:session-defaults`, Bearer RELAYGATE_SESSION_DEFAULTS_SECRET.
 * Neither can grant beyond its design, and neither carries a person's credential.
 */

export type ServiceReply =
  | { kind: "response"; status: number; body: unknown }
  /** Sent, or maybe sent, with no answer; or a configuration fault (route not proxied, wrong bearer). */
  | { kind: "lost"; why: string }
  | { kind: "not_configured" };

export type NarrowBody = {
  workspaceId: string;
  expectedVersion: number;
  reason: string;
  mode?: string;
  acl?: Array<{ gid: number; perm: string }>;
  users?: Array<{ userId: string; perm: string }>;
  fence?: true;
};
export type DefaultBody = {
  workspaceId: string;
  userId: string;
  expectedVersion: 0;
  expectedDirectoryVersion: number;
  reason: string;
} & ({ directoryGid: number } | { directoryGids: number[] });
export type HistoryRow = { seq: number; actorName: string | null; version: number; reason: string | null; after: unknown };

export interface ServiceWriters {
  read(which: "recovery" | "defaults", sessionId: string, workspaceId: string): Promise<ServiceReply>;
  /** Every history row after `after`, oldest first; null when it could not be read. */
  history(which: "recovery" | "defaults", sessionId: string, workspaceId: string): Promise<HistoryRow[] | null>;
  narrow(sessionId: string, body: NarrowBody): Promise<ServiceReply>;
  tombstone(sessionId: string, body: { workspaceId: string; expectedVersion: number; reason: string }): Promise<ServiceReply>;
  writeDefault(sessionId: string, body: DefaultBody): Promise<ServiceReply>;
}

/** The refusal's code and detail (`{ok:false, error:{code}, detail?}`). */
export function refusalOf(body: unknown): { code: string | null; detail: string | null; currentVersion: number | null; scope: string | null } {
  const record = isRecord(body) ? body : {};
  const error = isRecord(record.error) ? record.error : {};
  return {
    code: typeof error.code === "string" ? error.code : null,
    detail: typeof record.detail === "string" ? record.detail : null,
    currentVersion: Number.isSafeInteger(record.currentVersion) ? (record.currentVersion as number) : null,
    scope: typeof record.scope === "string" ? record.scope : null,
  };
}

const TIMEOUT_MS = 10_000;

export function relaygateServiceWriters(
  baseUrl: string,
  secrets: { recovery: string; defaults?: string | null },
  fetcher: typeof fetch = fetch,
): ServiceWriters {
  const call = async (which: "recovery" | "defaults", method: "GET" | "POST", path: string, body?: unknown): Promise<ServiceReply> => {
    const secret = which === "recovery" ? secrets.recovery : secrets.defaults;
    if (!secret) return { kind: "not_configured" };
    let response: Response;
    try {
      response = await fetcher(new URL(path, baseUrl), {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: {
          authorization: `Bearer ${secret}`,
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch {
      return { kind: "lost", why: "network" };
    }
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
    const { code } = refusalOf(parsed);
    // Configuration faults are never read as a refusal: the obligation stays open.
    if (code === "relaygate_route_not_proxied" || code === "relaygate_unauthenticated" || response.status >= 500) {
      return { kind: "lost", why: code ?? `status_${response.status}` };
    }
    return { kind: "response", status: response.status, body: parsed };
  };
  const id = (sessionId: string) => encodeURIComponent(sessionId);
  const base = (which: "recovery" | "defaults") => (which === "recovery" ? "/internal/v1/session-access" : "/internal/v1/session-defaults");
  return {
    read: (which, sessionId, workspaceId) =>
      call(which, "GET", `${base(which)}/${id(sessionId)}?workspace=${encodeURIComponent(workspaceId)}`),
    history: async (which, sessionId, workspaceId) => {
      const rows: HistoryRow[] = [];
      let after = 0;
      for (let page = 0; page < 100; page++) {
        const reply = await call(which, "GET",
          `${base(which)}/${id(sessionId)}/history?workspace=${encodeURIComponent(workspaceId)}&after=${after}&limit=1000`);
        if (reply.kind !== "response" || reply.status !== 200 || !isRecord(reply.body) || !Array.isArray(reply.body.rows)) return null;
        const batch = reply.body.rows.flatMap((row): HistoryRow[] =>
          isRecord(row) && Number.isSafeInteger(row.seq) && Number.isSafeInteger(row.version)
            ? [{
              seq: row.seq as number,
              actorName: typeof row.actor_name === "string" ? row.actor_name : null,
              version: row.version as number,
              reason: typeof row.reason === "string" ? row.reason : null,
              after: row.after,
            }]
            : []);
        rows.push(...batch);
        if (reply.body.rows.length < 1000) return rows;
        after = batch.at(-1)?.seq ?? after;
      }
      return null;
    },
    narrow: (sessionId, body) => call("recovery", "POST", `/internal/v1/session-access/${id(sessionId)}/narrow`, body),
    tombstone: (sessionId, body) => call("recovery", "POST", `/internal/v1/session-access/${id(sessionId)}/tombstone`, body),
    writeDefault: (sessionId, body) => call("defaults", "POST", `/internal/v1/session-defaults/${id(sessionId)}`, body),
  };
}
