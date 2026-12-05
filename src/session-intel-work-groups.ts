import type { SelfhostConfig } from "./config.js";
import { ReadCursorExpiredError, UpstreamError } from "./relayhistory.js";
import { isRecord, readWorkspaceHistory, type HistoryIdentity } from "./sessions/history.js";

/**
 * GET /api/v1/workspaces/:workspaceId/session-intel/work-groups, the self-host
 * counterpart of Cloud's route of the same contract. Agent Relay Desktop lists
 * Topics from it. Control reads the sessions pipeline's Reader server-side as
 * the signed-in person: a person-bound `rth:read` token minted for this
 * {user, organization, workspace} (src/sessions/history.ts). The caller's own
 * bearer is never sent to the Reader, and Desktop never holds a Reader token.
 *
 * Response contract (identical to Cloud's):
 * - 200: the Reader's page as it sent it, contract `session-intel-work-groups/1`;
 * - errors: `{ "error": { "code", "message", "reason"? } }`, where code is
 *   one of unsupported_by_backend (501), forbidden (403), unauthenticated
 *   (401), stale_cursor (409), rate_limited (429) or upstream_unavailable (502).
 */
export const WORK_GROUPS_CONTRACT = "session-intel-work-groups/1";
export const WORK_GROUPS_READER_PATH = "/v1/session-intel/work-groups";
/** 501 reason when session access or the Reader is not configured here, or the Reader has no such route. */
export const WORK_GROUPS_NOT_CONFIGURED = "work_groups_not_configured";

export type WorkGroupsErrorCode =
  | "unsupported_by_backend" | "forbidden" | "unauthenticated" | "stale_cursor" | "rate_limited" | "upstream_unavailable";

export type WorkGroupsError = { code: WorkGroupsErrorCode; message: string; reason?: string };

export type WorkGroupsOutcome =
  | { status: 200; body: Record<string, unknown> }
  | { status: 401 | 403 | 409 | 429 | 501 | 502; error: WorkGroupsError };

/** Opaque, but bounded: printable ASCII only, so it cannot smuggle anything into the Reader's query. */
const CURSOR = /^[\x21-\x7e]{1,2048}$/;
/** Reasons are passed through only as plain snake_case tokens, never as free upstream text. */
const REASON = /^[a-z][a-z0-9_]{0,63}$/;

const MESSAGES: Record<WorkGroupsErrorCode, string> = {
  unsupported_by_backend: "Work groups are not available from this backend",
  forbidden: "Not authorized to read work groups in this workspace",
  unauthenticated: "Sign in again to read work groups",
  stale_cursor: "This work groups cursor can no longer be used. Restart from the first page.",
  rate_limited: "Too many work groups requests",
  upstream_unavailable: "The sessions pipeline could not be read",
};

export function workGroupsError(
  status: Exclude<WorkGroupsOutcome["status"], 200>,
  code: WorkGroupsErrorCode,
  reason?: string,
): Extract<WorkGroupsOutcome, { error: WorkGroupsError }> {
  return { status, error: { code, message: MESSAGES[code], ...(reason && REASON.test(reason) ? { reason } : {}) } };
}

/**
 * The page cursor from the caller's query: undefined for the first page, the
 * cursor, or null when it is malformed or repeated (answered as stale_cursor:
 * Desktop restarts from the first page either way). Every other parameter,
 * a `workspace` one included, is ignored: tenancy comes from the resolved
 * workspace only.
 */
export function workGroupsCursor(query: URLSearchParams): string | undefined | null {
  const values = query.getAll("cursor");
  if (values.length === 0) return undefined;
  if (values.length > 1 || !CURSOR.test(values[0]!)) return null;
  return values[0]!;
}

/**
 * Reads one page as the person in `identity`. readWorkspaceHistory sets
 * `workspace=<identity.workspaceId>` itself, retries a 401 once with a fresh
 * read token, and refuses any reply whose X-Relayhistory-Workspace-Id is not
 * that workspace. There is no fallback to any broader read.
 */
export async function readWorkGroups(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  cursor: string | undefined,
): Promise<WorkGroupsOutcome> {
  if (!config.sessionReadApi?.url || !config.relayhistoryUrl) {
    return workGroupsError(501, "unsupported_by_backend", WORK_GROUPS_NOT_CONFIGURED);
  }
  const params = new URLSearchParams();
  if (cursor !== undefined) params.set("cursor", cursor);
  let read;
  try {
    read = await readWorkspaceHistory(config, identity, WORK_GROUPS_READER_PATH, params, { allowNotFound: true });
  } catch (error) {
    if (error instanceof ReadCursorExpiredError) return workGroupsError(409, "stale_cursor");
    if (error instanceof UpstreamError && error.stage === "read") {
      if (error.status === 401) return workGroupsError(401, "unauthenticated");
      if (error.status === 403) return workGroupsError(403, "forbidden");
      if (error.status === 409) return workGroupsError(409, "stale_cursor");
    }
    // Credential handoff failures, transport errors, a missing or mismatched
    // workspace attestation, invalid JSON and every other status.
    return workGroupsError(502, "upstream_unavailable");
  }
  if (read.status === "not_found") return workGroupsError(501, "unsupported_by_backend", WORK_GROUPS_NOT_CONFIGURED);
  if (read.status === "unsupported") {
    // A 501 without a reason of its own reads back as the code itself; drop it.
    return workGroupsError(501, "unsupported_by_backend", read.reason === "unsupported_by_backend" ? undefined : read.reason);
  }
  if (read.status !== "ok") return workGroupsError(502, "upstream_unavailable");
  // The page goes to Desktop as the Reader sent it; these checks only refuse
  // a page that is not this contract or names another workspace.
  const body = read.body;
  if (
    !isRecord(body) || body.contract !== WORK_GROUPS_CONTRACT || body.workspace !== identity.workspaceId ||
    !Array.isArray(body.groups) || Object.hasOwn(body, "incomplete")
  ) {
    return workGroupsError(502, "upstream_unavailable");
  }
  return { status: 200, body };
}
