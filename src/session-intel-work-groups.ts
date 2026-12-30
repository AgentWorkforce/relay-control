import { configForOrganization } from "./sessions/gated-organizations.js";
import { z } from "zod";
import type { SelfhostConfig } from "./config.js";
import { ReadCursorExpiredError, UpstreamError } from "./relayhistory.js";
import { HISTORY_UNAVAILABLE, HISTORY_UNAVAILABLE_MESSAGE, SessionReadError } from "./session-read.js";
import { sessionAccessConfigured } from "./sessions/access.js";
import { isRecord, readWorkspaceHistory, type HistoryIdentity } from "./sessions/history.js";

/**
 * GET /api/v1/workspaces/:workspaceId/session-intel/work-groups, the self-host
 * counterpart of Cloud's route of the same contract. Agent Relay Desktop lists
 * Topics from it. Control reads the sessions pipeline's Reader server-side as
 * the signed-in person: a person-bound `rth:read` token minted for this
 * {user, organization, workspace} (src/sessions/history.ts). The caller's own
 * bearer is never sent to the Reader, and Desktop never holds a Reader token.
 *
 * Response contract (Cloud's, AgentWorkforce/cloud#6920; every reply is
 * Cache-Control: private, no-store):
 * - 200: the Reader's page as it sent it, the requested contract (v1 by default);
 * - errors: `{ "error": { "code", "message", "reason"? } }`, where code is
 *   one of unsupported_by_backend (501), forbidden (403), unauthenticated
 *   (401: the caller's own sign-in only), stale_cursor (409) or
 *   upstream_failed (502). Only 501 carries a reason. Self-host adds
 *   rate_limited (429), the per-user rate limit every session read has here,
 *   and history_unavailable (503), an organization refused its history
 *   (docs/gated-organizations.md): no Reader was asked.
 */
type WorkGroupsVersion = 1 | 2;

export const WORK_GROUPS_CONTRACT = "session-intel-work-groups/1";
export const WORK_GROUPS_READER_PATH = "/v1/session-intel/work-groups";
/** 501 reason when session access or the Reader is not configured here, or the Reader has no such route. */
export const WORK_GROUPS_NOT_CONFIGURED = "work_groups_not_configured";

export type WorkGroupsErrorCode =
  | "unsupported_by_backend" | "forbidden" | "unauthenticated" | "stale_cursor" | "rate_limited" | "upstream_failed"
  | "history_unavailable";

export type WorkGroupsError = { code: WorkGroupsErrorCode; message: string; reason?: string };

export type WorkGroupsOutcome =
  | { status: 200; body: Record<string, unknown> }
  | { status: 401 | 403 | 409 | 429 | 501 | 502 | 503; error: WorkGroupsError };

/** Opaque, but bounded: printable ASCII only, so it cannot smuggle anything into the Reader's query. */
const CURSOR = /^[\x21-\x7e]{1,2048}$/;
/** Reasons are passed through only as plain snake_case tokens, never as free upstream text. */
const REASON = /^[a-z][a-z0-9_]{0,63}$/;

// v1 cursors were opaque to this proxy. The Reader reserves wg2. for v2.
function cursorMatches(cursor: string, version: WorkGroupsVersion): boolean {
  if (!CURSOR.test(cursor)) return false;
  if (version === 2) return cursor.startsWith("wg2.") && cursor.length > 4;
  return !cursor.startsWith("wg2.");
}

const MESSAGES: Record<WorkGroupsErrorCode, string> = {
  unsupported_by_backend: "Work groups are not available from this backend",
  forbidden: "Not authorized to read work groups in this workspace",
  unauthenticated: "Sign in again to read work groups",
  stale_cursor: "This work groups cursor can no longer be used. Restart from the first page.",
  rate_limited: "Too many work groups requests",
  upstream_failed: "The sessions pipeline could not be read",
  history_unavailable: HISTORY_UNAVAILABLE_MESSAGE,
};

export function workGroupsError(
  status: Exclude<WorkGroupsOutcome["status"], 200 | 501>,
  code: Exclude<WorkGroupsErrorCode, "unsupported_by_backend">,
): Extract<WorkGroupsOutcome, { error: WorkGroupsError }> {
  return { status, error: { code, message: MESSAGES[code] } };
}

/** 501 with the Reader's reason when it is a plain snake_case token, else work_groups_not_configured. */
export function workGroupsUnsupported(reason?: string): Extract<WorkGroupsOutcome, { error: WorkGroupsError }> {
  const usable = reason !== undefined && reason !== "unsupported_by_backend" && REASON.test(reason);
  return {
    status: 501,
    error: { code: "unsupported_by_backend", message: MESSAGES.unsupported_by_backend, reason: usable ? reason : WORK_GROUPS_NOT_CONFIGURED },
  };
}

// The Reader owns group definitions and visibility. Validate its v2 transport
// envelope without projecting, recomputing or caching any member data.
const timestamp = z.iso.datetime({ offset: true });
const v2Page = z.strictObject({
  contract: z.literal("session-intel-work-groups/2"),
  workspace: z.string().min(1),
  snapshotId: z.string().min(1),
  asOf: timestamp,
  sourceCoverage: z.array(z.strictObject({
    source: z.string().min(1),
    status: z.enum(["complete", "partial", "stale", "missing"]),
    through: timestamp.nullable(),
  })),
  labels: z.strictObject({ state: z.enum(["on", "off"]) }),
  groups: z.array(z.custom<Record<string, unknown>>(isRecord)),
  nextCursor: z.string().refine(cursor => cursorMatches(cursor, 2)).nullable(),
});

/** The page fields Desktop relies on, beyond contract and workspace. The groups themselves are the Reader's. */
function pageShaped(body: Record<string, unknown>, version: WorkGroupsVersion): boolean {
  if (version === 2) return v2Page.safeParse(body).success;
  return body.contract === WORK_GROUPS_CONTRACT && typeof body.snapshotId === "string" && body.snapshotId.length > 0 &&
    typeof body.asOf === "string" && !Number.isNaN(Date.parse(body.asOf)) &&
    Array.isArray(body.sourceCoverage) && Array.isArray(body.groups) &&
    (body.nextCursor === null || (typeof body.nextCursor === "string" && cursorMatches(body.nextCursor, version)));
}

/**
 * The page cursor from the caller's query: undefined for the first page, the
 * cursor, or null when it is malformed or repeated (answered as stale_cursor:
 * Desktop restarts from the first page either way). Tenancy comes from
 * the resolved workspace only.
 */
export function workGroupsCursor(query: URLSearchParams, version: WorkGroupsVersion): string | undefined | null {
  const values = query.getAll("cursor");
  if (values.length === 0) return undefined;
  if (values.length > 1 || !cursorMatches(values[0]!, version)) return null;
  return values[0]!;
}

/**
 * Reads one page as the person in `identity`. readWorkspaceHistory sets
 * `workspace=<identity.workspaceId>` itself, retries a 401 once with a fresh
 * read token, and refuses any reply whose X-Relayhistory-Workspace-Id is not
 * that workspace. There is no fallback to any broader read.
 *
 * Direct Readers can opt in to this read only. It still uses the existing
 * person-bound token and membership checks. Session access stays separate.
 */
export const WORK_GROUPS_TEAM_SCOPED = "team_scoped_sessions";

export async function readWorkGroups(
  config: SelfhostConfig,
  identity: HistoryIdentity,
  cursor: string | undefined,
  version: WorkGroupsVersion,
  options: { teamScoped?: () => Promise<boolean> } = {},
): Promise<WorkGroupsOutcome> {
  config = configForOrganization(config, identity.organizationId);
  const direct = config.directReaderWorkGroups && !config.relaygatePublicUrl &&
    config.sessionReadMcpReads && config.sessionReadApi?.mintReaderKind === false;
  if ((!direct && !sessionAccessConfigured(config)) || !config.sessionReadApi?.url || !config.relayhistoryUrl) {
    return workGroupsUnsupported();
  }
  // A direct Reader never applies per-session access, so a team-scoped
  // workspace (docs/team-scoped-sessions.md) reads work groups only through
  // relaygate. An error deciding counts as scoped.
  const directBlocked = async () => {
    if (!direct) return false;
    try {
      return (await options.teamScoped?.()) !== false;
    } catch {
      return true;
    }
  };
  if (await directBlocked()) return workGroupsUnsupported(WORK_GROUPS_TEAM_SCOPED);
  const params = new URLSearchParams();
  if (version === 2) params.set("contract", "2");
  if (cursor !== undefined) params.set("cursor", cursor);
  let read;
  try {
    read = await readWorkspaceHistory(config, identity, WORK_GROUPS_READER_PATH, params, {
      allowNotFound: true, requireNestedContractReason: version === 2,
    });
  } catch (error) {
    if (error instanceof ReadCursorExpiredError) return workGroupsError(409, "stale_cursor");
    if (error instanceof SessionReadError && error.code === HISTORY_UNAVAILABLE) return workGroupsError(503, "history_unavailable");
    if (error instanceof UpstreamError && error.stage === "read") {
      // A 401 here refuses Control's read token (after one fresh retry), not
      // the caller's sign-in, so it is an upstream failure, as in Cloud.
      if (error.status === 403) return workGroupsError(403, "forbidden");
      if (error.status === 409) return workGroupsError(409, "stale_cursor");
    }
    // Credential handoff failures, transport errors, a missing or mismatched
    // workspace attestation, invalid JSON and every other status.
    return workGroupsError(502, "upstream_failed");
  }
  if (read.status === "not_found") return version === 2 ? workGroupsError(502, "upstream_failed") : workGroupsUnsupported();
  if (read.status === "unsupported") {
    if (read.reason === "param_contract") {
      if (version === 1) return workGroupsUnsupported();
      if (cursor !== undefined) return workGroupsError(409, "stale_cursor");
    }
    return workGroupsUnsupported(read.reason);
  }
  if (read.status !== "ok") return workGroupsError(502, "upstream_failed");
  // The page goes to Desktop as the Reader sent it; these checks only refuse
  // a page that is not this contract, names another workspace or lacks a
  // page field. Contract v1 has no `incomplete` member (partial coverage is
  // sourceCoverage), so a page carrying one is not this contract either.
  const body = read.body;
  if (
    !isRecord(body) || body.workspace !== identity.workspaceId ||
    !pageShaped(body, version) || Object.hasOwn(body, "incomplete")
  ) {
    return workGroupsError(502, "upstream_failed");
  }
  // A workspace can enable team filtering during a read. A direct Reader
  // cannot enforce that policy, even when the caller is still a member.
  if (await directBlocked()) return workGroupsUnsupported(WORK_GROUPS_TEAM_SCOPED);
  return { status: 200, body };
}
