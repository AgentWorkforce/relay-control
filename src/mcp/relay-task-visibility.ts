/**
 * Relay task tree visibility (approved by the owner on 2026-12-20): an agent
 * reference is hidden from a caller when the caller cannot read its session
 * through the sessions Reader. This is the same caller-scoped boundary as
 * GET /session-intel/work-groups: the person-bound read token minted for
 * exactly this {user, organization, workspace}, never a broader read.
 *
 * It fails closed. With no Reader configured, no `rth:read`, a Reader outage,
 * or any error for one session, that session counts as hidden. Each tree page
 * makes one batched check: the page's distinct sessions are read concurrently,
 * and the bound keeps one page's work finite.
 */
import type { SelfhostConfig } from "../config.js";
import { SESSION_ID } from "../sessions/access.js";
import { isRecord, readWorkspaceHistory, type HistoryIdentity } from "../sessions/history.js";

/** The sessions (by session ID) the caller may read, out of those asked about. */
export type TaskSessionVisibility = (sessionIds: string[]) => Promise<Set<string>>;

export const TASK_VISIBILITY_CONCURRENCY = 4;
/** Distinct sessions one page checks; any beyond it stay hidden. */
export const TASK_VISIBILITY_MAX_SESSIONS = 200;

/** Nothing is visible: the fail-closed answer when the caller cannot read sessions at all. */
export const NO_SESSION_VISIBILITY: TaskSessionVisibility = async () => new Set();

export function readerSessionVisibility(config: SelfhostConfig, identity: HistoryIdentity | null): TaskSessionVisibility {
  if (!identity || !config.sessionReadApi?.url || !config.relayhistoryUrl) return NO_SESSION_VISIBILITY;
  return async (sessionIds) => {
    const visible = new Set<string>();
    const pending = [...new Set(sessionIds)].filter((id) => SESSION_ID.test(id)).slice(0, TASK_VISIBILITY_MAX_SESSIONS);
    let next = 0;
    const worker = async () => {
      while (next < pending.length) {
        const sessionId = pending[next++]!;
        try {
          // The workspace attestation and the person-bound read token are
          // readWorkspaceHistory's; only the Reader's own answer proves access.
          const read = await readWorkspaceHistory(config, identity,
            `/v1/sessions/${encodeURIComponent(sessionId)}/metadata`, new URLSearchParams());
          if (read.status === "ok" && isRecord(read.body) && read.body.sessionId === sessionId) visible.add(sessionId);
        } catch {
          // Fail closed: the session stays hidden.
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(TASK_VISIBILITY_CONCURRENCY, pending.length) }, worker));
    return visible;
  };
}
