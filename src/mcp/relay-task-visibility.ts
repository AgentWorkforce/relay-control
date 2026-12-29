/**
 * Caller-scoped session visibility for Relay task answers (approved by the
 * owner on 2026-12-20, as Cloud's relay-task-visibility.ts in cloud#7091). An
 * owner, orchestrator or spawn-reported orchestrator is hidden when its
 * session is not visible to the caller through the sessions Reader. This is
 * the same person-bound boundary as GET /session-intel/work-groups. Hidden
 * references are nulled and the task stays. Each answer makes one batched
 * Reader check. It fails closed: when the Reader cannot answer, every
 * session-bearing reference is treated as hidden.
 */
import { configForOrganization } from "../sessions/gated-organizations.js";
import { z } from "zod";
import type { SelfhostConfig } from "../config.js";
import { postWorkspaceHistory, warmReadToken, type HistoryIdentity } from "../sessions/history.js";

export type SessionRef = { source: string | null; sessionId: string };
/** `source:sessionId`; a harness source has no colon, so the first colon splits. */
export const sessionKey = (ref: { source: string; sessionId: string }) => `${ref.source}:${ref.sessionId}`;

/**
 * Answers which of `refs` the caller may see, as session keys, or null when
 * visibility cannot be established (every reference is then hidden).
 */
export type SessionVisibility = (refs: Array<{ source: string; sessionId: string }>) => Promise<Set<string> | null>;

export const SESSION_VISIBILITY_READER_PATH = "/v1/sessions/visibility";
export const SESSION_VISIBILITY_TIMEOUT_MS = 4_000;
/** The most distinct sessions one Reader request carries (the contract sent to the sessions pipeline). */
export const SESSION_VISIBILITY_BATCH = 3_000;
/**
 * The most distinct sessions one answer checks: the tree's 5,000-task scope
 * times the three session references a task can carry (owner, orchestrator,
 * spawn orchestrator). Larger is refused (fail closed), never cut.
 */
export const SESSION_VISIBILITY_MAX_REFS = 15_000;
const visibleAnswer = z.object({ visible: z.array(z.object({ source: z.string(), sessionId: z.string() }).passthrough()) }).passthrough();

/** Visibility cannot be established: every session-bearing reference is hidden. */
export const UNAVAILABLE_VISIBILITY: SessionVisibility = async (refs) => (refs.length === 0 ? new Set() : null);

/**
 * The Reader check, as the signed-in person: the person-bound read token for
 * exactly this workspace (never the caller's bearer), one POST with every
 * session in the answer. Any failure returns null: no Reader configured, no
 * identity (no `rth:read`), the token mint, a timeout, a non-200 or a
 * malformed answer.
 */
export function readerSessionVisibility(
  config: SelfhostConfig,
  identity: HistoryIdentity | null,
  log: (line: string, fields: Record<string, unknown>) => void = (line, fields) => console.warn(line, fields),
): SessionVisibility {
  if (identity) config = configForOrganization(config, identity.organizationId);
  return async (refs) => {
    if (refs.length === 0) return new Set();
    if (refs.length > SESSION_VISIBILITY_MAX_REFS) {
      log("[relay-tasks] session_visibility_unavailable", { reason: "too_many" });
      return null;
    }
    if (!identity || !config.sessionReadApi?.url || !config.relayhistoryUrl) {
      log("[relay-tasks] session_visibility_unavailable", { reason: identity ? "not_configured" : "no_read_scope" });
      return null;
    }
    try {
      // One person-bound read token (cached per caller), then the sessions in bounded batches sent
      // together. Any failed batch fails the whole answer closed.
      const ask = async (batch: typeof refs) => {
        const body = await postWorkspaceHistory(config, identity, SESSION_VISIBILITY_READER_PATH, { sessions: batch },
          { timeoutMs: SESSION_VISIBILITY_TIMEOUT_MS });
        const parsed = visibleAnswer.safeParse(body);
        if (!parsed.success) {
          log("[relay-tasks] session_visibility_unavailable", { reason: "contract" });
          return null;
        }
        // Only sessions that were asked about in this batch can be made visible.
        const asked = new Set(batch.map(sessionKey));
        return parsed.data.visible.map(sessionKey).filter((key) => asked.has(key));
      };
      await warmReadToken(config, identity);
      const batches: Array<typeof refs> = [];
      for (let index = 0; index < refs.length; index += SESSION_VISIBILITY_BATCH) batches.push(refs.slice(index, index + SESSION_VISIBILITY_BATCH));
      const answers = await Promise.all(batches.map(ask));
      if (answers.some((answer) => answer === null)) return null;
      return new Set(answers.flatMap((answer) => answer!));
    } catch (error) {
      log("[relay-tasks] session_visibility_unavailable", { reason: error instanceof Error ? error.name : "unknown" });
      return null;
    }
  };
}

type AgentRefLike = { session: SessionRef | null } | null | undefined;
type IdentityLike = { agentRef?: AgentRefLike } | null;
/** The task fields redaction touches; everything else passes through unchanged. */
export type RedactableTask = {
  owner: (IdentityLike & { kind: "agent" | "person" }) | null;
  owner_agent_id: string | null;
  owner_agent_name: string | null;
  orchestrator: IdentityLike;
  spawn_orchestrator: IdentityLike;
  session_id: string | null;
  session_source: string | null;
};

/** Every session the tasks' references name, de-duplicated; a reference without a source cannot be checked. */
export function pageSessions(tasks: RedactableTask[]) {
  const refs = new Map<string, { source: string; sessionId: string }>();
  const add = (ref: SessionRef | null | undefined) => {
    if (ref?.source) refs.set(sessionKey({ source: ref.source, sessionId: ref.sessionId }), { source: ref.source, sessionId: ref.sessionId });
  };
  for (const task of tasks) {
    add(task.owner?.agentRef?.session);
    add(task.orchestrator?.agentRef?.session);
    add(task.spawn_orchestrator?.agentRef?.session);
    if (task.session_id) add({ source: task.session_source, sessionId: task.session_id });
  }
  return [...refs.values()];
}

/**
 * Nulls every agent reference whose session the caller cannot see. `visible`
 * null (the Reader could not answer) hides every session-bearing reference. A
 * reference without a session names no session to protect and is kept; one
 * whose session has no source cannot be checked and is hidden. The task, its
 * ownership kind and its place in the tree never change.
 */
export function redactHiddenAgents<T extends RedactableTask>(task: T, visible: Set<string> | null): T {
  const hidden = (ref: SessionRef | null | undefined) =>
    !!ref && (!ref.source || !visible || !visible.has(sessionKey({ source: ref.source, sessionId: ref.sessionId })));
  const out = { ...task };
  if (out.owner?.kind === "agent" && hidden(out.owner.agentRef?.session)) {
    Object.assign(out, { owner: null, owner_agent_id: null, owner_agent_name: null });
  }
  if (hidden(out.orchestrator?.agentRef?.session)) out.orchestrator = null;
  if (hidden(out.spawn_orchestrator?.agentRef?.session)) out.spawn_orchestrator = null;
  if (out.session_id && hidden({ source: out.session_source, sessionId: out.session_id })) {
    Object.assign(out, { session_id: null, session_source: null });
  }
  return out;
}
