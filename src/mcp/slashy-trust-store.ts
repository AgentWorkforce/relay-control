import { randomUUID } from "node:crypto";
import { SLASHY_MAX_TRUSTED_AGENTS } from "./slashy-trust.js";

/**
 * Slashy trust kept on the connection (mcp_oauth_grants.slashy_trust): the
 * agents the owner named at connect_slashy_inbox, and when that trust lapses.
 * check_relay_inbox reads it on every run, so Slashy's reminder never carries
 * a token for it and nothing has to be copied between runs or reconnects.
 * Each time a trusted agent's message is read the lapse moves to 30 days out,
 * so trust ends 30 to 31 days after its last use (the extra day is the renewal write window).
 *
 * The stored shape matches Cloud's packages/web/lib/mcp/slashy-trust-store.ts,
 * so a grant copied between the two reads the same.
 */
export const SLASHY_TRUST_TTL_MS = 30 * 24 * 60 * 60 * 1000;
/** Renewal writes at most about once a day per connection, not on every five-minute inbox check. */
export const SLASHY_TRUST_RENEW_AFTER_MS = 24 * 60 * 60 * 1000;

export type SlashyTrustedAgent = { id: string; name: string };
/**
 * changedAt: the last time the owner narrowed or cleared the list (approvedAt when absent). rev: a fresh random value on
 * every decision (approval, narrowing, clear; never on a renewal), so a write can require that trust did not change
 * since it was read. Cloud's reader ignores it.
 */
export type StoredSlashyTrust = { v: 1; agents: SlashyTrustedAgent[]; approvedAt: string; expiresAt: string; changedAt?: string; rev?: string };
/** snapshot: the stored value exactly as read (JSON), so a write can require it is unchanged apart from a renewal. */
export type ActiveSlashyTrust = { agents: SlashyTrustedAgent[]; agentIds: Set<string>; approvedAt: string; expiresAt: string; rev?: string;
  snapshot?: string };

export function newStoredSlashyTrust(agents: readonly SlashyTrustedAgent[], now = Date.now()): StoredSlashyTrust {
  const byId = new Map(agents.map(agent => [agent.id, agent.name] as const));
  return { v: 1, agents: [...byId].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([id, name]) => ({ id, name })),
    approvedAt: new Date(now).toISOString(), expiresAt: new Date(now + SLASHY_TRUST_TTL_MS).toISOString(), rev: randomUUID() };
}

/**
 * The owner asked to trust no agents: an explicit empty list, not a missing one, so a legacy token
 * (check_relay_inbox honours one only when nothing is stored) can't bring the old agents back. It
 * outlasts every legacy token: none is issued any more, and each expired within 30 days of issue.
 */
export function clearedSlashyTrust(now = Date.now()): StoredSlashyTrust {
  const at = new Date(now).toISOString();
  return { v: 1, agents: [], approvedAt: at, changedAt: at,
    expiresAt: new Date(now + SLASHY_TRUST_TTL_MS + SLASHY_TRUST_RENEW_AFTER_MS).toISOString(), rev: randomUUID() };
}

/**
 * What a stored value means. "malformed" is never treated like nothing stored: a value is there, so a legacy
 * token must not apply in its place (check_relay_inbox trusts only the owner then).
 */
export type SlashyTrustReading = { status: "none" } | { status: "lapsed"; trust: ActiveSlashyTrust } | { status: "malformed" }
  | { status: "active"; trust: ActiveSlashyTrust };

/**
 * "lapsed" is still a decision the owner made: callers treat it as "no agents", never as "nothing stored",
 * so a lapse never revives a legacy token or an old reminder's list.
 */
export function readSlashyTrust(value: unknown, now = Date.now()): SlashyTrustReading {
  if (value === null || value === undefined) return { status: "none" };
  const active = activeSlashyTrust(value, Number.NEGATIVE_INFINITY);
  if (!active) return { status: "malformed" };
  active.snapshot = JSON.stringify(value);
  return Date.parse(active.expiresAt) <= now ? { status: "lapsed", trust: active } : { status: "active", trust: active };
}

const isTimestamp = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));

/** The stored trust if it is well formed and has not lapsed (an empty list is "no agents"); anything else is null. */
export function activeSlashyTrust(value: unknown, now = Date.now()): ActiveSlashyTrust | null {
  if (!value || typeof value !== "object") return null;
  const stored = value as Partial<StoredSlashyTrust>;
  if (stored.v !== 1 || !Array.isArray(stored.agents) || stored.agents.length > SLASHY_MAX_TRUSTED_AGENTS
    || !isTimestamp(stored.approvedAt) || !isTimestamp(stored.expiresAt)
    || (stored.changedAt !== undefined && !isTimestamp(stored.changedAt))
    || (stored.rev !== undefined && (typeof stored.rev !== "string" || !stored.rev))) return null;
  if (!stored.agents.every(agent => agent && typeof agent.id === "string" && agent.id.length > 0
    && typeof agent.name === "string" && agent.name.length > 0)) return null;
  if (Date.parse(stored.expiresAt) <= now) return null;
  return { agents: stored.agents.map(agent => ({ id: agent.id, name: agent.name })),
    agentIds: new Set(stored.agents.map(agent => agent.id)), approvedAt: stored.approvedAt, expiresAt: stored.expiresAt,
    ...(stored.rev ? { rev: stored.rev } : {}) };
}

/**
 * The new lapse time when a use should renew this trust, or null when it was renewed within the last day.
 * A renewal sets 30 days plus the one-day write window, so a use that skips its write still has more than
 * 30 days ahead of it: trust always lasts at least 30 days after the last use.
 */
export function slashyTrustRenewal(trust: ActiveSlashyTrust, now = Date.now()): string | null {
  const renewed = new Date(now + SLASHY_TRUST_TTL_MS + SLASHY_TRUST_RENEW_AFTER_MS);
  return renewed.getTime() - Date.parse(trust.expiresAt) >= SLASHY_TRUST_RENEW_AFTER_MS ? renewed.toISOString() : null;
}

/**
 * Agents the user asked Slashy to trust that wait for the owner's own answer (an Agent Relay owner question,
 * which only a signed-in person can answer, never an agent or this connection): mcp_oauth_grants.slashy_trust_pending.
 */
export type PendingSlashyTrust = { v: 1; questionId: string; requesterAgentId: string; agents: SlashyTrustedAgent[];
  requestedAt: string; expiresAt: string | null };

export function readPendingSlashyTrust(value: unknown): PendingSlashyTrust | null {
  if (!value || typeof value !== "object") return null;
  const pending = value as Partial<PendingSlashyTrust>;
  if (pending.v !== 1 || typeof pending.questionId !== "string" || !pending.questionId
    || typeof pending.requesterAgentId !== "string" || !pending.requesterAgentId || !isTimestamp(pending.requestedAt)
    || (pending.expiresAt !== null && !isTimestamp(pending.expiresAt))
    || !Array.isArray(pending.agents) || !pending.agents.length || pending.agents.length > SLASHY_MAX_TRUSTED_AGENTS
    || !pending.agents.every(agent => agent && typeof agent.id === "string" && agent.id.length > 0
      && typeof agent.name === "string" && agent.name.length > 0)) return null;
  return { v: 1, questionId: pending.questionId, requesterAgentId: pending.requesterAgentId,
    agents: pending.agents.map(agent => ({ id: agent.id, name: agent.name })), requestedAt: pending.requestedAt!,
    expiresAt: pending.expiresAt ?? null };
}

/** The owner's answer approves only when it is exactly APPROVE (any case, surrounding space ignored); anything else declines. */
export function isSlashyTrustApproval(answer: string | null): boolean {
  return typeof answer === "string" && answer.trim().toUpperCase() === "APPROVE";
}

/** The owner question for a trust request: the exact agents, by name and Relaycast id, and what approving does. */
export function slashyTrustQuestion(slashyAgent: string, agents: readonly SlashyTrustedAgent[], removes: readonly string[]): string {
  return [
    `Slashy (${slashyAgent}) asks to let ${agents.length === 1 ? "this agent" : "these agents"} read, search and act on your mail, calendar and accounts through it:`,
    agents.map(agent => `@${agent.name} (id ${agent.id})`).join(", ") + ".",
    removes.length ? `This replaces the agents trusted now: it stops trusting ${removes.map(name => `@${name}`).join(", ")}.` : "",
    "Trust renews while they use it and ends 30 to 31 days after they last use it.",
    "Answer APPROVE only if you asked Slashy for this yourself. Any other answer declines, and nothing changes.",
  ].filter(Boolean).join(" ");
}
