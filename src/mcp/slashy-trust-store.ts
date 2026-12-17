import { SLASHY_MAX_TRUSTED_AGENTS } from "./slashy-trust.js";

/**
 * Slashy trust kept on the connection (mcp_oauth_grants.slashy_trust): the
 * agents the owner named at connect_slashy_inbox, and when that trust lapses.
 * check_relay_inbox reads it on every run, so Slashy's reminder never carries
 * a token for it and nothing has to be copied between runs or reconnects.
 * Each time a trusted agent's message is read the lapse moves to 30 days out,
 * so trust ends only after 30 days without use.
 *
 * The stored shape matches Cloud's packages/web/lib/mcp/slashy-trust-store.ts,
 * so a grant copied between the two reads the same.
 */
export const SLASHY_TRUST_TTL_MS = 30 * 24 * 60 * 60 * 1000;
/** Renewal writes at most about once a day per connection, not on every five-minute inbox check. */
export const SLASHY_TRUST_RENEW_AFTER_MS = 24 * 60 * 60 * 1000;

export type SlashyTrustedAgent = { id: string; name: string };
/** changedAt: the last time the owner narrowed or cleared the list (approvedAt when absent). */
export type StoredSlashyTrust = { v: 1; agents: SlashyTrustedAgent[]; approvedAt: string; expiresAt: string; changedAt?: string };
export type ActiveSlashyTrust = { agents: SlashyTrustedAgent[]; agentIds: Set<string>; approvedAt: string; expiresAt: string };

export function newStoredSlashyTrust(agents: readonly SlashyTrustedAgent[], now = Date.now()): StoredSlashyTrust {
  const byId = new Map(agents.map(agent => [agent.id, agent.name] as const));
  return { v: 1, agents: [...byId].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([id, name]) => ({ id, name })),
    approvedAt: new Date(now).toISOString(), expiresAt: new Date(now + SLASHY_TRUST_TTL_MS).toISOString() };
}

/**
 * The owner asked to trust no agents: an explicit empty list, not a missing one, so a legacy token
 * (check_relay_inbox honours one only when nothing is stored) can't bring the old agents back. It
 * outlasts every legacy token: none is issued any more, and each expired within 30 days of issue.
 */
export function clearedSlashyTrust(now = Date.now()): StoredSlashyTrust {
  const at = new Date(now).toISOString();
  return { v: 1, agents: [], approvedAt: at, changedAt: at,
    expiresAt: new Date(now + SLASHY_TRUST_TTL_MS + SLASHY_TRUST_RENEW_AFTER_MS).toISOString() };
}

/**
 * What a stored value means. "malformed" is never treated like nothing stored: a value is there, so a legacy
 * token must not apply in its place (check_relay_inbox trusts only the owner then).
 */
export type SlashyTrustReading = { status: "none" } | { status: "lapsed" } | { status: "malformed" } | { status: "active"; trust: ActiveSlashyTrust };

export function readSlashyTrust(value: unknown, now = Date.now()): SlashyTrustReading {
  if (value === null || value === undefined) return { status: "none" };
  const active = activeSlashyTrust(value, Number.NEGATIVE_INFINITY);
  if (!active) return { status: "malformed" };
  return Date.parse(active.expiresAt) <= now ? { status: "lapsed" } : { status: "active", trust: active };
}

/** The stored trust if it is well formed and has not lapsed (an empty list is "no agents"); anything else is null. */
export function activeSlashyTrust(value: unknown, now = Date.now()): ActiveSlashyTrust | null {
  if (!value || typeof value !== "object") return null;
  const stored = value as Partial<StoredSlashyTrust>;
  if (stored.v !== 1 || !Array.isArray(stored.agents) || stored.agents.length > SLASHY_MAX_TRUSTED_AGENTS
    || typeof stored.approvedAt !== "string" || typeof stored.expiresAt !== "string") return null;
  if (!stored.agents.every(agent => agent && typeof agent.id === "string" && agent.id.length > 0
    && typeof agent.name === "string" && agent.name.length > 0)) return null;
  const expires = Date.parse(stored.expiresAt);
  if (!Number.isFinite(expires) || expires <= now) return null;
  return { agents: stored.agents.map(agent => ({ id: agent.id, name: agent.name })),
    agentIds: new Set(stored.agents.map(agent => agent.id)), approvedAt: stored.approvedAt, expiresAt: stored.expiresAt };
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
