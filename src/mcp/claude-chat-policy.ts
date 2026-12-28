import { createHash } from "node:crypto";

/** Non-secret rollout configuration, read at request time. Unset is legacy. */
export function claudeChatIdentitiesEnabled(): boolean {
  return process.env.CLAUDE_CHAT_IDENTITIES_ENABLED === "true";
}

/** Delivery can be rolled back without changing a chat's selected identity. */
export function claudeChatDeliveryEnabled(): boolean {
  return claudeChatIdentitiesEnabled() && process.env.CLAUDE_CHAT_DELIVERY_ENABLED === "true";
}

/** Automatic actors have a separate bounded namespace from person-chosen names. */
export const MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES = 1_000;
export const isAutomaticClaudeChatName = (name: string): boolean => /^claude-chat-[0-9a-f]{16}$/.test(name);

export function automaticClaudeChatName(grant: string, sessionHash: string): string {
  return `claude-chat-${createHash("sha256").update(`claude-chat-name:v1:${grant}:${sessionHash}`).digest("hex").slice(0, 16)}`;
}

export function claudeChatIdentityBudget(name: string, names: readonly string[], namedLimit: number) {
  const automatic = isAutomaticClaudeChatName(name);
  return { automatic, limit: automatic ? MAX_AUTOMATIC_CLAUDE_CHAT_IDENTITIES : namedLimit,
    names: [...new Set(names.filter(value => isAutomaticClaudeChatName(value) === automatic))].sort() };
}
