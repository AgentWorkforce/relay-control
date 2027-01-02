/**
 * Relaycast's tombstone marker: a released agent is renamed
 * `<name>#released-<agentId>` (relaycast engine RELEASED_NAME_MARKER), and
 * registration rejects names that contain it.
 */
export const RELEASED_SENDER_MARKER = "#released-";

/**
 * The agent name a `from` filter means. Relay addresses are `<name>@<host>`
 * (`name@cloud-5`) and allowlists accept `@name`, but a relay.message sender
 * is always the bare name: strip both, or the filter is stored and never
 * matches. Only a trailing `@<host>` segment (letters, digits, dashes) is
 * stripped; agent names never contain "@".
 */
export function normalizeSenderFilter(value: string) {
  return value.trim().replace(/^@/, "").replace(/@[A-Za-z0-9][A-Za-z0-9-]*$/, "");
}

/** The key a `from` filter and a sender are compared by: the bare name, any letter case. */
export function senderFilterKey(value: string) {
  return normalizeSenderFilter(value).toLowerCase();
}
