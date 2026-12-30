import { randomUUID } from "node:crypto";
import { decryptSecret, encryptSecret, type EncryptionKeyring } from "../crypto.js";
import { attemptClearCookies, attemptSetCookies, readAttemptCookie } from "./attempt-cookie.js";
import type { SignupSource } from "./signup-source.js";

/**
 * SELFHOST_ORGANIZATION_SETUP_STEP (docs/identity.md, "Setting up a new
 * organization"). A sign-in that proved who the person is but found no
 * organization for them parks that proof here, in an encrypted HttpOnly
 * cookie, while they decide: ask to be invited, or name a new organization.
 * It is not a session: only POST /login/organization reads it, once.
 */
export const ORGANIZATION_SETUP_PATH = "/login/organization";
const COOKIE = "agent_relay_organization_setup";
const TTL_MS = 15 * 60 * 1_000;
const PURPOSE = "organization-setup";

export type OrganizationSetupProof =
  /** The identity provider or the mailbox vouched for the address. */
  | { kind: "identity"; method: "oidc" | "microsoft" | "email"; name: string | null; emailVerified: boolean; signupSource: SignupSource | null }
  /** A password was right. `credential` is the SHA-256 of the stored hash it matched, so a password changed since is refused. */
  | { kind: "password"; credential: string };

export type OrganizationSetupTicket = {
  p: typeof PURPOSE;
  /** Spent in the transaction that signs the person in. */
  id: string;
  email: string;
  proof: OrganizationSetupProof;
  /** Where the sign-in was going; null when the client that started it (JSON) keeps that itself. */
  next: string | null;
  iat: number;
  exp: number;
};

/** Set-Cookie strings for a new ticket, or null when `next` is too long to carry. */
export function organizationSetupCookies(
  keyring: EncryptionKeyring,
  now: number,
  input: { email: string; proof: OrganizationSetupProof; next: string | null },
): string[] | null {
  const ticket: OrganizationSetupTicket = { p: PURPOSE, id: randomUUID(), ...input, iat: now, exp: now + TTL_MS };
  return attemptSetCookies(encryptSecret(JSON.stringify(ticket), keyring.active), COOKIE, ORGANIZATION_SETUP_PATH, TTL_MS / 1_000);
}

export function clearOrganizationSetupCookies(): string[] {
  return attemptClearCookies(COOKIE, ORGANIZATION_SETUP_PATH);
}

/** The live ticket, or null when it is absent, expired, altered or sealed for another purpose. */
export function readOrganizationSetup(
  lookup: (name: string) => string | null,
  keyring: EncryptionKeyring,
  now: number,
): OrganizationSetupTicket | null {
  const raw = readAttemptCookie(lookup, COOKIE);
  if (!raw) return null;
  try {
    const ticket = JSON.parse(decryptSecret(raw, keyring)) as OrganizationSetupTicket;
    return ticket.p === PURPOSE && ticket.exp > now ? ticket : null;
  } catch {
    return null;
  }
}
