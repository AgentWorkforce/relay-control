import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { randomBytes } from "node:crypto";
import { hashSecret, secureEqual } from "../../crypto.js";
import type { ControlPlaneStore } from "../../store.js";
import { clientIp, cookieRequestAllowed, limiterKey, RateLimiter } from "../../auth/device-approval.js";
import { emailDomain, normalizeEmailAddress, type PasswordConfig } from "../config.js";
import {
  accountLockedEmail,
  passwordAddedEmail,
  passwordAlreadyRegisteredEmail,
  passwordChangedEmail,
  passwordResetEmail,
  passwordVerifyEmail,
  type Mailer,
  type OutgoingEmail,
} from "../mailer.js";
import { ORGANIZATION_SETUP_PATH, type OrganizationSetupProof } from "../organization-setup.js";
import { IdentityError, noOrganization, OrganizationRequired, OrganizationSetupSpent, type IdentityStore, type SignInResult } from "../store.js";
import { HasherBusy, type PasswordHasher, type StoredPassword } from "./hashing.js";
import { checkPasswordPolicy, hibpCheck, POLICY_MESSAGES, type HibpFetch } from "./policy.js";
import {
  accountKeySubject,
  accountSubject,
  CredentialChanged,
  InvitePasswordRefused,
  ResetLinkRefused,
  ipSubject,
  LOCKOUT,
  OneTimeRefused,
  REGISTRATION_TTL_MS,
  RESET_TTL_MS,
  SetupRefused,
  type LiveSetupKey,
  type Lock,
  type LockoutRule,
  type PasswordStore,
} from "./store.js";

/**
 * Email + password sign-in API (docs/identity.md, "Password sign-in"):
 *
 *   POST /api/v1/auth/password/register        {email, invite?} -> 202, always (verification email)
 *   POST /api/v1/auth/password/verify          {token} -> 200 {setupToken} (sh_ps_, 15 minutes)
 *   POST /api/v1/auth/password/set             {token, password} -> 200 + session cookie
 *   POST /api/v1/auth/password/login           200 + session cookie | 401 invalid_credentials
 *   POST /api/v1/auth/password/reset           202, always
 *   POST /api/v1/auth/password/reset/complete  200 (every session and pending grant revoked)
 *   POST /api/v1/auth/password/change          {email, currentPassword, newPassword} -> 200 + session cookie
 *                                              (replaces a temporary password; login answers 403
 *                                              password_change_required for one)
 *   POST /api/v1/auth/password/setup-key       {setupKey, password} -> 200 + session cookie
 *                                              (first-time setup of the bootstrap admin)
 *   POST /api/v1/auth/password/invite          {invite, email?, password} -> 200 + session cookie
 *                                              (first password from an invite link, no email)
 *
 * Without SMTP, register and reset answer 404 email_not_configured; sign-in,
 * the setup key, temporary passwords, invite links and owner-made reset links
 * (issueResetLink) send no email and keep working.
 *
 * The emailed links open server pages instead (/login/password/verify and
 * /login/password/reset, token in the URL fragment); identity/routes.ts
 * serves them through the form* functions below.
 *
 * With password sign-in disabled each answers 404 signin_method_disabled.
 * Nothing here logs a password, a pepper or a token.
 */

export const PASSWORD_PATH_PREFIX = "/api/v1/auth/password/";

/** OrganizationRequired after a right password, with the proof /login/organization continues from. */
export class PasswordOrganizationRequired extends OrganizationRequired {
  constructor(email: string, readonly proof: OrganizationSetupProof) {
    super(email);
  }
}

export class PasswordHttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

const INVALID_CREDENTIALS = "Incorrect email or password.";
const RATE = {
  // Registration and reset mail have separate buckets, so asking for one
  // never uses up the other.
  mailRegisterPerIp: { limit: 10, windowMs: 10 * 60 * 1_000 },
  mailRegisterPerAddress: { limit: 3, windowMs: 10 * 60 * 1_000 },
  mailResetPerIp: { limit: 10, windowMs: 10 * 60 * 1_000 },
  mailResetPerAddress: { limit: 3, windowMs: 10 * 60 * 1_000 },
  tokenPerIp: { limit: 30, windowMs: 5 * 60 * 1_000 },
  /** In-memory, in front of the Postgres lockout: bounds DB and argon2id work per IP. */
  loginPerIp: { limit: 60, windowMs: 60 * 1_000 },
  personalOrgPerAddress: { limit: 3, windowMs: 60 * 60 * 1_000 },
  personalOrgPerIp: { limit: 10, windowMs: 60 * 60 * 1_000 },
  /** In-memory, in front of the Postgres backoff below. */
  setupKeyPerIp: { limit: 20, windowMs: 10 * 60 * 1_000 },
};

/** Setup-key attempts per client key ("setup-key-ip:"), shared by every replica. */
const SETUP_KEY_LOCKOUT: LockoutRule = { kind: "backoff", free: 5 };

// Bounded so a huge body cannot buy extra hashing work; the policy caps
// passwords at 128 code points, so a longer one is simply never valid.
const Secret = z.string().max(1_024);
const Login = z.object({ email: z.string().max(320), password: Secret }).strict();
const Token = z.string().max(256);
const Register = z.object({ email: z.string().max(320), invite: Token.optional() }).strict();
const TokenOnly = z.object({ token: Token }).strict();
const SetPassword = z.object({ token: Token, password: Secret }).strict();
const ResetRequest = z.object({ email: z.string().max(320) }).strict();
const ResetComplete = z.object({ token: Token, password: Secret }).strict();
const ChangePassword = z.object({ email: z.string().max(320), currentPassword: Secret, newPassword: Secret }).strict();
const SetupKey = z.object({ setupKey: Token, password: Secret }).strict();
const InvitePassword = z.object({ invite: Token, email: z.string().max(320).optional(), password: Secret }).strict();
const INVITE_TOKEN = /^sh_inv_[A-Za-z0-9_-]{20,200}$/;
const TOKEN_GONE = "This link has expired or was already used. Register again.";
const ALREADY_SET = "This address already has a password. Sign in, or reset the password instead.";
const RESET_GONE = "This reset link has expired or was already used. Request a new one.";
const BUSY = "The server is busy. Try again in a moment.";
const SETUP_KEY_INVALID = "That setup key is not valid. It works once, for 24 hours, and only before the administrator first signs in.";
const CHANGE_REQUIRED = "This is a temporary password. Choose a new password to finish signing in.";
const NO_EMAIL = "Email is not configured on this installation. Ask an owner or admin for a password reset link.";
const INVITE_GONE = "This invite link has expired, was canceled or was already used. Ask for a new invite.";
const INVITE_HAS_PASSWORD = "This address already has a password. Sign in with it to accept the invite.";
const INVITE_OTHER_ORGANIZATION = "This address belongs to, or is invited to, another organization here, so the invite link alone cannot set its password. Sign in to accept the invite, or ask an owner or admin.";
const RESET_LINK_NOT_APPLICABLE = "This reset link no longer applies: the person's organizations changed since it was created. Ask an owner or admin for a new one.";
const INVITE_WRONG_ADDRESS = "This invite was sent to a different email address.";

/** Every argon2id slot is busy: answer at once, without hashing. */
function busy(): IdentityError {
  return new IdentityError(429, "rate_limited", BUSY);
}

function parse<T>(schema: z.ZodType<T>, body: unknown): T {
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new PasswordHttpError(400, "invalid_request", issue ? `${issue.path.join(".") || "body"}: ${issue.message}` : "Invalid request body");
  }
  return parsed.data;
}

function sendJson(response: ServerResponse, status: number, body: unknown, cookies: string[] = []): void {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...(cookies.length ? { "set-cookie": cookies } : {}),
  });
  response.end(JSON.stringify(body));
}

export function disabledMethod(response: ServerResponse, method: "password" | "email_link"): void {
  sendJson(response, 404, {
    error: "signin_method_disabled",
    message: method === "password" ? "Password sign-in is not enabled on this installation." : "Email sign-in links are not enabled on this installation.",
  });
}

export type PasswordRoutesInput = {
  config: PasswordConfig;
  hasher: PasswordHasher;
  passwords: PasswordStore;
  identityStore: IdentityStore;
  controlStore: ControlPlaneStore;
  /** Null without SMTP: register and reset are off, nothing is emailed. */
  mailer: Mailer | null;
  /**
   * The bootstrap admin the setup key signs in (SELFHOST_BOOTSTRAP_ADMIN_EMAIL,
   * else the first SELFHOST_ADMIN_EMAILS entry), or null.
   */
  setupKeyEmail?: string | null;
  /** SELFHOST_SETUP_KEY: recorded (hashed) the first time it is needed. */
  setupKey?: string | null;
  sessionCookie: (tokens: SignInResult["tokens"]) => string;
  /** Set-Cookie strings that let a proven person continue at /login/organization. */
  organizationSetupCookies: (email: string, proof: OrganizationSetupProof) => string[];
  clearSessionCookie: () => string;
  /** Test seam for the Have I Been Pwned range API. */
  hibpFetch?: HibpFetch;
  now?: () => number;
  log: (message: string, fields?: Record<string, unknown>) => void;
};

export type PasswordRouteHelpers = {
  requestObject: (request: IncomingMessage) => Promise<Record<string, unknown>>;
  siteBaseUrl: (request: IncomingMessage) => string;
  browserOrigins: readonly string[];
};

export type PasswordRoutes = {
  handle(request: IncomingMessage, response: ServerResponse, path: string, helpers: PasswordRouteHelpers): Promise<boolean>;
  /**
   * The /login page form: the same checks, lockout and audit as the JSON
   * login. Null means refused (the caller shows the generic message).
   * `site` is helpers.siteBaseUrl(request), as for the other form calls:
   * the origin emailed links point at.
   */
  formLogin(request: IncomingMessage, input: { email: string; password: string; invite: string | null }, site: string): Promise<SignInResult | ChangeRequired | null>;
  /**
   * Finishes a password sign-in that found no organization: creates the one
   * the person named (or joins the one they were invited to meanwhile).
   * `credential` is the proof's digest; `redeem` runs in the transaction.
   * Throws OrganizationSetupSpent when the password changed since.
   */
  signInWithOrganization(
    request: IncomingMessage,
    form: { email: string; credential: string; organizationName: string },
    redeem: (tx: Parameters<PasswordStore["redeemSetup"]>[0]) => Promise<void>,
  ): Promise<SignInResult>;
  /**
   * Replaces a temporary password: the same lockout and audit as a login.
   * Null means refused. Throws PasswordHttpError (policy) or IdentityError.
   */
  formChangeTemporary(request: IncomingMessage, input: { email: string; current: string; password: string }, site: string): Promise<SignInResult | null>;
  /** Whether /login offers the first-time setup key field right now. */
  setupKeyOffered(): Promise<boolean>;
  /** The setup-key form, first step: null when the key is refused (audited). */
  formCheckSetupKey(request: IncomingMessage, key: string): Promise<{ email: string } | null>;
  /** The setup-key form, second step. Null when refused; throws PasswordHttpError (policy). */
  formCompleteSetupKey(request: IncomingMessage, input: { key: string; password: string }): Promise<SignInResult | null>;
  /**
   * Mints a setup key for the bootstrap admin (bootstrap bearer only),
   * revoking any earlier one. Throws PasswordHttpError when none can be used.
   */
  mintSetupKey(): Promise<{ setupKey: string; email: string; expiresAt: Date }>;
  /**
   * A generated temporary password for `email`, returned once and stored
   * only as an argon2id hash. The caller checks who may set it.
   */
  issueTemporaryPassword(input: { organizationId: string; email: string; actorUserId: string | null; ttlMs: number }): Promise<{ password: string; expiresAt: Date }>;
  /** Cancels the live temporary password of an address in an organization. */
  revokeTemporaryPasswords(organizationId: string, email: string): Promise<number>;
  /** Whether register and reset (emailed links) are available. */
  readonly selfService: boolean;
  /**
   * The /login/password/verify page: redeems a verification link (sh_pv_)
   * and sets the first password. Throws PasswordHttpError or IdentityError.
   */
  formCompleteRegistration(request: IncomingMessage, input: { token: string; password: string }, site: string): Promise<SignInResult>;
  /** The /login/password/reset page without a token: the same as POST .../reset. */
  formResetRequest(request: IncomingMessage, email: string, site: string): void;
  /** The /login/password/reset page with a token. Throws PasswordHttpError or IdentityError. */
  formCompleteReset(request: IncomingMessage, input: { token: string; password: string }, site: string): Promise<Revoked>;
  /**
   * The first password from an invite link (POST /login/password/invite):
   * spends the invite, writes the password and signs in, in one transaction.
   * `email`, when given, must be the invited address. Throws
   * PasswordHttpError or IdentityError.
   */
  formCompleteInvite(request: IncomingMessage, input: { invite: string; email: string | null; password: string }, site: string): Promise<SignInResult>;
  /** Whether the address already has a password (an invite then offers sign-in, not set-up). */
  hasPassword(email: string): Promise<boolean>;
  /**
   * A single-use reset link for a person, for an owner or admin to copy (no
   * email): the emailed reset's token, lifetime and completion. The caller
   * checks who may create it and audits it. Throws PasswordHttpError (429).
   */
  issueResetLink(input: {
    userId: string;
    organizationId: string;
    email: string;
    site: string;
    /** The owner or admin creating it, roles rechecked under lock; absent for the operator. */
    issuerUserId?: string;
  }): Promise<{ url: string; expiresAt: Date }>;
  /**
   * Whether an invite to this organization offers "Set password and join":
   * the address has no password and belongs to, and has an open invite to,
   * no other organization (completeInvite would refuse it otherwise).
   */
  inviteSetPasswordOffered(email: string, organizationId: string): Promise<boolean>;
  /**
   * A signed-in person changes their own password: the current one is
   * checked like a login (lockout, rate limit, audit; a temporary password
   * does not count), the new one against the policy. Every other session,
   * MCP grant and pending authorization of the person ends; the calling
   * sign-in (token family) stays. Sends no email when SMTP is off; with
   * SMTP the address is told. Throws PasswordHttpError.
   */
  changeOwnPassword(
    request: IncomingMessage,
    input: { userId: string; email: string; tokenFamilyId: string; currentPassword: string; newPassword: string },
    site: string,
  ): Promise<Revoked>;
  /** Retention sweep (see PasswordStore.sweep). */
  sweep(): Promise<void>;
  /** Resolves when background mail work (register, reset) has finished. */
  idle(): Promise<void>;
};

/** A temporary password was right: no session until a new password is chosen. */
export type ChangeRequired = { changeRequired: true; email: string };

export function isChangeRequired(value: unknown): value is ChangeRequired {
  return typeof value === "object" && value !== null && (value as { changeRequired?: unknown }).changeRequired === true;
}

/** A generated temporary password: 144 random bits, passes the policy. */
function generateTemporaryPassword(email: string): string {
  for (;;) {
    const candidate = randomBytes(18).toString("base64url");
    if (!checkPasswordPolicy(candidate, email)) return candidate;
  }
}

export type Revoked = { sessions: number; mcpGrants: number; desktopRelayIdentities: number; deviceAuthorizations: number; mcpCodes: number; enrollmentKeys?: number };

export function createPasswordRoutes(input: PasswordRoutesInput): PasswordRoutes {
  const { hasher, passwords, identityStore, controlStore, mailer, log } = input;
  // Emailed links open this server's own pages (/login/password/...), on
  // the configured origin the request arrived on, as the email-link flow
  // does (helpers.siteBaseUrl).
  const resetPage = (site: string) => `${site}/login/password/reset`;
  const hostOf = (site: string) => new URL(site).host;
  const limiter = new RateLimiter(() => input.now?.() ?? Date.now());
  const background = new Set<Promise<void>>();
  // Compute the dummy hash now so the first unknown-account login is not
  // slower. Only the hash: a warm-up verify would take an argon2id slot at
  // an unpredictable moment after start-up and refuse a real request (429).
  void hasher.warmUp().catch(() => undefined);

  function limited(key: string, rule: { limit: number; windowMs: number }): boolean {
    return !limiter.consume(key, rule.limit, rule.windowMs).allowed;
  }

  /** Sends nothing without SMTP. */
  async function send(message: OutgoingEmail): Promise<void> {
    if (mailer) await mailer.send(message);
  }

  /** Runs mail work after the response so its timing reveals nothing. */
  function later(label: string, work: () => Promise<void>): void {
    const task = work().catch((error: unknown) => {
      log(`${label} failed`, { error: error instanceof Error ? error.message : String(error) });
    }).finally(() => background.delete(task));
    background.add(task);
  }

  async function policyOrThrow(password: string, email: string): Promise<void> {
    const violation = checkPasswordPolicy(password, email);
    if (violation) throw new PasswordHttpError(400, violation, POLICY_MESSAGES[violation]);
    if (!input.config.hibp) return;
    const result = await hibpCheck(password, input.hibpFetch ? { fetch: input.hibpFetch } : {});
    if (result === "breached") throw new PasswordHttpError(400, "password_breached", POLICY_MESSAGES.password_breached);
    if (result === "unavailable") {
      // Fail open: the bundled list still applied. Recorded for the operator.
      await passwords.audit({ userId: null, action: "password.hibp.unavailable", target: `domain=${emailDomain(email)}` });
    }
  }

  async function signInFor(
    request: IncomingMessage,
    email: string,
    inviteTokenHash: string | null,
    onSignedIn?: (tx: Parameters<PasswordStore["redeemSetup"]>[0], userId: string) => Promise<void>,
    inviteMustBePending = false,
    /**
     * False for a password no mailbox proved (chosen from an invite link or
     * an owner's reset link): not a verified address, no open invite is
     * accepted without its own link and no organization is joined by email
     * domain (migration 0112, address_proven).
     */
    addressProven = true,
    /** Set only where the person can continue at /login/organization; elsewhere they are told to ask for an invite. */
    setup?: { organizationName?: string },
  ): Promise<SignInResult> {
    return identityStore.signIn({
      ...(setup?.organizationName === undefined ? {} : { organizationName: setup.organizationName }),
      email,
      name: null,
      inviteTokenHash,
      ...(inviteMustBePending ? { inviteMustBePending: true } : {}),
      ...(onSignedIn ? { onSignedIn } : {}),
      method: "password",
      emailVerified: addressProven,
      ...(addressProven ? {} : { openInvites: false, domainJoin: false }),
      beforePersonalOrganization: () => {
        if (limited(`personal-org-addr:${email}`, RATE.personalOrgPerAddress) || limited(`personal-org-ip:${limiterKey(clientIp(request))}`, RATE.personalOrgPerIp)) {
          throw new IdentityError(429, "rate_limited", "Too many new organizations were created. Try again later.");
        }
      },
    }).catch((error: unknown) => {
      // Registration, temporary passwords and setup keys only reach people
      // who had an invite, a membership or a domain when they were issued:
      // without one now, the way on is a new invite.
      if (error instanceof OrganizationRequired && !setup) throw noOrganization(email);
      throw error;
    });
  }

  function signedIn(response: ServerResponse, result: SignInResult): void {
    sendJson(response, 200, {
      userId: result.userId,
      email: result.email,
      organizationId: result.organizationId,
      workspaceId: result.workspaceId,
    }, [input.sessionCookie(result.tokens)]);
  }

  async function audit(userId: string | null, action: string, target: string): Promise<void> {
    await passwords.audit({ userId, action, target });
  }

  /**
   * One audit event per lock this attempt started or extended (attempts
   * refused inside a lock write nothing). An account-wide lock also emails
   * the owner, at most once a day.
   */
  async function lockEngaged(lock: Lock, email: string | null, ip: string, userId: string | null, site: string): Promise<void> {
    const until = lock.until.toISOString();
    if (lock.subject.startsWith("account-key:")) {
      await audit(userId, "login.lockout", `scope=account_key email=${email} ip=${ip} until=${until}`);
    } else if (lock.subject.startsWith("account:")) {
      await audit(userId, "login.lockout", `scope=account email=${email} until=${until}`);
      const to = email!;
      later("account lockout notice", async () => {
        if (!await passwords.claimLockoutNotice(to)) return;
        await send(accountLockedEmail({ to, url: resetPage(site), siteName: hostOf(site) }));
      });
    } else {
      await audit(userId, "login.lockout", `scope=ip ip=${ip} until=${until}`);
    }
  }

  /**
   * One password attempt. A per-IP in-memory limit comes first (429), and
   * a 429 when every argon2id slot is busy (also when they fill after the
   * reservation, which is then refunded); then the attempt is reserved
   * against three counters (refused outright, with no audit row, inside a
   * lock): the account and client key, the account across all clients, and
   * the client key across all accounts (with SELFHOST_TRUSTED_PROXIES=0
   * always the socket address, see clientIp). Then it is checked. An unknown address
   * and a wrong password both cost one argon2id verification, so neither the
   * answer nor its timing separates them. A locked attempt skips argon2id:
   * whether a lock is in force is not an account secret, and skipping it
   * keeps a locked flood cheap.
   */
  async function attempt(
    request: IncomingMessage,
    rawEmail: string,
    password: string,
    inviteTokenHash: string | null,
    site: string,
  ): Promise<SignInResult | ChangeRequired | null> {
    const guard = await reserve(request, rawEmail, site);
    if (!guard) return null;
    const { email, credential, temporary, fail } = guard;
    let outcome: { ok: boolean; needsRehash: boolean };
    try {
      // A live temporary password is tried first. Right, it never signs in:
      // the person must choose a new password (POST .../change).
      if (temporary && (await hasher.verify(password, temporary)).ok) {
        await guard.proven();
        await audit(credential?.userId ?? null, "login.temporary_password.accepted", `email=${email} ip=${guard.ip}`);
        return { changeRequired: true, email: email! };
      }
      if (!credential) {
        await hasher.dummyVerify(password);
        return fail(email ? "unknown_account" : "invalid_email");
      }
      outcome = await hasher.verify(password, credential);
    } catch (error) {
      return guard.busy(error);
    }
    if (!outcome.ok) return fail("wrong_password");
    let result: SignInResult;
    try {
      // Inside the sign-in transaction, which holds the identity lock a
      // reset also takes: the hash must still be the one just verified, or
      // the session rolls back (see PasswordStore.completeReset).
      result = await signInFor(request, email!, inviteTokenHash, (tx, userId) => passwords.assertCredentialUnchanged(tx, userId, credential.hash), false, credential.addressProven, {});
    } catch (error) {
      if (error instanceof CredentialChanged) return fail("credential_changed");
      if (error instanceof OrganizationRequired) {
        // The password was right: this is not a failed attempt.
        await guard.proven();
        // A password an invite or reset link set works only in that
        // organization (migration 0112), so it cannot own a new one.
        if (!credential.addressProven) throw noOrganization(error.email);
        throw new PasswordOrganizationRequired(error.email, { kind: "password", credential: hashSecret(credential.hash) });
      }
      throw error;
    }
    await guard.proven();
    let rehashed = false;
    if (outcome.needsRehash) {
      // Parameters were raised or the pepper rotated: upgrade while the
      // plaintext is at hand. A concurrent change wins (compare-and-set).
      // Skipped when the hasher is busy; the next sign-in tries again.
      try {
        rehashed = await passwords.rehash(credential.userId, credential.hash, await hasher.hash(password));
      } catch (error) {
        if (!(error instanceof HasherBusy)) throw error;
      }
    }
    await audit(result.userId, "login.password.success", `email=${email} ip=${guard.ip}${rehashed ? " rehashed=true" : ""}`);
    return result;
  }

  /**
   * The shared front of every password check (login and the temporary
   * password change): the per-IP in-memory limit, the argon2id capacity
   * check, then one reservation against the three lockout counters. Null
   * when a lock is in force (refused without an audit row).
   */
  async function reserve(request: IncomingMessage, rawEmail: string, site: string) {
    // The full address goes into audit records; limits use its key (IPv6 /64).
    const ip = clientIp(request).slice(0, 64);
    const key = limiterKey(ip);
    if (limited(`pw-login-ip:${key}`, RATE.loginPerIp)) {
      throw new IdentityError(429, "rate_limited", "Too many sign-in attempts. Try again in a minute.");
    }
    if (!hasher.hasCapacity) throw busy();
    const email = normalizeEmailAddress(rawEmail);
    // With SELFHOST_TRUSTED_PROXIES=0 the key is the socket address and
    // X-Forwarded-For is ignored, so a client cannot choose its own subject.
    const rules = [
      { subject: ipSubject(key), rule: LOCKOUT.ip },
      ...(email ? [
        { subject: accountKeySubject(email, key), rule: LOCKOUT.accountKey },
        { subject: accountSubject(email), rule: LOCKOUT.account },
      ] : []),
    ];
    const [reservation, credential, temporary] = await Promise.all([
      passwords.reserveAttempt(rules),
      email ? passwords.credentialByEmail(email) : Promise.resolve(null),
      email ? passwords.liveTemporaryPassword(email) : Promise.resolve(null),
    ]);
    if (!reservation.allowed) return null;
    for (const lock of reservation.locks) await lockEngaged(lock, email, ip, credential?.userId ?? null, site);
    return {
      email,
      ip,
      credential,
      temporary,
      fail: async (reason: string): Promise<null> => {
        await audit(credential?.userId ?? null, "login.password.failure", `email=${email ?? "invalid"} ip=${ip} reason=${reason}`);
        return null;
      },
      /** The secret was right: clear the account's counters, refund the IP reservation. */
      proven: async (): Promise<void> => {
        await passwords.clearSubject(passwords.executor, accountKeySubject(email!, key));
        await passwords.clearSubject(passwords.executor, accountSubject(email!));
        await passwords.refundAttempt(ipSubject(key), LOCKOUT.ip);
      },
      /**
       * The slots filled after the pre-check: the attempt was counted but
       * never checked, so give it back before answering 429.
       */
      busy: async (error: unknown): Promise<never> => {
        if (error instanceof HasherBusy) {
          await passwords.refundAttempts(rules);
          throw busy();
        }
        throw error;
      },
    };
  }

  /** See PasswordRoutes.signInWithOrganization. */
  async function signInWithOrganization(
    request: IncomingMessage,
    form: { email: string; credential: string; organizationName: string },
    redeem: (tx: Parameters<PasswordStore["redeemSetup"]>[0]) => Promise<void>,
  ): Promise<SignInResult> {
    const credential = await passwords.credentialByEmail(form.email);
    if (!credential?.addressProven || !secureEqual(hashSecret(credential.hash), form.credential)) throw new OrganizationSetupSpent();
    let result: SignInResult;
    try {
      result = await signInFor(request, form.email, null, async (tx, userId) => {
        await redeem(tx);
        await passwords.assertCredentialUnchanged(tx, userId, credential.hash);
      }, false, true, { organizationName: form.organizationName });
    } catch (error) {
      if (error instanceof CredentialChanged) throw new OrganizationSetupSpent();
      throw error;
    }
    await audit(result.userId, "login.password.success", `email=${form.email} ip=${clientIp(request).slice(0, 64)}`);
    return result;
  }

  /**
   * Replaces a temporary password with one the person chooses, then signs
   * in. The temporary password is checked like a login (lockout, audit); a
   * policy rejection leaves it usable. Spending it, writing the new
   * credential and issuing the session commit together.
   */
  async function changeTemporary(
    request: IncomingMessage,
    form: { email: string; current: string; password: string },
    site: string,
  ): Promise<SignInResult | null> {
    const guard = await reserve(request, form.email, site);
    if (!guard) return null;
    const { email, temporary, fail } = guard;
    try {
      if (!temporary) {
        await hasher.dummyVerify(form.current);
        return fail(email ? "no_temporary_password" : "invalid_email");
      }
      if (!(await hasher.verify(form.current, temporary)).ok) return fail("wrong_temporary_password");
    } catch (error) {
      return guard.busy(error);
    }
    await guard.proven();
    if (form.password === form.current) {
      throw new PasswordHttpError(400, "password_unchanged", "Choose a new password, not the temporary one.");
    }
    await policyOrThrow(form.password, email!);
    const stored = await hashOrBusy(form.password);
    let result: SignInResult;
    try {
      result = await signInFor(request, email!, null, (tx, userId) => passwords.redeemTemporaryPassword(tx, temporary.id, userId, stored));
    } catch (error) {
      if (error instanceof OneTimeRefused) return fail(`temporary_password_${error.reason}`);
      throw error;
    }
    await audit(result.userId, "password.temporary.changed", `email=${email} ip=${guard.ip}`);
    return result;
  }

  // ---- setup key ----------------------------------------------------------------

  const setupEmail = input.setupKeyEmail ?? null;
  const configuredKeyHash = input.setupKey ? hashSecret(input.setupKey) : null;
  let configuredRecorded = false;

  async function recordConfiguredKey(): Promise<void> {
    if (!setupEmail || !configuredKeyHash || configuredRecorded) return;
    await passwords.recordConfiguredSetupKey(setupEmail, configuredKeyHash);
    configuredRecorded = true;
  }

  /** Live keys, revoking them once the admin has signed in some other way. */
  async function usableSetupKeys(): Promise<LiveSetupKey[]> {
    if (!setupEmail) return [];
    await recordConfiguredKey();
    const live = await passwords.liveSetupKeys(setupEmail);
    if (!live.length) return [];
    if (await passwords.neverSignedIn(setupEmail)) return live;
    const revoked = await passwords.revokeSetupKeys(setupEmail);
    if (revoked) await audit(null, "setup_key.revoked", `email=${setupEmail} reason=admin_signed_in keys=${revoked}`);
    return [];
  }

  /**
   * One setup-key check: the per-IP in-memory limit, then a Postgres
   * backoff per client key, then a constant-time comparison of the key's
   * hash with every live key. Failures are audited; the key never is.
   */
  async function checkSetupKey(request: IncomingMessage, rawKey: string): Promise<LiveSetupKey | null> {
    const ip = clientIp(request).slice(0, 64);
    const key = limiterKey(ip);
    if (limited(`setup-key-ip:${key}`, RATE.setupKeyPerIp)) {
      throw new IdentityError(429, "rate_limited", "Too many setup key attempts. Try again in a few minutes.");
    }
    const subject = `setup-key-ip:${key.slice(0, 64)}`;
    const reservation = await passwords.reserveAttempt([{ subject, rule: SETUP_KEY_LOCKOUT }]);
    if (!reservation.allowed) {
      throw new IdentityError(429, "rate_limited", "Too many setup key attempts. Try again in a few minutes.");
    }
    for (const lock of reservation.locks) {
      await audit(null, "setup_key.lockout", `ip=${ip} until=${lock.until.toISOString()}`);
    }
    const presented = hashSecret(rawKey.trim().slice(0, 256));
    let match: LiveSetupKey | null = null;
    // Every live key is compared, so the answer's timing says nothing.
    for (const live of await usableSetupKeys()) {
      if (secureEqual(presented, live.keyHash)) match = live;
    }
    if (!match) {
      await audit(null, "setup_key.failure", `ip=${ip} reason=invalid_key`);
      return null;
    }
    await passwords.clearSubject(passwords.executor, subject);
    return match;
  }

  async function completeSetupKey(request: IncomingMessage, form: { key: string; password: string }): Promise<SignInResult | null> {
    const match = await checkSetupKey(request, form.key);
    if (!match || !setupEmail) return null;
    // Checked before the key is spent, so a rejected password can be retried.
    await policyOrThrow(form.password, setupEmail);
    const stored = await hashOrBusy(form.password);
    const ip = clientIp(request).slice(0, 64);
    let result: SignInResult;
    try {
      result = await signInFor(request, setupEmail, null, async (tx, userId) => {
        await passwords.redeemSetupKey(tx, match.id, userId, stored);
        await passwords.clearAccount(tx, setupEmail);
      });
    } catch (error) {
      if (error instanceof OneTimeRefused) {
        await audit(null, "setup_key.failure", `ip=${ip} reason=${error.reason}`);
        return null;
      }
      throw error;
    }
    await audit(result.userId, "setup_key.used", `email=${setupEmail} ip=${ip} source=${match.source}`);
    return result;
  }

  function setupKeyResponse(response: ServerResponse, result: SignInResult | null): void {
    if (!result) {
      sendJson(response, 401, { error: "setup_key_invalid", message: SETUP_KEY_INVALID });
      return;
    }
    signedIn(response, result);
  }

  async function login(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof Login>, site: string): Promise<void> {
    const result = await attempt(request, body.email, body.password, null, site);
    if (!result) {
      sendJson(response, 401, { error: "invalid_credentials", message: INVALID_CREDENTIALS });
      return;
    }
    if (isChangeRequired(result)) {
      // No session: the client sends POST .../change with the same email and
      // password as currentPassword, and the new one.
      sendJson(response, 403, { error: "password_change_required", message: CHANGE_REQUIRED, email: result.email });
      return;
    }
    signedIn(response, result);
  }

  async function change(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof ChangePassword>, site: string): Promise<void> {
    const result = await changeTemporary(request, { email: body.email, current: body.currentPassword, password: body.newPassword }, site);
    if (!result) {
      sendJson(response, 401, { error: "invalid_credentials", message: INVALID_CREDENTIALS });
      return;
    }
    signedIn(response, result);
  }

  async function register(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof Register>, site: string): Promise<void> {
    const email = normalizeEmailAddress(body.email);
    if (!email) throw new PasswordHttpError(400, "email_invalid", "That email address is not valid.");
    const invite = body.invite && INVITE_TOKEN.test(body.invite) ? body.invite : null;
    const key = limiterKey(clientIp(request));
    if (!limited(`pw-mail-register-ip:${key}`, RATE.mailRegisterPerIp) && !limited(`pw-mail-register-addr:${email}`, RATE.mailRegisterPerAddress)) {
      later("password registration", async () => {
        if (!await identityStore.passwordRegistrationEligible(email)) return;
        if (await passwords.credentialByEmail(email)) {
          await send(passwordAlreadyRegisteredEmail({ to: email, url: resetPage(site), siteName: hostOf(site) }));
          return;
        }
        const token = await passwords.createRegistration({ email, inviteTokenHash: invite ? hashSecret(invite) : null });
        await send(passwordVerifyEmail({
          to: email,
          // In the fragment: never sent to a server, so never in an access log.
          url: `${site}/login/password/verify#token=${encodeURIComponent(token)}`,
          siteName: hostOf(site),
          expiresInMinutes: REGISTRATION_TTL_MS / 60_000,
        }));
      });
    }
    // The same answer whether or not the address may register.
    sendJson(response, 202, { status: "verification_sent" });
  }

  function tokenLimit(request: IncomingMessage): void {
    if (limited(`pw-token-ip:${limiterKey(clientIp(request))}`, RATE.tokenPerIp)) {
      throw new PasswordHttpError(429, "rate_limited", "Too many attempts. Try again in a few minutes.");
    }
  }

  async function redeemRegistration(token: string): Promise<{ email: string; setupToken: string; expiresAt: Date }> {
    const verified = await passwords.verifyRegistration(token);
    if (!verified) throw new PasswordHttpError(410, "token_invalid", TOKEN_GONE);
    if ("refused" in verified) throw new PasswordHttpError(409, "password_already_set", ALREADY_SET);
    await audit(null, "password.registration.verified", `email=${verified.email}`);
    return verified;
  }

  async function verify(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof TokenOnly>): Promise<void> {
    tokenLimit(request);
    const verified = await redeemRegistration(body.token);
    sendJson(response, 200, { status: "verified", email: verified.email, setupToken: verified.setupToken, expiresAt: verified.expiresAt.toISOString() });
  }

  async function hashOrBusy(password: string): Promise<StoredPassword> {
    try {
      return await hasher.hash(password);
    } catch (error) {
      if (error instanceof HasherBusy) throw new PasswordHttpError(429, "rate_limited", BUSY);
      throw error;
    }
  }

  /**
   * Spends a set-password token, creates the account if needed and writes
   * the first credential, all in the sign-in transaction; then tells the
   * address a password was added.
   */
  async function finishRegistration(
    request: IncomingMessage,
    setupToken: string,
    setup: { email: string; inviteTokenHash: string | null },
    stored: StoredPassword,
    site: string,
  ): Promise<SignInResult> {
    let result: SignInResult;
    try {
      // Spending the token, creating the account and writing the credential
      // commit together or not at all.
      result = await signInFor(request, setup.email, setup.inviteTokenHash, async (tx, userId) => {
        await passwords.redeemSetup(tx, setupToken, userId, stored);
        await passwords.clearAccount(tx, setup.email);
      });
    } catch (error) {
      if (error instanceof SetupRefused) {
        throw error.reason === "token_invalid"
          ? new PasswordHttpError(410, "token_invalid", TOKEN_GONE)
          : new PasswordHttpError(409, "password_already_set", ALREADY_SET);
      }
      throw error;
    }
    await audit(result.userId, "password.registration.completed", `email=${setup.email}`);
    const to = setup.email;
    later("password added notice", async () => {
      await send(passwordAddedEmail({ to, url: resetPage(site), siteName: hostOf(site) }));
    });
    return result;
  }

  async function setPassword(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof SetPassword>, site: string): Promise<void> {
    tokenLimit(request);
    const setup = await passwords.peekSetup(body.token);
    if (!setup) throw new PasswordHttpError(410, "token_invalid", TOKEN_GONE);
    await policyOrThrow(body.password, setup.email);
    const stored = await hashOrBusy(body.password);
    signedIn(response, await finishRegistration(request, body.token, setup, stored, site));
  }

  async function completeRegistration(request: IncomingMessage, form: { token: string; password: string }, site: string): Promise<SignInResult> {
    tokenLimit(request);
    // Checked before the link is spent, so a rejected password can be retried.
    const pending = await passwords.peekRegistration(form.token);
    if (!pending) throw new PasswordHttpError(410, "token_invalid", TOKEN_GONE);
    // Checked before the link is spent too: it works again after a new invite.
    if (identityStore.asksForOrganization && !await identityStore.passwordRegistrationEligible(pending.email)) throw noOrganization(pending.email);
    await policyOrThrow(form.password, pending.email);
    const stored = await hashOrBusy(form.password);
    const verified = await redeemRegistration(form.token);
    const setup = await passwords.peekSetup(verified.setupToken);
    if (!setup) throw new PasswordHttpError(410, "token_invalid", TOKEN_GONE);
    return finishRegistration(request, verified.setupToken, setup, stored, site);
  }

  /**
   * The first password from an invite link. The invite token is the proof:
   * it must be open (not accepted, canceled or expired), the password goes to
   * the invited address only, and only while that address has no password
   * and belongs to no other organization. The checks run first so a
   * rejected password keeps the link usable; then spending the invite,
   * writing the credential and issuing the session commit together, and the
   * invite row lock (inviteMustBePending) makes a second use fail.
   */
  async function completeInvite(
    request: IncomingMessage,
    form: { invite: string; email: string | null; password: string },
    site: string,
  ): Promise<SignInResult> {
    tokenLimit(request);
    const found = INVITE_TOKEN.test(form.invite) ? await identityStore.describeInvitation(form.invite) : null;
    if (!found || found.status !== "pending") throw new PasswordHttpError(410, "invite_invalid", INVITE_GONE);
    const email = found.email;
    const ip = clientIp(request).slice(0, 64);
    // Refusals before anything is spent are audited like the in-transaction ones.
    const refuse = async (reason: string, error: PasswordHttpError): Promise<never> => {
      await audit(null, "password.invite.refused", `email=${email} ip=${ip} reason=${reason}`);
      throw error;
    };
    if (form.email !== null && normalizeEmailAddress(form.email) !== email) {
      await refuse("email_mismatch", new PasswordHttpError(403, "invite_email_mismatch", INVITE_WRONG_ADDRESS));
    }
    if (await passwords.credentialByEmail(email)) {
      await refuse("password_already_set", new PasswordHttpError(409, "password_already_set", INVITE_HAS_PASSWORD));
    }
    if (await passwords.otherOrganizationReach(email, found.organizationId)) {
      await refuse("other_organization", new PasswordHttpError(409, "member_of_other_organizations", INVITE_OTHER_ORGANIZATION));
    }
    await policyOrThrow(form.password, email);
    const stored = await hashOrBusy(form.password);
    const inviteTokenHash = hashSecret(form.invite);
    let invitationId = "";
    let result: SignInResult;
    try {
      result = await signInFor(request, email, inviteTokenHash, async (tx, userId) => {
        invitationId = (await passwords.redeemInvitePassword(tx, { userId, inviteTokenHash, stored })).invitationId;
      }, true, false);
    } catch (error) {
      if (error instanceof InvitePasswordRefused) {
        await audit(null, "password.invite.refused", `email=${email} ip=${ip} reason=${error.reason}`);
        if (error.reason === "password_already_set") throw new PasswordHttpError(409, "password_already_set", INVITE_HAS_PASSWORD);
        if (error.reason === "other_organization") throw new PasswordHttpError(409, "member_of_other_organizations", INVITE_OTHER_ORGANIZATION);
        throw new PasswordHttpError(410, "invite_invalid", INVITE_GONE);
      }
      // Accepted, canceled or expired since the check above (a second use).
      if (error instanceof IdentityError && error.code.startsWith("invite_")) {
        if (error.code === "invite_email_mismatch") throw new PasswordHttpError(403, "invite_email_mismatch", INVITE_WRONG_ADDRESS);
        throw new PasswordHttpError(410, "invite_invalid", INVITE_GONE);
      }
      throw error;
    }
    await audit(result.userId, "password.invite.completed", `email=${email} invitation=${invitationId} ip=${ip}`);
    const to = email;
    later("password added notice", async () => {
      await send(passwordAddedEmail({ to, url: resetPage(site), siteName: hostOf(site) }));
    });
    return result;
  }

  async function inviteSet(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof InvitePassword>, site: string): Promise<void> {
    signedIn(response, await completeInvite(request, { invite: body.invite, email: body.email ?? null, password: body.password }, site));
  }

  function requestReset(request: IncomingMessage, rawEmail: string, site: string): void {
    if (!mailer) return;
    const email = normalizeEmailAddress(rawEmail);
    const ip = clientIp(request).slice(0, 64);
    const key = limiterKey(ip);
    if (!email || limited(`pw-mail-reset-ip:${key}`, RATE.mailResetPerIp) || limited(`pw-mail-reset-addr:${email}`, RATE.mailResetPerAddress)) return;
    later("password reset request", async () => {
      const created = await passwords.createReset(email);
      if (!created) return;
      await passwords.audit({ userId: created.userId, action: "password.reset.requested", target: `email=${email} ip=${ip}` });
      await send(passwordResetEmail({
        to: email,
        url: `${resetPage(site)}#token=${encodeURIComponent(created.token)}`,
        siteName: hostOf(site),
        expiresInMinutes: RESET_TTL_MS / 60_000,
      }));
    });
  }

  async function resetRequest(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof ResetRequest>, site: string): Promise<void> {
    requestReset(request, body.email, site);
    // Identical for unknown, malformed, rate-limited and real addresses.
    sendJson(response, 202, { status: "reset_requested" });
  }

  async function finishReset(request: IncomingMessage, form: { token: string; password: string }, site: string): Promise<Revoked> {
    tokenLimit(request);
    const owner = await passwords.peekReset(form.token);
    if (!owner) throw new PasswordHttpError(410, "token_invalid", RESET_GONE);
    await policyOrThrow(form.password, owner.email);
    const stored = await hashOrBusy(form.password);
    let revoked: Revoked = { sessions: 0, mcpGrants: 0, desktopRelayIdentities: 0, deviceAuthorizations: 0, mcpCodes: 0 };
    let completed: Awaited<ReturnType<typeof passwords.completeReset>>;
    try {
      completed = await passwords.completeReset(form.token, stored, async (tx, userId) => {
        // One transaction: every session, MCP grant and Desktop relay identity
        // token ends, and nothing the person approved but nobody collected yet
        // can still be redeemed.
        const sessions = await controlStore.revokeAllForUser(tx, userId, "password_reset");
        const pending = await controlStore.voidPendingAuthorizationsForUser(tx, userId);
        revoked = { ...sessions, ...pending };
      });
    } catch (error) {
      if (!(error instanceof ResetLinkRefused)) throw error;
      await passwords.audit({ userId: owner.userId, action: "password.reset.refused", target: `email=${owner.email} reason=${error.reason}` });
      throw new PasswordHttpError(409, "reset_link_not_applicable", RESET_LINK_NOT_APPLICABLE);
    }
    if (!completed) throw new PasswordHttpError(410, "token_invalid", RESET_GONE);
    await passwords.audit({
      userId: completed.userId,
      action: "password.reset.completed",
      target: `email=${completed.email} sessions_revoked=${revoked.sessions} mcp_grants_revoked=${revoked.mcpGrants} desktop_relay_identities_deleted=${revoked.desktopRelayIdentities} device_authorizations_expired=${revoked.deviceAuthorizations} mcp_codes_voided=${revoked.mcpCodes}`,
    });
    const to = completed.email;
    later("password changed notice", async () => {
      await send(passwordChangedEmail({ to, url: resetPage(site), siteName: hostOf(site) }));
    });
    return revoked;
  }

  async function resetComplete(request: IncomingMessage, response: ServerResponse, body: z.infer<typeof ResetComplete>, site: string): Promise<void> {
    const revoked = await finishReset(request, body, site);
    sendJson(response, 200, { status: "password_reset", revoked }, [input.clearSessionCookie()]);
  }

  return {
    async handle(request, response, path, helpers) {
      if (!path.startsWith(PASSWORD_PATH_PREFIX)) return false;
      const route = path.slice(PASSWORD_PATH_PREFIX.length);
      if (!["login", "register", "verify", "set", "reset", "reset/complete", "change", "setup-key", "invite"].includes(route)) return false;
      if (request.method !== "POST") throw new PasswordHttpError(405, "method_not_allowed", "Use POST");
      // Browser-only JSON: an allowed Origin (or same-origin fetch) and a JSON body.
      if (!cookieRequestAllowed(request, helpers.browserOrigins)) {
        throw new PasswordHttpError(403, "csrf_rejected", "Cross-origin request refused");
      }
      if (!mailer && (route === "register" || route === "reset")) {
        throw new PasswordHttpError(404, "email_not_configured", NO_EMAIL);
      }
      const raw = await helpers.requestObject(request);
      const site = helpers.siteBaseUrl(request);
      if (route === "change") await change(request, response, parse(ChangePassword, raw), site);
      else if (route === "setup-key") {
        const body = parse(SetupKey, raw);
        setupKeyResponse(response, await completeSetupKey(request, { key: body.setupKey, password: body.password }));
      } else if (route === "login") {
        try {
          await login(request, response, parse(Login, raw), site);
        } catch (error) {
          if (!(error instanceof PasswordOrganizationRequired)) throw error;
          sendJson(response, 409, { error: error.code, message: error.message, url: ORGANIZATION_SETUP_PATH }, input.organizationSetupCookies(error.email, error.proof));
        }
      }
      else if (route === "invite") await inviteSet(request, response, parse(InvitePassword, raw), site);
      else if (route === "register") await register(request, response, parse(Register, raw), site);
      else if (route === "verify") await verify(request, response, parse(TokenOnly, raw));
      else if (route === "set") await setPassword(request, response, parse(SetPassword, raw), site);
      else if (route === "reset") await resetRequest(request, response, parse(ResetRequest, raw), site);
      else await resetComplete(request, response, parse(ResetComplete, raw), site);
      return true;
    },
    async formLogin(request, form, site) {
      const invite = form.invite && INVITE_TOKEN.test(form.invite) ? hashSecret(form.invite) : null;
      return attempt(request, form.email.slice(0, 320), form.password.slice(0, 1_024), invite, site);
    },
    signInWithOrganization,
    async formChangeTemporary(request, form, site) {
      return changeTemporary(request, {
        email: form.email.slice(0, 320),
        current: form.current.slice(0, 1_024),
        password: form.password.slice(0, 1_024),
      }, site);
    },
    async setupKeyOffered() {
      return (await usableSetupKeys()).length > 0;
    },
    async formCheckSetupKey(request, key) {
      const match = await checkSetupKey(request, key);
      return match && setupEmail ? { email: setupEmail } : null;
    },
    async formCompleteSetupKey(request, form) {
      return completeSetupKey(request, { key: form.key, password: form.password.slice(0, 1_024) });
    },
    async mintSetupKey() {
      if (!setupEmail) {
        throw new PasswordHttpError(409, "setup_key_unavailable", "Set SELFHOST_BOOTSTRAP_ADMIN_EMAIL to use a setup key.");
      }
      if (!await passwords.neverSignedIn(setupEmail)) {
        throw new PasswordHttpError(409, "admin_already_signed_in", "The bootstrap admin has already signed in or has a password; a setup key is no longer needed.");
      }
      // Recorded first, so minting revokes the configured key too.
      await recordConfiguredKey();
      const minted = await passwords.mintSetupKey(setupEmail);
      await audit(null, "setup_key.minted", `email=${setupEmail}`);
      return { setupKey: minted.key, email: setupEmail, expiresAt: minted.expiresAt };
    },
    async issueTemporaryPassword(request) {
      const email = normalizeEmailAddress(request.email);
      if (!email) throw new PasswordHttpError(400, "invalid_request", "That email address is not valid.");
      const password = generateTemporaryPassword(email);
      const stored = await hashOrBusy(password);
      const created = await passwords.createTemporaryPassword({
        organizationId: request.organizationId,
        email,
        stored,
        createdByUserId: request.actorUserId,
        ttlMs: request.ttlMs,
      });
      return { password, expiresAt: created.expiresAt };
    },
    async revokeTemporaryPasswords(organizationId, email) {
      return passwords.revokeTemporaryPasswords(organizationId, email);
    },
    selfService: mailer !== null,
    async formCompleteRegistration(request, form, site) {
      return completeRegistration(request, { token: form.token.slice(0, 256), password: form.password.slice(0, 1_024) }, site);
    },
    formResetRequest(request, email, site) {
      requestReset(request, email.slice(0, 320), site);
    },
    async formCompleteReset(request, form, site) {
      return finishReset(request, { token: form.token.slice(0, 256), password: form.password.slice(0, 1_024) }, site);
    },
    async formCompleteInvite(request, form, site) {
      return completeInvite(request, {
        invite: form.invite.slice(0, 256),
        email: form.email === null ? null : form.email.slice(0, 320),
        password: form.password.slice(0, 1_024),
      }, site);
    },
    async hasPassword(email) {
      const normalized = normalizeEmailAddress(email);
      return normalized ? (await passwords.credentialByEmail(normalized)) !== null : false;
    },
    async inviteSetPasswordOffered(email, organizationId) {
      const normalized = normalizeEmailAddress(email);
      if (!normalized || (await passwords.credentialByEmail(normalized)) !== null) return false;
      return !await passwords.otherOrganizationReach(normalized, organizationId);
    },
    async issueResetLink(request) {
      // The emailed reset's per-address bucket size, in a bucket of its own,
      // so an owner's links never use up the person's own reset mail.
      if (limited(`pw-link-reset-addr:${request.email}`, RATE.mailResetPerAddress)) {
        throw new PasswordHttpError(429, "rate_limited", "Too many reset links for this person. Try again in a few minutes.");
      }
      let created: Awaited<ReturnType<typeof passwords.createResetForUser>>;
      try {
        created = await passwords.createResetForUser(request.userId, request.organizationId, request.issuerUserId);
      } catch (error) {
        if (!(error instanceof ResetLinkRefused)) throw error;
        if (error.reason === "forbidden") {
          throw new PasswordHttpError(403, "forbidden", "Only an owner can create a password reset link for an owner or admin.");
        }
        throw new PasswordHttpError(409, "member_of_other_organizations", "That person also belongs to, or is invited to, another organization here, so only they can reset their password (from their mailbox).");
      }
      if (!created) throw new PasswordHttpError(404, "membership_not_found", "That person is not a member of this organization.");
      // In the fragment, as emailed: never sent to a server, so never in an access log.
      return { url: `${resetPage(request.site)}#token=${encodeURIComponent(created.token)}`, expiresAt: created.expiresAt };
    },
    async changeOwnPassword(request, input, site) {
      const wrong = () => new PasswordHttpError(403, "invalid_credentials", "Incorrect current password.");
      const guard = await reserve(request, input.email, site);
      // Locked out: answered like a wrong password (403, not 401: the session is fine).
      if (!guard) throw wrong();
      const { credential, fail } = guard;
      const current = input.currentPassword.slice(0, 1_024);
      if (!credential || credential.userId !== input.userId) {
        try {
          await hasher.dummyVerify(current);
        } catch (error) {
          return guard.busy(error);
        }
        await fail("change_no_password");
        throw new PasswordHttpError(409, "no_password", "Your account has no password yet. Ask an owner or admin for a password reset link to set one.");
      }
      let ok: boolean;
      try {
        ok = (await hasher.verify(current, credential)).ok;
      } catch (error) {
        return guard.busy(error);
      }
      if (!ok) {
        await fail("change_wrong_password");
        throw wrong();
      }
      await guard.proven();
      // The hasher normalizes to NFC, so two spellings of one password are the same password.
      if (input.newPassword.normalize("NFC") === input.currentPassword.normalize("NFC")) {
        throw new PasswordHttpError(400, "password_unchanged", "Choose a new password, not your current one.");
      }
      await policyOrThrow(input.newPassword, input.email);
      const stored = await hashOrBusy(input.newPassword);
      let revoked: Revoked = { sessions: 0, mcpGrants: 0, desktopRelayIdentities: 0, deviceAuthorizations: 0, mcpCodes: 0 };
      const changed = await passwords.changeOwnPassword(input.userId, credential.hash, stored, async (tx) => {
        // Every other session ends, including one a concurrent device poll,
        // handoff exchange or enrollment-key exchange is issuing, and every
        // enrollment key bound to the person is revoked. Survives: this
        // sign-in's token family and workspace API tokens (not a person's).
        revoked = await controlStore.revokeForCredentialChange(tx, input.userId, "password_changed", input.tokenFamilyId);
      });
      if (!changed) {
        throw new PasswordHttpError(409, "credential_changed", "Your password was changed meanwhile. Sign in again and retry.");
      }
      await audit(input.userId, "password.changed", `email=${changed.email} ip=${guard.ip} sessions_revoked=${revoked.sessions} mcp_grants_revoked=${revoked.mcpGrants} enrollment_keys_revoked=${revoked.enrollmentKeys ?? 0}`);
      const to = changed.email;
      later("password changed notice", async () => {
        await send(passwordChangedEmail({ to, url: resetPage(site), siteName: hostOf(site) }));
      });
      return revoked;
    },
    async sweep() {
      const swept = await passwords.sweep();
      if (Object.values(swept).some((count) => count > 0)) log("password retention sweep", swept);
    },
    async idle() {
      while (background.size) await Promise.allSettled([...background]);
    },
  };
}
