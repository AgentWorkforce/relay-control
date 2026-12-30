import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import { decryptSecret, encryptSecret, hashSecret, secureEqual, type EncryptionKeyring } from "../crypto.js";
import { ACCOUNT_SCOPE, DASHBOARD_DEVICE_CLIENT, type ControlPlaneStore, type Principal } from "../store.js";
import { clientIp, cookieRequestAllowed, limiterKey, RateLimiter, safeNextPath } from "../auth/device-approval.js";
import { emailDomain, type IdentityConfig } from "./config.js";
import { inviteEmail, signInEmail, type Mailer } from "./mailer.js";
import { OidcClient, OidcError, pkcePair, randomState } from "./oidc.js";
import { cloudPathForNext } from "../auth/desktop-login.js";
import { attemptClearCookies, attemptSetCookies, readAttemptCookie } from "./attempt-cookie.js";
import {
  CLOUD_BRIDGE_MAX_ASSERTION_BYTES,
  CLOUD_BRIDGE_SKEW_SECONDS,
  CloudBridgeAssertionError,
  verifyCloudBridgeAssertion,
  type CloudBridgeClaims,
  type CloudBridgeRefusalReason,
} from "./cloud-bridge.js";
import { choosePasswordPage, confirmEmailPage, invitePasswordPage, loginPage, messagePage, organizationSetupPage, PAGE_CSP, passwordLinkPage, type InviteBanner } from "./pages.js";
import {
  clearOrganizationSetupCookies, ORGANIZATION_SETUP_PATH, organizationSetupCookies, readOrganizationSetup, type OrganizationSetupProof,
} from "./organization-setup.js";
import {
  IdentityError, IdentityStore, isRole, OrganizationRequired, OrganizationSetupSpent, ROLE_INVALID, roleAtLeast, type CloudBridgeAccountReason, type Role,
} from "./store.js";
import type { Database } from "../database.js";
import { PasswordHasher } from "./password/hashing.js";
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, type HibpFetch } from "./password/policy.js";
import { createPasswordRoutes, disabledMethod, isChangeRequired, PASSWORD_PATH_PREFIX, PasswordHttpError, PasswordOrganizationRequired, type PasswordRoutes } from "./password/routes.js";
import { PasswordStore, TEMPORARY_PASSWORD_MAX_TTL_MS, TEMPORARY_PASSWORD_TTL_MS } from "./password/store.js";
import { signupSourceFromNext } from "./signup-source.js";

type JsonObject = Record<string, unknown>;
type Auth = { kind: "bootstrap" } | { kind: "user"; principal: Principal };

const SESSION_COOKIE = "agent_relay_session";
const DEVICE_COOKIE = "agent_relay_device";
const OIDC_COOKIE = "agent_relay_oidc";
const MICROSOFT_COOKIE = "agent_relay_microsoft";
const OIDC_ATTEMPT_TTL_MS = 10 * 60 * 1_000;
const CLOUD_BRIDGE_COOKIE = "agent_relay_cloud_bridge";
/**
 * The bridge attempt cookie is scoped to the public consume path: Cloud posts
 * to the audience base (…/cloud), the only mount a separate dashboard host
 * routes to this service, and nothing else needs to see the cookie.
 */
const CLOUD_BRIDGE_CONSUME_PATH = "/cloud/api/v1/auth/cloud-bridge/consume";
const CLOUD_BRIDGE_ATTEMPT_TTL_MS = 5 * 60 * 1_000;
/** The form holds one assertion field; the assertion itself is capped lower. */
const CLOUD_BRIDGE_FORM_MAX_BYTES = 8 * 1_024;
const PASSWORDS_DO_NOT_MATCH = "The new passwords do not match.";
/** The account-level refusals, each with its own browser code. */
const CLOUD_BRIDGE_ACCOUNT_REASONS = ["user_unknown", "org_not_moved", "not_member", "auth_too_old", "signed_out"] as const;
const CLOUD_BRIDGE_REFUSAL_TEXT: Record<string, { title: string; message: string }> = {
  cloud_bridge_invalid: { title: "Sign-in link expired", message: "This sign-in from Agent Relay Cloud could not be completed. Start again from Agent Relay Cloud, or sign in here." },
  cloud_bridge_user_unknown: { title: "Unable to sign in", message: "Your account has not been moved to this deployment. Sign in here, or ask your administrator." },
  cloud_bridge_org_not_moved: { title: "Unable to sign in", message: "Your organization is not set up to continue from Agent Relay Cloud here. Sign in here, or ask your administrator." },
  cloud_bridge_not_member: { title: "Unable to sign in", message: "Your account is not a member of this organization here. Ask an owner or admin to add you." },
  cloud_bridge_auth_too_old: { title: "Sign in again", message: "Your Agent Relay Cloud sign-in is too old to continue here. Sign in here instead." },
  cloud_bridge_signed_out: { title: "Sign in again", message: "You signed out of this deployment after your Agent Relay Cloud sign-in. Sign in here instead." },
};
/** Password sign-in retention sweep (login attempts, spent tokens). */
const SWEEP_INTERVAL_MS = 60 * 60 * 1_000;
const RATE = {
  oidcStart: { limit: 30, windowMs: 5 * 60 * 1_000 },
  callback: { limit: 30, windowMs: 5 * 60 * 1_000 },
  emailPerIp: { limit: 10, windowMs: 10 * 60 * 1_000 },
  emailPerAddress: { limit: 3, windowMs: 10 * 60 * 1_000 },
  verify: { limit: 30, windowMs: 5 * 60 * 1_000 },
  invite: { limit: 60, windowMs: 60 * 60 * 1_000 },
  /** Changing one's own password (each attempt also counts toward the login lockout). */
  passwordChange: { limit: 10, windowMs: 60 * 60 * 1_000 },
  /** Multi mode: personal organizations created at sign-in. */
  personalOrgPerAddress: { limit: 3, windowMs: 60 * 60 * 1_000 },
  personalOrgPerIp: { limit: 10, windowMs: 60 * 60 * 1_000 },
  settings: { limit: 60, windowMs: 60 * 60 * 1_000 },
  /** Session bridge from Agent Relay Cloud, per source address. */
  cloudBridgeStart: { limit: 30, windowMs: 5 * 60 * 1_000 },
  cloudBridgeConsume: { limit: 30, windowMs: 5 * 60 * 1_000 },
  /** Session bridge, once the assertion's signature has verified. */
  cloudBridgePerUser: { limit: 10, windowMs: 10 * 60 * 1_000 },
  cloudBridgePerOrganization: { limit: 1_200, windowMs: 10 * 60 * 1_000 },
  /** Multi mode: self-serve POST /api/v1/organizations. */
  organizationPerUser: { limit: 5, windowMs: 60 * 60 * 1_000 },
  organizationPerIp: { limit: 20, windowMs: 60 * 60 * 1_000 },
};

const OwnPasswordChange = z.object({
  currentPassword: z.string().max(1_024),
  newPassword: z.string().max(1_024),
}).strict();

const OrganizationCreate = z.object({
  name: z.string().trim().min(1).max(120),
}).passthrough();

const TemporaryPasswordRequest = z.object({
  /** Lifetime in hours; default 72, at most 168. */
  expiresInHours: z.number().int().min(1).max(TEMPORARY_PASSWORD_MAX_TTL_MS / 3_600_000).optional(),
}).strict();

const InstallationSettingsPatch = z.object({
  personalOrgSignupEnabled: z.boolean().nullable().optional(),
  selfServeOrganizationsEnabled: z.boolean().nullable().optional(),
}).strict();

const CloudBridgeWindow = z.object({
  closesAt: z.iso.datetime({ offset: true }),
  opensAt: z.iso.datetime({ offset: true }).optional(),
  /** Who opened or changed the window: the bootstrap token names no person. */
  setBy: z.string().trim().min(1).max(120),
}).strict();

function parseBody<T>(schema: z.ZodType<T>, body: unknown): T {
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new IdentityHttpError(400, "invalid_request", issue ? `${issue.path.join(".") || "body"}: ${issue.message}` : "Invalid request body");
  }
  return parsed.data;
}

export type IdentityRouteHelpers = {
  organizationAccess: (request: IncomingMessage, organizationId: string, admin?: boolean) => Promise<Auth>;
  authenticate: (request: IncomingMessage) => Promise<Auth>;
  /** Like authenticate, but also accepts the bootstrap bearer. */
  authenticateWithBootstrap: (request: IncomingMessage) => Promise<Auth>;
  requestObject: (request: IncomingMessage) => Promise<JsonObject>;
  bearer: (request: IncomingMessage) => string | null;
  /** The configured origin (dashboard or public API) the request arrived on. */
  siteBaseUrl: (request: IncomingMessage) => string;
  /** The dashboard URL for the request's configured site. */
  dashboardUrl: (request: IncomingMessage) => string;
  browserOrigins: readonly string[];
};

export class IdentityHttpError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

function cookie(request: IncomingMessage, name: string): string | null {
  for (const part of (request.headers.cookie ?? "").split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return null;
    }
  }
  return null;
}

function setCookie(name: string, value: string, path: string, maxAge: number): string {
  return `${name}=${encodeURIComponent(value)}; Path=${path}; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Lax`;
}

function clearCookie(name: string, path: string): string {
  return `${name}=; Path=${path}; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}

function sendHtml(response: ServerResponse, status: number, body: string, cookies: string[] = [], csp = PAGE_CSP): void {
  response.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": csp,
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    ...(cookies.length ? { "set-cookie": cookies } : {}),
  });
  response.end(body);
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}

function redirect(response: ServerResponse, status: 302 | 303, location: string, cookies: string[] = []): void {
  response.writeHead(status, {
    location,
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    ...(cookies.length ? { "set-cookie": cookies } : {}),
  });
  response.end();
}

const FORM_MAX_BYTES = 16 * 1_024;
/**
 * The choose-password forms carry up to three password-sized fields (the new
 * password, its confirmation and the temporary password), each at most 1,024
 * characters in the page; a 4-byte character URL-encodes to 12 bytes. The
 * body must fit all three so an over-long password reaches the password
 * policy (and its message) instead of a 413; 4 KiB covers the other fields.
 */
const CHOOSE_PASSWORD_FORM_MAX_BYTES = 3 * 1_024 * 12 + 4 * 1_024;

async function formBody(request: IncomingMessage, maxBytes = FORM_MAX_BYTES): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > maxBytes) throw new IdentityHttpError(413, "payload_too_large", "Form too large");
    chunks.push(buffer);
  }
  const type = request.headers["content-type"]?.split(";")[0]?.trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") throw new IdentityHttpError(415, "unsupported_media_type", "Expected a form post");
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function inviteParam(value: string | null): string | null {
  return value && /^sh_inv_[A-Za-z0-9_-]{20,200}$/.test(value) ? value : null;
}

export type IdentityModule = {
  config: IdentityConfig;
  store: IdentityStore;
  handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    publicPath: string,
    url: URL,
    helpers: IdentityRouteHelpers,
  ): Promise<boolean>;
  /** Owner-guarded membership change audit (called by the memberships routes). */
  auditMembership(input: { organizationId: string; auth: Auth; action: string; target: string }): Promise<void>;
  /** Resolves once background sign-in mail work has finished (tests, shutdown). */
  idle(): Promise<void>;
  /** Starts the hourly retention sweep (password sign-in state); stop() ends it. */
  start(): void;
  stop(): void;
  /** One retention sweep now (tests). */
  sweep(): Promise<void>;
};

export function createIdentityModule(input: {
  config: IdentityConfig;
  identityStore: IdentityStore;
  controlStore: ControlPlaneStore;
  keyring: EncryptionKeyring;
  dashboardUrl: string;
  mailer: Mailer | null;
  oidcClient?: OidcClient | null;
  /** Test seam like oidcClient, for SELFHOST_MICROSOFT_* (default: from config.microsoft). */
  microsoftClient?: OidcClient | null;
  /** Needed when password sign-in is enabled (its Postgres state). */
  database?: Database;
  /** Test seam: the Have I Been Pwned range fetch (SELFHOST_PASSWORD_HIBP=on). */
  hibpFetch?: HibpFetch;
  /** Test seam: the argon2id hasher (default: one per module, sharing the process-wide slots). */
  passwordHasher?: PasswordHasher;
  now?: () => number;
  log?: (message: string, fields?: Record<string, unknown>) => void;
  /**
   * SELFHOST_ENROLLMENT_SELF_RENEWAL (SelfhostConfig.enrollmentSelfRenewal):
   * served as login-config `enrollment_self_mint`. Absent means true.
   */
  enrollmentSelfMint?: boolean;
}): IdentityModule {
  const { config, identityStore: store, controlStore, keyring, mailer } = input;
  const now = () => input.now?.() ?? Date.now();
  const log = input.log ?? ((message, fields) => console.log(`[selfhost-api] ${message}`, fields ?? {}));
  const limiter = new RateLimiter(now);
  const oidc = input.oidcClient !== undefined ? input.oidcClient : config.oidc ? new OidcClient(config.oidc) : null;
  const microsoft = input.microsoftClient !== undefined
    ? input.microsoftClient
    : config.microsoft ? new OidcClient(config.microsoft) : null;
  function microsoftFor(request: IncomingMessage, helpers: IdentityRouteHelpers): OidcClient | null {
    if (!microsoft) return null;
    const sites = config.microsoftSiteOrigins;
    return !sites.length || sites.includes(new URL(helpers.siteBaseUrl(request)).origin) ? microsoft : null;
  }
  /** The browser OIDC providers: /login/<slug>/start and /login/<slug>/callback. */
  type Provider = {
    slug: "oidc" | "microsoft";
    client: OidcClient | null;
    cookie: string;
    method: "oidc" | "microsoft";
    notConfigured: { title: string; message: string };
  };
  const providers: Provider[] = [
    {
      slug: "oidc",
      client: oidc,
      cookie: OIDC_COOKIE,
      method: "oidc",
      notConfigured: { title: "Single sign-on is not configured", message: "Ask your administrator to configure an OIDC identity provider." },
    },
    {
      slug: "microsoft",
      client: microsoft,
      cookie: MICROSOFT_COOKIE,
      method: "microsoft",
      notConfigured: { title: "Microsoft sign-in is not configured", message: "Ask your administrator to configure Microsoft sign-in." },
    },
  ];
  const dashboardOrigin = new URL(input.dashboardUrl).origin;
  // PAGE_CSP loads no images: only /login gets one, from the logo's own origin.
  const coBrand = config.logoUrl ? { logoUrl: config.logoUrl, orgName: config.loginOrgName } : null;
  const loginCsp = config.logoUrl ? `${PAGE_CSP}; img-src ${new URL(config.logoUrl).origin}` : PAGE_CSP;
  /**
   * The dashboard's forgot-password and register pages, keeping where the
   * person was going. A `next` under /api/v1 moves to /cloud/api/v1, the only
   * mount a separate dashboard host routes to this service.
   */
  function passwordPageLinks(request: IncomingMessage, helpers: IdentityRouteHelpers, next: string, invite: string | null): { forgot: string; register: string } {
    const query = new URLSearchParams({ next: cloudPathForNext(next) });
    if (invite) query.set("invite", invite);
    const dashboard = new URL(helpers.dashboardUrl(request));
    const base = `${dashboard.origin}${dashboard.pathname.replace(/\/+$/, "")}`;
    return { forgot: `${base}/#/forgot-password?${query}`, register: `${base}/#/register?${query}` };
  }
  const emailLogin = config.emailLogin && mailer !== null;
  let passwordRoutes: PasswordRoutes | null = null;
  if (config.signinMethods.includes("password") && config.password) {
    if (!input.database) throw new Error("password sign-in needs the database");
    passwordRoutes = createPasswordRoutes({
      config: config.password,
      hasher: input.passwordHasher ?? new PasswordHasher(config.password),
      passwords: new PasswordStore(input.database, input.now ? { now: input.now } : {}),
      identityStore: store,
      controlStore,
      mailer,
      setupKeyEmail: config.bootstrap?.adminEmail ?? config.bootstrap?.adminEmails[0] ?? null,
      setupKey: config.setupKey,
      sessionCookie: (tokens) => sessionCookie(tokens),
      clearSessionCookie: () => clearCookie(SESSION_COOKIE, "/cloud"),
      organizationSetupCookies: (email, proof) => organizationSetupCookies(keyring, now(), { email, proof, next: null }) ?? [],
      ...(input.hibpFetch ? { hibpFetch: input.hibpFetch } : {}),
      ...(input.now ? { now: input.now } : {}),
      log,
    });
  }
  let sweepTimer: NodeJS.Timeout | null = null;
  const signinMethods = [
    ...(emailLogin ? ["email_link" as const] : []),
    ...(passwordRoutes ? ["password" as const] : []),
  ];

  function limited(key: string, rule: { limit: number; windowMs: number }): boolean {
    return !limiter.consume(key, rule.limit, rule.windowMs).allowed;
  }

  function inviteUrl(token: string): string {
    return `${dashboardOrigin}/login?invite=${encodeURIComponent(token)}`;
  }

  function sessionCookie(tokens: { accessToken: string; accessTokenExpiresAt: string }): string {
    const maxAge = Math.max(1, Math.floor((Date.parse(tokens.accessTokenExpiresAt) - now()) / 1_000));
    return setCookie(SESSION_COOKIE, tokens.accessToken, "/cloud", maxAge);
  }

  function sameOriginForm(request: IncomingMessage, helpers: IdentityRouteHelpers): boolean {
    const origin = request.headers.origin;
    if (typeof origin === "string" && origin && origin !== "null") return helpers.browserOrigins.includes(origin);
    return request.headers["sec-fetch-site"] === "same-origin";
  }

  async function banner(token: string | null): Promise<InviteBanner | null> {
    if (!token) return null;
    const found = await store.describeInvitation(token);
    if (!found) return { kind: "invalid", message: "This invite link is not valid. Ask for a new invite." };
    if (found.status === "accepted") return { kind: "invalid", message: "This invite has already been accepted. Sign in to continue." };
    if (found.status === "revoked") return { kind: "invalid", message: "This invite has been canceled. Ask for a new invite." };
    if (found.status === "expired") return { kind: "invalid", message: "This invite has expired. Ask for a new invite." };
    return { kind: "valid", organizationId: found.organizationId, organizationName: found.organizationName, inviterName: found.inviterName, role: found.role, email: found.email };
  }

  async function sendInvite(invitation: { email: string; role: Role; expiresAt: string }, token: string, organizationId: string, auth: Auth): Promise<"sent" | "failed" | "not_configured"> {
    if (!mailer) return "not_configured";
    try {
      const organizationName = await store.organizationName(organizationId) ?? "your organization";
      const inviter = auth.kind === "user" ? auth.principal.name || auth.principal.email : null;
      const hours = Math.round(config.inviteTtlMs / 3_600_000);
      await mailer.send(inviteEmail({
        to: invitation.email,
        organizationName,
        inviterName: inviter,
        role: invitation.role,
        url: inviteUrl(token),
        expiresInText: hours % 24 === 0 ? `${hours / 24} day${hours === 24 ? "" : "s"}` : `${hours} hours`,
      }));
      return "sent";
    } catch (error) {
      // Recipient domain only, never the address or the link.
      log("invite email failed", { domain: emailDomain(invitation.email), error: error instanceof Error ? error.message : String(error) });
      return "failed";
    }
  }

  /**
   * The sign-in proved the person but found no organization: keep the proof
   * in an encrypted cookie and ask. False when `error` is anything else.
   */
  function askForOrganization(response: ServerResponse, error: unknown, proof: OrganizationSetupProof | null, next: string, clear: string[] = []): boolean {
    if (!(error instanceof OrganizationRequired) || !proof) return false;
    const cookies = organizationSetupCookies(keyring, now(), { email: error.email, proof, next });
    if (!cookies) {
      sendHtml(response, 400, messagePage({ title: "Unable to sign in", message: "The sign-in return target is too large." }), clear);
      return true;
    }
    redirect(response, 303, ORGANIZATION_SETUP_PATH, [...cookies, ...clear]);
    return true;
  }

  /** GET and POST /login/organization: be invited, or name a new organization and sign in to it. */
  async function organizationSetup(request: IncomingMessage, response: ServerResponse, url: URL, helpers: IdentityRouteHelpers): Promise<void> {
    const post = request.method === "POST";
    if (post && !sameOriginForm(request, helpers)) {
      sendHtml(response, 403, messagePage({ title: "Unable to continue", message: "Cross-origin request refused." }));
      return;
    }
    const clear = clearOrganizationSetupCookies();
    const form = post ? await formBody(request) : null;
    const ticket = readOrganizationSetup((name) => cookie(request, name), keyring, now());
    // A JSON client has no `next` in its ticket and may pass its own.
    const next = ticket?.next ?? safeNextPath(form ? form.get("next") : url.searchParams.get("next"));
    const back = `/login?next=${encodeURIComponent(next)}`;
    if (!ticket) {
      sendHtml(response, 400, messagePage({ title: "Sign-in expired", message: "This sign-in expired or was already used. Sign in again to continue.", back }), clear);
      return;
    }
    // "Use a different account": forget this one first.
    if (!form && url.searchParams.has("restart")) {
      redirect(response, 303, back, clear);
      return;
    }
    const raw = form?.get("name") ?? "";
    const show = (status: number, error: string | null) =>
      sendHtml(response, status, organizationSetupPage({ id: ticket.id, email: ticket.email, next, name: raw, error }));
    if (!form) {
      show(200, null);
      return;
    }
    // Another account started this step in a second tab: its cookie replaced
    // the one this form was rendered for. Show whose it is now.
    if (form.get("ticket") !== ticket.id) {
      show(409, `This page was for a different sign-in. Check that ${ticket.email} should own the new organization, then try again.`);
      return;
    }
    if (limited(`organization-setup:${limiterKey(clientIp(request))}`, RATE.verify)) {
      show(429, "Too many attempts. Try again in a few minutes.");
      return;
    }
    const organizationName = raw.trim();
    if (!organizationName.replace(/[\p{C}\s]/gu, "")) {
      show(400, "Enter a name for the organization.");
      return;
    }
    if (organizationName.length > 120) {
      show(400, "Use a name of at most 120 characters.");
      return;
    }
    const { proof } = ticket;
    const redeem = (tx: Parameters<IdentityStore["spendOrganizationSetup"]>[0]) => store.spendOrganizationSetup(tx, ticket);
    try {
      await store.sweepSpentAssertions();
      let result: Awaited<ReturnType<IdentityStore["signIn"]>>;
      if (proof.kind === "password") {
        if (!passwordRoutes) throw new OrganizationSetupSpent();
        result = await passwordRoutes.signInWithOrganization(request, { email: ticket.email, credential: proof.credential, organizationName }, redeem);
      } else {
        result = await store.signIn({
          email: ticket.email,
          name: proof.name,
          signupSource: proof.signupSource,
          inviteTokenHash: null,
          method: proof.method,
          emailVerified: proof.emailVerified,
          organizationName,
          beforeSelect: (tx) => store.assertOrganizationSetupFresh(tx, ticket),
          onSignedIn: redeem,
          beforePersonalOrganization: () => {
            if (limited(`personal-org-addr:${ticket.email}`, RATE.personalOrgPerAddress) || limited(`personal-org-ip:${limiterKey(clientIp(request))}`, RATE.personalOrgPerIp)) {
              throw new IdentityError(429, "rate_limited", "Too many new organizations were created. Try again later.");
            }
          },
        });
      }
      if (result.joined) log("member joined", { via: result.joined.via, role: result.joined.role, domain: emailDomain(result.email) });
      redirect(response, 303, next, [sessionCookie(result.tokens), ...clear]);
    } catch (error) {
      if (error instanceof OrganizationSetupSpent) {
        // Sent twice (the first one signed in) or the password changed since:
        // `next` opens with that session, or asks to sign in again.
        redirect(response, 303, next, clear);
        return;
      }
      if (error instanceof IdentityError && (error.status === 429 || error.status === 503)) {
        show(error.status, error.message);
        return;
      }
      if (!(error instanceof IdentityError)) throw error;
      sendHtml(response, error.status, messagePage({ title: "Unable to continue", message: error.message, back }), clear);
    }
  }

  function signInErrorPage(response: ServerResponse, error: unknown, back: string, provider: Provider = providers[0]!): void {
    const clear = attemptClearCookies(provider.cookie, `/login/${provider.slug}`);
    if (error instanceof IdentityError) {
      sendHtml(response, error.status, messagePage({ title: error.code === "not_ready" ? "Almost ready" : "Unable to sign in", message: error.message, back }), clear);
      return;
    }
    if (error instanceof OidcError) {
      log(`${provider.slug} sign-in failed`, { code: error.code, error: error.message });
      sendHtml(response, 502, messagePage({ title: "Unable to sign in", message: error.message, back }), clear);
      return;
    }
    throw error;
  }

  /** Owners and the operator may set anyone's; admins only a member's or guest's. */
  function temporaryPasswordAllowed(auth: Auth, targetRole: Role, action = "set a temporary password"): void {
    if (auth.kind === "bootstrap") return;
    // Setting a password is an account action: only the dashboard's account
    // session carries it, never a CLI, Desktop or legacy token.
    if (!auth.principal.scopes.includes(ACCOUNT_SCOPE) || auth.principal.pendingHandoff || auth.principal.handoff ||
        auth.principal.nonPersonalSignIn || auth.principal.provisionedByTokenId) {
      throw new IdentityHttpError(403, "reauthentication_required", `Sign in to the dashboard to ${action}`);
    }
    if (auth.principal.role !== "owner" && roleAtLeast(targetRole, "admin")) {
      throw new IdentityHttpError(403, "forbidden", `Only an owner can ${action} for an owner or admin.`);
    }
  }

  function temporaryPasswordTtlMs(body: JsonObject): number {
    const parsed = parseBody(TemporaryPasswordRequest, body);
    return parsed.expiresInHours ? parsed.expiresInHours * 3_600_000 : TEMPORARY_PASSWORD_TTL_MS;
  }

  /**
   * Issues the temporary password (returned once, never emailed) after the
   * checks every path shares: password sign-in is on, and the address is not
   * a member of any other organization (an owner here must not be able to
   * take over an account that belongs somewhere else too).
   */
  async function issueTemporaryPassword(input: {
    organizationId: string;
    email: string;
    auth: Auth;
    ttlMs: number;
    target: string;
  }): Promise<{ password: string; expiresAt: string }> {
    if (!passwordRoutes) {
      throw new IdentityHttpError(404, "signin_method_disabled", "Password sign-in is not enabled on this installation.");
    }
    if (await store.otherOrganizationCount(input.organizationId, input.email) > 0) {
      throw new IdentityHttpError(409, "member_of_other_organizations", "That person also belongs to another organization here, so only they can change their password.");
    }
    const issued = await passwordRoutes.issueTemporaryPassword({
      organizationId: input.organizationId,
      email: input.email,
      actorUserId: input.auth.kind === "user" ? input.auth.principal.userId : null,
      ttlMs: input.ttlMs,
    });
    // Never the password itself.
    await store.audit({
      organizationId: input.organizationId,
      actor: input.auth.kind === "user" ? { kind: "user", userId: input.auth.principal.userId } : { kind: "bootstrap" },
      action: "password.temporary.create",
      target: `${input.target} ${input.email} expires=${issued.expiresAt.toISOString()}`,
    });
    return { password: issued.password, expiresAt: issued.expiresAt.toISOString() };
  }

  function actorFor(auth: Auth): { kind: "user"; userId: string; role: Role } | { kind: "bootstrap" } {
    return auth.kind === "user" ? { kind: "user", userId: auth.principal.userId, role: auth.principal.role } : { kind: "bootstrap" };
  }

  /** GET /login/<slug>/start: PKCE + state + nonce in an encrypted cookie, then the provider. */
  async function providerStart(request: IncomingMessage, response: ServerResponse, url: URL, helpers: IdentityRouteHelpers, provider: Provider): Promise<void> {
    const client = provider.slug === "microsoft" ? microsoftFor(request, helpers) : provider.client;
    if (!client) {
      sendHtml(response, 404, messagePage(provider.notConfigured));
      return;
    }
    const next = safeNextPath(url.searchParams.get("next"));
    const invite = inviteParam(url.searchParams.get("invite"));
    const redirectUri = client.config.redirectUrl ?? `${helpers.siteBaseUrl(request)}/login/${provider.slug}/callback`;
    // The attempt cookie is host-only, and the provider returns to the
    // redirect URI's host. A start on another host of this install (an API
    // host serving MCP OAuth, say) would set the cookie where the callback
    // never sees it and fail as "Sign-in expired". Restart on the callback's
    // host; `next` is a same-site path, so the flow resumes there.
    // Only a request on one of this install's own public hosts is moved, and
    // the restart lands on the callback's host, so this never loops (a proxy
    // that rewrites Host keeps the old behaviour).
    const callback = new URL(redirectUri);
    const requestHost = typeof request.headers.host === "string" ? request.headers.host.trim().toLowerCase() : "";
    const knownHost = requestHost !== "" && new URL(helpers.siteBaseUrl(request)).host.toLowerCase() === requestHost;
    if (knownHost && requestHost !== callback.host.toLowerCase()) {
      const callbackOrigin = callback.origin;
      const restart = new URLSearchParams({ next });
      if (invite) restart.set("invite", invite);
      redirect(response, 302, `${callbackOrigin}/login/${provider.slug}/start?${restart}`);
      return;
    }
    // Charged only here, where a provider attempt is created, so a cross-host
    // restart above does not count twice against the per-IP limit.
    if (limited(`${provider.slug}-start:${limiterKey(clientIp(request))}`, RATE.oidcStart)) {
      sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }));
      return;
    }
    const pkce = pkcePair();
    const attempt = {
      p: `${provider.slug}-attempt`,
      state: randomState(),
      nonce: randomState(),
      verifier: pkce.verifier,
      next,
      invite,
      redirectUri,
      exp: now() + OIDC_ATTEMPT_TTL_MS,
    };
    let location: string;
    try {
      const described = invite ? await store.describeInvitation(invite) : null;
      location = await client.authorizationUrl({
        redirectUri,
        state: attempt.state,
        nonce: attempt.nonce,
        codeChallenge: pkce.challenge,
        ...(described?.status === "pending" ? { loginHint: described.email } : {}),
      });
    } catch (error) {
      signInErrorPage(response, error, `/login?next=${encodeURIComponent(next)}`, provider);
      return;
    }
    // A long `next` is split across chunk cookies; over the budget is refused.
    const cookies = attemptSetCookies(encryptSecret(JSON.stringify(attempt), keyring.active), provider.cookie, `/login/${provider.slug}`, OIDC_ATTEMPT_TTL_MS / 1_000);
    if (!cookies) {
      signInErrorPage(response, new IdentityError(400, "invalid_request", "The sign-in return target is too large."), "/login", provider);
      return;
    }
    redirect(response, 302, location, cookies);
  }

  /** GET /login/<slug>/callback: checks the attempt, exchanges the code and signs in. */
  async function providerCallback(request: IncomingMessage, response: ServerResponse, url: URL, provider: Provider): Promise<void> {
    const client = provider.client!;
    const clear = attemptClearCookies(provider.cookie, `/login/${provider.slug}`);
    if (limited(`${provider.slug}-callback:${limiterKey(clientIp(request))}`, RATE.callback)) {
      sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }));
      return;
    }
    let attempt: { p: string; state: string; nonce: string; verifier: string; next: string; invite: string | null; redirectUri: string; exp: number } | null = null;
    try {
      const raw = readAttemptCookie((name) => cookie(request, name), provider.cookie);
      attempt = raw ? JSON.parse(decryptSecret(raw, keyring)) : null;
    } catch {
      attempt = null;
    }
    const back = `/login?next=${encodeURIComponent(attempt?.next ?? "/")}${attempt?.invite ? `&invite=${encodeURIComponent(attempt.invite)}` : ""}`;
    const state = url.searchParams.get("state") ?? "";
    if (!attempt || attempt.p !== `${provider.slug}-attempt` || attempt.exp < now() || !state || !secureEqual(state, attempt.state)) {
      sendHtml(response, 400, messagePage({ title: "Sign-in expired", message: "This sign-in attempt expired or was started in another browser. Start again." , back }), clear);
      return;
    }
    const idpError = url.searchParams.get("error");
    if (idpError) {
      const cancelled = idpError === "access_denied";
      sendHtml(response, 400, messagePage({
        title: cancelled ? "Sign-in cancelled" : "Unable to sign in",
        message: cancelled ? "You cancelled the sign-in." : `The identity provider returned an error (${idpError.slice(0, 64).replace(/[^\w.-]/g, "")}).`,
        back,
      }), clear);
      return;
    }
    const code = url.searchParams.get("code");
    if (!code) {
      sendHtml(response, 400, messagePage({ title: "Unable to sign in", message: "The identity provider returned no authorization code.", back }), clear);
      return;
    }
    let identity: Awaited<ReturnType<OidcClient["complete"]>> | null = null;
    try {
      identity = await client.complete({ code, redirectUri: attempt.redirectUri, codeVerifier: attempt.verifier, nonce: attempt.nonce });
      const email = identity.email.toLowerCase();
      const allowed = client.config.allowedDomains;
      if (allowed.length && !allowed.includes(emailDomain(identity.email))) {
        throw new IdentityError(403, "domain_not_allowed", `Accounts from ${emailDomain(identity.email)} can't sign in here. Use your ${allowed.join(" or ")} account.`);
      }
      const result = await store.signIn({
        email: identity.email,
        name: identity.name,
        signupSource: signupSourceFromNext(attempt.next),
        inviteTokenHash: attempt.invite ? hashSecret(attempt.invite) : null,
        method: provider.method,
        emailVerified: identity.emailVerified,
        beforePersonalOrganization: () => {
          if (limited(`personal-org-addr:${email}`, RATE.personalOrgPerAddress) || limited(`personal-org-ip:${limiterKey(clientIp(request))}`, RATE.personalOrgPerIp)) {
            throw new IdentityError(429, "rate_limited", "Too many new organizations were created. Try again later.");
          }
        },
      });
      if (result.joined) log("member joined", { via: result.joined.via, role: result.joined.role, domain: emailDomain(result.email) });
      redirect(response, 303, attempt.next, [sessionCookie(result.tokens), ...clear]);
    } catch (error) {
      if (identity && askForOrganization(response, error, {
        kind: "identity", method: provider.method, name: identity.name, emailVerified: identity.emailVerified, signupSource: signupSourceFromNext(attempt.next),
      }, attempt.next, clear)) return;
      signInErrorPage(response, error, back, provider);
    }
  }

  // ---- session bridge from Agent Relay Cloud (docs/identity.md) -------------------

  type CloudBridgeAttempt = { p: "cloud-bridge-attempt"; nonce: string; next: string; exp: number };
  type CloudBridgeVerified = { sub: string | null; orgId: string | null; jti: string | null };
  const CLOUD_BRIDGE_KID = /^[A-Za-z0-9_-]{1,128}$/;

  /**
   * Answers a refused consume. Every request- and assertion-level reason gets
   * the same cloud_bridge_invalid, so the page tells a prober nothing; the
   * reason itself goes to one log line and, once the signature verified and
   * the organization exists here, an audit row in that organization. Only
   * claims from a verified assertion are ever logged, and never the
   * assertion, a segment of it, the nonce or the cookie.
   */
  async function cloudBridgeRefused(
    response: ServerResponse,
    reason: CloudBridgeRefusalReason,
    detail: { kid: string | null; verified: CloudBridgeVerified | null; next: string; clear: string[] },
  ): Promise<void> {
    const kid = detail.kid && CLOUD_BRIDGE_KID.test(detail.kid) ? detail.kid : null;
    const verified = detail.verified;
    log("cloud bridge refused", {
      reason,
      ...(kid ? { kid } : {}),
      ...(verified ? { sub: verified.sub, orgId: verified.orgId, jti: verified.jti } : {}),
    });
    if (verified?.orgId) {
      try {
        await store.recordCloudBridgeRefusal({ organizationId: verified.orgId, reason, sub: verified.sub, jti: verified.jti, kid });
      } catch (error) {
        log("cloud bridge refusal audit failed", { reason, error: error instanceof Error ? error.message : String(error) });
      }
    }
    const account = (CLOUD_BRIDGE_ACCOUNT_REASONS as readonly string[]).includes(reason);
    const code = account ? `cloud_bridge_${reason}` : "cloud_bridge_invalid";
    const text = CLOUD_BRIDGE_REFUSAL_TEXT[code]!;
    // The page is for a person; the header lets a script or test tell the codes apart.
    response.setHeader("x-error-code", code);
    sendHtml(response, account ? 403 : 400, messagePage({ ...text, back: `/login?next=${encodeURIComponent(detail.next)}` }), detail.clear);
  }

  /**
   * GET /api/v1/auth/cloud-bridge/start: binds a fresh nonce to this browser
   * in an encrypted attempt cookie and sends the browser to Cloud's handoff
   * page, which signs an assertion for that nonce. Only the nonce travels to
   * Cloud; `next` stays in the cookie.
   */
  function cloudBridgeStart(request: IncomingMessage, response: ServerResponse, url: URL): void {
    const bridge = config.cloudBridge!;
    if (limited(`cloud-bridge-start:${limiterKey(clientIp(request))}`, RATE.cloudBridgeStart)) {
      sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }));
      return;
    }
    const next = safeNextPath(url.searchParams.get("next"));
    const nonce = randomBytes(32).toString("base64url");
    const attempt: CloudBridgeAttempt = { p: "cloud-bridge-attempt", nonce, next, exp: now() + CLOUD_BRIDGE_ATTEMPT_TTL_MS };
    // SameSite=None: the consume request is Cloud's cross-site form post, and
    // a Lax cookie would not be sent with it.
    const cookies = attemptSetCookies(
      encryptSecret(JSON.stringify(attempt), keyring.active),
      CLOUD_BRIDGE_COOKIE,
      CLOUD_BRIDGE_CONSUME_PATH,
      CLOUD_BRIDGE_ATTEMPT_TTL_MS / 1_000,
      "None",
    );
    if (!cookies) {
      sendHtml(response, 400, messagePage({ title: "Unable to sign in", message: "The sign-in return target is too large.", back: "/login" }));
      return;
    }
    const location = new URL(bridge.handoffUrl);
    location.searchParams.set("nonce", nonce);
    redirect(response, 302, location.toString(), cookies);
  }

  /** The consume form: one url-encoded field. Anything else is a malformed request. */
  async function cloudBridgeForm(request: IncomingMessage): Promise<URLSearchParams | null> {
    const type = request.headers["content-type"]?.split(";")[0]?.trim().toLowerCase();
    if (type !== "application/x-www-form-urlencoded") return null;
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buffer.length;
      if (size > CLOUD_BRIDGE_FORM_MAX_BYTES) return null;
      chunks.push(buffer);
    }
    return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
  }

  /**
   * POST /api/v1/auth/cloud-bridge/consume: Cloud's handoff page posts the
   * signed assertion here. Verifies it, checks it belongs to this browser's
   * attempt, spends it, and signs the named user in without creating
   * anything. The attempt cookie is cleared on every answer.
   */
  async function cloudBridgeConsume(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const bridge = config.cloudBridge!;
    const clear = attemptClearCookies(CLOUD_BRIDGE_COOKIE, CLOUD_BRIDGE_CONSUME_PATH, "None");
    if (limited(`cloud-bridge-consume:${limiterKey(clientIp(request))}`, RATE.cloudBridgeConsume)) {
      sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }), clear);
      return;
    }
    // Only Cloud's handoff page may post here. Its exact origin is required:
    // a missing or "null" Origin (a no-referrer page, a sandboxed frame, a
    // file) is refused like any other, before the assertion is read.
    if (request.headers.origin !== bridge.handoffOrigin) {
      await cloudBridgeRefused(response, "origin", { kid: null, verified: null, next: "/", clear });
      return;
    }
    let attempt: CloudBridgeAttempt | null = null;
    try {
      const raw = readAttemptCookie((name) => cookie(request, name), CLOUD_BRIDGE_COOKIE);
      attempt = raw ? JSON.parse(decryptSecret(raw, keyring)) as CloudBridgeAttempt : null;
    } catch {
      attempt = null;
    }
    if (!attempt || attempt.p !== "cloud-bridge-attempt" || typeof attempt.nonce !== "string" || !(attempt.exp > now())) {
      await cloudBridgeRefused(response, "attempt_missing", { kid: null, verified: null, next: "/", clear });
      return;
    }
    // Checked again here, not only at start: the cookie is the only place
    // `next` lives between the two requests.
    const next = safeNextPath(typeof attempt.next === "string" ? attempt.next : null);
    const form = await cloudBridgeForm(request);
    const assertion = form?.get("assertion") ?? "";
    if (!assertion || assertion.length > CLOUD_BRIDGE_MAX_ASSERTION_BYTES) {
      await cloudBridgeRefused(response, "malformed", { kid: null, verified: null, next, clear });
      return;
    }
    let claims: CloudBridgeClaims;
    try {
      claims = verifyCloudBridgeAssertion(assertion, bridge, now());
    } catch (error) {
      if (!(error instanceof CloudBridgeAssertionError)) throw error;
      await cloudBridgeRefused(response, error.reason, { kid: error.kid, verified: error.verified, next, clear });
      return;
    }
    const verified: CloudBridgeVerified = { sub: claims.sub, orgId: claims.orgId, jti: claims.jti };
    if (limited(`cloud-bridge-sub:${claims.sub}`, RATE.cloudBridgePerUser)
      || limited(`cloud-bridge-org:${claims.orgId}`, RATE.cloudBridgePerOrganization)) {
      log("cloud bridge rate limited", verified);
      sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }), clear);
      return;
    }
    if (!secureEqual(claims.nonce, attempt.nonce)) {
      await cloudBridgeRefused(response, "nonce_mismatch", { kid: claims.kid, verified, next, clear });
      return;
    }
    // Spent before the sign-in, outside its transaction, so a refused
    // sign-in still uses the assertion up: a replay never gets a second try.
    if (!await store.burnCloudBridgeAssertion(claims.jti, new Date((claims.exp + CLOUD_BRIDGE_SKEW_SECONDS) * 1_000))) {
      await cloudBridgeRefused(response, "replayed", { kid: claims.kid, verified, next, clear });
      return;
    }
    let result: Awaited<ReturnType<IdentityStore["bridgeSignIn"]>>;
    try {
      result = await store.bridgeSignIn({
        userId: claims.sub,
        organizationId: claims.orgId,
        workspaceId: claims.workspaceId,
        authTime: claims.authTime,
        authMethod: claims.authMethod,
        jti: claims.jti,
        maxAuthAgeSeconds: bridge.maxAuthAgeSeconds,
        skewSeconds: CLOUD_BRIDGE_SKEW_SECONDS,
      });
    } catch (error) {
      if (!(error instanceof IdentityError)) throw error;
      const reason = error.code.startsWith("cloud_bridge_") ? error.code.slice("cloud_bridge_".length) : null;
      if (reason && (CLOUD_BRIDGE_ACCOUNT_REASONS as readonly string[]).includes(reason)) {
        await cloudBridgeRefused(response, reason as CloudBridgeAccountReason, { kid: claims.kid, verified, next, clear });
        return;
      }
      sendHtml(response, error.status, messagePage({
        title: error.code === "not_ready" ? "Almost ready" : "Unable to sign in",
        message: error.message,
        back: `/login?next=${encodeURIComponent(next)}`,
      }), clear);
      return;
    }
    redirect(response, 303, next, [sessionCookie(result.tokens), ...clear]);
  }

  async function handle(
    request: IncomingMessage,
    response: ServerResponse,
    path: string,
    publicPath: string,
    url: URL,
    helpers: IdentityRouteHelpers,
  ): Promise<boolean> {
    const method = request.method ?? "GET";

    // ---- sign-in page ------------------------------------------------------
    if (method === "GET" && publicPath === "/login") {
      const next = safeNextPath(url.searchParams.get("next"));
      const invite = inviteParam(url.searchParams.get("invite"));
      const inviteBanner = await banner(invite ?? (url.searchParams.has("invite") ? "invalid" : null));
      // An open invite for an address with no password yet, and in no other
      // organization: choose one here, with no emailed link (SMTP off or
      // failing makes no difference). Anyone else signs in instead.
      const inviteSetPassword = passwordRoutes && inviteBanner?.kind === "valid" && inviteBanner.organizationId &&
        await passwordRoutes.inviteSetPasswordOffered(inviteBanner.email, inviteBanner.organizationId)
        ? { minLength: PASSWORD_MIN_LENGTH }
        : null;
      const microsoftHere = microsoftFor(request, helpers);
      let microsoftHandoff: { url: string; host: string } | null = null;
      if (microsoft && !microsoftHere && invite && inviteBanner?.kind === "valid") {
        const site = config.microsoftSiteOrigins.find((origin) => helpers.browserOrigins.includes(origin));
        if (site) {
          const query = new URLSearchParams({ next, invite });
          microsoftHandoff = { url: `${site}/login?${query}`, host: new URL(site).host };
        }
      }
      const started = await controlStore.startDeviceAuthorization(DASHBOARD_DEVICE_CLIENT, null, { reserved: true });
      const cookies = [setCookie(
        DEVICE_COOKIE,
        started.deviceCode,
        "/login",
        Math.max(1, Math.floor((Date.parse(started.expiresAt) - now()) / 1_000)),
      )];
      sendHtml(response, 200, loginPage({
        next,
        invite,
        banner: inviteBanner,
        inviteSetPassword,
        oidc: oidc ? { displayName: oidc.config.displayName } : null,
        microsoft: microsoftHere ? { displayName: microsoftHere.config.displayName } : null,
        microsoftHandoff,
        emailLogin,
        password: passwordRoutes !== null,
        passwordLinks: passwordRoutes?.selfService ? passwordPageLinks(request, helpers, next, invite) : null,
        setupKey: passwordRoutes ? await passwordRoutes.setupKeyOffered() : false,
        // Only a password or setup-key form can produce these redirects.
        notice: passwordRoutes === null
          ? null
          : url.searchParams.get("error") === "invalid_credentials"
            ? { kind: "error", text: "Incorrect email or password." }
            : url.searchParams.get("error") === "setup_key_invalid"
              ? { kind: "error", text: "That setup key is not valid. It works once, for 24 hours, and only before the administrator first signs in." }
              : null,
        userCode: started.userCode,
        pollIntervalMs: Math.max(1, started.intervalSeconds) * 1_000,
        coBrand,
      }), cookies, loginCsp);
      return true;
    }

    // ---- signed in, but in no organization yet -----------------------------
    if (publicPath === ORGANIZATION_SETUP_PATH && (method === "GET" || method === "POST")) {
      await organizationSetup(request, response, url, helpers);
      return true;
    }

    // ---- OIDC and Microsoft ------------------------------------------------------
    for (const provider of providers) {
      if (method === "GET" && publicPath === `/login/${provider.slug}/start`) {
        await providerStart(request, response, url, helpers, provider);
        return true;
      }
      if (method === "GET" && publicPath === `/login/${provider.slug}/callback`) {
        if (!provider.client || (provider.slug === "microsoft" && !microsoftFor(request, helpers))) return false;
        await providerCallback(request, response, url, provider);
        return true;
      }
    }

    // ---- session bridge from Agent Relay Cloud ------------------------------------
    // Off answers 404 like an unknown route. The consume route is a cross-site
    // form post by design: it checks Cloud's exact Origin itself, not the
    // same-origin rule of this deployment's own forms.
    if (path === "/api/v1/auth/cloud-bridge/start" && method === "GET") {
      if (!config.cloudBridge) return false;
      cloudBridgeStart(request, response, url);
      return true;
    }
    if (path === "/api/v1/auth/cloud-bridge/consume" && method === "POST") {
      if (!config.cloudBridge) return false;
      await cloudBridgeConsume(request, response);
      return true;
    }

    // ---- password form (the /login page) ---------------------------------------
    // Lets CLI login (/cloud/api/v1/cli/login) and Desktop browser login,
    // which both land on /login, work with SELFHOST_SIGNIN_METHODS=password.
    if (method === "POST" && publicPath === "/login/password") {
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request);
      const next = safeNextPath(form.get("next"));
      const invite = inviteParam(form.get("invite"));
      const back = `/login?next=${encodeURIComponent(next)}${invite ? `&invite=${encodeURIComponent(invite)}` : ""}`;
      try {
        const result = await passwordRoutes.formLogin(request, {
          email: form.get("email") ?? "",
          password: form.get("password") ?? "",
          invite,
        }, helpers.siteBaseUrl(request));
        if (!result) {
          redirect(response, 303, `${back}&error=invalid_credentials`);
          return true;
        }
        if (isChangeRequired(result)) {
          sendHtml(response, 200, choosePasswordPage({
            kind: "temporary",
            email: result.email,
            secret: (form.get("password") ?? "").slice(0, 1_024),
            next,
            minLength: PASSWORD_MIN_LENGTH,
          }));
          return true;
        }
        redirect(response, 303, next, [sessionCookie(result.tokens)]);
      } catch (error) {
        if (askForOrganization(response, error, error instanceof PasswordOrganizationRequired ? error.proof : null, next)) return true;
        signInErrorPage(response, error, back);
      }
      return true;
    }

    // ---- invite link: choose a first password (no email) ------------------------
    if (method === "POST" && publicPath === "/login/password/invite") {
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request);
      const next = safeNextPath(form.get("next"));
      const invite = inviteParam(form.get("invite"));
      const back = `/login?next=${encodeURIComponent(next)}${invite ? `&invite=${encodeURIComponent(invite)}` : ""}`;
      try {
        const result = await passwordRoutes.formCompleteInvite(request, {
          invite: invite ?? "",
          email: form.get("email"),
          password: form.get("password") ?? "",
        }, helpers.siteBaseUrl(request));
        if (result.joined) log("member joined", { via: result.joined.via, role: result.joined.role, domain: emailDomain(result.email) });
        redirect(response, 303, next, [sessionCookie(result.tokens)]);
      } catch (error) {
        const known = identityErrorResponse(error);
        if (!known) throw error;
        // A rejected password (policy, breach list) keeps the invite usable.
        const described = known.status === 400 && invite ? await store.describeInvitation(invite) : null;
        if (described && invite) {
          sendHtml(response, 400, invitePasswordPage({
            invite,
            email: described.email,
            organizationName: described.organizationName,
            next,
            minLength: PASSWORD_MIN_LENGTH,
            notice: { kind: "error", text: known.body.message },
          }));
          return true;
        }
        sendHtml(response, known.status, messagePage({
          title: known.status === 410 ? "Invite unavailable" : "Unable to continue",
          message: known.body.message,
          back,
        }));
      }
      return true;
    }

    // ---- temporary password: choose a new one (the /login form's second step) ---
    if (method === "POST" && publicPath === "/login/password/change") {
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request, CHOOSE_PASSWORD_FORM_MAX_BYTES);
      const next = safeNextPath(form.get("next"));
      const back = `/login?next=${encodeURIComponent(next)}`;
      const email = (form.get("email") ?? "").slice(0, 320);
      const current = (form.get("current") ?? "").slice(0, 1_024);
      // Checked before the temporary password is spent: a mistyped new
      // password must not lock the user out.
      if (form.get("confirm") !== form.get("password")) {
        sendHtml(response, 400, choosePasswordPage({ kind: "temporary", email, secret: current, next, minLength: PASSWORD_MIN_LENGTH, notice: { kind: "error", text: PASSWORDS_DO_NOT_MATCH } }));
        return true;
      }
      try {
        const result = await passwordRoutes.formChangeTemporary(request, { email, current, password: form.get("password") ?? "" }, helpers.siteBaseUrl(request));
        if (!result) {
          redirect(response, 303, `${back}&error=invalid_credentials`);
          return true;
        }
        redirect(response, 303, next, [sessionCookie(result.tokens)]);
      } catch (error) {
        const known = identityErrorResponse(error);
        if (known?.status === 400) {
          sendHtml(response, 400, choosePasswordPage({ kind: "temporary", email, secret: current, next, minLength: PASSWORD_MIN_LENGTH, notice: { kind: "error", text: known.body.message } }));
          return true;
        }
        signInErrorPage(response, error, back);
      }
      return true;
    }

    // ---- first-time setup key (the /login form) ----------------------------------
    // Step one (setup_key only) checks the key and asks for a password; step
    // two (setup_key and password) spends the key, sets the password and
    // signs in. No session exists before the password is set.
    if (method === "POST" && publicPath === "/login/setup") {
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request, CHOOSE_PASSWORD_FORM_MAX_BYTES);
      const next = safeNextPath(form.get("next"));
      const back = `/login?next=${encodeURIComponent(next)}`;
      const key = (form.get("setup_key") ?? "").slice(0, 256);
      const password = form.get("password");
      try {
        if (password === null) {
          const checked = await passwordRoutes.formCheckSetupKey(request, key);
          if (!checked) {
            redirect(response, 303, `${back}&error=setup_key_invalid`);
            return true;
          }
          sendHtml(response, 200, choosePasswordPage({ kind: "setup_key", email: checked.email, secret: key, next, minLength: PASSWORD_MIN_LENGTH }));
          return true;
        }
        // Checked before the setup key is spent: a mistyped new password
        // must not lock the administrator out. The key is only checked (as in
        // step one), never spent, and the page names the administrator only
        // for a live key.
        if (form.get("confirm") !== password) {
          const checked = await passwordRoutes.formCheckSetupKey(request, key);
          if (!checked) {
            redirect(response, 303, `${back}&error=setup_key_invalid`);
            return true;
          }
          sendHtml(response, 400, choosePasswordPage({
            kind: "setup_key",
            email: checked.email,
            secret: key,
            next,
            minLength: PASSWORD_MIN_LENGTH,
            notice: { kind: "error", text: PASSWORDS_DO_NOT_MATCH },
          }));
          return true;
        }
        const result = await passwordRoutes.formCompleteSetupKey(request, { key, password });
        if (!result) {
          redirect(response, 303, `${back}&error=setup_key_invalid`);
          return true;
        }
        redirect(response, 303, next, [sessionCookie(result.tokens)]);
      } catch (error) {
        const known = identityErrorResponse(error);
        if (known?.status === 400) {
          sendHtml(response, 400, choosePasswordPage({
            kind: "setup_key",
            email: config.bootstrap?.adminEmail ?? config.bootstrap?.adminEmails[0] ?? "",
            secret: key,
            next,
            minLength: PASSWORD_MIN_LENGTH,
            notice: { kind: "error", text: known.body.message },
          }));
          return true;
        }
        signInErrorPage(response, error, back);
      }
      return true;
    }

    // ---- emailed password links (token in the URL fragment) ----------------------
    if (publicPath === "/login/password/verify" || publicPath === "/login/password/reset") {
      const kind = publicPath === "/login/password/verify" ? "verify" as const : "reset" as const;
      if (method !== "GET" && method !== "POST") return false;
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (method === "GET") {
        sendHtml(response, 200, passwordLinkPage({ kind, minLength: PASSWORD_MIN_LENGTH, emailReset: passwordRoutes.selfService }));
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to continue", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request);
      const site = helpers.siteBaseUrl(request);
      const token = (form.get("token") ?? "").slice(0, 256);
      const password = form.get("password") ?? "";
      if (kind === "reset" && !token && !passwordRoutes.selfService) {
        sendHtml(response, 404, messagePage({
          title: "Email is not configured",
          message: "This installation cannot email reset links. Ask an owner or admin of your organization for a password reset link.",
        }));
        return true;
      }
      if (kind === "reset" && !token) {
        passwordRoutes.formResetRequest(request, form.get("email") ?? "", site);
        sendHtml(response, 200, messagePage({
          title: "Check your email",
          kind: "ok",
          message: "If that address has a password here, we've sent it a reset link. It works once and expires in 30 minutes. If no email arrives, ask an owner or admin of your organization for a password reset link.",
        }));
        return true;
      }
      try {
        if (kind === "verify") {
          const result = await passwordRoutes.formCompleteRegistration(request, { token, password }, site);
          redirect(response, 303, "/", [sessionCookie(result.tokens)]);
        } else {
          await passwordRoutes.formCompleteReset(request, { token, password }, site);
          sendHtml(response, 200, messagePage({
            title: "Password changed",
            kind: "ok",
            message: "Your password was changed and every session was signed out. Sign in with the new password.",
          }), [clearCookie(SESSION_COOKIE, "/cloud")]);
        }
      } catch (error) {
        const known = identityErrorResponse(error);
        if (!known) throw error;
        // A rejected password (policy, breach list) keeps the link usable:
        // render the form again with the token in it.
        if (known.status === 400) {
          sendHtml(response, 400, passwordLinkPage({ kind, token, minLength: PASSWORD_MIN_LENGTH, notice: { kind: "error", text: known.body.message } }));
        } else {
          sendHtml(response, known.status, messagePage({
            title: known.status === 410 ? "Link expired" : "Unable to continue",
            message: known.body.message,
            back: kind === "reset" ? "/login/password/reset" : "/login",
          }));
        }
      }
      return true;
    }

    // ---- email sign-in links ---------------------------------------------------
    if (method === "POST" && publicPath === "/login/email") {
      if (!emailLogin) {
        disabledMethod(response, "email_link");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      const form = await formBody(request);
      const next = safeNextPath(form.get("next"));
      const invite = inviteParam(form.get("invite"));
      const email = (form.get("email") ?? "").trim().toLowerCase().slice(0, 320);
      const back = `/login?next=${encodeURIComponent(next)}${invite ? `&invite=${encodeURIComponent(invite)}` : ""}`;
      if (limited(`email-ip:${limiterKey(clientIp(request))}`, RATE.emailPerIp) || limited(`email-addr:${email}`, RATE.emailPerAddress)) {
        sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in emails were requested. Try again in a few minutes.", back }));
        return true;
      }
      const token = await store.createEmailLogin({ email, inviteToken: invite, next });
      if (token) {
        try {
          await mailer!.send(signInEmail({
            to: email,
            url: `${helpers.siteBaseUrl(request)}/login/email/verify?token=${encodeURIComponent(token)}`,
            siteName: new URL(helpers.siteBaseUrl(request)).host,
          }));
        } catch (error) {
          log("sign-in email failed", { domain: emailDomain(email), error: error instanceof Error ? error.message : String(error) });
        }
      }
      // The same answer whether or not the address may sign in.
      sendHtml(response, 200, messagePage({
        title: "Check your email",
        kind: "ok",
        message: `If ${email || "that address"} can sign in here, we've sent it a sign-in link. It works once and expires in 15 minutes.`,
        back,
      }));
      return true;
    }

    if (method === "GET" && publicPath === "/login/email/verify") {
      if (!emailLogin) {
        disabledMethod(response, "email_link");
        return true;
      }
      const token = url.searchParams.get("token") ?? "";
      const email = await store.peekEmailLogin(token);
      if (!email) {
        sendHtml(response, 410, messagePage({ title: "Link expired", message: "This sign-in link has expired or was already used. Request a new one." }));
        return true;
      }
      // A confirmation click, so mail scanners that prefetch links don't spend it.
      sendHtml(response, 200, confirmEmailPage({ email, token }));
      return true;
    }

    if (method === "POST" && publicPath === "/login/email/verify") {
      if (!emailLogin) {
        disabledMethod(response, "email_link");
        return true;
      }
      if (!sameOriginForm(request, helpers)) {
        sendHtml(response, 403, messagePage({ title: "Unable to sign in", message: "Cross-origin request refused." }));
        return true;
      }
      if (limited(`email-verify:${limiterKey(clientIp(request))}`, RATE.verify)) {
        sendHtml(response, 429, messagePage({ title: "Too many attempts", message: "Too many sign-in attempts. Try again in a few minutes." }));
        return true;
      }
      const form = await formBody(request);
      const consumed = await store.consumeEmailLogin(form.get("token") ?? "");
      if (!consumed) {
        sendHtml(response, 410, messagePage({ title: "Link expired", message: "This sign-in link has expired or was already used. Request a new one." }));
        return true;
      }
      try {
        const result = await store.signIn({
          email: consumed.email,
          name: null,
          signupSource: signupSourceFromNext(consumed.next),
          inviteTokenHash: consumed.inviteTokenHash,
          method: "email",
          emailVerified: true,
          beforePersonalOrganization: () => {
            if (limited(`personal-org-addr:${consumed.email}`, RATE.personalOrgPerAddress) || limited(`personal-org-ip:${limiterKey(clientIp(request))}`, RATE.personalOrgPerIp)) {
              throw new IdentityError(429, "rate_limited", "Too many new organizations were created. Try again later.");
            }
          },
        });
        if (result.joined) log("member joined", { via: result.joined.via, role: result.joined.role, domain: emailDomain(result.email) });
        redirect(response, 303, safeNextPath(consumed.next), [sessionCookie(result.tokens)]);
      } catch (error) {
        if (askForOrganization(response, error, {
          kind: "identity", method: "email", name: null, emailVerified: true, signupSource: signupSourceFromNext(consumed.next),
        }, safeNextPath(consumed.next))) return true;
        signInErrorPage(response, error, "/login");
      }
      return true;
    }

    // ---- API: public login configuration (no auth, no secrets) -----------------
    if (method === "GET" && path === "/api/v1/auth/login-config") {
      sendJson(response, 200, {
        methods: signinMethods,
        oidc: oidc ? { displayName: oidc.config.displayName } : null,
        microsoft: microsoftFor(request, helpers) ? { displayName: microsoft!.config.displayName } : null,
        logo_url: config.logoUrl,
        // Shown beside the logo, so it is only public once a logo is set.
        org_name: config.logoUrl ? config.loginOrgName : null,
        // Whether only some email domains may join (never the list itself).
        allowed_domain_hint: config.autoJoinDomains.length > 0 || (oidc?.config.allowedDomains.length ?? 0) > 0,
        password_policy: passwordRoutes ? { min_length: PASSWORD_MIN_LENGTH, max_length: PASSWORD_MAX_LENGTH } : null,
        // Register and reset (emailed links) are available: SMTP is configured.
        password_self_service: passwordRoutes?.selfService ?? false,
        // An invite link lets its address choose a first password with no
        // email (POST /api/v1/auth/password/invite), and owners and admins can
        // create a copyable reset link. Absent on an older relaycontrol.
        invite_password_setup: passwordRoutes !== null,
        password_reset_links: passwordRoutes !== null,
        // Show the "First-time setup: enter setup key" field (POST
        // /api/v1/auth/password/setup-key): a key is live and the bootstrap
        // admin has never signed in.
        setup_key: passwordRoutes ? await passwordRoutes.setupKeyOffered() : false,
        // POST /api/v1/auth/enrollment/token is served (docs/identity.md,
        // "Desktop enrollment keys"); an installer falls back to the device
        // flow when this is absent.
        enrollment_keys: true,
        // A signed-in person may mint their own single-use key at POST
        // /api/v1/me/enrollment-keys ("Member self-mint").
        enrollment_self_mint: input.enrollmentSelfMint !== false,
      });
      return true;
    }

    // ---- API: email + password sign-in --------------------------------------------
    if (path.startsWith(PASSWORD_PATH_PREFIX)) {
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (await passwordRoutes.handle(request, response, path, helpers)) return true;
    }

    // ---- API: sign-in methods (for the dashboard) ------------------------------
    if (method === "GET" && path === "/api/v1/auth/methods") {
      const auth = await helpers.authenticate(request);
      void auth;
      sendJson(response, 200, {
        oidc: oidc ? { displayName: oidc.config.displayName, allowedDomains: oidc.config.allowedDomains } : null,
        microsoft: microsoftFor(request, helpers) ? { displayName: microsoft!.config.displayName } : null,
        emailLink: emailLogin,
        password: passwordRoutes !== null,
        passwordSelfService: passwordRoutes?.selfService ?? false,
        temporaryPasswords: passwordRoutes !== null,
        // An invite link lets its address choose a first password, no email.
        invitePasswordSetup: passwordRoutes !== null,
        // POST .../memberships/{userId}/password-reset-link is served.
        passwordResetLinks: passwordRoutes !== null,
        // POST /api/v1/me/password: a signed-in person changes their own password.
        passwordChange: passwordRoutes !== null,
        inviteEmail: mailer !== null,
        autoJoinDomains: config.autoJoinDomains,
        inviteTtlHours: Math.round(config.inviteTtlMs / 3_600_000),
      });
      return true;
    }

    // ---- API: change your own password (signed in, no email involved) ------------------
    if (path === "/api/v1/me/password" && passwordRoutes) {
      if (method !== "POST") throw new IdentityHttpError(405, "method_not_allowed", "Use POST");
      const auth = await helpers.authenticate(request);
      if (auth.kind !== "user") throw new IdentityHttpError(403, "forbidden", "Sign in as a person to change a password");
      if (!helpers.bearer(request) && !cookieRequestAllowed(request, helpers.browserOrigins)) {
        throw new IdentityHttpError(403, "csrf_rejected", "Cross-origin request refused");
      }
      // An account action: only the dashboard's account session carries it.
      if (!auth.principal.scopes.includes(ACCOUNT_SCOPE) || auth.principal.pendingHandoff || auth.principal.handoff) {
        throw new IdentityHttpError(403, "reauthentication_required", "Sign in to the dashboard to change your password");
      }
      const body = parseBody(OwnPasswordChange, await helpers.requestObject(request));
      if (limited(`password-change:${auth.principal.userId}`, RATE.passwordChange)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many password changes. Try again later.");
      }
      const revoked = await passwordRoutes.changeOwnPassword(request, {
        userId: auth.principal.userId,
        email: auth.principal.email,
        tokenFamilyId: auth.principal.tokenFamilyId,
        currentPassword: body.currentPassword,
        newPassword: body.newPassword,
      }, helpers.siteBaseUrl(request));
      sendJson(response, 200, { status: "password_changed", revoked });
      return true;
    }

    // ---- API: self-serve organizations (multi mode) -------------------------------
    // The bootstrap bearer (and single mode) fall through to the operator
    // route in app.ts. A signed-in user creates an organization they own,
    // with a Default workspace, when the installation allows it.
    if (path === "/api/v1/organizations" && method === "POST" && config.tenancy.mode === "multi") {
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind === "bootstrap") return false;
      if (!helpers.bearer(request) && !cookieRequestAllowed(request, helpers.browserOrigins)) {
        throw new IdentityHttpError(403, "csrf_rejected", "Cross-origin request refused");
      }
      // Creating an organization is an account action: only the browser
      // account session carries it, never a CLI, Desktop or legacy token.
      if (!auth.principal.scopes.includes(ACCOUNT_SCOPE) || auth.principal.pendingHandoff || auth.principal.handoff) {
        throw new IdentityHttpError(403, "reauthentication_required", "Sign in to the dashboard to create an organization");
      }
      const body = parseBody(OrganizationCreate, await helpers.requestObject(request));
      if (limited(`organization-user:${auth.principal.userId}`, RATE.organizationPerUser) || limited(`organization-ip:${limiterKey(clientIp(request))}`, RATE.organizationPerIp)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many new organizations were created. Try again later.");
      }
      const created = await store.createOrganizationForUser({
        userId: auth.principal.userId,
        email: auth.principal.email,
        name: body.name,
      });
      sendJson(response, 201, created);
      return true;
    }

    // ---- API: installation settings (bootstrap bearer only) ------------------------
    if (path === "/api/v1/installation/settings" && (method === "GET" || method === "PATCH")) {
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind !== "bootstrap") throw new IdentityHttpError(403, "forbidden", "Bootstrap token required");
      if (method === "GET") {
        sendJson(response, 200, await store.installationSettings());
        return true;
      }
      if (limited("installation-settings", RATE.settings)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many settings changes. Try again later.");
      }
      const patch = parseBody(InstallationSettingsPatch, await helpers.requestObject(request));
      const settings = await store.updateInstallationSettings(patch);
      const organizationId = await store.bootstrapOrganizationId();
      if (organizationId) {
        await store.audit({
          organizationId,
          actor: { kind: "bootstrap" },
          action: "installation.settings",
          target: JSON.stringify(patch),
        });
      }
      sendJson(response, 200, settings);
      return true;
    }

    // ---- API: session bridge windows (bootstrap bearer only) ------------------------
    // Which moved organizations may bridge, and until when. 404 while the
    // bridge is off, like its browser routes.
    if (path === "/api/v1/installation/cloud-bridge/organizations" && method === "GET") {
      if (!config.cloudBridge) return false;
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind !== "bootstrap") throw new IdentityHttpError(403, "forbidden", "Bootstrap token required");
      sendJson(response, 200, { organizations: await store.listCloudBridgeOrganizations() });
      return true;
    }
    const bridgeOrganization = /^\/api\/v1\/installation\/cloud-bridge\/organizations\/([^/]+)$/.exec(path);
    if (bridgeOrganization && (method === "PUT" || method === "DELETE")) {
      if (!config.cloudBridge) return false;
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind !== "bootstrap") throw new IdentityHttpError(403, "forbidden", "Bootstrap token required");
      if (limited("installation-cloud-bridge", RATE.settings)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many settings changes. Try again later.");
      }
      let organizationId: string;
      try {
        organizationId = decodeURIComponent(bridgeOrganization[1]!);
      } catch {
        throw new IdentityHttpError(404, "not_found", "Organization not found");
      }
      if (method === "DELETE") {
        if (!await store.removeCloudBridgeOrganization(organizationId)) {
          throw new IdentityHttpError(404, "not_found", "No bridge window for this organization");
        }
        response.writeHead(204, { "cache-control": "no-store" });
        response.end();
        return true;
      }
      const body = parseBody(CloudBridgeWindow, await helpers.requestObject(request));
      sendJson(response, 200, await store.setCloudBridgeOrganization({
        organizationId,
        opensAt: body.opensAt ? new Date(body.opensAt) : null,
        closesAt: new Date(body.closesAt),
        setBy: body.setBy,
      }));
      return true;
    }

    // ---- API: first-time setup key (bootstrap bearer only) --------------------------
    // Mints a fresh one-time key for the bootstrap admin, returned once, and
    // revokes any earlier one (including SELFHOST_SETUP_KEY). For when the
    // configured key expired or none was configured.
    if (path === "/api/v1/installation/setup-key" && method === "POST") {
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind !== "bootstrap") throw new IdentityHttpError(403, "forbidden", "Bootstrap token required");
      if (!passwordRoutes) {
        disabledMethod(response, "password");
        return true;
      }
      if (limited("installation-setup-key", RATE.settings)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many setup keys were minted. Try again later.");
      }
      const minted = await passwordRoutes.mintSetupKey();
      sendJson(response, 201, { setupKey: minted.setupKey, email: minted.email, expiresAt: minted.expiresAt.toISOString() });
      return true;
    }

    // ---- API: temporary password for a member -----------------------------------------
    const memberTemporary = /^\/api\/v1\/organizations\/([^/]+)\/memberships\/([^/]+)\/temporary-password$/.exec(path);
    if (memberTemporary) {
      if (method !== "POST") throw new IdentityHttpError(405, "method_not_allowed", "Use POST");
      const organizationId = decodeURIComponent(memberTemporary[1]!);
      const userId = decodeURIComponent(memberTemporary[2]!);
      const auth = await helpers.organizationAccess(request, organizationId, true);
      if (!helpers.bearer(request) && !cookieRequestAllowed(request, helpers.browserOrigins)) {
        throw new IdentityHttpError(403, "csrf_rejected", "Cross-origin request refused");
      }
      const ttlMs = temporaryPasswordTtlMs(await helpers.requestObject(request));
      if (auth.kind === "user" && limited(`temporary-password:${auth.principal.userId}`, RATE.invite)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many temporary passwords. Try again later.");
      }
      const member = await store.memberForTemporaryPassword(organizationId, userId);
      if (!member) throw new IdentityHttpError(404, "membership_not_found", "That person is not a member of this organization.");
      temporaryPasswordAllowed(auth, member.role);
      const issued = await issueTemporaryPassword({ organizationId, email: member.email, auth, ttlMs, target: `user=${userId}` });
      sendJson(response, 201, { userId, email: member.email, temporaryPassword: issued.password, expiresAt: issued.expiresAt });
      return true;
    }

    // ---- API: password reset link for a member (no email) ------------------------------
    // The member opens it and chooses a new password themselves; completing it
    // revokes every session, as an emailed reset does.
    const memberResetLink = /^\/api\/v1\/organizations\/([^/]+)\/memberships\/([^/]+)\/password-reset-link$/.exec(path);
    if (memberResetLink) {
      if (method !== "POST") throw new IdentityHttpError(405, "method_not_allowed", "Use POST");
      let organizationId: string;
      let userId: string;
      try {
        organizationId = decodeURIComponent(memberResetLink[1]!);
        userId = decodeURIComponent(memberResetLink[2]!);
      } catch {
        throw new IdentityHttpError(400, "invalid_request", "Malformed organization or user id in the path.");
      }
      const auth = await helpers.organizationAccess(request, organizationId, true);
      if (!helpers.bearer(request) && !cookieRequestAllowed(request, helpers.browserOrigins)) {
        throw new IdentityHttpError(403, "csrf_rejected", "Cross-origin request refused");
      }
      if (!passwordRoutes) {
        throw new IdentityHttpError(404, "signin_method_disabled", "Password sign-in is not enabled on this installation.");
      }
      if (auth.kind === "user" && limited(`password-reset-link:${auth.principal.userId}`, RATE.invite)) {
        throw new IdentityHttpError(429, "rate_limited", "Too many reset links. Try again later.");
      }
      const member = await store.memberForTemporaryPassword(organizationId, userId);
      if (!member) throw new IdentityHttpError(404, "membership_not_found", "That person is not a member of this organization.");
      // The same rules as a temporary password: owners for anyone, admins only
      // for a member, the dashboard's account session, and never for someone
      // who also belongs to another organization.
      temporaryPasswordAllowed(auth, member.role, "create a password reset link");
      if (await store.otherOrganizationCount(organizationId, member.email) > 0) {
        throw new IdentityHttpError(409, "member_of_other_organizations", "That person also belongs to another organization here, so only they can reset their password.");
      }
      const issued = await passwordRoutes.issueResetLink({
        userId,
        organizationId,
        email: member.email,
        site: helpers.siteBaseUrl(request),
        ...(auth.kind === "user" ? { issuerUserId: auth.principal.userId } : {}),
      });
      // Never the link or its token.
      await store.audit({
        organizationId,
        actor: auth.kind === "user" ? { kind: "user", userId: auth.principal.userId } : { kind: "bootstrap" },
        action: "password.reset_link.create",
        target: `user=${userId} ${member.email} expires=${issued.expiresAt.toISOString()}`,
      });
      sendJson(response, 201, { userId, email: member.email, resetUrl: issued.url, expiresAt: issued.expiresAt.toISOString() });
      return true;
    }

    // ---- API: operator-assigned auto-join domains (DG-002) ------------------------
    // Assigning a domain lets every verified address at it join the
    // organization, so only the installation operator (bootstrap bearer) may
    // do it; organization owners get 403. Members may read the list.
    const domainList = /^\/api\/v1\/organizations\/([^/]+)\/domains$/.exec(path);
    const domainItem = /^\/api\/v1\/organizations\/([^/]+)\/domains\/([^/]+)$/.exec(path);
    if (domainList && method === "GET") {
      const organizationId = decodeURIComponent(domainList[1]!);
      await helpers.organizationAccess(request, organizationId);
      sendJson(response, 200, { organizationId, domains: await store.listDomains(organizationId) });
      return true;
    }
    if (domainItem && (method === "PUT" || method === "DELETE")) {
      const organizationId = decodeURIComponent(domainItem[1]!);
      const auth = await helpers.authenticateWithBootstrap(request);
      if (auth.kind !== "bootstrap") {
        throw new IdentityHttpError(403, "forbidden", "Only the installation operator (bootstrap token) can assign auto-join domains");
      }
      if (config.tenancy.mode === "single") {
        // Single mode: SELFHOST_AUTO_JOIN_DOMAINS is the authority and each
        // bootstrap pass rewrites these rows to match it (DG-004).
        throw new IdentityHttpError(409, "domains_managed_by_env", "SELFHOST_TENANCY=single: set SELFHOST_AUTO_JOIN_DOMAINS and restart to change auto-join domains");
      }
      const domain = decodeURIComponent(domainItem[2]!);
      if (method === "PUT") {
        const assigned = await store.assignDomain({ organizationId, domain, actor: { kind: "bootstrap" } });
        sendJson(response, assigned.created ? 201 : 200, { organizationId, domain: assigned.domain });
        return true;
      }
      const removed = await store.removeDomain({ organizationId, domain, actor: { kind: "bootstrap" } });
      if (!removed) throw new IdentityHttpError(404, "domain_not_found", "That domain is not assigned to this organization");
      response.statusCode = 204;
      response.end();
      return true;
    }

    // ---- API: invitations ----------------------------------------------------------
    const collection = /^\/api\/v1\/organizations\/([^/]+)\/invitations$/.exec(path);
    const item = /^\/api\/v1\/organizations\/([^/]+)\/invitations\/([^/]+)$/.exec(path);
    const link = /^\/api\/v1\/organizations\/([^/]+)\/invitations\/([^/]+)\/link$/.exec(path);
    const inviteTemporary = /^\/api\/v1\/organizations\/([^/]+)\/invitations\/([^/]+)\/temporary-password$/.exec(path);
    if (!collection && !item && !link && !inviteTemporary) return false;
    const organizationId = decodeURIComponent((collection ?? item ?? link ?? inviteTemporary)![1]!);
    const mutating = method !== "GET";
    const auth = await helpers.organizationAccess(request, organizationId, true);
    // A bodiless DELETE carries no content type; its Origin must still match.
    const csrfOk = method === "DELETE"
      ? sameOriginForm(request, helpers)
      : cookieRequestAllowed(request, helpers.browserOrigins);
    if (mutating && !helpers.bearer(request) && !csrfOk) {
      throw new IdentityHttpError(403, "csrf_rejected", "Cross-origin request refused");
    }
    if (mutating && auth.kind === "user" && limited(`invite:${auth.principal.userId}`, RATE.invite)) {
      throw new IdentityHttpError(429, "rate_limited", "Too many invitation changes. Try again later.");
    }
    if (collection && method === "GET") {
      sendJson(response, 200, { invitations: await store.listInvitations(organizationId) });
      return true;
    }
    if (collection && method === "POST") {
      const body = await helpers.requestObject(request);
      const email = typeof body.email === "string" ? body.email : "";
      const role = typeof body.role === "string" ? body.role : "member";
      if (!isRole(role)) {
        throw new IdentityHttpError(400, "invalid_request", ROLE_INVALID);
      }
      // temporaryPassword: true also sets a temporary password for the
      // invitee (returned once), so a copied invite link works without email.
      const temporary = body.temporaryPassword === true;
      if (body.temporaryPassword !== undefined && typeof body.temporaryPassword !== "boolean") {
        throw new IdentityHttpError(400, "invalid_request", "temporaryPassword must be a boolean");
      }
      let ttlMs = TEMPORARY_PASSWORD_TTL_MS;
      if (temporary) {
        if (!passwordRoutes) throw new IdentityHttpError(404, "signin_method_disabled", "Password sign-in is not enabled on this installation.");
        temporaryPasswordAllowed(auth, role);
        ttlMs = temporaryPasswordTtlMs(body.expiresInHours === undefined ? {} : { expiresInHours: body.expiresInHours });
        if (await store.otherOrganizationCount(organizationId, email) > 0) {
          throw new IdentityHttpError(409, "member_of_other_organizations", "That person also belongs to another organization here, so only they can change their password.");
        }
      }
      const created = await store.createInvitation({ organizationId, email, role, actor: actorFor(auth) });
      // The invite this one replaced loses its temporary password too.
      if (passwordRoutes) await passwordRoutes.revokeTemporaryPasswords(organizationId, created.invitation.email);
      const issued = temporary
        ? await issueTemporaryPassword({
          organizationId,
          email: created.invitation.email,
          auth,
          // Never outlives the invite it lets the person accept.
          ttlMs: Math.min(ttlMs, Date.parse(created.invitation.expiresAt) - now()),
          target: `invitation=${created.invitation.id}`,
        })
        : null;
      const emailDelivery = await sendInvite(created.invitation, created.token, organizationId, auth);
      sendJson(response, 201, {
        invitation: created.invitation,
        inviteUrl: inviteUrl(created.token),
        emailDelivery,
        ...(issued ? { temporaryPassword: issued.password, temporaryPasswordExpiresAt: issued.expiresAt } : {}),
      });
      return true;
    }
    if (item && method === "DELETE") {
      const id = decodeURIComponent(item[2]!);
      const invitation = await store.invitationById(organizationId, id);
      await store.revokeInvitation({ organizationId, id, actor: actorFor(auth) });
      // A canceled invite's temporary password stops working too.
      if (invitation && passwordRoutes) await passwordRoutes.revokeTemporaryPasswords(organizationId, invitation.email);
      sendJson(response, 200, { revoked: true });
      return true;
    }
    if (inviteTemporary && method === "POST") {
      const id = decodeURIComponent(inviteTemporary[2]!);
      const ttlMs = temporaryPasswordTtlMs(await helpers.requestObject(request));
      const invitation = await store.invitationById(organizationId, id);
      if (!invitation) throw new IdentityHttpError(404, "invitation_not_found", "Invitation not found");
      if (invitation.status !== "pending") {
        throw new IdentityHttpError(409, `invitation_${invitation.status}`, "Only an open invite can get a temporary password.");
      }
      temporaryPasswordAllowed(auth, invitation.role);
      const issued = await issueTemporaryPassword({
        organizationId,
        email: invitation.email,
        auth,
        ttlMs: Math.min(ttlMs, Date.parse(invitation.expiresAt) - now()),
        target: `invitation=${id}`,
      });
      sendJson(response, 201, { invitationId: id, email: invitation.email, temporaryPassword: issued.password, expiresAt: issued.expiresAt });
      return true;
    }
    if (link && method === "POST") {
      const body = await helpers.requestObject(request);
      const rotated = await store.rotateInvitation({ organizationId, id: decodeURIComponent(link[2]!), actor: actorFor(auth) });
      const emailDelivery = body.send === true
        ? await sendInvite(rotated.invitation, rotated.token, organizationId, auth)
        : "skipped";
      sendJson(response, 200, { invitation: rotated.invitation, inviteUrl: inviteUrl(rotated.token), emailDelivery });
      return true;
    }
    throw new IdentityHttpError(405, "method_not_allowed", "Method not allowed");
  }

  return {
    config,
    store,
    handle,
    async auditMembership({ organizationId, auth, action, target }) {
      await store.audit({
        organizationId,
        actor: auth.kind === "user" ? { kind: "user", userId: auth.principal.userId } : { kind: "bootstrap" },
        action,
        target,
      });
    },
    async idle() {
      await passwordRoutes?.idle();
    },
    start() {
      if (!passwordRoutes || sweepTimer) return;
      const sweep = () => {
        void passwordRoutes!.sweep().catch((error: unknown) => {
          log("password retention sweep failed", { error: error instanceof Error ? error.message : String(error) });
        });
      };
      sweep();
      sweepTimer = setInterval(sweep, SWEEP_INTERVAL_MS);
      sweepTimer.unref();
    },
    stop() {
      if (sweepTimer) clearInterval(sweepTimer);
      sweepTimer = null;
    },
    async sweep() {
      await passwordRoutes?.sweep();
    },
  };
}

export function identityErrorResponse(error: unknown): { status: number; body: { error: string; message: string } } | null {
  if (error instanceof IdentityHttpError || error instanceof IdentityError || error instanceof PasswordHttpError) {
    return { status: error.status, body: { error: error.code, message: error.message } };
  }
  return null;
}
