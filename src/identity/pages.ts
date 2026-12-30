import { AGENT_LOGOS } from "./agent-logos.js";
import { AGENT_RELAY_MARK, AGENT_RELAY_WORDMARK } from "./brand-svg.js";

/** Server-rendered sign-in pages (served at /login on the dashboard origin). */

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// Agent Relay brand tokens, matching the dashboard's sign-in page
// (relay-dashboard src/sign-in/SignInPage.tsx and src/styles.css).
const STYLE = `:root{color-scheme:light dark;--mark:#4a90c2;--bg:#f9fafb;--card:#fff;--fg:#111827;--muted:#4b5563;--border:#d7e0e8;--field:#b6c4d0;--field-bg:#fff;--link:#2f6f9f;--focus:#2f6f9f;--accent:#2d6a9c;--accent-hover:#234969;--accent-border:#234969;--accent-fg:#fff;--secondary-hover:#eef2f6;--danger:#b91c1c;--danger-soft:#fef2f2;--ok-soft:#f0fdf4}
@media (prefers-color-scheme:dark){:root{--mark:#74b8e2;--bg:#101c29;--card:#182838;--fg:#e8f0f7;--muted:#a9bdce;--border:#30485e;--field:#30485e;--field-bg:#101c29;--link:#80bfe5;--focus:#80bfe5;--secondary-hover:#24394b;--danger:#f87171;--danger-soft:#2a1212;--ok-soft:#0f2417}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:28rem;margin:10vh auto;padding:0 24px}.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:28px}
h1{font-size:1.35rem;font-weight:600;letter-spacing:-.01em;margin:0 0 6px}p{margin:0 0 14px}.muted{color:var(--muted);font-size:.9rem}
a{color:var(--link);text-underline-offset:2px;text-decoration:none}a:hover{text-decoration:underline}a:visited{color:var(--link)}
a:focus-visible,.btn:focus-visible,summary:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px}
.btn{display:block;width:100%;text-align:center;min-height:40px;padding:9px 16px;border-radius:6px;border:1px solid var(--accent-border);background:var(--accent);color:var(--accent-fg);font:inherit;font-size:.92rem;font-weight:500;text-decoration:none;cursor:pointer;transition:background-color .15s}
.btn:hover{background:var(--accent-hover);text-decoration:none}.btn:visited{color:var(--accent-fg)}
.btn.secondary{background:transparent;color:var(--fg);border-color:var(--field)}.btn.secondary:hover{background:var(--secondary-hover)}.btn.secondary:visited{color:var(--fg)}
input[type=email],input[type=password],input[type=text]{width:100%;padding:10px 14px;border-radius:6px;border:1px solid var(--field);background:var(--field-bg);color:var(--fg);font:inherit;font-size:.92rem;margin:0 0 10px;outline:none}
input[type=email]:focus,input[type=password]:focus,input[type=text]:focus{border-color:var(--focus);box-shadow:0 0 0 3px color-mix(in srgb,var(--focus) 30%,transparent)}@media (forced-colors:active){input[type=email]:focus,input[type=password]:focus,input[type=text]:focus{outline:2px solid CanvasText;outline-offset:1px}}
.or{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:.8rem;margin:18px 0}.or:before,.or:after{content:"";flex:1;border-top:1px solid var(--border)}
.notice{border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin:0 0 16px;font-size:.92rem}.notice.error{border-color:var(--danger);background:var(--danger-soft);color:var(--danger)}.notice.ok{background:var(--ok-soft)}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:0 0 16px;font-size:.92rem}dt{color:var(--muted)}dd{margin:0;word-break:break-all}
.brand{display:flex;flex-direction:column;align-items:flex-start;margin:0 0 24px}.brand .lockup{display:inline-flex;align-items:center;gap:10px}.brand .mark{height:24px;width:auto;color:var(--mark)}.brand .wordmark{height:20px;width:auto;color:var(--fg)}
.cobrand{display:flex;align-items:center;gap:8px;min-width:0;max-width:100%;margin:10px 0 0;color:var(--muted);font-size:13px}.cobrand img{height:16px;width:auto;max-width:120px;object-fit:contain;object-position:left;flex:none}.cobrand strong{font-size:13px;font-weight:600;color:var(--fg);min-width:0;overflow-wrap:anywhere}
details{margin-top:18px;font-size:.9rem}summary{cursor:pointer;color:var(--muted)}code{font-size:1.6rem;letter-spacing:.12em}`;

export const PAGE_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

// Pieces the other server pages (Desktop sign-in, app connection, OAuth
// callbacks) need on top of the sign-in styles.
const EXTRA_STYLE = `.actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:4px}
.choices{list-style:none;padding:0;margin:0;display:grid;gap:8px}.choice{display:flex;justify-content:space-between;align-items:baseline;gap:12px;padding:12px 14px;border:1px solid var(--border);border-radius:8px;color:var(--fg)}a.choice:visited{color:var(--fg)}a.choice:hover{background:var(--secondary-hover);text-decoration:none}
ul.list{margin:0 0 14px;padding-left:20px}ul.list li{margin:2px 0}
label{display:block;font-size:.9rem;color:var(--muted);margin:0 0 4px}label:has(input[type=checkbox]){display:flex;align-items:center;gap:8px;color:var(--fg)}
input:not([type]){width:100%;padding:10px 14px;border-radius:6px;border:1px solid var(--field);background:var(--field-bg);color:var(--fg);font:inherit;font-size:.92rem;margin:4px 0 0;outline:none}input:not([type]):focus{border-color:var(--focus)}
select{width:100%;padding:9px 12px;border-radius:6px;border:1px solid var(--field);background:var(--field-bg);color:var(--fg);font:inherit;font-size:.92rem;margin:4px 0 10px}
.btn:disabled{opacity:.5;cursor:not-allowed}.alert{color:var(--danger);font-size:.92rem;margin:12px 0 0}.alert:empty{display:none}
.words{white-space:pre-wrap;overflow-wrap:anywhere}`;

/**
 * One page: the Agent Relay lockup above a card. `nonce` marks the inline
 * style and script for pages whose CSP allows only nonced ones.
 */
export function page(title: string, body: string, script = "", header = "", nonce = ""): string {
  const marked = nonce ? ` nonce="${escapeHtml(nonce)}"` : "";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title><style${marked}>${STYLE}${EXTRA_STYLE}</style></head>
<body><main>${header || brandHeader(null)}<div class="card">${body}</div></main>${script ? `<script${marked}>${script}</script>` : ""}</body></html>`;
}

// Keep the AWS sign-in entry visually aligned with agentrelay.com/login while
// retaining this installation's own auth routes, invites and operator flow.
const LOGIN_STYLE = `
body.login-layout{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(440px,1fr);min-height:100dvh}
.login-showcase{position:relative;overflow:hidden;background:radial-gradient(60% 40% at 100% 50%,rgba(74,144,194,.45),transparent 70%),radial-gradient(70% 50% at 20% 40%,rgba(4,209,246,.12),transparent 70%),#03070d}
.login-showcase:before{content:"";position:absolute;inset:-25%;background:repeating-radial-gradient(circle at 75% 50%,transparent 0 32px,rgba(102,179,226,.08) 33px 34px,transparent 35px 68px);transform:rotate(-12deg)}
.login-showcase:after{content:"";position:absolute;inset:0;background:radial-gradient(120% 90% at 100% 50%,transparent 55%,rgba(3,7,13,.55))}
main.login-panel{position:relative;isolation:isolate;display:grid;grid-template-rows:1fr auto;gap:32px;max-width:none;margin:0;padding:32px 40px;background:var(--bg)}
@media (prefers-color-scheme:dark){main.login-panel{background:#08111a}}
@media(min-width:960px){main.login-panel:before{content:"";position:absolute;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(48% 34% at 0% 50%,rgba(74,144,194,.16),transparent 70%),linear-gradient(to bottom,transparent 20%,rgba(74,144,194,.55) 50%,transparent 80%) left/1px 100% no-repeat}}
.login-form{align-self:center;justify-self:center;width:min(100%,360px)}
.login-panel .brand{margin:0 0 36px}.login-panel .brand .lockup{gap:12px}.login-panel .brand .mark{height:40px}.login-panel .brand .wordmark{height:33px}
.login-content h1.login-title{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.login-providers{display:grid;gap:12px}
.login-providers .btn{display:flex;align-items:center;justify-content:center;gap:12px;min-height:52px;border:1px solid rgba(13,26,39,.14);border-radius:12px 12px 12px 4px;background:#fff;color:#0d1a27;font-size:15px;font-weight:600;box-shadow:0 1px 2px rgba(13,26,39,.12),0 8px 24px -12px rgba(0,0,0,.45)}
.login-providers .btn:hover,.login-providers .btn.secondary:hover{background:#eef4f9;text-decoration:none}
.login-providers .btn:visited,.login-providers .btn.secondary:visited{color:#0d1a27}
.login-providers svg{width:20px;height:20px;flex:none}
.login-works-with{margin-top:40px;padding-top:24px;border-top:1px dashed var(--border)}
.login-works-with p{margin:0;color:var(--muted);font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.04em}
.login-works-with ul{display:flex;flex-wrap:wrap;align-items:center;gap:18px;margin:14px 0 0;padding:0;list-style:none;color:var(--fg)}
.login-works-with li{display:grid;place-items:center;opacity:.72;transition:opacity .16s}
@media (hover:hover) and (pointer:fine){.login-works-with li:hover{opacity:1}}
.login-works-with .agent-logo{display:block;width:22px;height:22px}
@media (prefers-color-scheme:dark){.login-works-with p{color:#7a8a9c}}
.login-more{margin-top:28px}.login-more>summary{font-size:12px;width:max-content}.login-more[open]>summary{margin-bottom:16px}.login-more details{margin-top:14px}
.login-legal{display:flex;flex-wrap:wrap;gap:8px 20px;font-size:12px}.login-legal a{color:var(--muted)}.login-legal a:hover{color:var(--fg)}.login-legal .learn-more{margin-left:auto}
@media(max-width:959px){body.login-layout{display:block}.login-showcase{height:200px}main.login-panel{min-height:calc(100dvh - 200px);padding:24px}.login-form{padding:8px 0 16px}}
@media(forced-colors:active){.login-providers .btn{border:1px solid CanvasText}}
`;

const GOOGLE_ICON = `<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9 3.5l6.7-6.7C35.6 2.5 30.2 0 24 0 14.6 0 6.5 5.4 2.6 13.3l7.8 6.1C12.2 13.8 17.7 9.5 24 9.5Z"/><path fill="#4285F4" d="M46.9 24.5c0-1.6-.2-3.1-.4-4.5H24v9h12.8c-.6 3-2.2 5.5-4.7 7.2l7.3 5.7c4.3-4 7.5-9.9 7.5-17.4Z"/><path fill="#FBBC05" d="M10.4 28.6A14.4 14.4 0 0 1 9.5 24c0-1.6.3-3.1.9-4.6l-7.8-6.1A24 24 0 0 0 0 24c0 3.9.9 7.5 2.6 10.7l7.8-6.1Z"/><path fill="#34A853" d="M24 48c6.5 0 12-2.1 16-5.8l-7.9-6.1c-2.2 1.5-5 2.4-8.1 2.4-6.3 0-11.8-4.3-13.6-9.9l-7.8 6.1C6.5 42.6 14.6 48 24 48Z"/></svg>`;
const MICROSOFT_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#f25022" d="M1 1h10v10H1z"/><path fill="#7fba00" d="M13 1h10v10H13z"/><path fill="#00a4ef" d="M1 13h10v10H1z"/><path fill="#ffb900" d="M13 13h10v10H13z"/></svg>`;

function loginDocument(body: string, script: string, header: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer">
<title>Sign in to Agent Relay</title><style>${STYLE}${EXTRA_STYLE}${LOGIN_STYLE}</style></head>
<body class="login-layout"><aside class="login-showcase" aria-hidden="true"></aside>
<main class="login-panel"><section class="login-form">${header}<div class="login-content">${body}</div></section>
<footer class="login-legal"><a href="https://agentrelay.com/terms" rel="noreferrer">Terms</a><a href="https://agentrelay.com/privacy" rel="noreferrer">Privacy</a><a class="learn-more" href="https://agentrelay.com/" rel="noreferrer">New to Agent Relay? Learn more ↗</a></footer></main>
<script>${script}</script></body></html>`;
}

export type InviteBanner =
  | { kind: "valid"; organizationId?: string; organizationName: string; inviterName: string | null; role: string; email: string }
  | { kind: "invalid"; message: string };

function roleText(role: string): string {
  return role === "admin" ? "an admin" : role === "owner" ? "an owner" : role === "guest" ? "a guest" : "a member";
}

/** A customer logo beside the Agent Relay lockup (SELFHOST_LOGIN_LOGO_URL). */
export type CoBrand = { logoUrl: string; orgName: string | null };

/**
 * The lockup above the card: the Agent Relay lockup, then one quiet line
 * naming the customer, "for <logo> <name>", flush left (co-brand option B, the
 * "for" line: Agent Relay stays the product). An
 * `<img>` never runs script inside an SVG, and the CSS caps how large the logo
 * can draw.
 */
function brandHeader(coBrand: CoBrand | null): string {
  const customer = coBrand
    ? `<div class="cobrand"><span>for</span><img src="${escapeHtml(coBrand.logoUrl)}" alt="${coBrand.orgName ? "" : "Organization logo"}" referrerpolicy="no-referrer">${coBrand.orgName ? `<strong>${escapeHtml(coBrand.orgName)}</strong>` : ""}</div>`
    : "";
  return `<header class="brand"><span class="lockup">${AGENT_RELAY_MARK}${AGENT_RELAY_WORDMARK}</span>${customer}</header>`;
}

export function loginPage(input: {
  next: string;
  invite: string | null;
  banner: InviteBanner | null;
  oidc: { displayName: string } | null;
  /** SELFHOST_MICROSOFT_*: "Continue with Microsoft", after the OIDC button. */
  microsoft?: { displayName: string } | null;
  /** A valid invite on a host where Microsoft is disabled can continue on an enabled dashboard. */
  microsoftHandoff?: { url: string; host: string } | null;
  emailLogin: boolean;
  /** SELFHOST_SIGNIN_METHODS includes password: a same-origin form to POST /login/password. */
  password?: boolean;
  coBrand?: CoBrand | null;
  /** Dashboard pages for people without a working password. Only with `password`. */
  passwordLinks?: { forgot: string; register: string } | null;
  /**
   * A valid invite whose address has no password yet: choose one here (POST
   * /login/password/invite), with no emailed link. Replaces the password
   * sign-in form. Only with `password` and a valid banner.
   */
  inviteSetPassword?: { minLength: number } | null;
  /**
   * The first-time setup key field: only while a setup key is live and the
   * bootstrap admin has never signed in.
   */
  setupKey?: boolean;
  userCode: string;
  pollIntervalMs: number;
  notice?: { kind: "error" | "ok"; text: string } | null;
}): string {
  const query = new URLSearchParams({ next: input.next });
  if (input.invite) query.set("invite", input.invite);
  const parts: string[] = [];
  if (input.banner?.kind === "valid") {
    parts.push(`<h1>Join ${escapeHtml(input.banner.organizationName)}</h1>
<p class="muted">${escapeHtml(input.banner.inviterName || "Someone")} invited you to join as ${roleText(input.banner.role)}. Sign in with your invited email to continue.</p>
<dl><dt>Invited email</dt><dd>${escapeHtml(input.banner.email)}</dd><dt>Role</dt><dd>${escapeHtml(input.banner.role)}</dd></dl>`);
    if (input.microsoftHandoff) {
      parts.push(`<p class="muted">Use a Microsoft account? <a href="${escapeHtml(input.microsoftHandoff.url)}" rel="noreferrer">Continue on ${escapeHtml(input.microsoftHandoff.host)}</a>.</p>`);
    }
  } else {
    parts.push(`<h1 class="login-title">Sign in to Agent Relay</h1>`);
    if (input.banner?.kind === "invalid") {
      parts.push(`<div class="notice error"><strong>Invite unavailable.</strong> ${escapeHtml(input.banner.message)}</div>`);
    }
  }
  if (input.notice) parts.push(`<div class="notice ${input.notice.kind}">${escapeHtml(input.notice.text)}</div>`);
  const providers: string[] = [];
  const localMethods: string[] = [];
  if (input.oidc) {
    providers.push(`<a class="btn" href="/login/oidc/start?${escapeHtml(query.toString())}">${input.oidc.displayName === "Google" ? GOOGLE_ICON : ""}Continue with ${escapeHtml(input.oidc.displayName)}</a>`);
  }
  if (input.microsoft) {
    providers.push(`<a class="btn${input.oidc ? " secondary" : ""}" href="/login/microsoft/start?${escapeHtml(query.toString())}">${MICROSOFT_ICON}Continue with ${escapeHtml(input.microsoft.displayName)}</a>`);
  }
  const provider = Boolean(input.oidc || input.microsoft);
  const invitedEmail = input.banner?.kind === "valid" ? ` value="${escapeHtml(input.banner.email)}"` : "";
  const hidden = `<input type="hidden" name="next" value="${escapeHtml(input.next)}">${input.invite ? `<input type="hidden" name="invite" value="${escapeHtml(input.invite)}">` : ""}`;
  if (input.password && input.inviteSetPassword && input.invite && input.banner?.kind === "valid") {
    localMethods.push(invitePasswordForm({
      invite: input.invite,
      email: input.banner.email,
      next: input.next,
      minLength: input.inviteSetPassword.minLength,
      primary: !provider,
    }));
  } else if (input.password) {
    localMethods.push(`<form method="post" action="/login/password">
${hidden}
<input type="email" name="email" required autocomplete="username" placeholder="you@company.com" aria-label="Email address"${invitedEmail}>
<input type="password" name="password" required autocomplete="current-password" placeholder="Password" aria-label="Password" maxlength="1024">
<button class="btn${provider ? " secondary" : ""}" type="submit">Sign in with password</button></form>${input.passwordLinks ? `
<p class="muted"><a href="${escapeHtml(input.passwordLinks.forgot)}">Forgot password?</a> · <a href="${escapeHtml(input.passwordLinks.register)}">Create an account</a></p>` : `
<p class="muted">Forgot your password? Ask an owner or admin of your organization for a password reset link.</p>`}`);
  }
  if (input.emailLogin) {
    localMethods.push(`<form method="post" action="/login/email">
<input type="hidden" name="next" value="${escapeHtml(input.next)}">${input.invite ? `<input type="hidden" name="invite" value="${escapeHtml(input.invite)}">` : ""}
<input type="email" name="email" required autocomplete="email" placeholder="you@company.com" aria-label="Email address"${input.banner?.kind === "valid" ? ` value="${escapeHtml(input.banner.email)}"` : ""}>
<button class="btn${provider || input.password ? " secondary" : ""}" type="submit">Email me a sign-in link</button></form>`);
  }
  if (providers.length) parts.push(`<div class="login-providers">${providers.join("")}</div>`);
  if (providers.length) parts.push(`<div class="login-works-with"><p>Works with all your agents</p><ul>${AGENT_LOGOS.map((logo) => `<li title="${escapeHtml(logo.name)}">${logo.svg}</li>`).join("")}</ul></div>`);
  // With a provider button the page leads with it: every other way in (password,
  // email link, setup key, operator code) sits behind one closed disclosure. It
  // opens itself when one of those needs attention: a failed password or setup
  // key, a live setup key, or an invite choosing its first password here.
  const rest: string[] = [];
  if (localMethods.length) rest.push(localMethods.join(`<div class="or">or</div>`));
  if (input.setupKey) {
    rest.push(`<div class="or">first-time setup</div><form method="post" action="/login/setup">
<input type="hidden" name="next" value="${escapeHtml(input.next)}">
<p class="muted">First-time setup: enter the setup key from your installation's secret to sign in as the administrator and choose a password.</p>
<input type="password" name="setup_key" required autocomplete="off" placeholder="Setup key" aria-label="Setup key" maxlength="256">
<button class="btn secondary" type="submit">Continue with setup key</button></form>`);
  }
  const hasMethod = providers.length + localMethods.length > 0 || Boolean(input.microsoftHandoff);
  if (!hasMethod) {
    parts.push(`<p class="muted">No sign-in method is configured for this installation yet. Ask your administrator to set up single sign-on (OIDC), email links or passwords.</p>`);
  }
  rest.push(`<details${hasMethod ? "" : " open"}><summary>Operator sign-in</summary>
<p class="muted">An administrator or a signed-in Agent Relay client can approve this code:</p>
<p><code>${escapeHtml(input.userCode)}</code></p><p class="muted" id="status">Waiting for approval…</p></details>`);
  if (providers.length) {
    const open = input.notice?.kind === "error" || Boolean(input.setupKey) ||
      Boolean(input.password && input.inviteSetPassword && input.invite && input.banner?.kind === "valid");
    parts.push(`<details class="login-more"${open ? " open" : ""}><summary>Other sign-in options</summary>\n${rest.join("\n")}</details>`);
  } else {
    parts.push(...rest);
  }
  const script = `const status=document.getElementById("status");const next=${JSON.stringify(input.next).replaceAll("<", "\\u003c")};
async function poll(){try{const r=await fetch("/login/poll",{method:"POST",credentials:"same-origin",headers:{accept:"application/json"}});
if(r.status===202){const p=await r.json();setTimeout(poll,Math.max(1,Number(p.interval)||5)*1000);return}
if(r.ok){location.replace(next);return}status.textContent="Code expired. Reload to get a new one."}catch{setTimeout(poll,5000)}}
setTimeout(poll,${input.pollIntervalMs});`;
  return loginDocument(parts.join("\n"), script, brandHeader(input.coBrand ?? null));
}

/**
 * Choose a first password from an invite link: the invite token rides in a
 * hidden field (it is already in this page's address) and the address is the
 * invited one, shown read-only. No email is involved.
 */
function invitePasswordForm(input: { invite: string; email: string; next: string; minLength: number; primary: boolean }): string {
  return `<form method="post" action="/login/password/invite">
<input type="hidden" name="next" value="${escapeHtml(input.next)}"><input type="hidden" name="invite" value="${escapeHtml(input.invite)}">
<p class="muted">Choose a password for <strong>${escapeHtml(input.email)}</strong> to accept the invite.</p>
<input type="email" name="email" value="${escapeHtml(input.email)}" autocomplete="username" aria-label="Email address" readonly>
<input type="password" name="password" required autocomplete="new-password" placeholder="New password" aria-label="New password" minlength="${input.minLength}" maxlength="1024">
<button class="btn${input.primary ? "" : " secondary"}" type="submit">Set password and join</button></form>`;
}

/** The invite set-password form on its own, after a rejected password (policy, breach list). */
export function invitePasswordPage(input: {
  invite: string;
  email: string;
  organizationName: string;
  next: string;
  minLength: number;
  notice?: { kind: "error" | "ok"; text: string } | null;
}): string {
  const notice = input.notice ? `<div class="notice ${input.notice.kind}">${escapeHtml(input.notice.text)}</div>` : "";
  return page("Choose your password", `<h1>Join ${escapeHtml(input.organizationName)}</h1>
${notice}
${invitePasswordForm({ ...input, primary: true })}`);
}

export function messagePage(input: { title: string; message: string; kind?: "error" | "ok"; back?: string | null }): string {
  return page(input.title, `<h1>${escapeHtml(input.title)}</h1>
<div class="notice ${input.kind ?? "error"}">${escapeHtml(input.message)}</div>
${input.back === null ? "" : `<a class="btn secondary" href="${escapeHtml(input.back ?? "/login")}">Back to sign in</a>`}`);
}

/**
 * GET /login/organization: the person is proven but in no organization. The
 * name is never prefilled with theirs, so nobody makes one by reflex.
 */
export function organizationSetupPage(input: { id: string; email: string; next: string; name: string; error: string | null }): string {
  const email = `<strong>${escapeHtml(input.email)}</strong>`;
  return page("Join or set up an organization", `<h1>You're not in an organization yet</h1>
<p class="muted">Signed in as ${email}. <a href="/login/organization?restart=1&amp;next=${escapeHtml(encodeURIComponent(input.next))}">Use a different account</a></p>
<div class="notice"><strong>Joining a team?</strong><br>Ask an owner or admin to invite ${email}, then sign in again. Don't set up a new organization.</div>
<div class="or">or</div>
<form method="post" action="/login/organization"><input type="hidden" name="ticket" value="${escapeHtml(input.id)}"><input type="hidden" name="next" value="${escapeHtml(input.next)}">
<label for="name">Set up a new organization</label>
${input.error ? `<div class="notice error" role="alert">${escapeHtml(input.error)}</div>` : ""}<input type="text" id="name" name="name" required maxlength="120" autocomplete="organization" placeholder="Company or team name" value="${escapeHtml(input.name)}">
<button class="btn" type="submit">Create organization</button></form>
<p class="muted" style="margin:14px 0 0">You'll be its owner and can invite people.</p>`,
  `document.querySelector("form").addEventListener("submit",e=>{e.target.querySelector("button").disabled=true});addEventListener("pageshow",()=>{document.querySelector("button").disabled=false})`);
}

export function confirmEmailPage(input: { email: string; token: string }): string {
  return page("Sign in to Agent Relay", `<h1>Sign in to Agent Relay</h1>
<p class="muted">Continue as <strong>${escapeHtml(input.email)}</strong>.</p>
<form method="post" action="/login/email/verify"><input type="hidden" name="token" value="${escapeHtml(input.token)}">
<button class="btn" type="submit">Continue</button></form>`);
}

/**
 * The page an emailed password link opens: /login/password/verify (first
 * password) or /login/password/reset (new password, or ask for a link).
 * The link carries its token in the URL fragment, which browsers never send
 * to a server, so it stays out of access logs and Referer headers; the
 * inline script copies it into the form, drops it from the address bar, and
 * the form POSTs it back to this origin. After a rejected password the server
 * renders the token into the form itself (`token`).
 */
export function passwordLinkPage(input: {
  kind: "verify" | "reset";
  token?: string | null;
  notice?: { kind: "error" | "ok"; text: string } | null;
  minLength: number;
  /** Reset links can be emailed (SMTP configured). Without, the page says whom to ask. */
  emailReset?: boolean;
}): string {
  const verify = input.kind === "verify";
  const title = verify ? "Set your password" : "Reset your password";
  const action = verify ? "/login/password/verify" : "/login/password/reset";
  const token = input.token ?? "";
  const notice = input.notice ? `<div class="notice ${input.notice.kind}">${escapeHtml(input.notice.text)}</div>` : "";
  const setForm = `<form id="set" method="post" action="${action}"${token ? "" : " hidden"}>
<input type="hidden" name="token" id="token" value="${escapeHtml(token)}">
<input type="password" name="password" required autocomplete="new-password" placeholder="New password" aria-label="New password" minlength="${input.minLength}" maxlength="1024">
<button class="btn" type="submit">${verify ? "Set password and sign in" : "Change password"}</button>
${verify ? "" : `<p class="muted">Changing the password signs you out everywhere.</p>`}</form>`;
  const fallback = verify
    ? `<div id="none"${token ? " hidden" : ""}><p class="muted">Open the link from your confirmation email to set a password.</p><a class="btn secondary" href="/login">Back to sign in</a></div>`
    : input.emailReset === false
      ? `<div id="none"${token ? " hidden" : ""}><p class="muted">This installation cannot email reset links. Ask an owner or admin of your organization for a password reset link.</p><a class="btn secondary" href="/login">Back to sign in</a></div>`
      : `<form id="none" method="post" action="/login/password/reset"${token ? " hidden" : ""}>
<p class="muted">Enter your email and we'll send you a reset link.</p>
<input type="email" name="email" required autocomplete="email" placeholder="you@company.com" aria-label="Email address">
<button class="btn" type="submit">Email me a reset link</button>
<p class="muted">No email arriving? Ask an owner or admin of your organization for a password reset link.</p></form>`;
  const script = `const m=/^#token=([^&]*)/.exec(location.hash);
if(m){document.getElementById("token").value=decodeURIComponent(m[1]);document.getElementById("set").hidden=false;document.getElementById("none").hidden=true}
if(location.hash)history.replaceState(null,"",location.pathname);`;
  return page(title, `<h1>${title}</h1>
${notice}
${setForm}
${fallback}`, script);
}

/**
 * The second step of a one-time secret (the first-time setup key or a
 * temporary password): choose the real password. The secret rides along in
 * a hidden field of this no-store page and is checked again on submit; no
 * session exists until the new password is set.
 */
export function choosePasswordPage(input: {
  kind: "setup_key" | "temporary";
  email: string;
  secret: string;
  next: string;
  minLength: number;
  notice?: { kind: "error" | "ok"; text: string } | null;
}): string {
  const setup = input.kind === "setup_key";
  const title = setup ? "Set the administrator password" : "Choose a new password";
  const notice = input.notice ? `<div class="notice ${input.notice.kind}">${escapeHtml(input.notice.text)}</div>` : "";
  const hidden = setup
    ? `<input type="hidden" name="setup_key" value="${escapeHtml(input.secret)}">`
    : `<input type="hidden" name="email" value="${escapeHtml(input.email)}"><input type="hidden" name="current" value="${escapeHtml(input.secret)}">`;
  return page(title, `<h1>${title}</h1>
<p class="muted">${setup
    ? `Signing in as <strong>${escapeHtml(input.email)}</strong>. Choose the password you will use from now on; the setup key stops working once it is set.`
    : `<strong>${escapeHtml(input.email)}</strong> signed in with a temporary password. Choose your own password to continue; the temporary one stops working.`}</p>
${notice}
<form method="post" action="${setup ? "/login/setup" : "/login/password/change"}">
<input type="hidden" name="next" value="${escapeHtml(input.next)}">${hidden}
<input type="email" name="username" value="${escapeHtml(input.email)}" autocomplete="username" aria-label="Email address" readonly hidden>
<input type="password" name="password" required autocomplete="new-password" placeholder="New password" aria-label="New password" minlength="${input.minLength}" maxlength="1024">
<input type="password" name="confirm" required autocomplete="new-password" placeholder="Confirm new password" aria-label="Confirm new password" minlength="${input.minLength}" maxlength="1024">
<button class="btn" type="submit">Set password and sign in</button></form>`);
}
