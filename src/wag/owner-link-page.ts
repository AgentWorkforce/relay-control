import { escapeHtml, page } from "../identity/pages.js";

/** A fragment stays in the browser during a 302 with no replacement hash.
 * Never let a caller choose its destination or a third-party IdP receive it. */
export function ownerLinkOrigin(callbacks: Array<string | null | undefined>, sites: ReadonlyMap<string, string>): string | null {
  const origins = new Set(callbacks.filter((url): url is string => Boolean(url)).map(url => new URL(url).origin));
  if (!origins.size) return null;
  const [origin] = origins;
  if (origins.size !== 1 || !origin?.startsWith("https://") ||
      ![...sites.values()].some(site => new URL(site).origin === origin)) {
    throw new Error("Workload linking needs one configured HTTPS Control callback origin");
  }
  return origin;
}

type Confirmation = {
  email: string;
  workspaceName: string;
  cloudOrigin: string;
  requestPath: string;
  revision: number;
  recent: boolean;
};

export function ownerLinkPage(input: {
  registrationId: string;
  signInPath: string;
  resumed: boolean;
  switchWorkspace: string | null;
  confirmation: Confirmation | null;
}): string {
  const details = input.confirmation;
  const form = details ? `<dl><dt>Control account</dt><dd>${escapeHtml(details.email)}</dd>
<dt>Control workspace</dt><dd>${escapeHtml(details.workspaceName)}</dd>
<dt>Cloud site</dt><dd>${escapeHtml(details.cloudOrigin)}</dd></dl>
<button class="btn" id="confirm" type="button" disabled>Create confirmation code</button>
<div id="proof" hidden><label for="copy">Confirmation to paste into Cloud</label>
<textarea id="copy" rows="4" cols="37" readonly></textarea></div>` : "";
  const data = JSON.stringify(input).replaceAll("<", "\\u003c");
  return page("Confirm a Cloud account link", `<h1>Confirm a Cloud account link</h1>
<p>Use the Control account shown here to verify ownership of workloads for the paired Cloud site.</p>
${input.switchWorkspace ? `<p>Switch to <strong>${escapeHtml(input.switchWorkspace)}</strong> in Control, then reload this page.</p>` : ""}
${form}
<p class="alert" id="status" role="status"></p>
<div id="sign-in"${details?.recent || input.switchWorkspace ? " hidden" : ""}><a id="login" class="btn secondary" target="_blank" rel="noopener noreferrer" href="${escapeHtml(input.signInPath)}">Sign in to Control</a>
<p>Sign in in the new tab, then return here to continue.</p><button class="btn secondary" id="resume" type="button">Check sign-in</button></div>`, `
const input = ${data};
const status = document.getElementById("status");
const signIn = document.getElementById("sign-in");
const confirm = document.getElementById("confirm");
const key = "wag-owner-link:" + input.registrationId;
const fragment = new URLSearchParams(location.hash.slice(1)).get("challenge");
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
let challenge = null;
try {
  if (fragment !== null) {
    sessionStorage.removeItem(key);
    if (/^[A-Za-z0-9_-]{43}$/.test(fragment)) {
      sessionStorage.setItem(key, JSON.stringify({ value: fragment, until: Date.now() + 300000 }));
    }
  }
  const saved = JSON.parse(sessionStorage.getItem(key) || "null");
  if (saved && saved.until > Date.now() && /^[A-Za-z0-9_-]{43}$/.test(saved.value)) challenge = saved.value;
  else sessionStorage.removeItem(key);
} catch { /* no usable tab storage */ }
const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("link-login:" + input.registrationId) : null;
if (channel && input.resumed && input.confirmation?.recent) channel.postMessage("signed-in");
if (channel && challenge && !input.confirmation?.recent) {
  channel.onmessage = event => {
    if (event.data === "signed-in") { channel.close(); location.reload(); }
  };
}
document.getElementById("resume").addEventListener("click", () => location.reload());
if (!challenge) {
  status.textContent = input.resumed
    ? (input.confirmation?.recent ? "Signed in. Return to the original Control tab and check sign-in." :
       "Return to the original tab. If sign-in did not provide a recent authentication time, use another sign-in method or ask your administrator to enable auth_time.")
    : "Start the link from your Cloud settings to open a new confirmation.";
  signIn.hidden = true;
} else if (confirm && !input.confirmation.recent) {
  status.textContent = "Sign in again. If your provider does not share auth_time, use another sign-in method or contact your administrator.";
} else if (confirm) {
  confirm.disabled = false;
  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
    const saved = JSON.parse(sessionStorage.getItem(key) || "null");
    if (!saved || saved.value !== challenge || saved.until <= Date.now()) {
      status.textContent = "This link expired or was replaced. Start again from Cloud.";
      return;
    }
    status.textContent = "";
    try {
      const response = await fetch(input.confirmation.requestPath, {
        method: "POST", credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ registration_id: input.registrationId, registration_revision: input.confirmation.revision, challenge })
      });
      const result = await response.json();
      if (response.ok && /^relay_olc_[A-Za-z0-9_-]{43}$/.test(result.code) && result.owner_label === input.confirmation.email) {
        const copy = document.getElementById("copy");
        copy.value = JSON.stringify({ code: result.code, owner_label: result.owner_label });
        document.getElementById("proof").hidden = false;
        copy.select();
        sessionStorage.removeItem(key);
        status.textContent = "Copy this confirmation and paste it only into your own Cloud tab within two minutes.";
      } else if (result.error === "recent_authentication_required" || response.status === 401) {
        status.textContent = "Sign in again. If your provider does not share auth_time, use another sign-in method or contact your administrator.";
        signIn.hidden = false;
      } else {
        status.textContent = "The confirmation could not be created. Start a new link from Cloud.";
      }
    } catch {
      status.textContent = "Control could not create a confirmation. Try again.";
      confirm.disabled = false;
    }
  });
}
`);
}
