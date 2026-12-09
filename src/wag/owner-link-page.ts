import { escapeHtml, page } from "../identity/pages.js";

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
<div id="sign-in"${details?.recent || input.switchWorkspace ? " hidden" : ""}><a class="btn secondary" href="${escapeHtml(input.signInPath)}">Sign in to Control</a></div>`, `
const input = ${data};
const status = document.getElementById("status");
const signIn = document.getElementById("sign-in");
const confirm = document.getElementById("confirm");
const key = "wag-owner-link:" + input.registrationId;
const fragment = new URLSearchParams(location.hash.slice(1)).get("challenge");
if (location.hash) history.replaceState(null, "", location.pathname + location.search);
if (fragment && /^[A-Za-z0-9_-]{43}$/.test(fragment)) sessionStorage.setItem(key, fragment);
const challenge = sessionStorage.getItem(key);
if (!challenge) {
  status.textContent = "Start the link from your Cloud settings to open a new confirmation.";
  signIn.hidden = true;
} else if (confirm && !input.confirmation.recent) {
  status.textContent = "Sign in again to confirm this account.";
} else if (confirm) {
  confirm.disabled = false;
  confirm.addEventListener("click", async () => {
    confirm.disabled = true;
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
        status.textContent = "Sign in again to confirm this account.";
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
