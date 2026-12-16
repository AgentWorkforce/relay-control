import type { Principal } from "../store.js";

/** Creation needs a sign-in performed by the person, not an issued device or handoff credential. */
export function personalShareSignIn(principal: Principal, oauth: boolean): boolean {
  return !principal.provisionedByTokenId && principal.nonPersonalSignIn === false && !principal.handoff && !principal.pendingHandoff &&
    (!oauth || principal.personalSignIn === true);
}
