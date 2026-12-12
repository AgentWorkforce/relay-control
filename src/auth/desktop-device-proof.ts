import { DESKTOP_CHALLENGE_PATTERN, challengeMatches } from "./desktop-login.js";
import { sanitizeDesktopHostName } from "./device-approval.js";

/** The existing Desktop device-flow wire contract; a client name proves nothing. */
export type DesktopDeviceProof = { challenge: string; hostName: string };

export function desktopDeviceStart(body: Record<string, unknown>):
  | { kind: "ordinary" }
  | { kind: "desktop"; proof: DesktopDeviceProof }
  | { error: string } {
  const fields = ["desktop_code_challenge", "desktop_code_challenge_method", "desktop_host_name"];
  if (!fields.some((field) => body[field] !== undefined)) return { kind: "ordinary" };
  if (["client_kind", "code_challenge", "code_challenge_method"].some((field) => body[field] !== undefined)) {
    return { error: "A device request cannot combine Desktop and another native proof binding" };
  }
  const hostName = sanitizeDesktopHostName(body.desktop_host_name);
  if (typeof body.desktop_code_challenge !== "string" ||
      !DESKTOP_CHALLENGE_PATTERN.test(body.desktop_code_challenge) ||
      body.desktop_code_challenge_method !== "S256" || !hostName) {
    return { error: "Desktop sign-in requires an S256 desktop_code_challenge and a valid desktop_host_name" };
  }
  return { kind: "desktop", proof: { challenge: body.desktop_code_challenge, hostName } };
}

/** Bound grants require the local verifier even when the person declined Desktop authority. */
export function desktopDeviceProofMatches(challenge: string, verifier: unknown): boolean {
  return typeof verifier === "string" && challengeMatches(challenge, verifier);
}
