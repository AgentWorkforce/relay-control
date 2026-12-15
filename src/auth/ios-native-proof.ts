import { createHash, timingSafeEqual } from "node:crypto";

export const IOS_NATIVE_INBOX_SCOPE = "owner-inbox:access";
export const IOS_NATIVE_CLIENT = "ios_native";
export const IOS_NATIVE_CLIENT_NAME = "Agent Relay for iOS (Owner Inbox)";
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/u;
export function validIosDeviceChallenge(challenge: unknown): challenge is string {
  return typeof challenge === "string" && CHALLENGE.test(challenge);
}

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/u;

export function parseIosDeviceStart(body: Record<string, unknown> | null):
  { kind: "legacy" } | { kind: "invalid" } | { kind: "ios_native"; challenge: string } {
  if (!body || !("client_kind" in body || "code_challenge" in body || "code_challenge_method" in body)) {
    return { kind: "legacy" };
  }
  if (body.client_kind !== IOS_NATIVE_CLIENT || !validIosDeviceChallenge(body.code_challenge) || body.code_challenge_method !== "S256" ||
      body.web_session_id != null || ["desktop_host_name", "desktop_code_challenge", "desktop_code_challenge_method"]
        .some(field => field in body)) {
    return { kind: "invalid" };
  }
  return { kind: "ios_native", challenge: body.code_challenge };
}

export function matchesIosDeviceVerifier(challenge: string | null, verifier: unknown): boolean {
  if (!challenge || !CHALLENGE.test(challenge) || typeof verifier !== "string" || !VERIFIER.test(verifier)) return false;
  const actual = createHash("sha256").update(verifier).digest("base64url");
  return timingSafeEqual(Buffer.from(challenge), Buffer.from(actual));
}
