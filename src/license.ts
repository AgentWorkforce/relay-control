import { createPublicKey, verify, type KeyObject } from "node:crypto";

// Development placeholder. The corresponding private key was discarded.
const issuer = createPublicKey(`-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAkZ11E/CtLXUhnSAvYQPSmik7FB/FZFcSdB3gpDIq7gM=
-----END PUBLIC KEY-----`);
const graceSeconds = 30 * 86400;

export type LicenseWarning = "invalid" | "grace" | "expired" | "over-cap";
type Deployment = {
  org: string;
  activeHumanIds: Iterable<string>;
  activeAgentIds?: Iterable<string>;
  token?: string;
};

function decode(part: string): Buffer {
  const bytes = Buffer.from(part, "base64url");
  if (bytes.toString("base64url") !== part) throw new Error("Invalid encoding");
  return bytes;
}

// The caller supplies canonical human IDs (and optionally active production
// agent IDs) from the control plane. No feature gates, mutations, outbound
// requests or logging of token contents.
export function licenseWarnings(
  { org, activeHumanIds, activeAgentIds, token }: Deployment,
  now = Math.floor(Date.now() / 1000),
  publicKey: KeyObject = issuer,
): LicenseWarning[] {
  if (!token) return [];
  if (token.length > 16384 || publicKey.asymmetricKeyType !== "ed25519") return ["invalid"];
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra !== undefined) return ["invalid"];
  try {
    if (!verify(null, Buffer.from(payload), publicKey, decode(signature))) return ["invalid"];
    const claims = JSON.parse(decode(payload).toString("utf8"));
    if (
      !org.trim() || claims.org !== org ||
      !Number.isSafeInteger(claims.expiry) || claims.expiry <= 0 ||
      !Number.isSafeInteger(claims.seats) || claims.seats < 0 ||
      (claims.agents !== undefined && (!Number.isSafeInteger(claims.agents) || claims.agents < 0)) ||
      !Array.isArray(claims.features) ||
      !claims.features.every((feature: unknown) => typeof feature === "string" && feature.trim())
    ) return ["invalid"];

    const warnings: LicenseWarning[] = [];
    if (now >= claims.expiry) {
      warnings.push(now < claims.expiry + graceSeconds ? "grace" : "expired");
    }
    const overSeats = new Set(activeHumanIds).size > claims.seats;
    const overAgents =
      claims.agents !== undefined &&
      activeAgentIds !== undefined &&
      new Set(activeAgentIds).size > claims.agents;
    if (overSeats || overAgents) warnings.push("over-cap");
    return warnings;
  } catch {
    return ["invalid"];
  }
}
