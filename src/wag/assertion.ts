import { createPublicKey, randomUUID, sign, verify, type KeyObject } from "node:crypto";
import { z } from "zod";

export const WAG_TYPE = "oauth-wag+jwt";
export const WAG_PROFILE = "urn:ietf:params:oauth:grant-profile:wag";
export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const WORKLOAD_CLAIM = "https://agentrelay.com/workload";
export const RESOURCE_CLAIM = "https://agentrelay.com/resource";
export const GRANT_TTL_SECONDS = 120;

const identifier = z.string().min(1).max(200).regex(/^[\x21-\x7e]+$/);
const timestamp = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const scopeToken = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export function httpsIdentifier(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password &&
      !value.includes("?") && !value.includes("#") && (url.href === value || url.href === value + "/");
  } catch {
    return false;
  }
}

export function parseScopes(value: string): string[] | null {
  const scopes = value.split(" ");
  return scopes.length <= 64 && value.length <= 2048 && scopes.every(scope => scopeToken.test(scope))
    ? [...new Set(scopes)]
    : null;
}

const workloadSchema = z.strictObject({
  owner_id: identifier,
  workspace_id: identifier,
  spawn_id: identifier,
  permission_tier: identifier,
});
const claimsSchema = z.object({
  iss: z.string().refine(httpsIdentifier),
  sub: identifier,
  aud: z.string().refine(httpsIdentifier),
  iat: timestamp,
  exp: timestamp,
  jti: identifier,
  scope: z.string().refine(value => parseScopes(value) !== null).optional(),
  [RESOURCE_CLAIM]: z.string().refine(httpsIdentifier).optional(),
  [WORKLOAD_CLAIM]: workloadSchema,
});
const headerSchema = z.strictObject({
  // RFC 7515 §4.1.9 compares the media type case-insensitively and permits the short form.
  typ: z.string().regex(/^(?:application\/)?oauth-wag\+jwt$/i),
  alg: z.literal("ES256"),
  kid: identifier,
});

export type WorkloadClaims = z.infer<typeof workloadSchema>;
export type WagClaims = z.infer<typeof claimsSchema>;
export type WagPublicKey = Readonly<{ kid: string; kty: "EC"; crv: "P-256"; alg: "ES256"; use: "sig"; x: string; y: string }>;
export type WagSigner = Readonly<{
  key: WagPublicKey;
  // External signers must convert DER signatures to the 64-byte JOSE format.
  sign(input: Buffer): Promise<Buffer>;
}>;

function b64(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function decode(value: string): Buffer {
  const bytes = Buffer.from(value, "base64url");
  if (!value || bytes.toString("base64url") !== value) throw new Error("Invalid base64url");
  return bytes;
}

function parseSegment(value: string): unknown {
  return JSON.parse(utf8.decode(decode(value)));
}

export function localEs256Signer(kid: string, privateKey: KeyObject): WagSigner {
  identifier.parse(kid);
  if (privateKey.type !== "private") throw new Error("Expected a private key");
  const { kty, crv, x, y } = createPublicKey(privateKey).export({ format: "jwk" });
  if (kty !== "EC" || crv !== "P-256" || !x || !y) throw new Error("Expected a P-256 signing key");
  return {
    key: { kid, kty, crv, alg: "ES256", use: "sig", x, y },
    sign: async input => sign("sha256", input, { key: privateKey, dsaEncoding: "ieee-p1363" }),
  };
}

export class WagIssuer {
  readonly #keys: WagPublicKey[];

  constructor(readonly issuer: string, private readonly signer: WagSigner, previous: readonly WagPublicKey[] = []) {
    if (!httpsIdentifier(issuer)) throw new Error("WAG issuer must be an HTTPS identifier");
    this.#keys = [signer.key, ...previous].map(key => ({
      kid: identifier.parse(key.kid), x: key.x, y: key.y, kty: key.kty, crv: key.crv, alg: key.alg, use: key.use,
    }));
    if (new Set(this.#keys.map(key => key.kid)).size !== this.#keys.length) {
      throw new Error("WAG key IDs must be unique within an issuer");
    }
    for (const key of this.#keys) publicKey(key);
  }

  jwks(): { keys: WagPublicKey[] } {
    return { keys: this.#keys.map(key => ({ ...key })) };
  }

  async issue(input: {
    subject: string; audience: string; workload: WorkloadClaims; scope?: string; resource?: string; now: number;
  }): Promise<string> {
    const claims = claimsSchema.parse({
      iss: this.issuer, sub: input.subject, aud: input.audience,
      iat: input.now, exp: input.now + GRANT_TTL_SECONDS, jti: randomUUID(),
      scope: input.scope, [WORKLOAD_CLAIM]: input.workload,
      [RESOURCE_CLAIM]: input.resource,
    });
    const encoded = `${b64({ typ: WAG_TYPE, alg: "ES256", kid: this.signer.key.kid })}.${b64(claims)}`;
    const signature = await this.signer.sign(Buffer.from(encoded, "ascii"));
    if (signature.length !== 64) throw new Error("Invalid ES256 signature format");
    return `${encoded}.${signature.toString("base64url")}`;
  }
}

function publicKey({ x, y }: WagPublicKey): KeyObject {
  if (decode(x).length !== 32 || decode(y).length !== 32) throw new Error("Invalid P-256 coordinates");
  return createPublicKey({ key: { kty: "EC", crv: "P-256", x, y }, format: "jwk" });
}

export type IssuerRegistration = Readonly<{
  issuer: string;
  workspaceId: string;
  keys: readonly WagPublicKey[];
}>;

export class WagVerifier {
  readonly #registrations = new Map<string, { workspaceId: string; keys: Map<string, KeyObject> }>();

  constructor(readonly audience: string, registrations: readonly IssuerRegistration[]) {
    if (!httpsIdentifier(audience)) throw new Error("WAG audience must be an HTTPS identifier");
    for (const registration of registrations) {
      if (!httpsIdentifier(registration.issuer) || this.#registrations.has(registration.issuer)) {
        throw new Error("Each WAG issuer must identify one registration");
      }
      const keys = new Map<string, KeyObject>();
      for (const key of registration.keys) {
        if (key.kty !== "EC" || key.crv !== "P-256" || key.alg !== "ES256" || key.use !== "sig" || keys.has(key.kid)) {
          throw new Error("Unsupported or duplicate WAG verification key");
        }
        keys.set(identifier.parse(key.kid), publicKey(key));
      }
      if (!keys.size) throw new Error("WAG registration requires a verification key");
      this.#registrations.set(registration.issuer, { workspaceId: identifier.parse(registration.workspaceId), keys });
    }
  }

  trustsKey(issuer: string, kid: string): boolean {
    return this.#registrations.get(issuer)?.keys.has(kid) ?? false;
  }

  verify(assertion: string, now: number): { claims: WagClaims; kid: string } | null {
    if (assertion.length > 8192) return null;
    const [head, body, sig, extra] = assertion.split(".");
    if (!head || !body || !sig || extra !== undefined) return null;
    try {
      const { kid } = headerSchema.parse(parseSegment(head));
      const claims = claimsSchema.parse(parseSegment(body));
      const registration = this.#registrations.get(claims.iss);
      if (!registration || registration.workspaceId !== claims[WORKLOAD_CLAIM].workspace_id) return null;
      if (claims.aud !== this.audience || claims.iat > now + 5 || claims.exp <= now ||
          claims.exp <= claims.iat || claims.exp - claims.iat > GRANT_TTL_SECONDS) return null;

      const key = registration.keys.get(kid);
      const signature = decode(sig);
      return key && signature.length === 64 &&
        verify("sha256", Buffer.from(`${head}.${body}`, "ascii"), { key, dsaEncoding: "ieee-p1363" }, signature)
        ? { claims, kid }
        : null;
    } catch {
      return null;
    }
  }
}
