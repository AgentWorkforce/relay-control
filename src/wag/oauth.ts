import { JWT_BEARER_GRANT, WAG_PROFILE, httpsIdentifier, type WagIssuer } from "./assertion.js";
import type { WagAuthority } from "./authority.js";

export const MAX_WAG_FORM_BYTES = 16_384;

function metadataPath(value: URL): string {
  return "/.well-known/oauth-authorization-server" + value.pathname.replace(/\/$/, "");
}

export function createWagOAuth(options: {
  authorizationServer: string;
  authority: WagAuthority;
  issuers: readonly WagIssuer[];
}) {
  const { authorizationServer, authority, issuers } = options;
  if (!httpsIdentifier(authorizationServer)) throw new Error("Expected an HTTPS authorization server");
  const as = new URL(authorizationServer);
  if (as.pathname !== "/oauth/workload") throw new Error("Unexpected WAG authorization server path");

  const tokenEndpoint = authorizationServer + "/token";
  const docs = new Map<string, () => unknown>();
  docs.set(metadataPath(as), () => ({
    issuer: authorizationServer,
    token_endpoint: tokenEndpoint,
    grant_types_supported: [JWT_BEARER_GRANT],
    authorization_grant_profiles_supported: [WAG_PROFILE],
    token_endpoint_auth_methods_supported: ["none"],
  }));

  for (const issuer of issuers) {
    const url = new URL(issuer.issuer);
    if (url.origin !== as.origin || !/^\/workload-issuers\/[A-Za-z0-9_-]+$/.test(url.pathname)) {
      throw new Error("Unexpected WAG issuer origin or path");
    }
    const discovery = metadataPath(url);
    if (docs.has(discovery)) throw new Error("Duplicate WAG issuer");
    const jwksPath = url.pathname + "/jwks.json";
    docs.set(discovery, () => ({ issuer: issuer.issuer, jwks_uri: url.origin + jwksPath }));
    docs.set(jwksPath, () => issuer.jwks());
  }

  return {
    tokenPath: new URL(tokenEndpoint).pathname,
    authority,
    metadata: (path: string) => docs.get(path)?.() ?? null,
    async token(form: URLSearchParams) {
      const single = (key: string) => form.getAll(key).length === 1 ? form.get(key) : null;
      const grantType = single("grant_type");
      if (!grantType) return { error: "invalid_request" };
      if (grantType !== JWT_BEARER_GRANT) return { error: "unsupported_grant_type" };
      const assertion = single("assertion");
      const resource = single("resource");
      const scope = single("scope");
      // Owner approval uses the separate existing flow until step-up is implemented.
      if (!assertion || (scope === null && form.has("scope")) ||
          form.has("authorization_details") || form.has("client_assertion")) return { error: "invalid_request" };
      if (!resource) return { error: "invalid_target" };
      return authority.exchange({ assertion, resource, ...(scope === null ? {} : { scope }) });
    },
  };
}

export type WagOAuth = ReturnType<typeof createWagOAuth>;
