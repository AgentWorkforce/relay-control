import { sign, type KeyObject } from "node:crypto";
import type { FetchLike } from "./connections.js";
import { drainBody } from "../drain-body.js";

export type GithubAppConfig = { appId: string; privateKey: KeyObject };

/** Only fixed codes/statuses escape this boundary; upstream text may echo secrets. */
export class GithubAppTokenError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(`GitHub App installation token unavailable (${code})`);
    this.name = "GithubAppTokenError";
  }
}

const readPermissions = {
  contents: "read", issues: "read", pull_requests: "read", checks: "read", statuses: "read",
};

type InstallationScope = {
  repositoryId: number;
  onRevocationFailed?: (token: string, expiresAt: Date) => Promise<void>;
} & ({ readOnly: true; workflows?: never; optionalReads?: readonly ("actions" | "deployments")[] }
  | { readOnly?: false; workflows?: boolean; optionalReads?: never });

export async function mintGithubInstallationToken(
  app: GithubAppConfig,
  installationId: string,
  fetchImpl: FetchLike,
  scope?: InstallationScope,
): Promise<{ accessToken: string; expiresAt: Date }> {
  if (!/^[1-9][0-9]{0,19}$/.test(installationId)) {
    throw new GithubAppTokenError("invalid_installation_id", 409);
  }
  if (scope && (!Number.isSafeInteger(scope.repositoryId) || scope.repositoryId <= 0 || (scope.readOnly && scope.workflows))) {
    throw new GithubAppTokenError("invalid_repository_scope", 409);
  }
  const requested = scope?.readOnly ? {
    ...readPermissions,
    ...(scope.optionalReads?.includes("actions") ? { actions: "read" } : {}),
    ...(scope.optionalReads?.includes("deployments") ? { deployments: "read" } : {}),
  } :
    { contents: "write", pull_requests: "write", ...(scope?.workflows ? { workflows: "write" } : {}) };
  const now = Math.floor(Date.now() / 1_000);
  let jwt: string;
  try {
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ iat: now - 60, exp: now + 540, iss: app.appId })).toString("base64url");
    const input = `${header}.${payload}`;
    jwt = `${input}.${sign("RSA-SHA256", Buffer.from(input), app.privateKey).toString("base64url")}`;
  } catch {
    throw new GithubAppTokenError("app_signing_failed", 503);
  }
  let response: Response;
  try {
    response = await fetchImpl(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
      headers: {
        authorization: `Bearer ${jwt}`,
        accept: "application/vnd.github+json",
        "content-type": "application/json",
        "user-agent": "relay-control",
        "x-github-api-version": "2022-11-28",
      },
      // Preserve the installation's granted repositories and permissions.
      body: scope ? JSON.stringify({
        repository_ids: [scope.repositoryId],
        permissions: requested,
      }) : "{}",
    });
  } catch {
    throw new GithubAppTokenError("github_unreachable", 503);
  }
  if (!response.ok) {
    const rateLimited = response.status === 429 || response.headers.get("x-ratelimit-remaining") === "0";
    throw new GithubAppTokenError(`github_http_${response.status}`, rateLimited || response.status >= 500 || response.status < 400 ? 503 : 409);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new GithubAppTokenError("invalid_token_response", 503);
  }
  const data = body && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : {};
  const expiresAt = typeof data.expires_at === "string" ? Date.parse(data.expires_at) : NaN;
  const receivedAt = Date.now();
  if (typeof data.token !== "string" || !data.token.trim() || /[\s\u0000-\u001f\u007f]/u.test(data.token) ||
      !Number.isFinite(expiresAt) || expiresAt <= receivedAt + 120_000) {
    throw new GithubAppTokenError("invalid_token_response", 503);
  }
  if (scope) {
    const permissions = data.permissions && typeof data.permissions === "object" ? data.permissions as Record<string, unknown> : {};
    const allowed: Record<string, string> = { ...requested, metadata: "read" };
    let valid = Object.entries(requested).every(([key, value]) => permissions[key] === value)
      && Object.entries(permissions).every(([key, value]) => Object.hasOwn(allowed, key) && allowed[key] === value);
    if (scope.readOnly && data.repositories !== undefined) {
      valid = valid && Array.isArray(data.repositories) && data.repositories.length === 1
        && data.repositories[0]?.id === scope.repositoryId;
    }
    try {
      const selected = await fetchImpl("https://api.github.com/installation/repositories?per_page=2", {
        method: "GET", redirect: "error", signal: AbortSignal.timeout(15_000), headers: { authorization: `Bearer ${data.token}`, accept: "application/vnd.github+json" },
      });
      const body = selected.ok ? await selected.json() as { total_count?: unknown; repositories?: Array<{ id?: unknown }> } : {};
      await drainBody(selected, "github-app.repository-scope");
      valid = valid && body.total_count === 1 && body.repositories?.length === 1 && body.repositories[0]?.id === scope.repositoryId;
    } catch { valid = false; }
    if (!valid) {
      let revokedUpstream = false;
      try {
        const revoked = await fetchImpl("https://api.github.com/installation/token", { method: "DELETE", redirect: "error", signal: AbortSignal.timeout(5000), headers: { authorization: `Bearer ${data.token}` } });
        await drainBody(revoked, "github-app.invalid-scope-revoke");
        revokedUpstream = revoked.ok || [401,404].includes(revoked.status);
      } catch { /* Canonical caller retains encrypted retry state below. */ }
      if (!revokedUpstream) {
        try { await scope.onRevocationFailed?.(data.token, new Date(expiresAt)); }
        catch { throw new GithubAppTokenError("provider_cleanup_unavailable",503); }
      }
      throw new GithubAppTokenError("installation_scope_invalid", 503);
    }
  }
  // GitHub's clock may be ahead of ours. Bound cache lifetime locally rather
  // than rejecting every otherwise valid token until the clocks converge.
  return { accessToken: data.token, expiresAt: new Date(Math.min(expiresAt, receivedAt + 3_600_000)) };
}
