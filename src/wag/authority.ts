import { hashSecret, opaqueToken } from "../crypto.js";
import {
  GRANT_TTL_SECONDS, RESOURCE_CLAIM, WORKLOAD_CLAIM, httpsIdentifier, parseScopes,
  type WagIssuer, type WagVerifier, type WorkloadClaims,
} from "./assertion.js";

export type Workload = Readonly<{
  issuer: string;
  subject: string;
  identity: WorkloadClaims;
  relayWorkspaceId: string;
  relayAgentId: string;
  scopes: readonly string[];
}>;

export type WorkloadAccess = Readonly<{
  issuer: string;
  subject: string;
  kid: string;
  jti: string;
  audience: string;
  scopes: readonly string[];
  expiresAt: number;
}>;
export type AccessPrincipal = Readonly<{
  active: true;
  iss: string;
  sub: string;
  principal_type: "relay_workload";
  owner_id: string;
  workspace: string;
  relaycast_workspace: string;
  relaycast_agent: string;
  spawn_id: string;
  permission_tier: string;
  scopes: readonly string[];
  aud: string;
  exp: number;
}>;

export const WORKLOAD_MESSAGE_SEND_SCOPE = "relay:message:send";

type WorkloadSender = Readonly<{
  issuer: string;
  subject: string;
  workspaceId: string;
  relayWorkspaceId: string;
  relayAgentId: string;
  resource: string;
}>;

export interface WagStore {
  loadActive(issuer: string, subject: string, signal?: AbortSignal): Promise<Workload | null>;
  // Atomically consume (issuer, jti) and write the token record while the workload is active.
  consume(tokenHash: string, access: WorkloadAccess): Promise<boolean>;
  access(tokenHash: string): Promise<WorkloadAccess | null>;
}

type ExchangeResult =
  | { access_token: string; token_type: "Bearer"; expires_in: number; scope: string }
  | { error: "invalid_grant" | "invalid_target" | "invalid_scope" };

export function isWorkloadAccessToken(token: string): boolean {
  return /^relay_wat_[A-Za-z0-9_-]{43}$/.test(token);
}

export class WagAuthority {
  constructor(private readonly options: {
    verifier: WagVerifier;
    store: WagStore;
    // Current workspace capabilities for the requesting workload at this resource.
    allowedScopes(workload: Workload, resource: string): Promise<readonly string[]>;
    resources: ReadonlySet<string>;
    now?: () => number;
  }) {
    for (const resource of options.resources) {
      if (!httpsIdentifier(resource)) throw new Error("WAG resource must be an HTTPS identifier");
    }
  }

  private now(): number {
    return this.options.now?.() ?? Math.floor(Date.now() / 1000);
  }

  private async allowed(workload: Workload, resource: string): Promise<Set<string>> {
    const live = await this.options.allowedScopes(workload, resource);
    return new Set(workload.scopes.filter(scope => live.includes(scope)));
  }

  private async loadSender(sender: WorkloadSender): Promise<Workload | null> {
    // Leave time for the response inside Cloud's two-second request budget.
    // Abort releases a checked-out connection. Race acquisition as well, since
    // the pool may take five seconds to return a queued client.
    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(controller.signal.reason);
      }, 1_500);
    });
    try {
      return await Promise.race([
        this.options.store.loadActive(sender.issuer, sender.subject, controller.signal), deadline,
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  async resolveMessageSenderOwner(sender: WorkloadSender): Promise<string | null> {
    if (!this.options.resources.has(sender.resource)) return null;
    const workload = await this.loadSender(sender);
    if (!workload || workload.identity.workspace_id !== sender.workspaceId ||
        workload.relayWorkspaceId !== sender.relayWorkspaceId || workload.relayAgentId !== sender.relayAgentId) return null;
    const allowed = await this.allowed(workload, sender.resource);
    return allowed.has(WORKLOAD_MESSAGE_SEND_SCOPE) ? workload.identity.owner_id : null;
  }

  // The supervisor authenticates its particular spawn before invoking this method.
  async issueForWorkload(issuer: WagIssuer, subject: string, audience: string, resource: string): Promise<string | null> {
    if (audience !== this.options.verifier.audience || !this.options.resources.has(resource)) return null;
    const workload = await this.options.store.loadActive(issuer.issuer, subject);
    if (!workload) return null;
    const scopes = await this.allowed(workload, resource);
    if (!scopes.size) return null;
    return issuer.issue({ subject, audience, resource, workload: workload.identity, now: this.now(), scope: [...scopes].join(" ") });
  }

  async exchange(input: { assertion: string; resource: string; scope?: string }): Promise<ExchangeResult> {
    const { verifier, store, resources } = this.options;
    const assertion = verifier.verify(input.assertion, this.now());
    if (!assertion) return { error: "invalid_grant" };
    if (!resources.has(input.resource)) return { error: "invalid_target" };

    const { claims, kid } = assertion;
    if (claims[RESOURCE_CLAIM] !== input.resource) return { error: "invalid_target" };
    const workload = await store.loadActive(claims.iss, claims.sub);
    const identity = claims[WORKLOAD_CLAIM];
    if (!workload || workload.identity.owner_id !== identity.owner_id ||
        workload.identity.workspace_id !== identity.workspace_id || workload.identity.spawn_id !== identity.spawn_id ||
        workload.identity.permission_tier !== identity.permission_tier) return { error: "invalid_grant" };

    const allowed = await this.allowed(workload, input.resource);
    const assertedScopes = claims.scope ? parseScopes(claims.scope)! : [...allowed];
    const requested = input.scope === undefined ? assertedScopes : parseScopes(input.scope);
    const scopes = requested?.filter(scope => allowed.has(scope) && assertedScopes.includes(scope)) ?? [];
    if (!scopes.length || (input.scope !== undefined && scopes.length !== requested?.length)) {
      return { error: "invalid_scope" };
    }
    const now = this.now();
    const expiresAt = Math.min(claims.exp, now + GRANT_TTL_SECONDS);
    if (expiresAt <= now) return { error: "invalid_grant" };
    const token = opaqueToken("relay_wat_");
    const issued = await store.consume(hashSecret(token), {
      issuer: claims.iss, subject: claims.sub, kid, jti: claims.jti, audience: input.resource, scopes, expiresAt,
    });
    if (!issued) return { error: "invalid_grant" };
    return { access_token: token, token_type: "Bearer", expires_in: expiresAt - now, scope: scopes.join(" ") };
  }

  async introspect(token: string, resource: string): Promise<AccessPrincipal | { active: false }> {
    if (!isWorkloadAccessToken(token) || !this.options.resources.has(resource)) return { active: false };
    const access = await this.options.store.access(hashSecret(token));
    if (!access || access.audience !== resource || access.expiresAt <= this.now() ||
        !this.options.verifier.trustsKey(access.issuer, access.kid)) return { active: false };
    const workload = await this.options.store.loadActive(access.issuer, access.subject);
    if (!workload) return { active: false };
    const allowed = await this.allowed(workload, resource);
    const scopes = access.scopes.filter(scope => allowed.has(scope));
    if (!scopes.length || access.expiresAt <= this.now()) return { active: false };

    return {
      active: true, iss: workload.issuer, sub: workload.subject, principal_type: "relay_workload",
      owner_id: workload.identity.owner_id, workspace: workload.identity.workspace_id,
      relaycast_workspace: workload.relayWorkspaceId, relaycast_agent: workload.relayAgentId,
      spawn_id: workload.identity.spawn_id, permission_tier: workload.identity.permission_tier,
      scopes, aud: resource, exp: access.expiresAt,
    };
  }
}
