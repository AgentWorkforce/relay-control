import { z } from "zod";
import type { RelayNodePrincipal } from "../admin/api-tokens.js";
import type { RelayNodeCredentials } from "../relay-node/credentials.js";
import { GRANT_TTL_SECONDS, httpsIdentifier, type WagIssuer } from "./assertion.js";
import type { WagAuthority } from "./authority.js";
import type { PostgresWagStore } from "./store.js";

export const WORKLOAD_GRANT_PATH = "/relay-node/v1/workloads/grant";

const requestSchema = z.strictObject({
  spawn_id: z.uuid(),
  worker_id: z.string().min(1).max(200),
  resource: z.string().max(2048).refine(httpsIdentifier),
});

type WorkloadPolicy = {
  issuer: WagIssuer;
  permissionTier: string;
  scopes: readonly string[];
};

export function createWagSpawnBroker(options: {
  authority: WagAuthority;
  store: Pick<PostgresWagStore, "admitReadySpawn">;
  audience: string;
  /** The same spawn ceiling across all approved resources; the authority narrows it per resource. */
  policyFor(input: { workspaceId: string; spawnId: string; resource: string }): Promise<WorkloadPolicy | null>;
}) {
  return async function issue(
    principal: RelayNodePrincipal,
    nodeCredentials: Pick<RelayNodeCredentials, "find">,
    input: unknown,
  ) {
    const parsed = requestSchema.safeParse(input);
    if (!parsed.success) return { status: 400, body: { error: "invalid_request" } };
    const enrolled = await nodeCredentials.find({ workspaceId: principal.workspaceId, nodeName: principal.nodeName });
    if (!enrolled || enrolled.apiTokenId !== principal.tokenId || enrolled.organizationId !== principal.organizationId) {
      return { status: 403, body: { error: "node_binding_required" } };
    }

    const { spawn_id: spawnId, worker_id: workerId, resource } = parsed.data;
    const policy = await options.policyFor({ workspaceId: principal.workspaceId, spawnId, resource });
    if (!policy || !policy.scopes.length) return { status: 403, body: { error: "resource_refused" } };
    const subject = await options.store.admitReadySpawn({
      issuer: policy.issuer.issuer, spawnId, workerId, workspaceId: principal.workspaceId,
      nodeId: enrolled.relaycastNodeId, permissionTier: policy.permissionTier, scopes: policy.scopes,
    });
    if (!subject) return { status: 403, body: { error: "workload_refused" } };
    const assertion = await options.authority.issueForWorkload(policy.issuer, subject, options.audience, resource);
    if (!assertion) return { status: 403, body: { error: "workload_refused" } };
    return { status: 200, body: { assertion, expires_in: GRANT_TTL_SECONDS } };
  };
}

export type WagSpawnBroker = ReturnType<typeof createWagSpawnBroker>;
