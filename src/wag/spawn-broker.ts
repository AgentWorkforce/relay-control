import { z } from "zod";
import type { RelayNodePrincipal } from "../admin/api-tokens.js";
import type { RelayNodeCredentials } from "../relay-node/credentials.js";
import { GRANT_TTL_SECONDS, httpsIdentifier, type WagIssuer } from "./assertion.js";
import type { WagAuthority } from "./authority.js";
import type { PostgresWagStore } from "./store.js";

export const WORKLOAD_GRANT_PATH = "/relay-node/v1/workloads/grant";

const requestFields = {
  worker_id: z.string().min(1).max(200),
  resource: z.string().max(2048).refine(httpsIdentifier),
};
const requestSchema = z.union([
  z.strictObject({ ...requestFields, spawn_id: z.uuid() }),
  z.strictObject({ ...requestFields, invocation_id: z.string().min(1).max(200) }),
]);

type WorkloadPolicy = {
  issuer: WagIssuer;
  permissionTier: string;
  scopes: readonly string[];
};

export function createWagSpawnBroker(options: {
  authority: WagAuthority;
  store: Pick<PostgresWagStore, "admitReadySpawn" | "readySpawnForInvocation">;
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

    const { worker_id: workerId, resource } = parsed.data;
    const spawnId = "spawn_id" in parsed.data ? parsed.data.spawn_id : await options.store.readySpawnForInvocation({
      invocationId: parsed.data.invocation_id, workspaceId: principal.workspaceId, workerId, nodeId: enrolled.relaycastNodeId,
    });
    if (!spawnId) return { status: 403, body: { error: "workload_refused" } };
    const policy = await options.policyFor({ workspaceId: principal.workspaceId, spawnId, resource });
    if (!policy || !policy.scopes.length) return { status: 403, body: { error: "resource_refused" } };
    const subject = await options.store.admitReadySpawn({
      issuer: policy.issuer.issuer, spawnId, workerId, workspaceId: principal.workspaceId,
      nodeId: enrolled.relaycastNodeId, nodeTokenId: principal.tokenId, permissionTier: policy.permissionTier, scopes: policy.scopes,
    });
    if (!subject) return { status: 403, body: { error: "workload_refused" } };
    const assertion = await options.authority.issueForWorkload(policy.issuer, subject, options.audience, resource);
    if (!assertion) return { status: 403, body: { error: "workload_refused" } };
    return { status: 200, body: { assertion, expires_in: GRANT_TTL_SECONDS } };
  };
}

export type WagSpawnBroker = ReturnType<typeof createWagSpawnBroker>;
