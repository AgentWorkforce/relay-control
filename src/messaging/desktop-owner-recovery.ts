import { createHash, timingSafeEqual } from "node:crypto";
import { z } from "zod";

// Keep this verifier identical across Control and Cloud. The request contains
// no account identifier, workspace key, raw agent token or principal choice.
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const identifier = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
export const recoveryRequest = z.object({
  source_id: z.string().uuid().transform(value => value.toLowerCase()),
  owner_recovery: z.object({
    agent_id: identifier,
    relay_workspace_id: identifier,
    name: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/),
    address: z.string().min(3).max(256),
    session_kind: z.enum(["codex", "claude-terminal", "grok", "grok-open", "pi", "copilot", "cursor-cli", "antigravity", "opencode", "opencode-open"]),
    session_id: z.string().min(1).max(128),
    credential_hash: digest,
  }).strict(),
}).strict();
export type RecoveryRequest = z.infer<typeof recoveryRequest>;

const snapshot = z.object({
  agent_id: identifier, workspace_id: identifier, name: z.string(), address: z.string(),
  source: z.string(), session_kind: z.string(), session_id: z.string(),
  registration_revision: digest, principal_ref: z.string().nullable(),
});
const receipt = z.object({ agent_id: identifier, bound: z.boolean(), audit_id: identifier });
const envelope = z.object({ ok: z.literal(true), data: z.unknown() });
const hash = (value: string) => createHash("sha256").update(value).digest("hex");

export class OwnershipConflict extends Error {
  constructor() { super("Desktop ownership could not be established"); }
}

type BindingClient = { origin: string; secret: string; fetchImpl?: typeof globalThis.fetch };
function bindingClient(input: BindingClient, relayWorkspaceId: string, agentId: string) {
  if (!identifier.safeParse(agentId).success || !identifier.safeParse(relayWorkspaceId).success) throw new OwnershipConflict();
  const url = input.origin.replace(/\/+$/, "") + "/internal/workspaces/" + relayWorkspaceId +
    "/agents/" + agentId + "/owner-binding";
  const signal = AbortSignal.timeout(5_000);
  return async (method: "GET" | "PUT", body?: unknown) => {
    const init: RequestInit = {
      method, redirect: "error", signal, cache: "no-store",
      headers: { authorization: "Bearer " + input.secret, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    };
    const response = input.fetchImpl ? await input.fetchImpl(url, init) : await globalThis.fetch(url, init);
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      if (response.status === 404 || response.status === 409) throw new OwnershipConflict();
      throw new Error("Registration verification unavailable");
    }
    return envelope.parse(await response.json()).data;
  };
}

const desktopPrincipal = (workspaceId: string, relayWorkspaceId: string, userId: string) =>
  hash(JSON.stringify(["desktop-owner-v1", workspaceId, relayWorkspaceId, userId]));

function configuredValues(value: string | undefined) {
  return value?.split(",").map(item => item.trim()).filter(Boolean) ?? [];
}

export function desktopBindingWorkspaces() {
  return configuredValues(process.env.RELAYCAST_DESKTOP_OWNER_WORKSPACES);
}

export function requiresDesktopBinding(workspaceId: string) {
  return desktopBindingWorkspaces().includes(workspaceId);
}

export function desktopRecoveryApprovals() {
  return configuredValues(process.env.RELAYCAST_DESKTOP_OWNER_APPROVALS);
}

export type DesktopOwner = {
  workspaceId: string; relayWorkspaceId: string; userId: string; agentId: string;
  name: string; address: string; sessionKind?: string | null; sessionId?: string | null;
};

/** A GET must carry a current internal receipt. Legacy ownership metadata,
 * including a matching owner_hash or a previous sync, cannot substitute. */
export async function verifyDesktopBinding(client: BindingClient, owner: DesktopOwner): Promise<boolean> {
  const { workspaceId, relayWorkspaceId, userId, agentId, sessionKind, sessionId } = owner;
  try {
    const call = bindingClient(client, relayWorkspaceId, agentId);
    const current = snapshot.parse(await call("GET"));
    const kind = sessionKind === "claude_bound" ? "claude" : sessionKind?.replace(/_sender$/, "");
    return current.workspace_id === relayWorkspaceId && current.agent_id === agentId &&
      current.name === owner.name && current.address === owner.address && current.source === "relay-desktop" &&
      (!kind || (current.session_kind.replace(/-(terminal|cli|open)$/, "") === kind && current.session_id === sessionId)) &&
      current.principal_ref === desktopPrincipal(workspaceId, relayWorkspaceId, userId);
  } catch (error) {
    if (error instanceof OwnershipConflict) return false;
    throw error;
  }
}

/** The caller holds the exact historical row for this account and source
 * under a shared lock through the conditional write. Never transfer an
 * identity, repair by name, or follow a redirect with admin credentials. */
export async function restoreDesktopOwner(input: {
  request: RecoveryRequest;
  workspaceId: string;
  userId: string;
  relayWorkspaceId: string;
  history: {
    agentId: string; name: string; address: string; sessionKind: string | null;
    sessionId: string | null; token: string;
  };
  approvals: readonly string[];
} & BindingClient) {
  const { request, workspaceId, userId, relayWorkspaceId, history } = input;
  const { owner_recovery: proof } = request;
  // Sync stores provider kinds. Relaycast must still match the exact
  // registration kind (including the local transport suffix) below.
  const nativeKind = proof.session_kind.replace(/-(terminal|cli|open)$/, "");
  const historicalKind = history.sessionKind === "claude_bound" ? "claude" : history.sessionKind;
  if (proof.relay_workspace_id !== relayWorkspaceId || proof.agent_id !== history.agentId ||
    proof.name !== history.name || proof.address !== history.address || !proof.address.startsWith(proof.name + "@") ||
    proof.session_id !== history.sessionId || nativeKind !== historicalKind || !history.token ||
    !timingSafeEqual(Buffer.from(hash(history.token)), Buffer.from(proof.credential_hash))) {
    throw new OwnershipConflict();
  }
  const call = bindingClient(input, relayWorkspaceId, proof.agent_id);
  const registration = snapshot.parse(await call("GET"));
  const principal = desktopPrincipal(workspaceId, relayWorkspaceId, userId);
  if (registration.workspace_id !== relayWorkspaceId || registration.agent_id !== proof.agent_id ||
    registration.name !== proof.name || registration.address !== proof.address ||
    registration.source !== "relay-desktop" || registration.session_kind !== proof.session_kind ||
    registration.session_id !== proof.session_id ||
    (registration.principal_ref !== null && registration.principal_ref !== principal)) {
    throw new OwnershipConflict();
  }
  // Historical sync proves continuity of a credential, but its legacy
  // owner_hash could have been supplied by a workspace administrator.
  const auditRef = hash(JSON.stringify([principal, request.source_id, proof.agent_id, registration.registration_revision]));
  if (registration.principal_ref === null && !input.approvals.includes(auditRef)) throw new OwnershipConflict();
  const result = receipt.parse(await call("PUT", {
    expected_registration_revision: registration.registration_revision,
    expected_credential_hash: proof.credential_hash,
    principal_ref: principal,
    audit_ref: auditRef,
    legacy_owner: { cloud_user_id: userId, cloud_workspace_id: workspaceId },
  }));
  if (result.agent_id !== proof.agent_id) throw new Error("Unexpected recovery receipt");
  return { agent_id: result.agent_id, recovered: result.bound, audit_id: result.audit_id };
}
