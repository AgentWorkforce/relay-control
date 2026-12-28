import { currentDesktopOwner } from "./desktop-owner-policy.js";
import { createHash } from "node:crypto";
import { decryptSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database } from "../database.js";
import { memberRole, type DelegationWorkspace } from "../delegation/service.js";
import { messageSentAt } from "../delegation/relaycast-ids.js";
import { resolveTrustPath, sqlTrustReader, trustPathProvenAt, type TrustProof } from "../delegation/trust.js";
import type { RelaycastClient } from "./relaycast.js";

/** Same synchronous provenance contract as Cloud #6965; never an action approval. */
export type OwnerInputBinding = {
  workspace_id: string; owner_user_id: string; sender_agent_id: string;
  recipient_agent_id: string; session_id: string; message_id: string;
};
export type OwnerInputVerdict = { verdict: "owner_bot"; binding: OwnerInputBinding; expires_at: string }
  | { verdict: "not_owner_bot" | "refused" };
type Recipient = {
  user_id: string; agent_remote_id: string; source_id: string; native_session_kind: string | null;
  native_session_id: string | null; token_ciphertext: string; updated_at: Date | string;
};
export type OwnerInputDeps = {
  database: Database; keyring: EncryptionKeyring; relaycast: RelaycastClient;
  now: () => Date;
  observe?: (stage: string, reason?: string) => void;
};
// Work state is separate from registration: an idle, waiting, blocked or
// offline participant still owns its immutable identity (Cloud #6965).
const registeredStatus = (status: string | null) => status !== null && ["active", "idle", "waiting", "blocked", "offline", "online", "away"].includes(status);

export async function attestOwnerInput(deps: OwnerInputDeps, workspace: DelegationWorkspace,
  binding: OwnerInputBinding): Promise<OwnerInputVerdict> {
  let stage = "membership";
  const observe = (reason?: string) => { try { deps.observe?.(stage,reason); } catch { /* Telemetry is not authority. */ } };
  const at = (value: string) => { stage = value; observe(); };
  const refuse = (reason: string): OwnerInputVerdict => { observe(reason); return { verdict: "refused" }; };
  const currentMember = async () => Boolean(await memberRole(deps.database, workspace.id, binding.owner_user_id));
  const recipient = async (): Promise<Recipient | null> => {
    const rows = (await deps.database.query<Recipient>(`SELECT user_id::text,agent_remote_id,source_id,
      native_session_kind,native_session_id,token_ciphertext,updated_at FROM desktop_relay_identities
      WHERE workspace_id=$1 AND relaycast_workspace_id=$2 AND agent_remote_id=$3 LIMIT 2`,
    [workspace.id,workspace.relaycastWorkspaceId,binding.recipient_agent_id])).rows;
    const row = rows.length === 1 ? rows[0]! : null;
    return row && row.user_id === binding.owner_user_id && row.native_session_id === binding.session_id &&
      row.native_session_kind && row.native_session_kind !== "codex_sender" ? row : null;
  };
  const senderInput = { workspaceId:workspace.id, relaycastWorkspaceId:workspace.relaycastWorkspaceId,
    ownerUserId:binding.owner_user_id, agentId:binding.sender_agent_id };
  const reader = sqlTrustReader(deps.database,false,{requireDatedConnectorPin:true});
  const sender = (): Promise<TrustProof | null> => resolveTrustPath(reader,senderInput);
  const previousRoot = async () => (await deps.database.query(`
    SELECT 1 FROM mcp_oauth_grants WHERE workspace_id=$1 AND user_id=$2 AND agent_remote_id=$3
    UNION ALL SELECT 1 FROM mcp_oauth_owner_input_senders WHERE workspace_id=$1 AND user_id=$2 AND agent_remote_id=$3
    UNION ALL SELECT 1 FROM delegation_claims WHERE workspace_id=$1 AND user_id=$2 AND agent_id=$3 AND consumed_at IS NOT NULL
    LIMIT 1`, [workspace.id,binding.owner_user_id,binding.sender_agent_id])).rows.length > 0;
  if (binding.workspace_id !== workspace.id || binding.sender_agent_id === binding.recipient_agent_id ||
      !await currentMember()) return refuse("membership");
  at("recipient");
  const original = await recipient();
  if (!original) return refuse("recipient_binding");
  const token = decryptSecret(original.token_ciphertext, deps.keyring);
  at("recipient_agent");
  const live = await deps.relaycast.authenticatedAgent(token);
  const ownerHash = createHash("sha256").update(binding.owner_user_id).digest("hex");
  if (live.id !== binding.recipient_agent_id || !registeredStatus(live.status) ||
      live.metadata?.source !== "relay-desktop" || live.metadata?.owner_hash !== ownerHash ||
      (live.workspaceId && live.workspaceId !== workspace.relaycastWorkspaceId)) return refuse("recipient_identity");
  if (!await currentDesktopOwner({
    workspaceId: workspace.id, relayWorkspaceId: workspace.relaycastWorkspaceId, userId: binding.owner_user_id,
    agentId: live.id, name: live.name, address: live.address ?? "", sessionKind: original.native_session_kind,
    sessionId: original.native_session_id,
  })) return refuse("recipient_identity");
  at("delivery");
  const message = await deps.relaycast.pendingDeliveryForMessage(token, binding.message_id);
  if (!message || message.message_id !== binding.message_id || message.workspace_id !== workspace.relaycastWorkspaceId ||
      message.sender_agent_id !== binding.sender_agent_id) return refuse("delivery_binding");
  at("sender");
  const originalSender = await sender();
  let verdict: OwnerInputVerdict;
  if (!originalSender || originalSender.path.hops.length) {
    at("sender_history");
    verdict = await previousRoot() ? refuse("historical_root") : { verdict:"not_owner_bot" };
  } else {
    if (originalSender.path.root.agent_id !== binding.sender_agent_id) return refuse("sender_binding");
    at("message_time");
    const sentAt = messageSentAt(binding.message_id, message.created_at, deps.now());
    if (!sentAt || sentAt.getTime() < trustPathProvenAt(originalSender.path).getTime() + 1_000 ||
        sentAt.getTime() > deps.now().getTime() + 1_000) return refuse("message_time");
    at("sender_agent");
    const agent = await deps.relaycast.findAgentByName(workspace.relaycastApiKey, originalSender.name);
    if (!agent || agent.id !== binding.sender_agent_id || !registeredStatus(agent.status)) return refuse("sender_identity");
    verdict = { verdict:"owner_bot", binding:{...binding}, expires_at:"" };
  }
  at("recheck");
  const [fresh, freshSender, member] = await Promise.all([recipient(), sender(), currentMember()]);
  if (!member || !fresh || fresh.user_id !== original.user_id || fresh.agent_remote_id !== original.agent_remote_id ||
      fresh.source_id !== original.source_id || fresh.native_session_id !== original.native_session_id ||
      fresh.native_session_kind !== original.native_session_kind || fresh.token_ciphertext !== original.token_ciphertext ||
      new Date(fresh.updated_at).getTime() !== new Date(original.updated_at).getTime() ||
      JSON.stringify(freshSender?.path ?? null) !== JSON.stringify(originalSender?.path ?? null)) return refuse("recheck_drift");
  if (verdict.verdict === "not_owner_bot" && await previousRoot()) return refuse("historical_root");
  if (verdict.verdict === "owner_bot") return { ...verdict, expires_at:new Date(deps.now().getTime()+30_000).toISOString() };
  return verdict;
}
