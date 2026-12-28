import { z } from "zod";
import { normalizeDesktopSourceId } from "../desktop-source-id.js";
import type { MessagingDeps } from "../messaging/identity.js";
import { DesktopIdentityUnavailable, findDesktopIdentityByAddress, verifyDesktopIdentity } from "../messaging/desktop-identities.js";
import { createRelaycastClient } from "../messaging/relaycast.js";
import type { ControlPlaneStore } from "../store.js";
import { connectSenderId } from "./sender.js";
import { ConnectError } from "./store.js";

/**
 * `POST /cloud/api/v1/connect/desktop-seats`: Agent Relay Desktop asks for the
 * room bearer of a seat that a chat it hosts holds through the MCP tools.
 * Control's wake notice names only the room; Desktop answers it by claiming
 * the seat for the chat the notice was addressed to, then polls the room and
 * injects its messages, as for a room it created or joined itself.
 */
export const DesktopSeatClaim = z.object({
  connect_id: z.string().uuid(),
  address: z.string().max(512).regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}@[A-Za-z0-9][A-Za-z0-9._-]{0,382}$/),
  source_id: z.string().min(1).max(200),
}).strict();

/**
 * The same identity checks as the wake sender (wake.ts): `address` is this
 * person's synced Desktop identity in this workspace, synced from the asking
 * installation (`source_id`), and Relaycast still vouches for it. A missing or
 * foreign identity reads as no seat; an outage is a 503, never a refusal.
 * Returns the agent id this workspace's Connect notices come from, so Desktop
 * acts only on a notice from that exact sender.
 */
export async function verifyDesktopSeatOwner(store: ControlPlaneStore, deps: MessagingDeps,
  input: { workspaceId: string; userId: string; address: string; sourceId: string }): Promise<{ noticeSenderId: string | null }> {
  const workspace = await store.workspaceForUser(input.workspaceId, input.userId);
  if (!workspace) throw new ConnectError("connect_not_found", 404);
  const row = await findDesktopIdentityByAddress(store.database, input.workspaceId, input.userId, input.address);
  if (!row || row.relaycastWorkspaceId !== workspace.relaycastWorkspaceId || row.nativeSessionKind === "codex_sender" ||
    normalizeDesktopSourceId(row.sourceId) !== normalizeDesktopSourceId(input.sourceId))
    throw new ConnectError("connect_not_found", 404);
  const client = createRelaycastClient({ internalOrigin: deps.relaycastUrl, fetchImpl: deps.fetchImpl });
  const gate = deps.relaygatePublicUrl
    ? createRelaycastClient({ internalOrigin: deps.relaygatePublicUrl, fetchImpl: deps.fetchImpl }) : undefined;
  try {
    await verifyDesktopIdentity({ workspaceId: workspace.id, keyring: deps.keyring, client, ...(gate ? { gate } : {}),
      relaycastApiKey: workspace.relaycastApiKey, userId: input.userId,
      relaycastWorkspaceId: workspace.relaycastWorkspaceId, row });
    return { noticeSenderId: await connectSenderId(client, workspace.relaycastApiKey, workspace.id,
      Boolean(deps.relaygatePublicUrl)) };
  } catch (error) {
    if (error instanceof DesktopIdentityUnavailable && error.failure === "invalid")
      throw new ConnectError("connect_not_found", 404);
    throw new ConnectError("connect_unavailable", 503);
  }
}
