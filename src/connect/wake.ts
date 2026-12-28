import type { ControlPlaneStore } from "../store.js";
import type { MessagingDeps } from "../messaging/identity.js";
import { findDesktopIdentityByAddress, verifyDesktopIdentity } from "../messaging/desktop-identities.js";
import { createRelaycastClient } from "../messaging/relaycast.js";
import { sendAsConnect } from "./sender.js";
import type { ConnectWake } from "./store.js";

/** A room-only hint sent inside the recipient's own workspace. */
export function createConnectWake(store: ControlPlaneStore, deps: MessagingDeps) {
  const dispatch = async (notice: ConnectWake, signal: AbortSignal,
    queue: { waiting: boolean }): Promise<void> => {
    const fetchImpl: typeof fetch = (input, init) => (deps.fetchImpl ?? fetch)(input, {
      ...init, signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal,
    });
    const client = createRelaycastClient({ internalOrigin: deps.relaycastUrl, fetchImpl });
    const gate = deps.relaygatePublicUrl
      ? createRelaycastClient({ internalOrigin: deps.relaygatePublicUrl, fetchImpl }) : undefined;
    const workspace = await store.workspaceForUser(notice.workspaceId, notice.userId);
    if (!workspace) throw new Error("connect_wake_unavailable");
    const row = await findDesktopIdentityByAddress(store.database, notice.workspaceId, notice.userId, notice.address);
    if (!row || row.relaycastWorkspaceId !== workspace.relaycastWorkspaceId || row.nativeSessionKind === "codex_sender")
      throw new Error("connect_wake_unavailable");
    const desktop = await verifyDesktopIdentity({ workspaceId: workspace.id, keyring: deps.keyring, client, ...(gate ? { gate } : {}),
      relaycastApiKey: workspace.relaycastApiKey, userId: notice.userId,
      relaycastWorkspaceId: workspace.relaycastWorkspaceId, row });
    queue.waiting = true;
    const delivered = await sendAsConnect(
      { database: store.database, relaycast: client, gateOnly: Boolean(deps.relaygatePublicUrl) },
      { id: workspace.id, relaycastApiKey: workspace.relaycastApiKey },
      { to: desktop.name, address: desktop.address,
        text: `New Relay Connect message in room ${notice.roomId}. Call connect_inbox.`,
        idempotencyKey: `connect-wake-${notice.roomId}-${notice.seatId}-${notice.generation}` },
      async tx => {
        const valid = await tx.query(`SELECT 1 FROM relay_connect_rooms r
          JOIN relay_connect_seats s ON s.room_id=r.id
          JOIN workspaces w ON w.id=$4
          JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=$5 AND m.role<>'guest'
          JOIN desktop_relay_identities i ON i.workspace_id=w.id AND i.user_id=$5 AND i.address=$6
          WHERE r.id=$1 AND s.id=$2 AND s.wake_pending AND s.wake_generation=$3
            AND s.user_id=$5 AND s.wake_address=$6 AND s.left_at IS NULL
            AND r.state='active' AND r.expires_at>now()
            AND w.relaycast_workspace_id=$7 AND i.id=$8
            AND ((s.role='host' AND r.workspace_id=w.id AND r.host_user_id=$5)
              OR (s.role='guest' AND s.guest_workspace_id=w.id)) LIMIT 1`,
          [notice.roomId, notice.seatId, notice.generation, notice.workspaceId, notice.userId,
            notice.address, workspace.relaycastWorkspaceId, row.id]);
        return valid.rows.length > 0;
      },
      signal,
      () => { queue.waiting = false; },
    );
    if (!delivered) throw new Error("connect_wake_unavailable");
  };
  return async (notice: ConnectWake): Promise<void> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    const queue = { waiting: false };
    try {
      await Promise.race([dispatch(notice, controller.signal, queue), new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const error = Object.assign(new Error(queue.waiting ? "connect_wake_queue_timeout" : "connect_wake_timeout"),
            { code: queue.waiting ? "connect_wake_queue_timeout" : "connect_wake_timeout" });
          controller.abort(error);
          reject(error);
        }, 5_000);
      })]);
    } finally { if (timer) clearTimeout(timer); }
  };
}
