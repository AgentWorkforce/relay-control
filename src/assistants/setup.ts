import type { SelfhostConfig } from "../config.js";
import { createRelaycastClient } from "../messaging/relaycast.js";
import type { ControlPlaneStore } from "../store.js";
import { HostedAssistants } from "./hosted.js";
import { AssistantInboxes } from "./inbox.js";

export function createHostedAssistants(store: ControlPlaneStore, config: SelfhostConfig,
  fetches: { relaycast?: typeof fetch; webhook?: typeof fetch } = {}): HostedAssistants {
  return new HostedAssistants({
    database: store.database, keyring: config.encryptionKeyring, publicOrigin: new URL(config.publicBaseUrl).origin,
    pageOrigin: new URL(config.dashboardUrl).origin,
    webhookOrigins: config.assistantWebhookOrigins ?? [], ...(fetches.webhook ? { fetchImpl: fetches.webhook } : {}),
    inboxes: new AssistantInboxes({ database: store.database, keyring: config.encryptionKeyring,
      gateOnly: Boolean(config.relaygatePublicUrl), binding: workspaceId => store.existingRelaycastBinding(workspaceId),
      relaycast: createRelaycastClient({ internalOrigin: config.relaycastUrl, ...(fetches.relaycast ? { fetchImpl: fetches.relaycast } : {}) }) }),
  });
}

/** Webhook delivery, one pass at a time. A failure is reported without its cause, which may name a partner. */
export function assistantMaintenance(hosted: Pick<HostedAssistants, "deliver">, report: () => void) {
  let running = false;
  return async () => {
    if (running) return;
    running = true;
    try { await hosted.deliver(); } catch { report(); } finally { running = false; }
  };
}
