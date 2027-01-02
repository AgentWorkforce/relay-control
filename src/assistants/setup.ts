import type { SelfhostConfig } from "../config.js";
import { createRelaycastClient } from "../messaging/relaycast.js";
import type { ControlPlaneStore } from "../store.js";
import { HostedAssistants } from "./hosted.js";
import type { Mailer } from "../identity/mailer.js";
import { AssistantInboxes } from "./inbox.js";
import { sendNotices } from "./notices.js";

export function createHostedAssistants(store: ControlPlaneStore, config: SelfhostConfig,
  fetches: { relaycast?: typeof fetch; webhook?: typeof fetch } = {}): HostedAssistants {
  return new HostedAssistants({
    museEnabled: config.mcpOAuth?.enabled === true && !config.mcpOAuth.unavailable && config.mcpOAuth.eventsEnabled === true,
    database: store.database, keyring: config.encryptionKeyring, publicOrigin: new URL(config.publicBaseUrl).origin,
    pageOrigin: new URL(config.dashboardUrl).origin,
    partnerWorkspaces: config.assistantPartnerWorkspaces ?? [],
    webhookOrigins: config.assistantWebhookOrigins ?? [], ...(fetches.webhook ? { fetchImpl: fetches.webhook } : {}),
    inboxes: new AssistantInboxes({ database: store.database, keyring: config.encryptionKeyring,
      gateOnly: Boolean(config.relaygatePublicUrl), binding: workspaceId => store.existingRelaycastBinding(workspaceId),
      relaycast: createRelaycastClient({ internalOrigin: config.relaycastUrl, ...(fetches.relaycast ? { fetchImpl: fetches.relaycast } : {}) }) }),
  });
}

/** Emails people whose approval a connected app is waiting for. Off without SELFHOST_SMTP_*. */
export function assistantNotices(store: ControlPlaneStore, config: SelfhostConfig, mailer: Mailer) {
  return { deliver: () => sendNotices({ database: store.database, mailer, pageOrigin: new URL(config.dashboardUrl).origin }) };
}

/** Webhook or email delivery, one pass at a time. A failure is reported without its cause, which may name a partner. */
export function assistantMaintenance(outbox: Pick<HostedAssistants, "deliver">, report: () => void) {
  let running = false;
  return async () => {
    if (running) return;
    running = true;
    try { await outbox.deliver(); } catch { report(); } finally { running = false; }
  };
}
