import { cancellableDatabase } from "./alert-cancellation.js";
import { inboxRequestStatus, type InboxDeps, type InboxOwner, type InboxRow } from "./engine.js";
import type { InboxAlert, InboxAlertSink } from "./notifications.js";

export type Producer = Record<string, unknown> & {
  workspace_id: string; owner_user_id: string; scope_id: string; gateway_origin: string;
  encrypted_credential: string; expires_at: Date | string;
};
type TransportRow = Record<string, unknown> & {
  transport_scope_id: string | null; transport_expires_at: Date | string | null;
  attempts: number; next_attempt_at: Date | string;
};
export type DecryptAlertProducer = (ciphertext: string) => Promise<string> | string;
export type AlertFetch = (input: string, init: RequestInit) => Promise<Response>;
const unavailable = () => new Error("owner_inbox_alert_unavailable");

/** Sealed producer records are server-only; copying ciphertext to another owner fails closed. */
export function producerCredential(raw: string, producer: Producer) {
  try {
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw unavailable();
    const record = value as Record<string, unknown>;
    if (record.workspace_id !== producer.workspace_id || record.owner_user_id !== producer.owner_user_id ||
      record.scope_id !== producer.scope_id || record.gateway_origin !== producer.gateway_origin ||
      typeof record.credential !== "string") throw unavailable();
    const fields = Object.keys(record).sort().join();
    // An outstanding v1 lease can never become a v2 send, even on a lost acknowledgment.
    const v2 = /^mobile_v2_[A-Za-z0-9_-]{1,118}$/.test(producer.scope_id);
    if (!v2 && record.version === 1 && fields === "credential,gateway_origin,owner_user_id,scope_id,version,workspace_id" &&
      /^oia_live_[A-Za-z0-9_-]{43,128}$/.test(record.credential)) return {version: 1, token: record.credential} as const;
    if (v2 && record.version === 2 && fields === "credential,gateway_origin,owner_user_id,register,scope_id,verify,version,workspace_id" &&
      /^mpa_live_[A-Za-z0-9_-]{43,128}$/.test(record.credential) &&
      typeof record.register === "string" && /^mpd_live_[A-Za-z0-9_-]{43,128}$/.test(record.register) &&
      typeof record.verify === "string" && /^mpv_live_[A-Za-z0-9_-]{43,128}$/.test(record.verify)) {
      return {version: 2, token: record.credential, register: record.register, verify: record.verify} as const;
    }
    throw unavailable();
  } catch { throw unavailable(); } // JSON error text can contain the secret: never retain it.
}

export function producerEndpoint(origin: string, path: "/v1/notifications/owner-inbox" | "/v2/notifications/owner-inbox" | "/v2/mobile/push-device"): string {
  try {
    const url = new URL(origin);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      url.pathname !== "/" || /[?#]/.test(origin)) throw unavailable();
    return new URL(path, url.origin).toString();
  } catch { throw unavailable(); }
}

/**
 * Exact HTTP seam to the generic receiver. Freeze scope and expiry once, so
 * credential rotation and lost acknowledgements retain the same logical hint.
 * No network call holds database locks and no human bearer is accepted here.
 */
export function createOwnerInboxAlertSink(deps: InboxDeps, decrypt: DecryptAlertProducer,
  fetchImpl: AlertFetch = (input, init) => globalThis.fetch(input, init)): InboxAlertSink {
  return async (alert: InboxAlert, signal: AbortSignal) => {
    if (alert.destination !== "mobile" || signal.aborted) throw unavailable();
    const database=cancellableDatabase(deps.database,signal);
    const owner: InboxOwner = { workspaceId: alert.workspaceId, ownerUserId: alert.ownerUserId };
    const prepared = await database.transaction(async tx => {
      if (signal.aborted || !await deps.member(tx, owner)) throw unavailable();
      const source = alert.requestId.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
      const row = (await tx.query<InboxRow>(`SELECT * FROM ${source}
        WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR SHARE`,
        [owner.workspaceId, owner.ownerUserId, alert.requestId])).rows[0];
      const producer = (await tx.query<Producer>(`SELECT * FROM human_inbox_alert_producers
        WHERE workspace_id=$1 AND owner_user_id=$2 AND revoked_at IS NULL FOR SHARE`,
        [owner.workspaceId, owner.ownerUserId])).rows[0];
      const outbox = (await tx.query<TransportRow>(`SELECT transport_scope_id,transport_expires_at,attempts,next_attempt_at FROM human_inbox_outbox
        WHERE id=$1 AND workspace_id=$2 AND owner_user_id=$3 AND request_id=$4 AND destination='mobile'
          AND delivered_at IS NULL AND settled_at IS NULL FOR UPDATE`,
        [alert.idempotencyKey, owner.workspaceId, owner.ownerUserId, alert.requestId])).rows[0];
      const now = new Date((await tx.query<{ at: Date | string }>("SELECT clock_timestamp() at")).rows[0]!.at);
      if (signal.aborted || !row || !producer || !outbox || inboxRequestStatus(row, now) !== "pending" ||
        new Date(producer.expires_at) <= now || new Date(outbox.next_attempt_at) <= now) throw unavailable();
      if (outbox.transport_scope_id && outbox.transport_scope_id !== producer.scope_id) throw unavailable();
      const expiry = outbox.transport_expires_at ? new Date(outbox.transport_expires_at) :
        new Date(Math.min(now.getTime() + 3_600_000, new Date(producer.expires_at).getTime(),
          row.expires_at ? new Date(row.expires_at).getTime() : Infinity));
      if (expiry <= now || expiry > new Date(producer.expires_at)) throw unavailable();
      if (!outbox.transport_expires_at) await tx.query(`UPDATE human_inbox_outbox
        SET transport_scope_id=$2,transport_expires_at=$3 WHERE id=$1`, [alert.idempotencyKey, producer.scope_id, expiry]);
      return { producer, expiresAt: Math.floor(expiry.getTime() / 1000), attempts:outbox.attempts, leaseUntil:new Date(outbox.next_attempt_at) };
    });
    // Decryption can await a platform crypto provider. Check cancellation after it.
    let credential: ReturnType<typeof producerCredential>;
    try { credential = producerCredential(await decrypt(prepared.producer.encrypted_credential), prepared.producer); }
    catch { throw unavailable(); }
    if (signal.aborted || prepared.expiresAt <= Math.floor(Date.now() / 1000)) throw unavailable();
    // Recheck membership, source, producer binding and frozen transport after
    // decryption waits. Read locks are released before sending the hint.
    const valid = await database.transaction(async tx => {
      if (!await deps.member(tx, owner)) return false;
      const source = alert.requestId.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
      const row = (await tx.query<InboxRow>(`SELECT * FROM ${source}
        WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR SHARE`,
        [owner.workspaceId, owner.ownerUserId, alert.requestId])).rows[0];
      const binding = (await tx.query(`SELECT scope_id FROM human_inbox_alert_producers
        WHERE workspace_id=$1 AND owner_user_id=$2 AND scope_id=$3 AND gateway_origin=$4
          AND encrypted_credential=$5 AND revoked_at IS NULL AND expires_at>clock_timestamp()
          AND expires_at>=to_timestamp($6) FOR SHARE`,
        [owner.workspaceId, owner.ownerUserId, prepared.producer.scope_id, prepared.producer.gateway_origin,
          prepared.producer.encrypted_credential,prepared.expiresAt])).rows[0];
      const queued = (await tx.query(`SELECT id FROM human_inbox_outbox WHERE id=$1 AND workspace_id=$2 AND owner_user_id=$3
        AND request_id=$4 AND transport_scope_id=$5 AND transport_expires_at>clock_timestamp()
        AND attempts=$6 AND next_attempt_at>clock_timestamp()
        AND delivered_at IS NULL AND settled_at IS NULL FOR SHARE`,
        [alert.idempotencyKey, owner.workspaceId, owner.ownerUserId, alert.requestId, prepared.producer.scope_id,prepared.attempts])).rows[0];
      const now = new Date((await tx.query<{ at: Date | string }>("SELECT clock_timestamp() at")).rows[0]!.at);
      return !signal.aborted && !!binding && !!queued && !!row && inboxRequestStatus(row, now) === "pending" &&
        (!row.expires_at || new Date(row.expires_at).getTime()>=prepared.expiresAt*1000) &&
        prepared.expiresAt > Math.floor(now.getTime() / 1000) && prepared.leaseUntil>now;
    });
    if (!valid || signal.aborted) throw unavailable();
    let response:Response;
    try {response = await fetchImpl(producerEndpoint(prepared.producer.gateway_origin,
      credential.version === 2 ? "/v2/notifications/owner-inbox" : "/v1/notifications/owner-inbox"), {
      method: "POST", redirect: "error", signal,
      headers: { Authorization: `Bearer ${credential.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ...(credential.version === 2 ? {scope_id: prepared.producer.scope_id} : {}), idempotency_key: alert.idempotencyKey, request_id: alert.requestId, expires_at: prepared.expiresAt }),
    });} catch {throw unavailable();}
    if (signal.aborted || response.status !== 202) throw unavailable();
    let acknowledgement:unknown;
    try {acknowledgement=await response.json();} catch {throw unavailable();}
    if(signal.aborted || !acknowledgement || typeof acknowledgement!=="object" ||
      (acknowledgement as {ok?:unknown}).ok!==true ||
      (acknowledgement as {data?:{accepted?:unknown}}).data?.accepted!==true) throw unavailable();
    // A successful response is durable receiver acceptance, never device-display proof.
  };
}
