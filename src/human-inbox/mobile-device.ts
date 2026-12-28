import { drainBody } from "../drain-body.js";
import { timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { inboxRequestStatus, type InboxDeps, type InboxRow } from "./engine.js";
import { producerCredential, producerEndpoint, type DecryptAlertProducer, type Producer } from "./alert-transport.js";

const device = z.object({
  installation_id: z.string().uuid(),
  generation: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  device_token: z.string().regex(/^[0-9a-f]{64,256}$/),
  environment: z.enum(["production", "sandbox"]),
  apns_topic: z.enum(["com.agentworkforce.relayipad", "com.agentworkforce.relayipad.alpha"]),
  consent: z.literal("owner_inbox_push_v1").optional(),
}).strict();
const id = z.string().regex(/^[a-zA-Z0-9_-]{1,128}$/);
const check = z.object({
  owner_user_id: z.string().uuid(), session_id: z.string().uuid(), scope_id: id, idempotency_key: id,
  request_id: z.string().regex(/^(apq_|huq_)[A-Za-z0-9_-]{1,124}$/),
}).strict();
type Input = {
  workspaceId: string; method: string; body: unknown; bearer: string;
  owner?: { userId: string; sessionId: string };
  sessionLive: (userId: string, sessionId: string) => Promise<boolean>;
};
const error = (status: number, code: string) => ({ status, body: { ok: false, error: { code } } });
const ok = (data: Record<string, boolean>) => ({ status: 200, body: { ok: true, data } });
const denied = error(401, "unauthorized");
const unavailable = error(503, "mobile_push_unavailable");

function registrationFailure(status: number) {
  if (status === 409) return error(409, "stale_registration");
  if (status === 429) return error(429, "device_limit");
  return unavailable;
}

/** A callback is authorized independently of the registration and enqueue
 * credentials. All three are sealed to the same workspace and owner. */
export async function handleMobileDevice(deps: InboxDeps, decrypt: DecryptAlertProducer, input: Input) {
  const verify = input.method === "POST";
  if (verify && !/^mpv_live_[A-Za-z0-9_-]{43,128}$/.test(input.bearer)) return denied;
  const proof = verify ? check.safeParse(input.body).data : undefined;
  const registration = verify ? undefined : device.safeParse(input.body).data;
  if (!verify && !["PUT", "DELETE"].includes(input.method)) return error(405, "method_not_allowed");
  if (verify ? !proof : !registration || (input.method === "PUT" && !registration.consent)) return error(400, "invalid_request");
  const userId = verify ? proof?.owner_user_id : input.owner?.userId;
  const sessionId = verify ? proof?.session_id : input.owner?.sessionId;
  if (!userId || !sessionId) return denied;
  const owner = { workspaceId: input.workspaceId, ownerUserId: userId };
  try {
    const producer = (await deps.database.query<Producer>(`SELECT * FROM human_inbox_alert_producers
      WHERE workspace_id=$1 AND owner_user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()`,
      [input.workspaceId, userId])).rows[0];
    if (!producer) return verify ? denied : unavailable;
    const grant = producerCredential(await decrypt(producer.encrypted_credential), producer);
    if (grant.version !== 2) return verify ? denied : unavailable;
    if (proof && (proof.scope_id !== producer.scope_id || grant.verify.length !== input.bearer.length ||
      !timingSafeEqual(Buffer.from(grant.verify), Buffer.from(input.bearer)))) return denied;
    const active = await deps.database.transaction(async tx => {
      if (!await deps.member(tx, owner)) return false;
      const binding = (await tx.query(`SELECT 1 FROM human_inbox_alert_producers WHERE workspace_id=$1
        AND owner_user_id=$2 AND scope_id=$3 AND encrypted_credential=$4 AND gateway_origin=$5
        AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`,
        [input.workspaceId, userId, producer.scope_id, producer.encrypted_credential, producer.gateway_origin])).rows[0];
      if (!binding || !proof) return !!binding;
      const source = proof.request_id.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
      const row = (await tx.query<InboxRow>(`SELECT r.*, clock_timestamp() AS checked_at FROM ${source} r
        JOIN human_inbox_outbox o ON o.request_id=r.id AND o.workspace_id=r.workspace_id AND o.owner_user_id=r.owner_user_id
        WHERE r.workspace_id=$1 AND r.owner_user_id=$2 AND r.id=$3 AND o.id=$4 AND o.destination='mobile'
          AND o.transport_scope_id=$5 AND o.transport_expires_at>clock_timestamp() AND o.settled_at IS NULL FOR SHARE`,
        [input.workspaceId, userId, proof.request_id, proof.idempotency_key, proof.scope_id])).rows[0];
      return !!row && inboxRequestStatus(row, new Date(row.checked_at as string)) === "pending";
    });
    // A lock wait may span a token revocation. Recheck after the transaction.
    const live = active && await input.sessionLive(userId, sessionId);
    if (proof) return ok({ eligible: live });
    if (!live || !registration) return error(403, "forbidden");
    const response = await globalThis.fetch(producerEndpoint(producer.gateway_origin, "/v2/mobile/push-device"), {
      method: input.method, redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { Authorization: "Bearer " + grant.register, "Content-Type": "application/json" },
      body: JSON.stringify({ ...registration, session_id: sessionId, scope_id: producer.scope_id }),
    });
    if (response.status !== 200) {
      await drainBody(response, "mobile-device");
      return registrationFailure(response.status);
    }
    const receipt = await response.json() as {ok?: boolean;data?:{registered?: boolean}};
    const registered = input.method === "PUT";
    if (!receipt.ok || receipt.data?.registered !== registered) return unavailable;
    return ok({ registered });
  } catch { return unavailable; }
}
