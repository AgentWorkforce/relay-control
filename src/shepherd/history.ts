import { configForOrganization, expectedHistoryOrigin, historyRefused } from "../sessions/gated-organizations.js";
import { introspectionPeer } from "../auth/introspection-peer.js";
import { z } from "zod";
import { createHash } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { boundedBody, presentedSecret, secretMatches } from "../auth/introspect.js";
import { capturePolicyForCaller, readCapturePolicy, sharingDeployment, type CapturePolicy } from "../capture-policy.js";
import type { SelfhostConfig } from "../config.js";
import { encryptSecret, decryptSecret, hashSecret, opaqueToken, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { canonicalRelayhistoryOrigin } from "../relayhistory-origin.js";
import { mcpOAuthActive } from "../mcp/oauth/config.js";
import type { ShepherdBinding } from "./bindings.js";
import { deliveryRequest, historyReceiptId, validReceipt, type RelayHistoryRecord } from "./history-records.js";

export const HISTORY_CHECK = "/internal/v1/auth/shepherd-history-introspect";

export type HistoryRouting = string | ((org: string, stored: string | null) => string | null);

// Direct readers must still match the installation. A gated organization
// uses its own configured audience regardless of an imported direct URL.
function historyAudience(config: SelfhostConfig, org: string, stored: string | null) {
  const expected = expectedHistoryOrigin(config, org, stored);
  const configured = canonicalRelayhistoryOrigin(configForOrganization(config, org).relayhistoryPublicUrl);
  return expected === configured ? configured : null;
}

/**
 * Where a new record goes. An organization refused its history has no audience
 * now, but its sessions are the gate's, so its records are queued for the gate
 * and wait there (HistoryPump). Nothing is sent before authorize() accepts it.
 */
export function shepherdHistoryRouting(config: SelfhostConfig): HistoryRouting {
  return (org, stored) => historyRefused(config, org)
    ? canonicalRelayhistoryOrigin(configForOrganization(config, org).relayhistoryPublicUrl)
    : historyAudience(config, org, stored);
}

export async function enqueueHistory(
  tx: SqlExecutor,
  b: ShepherdBinding,
  records: RelayHistoryRecord[],
  now: Date,
  keys: EncryptionKeyring,
  historyOrigin: HistoryRouting | undefined,
  relay: string,
) {
  // Pin the realm observed by the producer. A rebind between reading the
  // original message and enqueue must not relabel it with the new realm.
  if (!b.historySync || !relay?.trim()) return;
  const workspace = (
    await tx.query<{ org: string; origin: string | null }>(
      `SELECT w.organization_id AS org, w.relayhistory_origin AS origin FROM workspaces w
       JOIN hosted_relay_participants p ON p.workspace_id=w.id AND p.relaycast_workspace_id=w.relaycast_workspace_id
       WHERE w.id=$1 AND w.relaycast_workspace_id=$2 AND p.id=$3 AND p.user_id=$4 AND p.chat_grant_id=$5
         AND p.agent_remote_id=$6 AND p.agent_name=$7 FOR SHARE OF w,p`,
      [b.workspaceId, relay, b.participantId, b.userId, b.grantId, b.agentId, b.agentName],
    )
  ).rows[0];
  if (!workspace) return;
  const configured = typeof historyOrigin === "function"
    ? historyOrigin(workspace.org, workspace.origin)
    : canonicalRelayhistoryOrigin(historyOrigin ?? "");
  if (typeof historyOrigin === "string" && workspace.origin !== null &&
      canonicalRelayhistoryOrigin(workspace.origin) !== configured) return;
  if (!configured?.startsWith("https://")) return;
  for (const record of records) {
    await tx.query(
      `INSERT INTO shepherd_history_outbox
      (workspace_id,user_id,grant_id,participant_id,identity_id,repo_id,event_id,capture_mode,payload_ciphertext,created_at,due_at,audience)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,$11) ON CONFLICT (identity_id,event_id) DO NOTHING`,
      [
        b.workspaceId,
        b.userId,
        b.grantId,
        b.participantId,
        b.identityId,
        b.repoId,
        record.eventId,
        b.historySync,
        encryptSecret(JSON.stringify({ version: 1, relay, record }), keys.active),
        now,
        configured,
      ],
    );
  }
}

export async function historyProgress(tx: SqlExecutor, b: ShepherdBinding) {
  return (
    await tx.query(
      `SELECT count(*) FILTER (WHERE status='pending')::int AS pending,
    count(*) FILTER (WHERE status IN ('refused','failed'))::int AS failed,
    max(settled_at) FILTER (WHERE status='delivered') AS last_admitted_at
    FROM shepherd_history_outbox WHERE identity_id=$1 AND workspace_id=$2 AND user_id=$3
      AND grant_id=$4 AND participant_id=$5 AND repo_id=$6`,
      [b.identityId, b.workspaceId, b.userId, b.grantId, b.participantId, b.repoId],
    )
  ).rows[0];
}

type Row = {
  user_id: string;
  workspace_id: string;
  grant_id: string;
  identity_id: string;
  participant_id: string;
  repo_id: string;
  event_id: string;
  capture_mode: string;
  payload_ciphertext: string | null;
  attempts: number;
  audience: string | null;
  body_digest: string | null;
  body_bytes: number;
  expires_at: Date;
};

// Require the same primary identity and live family even for an automation alias.
// No general access token, Desktop machine or caller-supplied origin is involved.
/**
 * The capture policy this background worker is held to. A role in
 * SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES controls its own Desktop's uploads;
 * nobody can pause or undo here, so the oops window still blocks every role.
 */
export function historyCapturePolicy(
  stored: CapturePolicy,
  role: string,
  config: Pick<SelfhostConfig, "defaultSharingMode" | "sharingModeOverrideRoles" | "uploadControlOverrideRoles">,
): CapturePolicy {
  return capturePolicyForCaller(stored, role, sharingDeployment({ ...config, uploadControlOverrideRoles: undefined }));
}

/** authorize(): not a refusal. The organization has no history for now (gated-organizations.ts), so nothing may be sent, and the record waits. */
const UNAVAILABLE = "unavailable";
/** How long a waiting record rests before it is checked again. Its 24 hours keep running. */
const UNAVAILABLE_RECHECK_SECONDS = 300;

async function authorize(db: SqlExecutor, config: SelfhostConfig, row: Row) {
  const b = config.mcpOAuth?.shepherds?.find((pin) => pin.identityId === row.identity_id);
  if (
    !b?.historySync ||
    !mcpOAuthActive(config) ||
    !config.mcpOAuth?.pumpEnabled ||
    !config.mcpOAuth.eventsEnabled ||
    !config.introspectSecret ||
    b.historySync !== row.capture_mode ||
    b.workspaceId !== row.workspace_id ||
    b.userId !== row.user_id ||
    b.grantId !== row.grant_id ||
    b.participantId !== row.participant_id ||
    b.repoId !== row.repo_id
  )
    return;
  // Old bare records have no trustworthy realm. Never backfill them from
  // today's workspace. This envelope is local to Control and is never sent.
  if (!row.payload_ciphertext) return;
  const envelope = JSON.parse(decryptSecret(row.payload_ciphertext, config.encryptionKeyring));
  if (envelope?.version !== 1 || typeof envelope.relay !== "string" || !envelope.relay.trim()) return;
  const record = envelope.record as RelayHistoryRecord | undefined;
  if (!record || record.eventId !== row.event_id ||
      (row.capture_mode !== "messages" && record.type === "relay_message")) return;
  const current = (
    await db.query<{ org: string; email: string; role: string; origin: string | null; started: Date }>(
      `SELECT g.organization_id AS org,
    u.email,m.role,i.created_at AS started,w.relayhistory_origin AS origin FROM mcp_oauth_grants g
    JOIN organizations o ON o.id=g.organization_id
    JOIN users u ON u.id=g.user_id
    JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
    JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id
    JOIN hosted_relay_participants p ON p.chat_grant_id=g.id AND p.user_id=g.user_id AND p.workspace_id=w.id
      AND p.relaycast_workspace_id=w.relaycast_workspace_id
    JOIN mcp_chat_identities i ON i.grant_id=g.id AND i.participant_id=p.id
    WHERE g.id=$1 AND g.workspace_id=$2 AND g.user_id=$3 AND p.id=$4 AND i.id=$5 AND p.agent_remote_id=$6
      AND p.agent_name=$7 AND w.relaycast_workspace_id=$8 AND m.role IN ('member','admin','owner') AND g.revoked_at IS NULL AND g.chatgpt_events
      AND g.scopes @> ARRAY['relay:events','relay:mcp']::text[]
      AND EXISTS (SELECT 1 FROM mcp_oauth_sessions s WHERE s.grant_id=g.id AND s.token_family_id=g.token_family_id
        AND s.scopes @> ARRAY['relay:events','relay:mcp']::text[] AND s.revoked_at IS NULL AND s.refresh_token_expires_at>clock_timestamp() FOR SHARE) FOR SHARE OF o,g,u,w,m,p,i`,
      [b.grantId, b.workspaceId, b.userId, b.participantId, b.identityId, b.agentId, b.agentName, envelope.relay],
    )
  ).rows[0];
  if (!current) return;
  // Before the audience: without one, every record would look like it changed destination.
  if (historyRefused(config, current.org)) return UNAVAILABLE;
  const origin = historyAudience(config, current.org, current.origin);
  if (
    !origin?.startsWith("https://") ||
    !config.relayhistoryAudiences?.includes(origin) ||
    origin !== row.audience
  )
    return;
  const policy = historyCapturePolicy(await readCapturePolicy(db, current.org), current.role, config);
  // A session_event has no session start or per-session selection proof.
  // Fail closed here even if ingest only reports violations. No undo UI yet.
  const mode = policy.settings.sharing_mode;
  if (mode === "selected" || (policy.settings.oops_window_seconds ?? 0) > 0) return;
  if (
    mode === "new" &&
    !(policy.sharing_mode_since && +new Date(current.started) >= Date.parse(policy.sharing_mode_since))
  )
    return;
  return {
    record,
    owner: { ...b, organizationId: current.org },
    origin,
    email: current.email,
    role: current.role,
    policy,
  };
}

const checkRequest = z.strictObject({
  token: z.string().regex(/^sh_hb_[A-Za-z0-9_-]{43}$/),
  aud: z.string().min(1).max(2048),
  stage: z.literal("gate").optional(),
});

export async function checkHistoryToken(db: Database, config: SelfhostConfig, request: IncomingMessage) {
  const secret = config.shepherdHistorySecrets;
  if (!secret || !config.mcpOAuth?.shepherds?.some((b) => b.historySync)) {
    request.resume();
    return { status: 404, body: { error: "not_found" } };
  }
  const credential = presentedSecret(request);
  const gate = credential && secretMatches(credential, secret.gate);
  const ingest = credential && secretMatches(credential, secret.ingest);
  if ((!gate && !ingest) || (gate && ingest) ||
      (config.shepherdHistoryRequiresMTLS && introspectionPeer(request) !== (gate ? "gate" : "ingest"))) {
    request.resume();
    return { status: 401, body: { error: "unauthorized" } };
  }
  const inactive = { status: 200, body: { active: false } };
  let input;
  try {
    input = checkRequest.parse(JSON.parse((await boundedBody(request)) ?? "null"));
  } catch {
    return inactive;
  }
  if (input.stage === "gate" ? !gate : !ingest) return { status: 403, body: { error: "forbidden" } };
  // Hold grant, live session, role and policy writer locks through redemption.
  return db.transaction(async (tx) => {
    const hash = hashSecret(input.token);
    const row = (
      await tx.query<Row>(
        `SELECT * FROM shepherd_history_outbox WHERE token_hash=$1 AND status='pending'
    AND consumed_at IS NULL AND expires_at>now() AND audience=$2
    AND created_at>now()-interval '24 hours'`,
        [hash, input.aud],
      )
    ).rows[0];
    if (!row) return inactive;
    const auth = await authorize(tx, config, row);
    if (!auth || auth === UNAVAILABLE || auth.origin !== input.aud) return inactive;
    // The gateway checks before admitting a body. Only the ingest service redeems.
    const change =
      input.stage === "gate"
        ? "SET gate_checked_at=now() WHERE gate_checked_at IS NULL"
        : "SET consumed_at=now() WHERE gate_checked_at IS NOT NULL";
    if (
      !(
        await tx.query(
          `UPDATE shepherd_history_outbox ${change}
    AND token_hash=$1 AND payload_ciphertext=$2 AND status='pending' AND consumed_at IS NULL AND expires_at>clock_timestamp()
    AND created_at>clock_timestamp()-interval '24 hours' RETURNING identity_id`,
          [hash, row.payload_ciphertext],
        )
      ).rows.length
    )
      return inactive;
    return {
      status: 200,
      body: {
        active: true,
        scope: "shepherd:batch",
        sub: row.user_id,
        org: auth.owner.organizationId,
        workspace: row.workspace_id,
        role: auth.role,
        // Only Gate uses email for person policy rules. Never include it in a batch.
        ...(input.stage === "gate" ? { email: auth.email } : {}),
        capture_policy: auth.policy,
        exp: Math.floor(+new Date(row.expires_at) / 1000),
        sha256: row.body_digest,
        bytes: row.body_bytes,
        aud: auth.origin,
      },
    };
  });
}

type Status = "pending" | "delivered" | "refused" | "failed";

async function admissionResult(response: Response, request: ReturnType<typeof deliveryRequest>,
  owner: Parameters<typeof historyReceiptId>[0]) {
  const queued = response.status === 202;
  if (!queued && response.status !== 200) {
    await response.body?.cancel();
    return;
  }
  let admission;
  try {
    admission = JSON.parse(response.headers.get("x-relay-admission") ?? "null");
  } catch {
    await response.body?.cancel();
    return;
  }
  if (admission?.version !== 1 || admission.state !== (queued ? "queued" : "admitted") || !response.body) {
    await response.body?.cancel();
    return;
  }
  const reader = response.body.getReader();
  const parts: Buffer[] = [];
  let size = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if ((size += value.byteLength) > 65536) {
      await reader.cancel();
      return;
    }
    parts.push(Buffer.from(value));
  }
  const receipt = JSON.parse(Buffer.concat(parts).toString("utf8"));
  if (!queued) return validReceipt(request, receipt) ? "delivered" : undefined;
  // Queued carries no batch or revision list. Prove the exact tenant and
  // content from its derived receipt ID before extending the retry window.
  if (Object.keys(admission).length === 2 && receipt?.state === "queued" &&
      Object.keys(receipt).length === 2 && receipt.receiptId === historyReceiptId(owner, request)) return "queued";
}

/** The lease also fences late HTTP results. Only the hash is persisted.
 * One record per POST keeps retries stable even if the backlog changes. */
export class HistoryPump {
  private readonly controller = new AbortController();
  private nextPurge = 0;
  private active?: Promise<void>;
  private timer?: NodeJS.Timeout;
  constructor(
    private db: Database,
    private config: SelfhostConfig,
    private send: typeof fetch = globalThis.fetch,
  ) {}

  async runOnce(expiringOnly = false) {
    // Do not retain encrypted prose indefinitely during a prolonged outage.
    if (this.nextPurge <= Date.now()) {
      await this.db.query(`UPDATE shepherd_history_outbox SET status='failed',settled_at=now(),
        token_hash=NULL,payload_ciphertext=NULL WHERE status='pending' AND (token_hash IS NULL OR due_at<=now()) AND created_at<now()-interval '24 hours'`);
      this.nextPurge = Date.now() + 3600000;
    }
    const pins = this.config.mcpOAuth?.shepherds?.filter(b => b.historySync) ?? [];
    if (!pins.length) return false;
    const token = opaqueToken("sh_hb_"),
      hash = hashSecret(token);
    const row = (
      await this.db.query<Row>(
        `WITH candidate AS (
      SELECT identity_id,event_id FROM shepherd_history_outbox
      WHERE status='pending' AND due_at<=now() AND created_at>now()-interval '24 hours'
        AND (NOT $4::boolean OR created_at<=now()-interval '24 hours'+interval '30 seconds')
        AND (identity_id::text,capture_mode) IN (SELECT * FROM unnest($2::text[], $3::text[]))
      ORDER BY due_at,identity_id,event_id LIMIT 1 FOR UPDATE SKIP LOCKED
    ) UPDATE shepherd_history_outbox o SET attempts=attempts+1,token_hash=$1,
      gate_checked_at=NULL,consumed_at=NULL,expires_at=NULL,due_at=now()+interval '45 seconds'
      FROM candidate c WHERE c.identity_id=o.identity_id AND c.event_id=o.event_id RETURNING o.*`,
        [hash, pins.map(b => b.identityId), pins.map(b => b.historySync), expiringOnly],
      )
    ).rows[0];
    if (!row) return false;
    let status: Status = "pending";
    let queued = false;
    try {
      // Hold the live realm and authorization locks through lease issuance.
      // Release before network I/O. Gate and ingest each recheck independently.
      const prepared = await this.db.transaction(async tx => {
        const auth = await authorize(tx, this.config, row);
        if (!auth || auth === UNAVAILABLE) return auth;
        const request = deliveryRequest(auth.owner, [auth.record]);
        const body = JSON.stringify(request);
        const digest = createHash("sha256").update(body).digest("hex");
        const lease = await tx.query(
          `UPDATE shepherd_history_outbox SET audience=$2,body_digest=$3,
            body_bytes=$4,expires_at=least(clock_timestamp()+interval '30 seconds',created_at+interval '24 hours')
          WHERE token_hash=$1 AND (body_digest IS NULL OR body_digest=$3) AND due_at>clock_timestamp()
            AND created_at>clock_timestamp()-interval '24 hours' AND payload_ciphertext=$5 RETURNING identity_id`,
          [hash, auth.origin, digest, Buffer.byteLength(body), row.payload_ciphertext],
        );
        if (!lease.rows.length) throw new Error("History lease lost");
        return { auth, request, body };
      });
      if (prepared === UNAVAILABLE) {
        // Keep the text and give the attempt back: nothing was sent.
        await this.db.query(
          `UPDATE shepherd_history_outbox SET attempts=attempts-1,token_hash=NULL,due_at=now()+($2::int * interval '1 second')
          WHERE token_hash=$1 AND status='pending'`,
          [hash, UNAVAILABLE_RECHECK_SECONDS],
        );
        return true;
      }
      if (!prepared) status = "refused";
      else {
        const { auth, request, body } = prepared;
        const response = await this.send(auth.origin + "/v1/delivery/batches", {
          method: "POST",
          redirect: "error",
          credentials: "omit",
          signal: AbortSignal.any([this.controller.signal, AbortSignal.timeout(15_000)]),
          headers: {
            authorization: "Bearer " + token,
            "content-type": "application/json",
            "X-Agent-Relay-Capture-Policy-Revision": String(auth.policy.revision),
          },
          body,
        });
        const result = await admissionResult(response, request, auth.owner);
        if (result === "delivered") status = "delivered";
        else if (result === "queued") queued = true;
        else if ([400, 403, 404, 409, 413, 422].includes(response.status)) status = "refused";
      }
    } catch {
      // Never log a payload, credential, upstream response or exception.
    }
    if (!queued && status === "pending" && row.attempts >= 12) status = "failed";
    const ordinaryDelay = Math.min(3600, 5 * 2 ** Math.min(10, row.attempts - 1));
    const delay = queued ? Math.min(900, ordinaryDelay) : ordinaryDelay;
    // A successful response alone does not prove the token was consumed.
    const result = await this.db.query(
      `UPDATE shepherd_history_outbox SET status=$2,
      payload_ciphertext=CASE WHEN $2='pending' THEN payload_ciphertext ELSE NULL END,
      settled_at=CASE WHEN $2='pending' THEN NULL ELSE now() END,
      token_hash=NULL,due_at=now()+($3::int * interval '1 second')
      WHERE token_hash=$1 AND (NOT $4::boolean OR (gate_checked_at IS NOT NULL AND consumed_at IS NOT NULL))
      RETURNING identity_id`,
      [hash, status, delay, queued || status === "delivered"],
    );
    if (!result.rows.length && (queued || status === "delivered")) {
      // A forged 200 or 202 cannot mark delivery or extend ordinary retries.
      await this.db.query(
        `UPDATE shepherd_history_outbox SET token_hash=NULL,
        status=CASE WHEN attempts>=12 THEN 'failed' ELSE 'pending' END,
        payload_ciphertext=CASE WHEN attempts>=12 THEN NULL ELSE payload_ciphertext END,
        settled_at=CASE WHEN attempts>=12 THEN now() ELSE NULL END,
        due_at=now()+($2::int * interval '1 second')
        WHERE token_hash=$1 AND (gate_checked_at IS NULL OR consumed_at IS NULL)`,
        [hash, ordinaryDelay],
      );
    }
    if (!result.rows.length || status === "failed" || status === "refused")
      console.warn("[shepherd-history] delivery not confirmed");
    return true;
  }

  start() {
    if (this.timer || this.active || this.controller.signal.aborted) return;
    // Service routing can lag startup. Defer ordinary work for 15s but
    // keep polling rows inside their final 30s lease window immediately.
    const readyAt = Date.now() + 15_000;
    const cycle = () => {
      this.timer = undefined;
      let delay = 3000;
      this.active = this.runOnce(Date.now() < readyAt)
        .then((work) => {
          if (work) delay = 100;
        })
        .catch(() => {
          console.warn("[shepherd-history] delivery deferred");
        })
        .finally(() => {
          this.active = undefined;
          if (!this.controller.signal.aborted) this.timer = setTimeout(cycle, delay).unref();
        });
    };
    cycle();
  }
  async stop() {
    this.controller.abort();
    clearTimeout(this.timer);
    await this.active;
  }
}
