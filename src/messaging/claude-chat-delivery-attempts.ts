import { timingFields } from "./delivery-timing.js";
import { randomUUID } from "node:crypto";
import { observeClaudeChat } from "./claude-chat-observation.js";
import type { Database, SqlExecutor } from "../database.js";

/** A routing target, never a credential or permission to act as this agent. */
export type ClaudeDeliveryScope = {
  associationId: string;
  userId: string;
  workspaceId: string;
  grantId: string;
  participantId: string;
  relayWorkspaceId: string;
  relayAgentId: string;
  messageId: string;
  nativeOrganizationId: string;
  nativeSessionId: string;
};
export type ClaudeDeliveryState = "claimed" | "dispatching" | "delivered" | "uncertain" | "refused";
type AttemptRow = Record<string, unknown> & {
  attempt_id: string;
  desktop_source_id: string;
  state: ClaudeDeliveryState;
  lease_expires_at: Date | string;
};
export type ClaudeDeliveryAttempt = { attemptId: string; state: ClaudeDeliveryState; expiresAt: Date };
export type ClaudeAcknowledgementReservation = {
  message_id: string; delivery_id: string; ack_attempts: number; reservation_at: string;
};

// Grant and participant are revalidated by withScope/route authorization.
// They are nullable provenance, not new dedupe domains: an owned immutable
// upstream actor retains its fences across deletion and reprovisioning.
export const CLAUDE_RECEIPT_OWNER_KEY = `user_id=$1 AND workspace_id=$2
  AND relay_workspace_id=$3 AND relay_agent_id=$4`;
export const claudeReceiptOwner = (s: ClaudeDeliveryScope): unknown[] => [s.userId,s.workspaceId,s.relayWorkspaceId,s.relayAgentId];
const RECEIPT_KEY = `${CLAUDE_RECEIPT_OWNER_KEY} AND message_id=$5`;
const KEY = `${RECEIPT_KEY} AND native_organization_id=$6 AND native_session_id=$7 AND association_id=$8`;
const receiptFields = (s: ClaudeDeliveryScope): unknown[] => [...claudeReceiptOwner(s),s.messageId,s.nativeOrganizationId,s.nativeSessionId,s.associationId];
const fields = (scope: ClaudeDeliveryScope): unknown[] => [scope.userId, scope.workspaceId, scope.grantId,
  scope.participantId, scope.relayWorkspaceId, scope.relayAgentId, scope.messageId,
  scope.nativeOrganizationId, scope.nativeSessionId, scope.associationId];
const publicAttempt = (row: AttemptRow): ClaudeDeliveryAttempt => ({
  attemptId: row.attempt_id, state: row.state, expiresAt: new Date(row.lease_expires_at),
});

/**
 * Durable, at-most-once dispatch fence shared by Desktop installations.
 * No routes use this store until a reviewed routing association exists.
 * `authorize` must revalidate the personal caller, workspace membership and
 * current delivery-only association inside the supplied transaction. Local
 * consent must also be checked again by Desktop immediately before injection.
 */
export class ClaudeChatDeliveryAttempts {
  constructor(readonly options: {
    database: Database;
    authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope): Promise<void>;
    now?: () => Date;
  }) {}

  private async withScope<T>(scope: ClaudeDeliveryScope, work: (tx: SqlExecutor, now: Date) => Promise<T>): Promise<T> {
    if (!/^cse_[A-Za-z0-9]{10,128}$/.test(scope.nativeSessionId) || !/^[1-9][0-9]{0,29}$/.test(scope.messageId)) {
      throw new Error("Invalid Claude delivery target");
    }
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      // Recheck the exact live grant and its own named participant.
      // The injected authorizer locks the association invalidated by revocation.
      // The shared grant actor and all Desktop/native actors are excluded.
      const allowed = await tx.query(`SELECT 1 FROM mcp_oauth_grants g
        JOIN hosted_relay_participants p ON p.chat_grant_id=g.id
        JOIN workspaces w ON w.id=g.workspace_id AND w.relaycast_workspace_id=p.relaycast_workspace_id
        WHERE g.user_id=$1 AND g.workspace_id=$2 AND g.id=$3 AND p.id=$4
          AND p.user_id=g.user_id AND p.workspace_id=g.workspace_id
          AND p.relaycast_workspace_id=$5 AND p.agent_remote_id=$6
          AND g.revoked_at IS NULL AND 'relay:mcp'=ANY(g.scopes)
        `, fields(scope).slice(0, 6));
      if (!allowed.rows.length) throw new Error("Claude chat delivery is no longer authorized");
      const now = this.options.now?.() ?? new Date((await tx.query<{ now: Date | string }>("SELECT clock_timestamp() AS now")).rows[0]!.now);
      return work(tx, now);
    });
  }

  async claim(scope: ClaudeDeliveryScope, source: string, deliveryId?: string): Promise<ClaudeDeliveryAttempt | null> {
    if (!source || source.length > 200) throw new Error("Invalid Desktop source");
    return this.withScope(scope, async (tx, now) => {
      const attempt = randomUUID(), expires = new Date(now.getTime() + 30_000);
      const row = (await tx.query<AttemptRow>(`INSERT INTO claude_chat_delivery_attempts
        (user_id,workspace_id,grant_id,participant_id,relay_workspace_id,relay_agent_id,message_id,
         native_organization_id,native_session_id,association_id,desktop_source_id,attempt_id,state,lease_expires_at,created_at,updated_at,delivery_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'claimed',$13,$14,$14,$15)
        ON CONFLICT (user_id,workspace_id,relay_workspace_id,relay_agent_id,message_id) DO NOTHING RETURNING *`,
      [...fields(scope), source, attempt, expires, now, deliveryId ?? null])).rows[0];
      if (row) return publicAttempt(row);
      const reclaimed = (await tx.query<AttemptRow>(`UPDATE claude_chat_delivery_attempts
        SET desktop_source_id=$9,attempt_id=$10,lease_expires_at=$11,updated_at=$12,
          native_organization_id=$6,native_session_id=$7,association_id=$8,delivery_id=$13,grant_id=$14,participant_id=$15
        WHERE ${RECEIPT_KEY} AND state='claimed' AND lease_expires_at <= $12 RETURNING *`,
      [...receiptFields(scope), source, attempt, expires, now, deliveryId ?? null, scope.grantId, scope.participantId])).rows[0];
      return reclaimed ? publicAttempt(reclaimed) : null;
    });
  }

  async begin(scope: ClaudeDeliveryScope, source: string, attemptId: string): Promise<boolean> {
    return this.withScope(scope, async (tx, now) => (await tx.query(`UPDATE claude_chat_delivery_attempts
      SET state='dispatching',dispatch_started_at=$11,dispatch_accepted_at=NULL,lease_expires_at=$12,updated_at=$11
      WHERE ${KEY} AND desktop_source_id=$9 AND attempt_id=$10
        AND state='claimed' AND lease_expires_at > $11 RETURNING attempt_id`,
    [...receiptFields(scope), source, attemptId, now, new Date(now.getTime() + 120_000)])).rows.length > 0);
  }

  async settle(scope: ClaudeDeliveryScope, source: string, attemptId: string,
    outcome: "delivered" | "uncertain" | "refused"): Promise<boolean> {
    if (!["delivered", "uncertain", "refused"].includes(outcome)) throw new Error("Invalid Claude delivery outcome");
    return this.withScope(scope, async (tx, now) => {
      const changed = await tx.query(`UPDATE claude_chat_delivery_attempts SET state=$11,updated_at=$12,
          dispatch_accepted_at=CASE WHEN $11='delivered' THEN $12 END
        WHERE ${KEY} AND desktop_source_id=$9 AND attempt_id=$10
          AND ((state='dispatching' AND ($11<>'refused' OR lease_expires_at>$12))
            OR (state='uncertain' AND $11='delivered')) AND state<>$11 RETURNING attempt_id`,
      [...receiptFields(scope), source, attemptId, outcome, now]);
      if (changed.rows.length) { if (outcome === "uncertain") observeClaudeChat("uncertain"); return true; }
      return (await tx.query(`SELECT 1 FROM claude_chat_delivery_attempts WHERE ${KEY}
        AND desktop_source_id=$9 AND attempt_id=$10 AND state=$11`, [...receiptFields(scope), source, attemptId, outcome])).rows.length > 0;
    });
  }

  /** Only explicit certainty that nothing arrived or entered a provider queue may release
   * a live dispatch. Rotate the attempt ID before retry: stale begin/settle
   * calls from the previous dispatch must never regain permission to send. */
  async defer(scope: ClaudeDeliveryScope, source: string, attemptId: string): Promise<Date | null> {
    return this.withScope(scope, async (tx, now) => {
      const row = (await tx.query<{ lease_expires_at: Date | string }>(`UPDATE claude_chat_delivery_attempts
        SET state='claimed',attempt_id=$11,lease_expires_at=$13,updated_at=$12,dispatch_started_at=NULL,dispatch_accepted_at=NULL
        WHERE ${KEY} AND desktop_source_id=$9 AND attempt_id=$10
          AND state='dispatching' AND lease_expires_at>$12 RETURNING lease_expires_at`,
      [...receiptFields(scope), source, attemptId, randomUUID(), now, new Date(now.getTime() + 30_000)])).rows[0];
      if (row) observeClaudeChat("deferred");
      return row ? new Date(row.lease_expires_at) : null;
    });
  }

  // Receipt deduplication survives route changes. Timing is private to this exact route.
  async timing(scope: ClaudeDeliveryScope, attemptId?: string) {
    return this.withScope(scope, async tx => {
      const row = (await tx.query<{ dispatch_started_at: Date | null; dispatch_accepted_at: Date | null }>(
        `SELECT dispatch_started_at,dispatch_accepted_at FROM claude_chat_delivery_attempts
          WHERE ${KEY} AND grant_id=$9 AND participant_id=$10 AND ($11::uuid IS NULL OR attempt_id=$11)`,
        [...receiptFields(scope), scope.grantId, scope.participantId, attemptId ?? null])).rows[0];
      return timingFields(true, "desktop", row?.dispatch_started_at, row?.dispatch_accepted_at);
    });
  }

  async status(scope: ClaudeDeliveryScope): Promise<ClaudeDeliveryAttempt | null> {
    return this.withScope(scope, async (tx, now) => {
      const expired = await tx.query(`UPDATE claude_chat_delivery_attempts SET state='uncertain',updated_at=$6
        WHERE ${RECEIPT_KEY} AND state='dispatching' AND lease_expires_at <= $6 RETURNING message_id`, [...receiptFields(scope).slice(0,5), now]);
      if (expired.rows.length) observeClaudeChat("uncertain", expired.rows.length);
      const row = (await tx.query<AttemptRow>(`SELECT * FROM claude_chat_delivery_attempts WHERE ${RECEIPT_KEY}`, receiptFields(scope).slice(0,5))).rows[0];
      return row ? publicAttempt(row) : null;
    });
  }

  async acknowledgement(scope: ClaudeDeliveryScope): Promise<{deliveryId:string|null;outcome:"acknowledged"|"unavailable"|"pending"}|null> {
    return this.withScope(scope, async tx => {
      const row=(await tx.query<{delivery_id:string|null;acknowledged_at:unknown;ack_unavailable_at:unknown}>(
        `SELECT delivery_id,acknowledged_at,ack_unavailable_at FROM claude_chat_delivery_attempts
         WHERE ${RECEIPT_KEY} AND state IN ('delivered','refused')`,receiptFields(scope).slice(0,5))).rows[0];
      return row?{deliveryId:row.delivery_id,outcome:row.acknowledged_at!==null?"acknowledged":row.ack_unavailable_at!==null?"unavailable":"pending"}:null;
    });
  }

  /** Reserve one row for 30s without charging an attempt. The exact database
   * timestamp and previous count bind the later charge to this reservation. */
  async pendingAcknowledgements(scope: ClaudeDeliveryScope): Promise<ClaudeAcknowledgementReservation[]> {
    return this.withScope(scope, async tx => (await tx.query<ClaudeAcknowledgementReservation>(
      `WITH pending AS (
        SELECT user_id,workspace_id,relay_workspace_id,relay_agent_id,message_id FROM claude_chat_delivery_attempts
        WHERE ${CLAUDE_RECEIPT_OWNER_KEY} AND state IN ('delivered','refused') AND delivery_id IS NOT NULL
          AND acknowledged_at IS NULL AND ack_unavailable_at IS NULL AND ack_attempts<12 AND next_ack_at<=clock_timestamp()
        ORDER BY next_ack_at,created_at,message_id LIMIT 1 FOR UPDATE SKIP LOCKED
      ) UPDATE claude_chat_delivery_attempts a SET next_ack_at=clock_timestamp()+interval '30 seconds'
        FROM pending p WHERE a.user_id=p.user_id AND a.workspace_id=p.workspace_id AND a.relay_workspace_id=p.relay_workspace_id
          AND a.relay_agent_id=p.relay_agent_id AND a.message_id=p.message_id
        RETURNING a.message_id,a.delivery_id,a.ack_attempts,a.next_ack_at::text AS reservation_at`, claudeReceiptOwner(scope))).rows);
  }

  /** Called only after send was invoked. Twelve charged attempts stop automatic
   * repair; a repeat authenticated settlement can still resolve the ACK.
   * A lost charge after a process crash can undercount, never charge an unsent row. */
  async acknowledgementAttempted(scope: ClaudeDeliveryScope, row: ClaudeAcknowledgementReservation): Promise<boolean> {
    return this.withScope(scope, async tx => (await tx.query(
      `UPDATE claude_chat_delivery_attempts SET ack_attempts=ack_attempts+1,
         next_ack_at=CASE WHEN ack_attempts+1>=12 THEN 'infinity'::timestamptz
           ELSE clock_timestamp()+interval '1 second'*LEAST(3600,30*power(2,LEAST(ack_attempts,7))) END
       WHERE ${RECEIPT_KEY} AND delivery_id=$6 AND ack_attempts=$7 AND next_ack_at=$8::timestamptz
         AND ack_attempts<12 AND state IN ('delivered','refused')
         AND acknowledged_at IS NULL AND ack_unavailable_at IS NULL RETURNING message_id`,
      [...receiptFields(scope).slice(0,5),row.delivery_id,row.ack_attempts,row.reservation_at])).rows.length===1);
  }

  /** Payload-free backlog snapshot. Age starts at terminal settlement (updated_at),
   * not the original claim. ACK reservation/charging never changes that timestamp.
   * Exhaustion never means ACK success. */
  async acknowledgementSummary(scope:ClaudeDeliveryScope):Promise<{pending:number;retry_exhausted:number;oldest_pending_seconds:number}>{
    return this.withScope(scope,async tx=>{
      const row=(await tx.query<{pending:string;retry_exhausted:string;oldest_pending_seconds:string}>(
        `SELECT count(*)::text AS pending,count(*) FILTER(WHERE ack_attempts>=12)::text AS retry_exhausted,
          COALESCE(GREATEST(0,floor(extract(epoch FROM clock_timestamp()-min(updated_at)))),0)::text AS oldest_pending_seconds
         FROM claude_chat_delivery_attempts WHERE ${CLAUDE_RECEIPT_OWNER_KEY}
           AND state IN ('delivered','refused') AND delivery_id IS NOT NULL
           AND acknowledged_at IS NULL AND ack_unavailable_at IS NULL`,claudeReceiptOwner(scope))).rows[0]!;
      return {pending:Number(row.pending),retry_exhausted:Number(row.retry_exhausted),oldest_pending_seconds:Number(row.oldest_pending_seconds)};
    });
  }

  async acknowledged(scope: ClaudeDeliveryScope, deliveryId: string): Promise<boolean> {
    return this.recordAcknowledgement(scope,deliveryId,"acknowledged_at");
  }

  async unavailable(scope: ClaudeDeliveryScope, deliveryId: string): Promise<boolean> {
    return this.recordAcknowledgement(scope,deliveryId,"ack_unavailable_at");
  }

  private async recordAcknowledgement(scope:ClaudeDeliveryScope,deliveryId:string,column:"acknowledged_at"|"ack_unavailable_at"):Promise<boolean>{
    return this.withScope(scope,async tx=>(await tx.query(
      `UPDATE claude_chat_delivery_attempts SET ${column}=clock_timestamp(),delivery_id=COALESCE(delivery_id,$6)
       WHERE ${RECEIPT_KEY} AND (delivery_id=$6 OR delivery_id IS NULL)
         AND acknowledged_at IS NULL AND ack_unavailable_at IS NULL AND state IN ('delivered','refused') RETURNING message_id`,
      [...receiptFields(scope).slice(0,5),deliveryId])).rows.length>0);
  }
}
