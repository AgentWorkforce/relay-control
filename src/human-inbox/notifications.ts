import { inboxRequestStatus, type InboxDeps, type InboxRow } from "./engine.js";

export type InboxAlert = {
  idempotencyKey: string;
  workspaceId: string;
  ownerUserId: string;
  requestId: string;
  destination: "desktop" | "mobile";
  title: "Needs your input";
  body: "An agent is waiting for you in Agent Relay.";
};
/** A trusted delivery adapter must use the key as its provider/platform notification identifier. */
export type InboxAlertSink = (alert: InboxAlert, signal: AbortSignal) => Promise<void>;
type Outbox = Record<string, unknown> & {
  id: string; workspace_id: string; owner_user_id: string; request_id: string;
  destination: InboxAlert["destination"]; attempts: number;
};

/**
 * Lease work in a short transaction, then call the provider without DB locks.
 * Provider idempotency handles lost acknowledgements/crashes; an attempt fence
 * prevents a late worker from overwriting a newer attempt. No answer, action,
 * agent name, URL, approval reference or capability reaches the transport.
 */
export async function flushInboxAlerts(deps: InboxDeps, send: InboxAlertSink, limit = 20) {
  const candidates = (await deps.database.query<Outbox>(`SELECT * FROM human_inbox_outbox
    WHERE delivered_at IS NULL AND settled_at IS NULL AND next_attempt_at<=clock_timestamp()
    ORDER BY next_attempt_at,id LIMIT $1`, [Math.min(Math.max(limit,1),100)])).rows;
  let delivered = 0, deferred = 0;
  for (const candidate of candidates) {
    const owner = {workspaceId:candidate.workspace_id,ownerUserId:candidate.owner_user_id};
    const claimed = await deps.database.transaction(async tx => {
      // Match the decision lock order: request before outbox. Never hold the
      // outbox lock while waiting for the request or the network.
      const source = candidate.request_id.startsWith("apq_") ? "delegation_approval_requests" : "human_inbox_questions";
      const member = await deps.member(tx,owner);
      const row = (await tx.query<InboxRow>(`SELECT * FROM ${source} WHERE workspace_id=$1 AND owner_user_id=$2 AND id=$3 FOR SHARE`,
        [owner.workspaceId,owner.ownerUserId,candidate.request_id])).rows[0];
      const at = (await tx.query<{at:Date|string}>("SELECT clock_timestamp() at")).rows[0]!.at;
      const live = member && row && inboxRequestStatus(row,new Date(at)) === "pending";
      const locked = (await tx.query<Outbox>(`SELECT * FROM human_inbox_outbox WHERE id=$1 AND delivered_at IS NULL
        AND settled_at IS NULL AND next_attempt_at<=clock_timestamp() FOR UPDATE SKIP LOCKED`,[candidate.id])).rows[0];
      if (!locked) return null;
      if (!live) {
        await tx.query("UPDATE human_inbox_outbox SET settled_at=clock_timestamp() WHERE id=$1",[locked.id]);
        return null;
      }
      const leased = (await tx.query<Outbox>(`UPDATE human_inbox_outbox SET attempts=attempts+1,
        next_attempt_at=clock_timestamp()+interval '60 seconds' WHERE id=$1 RETURNING *`,[locked.id])).rows[0]!;
      return leased;
    });
    if (!claimed) continue;
    let accepted = false;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const deadline = new Promise<never>((_,reject) => {
        timer = setTimeout(() => {controller.abort();reject(new Error("notification_timeout"));},10_000);
      });
      await Promise.race([send({idempotencyKey:claimed.id,workspaceId:owner.workspaceId,ownerUserId:owner.ownerUserId,
        requestId:claimed.request_id,destination:claimed.destination,
        title:"Needs your input",body:"An agent is waiting for you in Agent Relay."},controller.signal), deadline]);
      accepted = true;
    } catch { /* Retry without retaining provider error text or credentials. */ }
    finally {clearTimeout(timer);}
    await deps.database.transaction(async tx => {
      const changed = await tx.query(`UPDATE human_inbox_outbox SET delivered_at=CASE WHEN $3 THEN clock_timestamp() ELSE NULL END,
        next_attempt_at=clock_timestamp()+($4::integer*interval '1 second') WHERE id=$1 AND attempts=$2
        AND delivered_at IS NULL AND settled_at IS NULL RETURNING id`,
        [claimed.id,claimed.attempts,accepted,Math.min(900,2**Math.min(claimed.attempts,9))]);
      if (changed.rows.length) await deps.audit(tx,owner,accepted?"human_inbox.notification_delivered":"human_inbox.notification_deferred",null,
        {request_id:claimed.request_id,destination:claimed.destination,attempt:claimed.attempts});
    });
    if (accepted) delivered++; else deferred++;
  }
  return {delivered,deferred};
}
