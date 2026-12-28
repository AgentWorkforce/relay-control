import type { z } from "zod";
import { includeTiming, timingFields } from "../messaging/delivery-timing.js";
import type { InboxSql } from "./engine.js";
import { ackInputSchema, ackTaskEvents, claimInputSchema, claimTaskEvents, type TaskActor, type TaskLedgerDeps } from "./task-ledger.js";

export const timedClaimSchema = claimInputSchema.extend({ includeTiming });
export const timedAckSchema = ackInputSchema.extend({ includeTiming });
type Controller = TaskActor & { kind: "agent" };
type Receipt = { id: string; first_fetched_at: Date | null; delivered_at: Date | null };

// Keep the portable ledger's authorization and row locks through the timing
// operation. Both changes commit together, with no nested transaction.
function onConnection(deps: TaskLedgerDeps, tx: InboxSql): TaskLedgerDeps {
  return { ...deps, database: { query: tx.query.bind(tx), transaction: run => run(tx) } };
}

export function claimWithTiming(deps: TaskLedgerDeps, workspaceId: string, actor: Controller,
  { includeTiming, ...input }: z.infer<typeof timedClaimSchema> = {}) {
  return deps.database.transaction(async tx => {
    const result = await claimTaskEvents(onConnection(deps, tx), workspaceId, actor, input);
    const ids = result.deliveries.map(row => row.delivery_id);
    const times = new Map<string, Date | null>();
    if (ids.length) {
      const rows = await tx.query<Receipt>(`UPDATE human_inbox_event_deliveries
        SET first_fetched_at=coalesce(first_fetched_at,$5::timestamptz,statement_timestamp())
        WHERE workspace_id=$1 AND subscriber_kind='controller' AND subscriber_id=$2
          AND lease_id=$3 AND id=ANY($4::text[]) RETURNING id,first_fetched_at`,
      [workspaceId, actor.agentId, result.lease_id, ids, deps.clock?.() ?? null]);
      for (const row of rows.rows) times.set(row.id, row.first_fetched_at);
    }
    return { ...result, deliveries: result.deliveries.map(row => ({
      ...row, ...timingFields(includeTiming, "polling", null, null, times.get(row.delivery_id)),
    })) };
  });
}

export function ackWithTiming(deps: TaskLedgerDeps, workspaceId: string, actor: Controller,
  { includeTiming, ...input }: z.infer<typeof timedAckSchema>) {
  return deps.database.transaction(async tx => {
    const result = await ackTaskEvents(onConnection(deps, tx), workspaceId, actor, input);
    const rows = includeTiming && result.acknowledged.length
      ? (await tx.query<Receipt>(`SELECT id,first_fetched_at,delivered_at FROM human_inbox_event_deliveries
          WHERE workspace_id=$1 AND subscriber_kind='controller' AND subscriber_id=$2 AND id=ANY($3::text[])`,
        [workspaceId, actor.agentId, result.acknowledged])).rows : [];
    return { ...result, ...(includeTiming && { deliveries: rows.map(row => ({
      delivery_id: row.id, ...timingFields(true, "polling", null, row.delivered_at, row.first_fetched_at),
    })) }) };
  });
}
