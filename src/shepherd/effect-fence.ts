/**
 * Installation, freeze and advance are operator-only. No default writer or MCP tool.
 * All inputs come from trusted server state after authorization. This primitive
 * serializes ownership, not task authorization or transport authentication.
 */
import { z } from "zod";
import { hashSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import type { ShepherdBinding } from "./bindings.js";
import type { LedgerScope } from "./ledger.js";

type Lane = Pick<ShepherdBinding, "workspaceId" | "repoId">;
type Transaction = SqlExecutor & { transaction?: never };
export type Writer = { binding: ShepherdBinding; epoch: string };
// Match PostgreSQL UUID equality while preserving opaque Relay identifiers verbatim.
const uuid = z.string().uuid().toLowerCase();
const effect = z.strictObject({
  id: uuid, // permanent server-generated operation ID, never a per-call nonce
  taskId: uuid,
  generation: z.number().int().positive().max(2147483647),
  kind: z.enum(["assignment", "follow_up", "launch"]),
  target: z.string().min(1).max(512),
  payloadHash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type Effect = z.infer<typeof effect>;

function lane(b: Lane) {
  return [uuid.parse(b.workspaceId), z.string().regex(/^[1-9][0-9]{0,19}$/).parse(b.repoId)];
}
function pin(b: LedgerScope) {
  if (b.mode !== "lead" || b.workerPilot || b.wakeOnlyIdentityId) throw Error("writer_ineligible");
  return hashSecret(JSON.stringify(["writer-v1", ...lane(b), b.repo, b.workflow, uuid.parse(b.userId),
    uuid.parse(b.grantId), uuid.parse(b.participantId), uuid.parse(b.identityId),
    z.string().min(1).parse(b.agentId), z.string().min(1).parse(b.agentName)]));
}
function params(w: { binding: LedgerScope; epoch: string }) {
  return [...lane(w.binding), z.string().regex(/^[1-9][0-9]{0,18}$/).parse(w.epoch), pin(w.binding)];
}
function intent(e: Effect) {
  const { id, taskId, generation, kind, target, payloadHash } = effect.parse(e);
  return [id, taskId, generation, kind, hashSecret(JSON.stringify(["effect-v1", target, payloadHash]))];
}

// Touch the parent for every mutation, including child inserts. Concurrent
// repeatable-read snapshots must fail serialization rather than miss a send.
async function lock(tx: SqlExecutor, scope: string[], frozen: boolean | null) {
  const result = await tx.query(
    `UPDATE shepherd_writers SET updated_at=clock_timestamp()
     WHERE workspace_id=$1 AND repo_id=$2 AND epoch=$3 AND writer_hash=$4
       AND ($5::boolean IS NULL OR frozen=$5) RETURNING epoch`, [...scope, frozen]);
  if (!result.rows.length) throw Error("writer_fenced");
}

// Run after the ledger and task locks. Even if a racing report or manual
// edit clears the visible reminder, an unresolved send must never be retried
// under a fresh operation ID or assigned to another worker.
export async function requireDispatchWriter(tx: Transaction, b: LedgerScope, taskId?: string) {
  if (b.writerEpoch === undefined) throw Error("writer_fenced");
  const scope = params({binding: b, epoch: b.writerEpoch});
  await lock(tx, scope, false);
  if (taskId && (await tx.query(
    `SELECT 1 FROM shepherd_effects WHERE workspace_id=$1 AND repo_id=$2 AND task_id=$3
      AND state IN ('reserved','sending') LIMIT 1`, [...scope.slice(0,2), taskId])).rows.length)
    throw Error("unresolved_effect");
}

// First installation only. Never upsert, reset, or reopen a previous epoch.
export async function installWriter(db: Database, b: ShepherdBinding) {
  const result = await db.query(
    `INSERT INTO shepherd_writers(workspace_id,repo_id,epoch,writer_hash,frozen)
     VALUES ($1,$2,1,$3,false) ON CONFLICT DO NOTHING RETURNING epoch`, [...lane(b), pin(b)]);
  if (!result.rows.length) throw Error("writer_exists");
}

export async function freezeWriter(db: Database, writer: Writer) {
  const scope = params(writer);
  await db.transaction(async tx => {
    await lock(tx, scope, false);
    await tx.query("UPDATE shepherd_writers SET frozen=true WHERE workspace_id=$1 AND repo_id=$2", scope.slice(0, 2));
    // Only a committed transition to sending permits a network call.
    await tx.query(`UPDATE shepherd_effects SET state='cancelled', updated_at=clock_timestamp()
      WHERE workspace_id=$1 AND repo_id=$2 AND state='reserved'`, scope.slice(0, 2));
  });
}

// Rollback follows the same path and always advances the epoch, even when
// returning to the identical identity. No timeout can waive an unresolved send.
export async function advanceWriter(db: Database, writer: Writer, next: ShepherdBinding): Promise<string> {
  const scope = params(writer);
  if (uuid.parse(next.workspaceId) !== scope[0] || next.repoId !== scope[1]) throw Error("wrong_lane");
  const nextPin = pin(next);
  return db.transaction(async tx => {
    await lock(tx, scope, true);
    const { rows } = await tx.query<{ epoch: string }>(
      `UPDATE shepherd_writers SET epoch=epoch+1, writer_hash=$3, frozen=false
       WHERE workspace_id=$1 AND repo_id=$2 AND NOT EXISTS (
         SELECT 1 FROM shepherd_effects WHERE workspace_id=$1 AND repo_id=$2 AND state IN ('reserved','sending')
       ) RETURNING epoch::text`, [...scope.slice(0, 2), nextPin]);
    if (!rows[0]) throw Error("unresolved_effect");
    return rows[0].epoch;
  });
}

// Follow-ups have no deferred queue. Their authorization, task reservation,
// and sending admission commit together under the grant and ledger locks.
// As with beginEffect, only a successful COMMIT permits one network call.
export async function admitFollowUp(tx: Transaction, writer: Writer, e: Effect) {
  if (e.kind !== "follow_up" || writer.binding.writerEpoch !== writer.epoch) throw Error("effect_denied");
  const values = intent(e);
  const scope = params(writer);
  await requireDispatchWriter(tx, writer.binding, e.taskId);
  await insertEffect(tx, scope, values, "sending");
}

// Pass the ledger transaction here so a reservation and its task commit together.
export async function reserveEffect(tx: Transaction, writer: Writer, e: Effect) {
  const scope = params(writer);
  const values = intent(e);
  await lock(tx, scope, false);
  await insertEffect(tx, scope, values, "reserved");
}

async function insertEffect(tx: Transaction, scope: string[], values: ReturnType<typeof intent>, state: "reserved" | "sending") {
  const result = await tx.query(
    `INSERT INTO shepherd_effects(workspace_id,repo_id,epoch,effect_id,task_id,generation,kind,intent_hash,state)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING effect_id`,
    [...scope.slice(0, 3), ...values, state]);
  if (!result.rows.length) throw Error("effect_exists");
}

// Only a successful COMMIT returning to the caller permits one transport call.
// An unknown commit outcome never permits sending or automatic retries.
export async function beginEffect(db: Database, writer: Writer, e: Effect,
  authorize: (tx: Transaction) => Promise<boolean>) {
  const scope = params(writer);
  const values = [...scope.slice(0, 3), ...intent(e)];
  await db.transaction(async tx => {
    // Take any ledger and task locks in the same order as reserve and settle.
    if (await authorize(tx) !== true) throw Error("effect_denied");
    await lock(tx, scope, false);
    const result = await tx.query(
      `UPDATE shepherd_effects SET state='sending', updated_at=clock_timestamp()
       WHERE workspace_id=$1 AND repo_id=$2 AND epoch=$3 AND effect_id=$4
         AND task_id=$5 AND generation=$6 AND kind=$7 AND intent_hash=$8 AND state='reserved'
       RETURNING effect_id`, values);
    if (!result.rows.length) throw Error("effect_fenced");
  });
}

// Only for independently verified terminal evidence, including a definitive
// refusal. An absent receipt, timeout or stale worker is never proof of failure.
export async function settleEffect(tx: Transaction, writer: Writer, e: Effect,
  outcome: "sent" | "not_sent", evidenceId: string) {
  const scope = params(writer);
  const values = [...scope.slice(0, 3), ...intent(e), z.enum(["sent","not_sent"]).parse(outcome),
    z.string().regex(/^[a-zA-Z0-9._:-]{1,256}$/).parse(evidenceId)];
  await lock(tx, scope, null); // old writer can settle while frozen, never after transfer
  const result = await tx.query(
    `UPDATE shepherd_effects SET state=$9, evidence_id=$10, updated_at=clock_timestamp()
     WHERE workspace_id=$1 AND repo_id=$2 AND epoch=$3 AND effect_id=$4
       AND task_id=$5 AND generation=$6 AND kind=$7 AND intent_hash=$8
       AND (state='sending' OR (state=$9 AND evidence_id=$10)) RETURNING effect_id`, values);
  if (!result.rows.length) throw Error("effect_fenced");
}
