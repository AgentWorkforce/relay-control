// Unmounted. The trusted authenticator supplies this context; request JSON cannot.
import type { Database, SqlExecutor } from "../database.js";

export interface VerifiedActor {
  service: string;
  person: string;
  workspace: string;
  kind: "self-person" | "owned-agent";
  subject: string;
  audience: "response-policy-control";
  capability: "close" | "publish";
}

async function lockCurrentGrant(tx: SqlExecutor, actor: VerifiedActor, grant: string, generation: string,
  capability: VerifiedActor["capability"]) {
  if (actor.audience !== "response-policy-control" || actor.capability !== capability ||
      (actor.kind === "self-person" && actor.person !== actor.subject)) throw Error("refused");
  const scope = [actor.workspace, grant, actor.kind, actor.subject];
  const locked = await tx.query<{ generation: string; closed: boolean }>(
    `SELECT generation, closed FROM rp_grant WHERE workspace=$1 AND grant_ref=$2
     AND kind=$3 AND subject=$4 FOR UPDATE`, scope);
  const current = locked.rows[0];
  if (!current) throw Error("refused");
  // This row represents the authoritative service delegation and current person/agent
  // relation together. Its owner must synchronously retire it when either changes.
  const binding = await tx.query(
    `SELECT 1 FROM rp_binding WHERE workspace=$1 AND grant_ref=$2 AND kind=$3 AND subject=$4
     AND service=$5 AND person=$6 AND capability=$7 AND active FOR SHARE`,
    [...scope, actor.service, actor.person, capability]);
  if (!binding.rows.length) throw Error("refused");
  if (current.generation !== generation) throw Error("stale_generation");
  return current;
}

export function closeGrant(db: Database, actor: VerifiedActor, grant: string, generation: string, operationId: string) {
  return db.transaction(async tx => {
    await lockCurrentGrant(tx, actor, grant, generation, "close");
    const key = [actor.workspace, actor.service, actor.person, actor.kind, actor.subject, operationId];
    await tx.query(`INSERT INTO rp_closure VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
      [...key, grant, generation]);
    const result = await tx.query<{grant_ref: string; generation: string}>(
      `SELECT grant_ref,generation FROM rp_closure WHERE workspace=$1 AND service=$2 AND person=$3
       AND kind=$4 AND subject=$5 AND operation_id=$6`, key);
    if (result.rows[0]?.grant_ref !== grant || result.rows[0]?.generation !== generation) throw Error("operation_conflict");
    await tx.query("UPDATE rp_grant SET closed=true WHERE workspace=$1 AND grant_ref=$2", [actor.workspace, grant]);
    return { status: "closed" as const, generation, operationId };
  });
}

// receiptKey is the trusted, verified logical receipt identity. The caller must
// supply it from the complete publication contract before this seam is mounted.
export function commitReceipt(db: Database, actor: VerifiedActor, grant: string, generation: string,
  receiptKey: string, digest: string) {
  return db.transaction(async tx => {
    const current = await lockCurrentGrant(tx, actor, grant, generation, "publish");
    if (current.closed) throw Error("refused");
    const key = [actor.workspace, receiptKey];
    const inserted = await tx.query(
      "INSERT INTO rp_receipt VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING receipt_key",
      [...key, grant, generation, digest]);
    if (inserted.rows.length) {
      await tx.query("INSERT INTO rp_outbox VALUES ($1,$2)", key);
    } else {
      const prior = await tx.query("SELECT 1 FROM rp_receipt WHERE workspace=$1 AND receipt_key=$2 AND grant_ref=$3 AND generation=$4 AND digest=$5",
        [...key, grant, generation, digest]);
      if (!prior.rows.length) throw Error("receipt_conflict");
    }
    return { status: "committed" as const };
  });
}
