import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Database, SqlExecutor } from "../../src/database.js";
import type { ShepherdBinding } from "../../src/shepherd/bindings.js";
import { installWriter } from "../../src/shepherd/effect-fence.js";

export const installer = readFileSync(new URL("../../scripts/install-shepherd-dispatch.sql",import.meta.url),"utf8");

export async function allowLane(tx: SqlExecutor, b: ShepherdBinding) {
  await tx.query("INSERT INTO shepherd_dispatch.lanes(workspace_id,repo_id,user_id,agent_id) VALUES ($1,$2,$3,$4)",
    [b.workspaceId,b.repoId,b.userId,b.agentId]);
}

// Disposable tests only. Keep the restricted owner for the rollback-only ACL proof.
// Otherwise leave the same SQL bodies in place without committing a cluster role.
export async function writerFunctions(tx: SqlExecutor, b: ShepherdBinding, owner?: string) {
  const role = owner ?? "fixture_fn_" + randomUUID().replaceAll("-","");
  if (!/^fixture_fn_[a-f0-9]{32}$/.test(role)) throw Error("invalid fixture owner");
  if (!owner) await tx.exec(`CREATE ROLE ${role} NOLOGIN NOINHERIT`);
  await tx.exec(`SET LOCAL shepherd_dispatch.function_owner = '${role}'`);
  await tx.exec(installer);
  if (!owner) {
    await tx.exec(`REASSIGN OWNED BY ${role} TO CURRENT_USER;
      DROP OWNED BY ${role}; DROP ROLE ${role};
      ALTER FUNCTION shepherd_dispatch.check_writer SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.guard_pending_replies SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.reserve_wake_reply SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.record_wake_reply SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.reserve_reminder SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.record_verified SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.reserve_assignment SECURITY INVOKER;
      ALTER FUNCTION shepherd_dispatch.record_assignment SECURITY INVOKER`);
    await allowLane(tx,b);
  }
}

export async function installTestWriter(db: Database,b: ShepherdBinding) {
  await db.transaction(tx => writerFunctions(tx,b));
  await installWriter(db,b);
}
