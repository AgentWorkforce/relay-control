import { randomBytes, randomUUID } from "node:crypto";
import type { taskLedgerFixture } from "./task-ledger-fixture.js";

type Fixture = Awaited<ReturnType<typeof taskLedgerFixture>>;
export type Query = (sql: string, params?: unknown[]) => Promise<unknown>;

/** Another owner in the fixture's workspace whose event is due for `subscriber`, with a grant to deliver it. */
export async function dueOwner(f: Fixture, subscriber: string, member: boolean, query: Query = f.query) {
  const id = randomUUID(), ws = f.owner.workspaceId, at = f.clock(), event = `hie_${randomUUID()}`;
  const delivery = `hid_${randomBytes(24).toString("hex")}`, request = `huq_${randomBytes(8).toString("hex")}`;
  await query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Owner')", [id, `${id}@example.test`]);
  if (member) await query(`INSERT INTO organization_memberships(organization_id,user_id,role)
    SELECT organization_id,$2,'member' FROM workspaces WHERE id=$1`, [ws, id]);
  await query(`INSERT INTO human_inbox_task_controllers(id,workspace_id,owner_user_id,agent_id,role,receive_events,granted_by_user_id,created_at)
    VALUES($1,$2,$3,$4,'reconciler',true,$3,$5)`, [`itc_${randomUUID()}`, ws, id, subscriber, at]);
  await query(`INSERT INTO human_inbox_events(id,workspace_id,owner_user_id,request_id,type,payload,occurred_at)
    VALUES($1,$2,$3,$4,'question.cancelled',$5::jsonb,$6)`, [event, ws, id, request, JSON.stringify({ event_id: event, request_id: request }), at]);
  await query(`INSERT INTO human_inbox_event_deliveries(id,event_id,workspace_id,owner_user_id,subscriber_kind,subscriber_id,next_attempt_at,created_at)
    VALUES($1,$2,$3,$4,'controller',$5,$6,$6)`, [delivery, event, ws, id, subscriber, at]);
  return { id, delivery };
}

/** The delivery's lease state, as stored. */
export async function leaseOf(f: Fixture, delivery: string) {
  return (await f.query("SELECT attempts, lease_id, lease_expires_at, dead_lettered_at FROM human_inbox_event_deliveries WHERE id=$1", [delivery])).rows[0];
}
export const UNLEASED = { attempts: 0, lease_id: null, lease_expires_at: null, dead_lettered_at: null };
