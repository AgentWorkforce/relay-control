import { randomUUID } from "node:crypto";
import type { SelfhostConfig } from "../config.js";
import type { Database, SqlExecutor } from "../database.js";

const ACTION = "installation.session_gate";
const LOCK = "installation:session-gate";

/** Logged at every start with the setting on and no list: while it is, nothing stops a configuration from sending an organization back. */
const ENDED_WARNING = "SELFHOST_SESSION_GATE_EVERY_ENDED=true turns off the check that keeps gated organizations off the direct reader. Remove it once every replica runs this configuration (docs/gated-organizations.md, \"Rolling back\")";
const UNLISTED_WARNING = "SELFHOST_SESSION_GATE_EVERY_ENDED=true with a list in SELFHOST_SESSION_GATE_ORGANIZATIONS: organizations that are not on the list have no session history. Keep it for as long as the list is used, and remove it when SELFHOST_SESSION_GATE_ORGANIZATIONS is * again (docs/gated-organizations.md, \"Rolling back\")";
export const sessionGateEndedWarning = (gate: SelfhostConfig["sessionGate"]): string => gate?.unlistedUnavailable ? UNLISTED_WARNING : ENDED_WARNING;

type Recorded = { every: boolean; ids: string[] };

/** `every`, `every except a,b` or `list a,b`: sorted, so one configuration has one text. */
const text = ({ every, ids }: Recorded): string => `${every ? `every${ids.length ? " except" : ""}` : "list"} ${[...ids].sort().join(",")}`.trim();

async function latest(tx: SqlExecutor): Promise<Recorded | null> {
  const { rows } = await tx.query<{ target: string }>(
    "SELECT target FROM admin_audit_events WHERE action = $1 AND organization_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 1", [ACTION]);
  if (!rows[0]) return null;
  return { every: rows[0].target.startsWith("every"), ids: rows[0].target.split(" ").at(-1)!.split(",").filter((id) => id.includes("-")) };
}

function refusal(before: Recorded | null, gate: SelfhostConfig["sessionGate"]): string | null {
  const accept = gate && !gate.exceptOrganizationIds
    ? "or set SELFHOST_SESSION_GATE_EVERY_ENDED=true and keep it set: the organizations this list leaves out then have no session history, instead of the direct reader"
    : "or set SELFHOST_SESSION_GATE_EVERY_ENDED=true for one start to accept that";
  const except = gate?.exceptOrganizationIds;
  if (before?.every && !except) {
    return `Every organization went through relaygate, and this configuration would send some back to the direct reader, where every member of a workspace reads all its sessions. Restore SELFHOST_SESSION_GATE_ORGANIZATIONS=*, ${accept}`;
  }
  const returned = before && except ? except.filter((id) => before.every !== before.ids.includes(id)) : [];
  return returned.length
    ? `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS names ${returned.length} organization(s) that went through relaygate: every member would read all their sessions. Take them out, ${accept}`
    : null;
}

/**
 * Remembers which organizations went through relaygate, so that no later
 * configuration of `*` quietly sends one back to the direct reader, where every
 * member of a workspace reads all its sessions (docs/gated-organizations.md,
 * "Every organization"). An organization that signed up under `*` is in no
 * list, so nothing else would notice it.
 *
 * The record is an installation audit event. Without `record` this only says
 * why startup is refused, or null. Startup asks early, and again with `record`
 * just before it serves: a start that fails on the way leaves no record, so the
 * replicas still on the old configuration can restart and a rollback works.
 *
 * Under `*`, exceptions may only be taken away, and none may be an organization
 * that was listed. A shorter list on its own stays a deliberate step and is not
 * refused, but what it dropped stays recorded. `ended` is
 * SELFHOST_SESSION_GATE_EVERY_ENDED=true, the operator accepting all of it: the
 * record then starts afresh from this configuration.
 *
 * Not with a list. That configuration refuses the organizations it leaves out
 * their history instead of sending them back, so `*` stays recorded and the list
 * never starts without the setting. An exception that is on the list is gated
 * now, so it is an exception no longer.
 */
export async function sessionGateRefusal(database: Database, config: Pick<SelfhostConfig, "sessionGate">,
  options: { ended: boolean; record: boolean }): Promise<string | null> {
  const gate = config.sessionGate;
  if (!options.record) return options.ended ? null : refusal(await latest(database), gate);
  return database.transaction(async (tx) => {
    await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [LOCK]);
    const before = await latest(tx);
    const refused = options.ended ? null : refusal(before, gate);
    if (refused) return refused;
    // An installation that never gated anyone writes nothing.
    if (!gate && !(before && options.ended)) return null;
    const every = gate?.exceptOrganizationIds !== undefined;
    const closing = options.ended && gate !== null && gate !== undefined && !every;
    const now: Recorded = before?.every && closing
      ? { every: true, ids: before.ids.filter((id) => !gate.organizationIds.includes(id)) }
      : { every, ids: every ? gate!.exceptOrganizationIds! : [
        ...new Set([...(gate?.organizationIds ?? []), ...(before && !before.every && (!options.ended || closing) ? before.ids : [])])] };
    if (!before || text(before) !== text(now)) {
      // clock_timestamp(), not the column's now(): that is when the transaction began, before it waited for the lock,
      // so a replica that waited would sort behind the one it waited for. Never at or before the last one either, whatever
      // the clock does.
      await tx.query(
        `INSERT INTO admin_audit_events (id, organization_id, workspace_id, actor_kind, actor_id, action, target, created_at)
         VALUES ($1, NULL, NULL, 'service', 'relay-control', $2, $3, GREATEST(clock_timestamp(),
           (SELECT max(created_at) + interval '1 microsecond' FROM admin_audit_events WHERE action = $2 AND organization_id IS NULL)))`, [randomUUID(), ACTION, text(now)]);
    }
    return null;
  });
}
