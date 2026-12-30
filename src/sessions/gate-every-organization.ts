import { recordAudit } from "../admin/audit.js";
import type { SelfhostConfig } from "../config.js";
import type { Database } from "../database.js";

const ACTION = "installation.session_gate_every_organization";
const LOCK = "installation:session-gate";

/**
 * Remembers that every organization went through relaygate, so that no later
 * configuration quietly sends one back to the direct reader, where every
 * member of a workspace reads all its sessions (docs/gated-organizations.md,
 * "Every organization"). An organization that signed up meanwhile is in no
 * list, so nothing else would notice it.
 *
 * The record is an installation audit event whose target is the exceptions.
 * Returns why startup is refused, or null. Exceptions may only be taken away:
 * a new one would send a gated organization back. `ended` is
 * SELFHOST_SESSION_GATE_EVERY_ENDED=true, the operator saying so on purpose.
 */
export async function sessionGateRefusal(database: Database, config: Pick<SelfhostConfig, "sessionGate">, ended: boolean): Promise<string | null> {
  const except = config.sessionGate?.exceptOrganizationIds;
  return database.transaction(async (tx) => {
    await tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", [LOCK]);
    const { rows } = await tx.query<{ target: string | null }>(
      "SELECT target FROM admin_audit_events WHERE action = $1 AND organization_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 1", [ACTION]);
    // `ended` leaves its own record, so a later start doesn't need the setting again.
    const before = rows[0] && rows[0].target !== "ended" ? (rows[0].target ?? "").split(",").filter(Boolean) : null;
    const added = except && before ? except.filter((id) => !before.includes(id)) : [];
    if (before && !ended) {
      if (!except) {
        return "Every organization went through relaygate, and this configuration would send some back to the direct reader, where every member of a workspace reads all its sessions. Restore SELFHOST_SESSION_GATE_ORGANIZATIONS=*, or set SELFHOST_SESSION_GATE_EVERY_ENDED=true to accept that";
      }
      if (added.length) {
        return `SELFHOST_SESSION_GATE_EXCEPT_ORGANIZATIONS adds ${added.length} organization(s) that went through relaygate: every member would read all their sessions. Take them out, or set SELFHOST_SESSION_GATE_EVERY_ENDED=true to accept that`;
      }
    }
    const target = except ? [...except].sort().join(",") : before ? "ended" : null;
    if (target !== null && target !== (rows[0]?.target ?? undefined)) {
      await recordAudit(tx, { actor: { kind: "service", subject: "relay-control" }, action: ACTION, target });
    }
    return null;
  });
}
