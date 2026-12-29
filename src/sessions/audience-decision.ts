import { memberGroups } from "./member-groups.js";
import type { SqlExecutor } from "../database.js";

/**
 * The default audience a new session gets, as of the pipeline's `accepted_at`
 * (docs/proposals/session-created-v1-control.md, "Consuming the event"), read from Control's
 * append-only history. Missing history for the instant means private; nothing is backfilled.
 *
 * - all_teams includes continuous directory memberships, even manual groups with sync off.
 * - Other defaults stay private when team sync is off.
 * - `single_team`: the uploader's team when they were in exactly one; the whole workspace when they
 *   were in none (as `workspace`, recorded with reason `no_team`), or private with the same reason in a
 *   gated organization (docs/gated-organizations.md); private when in several (never a union);
 * - `workspace`: every internal member; a guest never gets it, under either setting.
 */

export type Decision =
  | { decision: "private"; reason: string; inputs: Record<string, unknown> }
  | { decision: "teams"; teamId?: string; inputs: Record<string, unknown> }
  | { decision: "workspace"; inputs: Record<string, unknown> };

/** What `single_team` gives a member who is in no team (gated-organizations.ts, `teamlessAudience`). */
export type TeamlessAudience = "workspace" | "private";

export async function decideAsOf(
  tx: SqlExecutor,
  input: { orgId: string; workspaceId: string; userId: string; at: Date | string; teamless?: TeamlessAudience },
): Promise<Decision> {
  const acceptedAt = typeof input.at === "string" ? input.at : input.at.toISOString();
  // Date loses microseconds, and PostgreSQL rounds excess digits up. Floor
  // to the history clock's precision so a later change cannot apply early.
  const at = acceptedAt.replace(/(\.\d{6})\d{1,3}Z$/, "$1Z");
  const inputs: Record<string, unknown> = { acceptedAt };
  const privately = (reason: string): Decision => ({ decision: "private", reason, inputs: { ...inputs, reason } });

  const epoch = await tx.query("SELECT 1 FROM session_audience_history_epoch WHERE started_at <= $1", [at]);
  if (!epoch.rows.length) return privately("before_history");

  const workspace = await tx.query("SELECT 1 FROM workspaces WHERE id = $1 AND organization_id = $2", [input.workspaceId, input.orgId]);
  if (!workspace.rows.length) return privately("workspace_not_in_org");

  // The creator against the org's members, now and as of accepted_at. The row is held FOR SHARE:
  // a team or role change for this person holds it FOR UPDATE until it commits, and its history
  // rows are effective from their statement's clock, which can be before accepted_at. Waiting
  // here means the reads below (each its own READ COMMITTED snapshot) see that change, so the
  // decision is the one the committed history gives as of accepted_at.
  const now = await tx.query<{ role: string }>(
    "SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2 FOR SHARE",
    [input.orgId, input.userId],
  );
  inputs.creatorMemberNow = now.rows[0] ? { role: now.rows[0].role } : null;
  const then = await tx.query<{ role: string }>(
    `SELECT role FROM session_audience_role_history
      WHERE organization_id = $1 AND user_id = $2 AND effective_from <= $3 AND (ended_at IS NULL OR ended_at > $3)
      ORDER BY effective_from DESC, id DESC LIMIT 1`,
    [input.orgId, input.userId, at],
  );
  inputs.creatorMemberAt = then.rows[0] ? { role: then.rows[0].role } : null;
  if (!now.rows[0]) return privately("creator_not_member");
  if (!then.rows[0]) return privately("creator_not_member_at_accepted_at");
  const guest = now.rows[0].role === "guest" || then.rows[0].role === "guest";

  // Wait for updates to the setting before taking a fresh READ COMMITTED
  // history snapshot. An unseen first insert cannot justify any sharing.
  const currentSetting = await tx.query(
    "SELECT 1 FROM workspace_session_audience WHERE workspace_id = $1 FOR SHARE",
    [input.workspaceId],
  );
  if (!currentSetting.rows.length) return privately("no_setting_history");
  const setting = await tx.query<{ team_sync: boolean; default_audience: string }>(
    `SELECT team_sync, default_audience FROM workspace_session_audience_history
      WHERE workspace_id = $1 AND effective_from <= $2 ORDER BY effective_from DESC, id DESC LIMIT 1`,
    [input.workspaceId, at],
  );
  const row = setting.rows[0];
  inputs.setting = row ? { teamSync: row.team_sync, defaultAudience: row.default_audience } : null;
  if (!row) return privately("no_setting_history");
  if (!row.team_sync && row.default_audience !== "all_teams") return privately("team_sync_off");
  if (row.default_audience === "private") return privately("default_private");
  if (guest) return privately("guest");

  if (row.default_audience === "workspace") return { decision: "workspace", inputs };

  // A primary move closes and opens assignment windows at one instant,
  // but their history triggers timestamp the two writes separately. Never
  // interpret that gap as an invitation to share with the whole workspace
  // (or with a lone extra team). Use the retained assignment only as a veto.
  const gap = await tx.query(
    `SELECT 1 FROM organization_team_assignments a
      WHERE a.organization_id = $1 AND a.user_id = $2
        AND a.starts_at <= $3 AND (a.ends_at IS NULL OR a.ends_at > $3)
        AND NOT EXISTS (
          SELECT 1 FROM session_audience_team_history h
           WHERE h.organization_id = a.organization_id AND h.user_id = a.user_id
             AND h.assignment_id = a.id AND h.team_id = a.team_id AND h.source = 'primary'
             AND h.joined_at <= $3 AND (h.left_at IS NULL OR h.left_at > $3)
        ) LIMIT 1`,
    [input.orgId, input.userId, at],
  );
  if (gap.rows.length) return privately("primary_history_gap");

  // Teams the person was in at the instant, primary or extra, that were not archived then.
  const teams = await tx.query<{ team_id: string }>(
    `SELECT DISTINCT h.team_id FROM session_audience_team_history h
      WHERE h.organization_id = $1 AND h.user_id = $2 AND h.joined_at <= $3 AND (h.left_at IS NULL OR h.left_at > $3)
        AND (SELECT a.archived FROM session_audience_team_archive_history a
              WHERE a.team_id = h.team_id AND a.effective_from <= $3
              ORDER BY a.effective_from DESC, a.id DESC LIMIT 1) IS FALSE
      ORDER BY h.team_id`,
    [input.orgId, input.userId, at],
  );
  const teamIds = teams.rows.map((r) => r.team_id);
  inputs.teamsAt = teamIds;
  if (row.default_audience === "all_teams") {
    if (then.rows[0].role === "owner" || now.rows[0].role === "owner") return privately("owner_private");
    if (process.env.CONTROL_ALL_TEAMS !== "true") return privately("all_teams_unavailable");
    const groups = await memberGroups(tx, input.workspaceId, input.userId, row.team_sync, at);
    const groupIds = groups.filter(g => !g.team_id || teamIds.includes(g.team_id)).map(g => g.group_id);
    if (!groupIds.length || groupIds.length > 64) return privately("all_teams_unavailable");
    return { decision: "teams", inputs: { ...inputs, groupIds } };
  }
  // In no team: the whole workspace, as `workspace` gives (the guest check above still applies), so
  // sessions are shared without anyone making a team. The reason says why for audits.
  if (teamIds.length === 0 && input.teamless === "private") return privately("no_team");
  if (teamIds.length === 0) return { decision: "workspace", inputs: { ...inputs, reason: "no_team" } };
  if (teamIds.length > 1) return privately("several_teams");
  return { decision: "teams", teamId: teamIds[0]!, inputs };
}
