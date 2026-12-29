import { memberGroups } from "./member-groups.js";
import type { Database } from "../database.js";
import { WorkspaceGroupDirectory } from "../group-directory/store.js";
import { currentTeamsOf, teamGroupsFor, workspaceAudienceSettings } from "../teams/directory-sync.js";
import { getAccessCard, MAX_ACCESS_ENTRIES, setAccess, type AccessPolicy, type Perm } from "./access.js";
import type { GroupShareDeps, GroupShareFailure, DirectoryPublish } from "./group-share.js";

/**
 * Session audiences (docs/team-scoped-sessions.md): one call sets who may read a
 * session, in words a person chooses, and Control turns it into Relaygate's
 * runtime access. Relaygate stays the authority and checks it again.
 *
 * - private: only the owner (and the owner's own agents)
 * - teams: the named teams' synced directory groups in this workspace
 * - workspace: the workspace's internal-members group (never a policy gid)
 * - members: named people, by email, added to any of the above
 *
 * The mode keeps its owner digit and loses the group and other digits, so no
 * policy group reads the session through its mode. Directory and person grants
 * with perm other than `r` (set by an administrator) are kept as they are; a
 * person or directory read grant not in the new audience is dropped.
 *
 * A person may share with a team only while they are in it. Sharing with the
 * workspace, or narrowing to private, needs no team.
 */

export type AudienceKind = "private" | "teams" | "workspace";

export type AudienceRequest = {
  audience: AudienceKind;
  teamIds?: string[];
  members?: string[];
};

export type AudienceDeps = GroupShareDeps & {
  db: Database;
  workspaceId: string;
  /** The acting person: team membership is checked for them. */
  userId: string;
};

export type AudienceFailure =
  | GroupShareFailure
  | { outcome: "team_sync_off"; message: string }
  | { outcome: "not_in_team"; teamIds: string[]; message: string }
  | { outcome: "unknown_team"; teamIds: string[]; message: string };

export type AudienceResult = { outcome: "ok"; value: AccessPolicy } | AudienceFailure;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REASON: Record<AudienceKind, string> = {
  private: "set session audience: private",
  teams: "set session audience: teams",
  workspace: "set session audience: workspace",
};

function invalid(message: string): AudienceFailure {
  return { outcome: "invalid_request", message };
}

export function parseAudience(body: unknown): AudienceRequest | AudienceFailure {
  if (!body || typeof body !== "object" || Array.isArray(body)) return invalid("Invalid session audience");
  const record = body as Record<string, unknown>;
  const unknown = Object.keys(record).find((key) => !["audience", "teamIds", "members"].includes(key));
  if (unknown) return invalid(`Unknown field: ${unknown.slice(0, 64)}`);
  if (record.audience !== "private" && record.audience !== "teams" && record.audience !== "workspace") {
    return invalid("audience must be private, teams or workspace");
  }
  const request: AudienceRequest = { audience: record.audience };
  if (record.teamIds !== undefined) {
    if (!Array.isArray(record.teamIds) || record.teamIds.some((id) => typeof id !== "string" || !UUID.test(id))) {
      return invalid("teamIds must be a list of team ids");
    }
    const ids = [...new Set((record.teamIds as string[]).map((id) => id.toLowerCase()))];
    if (ids.length > MAX_ACCESS_ENTRIES) return invalid(`teamIds must have at most ${MAX_ACCESS_ENTRIES} entries`);
    request.teamIds = ids;
  }
  if (request.audience === "teams" && !request.teamIds?.length) return invalid("Name at least one team");
  if (request.audience !== "teams" && request.teamIds?.length) return invalid("teamIds is only for the teams audience");
  if (record.members !== undefined) {
    if (!Array.isArray(record.members) || record.members.some((email) => typeof email !== "string")) {
      return invalid("members must be a list of emails");
    }
    if (record.members.length > MAX_ACCESS_ENTRIES) return invalid(`members must have at most ${MAX_ACCESS_ENTRIES} entries`);
    request.members = record.members as string[];
  }
  return request;
}

/** Owner digit kept, group and other cleared. */
export function scopedMode(mode: string): string {
  return /^[0246]{3}$/.test(mode) ? `${mode[0]}00` : "600";
}

async function published(deps: AudienceDeps, required?: string[]): Promise<
  { outcome: "ok"; gidOf: Map<string, number>; directoryVersion: number; directoryGids: Set<number> } | AudienceFailure
> {
  let snapshot;
  try {
    snapshot = await deps.snapshot();
  } catch (error) {
    if (error instanceof Error && error.message === "workspace_directory_unavailable") {
      return { outcome: "group_directory_unavailable", message: "This workspace has no group directory." };
    }
    return { outcome: "directory_unavailable", message: "The workspace directory could not be read. Nothing was changed." };
  }
  if (required) {
    const member = snapshot.members.find(m => m.userId === deps.userId);
    if (snapshot.workspaceId !== deps.workspaceId || !member || required.some(id => !member.groupRefs.includes(id))) {
      return { outcome: "directory_unavailable", message: "Membership changed. Nothing was changed." };
    }
  }
  let result: DirectoryPublish;
  try {
    result = await deps.publish(snapshot);
  } catch {
    return { outcome: "directory_unavailable", message: "The workspace directory could not be published. Nothing was changed." };
  }
  if (result.outcome === "stale") {
    return { outcome: "directory_stale", directoryVersion: result.directoryVersion, message: "The workspace directory is stale. Nothing was changed." };
  }
  if (result.outcome !== "ok" || (required && result.directoryVersion !== snapshot.directoryVersion)) {
    return { outcome: "directory_unavailable", message: "The workspace directory could not be published. Nothing was changed." };
  }
  const gidOf = new Map(result.groups.filter((group) => group.state === "active").map((group) => [group.groupId.toLowerCase(), group.gid]));
  return { outcome: "ok", gidOf, directoryVersion: result.directoryVersion, directoryGids: new Set(result.groups.map((group) => group.gid)) };
}

export async function setSessionAudience(deps: AudienceDeps, sessionId: string, request: AudienceRequest, ownerVersion?: number, groupNames?: string[]): Promise<AudienceResult> {
  // Relaygate's 403 for anyone who may not change this session stops us before the directory.
  const card = await getAccessCard(deps, sessionId);
  if (card.outcome !== "ok") return card;
  if (ownerVersion !== undefined && (card.value.viewer !== "owner" || card.value.access.version !== ownerVersion)) {
    return invalid("Session ownership and a current access version are required.");
  }
  const current = { value: card.value.access };

  const settings = await workspaceAudienceSettings(deps.db, deps.workspaceId);
  if (!groupNames && request.audience !== "private" && !settings.teamSync) {
    return { outcome: "team_sync_off", message: "Team and workspace audiences need team sync on for this workspace." };
  }

  let wanted: string[] = [];
  if (groupNames) {
    if (process.env.CONTROL_TEAM_TAGGING !== "true" || ownerVersion === undefined || !groupNames.length ||
        groupNames.length > MAX_ACCESS_ENTRIES || request.audience !== "teams" || request.members) return invalid("Invalid group selection");
    const eligible = await memberGroups(deps.db, deps.workspaceId, deps.userId, settings.teamSync);
    for (const name of groupNames) {
      const matches = eligible.filter(g => g.name === name || g.team_name === name);
      if (matches.length !== 1 || wanted.includes(matches[0]!.group_id)) return invalid("Unknown or ambiguous group");
      wanted.push(matches[0]!.group_id);
    }
  } else if (request.audience === "teams") {
    const groups = await teamGroupsFor(deps.db, deps.workspaceId);
    const unknown = request.teamIds!.filter((id) => !groups.has(id));
    if (unknown.length) return { outcome: "unknown_team", teamIds: unknown, message: "Some teams are not live teams of this workspace." };
    const mine = new Set(await currentTeamsOf(deps.db, deps.workspaceId, deps.userId));
    const outside = request.teamIds!.filter((id) => !mine.has(id));
    if (outside.length) return { outcome: "not_in_team", teamIds: outside, message: "You can share only with teams you are in." };
    wanted = request.teamIds!.map((id) => groups.get(id)!);
  } else if (request.audience === "workspace") {
    const { rows } = await deps.db.query<{ group_id: string }>(
      "SELECT group_id FROM workspace_member_directory_groups WHERE workspace_id = $1",
      [deps.workspaceId],
    );
    if (!rows[0]) return { outcome: "group_directory_unavailable", message: "This workspace's member group is not ready yet." };
    wanted = [rows[0].group_id];
  }

  // Relaygate binds the session to this workspace at the directory version, so
  // even Private needs a directory. An empty head names nobody and grants nothing.
  if (request.audience === "private") await new WorkspaceGroupDirectory(deps.db, deps.workspaceId).enable();
  const view = await published(deps, groupNames ? wanted : undefined);
  if (view.outcome !== "ok") return view;
  const gids: number[] = [];
  for (const groupId of wanted) {
    const gid = view.gidOf.get(groupId.toLowerCase());
    if (gid === undefined) {
      return { outcome: "directory_unavailable", message: "The workspace directory did not name that group yet. Nothing was changed." };
    }
    gids.push(gid);
  }

  // The audience is the whole read set. Administrator-set write grants stay as
  // write only (`rw` loses its read); every other read is dropped, then the
  // audience's reads are added. A grant outside the directory is dropped.
  const keptGroups = current.value.groups
    .filter((entry) => entry.perm !== "r" && view.directoryGids.has(entry.gid))
    .map((entry) => ({ gid: entry.gid, perm: "w" as Perm }));
  const acl: Array<{ gid: number; perm: Perm }> = [
    ...keptGroups.map((entry) => (gids.includes(entry.gid) ? { gid: entry.gid, perm: "rw" as Perm } : entry)),
    ...gids.filter((gid) => !keptGroups.some((k) => k.gid === gid)).map((gid) => ({ gid, perm: "r" as const })),
  ];
  const keptMembers = current.value.members
    .filter((grant) => grant.perm !== "r")
    .map((grant) => ({ ...grant, perm: "w" as Perm }));
  if (keptMembers.some((grant) => !grant.member)) {
    return invalid("This session has a non-read grant for someone who is no longer a member; an administrator must clear it first.");
  }
  const named = new Set((request.members ?? []).map((email) => email.trim().toLowerCase()));
  const members = [
    ...keptMembers.map((grant) => {
      const email = (grant as { email: string }).email;
      return { email, perm: (named.has(email.toLowerCase()) ? "rw" : "w") as Perm };
    }),
    ...(request.members ?? [])
      .filter((email) => !keptMembers.some((grant) => (grant as { email: string }).email.toLowerCase() === email.trim().toLowerCase()))
      .map((email) => ({ email, perm: "r" as const })),
  ];

  return setAccess(deps, sessionId, {
    mode: scopedMode(current.value.mode),
    groups: acl,
    members,
    reason: REASON[request.audience],
    expectedVersion: current.value.version,
    workspaceId: deps.workspaceId,
    expectedDirectoryVersion: view.directoryVersion,
  });
}

/**
 * The audience a new session starts with (docs/team-scoped-sessions.md). It
 * applies only when a session is created, never to one that exists:
 * - team sync off: private;
 * - `private` or `workspace`: that;
 * - `single_team`: the uploader's team when they are in exactly one at
 *   creation; the whole workspace, as `workspace`, when they are in none;
 *   private when they are in several. A guest is in no team, so private.
 * Teams are never unioned onto a session. The intake decides the same as of
 * `accepted_at` (audience-decision.ts).
 */
export async function defaultAudienceFor(db: Database, workspaceId: string, userId: string): Promise<AudienceRequest> {
  const settings = await workspaceAudienceSettings(db, workspaceId);
  if (!settings.teamSync || settings.defaultAudience === "private") return { audience: "private" };
  if (settings.defaultAudience === "workspace") {
    const teams = await currentTeamsOf(db, workspaceId, userId);
    // A guest never widens to the workspace by default.
    if (!teams.length && !(await internalMember(db, workspaceId, userId))) return { audience: "private" };
    return { audience: "workspace" };
  }
  const teams = await currentTeamsOf(db, workspaceId, userId);
  if (teams.length === 1) return { audience: "teams", teamIds: teams };
  if (teams.length > 1) return { audience: "private" };
  // In no team: the whole workspace, but a guest never widens to it.
  return (await internalMember(db, workspaceId, userId)) ? { audience: "workspace" } : { audience: "private" };
}

async function internalMember(db: Database, workspaceId: string, userId: string): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM workspaces w
       JOIN organization_memberships m ON m.organization_id = w.organization_id
      WHERE w.id = $1 AND m.user_id = $2 AND m.role <> 'guest'`,
    [workspaceId, userId],
  );
  return rows.length > 0;
}


/** Only the owner's authenticated MCP exchange can supply these dependencies. */
export async function setOwnedTeamAudience(deps: AudienceDeps, sessionId: string, names: string[], version: number): Promise<AudienceResult> {
  const refused = () => invalid("Select distinct active teams you belong to and a session you own.");
  if (process.env.CONTROL_TEAM_TAGGING !== "true" || !Number.isSafeInteger(version) || version < 0 ||
      !names.length || names.length > MAX_ACCESS_ENTRIES || new Set(names).size !== names.length) return refused();
  return setSessionAudience(deps, sessionId, { audience: "teams" }, version, names);
}
