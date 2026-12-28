import type { SelfhostConfig } from "../config.js";
import { WorkspaceGroupDirectory, type WorkspaceDirectory } from "../group-directory/store.js";
import type { Database } from "../database.js";
import { isRecord } from "./history.js";
import {
  DIRECTORY_UNAVAILABLE,
  getAccess,
  MAX_ACCESS_ENTRIES,
  setAccess,
  type AccessDeps,
  type AccessFailure,
  type AccessPolicy,
  type Perm,
} from "./access.js";

/**
 * Share one session with one workspace directory group.
 *
 * The group is the audience. Tags and organization teams grant nothing here.
 * Control does not allocate gids and does not store the session ACL. It
 * asks relaygate whether the caller may administer the session, and only then
 * publishes the workspace directory, reads the gid relaygate allocated, and
 * replaces that one `{gid, perm: "r"}` entry at the current session version
 * and the directory version just read. The workspace id is the authenticated
 * workspace. A denial
 * does not read or publish the directory. Mode and
 * the per-person list stay as they are. A session may carry several groups;
 * each call changes one.
 */

export const SHARE_REASON = "share session with workspace group";
export const UNSHARE_REASON = "unshare session from workspace group";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type DirectoryGroupView = {
  groupId: string;
  gid: number;
  state: "active" | "tombstoned";
};

export type DirectoryPublish =
  | { outcome: "ok"; groups: DirectoryGroupView[]; directoryVersion: number }
  | { outcome: "stale"; directoryVersion: number | null }
  | { outcome: "unavailable" };

export type SharedGroup = {
  groupId: string;
  group_id: string;
  display_name: string;
  gid: number;
  perm: Perm;
  state: "active" | "tombstoned";
};

export type GroupShareValue = { access: AccessPolicy; groups: SharedGroup[] };

export type GroupShareFailure =
  | AccessFailure
  | { outcome: "directory_stale"; directoryVersion: number | null; message: string }
  | { outcome: "unknown_group"; message: string }
  | { outcome: "group_directory_unavailable"; message: string }
  | { outcome: "directory_unavailable"; message: string };

export type GroupShareResult = { outcome: "ok"; value: GroupShareValue } | GroupShareFailure;

export type GroupShareDeps = AccessDeps & {
  /** The workspace directory. Throws Error("workspace_directory_unavailable") when it was never enabled. */
  snapshot: () => Promise<WorkspaceDirectory>;
  /** Publish that snapshot and return the gids relaygate allocated. Does not change a session. */
  publish: (snapshot: WorkspaceDirectory) => Promise<DirectoryPublish>;
  groupNames?: () => Promise<Record<string, string>>;
};

function invalid(message: string): AccessFailure {
  return { outcome: "invalid_request", message };
}

function unavailable(message: string): GroupShareFailure {
  return { outcome: "directory_unavailable", message };
}

export function workspaceDirectory(db: Database, workspaceId: string): WorkspaceGroupDirectory {
  return new WorkspaceGroupDirectory(db, workspaceId);
}

/** The ACL after adding or removing one directory gid. Unchanged means do not write. */
export function nextGroupAcl(
  current: ReadonlyArray<{ gid: number; perm: Perm }>,
  gid: number,
  action: "grant" | "revoke",
): { changed: boolean; acl: Array<{ gid: number; perm: Perm }> } | AccessFailure {
  const others = current.filter((entry) => entry.gid !== gid);
  if (action === "revoke") return { changed: others.length !== current.length, acl: others };
  const mine = current.filter((entry) => entry.gid === gid);
  if (mine.length === 1 && mine[0]!.perm === "r") return { changed: false, acl: current.map((entry) => ({ ...entry })) };
  const acl = [...others, { gid, perm: "r" as const }];
  if (acl.length > MAX_ACCESS_ENTRIES) return invalid(`groups must be a list of at most ${MAX_ACCESS_ENTRIES} entries`);
  return { changed: true, acl };
}

function labels(access: AccessPolicy, view: readonly DirectoryGroupView[], names: Record<string, string>): SharedGroup[] {
  const byGid = new Map(view.map((group) => [group.gid, group]));
  const seen = new Set<number>();
  const groups: SharedGroup[] = [];
  for (const entry of access.groups) {
    const group = byGid.get(entry.gid);
    if (!group || seen.has(group.gid)) continue;
    seen.add(group.gid);
    groups.push({ groupId: group.groupId, group_id: group.groupId,
      display_name: names[group.groupId] ?? group.groupId,
      gid: group.gid, perm: entry.perm, state: group.state });
  }
  return groups;
}

async function namedLabels(deps: GroupShareDeps, access: AccessPolicy, view: readonly DirectoryGroupView[]): Promise<SharedGroup[]> {
  let names: Record<string, string> = {};
  try { names = await deps.groupNames?.() ?? {}; } catch { /* The group ID remains a safe label. */ }
  return labels(access, view, names);
}

function groupIdOf(body: Record<string, unknown>): string | AccessFailure {
  const unknown = Object.keys(body).find((key) => key !== "groupId");
  if (unknown !== undefined) return invalid(`Unknown field: ${unknown.slice(0, 64)}`);
  if (typeof body.groupId !== "string" || !UUID.test(body.groupId)) return invalid("groupId must be a workspace group id");
  return body.groupId;
}

async function loadDirectory(deps: Pick<GroupShareDeps, "snapshot">): Promise<
  { outcome: "ok"; snapshot: WorkspaceDirectory } | GroupShareFailure
> {
  try {
    return { outcome: "ok", snapshot: await deps.snapshot() };
  } catch (error) {
    if (error instanceof Error && error.message === "workspace_directory_unavailable") {
      return { outcome: "group_directory_unavailable", message: "This workspace has no group directory." };
    }
    return unavailable("The workspace directory could not be read. Nothing was changed.");
  }
}

function knownGroup(snapshot: WorkspaceDirectory, groupId: string) {
  const id = groupId.toLowerCase();
  return snapshot.groups.find((group) => group.groupId.toLowerCase() === id);
}

async function publishedGroups(deps: Pick<GroupShareDeps, "publish">, snapshot: WorkspaceDirectory): Promise<
  { outcome: "ok"; groups: DirectoryGroupView[]; directoryVersion: number } | GroupShareFailure
> {
  let published: DirectoryPublish;
  try {
    published = await deps.publish(snapshot);
  } catch {
    return unavailable("The workspace directory could not be published. Nothing was changed.");
  }
  if (published.outcome === "stale") {
    return {
      outcome: "directory_stale",
      directoryVersion: published.directoryVersion,
      message: "The workspace directory is stale. Nothing was changed.",
    };
  }
  if (published.outcome !== "ok") return unavailable("The workspace directory could not be published. Nothing was changed.");
  return { outcome: "ok", groups: published.groups, directoryVersion: published.directoryVersion };
}

/** Relaygate returns 403 for anyone who may not administer this session. That answer does not say whether the session exists. Stop there, before the directory. */
async function requireAdmin(deps: GroupShareDeps, sessionId: string): Promise<GroupShareFailure | null> {
  const current = await getAccess(deps, sessionId);
  return current.outcome === "ok" ? null : current;
}

async function replaceOne(
  deps: GroupShareDeps,
  sessionId: string,
  groupId: string,
  action: "grant" | "revoke",
): Promise<GroupShareResult> {
  const id = groupIdOf({ groupId });
  if (typeof id !== "string") return id;
  const loaded = await loadDirectory(deps);
  if (loaded.outcome !== "ok") return loaded;
  const group = knownGroup(loaded.snapshot, id);
  if (!group || (action === "grant" && group.state !== "active")) {
    return { outcome: "unknown_group", message: "That group is not an active group in this workspace." };
  }
  const view = await publishedGroups(deps, loaded.snapshot);
  if (view.outcome !== "ok") return view;
  const allocated = view.groups.find((entry) => entry.groupId.toLowerCase() === group.groupId.toLowerCase());
  if (!allocated || (action === "grant" && allocated.state !== "active")) {
    return unavailable("The workspace directory did not name that group. Nothing was changed.");
  }
  const current = await getAccess(deps, sessionId);
  if (current.outcome !== "ok") return current;
  const next = nextGroupAcl(current.value.groups, allocated.gid, action);
  if ("outcome" in next) return next;
  if (!next.changed) return { outcome: "ok", value: { access: current.value, groups: await namedLabels(deps, current.value, view.groups) } };
  const written = await setAccess(deps, sessionId, {
    groups: next.acl,
    reason: action === "grant" ? SHARE_REASON : UNSHARE_REASON,
    expectedVersion: current.value.version,
    workspaceId: loaded.snapshot.workspaceId,
    expectedDirectoryVersion: view.directoryVersion,
  });
  if (written.outcome !== "ok") return written;
  return { outcome: "ok", value: { access: written.value, groups: await namedLabels(deps, written.value, view.groups) } };
}

/**
 * The directory version a raw access change names (AccessDeps.directory): the
 * snapshot just published, in the caller's authenticated workspace, as a group
 * share does. A stale or unpublished directory changes nothing.
 */
export async function publishedDirectoryVersion(
  deps: Pick<GroupShareDeps, "snapshot" | "publish">,
  workspaceId: string,
): Promise<{ workspaceId: string; directoryVersion: number } | AccessFailure> {
  const loaded = await loadDirectory(deps);
  if (loaded.outcome !== "ok") return { outcome: "unavailable", message: DIRECTORY_UNAVAILABLE };
  if (loaded.snapshot.workspaceId !== workspaceId) return { outcome: "unavailable", message: DIRECTORY_UNAVAILABLE };
  const view = await publishedGroups(deps, loaded.snapshot);
  if (view.outcome === "directory_stale") return view;
  if (view.outcome !== "ok") return { outcome: "unavailable", message: DIRECTORY_UNAVAILABLE };
  return { workspaceId, directoryVersion: view.directoryVersion };
}

export async function listSessionGroups(deps: GroupShareDeps, sessionId: string): Promise<GroupShareResult> {
  const denied = await requireAdmin(deps, sessionId);
  if (denied) return denied;
  const loaded = await loadDirectory(deps);
  if (loaded.outcome !== "ok") return loaded;
  const view = await publishedGroups(deps, loaded.snapshot);
  if (view.outcome !== "ok") return view;
  const current = await getAccess(deps, sessionId);
  if (current.outcome !== "ok") return current;
  return { outcome: "ok", value: { access: current.value, groups: await namedLabels(deps, current.value, view.groups) } };
}

export async function shareSessionWithGroup(deps: GroupShareDeps, sessionId: string, body: Record<string, unknown>): Promise<GroupShareResult> {
  const denied = await requireAdmin(deps, sessionId);
  if (denied) return denied;
  const groupId = groupIdOf(body);
  if (typeof groupId !== "string") return groupId;
  return replaceOne(deps, sessionId, groupId, "grant");
}

export async function unshareSessionFromGroup(deps: GroupShareDeps, sessionId: string, body: Record<string, unknown>): Promise<GroupShareResult> {
  const denied = await requireAdmin(deps, sessionId);
  if (denied) return denied;
  const groupId = groupIdOf(body);
  if (typeof groupId !== "string") return groupId;
  return replaceOne(deps, sessionId, groupId, "revoke");
}

async function readJson(response: Response): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > 1_000_000) return null;
      chunks.push(chunk.value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    return null;
  }
}

function viewOf(body: unknown, workspaceId: string): DirectoryGroupView[] | null {
  if (!isRecord(body) || body.workspaceId !== workspaceId || !Array.isArray(body.groups)) return null;
  const groups: DirectoryGroupView[] = [];
  const seen = new Set<string>();
  const gids = new Set<number>();
  for (const row of body.groups) {
    if (!isRecord(row) || typeof row.groupId !== "string" || !Number.isSafeInteger(row.gid) || (row.gid as number) < 0) return null;
    if (row.state !== "active" && row.state !== "tombstoned") return null;
    if (seen.has(row.groupId) || gids.has(row.gid as number)) return null;
    seen.add(row.groupId);
    gids.add(row.gid as number);
    groups.push({ groupId: row.groupId, gid: row.gid as number, state: row.state });
  }
  return groups;
}

/**
 * Publish with the read API's issuer secret. A stale or unread directory does not change a session.
 * `leaseOnly` records the snapshot and does not read the gid map. Renewal uses that; a share does not.
 */
export async function publishWorkspaceDirectory(
  config: SelfhostConfig,
  snapshot: WorkspaceDirectory,
  options?: { leaseOnly?: boolean },
): Promise<DirectoryPublish> {
  const api = config.sessionReadApi;
  let operation: "PUT" | "GET" = "PUT";
  let status: number | null = null;
  const report = (body: unknown, reason: string) => {
    console.error("[directory] publication failed", {
      workspaceId: snapshot.workspaceId,
      directoryVersion: snapshot.directoryVersion,
      operation,
      status,
      outcome: isRecord(body) && typeof body.outcome === "string" ? body.outcome : null,
      errorCode: isRecord(body) && typeof body.error === "string" ? body.error : null,
      reason,
    });
  };
  if (!api?.url || !api.secret) {
    report(null, "not_configured");
    return { outcome: "unavailable" };
  }
  try {
    const put = await fetch(new URL("/internal/v1/directory", api.url), {
      method: "PUT",
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
      headers: {
        authorization: `Bearer ${api.secret}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(snapshot),
    });
    status = put.status;
    const putBody = await readJson(put);
    if (put.status === 409 && isRecord(putBody) && putBody.outcome === "stale") {
      report(putBody, "stale");
      const version = putBody.directoryVersion;
      return { outcome: "stale", directoryVersion: typeof version === "number" && Number.isSafeInteger(version) ? version : null };
    }
    if (!put.ok || !isRecord(putBody) || (putBody.outcome !== "applied" && putBody.outcome !== "unchanged")) {
      report(putBody, put.ok ? "invalid_response" : "http_error");
      return { outcome: "unavailable" };
    }
    if (options?.leaseOnly) return { outcome: "ok", groups: [], directoryVersion: snapshot.directoryVersion };
    operation = "GET";
    status = null;
    const get = await fetch(new URL(`/internal/v1/directory?workspace=${encodeURIComponent(snapshot.workspaceId)}`, api.url), {
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
      headers: { authorization: `Bearer ${api.secret}`, accept: "application/json" },
    });
    status = get.status;
    const listed = await readJson(get);
    const groups = viewOf(listed, snapshot.workspaceId);
    const directoryVersion = isRecord(listed) && Number.isSafeInteger(listed.directoryVersion) && (listed.directoryVersion as number) >= 0
      ? listed.directoryVersion as number
      : null;
    if (!get.ok || !groups || directoryVersion === null) {
      report(listed, get.ok ? "invalid_response" : "http_error");
      return { outcome: "unavailable" };
    }
    if (directoryVersion !== snapshot.directoryVersion) {
      report(listed, "version_mismatch");
      return { outcome: "stale", directoryVersion };
    }
    return { outcome: "ok", groups, directoryVersion };
  } catch (error) {
    report(null, error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")
      ? "timeout" : "transport_error");
    return { outcome: "unavailable" };
  }
}
