import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { RelaycastCallError } from "../messaging/relaycast.js";
import type { SqlExecutor } from "../database.js";
import type { McpContext } from "./context.js";
import { relaySpawnDeps, relaySpawnService, RelaySpawnAdmissionError, taskReceipt } from "./relay-spawn.js";
import { ownerHash, RelayToolError } from "./relay-participants.js";
import { readTaskPullRequest } from "./relay-task-github.js";
import { NO_SESSION_VISIBILITY, type TaskSessionVisibility } from "./relay-task-visibility.js";
import { type SpawnOrchestrator, type RelayAgentRef } from "../messaging/relaycast.js";
import {
  createTaskInput,
  updateTaskInput,
  listTaskInput,
  treeTaskInput,
  spawnTaskInput,
  orchestratorColumns,
  derivedReconcileState,
  TASK_TREE_MAX_DEPTH,
  taskDateFlags,
  taskTimezone,
  deniedTaskNode,
  ownerColumns,
  RelayTaskError,
} from "./relay-task-input.js";

const taskId = z.string().uuid();
type Row = Record<string, unknown> & {
  id: string;
  spawn_id: string | null;
  status: string;
  owner_kind: string | null;
  revision: number;
  due_at: Date | null;
  due_date_only: boolean;
};
const select = `SELECT t.*, s.state AS spawn_state, s.worker_address AS spawn_worker_address,
    s.orchestrator AS spawn_orchestrator, s.task_id AS spawn_task_id,
    d.native_session_id AS synced_session, d.native_session_kind AS synced_session_source
  FROM relay_tasks t LEFT JOIN relay_spawns s ON s.id=t.spawn_id AND s.workspace_id=t.workspace_id
  LEFT JOIN desktop_relay_identities d ON d.workspace_id=t.workspace_id
    AND d.relaycast_workspace_id=s.relaycast_workspace_id AND d.agent_remote_id=s.worker_id
  WHERE t.workspace_id=$1`;
const text = (value: unknown) => (typeof value === "string" && value ? value : null);
const counted = (value: unknown) => Number(value ?? 0);
const iso = (value: unknown) => (value ? new Date(value as string | Date).toISOString() : null);
const agentRef = (ref: RelayAgentRef): RelayAgentRef | null =>
  ref.session || ref.registrationRef || ref.relayAddress ? ref : null;
/** The launch journal's relay#2499 owner, as stored by the spawn store. */
function spawnOrchestrator(value: unknown): SpawnOrchestrator | null {
  const data = typeof value === "string" ? (JSON.parse(value) as unknown) : value;
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const owner = data as Record<string, unknown>;
  if (!text(owner.name) && !text(owner.agentId)) return null;
  return {
    name: text(owner.name),
    agentId: text(owner.agentId),
    agentRef: (owner.agentRef as RelayAgentRef | null) ?? null,
    verified: owner.verified === true,
  };
}
/** As Cloud's taskJson: the owner, with its agentRef (person owners have none). */
function ownerJson(row: Row, sessionId: string | null, sessionSource: string | null) {
  if (row.owner_kind === "person")
    return { kind: "person" as const, user_id: row.owner_user_id, principal_id: row.owner_principal_id ?? null, agentRef: null };
  if (row.owner_kind !== "agent") return null;
  // The launch's worker address stands in only while that launch still owns the task.
  const launched = row.owner_spawn_id !== null && row.owner_spawn_id === row.spawn_id;
  return {
    kind: "agent" as const,
    agent_id: row.owner_agent_id ?? null,
    agent_name: row.owner_agent_name ?? null,
    principal_id: row.owner_principal_id ?? null,
    agentRef: agentRef({
      session: sessionId ? { source: sessionSource, sessionId } : null,
      registrationRef: text(row.owner_registration_ref),
      relayAddress: text(row.owner_relay_address) ?? (launched ? text(row.spawn_worker_address) : null),
    }),
  };
}
/** A named orchestrator is claimed provenance; otherwise relay#2499's spawn answer, unless it names another task. */
function orchestratorJson(row: Row) {
  if (text(row.orchestrator_agent_name))
    return {
      agent_id: row.orchestrator_agent_id ?? null,
      agent_name: row.orchestrator_agent_name,
      principal_id: row.orchestrator_principal_id ?? null,
      source: "task" as const,
      verified: false,
      agentRef: agentRef({
        session: text(row.orchestrator_session_id)
          ? { source: text(row.orchestrator_session_source), sessionId: text(row.orchestrator_session_id)! }
          : null,
        registrationRef: text(row.orchestrator_registration_ref),
        relayAddress: text(row.orchestrator_relay_address),
      }),
    };
  const reported = spawnOrchestrator(row.spawn_orchestrator);
  if (!reported || (text(row.spawn_task_id) && row.spawn_task_id !== row.id)) return null;
  return {
    agent_id: reported.agentId,
    agent_name: reported.name,
    principal_id: null,
    source: "spawn" as const,
    verified: reported.verified,
    agentRef: reported.agentRef,
  };
}
/** The Task JSON, field for field as Cloud's taskJson (cloud#7091). */
function view(row: Row, timezone = "UTC") {
  const date = row.due_at ? new Date(row.due_at) : null;
  const flags = taskDateFlags(date, row.status, timezone, new Date(), row.due_date_only);
  const session_id = text(row.session_id) ?? text(row.synced_session);
  // A derived Desktop session names its kind; a written one keeps the written source.
  const session_source = session_id
    ? (text(row.session_source) ?? (text(row.session_id) ? null : text(row.synced_session_source)))
    : null;
  return {
    id: row.id,
    workspace_id: row.workspace_id as string,
    created_by_user_id: row.created_by_user_id as string,
    created_by_actor: (row.created_by_actor as string | null) ?? null,
    title: row.title as string,
    notes: row.notes as string,
    due_at: date && (row.due_date_only ? date.toISOString().slice(0, 10) : date.toISOString()),
    status: row.status,
    completed_at: iso(row.completed_at),
    owner_kind: row.owner_kind,
    owner_agent_id: (row.owner_agent_id as string | null) ?? null,
    owner_agent_name: (row.owner_agent_name as string | null) ?? null,
    owner_user_id: (row.owner_user_id as string | null) ?? null,
    owned: !!row.owner_kind,
    owner: ownerJson(row, session_id, session_source),
    orchestrator: orchestratorJson(row),
    spawn_id: row.spawn_id,
    session_id,
    session_source,
    spawn_state: (row.spawn_state as string | null) ?? null,
    parent_task_id: (row.parent_task_id as string | null) ?? null,
    task_group_id: (row.task_group_id as string | null) ?? null,
    pr_url: text(row.pr_url),
    pr_state: text(row.pr_state),
    ci_state: text(row.pr_url) ? (text(row.ci_state) ?? "unknown") : null,
    pr_checked_at: iso(row.pr_checked_at),
    reconcile_state: derivedReconcileState({ status: row.status, dueAt: date, overdue: flags.overdue, stored: text(row.reconcile_state) }),
    next_step: text(row.next_step),
    expected_state: text(row.expected_state),
    last_update_at: iso(row.last_update_at ?? row.updated_at),
    archived: row.archived_at != null,
    archived_at: iso(row.archived_at),
    result_summary: (row.result_summary as string | null) ?? null,
    result_url: (row.result_url as string | null) ?? null,
    label: (row.label as string | null) ?? null,
    revision: row.revision,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
    ...flags,
  };
}
type TaskView = ReturnType<typeof view>;
export type TaskTreeNode = Omit<TaskView, "status"> & {
  status: "active" | "settled";
  task_status: string;
  children: TaskTreeNode[];
};
/** The tree's lifecycle, as Cloud: completed tasks are settled; archive is separate (archived_at). */
export const treeStatus = (status: string) => (status === "done" ? ("settled" as const) : ("active" as const));
/**
 * As Cloud's tree: a task whose parent is not in the answer is a root; nodes
 * are placed depth-first from the roots, once each, so a cycle cannot loop
 * (any node left over is placed as a root).
 */
export function taskForest(tasks: TaskView[]): TaskTreeNode[] {
  const nodes = new Map<string, TaskTreeNode>(
    tasks.map((task) => [task.id, { ...task, status: treeStatus(task.status), task_status: task.status, children: [] }]),
  );
  const children = new Map<string, TaskTreeNode[]>();
  for (const node of nodes.values())
    if (node.parent_task_id && nodes.has(node.parent_task_id)) {
      const list = children.get(node.parent_task_id) ?? [];
      list.push(node);
      children.set(node.parent_task_id, list);
    }
  const placed = new Set<string>();
  const place = (node: TaskTreeNode): TaskTreeNode => {
    placed.add(node.id);
    node.children = (children.get(node.id) ?? []).filter((child) => !placed.has(child.id)).map(place);
    return node;
  };
  const roots = [...nodes.values()].filter((node) => !node.parent_task_id || !nodes.has(node.parent_task_id)).map(place);
  for (const node of nodes.values()) if (!placed.has(node.id)) roots.push(place(node));
  return roots;
}
/**
 * The approved tree visibility rule: a reference to an agent whose session the
 * caller cannot read is nulled, and the task is kept. A hidden agent owner
 * loses its identity (owner, owner_agent_id/name) and its session
 * (session_id/source). owner_kind and owned are ownership state, not identity,
 * so they stay. A hidden orchestrator (reports_to) becomes null. A reference
 * with no session has nothing caller-scoped to check and stays.
 */
export function withoutHiddenAgents(task: TaskView, visible: Set<string>): TaskView {
  let next = task;
  if (task.session_id && !visible.has(task.session_id)) {
    next = { ...next, session_id: null, session_source: null };
    if (task.owner_kind === "agent") next = { ...next, owner: null, owner_agent_id: null, owner_agent_name: null };
    else if (task.owner?.kind === "person") next = { ...next, owner: { ...task.owner, agentRef: null } };
  }
  const orchestratorSession = task.orchestrator?.agentRef?.session?.sessionId;
  if (orchestratorSession && !visible.has(orchestratorSession)) next = { ...next, orchestrator: null };
  return next;
}
/** The sessions a page's agent references name: owner sessions and orchestrator (reports_to) sessions. */
export function referencedSessions(tasks: TaskView[]): string[] {
  const sessions = new Set<string>();
  for (const task of tasks) {
    if (task.session_id) sessions.add(task.session_id);
    const orchestrator = task.orchestrator?.agentRef?.session?.sessionId;
    if (orchestrator) sessions.add(orchestrator);
  }
  return [...sessions];
}
const treeCursor = z
  .object({ due_at: z.string().max(64).nullable(), created_at: z.string().min(1).max(64), id: taskId })
  .strict();
type NodeInfo = { target_node: string; name: string; machine: string };
export function taskService(context: McpContext, source?: "bearer" | "cookie") {
  const db = context.relay.database;
  const ws = context.workspace.id,
    user = context.principal.userId;
  async function role(tx: SqlExecutor, id: string) {
    return (
      await tx.query(
        `SELECT m.role FROM organization_memberships m JOIN workspaces w
      ON w.organization_id=m.organization_id WHERE w.id=$1 AND m.user_id=$2 FOR SHARE OF m`,
        [ws, id],
      )
    ).rows[0]?.role;
  }
  async function authorize(tx: SqlExecutor, admin = false) {
    if (
      !context.launch ||
      context.agentIdentity ||
      context.principal.pendingHandoff ||
      context.principal.handoff ||
      context.authMode === "staff_read_grant" ||
      (context.oauth && !context.principal.scopes.includes("relay:mcp"))
    )
      throw new RelayTaskError(403, "forbidden");
    await context.oauth?.lock(tx);
    const current = await role(tx, user);
    if (!current || (admin && current !== "admin" && current !== "owner")) throw new RelayTaskError(403, "forbidden");
    return current;
  }
  async function read(tx: SqlExecutor, id: string, lock = false) {
    const row = (
      await tx.query<Row>(select + " AND t.id=$2" + (lock ? " FOR UPDATE OF t" : ""), [ws, taskId.parse(id)])
    ).rows[0];
    if (!row) throw new RelayTaskError(404, "task_not_found");
    return row;
  }
  /** Serializes parent edits per workspace so two concurrent edits cannot close a cycle (taken before row locks). */
  const lockTree = (tx: SqlExecutor) => tx.query("SELECT pg_advisory_xact_lock(hashtext($1))", ["relay-task-tree:" + ws]);
  /** The parent must be a task in this workspace, and never the task itself or one of its descendants. */
  async function checkParent(tx: SqlExecutor, parentId: string, childId: string | null) {
    if (parentId === childId) throw new RelayTaskError(409, "parent_cycle");
    const { rows } = await tx.query<{ id: string }>(
      `WITH RECURSIVE up(id, parent, depth) AS (
        SELECT id, parent_task_id, 0 FROM relay_tasks WHERE workspace_id=$1 AND id=$2
        UNION ALL
        SELECT t.id, t.parent_task_id, up.depth + 1 FROM relay_tasks t JOIN up ON t.id = up.parent
        WHERE t.workspace_id=$1 AND up.depth < ${TASK_TREE_MAX_DEPTH}
      ) SELECT id::text AS id FROM up`,
      [ws, parentId],
    );
    if (rows.length === 0) throw new RelayTaskError(400, "parent_not_found");
    if (childId && rows.some((row) => row.id === childId)) throw new RelayTaskError(409, "parent_cycle");
    if (rows.length > TASK_TREE_MAX_DEPTH) throw new RelayTaskError(409, "parent_too_deep");
  }
  /** GitHub is read before the write and never inside a transaction. A value the caller supplied wins. */
  async function pullRequestColumns(
    prUrl: string | null | undefined,
    explicit: { pr_state?: unknown; ci_state?: unknown },
  ): Promise<Record<string, unknown>> {
    if (prUrl === null) return { pr_state: null, ci_state: null, pr_checked_at: null };
    if (!prUrl) return {};
    const facts = await readTaskPullRequest(context.taskGithub, ws, prUrl);
    return {
      ...(explicit.pr_state === undefined ? { pr_state: facts.prState } : {}),
      ...(explicit.ci_state === undefined ? { ci_state: facts.ciState } : {}),
      pr_checked_at: new Date(),
    };
  }
  async function write(raw: unknown, id?: string) {
    const { refresh_pr, ...data } = (id ? updateTaskInput.parse(raw) : createTaskInput.parse(raw)) as ReturnType<
      typeof updateTaskInput.parse
    > & { title?: string };
    const current = await db.transaction(async (tx) => {
      await authorize(tx);
      return id ? read(tx, id) : undefined;
    });
    const currentUrl = text(current?.pr_url);
    const prUrl = data.pr_url !== undefined ? data.pr_url : currentUrl;
    if (id && refresh_pr && !prUrl) throw new RelayTaskError(400, "pr_url_missing");
    const pr = !id
      ? await pullRequestColumns(data.pr_url, data)
      : data.pr_url === null
        ? await pullRequestColumns(null, data)
        : refresh_pr || (data.pr_url !== undefined && data.pr_url !== currentUrl)
          ? await pullRequestColumns(prUrl, data)
          : {};
    return db.transaction(async (tx) => {
      await authorize(tx);
      if (data.parent_task_id) await lockTree(tx);
      const old = id ? await read(tx, id, true) : undefined;
      if (old && (!("revision" in data) || old.revision !== data.revision))
        throw new RelayTaskError(409, "revision_conflict");
      if (data.parent_task_id) await checkParent(tx, data.parent_task_id, id ?? null);
      const owner = data.owner;
      if (owner?.kind === "person" && !(await role(tx, owner.user_id)))
        throw new RelayTaskError(400, "owner_not_in_workspace");
      if (owner?.kind === "agent") {
        const agent = await context.relay.client.getRosterAgent(context.workspace.relaycastApiKey, owner.agent_name);
        if (
          !agent ||
          agent.status === "released" ||
          agent.status === "archived" ||
          (owner.agent_id && agent.id !== owner.agent_id)
        )
          throw new RelayTaskError(400, "owner_not_in_workspace");
        owner.agent_id = agent.id;
        owner.agent_name = agent.name;
      }
      const columns: Record<string, unknown> = {};
      for (const key of [
        "title",
        "notes",
        "status",
        "result_summary",
        "result_url",
        "label",
        "parent_task_id",
        "task_group_id",
        "session_id",
        "session_source",
        "pr_url",
        "pr_state",
        "ci_state",
        "reconcile_state",
        "next_step",
        "expected_state",
      ] as const)
        if (data[key] !== undefined) columns[key] = data[key];
      if (data.due_at !== undefined) {
        columns.due_at = data.due_at ? new Date(data.due_at) : null;
        columns.due_date_only = data.due_at?.length === 10;
      }
      if (owner !== undefined) {
        const o = ownerColumns(owner);
        Object.assign(columns, {
          owner_kind: o.ownerKind,
          owner_user_id: o.ownerUserId,
          owner_agent_name: o.ownerAgentName,
          owner_agent_id: o.ownerAgentId,
          owner_principal_id: o.ownerPrincipalId,
          owner_registration_ref: o.ownerRegistrationRef,
          owner_relay_address: o.ownerRelayAddress,
          owner_spawn_id: null,
        });
      }
      if (data.orchestrator !== undefined) Object.assign(columns, orchestratorColumns(data.orchestrator));
      Object.assign(columns, pr);
      if (data.status && old?.status !== data.status) columns.completed_at = data.status === "done" ? new Date() : null;
      if (data.archived !== undefined)
        columns.archived_at = data.archived ? ((old?.archived_at as Date | null | undefined) ?? new Date()) : null;
      // Only the fixed column names above enter SQL. All client values are parameters.
      const keys = Object.keys(columns);
      const values = keys.map((_, i) => "$" + (i + 3));
      const sql = id
        ? `UPDATE relay_tasks SET revision=revision+1,updated_at=now(),last_update_at=now()
        ${keys.map((key, i) => "," + key + "=" + values[i]).join("")} WHERE workspace_id=$1 AND id=$2 RETURNING id`
        : `INSERT INTO relay_tasks(workspace_id,created_by_user_id,last_update_at${keys.map((key) => "," + key).join("")})
          VALUES($1,$2,now()${values.map((value) => "," + value).join("")}) RETURNING id`;
      const result = await tx.query<{ id: string }>(sql, [ws, id ?? user, ...Object.values(columns)]);
      return { task: view(await read(tx, result.rows[0]!.id)) };
    });
  }
  async function policy(tx: SqlExecutor) {
    const row = (
      await tx.query("SELECT denied_node_patterns FROM relay_task_policies WHERE workspace_id=$1 FOR SHARE", [ws])
    ).rows[0];
    const patterns = row ? z.array(z.string()).parse(row.denied_node_patterns) : ["ip-10-*"];
    return (node: NodeInfo) => deniedTaskNode([node.target_node, node.name, node.machine], patterns);
  }
  const authority = (id: string) =>
    source
      ? ownerHash(JSON.stringify(["task-rest", source, id]))
      : context.oauth
        ? ownerHash(JSON.stringify([context.authMode, context.oauth.access.grantId]))
        : ownerHash(JSON.stringify(["task-mcp", context.authMode, context.relay.sessionId]));
  async function get(id: string, timezone = "UTC") {
    const zone = taskTimezone.parse(timezone);
    return db.transaction(async (tx) => {
      await authorize(tx);
      return { task: view(await read(tx, id), zone) };
    });
  }
  return {
    get,
    async lifecycle(id: string, operation: "status" | "release") {
      const { spawnId, taskAuthority } = await db.transaction(async (tx) => {
        await authorize(tx, true);
        const row = await read(tx, id);
        if (!row.spawn_id) throw new RelayTaskError(409, "spawn_not_started");
        const taskAuthority = authority(row.id);
        const owned = await tx.query(
          `SELECT 1 FROM relay_spawns WHERE workspace_id=$1 AND id=$2 AND user_id=$3
          AND authority_hash=$4 AND relaycast_workspace_id=$5`,
          [ws, row.spawn_id, user, taskAuthority, context.workspace.relaycastWorkspaceId],
        );
        if (!owned.rows.length) throw new RelayTaskError(403, "spawn_not_owned");
        return { spawnId: row.spawn_id, taskAuthority };
      });
      const service = relaySpawnService(context, { ...relaySpawnDeps(context), taskAuthority });
      try {
        const spawn = await service[operation](spawnId);
        return { ...(await get(id)), spawn };
      } catch (error) {
        console.warn("Task lifecycle failed", operation, error instanceof RelayToolError ? "refusal" : "unavailable");
        throw error;
      }
    },
    create: (raw: unknown) => write(raw),
    update: (id: string, raw: unknown) => write(raw, id),
    async list(raw: unknown) {
      const filter = listTaskInput.parse(raw);
      return db.transaction(async (tx) => {
        await authorize(tx);
        const args: unknown[] = [ws];
        const bind = (value: unknown) => "$" + args.push(value);
        const where: string[] = [];
        // Archived tasks leave the list unless asked for.
        where.push(filter.archived ? "t.archived_at IS NOT NULL" : "t.archived_at IS NULL");
        if (filter.owned !== undefined) where.push(filter.owned ? "t.owner_kind IS NOT NULL" : "t.owner_kind IS NULL");
        if (filter.status) where.push("t.status=" + bind(filter.status));
        if (filter.due_before) where.push("t.due_at<" + bind(new Date(filter.due_before)));
        if (filter.overdue !== undefined) {
          const zone = bind(filter.timezone);
          where.push(`(t.status<>'done' AND t.due_at IS NOT NULL AND
            (t.due_at AT TIME ZONE (CASE WHEN t.due_date_only THEN 'UTC' ELSE ${zone}::text END))::date
            < (now() AT TIME ZONE ${zone}::text)::date)=${bind(filter.overdue)}`);
        }
        if (filter.cursor) {
          try {
            const cursor = z
              .object({ id: taskId, due_at: z.string().datetime().nullable() })
              .strict()
              .parse(JSON.parse(Buffer.from(filter.cursor, "base64url").toString("utf8")));
            const key = bind(cursor.id);
            where.push(
              cursor.due_at === null
                ? `(t.due_at IS NULL AND t.id>${key})`
                : `(t.due_at IS NULL OR (t.due_at,t.id)>(${bind(new Date(cursor.due_at))},${key}))`,
            );
          } catch {
            throw new RelayTaskError(400, "invalid_cursor");
          }
        }
        const { rows } = await tx.query<Row>(
          select +
            where.map((v) => " AND " + v).join("") +
            " ORDER BY t.due_at ASC NULLS LAST,t.id LIMIT " +
            bind(filter.limit + 1),
          args,
        );
        const page = rows.slice(0, filter.limit),
          last = page.at(-1);
        const tasks = page.map((row) => view(row, filter.timezone));
        const next_cursor =
          rows.length > filter.limit && last
            ? Buffer.from(
                JSON.stringify({
                  due_at: last.due_at ? new Date(last.due_at).toISOString() : null,
                  id: last.id,
                }),
              ).toString("base64url")
            : null;
        return { owned: tasks.filter((t) => t.owned), unassigned: tasks.filter((t) => !t.owned), next_cursor };
      });
    },
    /**
     * GET /tasks/tree: tasks nested by parent_task_id. include selects active
     * (unfinished), settled (completed) and archived tasks. Order of work:
     * SQL candidates (include and group filters, keyset cursor, LIMIT+1), then
     * hidden agent references nulled on every candidate (one batched Reader
     * check), then nesting. Counts are task counts over the group, so agent
     * visibility never changes them. No GitHub, Relaycast or revision change.
     */
    async tree(raw: unknown, visibility: TaskSessionVisibility = NO_SESSION_VISIBILITY) {
      const input = treeTaskInput.parse(raw);
      let cursor: z.infer<typeof treeCursor> | undefined;
      if (input.cursor) {
        try {
          cursor = treeCursor.parse(JSON.parse(Buffer.from(input.cursor, "base64url").toString("utf8")));
          for (const value of [cursor.due_at, cursor.created_at])
            if (value !== null && !Number.isFinite(Date.parse(value))) throw new Error("cursor");
        } catch {
          throw new RelayTaskError(400, "invalid_cursor");
        }
      }
      const { rows, counts } = await db.transaction(async (tx) => {
        await authorize(tx);
        const args: unknown[] = [ws];
        const bind = (value: unknown) => "$" + args.push(value);
        const group = input.task_group_id ? " AND t.task_group_id=" + bind(input.task_group_id) : "";
        const totals = (
          await tx.query<{ active: number; settled: number; archived: number }>(
            `SELECT count(*) FILTER (WHERE t.archived_at IS NULL AND t.status<>'done')::int AS active,
              count(*) FILTER (WHERE t.archived_at IS NULL AND t.status='done')::int AS settled,
              count(*) FILTER (WHERE t.archived_at IS NOT NULL)::int AS archived
            FROM relay_tasks t WHERE t.workspace_id=$1${group}`,
            [...args],
          )
        ).rows[0]!;
        const groups: string[] = [];
        if (input.include.includes("active")) groups.push("(t.archived_at IS NULL AND t.status<>'done')");
        if (input.include.includes("settled")) groups.push("(t.archived_at IS NULL AND t.status='done')");
        if (input.include.includes("archived")) groups.push("t.archived_at IS NOT NULL");
        const where = ["(" + groups.join(" OR ") + ")"];
        if (cursor) {
          // Keyset on (due_at ASC NULLS LAST, created_at, id), compared in the database's own precision.
          const after = `(t.created_at,t.id)>(${bind(cursor.created_at)}::timestamptz,${bind(cursor.id)}::uuid)`;
          where.push(
            cursor.due_at === null
              ? `(t.due_at IS NULL AND ${after})`
              : `(t.due_at IS NULL OR t.due_at>${bind(cursor.due_at)}::timestamptz OR (t.due_at=$${args.length}::timestamptz AND ${after}))`,
          );
        }
        const page = await tx.query<Row>(
          select.replace("SELECT t.*,", "SELECT t.*, t.due_at::text AS due_key, t.created_at::text AS created_key,") +
            group +
            where.map((v) => " AND " + v).join("") +
            " ORDER BY t.due_at ASC NULLS LAST,t.created_at,t.id LIMIT " +
            bind(input.limit + 1),
          args,
        );
        return { rows: page.rows, counts: totals };
      });
      const page = rows.slice(0, input.limit);
      const last = page.at(-1);
      const next_cursor =
        rows.length > input.limit && last
          ? Buffer.from(
              JSON.stringify({ due_at: (last.due_key as string | null) ?? null, created_at: last.created_key, id: last.id }),
            ).toString("base64url")
          : null;
      // Visibility before nesting: hidden references never reach a node, a parent or a child.
      const tasks = page.map((row) => view(row, input.timezone));
      let visible: Set<string>;
      try {
        visible = await visibility(referencedSessions(tasks));
      } catch {
        visible = new Set();
      }
      const roots = taskForest(tasks.map((task) => withoutHiddenAgents(task, visible)));
      return {
        contract: "relay-tasks-tree/1",
        workspace_id: ws,
        as_of: new Date().toISOString(),
        include: input.include,
        count: page.length,
        counts: { active: counted(counts.active), settled: counted(counts.settled), archived: counted(counts.archived) },
        truncated: next_cursor !== null,
        next_cursor,
        roots,
      };
    },
    async targets(raw: unknown) {
      const denied = await db.transaction(async (tx) => {
        await authorize(tx, true);
        return policy(tx);
      });
      const result = await relaySpawnService(context, { ...relaySpawnDeps(context), taskDenied: denied }).targets(raw);
      return { ...result, targets: result.targets.filter((t) => t.allowed && !denied(t)) };
    },
    async spawn(id: string, raw: unknown) {
      const input = spawnTaskInput.parse(raw);
      const row = await db.transaction(async (tx) => {
        await authorize(tx, true);
        return read(tx, id);
      });
      if (row.spawn_id) {
        const receipt = (
          await db.query("SELECT * FROM relay_spawns WHERE workspace_id=$1 AND id=$2", [ws, row.spawn_id])
        ).rows[0];
        if (!receipt) throw new RelayTaskError(409, "task_changed");
        return { task: view(row), spawn: taskReceipt(receipt) };
      }
      if (row.owner_kind || row.status === "done") throw new RelayTaskError(409, "task_not_unassigned");
      let selected: NodeInfo | undefined;
      const deps = relaySpawnDeps(context, async (tx, spawnId) => {
        const current = await role(tx, user);
        if (current !== "owner" && current !== "admin") throw new RelayTaskError(403, "forbidden");
        if (!selected || (await policy(tx))(selected)) throw new RelayTaskError(409, "spawn_target_denied");
        const bound = await tx.query(
          `UPDATE relay_tasks SET spawn_id=$3,owner_spawn_id=$3,revision=revision+1,updated_at=now()
          WHERE workspace_id=$1 AND id=$2 AND revision=$4 AND spawn_id IS NULL AND owner_kind IS NULL AND status<>'done' RETURNING id`,
          [ws, row.id, spawnId, row.revision],
        );
        if (!bound.rows.length) throw new RelayTaskError(409, "task_changed");
      });
      deps.taskAuthority = authority(row.id);
      deps.taskKey = "task:" + row.id;
      const denied = await policy(db);
      deps.taskDenied = denied;
      deps.checkTaskTarget = async (target) => {
        if (denied(target)) throw new RelayTaskError(409, "spawn_target_denied");
        selected = target;
      };
      const task = [
        row.title,
        row.notes,
        "Due: " + (view(row).due_at ?? "none"),
        "Task ID: " + row.id,
        "Report completion via update_relay_task with the current revision and result summary.",
      ].join("\n");
      const spawn = await relaySpawnService(context, deps).spawn(
        { ...input, name: "task-" + row.id, task },
        deps.taskKey,
      );
      return { ...(await get(row.id)), spawn };
    },
  };
}
export function taskFailure(error: unknown) {
  if (error instanceof RelaySpawnAdmissionError) return { status: 409, error: error.details };
  if (error instanceof RelayTaskError) return { status: error.status, error: { code: error.code } };
  if (error instanceof z.ZodError) return { status: 400, error: { code: "invalid_input" } };
  if (error instanceof RelayToolError) {
    const message = error.message;
    if (message === "This idempotency key already describes a different launch.")
      return { status: 409, error: { code: "spawn_conflict", message } };
    if (message.startsWith("Initialize MCP and retain Mcp-Session-Id"))
      return { status: 400, error: { code: "invalid_spawn_context", message } };
    return { status: 403, error: { code: "spawn_refused", message } };
  }
  if (error instanceof RelaycastCallError) return { status: 503, error: { code: "relay_unavailable" } };
  return { status: 500, error: { code: "task_operation_failed" } };
}
export function registerTaskTools(server: McpServer, context: McpContext) {
  const service = taskService(context);
  async function run(fn: () => Promise<Record<string, unknown>>) {
    let value: Record<string, unknown>;
    try {
      value = await fn();
    } catch (error) {
      value = { error: taskFailure(error).error };
    }
    return {
      structuredContent: value,
      content: [{ type: "text" as const, text: JSON.stringify(value) }],
      isError: !!value.error || !!(value.spawn as { error?: unknown } | undefined)?.error,
    };
  }
  server.registerTool(
    "create_relay_task",
    { description: "Create a workspace task", inputSchema: createTaskInput.shape },
    (args) => run(() => service.create(args)),
  );
  server.registerTool(
    "list_relay_tasks",
    { description: "List workspace tasks by ownership", inputSchema: listTaskInput.shape },
    (args) => run(() => service.list(args)),
  );
  server.registerTool(
    "update_relay_task",
    {
      description: "Update a task at its current revision",
      inputSchema: { task_id: taskId, ...updateTaskInput.shape },
    },
    ({ task_id, ...args }) => run(() => service.update(task_id, args)),
  );
  server.registerTool(
    "spawn_relay_task_agent",
    {
      description: "Launch one agent for an unfinished unassigned task",
      inputSchema: { task_id: taskId, ...spawnTaskInput.shape },
    },
    ({ task_id, ...args }) => run(() => service.spawn(task_id, args)),
  );
}
