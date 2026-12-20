import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { RelaycastCallError } from "../messaging/relaycast.js";
import type { SqlExecutor } from "../database.js";
import type { McpContext } from "./context.js";
import { relaySpawnDeps, relaySpawnService, RelaySpawnAdmissionError, taskReceipt } from "./relay-spawn.js";
import { ownerHash, RelayToolError } from "./relay-participants.js";
import { readTaskPullRequest } from "./relay-task-github.js";
import { pageSessions, redactHiddenAgents, UNAVAILABLE_VISIBILITY } from "./relay-task-visibility.js";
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
  return spawnOrchestratorJson(row);
}
/** relay#2499: the node's record of who spawned this task's worker, unless it names another task. Always shown, so a claim cannot hide it. */
function spawnOrchestratorJson(row: Row) {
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
    spawn_orchestrator: spawnOrchestratorJson(row),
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
/** relay-tasks-tree/1 TaskNode (as Cloud). status is the task's own, with completed read as settled. */
export type TaskNode = {
  id: string;
  title: string;
  owner_agent_id: string | null;
  owner_agent_name: string | null;
  reports_to: { agent_id: string | null; agent_name: string | null } | null;
  parent_task_id: string | null;
  status: "todo" | "in_progress" | "settled";
  spawn_state: string | null;
  session_id: string | null;
  session_source: string | null;
  agentRef: RelayAgentRef | null;
  pr_url: string | null;
  pr_state: string | null;
  ci_state: string | null;
  reconcile_state: string;
  started_at: string;
  updated_at: string;
  elapsed_ms: number;
  children: TaskNode[];
};
/** One manager entry: a visible reports_to agent with its active root trees, or the trailing entry with none. */
export type TreeManager = {
  agent_id: string | null;
  agent_name: string | null;
  kind: "grok" | "claude" | "codex" | "person" | null;
  online: boolean;
  tasks: TaskNode[];
};
/** Most tasks one tree page may hold across its root trees; a larger page is refused, never cut. */
export const TREE_PAGE_MAX_TASKS = 5_000;
/** A manager's kind from its session source, else its name; unknown kinds are null (as Cloud). */
export function managerKind(name: string | null, source: string | null): "grok" | "claude" | "codex" | null {
  for (const value of [source, name]) {
    const lower = (value ?? "").toLowerCase();
    if (/grok/.test(lower)) return "grok";
    if (/claude/.test(lower)) return "claude";
    if (/codex/.test(lower)) return "codex";
  }
  return null;
}
const treeCursor = z.object({ created_at: z.string().min(1).max(64), id: taskId }).strict();
type NodeInfo = { target_node: string; name: string; machine: string };
export function taskService(context: McpContext, source?: "bearer" | "cookie") {
  const db = context.relay.database;
  const ws = context.workspace.id,
    user = context.principal.userId;
  const visibilityCheck = context.taskVisibility ?? UNAVAILABLE_VISIBILITY;
  /**
   * Every task answer (tree, list, get, write and lifecycle receipts) nulls the
   * agent references whose session the caller cannot see: one batched sessions
   * Reader check per answer, fail closed. Tasks are never dropped and stored
   * rows never change.
   */
  async function redact<T extends TaskView>(tasks: T[]) {
    const sessions = pageSessions(tasks);
    const visible = sessions.length === 0 ? new Set<string>() : await visibilityCheck(sessions).catch(() => null);
    return {
      tasks: tasks.map((task) => redactHiddenAgents(task, visible)),
      visibility: visible === null ? ("unavailable" as const) : ("checked" as const),
    };
  }
  const redactOne = async (task: TaskView) => (await redact([task])).tasks[0]!;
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
      return view(await read(tx, result.rows[0]!.id));
    }).then(async (task) => ({ task: await redactOne(task) }));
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
      return view(await read(tx, id), zone);
    }).then(async (task) => ({ task: await redactOne(task) }));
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
        return { page: rows.slice(0, filter.limit), rows };
      }).then(async ({ page, rows }) => {
        const last = page.at(-1);
        const { tasks, visibility } = await redact(page.map((row) => view(row, filter.timezone)));
        const next_cursor =
          rows.length > filter.limit && last
            ? Buffer.from(
                JSON.stringify({
                  due_at: last.due_at ? new Date(last.due_at).toISOString() : null,
                  id: last.id,
                }),
              ).toString("base64url")
            : null;
        return { owned: tasks.filter((t) => t.owned), unassigned: tasks.filter((t) => !t.owned), next_cursor, visibility };
      });
    },
    /**
     * GET /tasks/tree (relay-tasks-tree/1, as Cloud's cloud#7091 be9f3082):
     * { contract, workspace_id, as_of, visibility, managers, settled, archived, counts, next_cursor }.
     *
     * A root is an included task whose parent is not included. Pages are keyset
     * on the roots' (created_at, id) and always hold whole trees: every included
     * descendant of a page's roots comes with it. Active roots are grouped under
     * their reports_to (orchestrator) agent, one entry per visible manager plus
     * one trailing entry for roots with none; settled and archived roots are
     * listed by themselves. include picks which arrays are filled; counts (tasks
     * per lifecycle) are returned for all three.
     *
     * Visibility: hidden owner, reports_to and agentRef references are nulled
     * (one batched sessions-Reader check per page, fail closed) before grouping
     * and nesting. Tasks are never dropped, so roots, pages, LIMIT, next_cursor
     * and counts are the same for every caller, and no node or manager entry is
     * ever made for a hidden agent.
     */
    async tree(raw: unknown) {
      const input = treeTaskInput.parse(raw);
      let cursor: z.infer<typeof treeCursor> | undefined;
      if (input.cursor) {
        try {
          cursor = treeCursor.parse(JSON.parse(Buffer.from(input.cursor, "base64url").toString("utf8")));
        } catch {
          throw new RelayTaskError(400, "invalid_cursor");
        }
        if (!Number.isFinite(Date.parse(cursor.created_at))) throw new RelayTaskError(400, "invalid_cursor");
      }
      const asOf = new Date();
      const { roots, rootRows, rows, counts } = await db.transaction(async (tx) => {
        await authorize(tx);
        const args: unknown[] = [ws];
        const bind = (value: unknown) => "$" + args.push(value);
        const group = input.task_group_id ? bind(input.task_group_id) : null;
        const included = (alias: string) => {
          const groups: string[] = [];
          if (input.include.includes("active")) groups.push(`(${alias}.archived_at IS NULL AND ${alias}.status<>'done')`);
          if (input.include.includes("settled")) groups.push(`(${alias}.archived_at IS NULL AND ${alias}.status='done')`);
          if (input.include.includes("archived")) groups.push(`${alias}.archived_at IS NOT NULL`);
          return `(${alias}.workspace_id=$1 AND (${groups.join(" OR ")})${group ? ` AND ${alias}.task_group_id=${group}` : ""})`;
        };
        const totals = (
          await tx.query<{ managers: number; settled: number; archived: number }>(
            `SELECT count(*) FILTER (WHERE archived_at IS NULL AND status<>'done')::int AS managers,
              count(*) FILTER (WHERE archived_at IS NULL AND status='done')::int AS settled,
              count(*) FILTER (WHERE archived_at IS NOT NULL)::int AS archived
            FROM relay_tasks WHERE workspace_id=$1${group ? ` AND task_group_id=${group}` : ""}`,
            args.slice(),
          )
        ).rows[0]!;
        const where = [
          included("t"),
          `NOT EXISTS (SELECT 1 FROM relay_tasks parent_task WHERE parent_task.id=t.parent_task_id AND ${included("parent_task")})`,
        ];
        if (cursor)
          where.push(`(t.created_at,t.id)>(${bind(cursor.created_at)}::timestamptz,${bind(cursor.id)}::uuid)`);
        const extra = "SELECT t.*, t.created_at::text AS created_key, s.created_at AS spawn_created_at,";
        const found = await tx.query<Row>(
          select.replace("SELECT t.*,", extra) +
            where.map((v) => " AND " + v).join("") +
            " ORDER BY t.created_at,t.id LIMIT " +
            bind(input.limit + 1),
          args,
        );
        const page = found.rows.slice(0, input.limit);
        let all = page;
        if (page.length > 0) {
          // Every included descendant of this page's roots, depth-bounded; a cycle stops at the bound.
          const rootArgs: unknown[] = [ws, page.map((row) => row.id)];
          const childArgs = group ? [...rootArgs, input.task_group_id] : rootArgs;
          const childGroup = group ? "$3" : null;
          const childIncluded = (() => {
            const groups: string[] = [];
            if (input.include.includes("active")) groups.push("(child.archived_at IS NULL AND child.status<>'done')");
            if (input.include.includes("settled")) groups.push("(child.archived_at IS NULL AND child.status='done')");
            if (input.include.includes("archived")) groups.push("child.archived_at IS NOT NULL");
            return `(child.workspace_id=$1 AND (${groups.join(" OR ")})${childGroup ? ` AND child.task_group_id=${childGroup}` : ""})`;
          })();
          const descendants = await tx.query<{ id: string }>(
            `WITH RECURSIVE tree(id, depth) AS (
              SELECT id, 0 FROM relay_tasks WHERE workspace_id=$1 AND id=ANY($2::uuid[])
              UNION ALL
              SELECT child.id, tree.depth+1 FROM relay_tasks child JOIN tree ON child.parent_task_id=tree.id
              WHERE ${childIncluded} AND tree.depth<${TASK_TREE_MAX_DEPTH}
            ) SELECT DISTINCT id::text AS id FROM tree LIMIT ${TREE_PAGE_MAX_TASKS + 1}`,
            childArgs,
          );
          if (descendants.rows.length > TREE_PAGE_MAX_TASKS) throw new RelayTaskError(413, "tree_page_too_large");
          const rootIds = new Set(page.map((row) => row.id));
          const ids = descendants.rows.map((row) => row.id).filter((id) => !rootIds.has(id));
          if (ids.length > 0)
            all = [
              ...page,
              ...(
                await tx.query<Row>(select.replace("SELECT t.*,", extra) + " AND t.id=ANY($2::uuid[])", [ws, ids])
              ).rows,
            ];
        }
        return { roots: page, rootRows: found.rows, rows: all, counts: totals };
      });
      // One batched visibility check for the page (roots and descendants), before grouping and nesting.
      const { tasks: visible, visibility } = await redact(rows.map((row) => view(row, input.timezone)));
      const managerSource = new Map<string, string | null>();
      const treeNode = (task: TaskView, row: Row): TaskNode => {
        managerSource.set(task.id, task.orchestrator?.agentRef?.session?.source ?? null);
        const started = new Date((row.spawn_created_at ?? row.created_at) as string | Date);
        const ended = row.completed_at ? new Date(row.completed_at as string | Date) : asOf;
        return {
          id: task.id,
          title: task.title,
          owner_agent_id: task.owner_agent_id,
          owner_agent_name: task.owner_agent_name,
          reports_to: task.orchestrator
            ? { agent_id: text(task.orchestrator.agent_id), agent_name: text(task.orchestrator.agent_name) }
            : null,
          parent_task_id: task.parent_task_id,
          status: row.status === "done" ? "settled" : (row.status as "todo" | "in_progress"),
          spawn_state: task.spawn_state,
          session_id: task.session_id,
          session_source: task.session_source,
          agentRef: task.owner?.kind === "agent" ? task.owner.agentRef : null,
          pr_url: task.pr_url,
          pr_state: task.pr_state,
          ci_state: task.ci_state,
          reconcile_state: task.reconcile_state,
          started_at: started.toISOString(),
          updated_at: task.updated_at!,
          elapsed_ms: Math.max(0, ended.getTime() - started.getTime()),
          children: [],
        };
      };
      const nodes = new Map(rows.map((row, index) => [row.id, { node: treeNode(visible[index]!, row), row }]));
      const rootIds = new Set(roots.map((row) => row.id));
      const childrenOf = new Map<string, TaskNode[]>();
      for (const { node } of nodes.values())
        if (node.parent_task_id && nodes.has(node.parent_task_id) && !rootIds.has(node.id)) {
          const list = childrenOf.get(node.parent_task_id) ?? [];
          list.push(node);
          childrenOf.set(node.parent_task_id, list);
        }
      const due = (id: string) => {
        const value = nodes.get(id)?.row.due_at;
        return value ? new Date(value).getTime() : Number.POSITIVE_INFINITY;
      };
      const created = (id: string) => new Date(nodes.get(id)!.row.created_at as string | Date).getTime();
      const order = (a: TaskNode, b: TaskNode) => due(a.id) - due(b.id) || created(a.id) - created(b.id) || a.id.localeCompare(b.id);
      const placed = new Set<string>();
      const place = (node: TaskNode): TaskNode => {
        placed.add(node.id);
        node.children = (childrenOf.get(node.id) ?? []).filter((child) => !placed.has(child.id)).sort(order).map(place);
        return node;
      };
      const placedRoots = roots.map((root) => place(nodes.get(root.id)!.node));
      const lifecycle = (id: string) => {
        const row = nodes.get(id)!.row;
        return row.archived_at ? "archived" : row.status === "done" ? "settled" : "active";
      };
      const settled = placedRoots.filter((node) => lifecycle(node.id) === "settled");
      const archived = placedRoots.filter((node) => lifecycle(node.id) === "archived");
      // Active roots grouped by their visible reports_to agent, in page order; roots with none trail.
      const groups = new Map<string, TreeManager>();
      const unmanaged: TaskNode[] = [];
      for (const node of placedRoots.filter((entry) => lifecycle(entry.id) === "active")) {
        const manager = node.reports_to;
        if (!manager || (!manager.agent_id && !manager.agent_name)) {
          unmanaged.push(node);
          continue;
        }
        const key = manager.agent_id ?? "name:" + manager.agent_name;
        const entry = groups.get(key) ?? {
          agent_id: manager.agent_id,
          agent_name: manager.agent_name,
          kind: managerKind(manager.agent_name, managerSource.get(node.id) ?? null),
          // Reads never resolve a Relay actor, so presence is not known here (as Cloud: offline).
          online: false,
          tasks: [],
        };
        entry.tasks.push(node);
        groups.set(key, entry);
      }
      const managers = [
        ...groups.values(),
        ...(unmanaged.length > 0 ? [{ agent_id: null, agent_name: null, kind: null, online: false, tasks: unmanaged }] : []),
      ];
      const last = roots.at(-1);
      const next_cursor =
        rootRows.length > input.limit && last
          ? Buffer.from(JSON.stringify({ created_at: last.created_key, id: last.id })).toString("base64url")
          : null;
      return {
        contract: "relay-tasks-tree/1",
        workspace_id: ws,
        as_of: asOf.toISOString(),
        visibility,
        managers,
        settled,
        archived,
        counts: { managers: counted(counts.managers), settled: counted(counts.settled), archived: counted(counts.archived) },
        next_cursor,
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
        return { task: await redactOne(view(row)), spawn: taskReceipt(receipt) };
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
