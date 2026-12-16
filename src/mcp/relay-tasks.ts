import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { SqlExecutor } from "../database.js";
import type { McpContext } from "./context.js";
import { relaySpawnDeps, relaySpawnService, RelaySpawnAdmissionError, taskReceipt } from "./relay-spawn.js";
import { RelayToolError } from "./relay-participants.js";
import {
  createTaskInput,
  updateTaskInput,
  listTaskInput,
  spawnTaskInput,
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
const select = `SELECT t.*, s.state AS spawn_state, d.native_session_id AS synced_session
  FROM relay_tasks t LEFT JOIN relay_spawns s ON s.id=t.spawn_id AND s.workspace_id=t.workspace_id
  LEFT JOIN desktop_relay_identities d ON d.workspace_id=t.workspace_id
    AND d.relaycast_workspace_id=s.relaycast_workspace_id AND d.agent_remote_id=s.worker_id
  WHERE t.workspace_id=$1`;
function view(row: Row, timezone = "UTC") {
  const { due_date_only, owner_spawn_id, synced_session, ...task } = row;
  const date = task.due_at && new Date(task.due_at);
  return {
    ...task,
    session_id: task.session_id ?? synced_session,
    owned: !!task.owner_kind,
    due_at: date && (due_date_only ? date.toISOString().slice(0, 10) : date.toISOString()),
    ...taskDateFlags(date, task.status, timezone, new Date(), due_date_only),
  };
}
type NodeInfo = { target_node: string; name: string; machine: string };
export function taskService(context: McpContext) {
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
  async function linkSession(tx: SqlExecutor, row: Row): Promise<Row> {
    if (row.session_id || !row.synced_session) return row;
    const linked = await tx.query<Row>(
      `UPDATE relay_tasks SET session_id=$3,revision=revision+1,updated_at=now()
      WHERE workspace_id=$1 AND id=$2 AND revision=$4 AND session_id IS NULL RETURNING *`,
      [ws, row.id, row.synced_session, row.revision],
    );
    return linked.rows[0] ? { ...row, ...linked.rows[0] } : read(tx, row.id);
  }
  async function read(tx: SqlExecutor, id: string, lock = false) {
    const row = (
      await tx.query<Row>(select + " AND t.id=$2" + (lock ? " FOR UPDATE OF t" : ""), [ws, taskId.parse(id)])
    ).rows[0];
    if (!row) throw new RelayTaskError(404, "task_not_found");
    return row;
  }
  async function write(raw: unknown, id?: string) {
    const data = id ? updateTaskInput.parse(raw) : createTaskInput.parse(raw);
    return db.transaction(async (tx) => {
      await authorize(tx);
      const old = id ? await read(tx, id, true) : undefined;
      if (old && (!("revision" in data) || old.revision !== data.revision))
        throw new RelayTaskError(409, "revision_conflict");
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
      for (const key of ["title", "notes", "status", "result_summary", "result_url", "label"] as const)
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
          owner_spawn_id: null,
        });
      }
      if (data.status && old?.status !== data.status) columns.completed_at = data.status === "done" ? new Date() : null;
      // Only the fixed column names above enter SQL. All client values are parameters.
      const keys = Object.keys(columns);
      const values = keys.map((_, i) => "$" + (i + 3));
      const sql = id
        ? `UPDATE relay_tasks SET revision=revision+1,updated_at=now()
        ${keys.map((key, i) => "," + key + "=" + values[i]).join("")} WHERE workspace_id=$1 AND id=$2 RETURNING id`
        : `INSERT INTO relay_tasks(workspace_id,created_by_user_id,${keys.join(",")}) VALUES($1,$2,${values.join(",")}) RETURNING id`;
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
  async function get(id: string, timezone = "UTC", refresh = true) {
    const zone = taskTimezone.parse(timezone);
    const { row, current } = await db.transaction(async (tx) => ({
      current: await authorize(tx),
      row: await read(tx, id),
    }));
    if (refresh && row.spawn_id && (current === "admin" || current === "owner")) {
      try {
        await relaySpawnService(context, relaySpawnDeps(context)).status(row.spawn_id);
      } catch {
        /* A different connection can only see the durable state. */
      }
      return { task: view(await linkSession(db, await read(db, id)), zone) };
    }
    return { task: view(await linkSession(db, row), zone) };
  }
  return {
    get,
    create: (raw: unknown) => write(raw),
    update: (id: string, raw: unknown) => write(raw, id),
    async list(raw: unknown) {
      const filter = listTaskInput.parse(raw);
      return db.transaction(async (tx) => {
        await authorize(tx);
        const rows = await tx.query<Row>(select + " ORDER BY t.due_at ASC NULLS LAST,t.id", [ws]);
        for (const row of rows.rows) Object.assign(row, await linkSession(tx, row));
        const tasks = rows.rows
          .filter((r) => !filter.due_before || (r.due_at && +new Date(r.due_at) < Date.parse(filter.due_before)))
          .map((r) => view(r, filter.timezone))
          .filter(
            (t) =>
              (filter.owned === undefined || filter.owned === t.owned) &&
              (!filter.status || t.status === filter.status) &&
              (filter.overdue === undefined || filter.overdue === t.overdue),
          );
        return { owned: tasks.filter((t) => t.owned), unassigned: tasks.filter((t) => !t.owned) };
      });
    },
    async targets(raw: unknown) {
      const denied = await db.transaction(async (tx) => {
        await authorize(tx, true);
        return policy(tx);
      });
      const result = await relaySpawnService(context, relaySpawnDeps(context)).targets(raw);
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
      deps.taskKey = "task:" + row.id;
      deps.checkTaskTarget = async (target) => {
        if ((await policy(db))(target)) throw new RelayTaskError(409, "spawn_target_denied");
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
      return { ...(await get(row.id, "UTC", false)), spawn };
    },
  };
}
export function taskFailure(error: unknown) {
  if (error instanceof RelaySpawnAdmissionError) return { status: 409, error: error.details };
  if (error instanceof RelayTaskError) return { status: error.status, error: { code: error.code } };
  if (error instanceof z.ZodError) return { status: 400, error: { code: "invalid_input" } };
  if (error instanceof RelayToolError) return { status: 409, error: { code: "spawn_refused", message: error.message } };
  return { status: 500, error: { code: "internal_error" } };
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
