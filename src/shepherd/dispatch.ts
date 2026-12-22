import { z } from "zod";
import type { McpContext } from "../mcp/context.js";
import { RelayTaskError, spawnTaskInput } from "../mcp/relay-task-input.js";
import { taskService } from "../mcp/relay-tasks.js";
import { prepareLaunch, settleLaunch, type LedgerScope } from "./ledger.js";

const launch = spawnTaskInput.omit({ approval_profile: true });
export const dispatchInput = z
  .object({
    ...launch.partial().shape,
    action: z.enum(["spawn", "status", "release"]),
    taskId: z.string().uuid(),
    revision: z.number().int().min(0),
  })
  .strict();

export async function runShepherdDispatch(context: McpContext, scope: LedgerScope, raw: unknown, now: Date) {
  const input = dispatchInput.parse(raw);
  const { action, taskId, revision, ...options } = input;
  const request = action === "spawn" ? launch.parse(options) : null;
  if (
    request &&
    !scope.targets?.some(
      (t) => t.node === request.target_node && t.cwd === request.worker_cwd && t.harness === request.cli,
    )
  )
    throw new RelayTaskError(403, "spawn_target_denied");
  if (!request && Object.keys(options).length) throw new RelayTaskError(400, "invalid_input");
  const db = context.relay.database;
  const prepared = await db.transaction(async (tx) => {
    await taskService(context).authorizeShepherd(tx, scope);
    return prepareLaunch(tx, scope, input, now);
  });
  if (!prepared.binding) return { task: prepared.task };
  const service = taskService(context, undefined, prepared.binding);
  const settle = () =>
    db.transaction(async (tx) => {
      await service.authorizeShepherd(tx, scope);
      return settleLaunch(tx, scope, taskId, prepared.binding.dispatchId, action, now);
    });
  try {
    if (action === "spawn") await service.spawn(taskId, { ...request, approval_profile: "interactive" });
    else await service.lifecycle(taskId, action);
  } catch (error) {
    await settle();
    throw error;
  }
  return settle();
}
