import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { McpContext } from "./context.js";
import { MusePolling } from "./muse-service.js";
import { museWorkerPrompt } from "./muse-worker-prompt.js";
import { relayService, relayFailure } from "./relay-participants.js";
import { GrokRoutineError } from "./grok-routine.js";

export function registerMuseTools(server: McpServer, context: McpContext) {
  const oauth = context.oauth!, owner = oauth.access.principal, grant = oauth.access.grantId;
  const service = new MusePolling(context.grokRoutines!);
  const run = async (fn: () => Promise<unknown>) => {
    try {
      await context.relay.database.transaction(tx => oauth.lock(tx));
      const data = await fn() as Record<string, unknown>;
      return { structuredContent: data, content: [{ type: "text" as const, text: JSON.stringify(data) }] };
    } catch (error) {
      if (error instanceof GrokRoutineError) return { isError: true, content: [{ type: "text" as const, text: error.message }] };
      return relayFailure(error);
    }
  };
  const read = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  server.registerTool("connect_muse_polling", {
    description: "Muse personal assistant only. Register scheduled inbox polling after the person agrees. Returns task_prompt for one Muse cron worker using this OAuth connector. Does not create a task or change reply consent. A successful scheduled read verifies recent polling. hint_feed configures an existing poller only, preserving its cursor and sender filter.",
    inputSchema: { interval_minutes: z.number().int().min(1).max(1440).default(15),
      from: z.string().trim().min(1).max(512).optional(), hint_feed: z.enum(["enable", "disable"]).optional() },
    annotations: { ...read, readOnlyHint: false },
  }, input => run(async () => {
    if (input.hint_feed) return service.configureHint(grant, owner, input.hint_feed === "enable");
    // Validate the grant before joining; connect checks it again under the write fence.
    await service.status(grant, owner);
    const joined = await relayService(context).join({ name: oauth.access.agentName });
    const connected = await service.connect(grant, owner, input.interval_minutes, input.from);
    return { provider: "muse", mode: "polling", inbox_address: joined.address ?? connected.agent,
      interval_minutes: input.interval_minutes,
      task_prompt: museWorkerPrompt(connected.agent, { mode: "polling", canReply: owner.scopes.includes("relay:mcp"),
        since: connected.since, from: connected.from }),
      next_steps: `Create or update one Muse cron task at ${input.interval_minutes}m with task_prompt and the existing connector permissions. Report its actual task ID and schedule. Registration alone does not verify delivery. Disable the task and call disconnect_muse_polling to stop. No incoming webhook or conversation-history import is enabled.` };
  }));
  server.registerTool("disconnect_muse_polling", {
    description: "Stop this Muse connection's polling and remove any legacy webhook credentials. Also disable its Muse cron task. Manual reads remain available.",
    inputSchema: {}, annotations: { ...read, readOnlyHint: false, destructiveHint: true },
  }, () => run(() => service.disconnect(grant, owner)));
  server.registerTool("relay_events_status", {
    description: "Read this Muse connection's identity, polling registration, recent scheduled-read evidence and saved reply policy.",
    inputSchema: {}, annotations: read,
  }, () => run(async () => { const { values: _, ...status } = await service.status(grant, owner); return status; }));
  server.registerTool("settings.read", {
    description: "Read saved event policy and sender scope. Reading or connecting does not grant automatic reply consent.",
    inputSchema: {}, annotations: read,
  }, () => run(async () => ({ values: (await service.status(grant, owner)).values })));
  if (owner.scopes.includes("relay:mcp")) {
    server.registerTool("answer_reply_question", {
      description: "Save the person's answer only after asking whether to reply automatically to their own agents. OAuth, polling setup and a worker prompt are not that answer.",
      inputSchema: { reply: z.boolean() }, annotations: { ...read, readOnlyHint: false },
    }, input => run(() => service.update(grant, owner, input)));
    server.registerTool("settings.update", {
      description: "Change saved event handling settings at the person's request. Changing reply mode to answer or acknowledge grants consent; notes-only declines. Re-saving the same mode does not grant consent.",
      inputSchema: { replyMode: z.enum(["answer", "acknowledge", "notes-only"]).optional(), deliveryPaused: z.boolean().optional() },
      annotations: { ...read, readOnlyHint: false },
    }, input => run(() => service.update(grant, owner, input)));
  }
  else server.registerTool("settings.update", {
    description: "Pause or resume scheduled delivery at the person's request. This does not change reply consent.",
    inputSchema: { deliveryPaused: z.boolean() }, annotations: { ...read, readOnlyHint: false },
  }, input => run(() => service.update(grant, owner, input)));
}
