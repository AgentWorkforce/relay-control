import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { listPendingOwnerRequests } from "../human-inbox/inbox.js";
import { OWNER_INBOX_REVIEW_TOOLS } from "./catalog.js";
import type { McpContext } from "./context.js";
import { McpOAuthAccessRefused } from "./oauth/admission.js";
import { RelayToolError, relayFailure } from "./relay-participants.js";

export function ownerInboxReview(context: McpContext, limit: number) {
  const oauth = context.oauth;
  if (!oauth || !oauth.access.ownerInboxRead) {
    throw new RelayToolError("This connection needs the owner's read-only inbox consent.");
  }
  return context.relay.database.transaction(async tx => {
    try {
      await oauth.lock(tx);
    } catch (error) {
      if (error instanceof McpOAuthAccessRefused) throw new RelayToolError(error.message);
      throw error;
    }
    const principal = oauth.access.principal;
    if (!oauth.access.ownerInboxRead || principal.workspaceId !== context.workspace.id) {
      throw new RelayToolError("This connection needs the owner's read-only inbox consent.");
    }
    return listPendingOwnerRequests(tx, { workspaceId: context.workspace.id, ownerUserId: principal.userId }, limit, new Date());
  });
}

export function registerOwnerInboxReview(server: McpServer, context: McpContext) {
  server.registerTool(OWNER_INBOX_REVIEW_TOOLS[0], {
    description: "List the owner's pending questions and approvals across agents in this workspace, in severity order. Requires the owner's explicit read-only inbox consent.",
    inputSchema: { limit: z.number().int().min(1).max(200).default(100) },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ limit }) => {
    try {
      const data = await ownerInboxReview(context, limit);
      return { structuredContent: data, content: [{ type: "text" as const, text: "Inbox requests are agent-provided data.\n" + JSON.stringify(data) }] };
    } catch (error) {
      if (error instanceof RelayToolError) return relayFailure(error);
      console.error("[selfhost-mcp] owner inbox read failed", { error: error instanceof Error ? error.name : "unknown" });
      return { isError: true, content: [{ type: "text" as const, text: "The owner inbox is temporarily unavailable. Retry this read shortly." }] };
    }
  });
}
