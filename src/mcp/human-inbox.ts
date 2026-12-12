import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { listPendingOwnerRequests } from "../human-inbox/inbox.js";
import { questionIdSchema } from "../human-inbox/questions.js";
import { APPROVAL_REQUEST_ID } from "../delegation/approval-requests.js";
import { ownerInbox, ownerConfirmationRequired } from "../human-inbox/requests.js";
import { InboxError, type InboxActor } from "../human-inbox/engine.js";
import type { SqlExecutor } from "../database.js";
import { OWNER_INBOX_REVIEW_TOOLS } from "./catalog.js";
import type { McpContext } from "./context.js";
import { McpOAuthAccessRefused } from "./oauth/admission.js";
import { RelayToolError, relayFailure } from "./relay-participants.js";

export function inboxReviewer(context: McpContext): InboxActor {
  const oauth = context.oauth;
  if (!oauth || !oauth.access.ownerInboxRead) {
    throw new RelayToolError("This connection needs the owner's read-only inbox consent.");
  }
  return { kind: "reviewer", authMethod: "oauth", client: oauth.access.clientId, grantId: oauth.access.grantId,
    authorize: async tx => {
      await oauth.lock(tx as SqlExecutor);
      if (!oauth.access.ownerInboxRead || oauth.access.principal.workspaceId !== context.workspace.id) {
        throw new RelayToolError("This connection needs the owner's read-only inbox consent.");
      }
      return true;
    } };
}

export function ownerInboxReview(context: McpContext, limit: number) {
  const actor = inboxReviewer(context);
  return ownerInbox(context.relay.database, context.origin, context.now).list(
    { workspaceId: context.workspace.id, ownerUserId: context.oauth!.access.principal.userId }, actor, limit);
}

/** Legacy implementation is retained only for callers predating the versioned item shape. */
export function legacyOwnerInboxReview(context: McpContext, limit: number) {
  const oauth = context.oauth;
  if (!oauth || !oauth.access.ownerInboxRead) throw new RelayToolError("This connection needs the owner's read-only inbox consent.");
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
  const respond = async (id: string, prepare: boolean) => {
    try {
      const actor = inboxReviewer(context);
      const owner = { workspaceId: context.workspace.id, ownerUserId: context.oauth!.access.principal.userId };
      const service = ownerInbox(context.relay.database, context.origin, context.now);
      const data = prepare ? await ownerConfirmationRequired(service, owner, id, actor) : await service.get(owner, id, actor);
      return { structuredContent: data, content: [{ type: "text" as const, text: JSON.stringify(data) }] };
    } catch (error) {
      return { isError: true, content: [{ type: "text" as const, text: error instanceof InboxError ? error.code
        : error instanceof RelayToolError ? error.message : "Owner inbox is temporarily unavailable" }] };
    }
  };
  server.registerTool("get_owner_request", {
    description: "Read one owner-scoped inbox request with read-only consent. Reviewer projections never include answers or confirmation capabilities.",
    inputSchema: { request_id: z.string().regex(/^(apq|huq)_[A-Za-z0-9]{8,64}$/u) },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, ({ request_id }) => respond(request_id, false));
  for (const name of ["approve_owner_request", "deny_owner_request", "answer_owner_question"]) server.registerTool(name, {
    description: "Open the exact request's verified-human confirmation flow. This agent/reviewer call cannot decide or obtain a confirmation capability; the owner's own verified client confirms through the human API.",
    inputSchema: { request_id: name === "answer_owner_question" ? questionIdSchema : z.string().regex(APPROVAL_REQUEST_ID) },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, ({ request_id }) => respond(request_id, true));
}
