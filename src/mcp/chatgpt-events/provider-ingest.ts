import { z } from "zod";
import type { Database } from "../../database.js";
import { GITHUB_PULL_REQUEST_EVENT } from "./github-pull-request.js";
import { SLACK_MESSAGE_CREATED_EVENT, slackMessageCreatedEventFrom } from "./slack-message.js";
import { ingestProviderEvent } from "./worker.js";

import { NOTION_PAGE_UPDATED_EVENT, notionPageUpdatedEventFrom } from "./notion-page.js";

import { githubEventType } from "./github-events.js";
import { GITHUB_ISSUE_EVENT } from "./github-issue.js";
import { GITHUB_BRANCH_EVENT } from "./github-branch.js";

export const PROVIDER_EVENTS_PATH = "/internal/v1/mcp/events/provider";

const envelope = z.discriminatedUnion("name", [
  z.strictObject({
    workspaceId: z.string().uuid(), name: z.literal(NOTION_PAGE_UPDATED_EVENT),
    connectionId: z.string().trim().min(1).max(256), eventType: z.string().min(1).max(64),
    record: z.record(z.string(), z.unknown()), timestamp: z.string().max(128).optional(),
    deliveryId: z.string().min(1).max(256).optional(),
  }),
  z.strictObject({
    workspaceId: z.string().uuid(), name: z.enum([GITHUB_PULL_REQUEST_EVENT, GITHUB_ISSUE_EVENT, GITHUB_BRANCH_EVENT]),
    eventType: z.string().min(1).max(64), payload: z.record(z.string(), z.unknown()),
    deliveryId: z.string().min(1).max(256).optional(),
  }),
  z.strictObject({
    workspaceId: z.string().uuid(), name: z.literal(SLACK_MESSAGE_CREATED_EVENT),
    connectionId: z.string().min(1).max(256),
    record: z.looseObject({ channel: z.string().trim().min(1), ts: z.string().trim().min(1) }),
    deliveryId: z.string().min(1).max(256).optional(),
  }),
]);

/** Provider signature verification and workspace routing belong to the publisher. */
export async function acceptProviderEnvelope(database: Database, raw: string, now: Date) {
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return null; }
  const parsed = envelope.safeParse(body);
  if (!parsed.success) return null;
  const input = parsed.data;
  if ("payload" in input) {
    const event = githubEventType(input.name)!.eventFrom(input);
    return { queued: event ? await ingestProviderEvent(database, input.workspaceId, now, { name: input.name, event }) : 0 };
  }
  if (input.name === NOTION_PAGE_UPDATED_EVENT) {
    const event = notionPageUpdatedEventFrom(input);
    return { queued: event ? await ingestProviderEvent(database, input.workspaceId, now, { name: input.name, event }) : 0 };
  }
  const event = slackMessageCreatedEventFrom(input);
  return { queued: event ? await ingestProviderEvent(database, input.workspaceId, now, { name: input.name, event }) : 0 };
}
