import type { ShepherdBinding } from "../../shepherd/bindings.js";
import { z } from "zod";
import type { Database } from "../../database.js";
import { GITHUB_PULL_REQUEST_EVENT, githubPullRequestEventFrom } from "./github-pull-request.js";
import { SLACK_MESSAGE_CREATED_EVENT, slackMessageCreatedEventFrom } from "./slack-message.js";
import { ingestProviderEvent } from "./worker.js";

export const PROVIDER_EVENTS_PATH = "/internal/v1/mcp/events/provider";

const envelope = z.discriminatedUnion("name", [
  z.strictObject({
    workspaceId: z.string().uuid(), name: z.literal(GITHUB_PULL_REQUEST_EVENT),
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
export async function acceptProviderEnvelope(database: Database, raw: string, now: Date, shepherds?: readonly ShepherdBinding[]) {
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return null; }
  const parsed = envelope.safeParse(body);
  if (!parsed.success) return null;
  const input = parsed.data;
  if (input.name === GITHUB_PULL_REQUEST_EVENT) {
    const event = githubPullRequestEventFrom(input);
    return { queued: event ? await ingestProviderEvent(database, input.workspaceId, now, { name: input.name, event }, shepherds) : 0 };
  }
  const event = slackMessageCreatedEventFrom(input);
  return { queued: event ? await ingestProviderEvent(database, input.workspaceId, now, { name: input.name, event }, shepherds) : 0 };
}
