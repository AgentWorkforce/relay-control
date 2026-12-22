import type { ShepherdBinding } from "../../shepherd/bindings.js";
import { z } from "zod";
import type { Database } from "../../database.js";
import { GITHUB_PULL_REQUEST_EVENT, githubPullRequestEventFrom } from "./github-pull-request.js";
import { SLACK_MESSAGE_CREATED_EVENT, slackMessageCreatedEventFrom } from "./slack-message.js";
import { ingestProviderEvent } from "./worker.js";

export const PROVIDER_EVENTS_PATH = "/internal/v1/mcp/events/provider";

// Control's own id, or the id the publisher knows the workspace by. relayfile-control
// stores only rw_ ids: an imported workspace's own, or `rw_` + Control's id for one
// created here.
const workspaceId = z.string().min(1).max(140);

const envelope = z.discriminatedUnion("name", [
  z.strictObject({
    workspaceId, name: z.literal(GITHUB_PULL_REQUEST_EVENT),
    eventType: z.string().min(1).max(64), payload: z.record(z.string(), z.unknown()),
    deliveryId: z.string().min(1).max(256).optional(),
  }),
  z.strictObject({
    workspaceId, name: z.literal(SLACK_MESSAGE_CREATED_EVENT),
    connectionId: z.string().min(1).max(256),
    record: z.looseObject({ channel: z.string().trim().min(1), ts: z.string().trim().min(1) }),
    deliveryId: z.string().min(1).max(256).optional(),
  }),
]);

/** The one workspace an id names, by the Flows Slack broker's rule. An id that names none, or several, is refused. */
async function resolveWorkspace(database: Database, id: string): Promise<string | null> {
  const { rows } = await database.query<{ id: string }>(`SELECT id FROM workspaces
    WHERE id::text = $1 OR 'rw_' || id::text = $1 OR cloud_relay_workspace_id = $1 OR relaycast_workspace_id = $1 LIMIT 2`, [id]);
  return rows.length === 1 ? rows[0]!.id : null;
}

/** Provider signature verification and choosing the workspace belong to the publisher. */
export async function acceptProviderEnvelope(database: Database, raw: string, now: Date, shepherds?: readonly ShepherdBinding[]):
  Promise<{ queued: number } | "invalid_request" | "workspace_not_found"> {
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return "invalid_request"; }
  const parsed = envelope.safeParse(body);
  if (!parsed.success) return "invalid_request";
  const input = parsed.data;
  const workspace = await resolveWorkspace(database, input.workspaceId);
  if (!workspace) return "workspace_not_found";
  if (input.name === GITHUB_PULL_REQUEST_EVENT) {
    const event = githubPullRequestEventFrom(input);
    return { queued: event ? await ingestProviderEvent(database, workspace, now, { name: input.name, event }, shepherds) : 0 };
  }
  const event = slackMessageCreatedEventFrom(input);
  return { queued: event ? await ingestProviderEvent(database, workspace, now, { name: input.name, event }, shepherds) : 0 };
}
