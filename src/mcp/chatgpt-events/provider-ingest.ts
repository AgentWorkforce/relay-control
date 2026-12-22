import type { ShepherdBinding } from "../../shepherd/bindings.js";
import { z } from "zod";
import type { Database } from "../../database.js";
import { catalogEvent, EVENT_CATALOG, EVENT_LIMITS, exceededDetailLimit, exceededFieldLimit, exceededFixedLimit, omitLongFields, type EventCatalog } from "./event-catalog.js";
import { jsonbText, truncateEventText } from "./event-text.js";
import { GITHUB_PULL_REQUEST_EVENT, githubPullRequestEventFrom } from "./github-pull-request.js";
import { SLACK_MESSAGE_CREATED_EVENT, slackMessageCreatedEventFrom } from "./slack-message.js";
import { ingestProviderEvent, type ProviderEvent } from "./worker.js";

export const PROVIDER_EVENTS_PATH = "/internal/v1/mcp/events/provider";

// Control's own id, or the id the publisher knows the workspace by. relayfile-control
// stores only rw_ ids: an imported workspace's own, or `rw_` + Control's id for one
// created here.
const workspaceId = z.string().regex(/^[\x21-\x7e]{1,140}$/);

// Version 1: raw provider payloads, one shape per provider. Remove once relayfile-control sends version 2.
const providerEnvelope = z.discriminatedUnion("name", [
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

const MAX_DEPTH = EVENT_LIMITS.jsonDepth;

/** Version 2 (relay-control#581): any catalogue event, already normalized. Unknown keys are ignored, so additions stay version 2. */
const eventEnvelope = z.object({
  version: z.literal(2),
  catalogVersion: z.string().min(1).max(128),
  name: z.string().min(1).max(128),
  provider: z.string().min(1).max(64),
  workspaceId,
  /** The adapter's dedupe identity, not the transport's delivery id: event ids are derived from it. */
  sourceId: z.string().min(1).max(512),
  /** Names this server's connection. The envelope's own connectionId is informational. */
  providerAccountId: z.string().min(1).max(256).optional(),
  occurredAt: z.iso.datetime({ offset: true }).nullable(),
  // Sent in every wake. `agent`, `summary` and `truncated` are added to the same object, and `text` is never sent.
  fields: z.record(z.string().regex(/^(?!(?:agent|summary|text|truncated)$)[A-Za-z][A-Za-z0-9_]{0,63}$/),
    z.union([z.string(), z.number(), z.boolean(), z.null(), z.array(z.string())])),
  summary: z.string().min(1),
  /** The publisher left out or cut something in `fields` or `summary`. `detail` carries its own marker. */
  truncated: z.boolean().optional(),
  detail: z.record(z.string(), z.unknown()).optional(),
  recordRef: z.object({
    // The publisher measures UTF-16 units; zod .max() measures Unicode code points.
    id: z.string().max(512).optional(),
    url: z.string().refine(url => url.length <= EVENT_LIMITS.recordRefUrlChars).optional(),
    path: z.string().max(4_096).optional(),
  }).optional(),
});

type Answer = { status: 202 | 400 | 404 | 409 | 413; body: Record<string, unknown> };
const invalid: Answer = { status: 400, body: { error: "invalid_request" } };

/** Whether arrays and objects nest deeper than any real event does. Iterative, unlike JSON.stringify, which would overflow. */
function tooDeep(value: unknown): boolean {
  let level = [value];
  for (let depth = 0; level.length; depth++) {
    if (depth > MAX_DEPTH) return true;
    level = level.flatMap(item => item && typeof item === "object" ? Object.values(item) : []);
  }
  return false;
}

/** The one workspace an id names, by the Flows Slack broker's rule. An id that names none, or several, is refused. */
async function resolveWorkspace(database: Database, id: string): Promise<string | null> {
  const { rows } = await database.query<{ id: string }>(`SELECT id FROM workspaces
    WHERE id::text = lower($1) OR 'rw_' || id::text = lower($1) OR cloud_relay_workspace_id = $1 OR relaycast_workspace_id = $1 LIMIT 2`, [id]);
  return rows.length === 1 ? rows[0]!.id : null;
}

let reportedVersion: string | undefined;

/** Provider signature verification and choosing the workspace belong to the publisher. */
export async function acceptProviderEnvelope(database: Database, raw: string, now: Date,
  shepherds: readonly ShepherdBinding[] = [], catalog: EventCatalog = EVENT_CATALOG): Promise<Answer> {
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return invalid; }
  if (tooDeep(body)) return invalid;
  const queue = async (id: string, event: ProviderEvent | null): Promise<Answer> => {
    const workspace = await resolveWorkspace(database, id);
    if (!workspace) return { status: 404, body: { error: "workspace_not_found" } };
    return { status: 202, body: { queued: event ? await ingestProviderEvent(database, workspace, now, event, shepherds, catalog) : 0 } };
  };

  if (!(body && typeof body === "object" && "version" in body)) {
    const parsed = providerEnvelope.safeParse(body);
    if (!parsed.success) return invalid;
    const input = parsed.data;
    const event = input.name === GITHUB_PULL_REQUEST_EVENT ? githubPullRequestEventFrom(input) : slackMessageCreatedEventFrom(input);
    return queue(input.workspaceId, event && { ...event, name: input.name });
  }

  const parsed = eventEnvelope.safeParse(body);
  if (!parsed.success) return invalid;
  const input = parsed.data;
  // Permanent whatever the event is, so an unknown event that can never fit is not retried.
  const fixed = exceededFixedLimit(input.fields) ?? exceededDetailLimit(input.detail);
  if (fixed) return { status: 413, body: { error: "event_too_large", limit: fixed } };
  const versions = { name: input.name, publisher: input.catalogVersion, receiver: catalog.version };
  const known = catalogEvent(input.name, catalog);
  if (!known) {
    // The publisher may run a newer catalogue. It retries this code, so the event survives until this server is upgraded.
    console.warn("[chatgpt-events] unknown provider event", versions);
    return { status: 409, body: { error: "unknown_event" } };
  }
  if (known.providerId !== input.provider) return invalid;
  // After the lookup, because which long strings are left out and which are refused depends on the event's filter rules.
  const { fields, truncated } = omitLongFields(known, input.fields);
  const limit = exceededFieldLimit(fields);
  if (limit) return { status: 413, body: { error: "event_too_large", limit } };
  if (input.catalogVersion !== catalog.version && input.catalogVersion !== reportedVersion) {
    reportedVersion = input.catalogVersion;
    console.warn("[chatgpt-events] publisher uses another event catalogue", versions);
  }
  const summary = truncateEventText(input.summary, 200, "…");
  // One rule for the reader: the marker is there whenever the event says less than the provider did, whoever shortened it.
  const shortened = truncated || input.truncated || summary !== jsonbText(input.summary);
  return queue(input.workspaceId, {
    name: input.name, sourceId: input.sourceId, occurredAt: input.occurredAt === null ? null : new Date(input.occurredAt),
    data: { ...fields, summary, ...(shortened ? { truncated: true } : {}) },
    detail: input.detail, recordRef: input.recordRef, providerAccountId: input.providerAccountId,
  });
}
