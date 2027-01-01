import { createHmac } from "node:crypto";
import type { ConnectorKind } from "../oauth/connector-kind.js";
import { chatGptCallbackHost } from "./callback-policy.js";
import { hashSecret } from "../../crypto.js";
import { additionalGitHubEvent } from "./github-events.js";
import { GITHUB_PULL_REQUEST_EVENT, parseGitHubPullRequestArguments } from "./github-pull-request.js";
import { SLACK_MESSAGE_CREATED_EVENT, parseSlackMessageCreatedArguments } from "./slack-message.js";

export const CHATGPT_EVENTS_PATH = "/api/v1/mcp/relay-events";
export const RELAY_MESSAGE_EVENT = "relay.message";
export const RELAY_CHANNEL_MESSAGE_EVENT = "relay.channel_message";
// Cloud's durable webhook retry schedule, following each failed attempt.
export const RETRY_BACKOFF_SECONDS = [5, 30, 120, 600, 1800, 3600, 7200, 14_400, 28_800, 43_200, 86_400] as const;
export const MAX_DELIVERY_ATTEMPTS = RETRY_BACKOFF_SECONDS.length + 1;
export const MAX_EVENT_BODY_BYTES = 256 * 1024;
export const SHEPHERD_MAX_DELIVERY_ATTEMPTS = 8;
// Main's original eight sends take 508 seconds before their final failure.
export const SHEPHERD_DELIVERY_ALERT_MS = 508_000;
export function isShepherdWake(event: { name: string; data: Record<string, unknown> }): boolean {
  return event.name === RELAY_MESSAGE_EVENT && event.data.shepherdWake === true;
}
export function deliveryAttemptLimit(event: { name: string; data: Record<string, unknown> }): number {
  return isShepherdWake(event) ? SHEPHERD_MAX_DELIVERY_ATTEMPTS : MAX_DELIVERY_ATTEMPTS;
}
export function deliveryRetryDelay(attempts: number, event?: { name: string; data: Record<string, unknown> }): number {
  if (event && isShepherdWake(event)) return 2_000 * 2 ** attempts;
  return (RETRY_BACKOFF_SECONDS[Math.max(0, Math.min(attempts - 1, RETRY_BACKOFF_SECONDS.length - 1))] ?? 86_400) * 1000;
}
export const CHECK_TTL_MS = 10 * 60_000;
export const DAY_MS = 24 * 60 * 60_000;
export const LISTEN_KEY_PATTERN = /^rck1_[0-9a-f]{32}$/;
export const MODERN_PROTOCOL = "2026-07-28";

// Keep the extension's error namespace distinct from MCP transport errors.
export const MCP_EVENTS_ERRORS = {
  invalidParams: -32602, notFound: -32011, forbidden: -32012,
  resourceExhausted: -32013, unsupported: -32014, callbackEndpoint: -32015,
} as const;

export class ChatEventsError extends Error {
  constructor(message: string, readonly code: number = MCP_EVENTS_ERRORS.invalidParams,
    readonly data?: Record<string, unknown>) { super(message); }
}

export type SubscribeStage = "identity" | "arguments" | "delivery" | "quota" | "inbox" | "callback_verification" | "create";
const internalSubscribeStage = new WeakMap<object, SubscribeStage>();
export function subscribeStageOf(error: unknown): SubscribeStage | undefined {
  return error instanceof ChatEventsError ? error.data?.stage as SubscribeStage | undefined
    : error && typeof error === "object" ? internalSubscribeStage.get(error) : undefined;
}
export function throwAtSubscribeStage(error: unknown, stage: SubscribeStage): never {
  if (error instanceof ChatEventsError) {
    if (error.data?.stage !== undefined) throw error;
    throw new ChatEventsError(error.message, error.code, { ...error.data, stage, retryable: error.data?.retryable ?? false });
  }
  if (error && typeof error === "object" && !internalSubscribeStage.has(error)) internalSubscribeStage.set(error, stage);
  throw error;
}

export function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

/** Host context selects only grant-owned chat rows; never a Desktop sender. */
export function chatSessionHash(params: Record<string, unknown>, headers: Headers, kind: ConnectorKind = "chatgpt"): string | null {
  const meta = record(params._meta);
  if (kind === "claude-chat") {
    const session = meta["com.anthropic/session"];
    return typeof session === "string" && session.length > 0 && session.length <= 512
      ? hashSecret(`mcp-chat-identity:v1:anthropic:${session}`) : null;
  }
  if (kind !== "chatgpt") return null;
  const fromMeta = meta["openai/session"];
  const session = typeof fromMeta === "string" && fromMeta ? fromMeta : headers.get("x-openai-session");
  return typeof session === "string" && session.length > 0 && session.length <= 512
    ? hashSecret(`mcp-chat-identity:v1:${session}`) : null;
}

export function modernProtocol(method: string, params: Record<string, unknown>, headers: Headers): boolean {
  return method === "server/discover" || headers.get("mcp-protocol-version") === MODERN_PROTOCOL
    || typeof record(params._meta)["io.modelcontextprotocol/protocolVersion"] === "string";
}

export const KEEP_SUBSCRIPTION = "Never unsubscribe, pause or change this subscription unless the person asks.";

export function automationPrompt(agentName?: string): string {
  const identity = agentName ? `Use the Relay identity ${agentName}. Call use_relay_identity with that name and omit make_default at the start of each run, before reading an event or calling a channel tool. ` : "";
  return `${identity}When an Agent Relay event arrives, call get_event with its eventId and follow its nextSteps; if it says the event is for another agent, do nothing. Never subscribe to events from this automation. ${KEEP_SUBSCRIPTION}`;
}

export function senderFilterKey(sender: string): string {
  return sender.trim().replace(/^@/, "").replace(/@[A-Za-z0-9][A-Za-z0-9-]*$/, "").toLowerCase();
}

export function hasOtherSenderFilter(from: string | null, ownAgentName: string): boolean {
  return from !== null && senderFilterKey(from) !== senderFilterKey(ownAgentName);
}

export function withoutSelfSenderFilter(from: string | null, ownAgentName: string): string | null {
  return hasOtherSenderFilter(from, ownAgentName) ? from : null;
}

export function parseEventCursor(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string" || !/^\d{1,15}$/.test(raw)) throw new ChatEventsError("cursor is not a cursor issued by this server.");
  return Number(raw);
}

export function parseSubscription(params: Record<string, unknown>, requireSecret: boolean) {
  let stage: SubscribeStage = "arguments";
  try {
  const name = params.name;
  if (typeof name !== "string") throw new ChatEventsError("name is required.");
  const github = additionalGitHubEvent(name);
  if (name !== RELAY_MESSAGE_EVENT && name !== GITHUB_PULL_REQUEST_EVENT && name !== SLACK_MESSAGE_CREATED_EVENT && !github) {
    throw new ChatEventsError("No event by that name. events/list returns the events this server offers.",
      MCP_EVENTS_ERRORS.notFound, { kind: "event", name });
  }
  const args = record(params.arguments);
  if (params.arguments != null && args !== params.arguments) throw new ChatEventsError("arguments must be an object.");
  // Chat routing is a host argument. It must never enter the provider
  // parser, stored filters, callback identity hash or replay matcher.
  const { chat, ...providerArgs } = args;
  let filters: Record<string, unknown> = {};
  if (name !== RELAY_MESSAGE_EVENT) {
    try {
      filters = name === GITHUB_PULL_REQUEST_EVENT ? parseGitHubPullRequestArguments(providerArgs)
        : name === SLACK_MESSAGE_CREATED_EVENT ? parseSlackMessageCreatedArguments(providerArgs, !requireSecret)
        : github!.parseFilters(providerArgs);
    } catch (error) {
      throw new ChatEventsError(error instanceof Error ? error.message : "Invalid subscription arguments.");
    }
  } else if (Object.keys(args).some(key => key !== "from" && key !== "chat")) {
    throw new ChatEventsError(`Unknown argument: ${Object.keys(args).find(key => key !== "from" && key !== "chat")}.`);
  }
  if (chat !== undefined && (typeof chat !== "string" || !LISTEN_KEY_PATTERN.test(chat))) {
    throw new ChatEventsError("arguments.chat must be the listen_key use_relay_identity returned in this chat.");
  }
  const from = args.from === undefined ? null : typeof args.from === "string" && args.from.length <= 512
    ? senderFilterKey(args.from) : "";
  if (from !== null && (!from || from.includes("@") || from.includes("\0") || from.includes("#released-"))) {
    throw new ChatEventsError("arguments.from must be an agent name.");
  }
  stage = "delivery";
  const delivery = record(params.delivery);
  if (delivery !== params.delivery) throw new ChatEventsError("delivery is required.");
  if (delivery.mode !== undefined && delivery.mode !== "webhook") throw new ChatEventsError(
    'events/subscribe supports only webhook delivery (delivery.mode "webhook"). A client that streams events uses events/stream.',
    MCP_EVENTS_ERRORS.unsupported, { mode: delivery.mode, supported: ["webhook"] });
  let url: URL;
  try {
    if (typeof delivery.url !== "string" || delivery.url.length > 2048) throw new Error();
    url = new URL(delivery.url);
  } catch {
    throw new ChatEventsError("delivery.url must be a ChatGPT HTTPS callback.");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port
    || !chatGptCallbackHost(url.hostname)) {
    throw new ChatEventsError("delivery.url must be a ChatGPT HTTPS callback.");
  }
  url.hash = "";
  const secret = typeof delivery.secret === "string" ? delivery.secret : "";
  if (requireSecret) {
    const encoded = secret.slice("whsec_".length);
    const bytes = Buffer.from(encoded, "base64");
    if (!secret.startsWith("whsec_") || !/^[A-Za-z0-9+/]{32,88}={0,2}$/.test(encoded)
      || bytes.length < 24 || bytes.length > 64) {
      throw new ChatEventsError("delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes.");
    }
  }
  stage = "arguments";
  const cursor = requireSecret ? parseEventCursor(params.cursor) : null;
  const requested = typeof params.ttlMs === "number" && Number.isFinite(params.ttlMs) ? params.ttlMs
    : params.ttlMs === null ? 30 * DAY_MS : 7 * DAY_MS;
  return { name, filters, url: url.href, secret, from, chat, cursor, ttlMs: Math.min(30 * DAY_MS, Math.max(DAY_MS / 24, requested)) };
  } catch (error) {
    if (requireSecret) throwAtSubscribeStage(error, stage);
    throw error;
  }
}

export function eventHeaders(secret: string, id: string, timestamp: number, body: string) {
  const signature = createHmac("sha256", Buffer.from(secret.slice(6), "base64"))
    .update(`${id}.${timestamp}.${body}`).digest("base64");
  return {
    "content-type": "application/json",
    "webhook-id": id,
    "webhook-timestamp": String(timestamp),
    "webhook-signature": `v1,${signature}`,
  };
}

// As for identity checks, use the event ID itself with no sender. Task
// references stay in the authenticated get_event detail, off the webhook.
export function shepherdWakeData(messageId: string, agent: string, count: number) {
  return { messageId, agent, from: null, shepherdWake: true, count,
    summary: "Repository reconciliation alert. Call get_event and follow its nextSteps. Do not reply." };
}
