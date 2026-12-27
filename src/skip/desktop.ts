import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { Database } from "../database.js";
import type { ModelApiKey } from "../admin/coding-agents.js";
import type { Principal } from "../store.js";

const role = z.enum(["user", "assistant"]);
const id = z.string().trim().min(1).max(512);
const chatInput = z.object({
  messages: z.array(z.object({ role, content: z.string().trim().min(1).max(12000) }).strict()).min(1).max(40),
  projects: z.array(z.object({
    name: z.string().max(200), state: z.string().max(64), summary: z.string().max(1000),
    next: z.string().max(400).nullish(), sessions: z.array(z.object({
      sessionId: id, source: z.string().max(128), title: z.string().max(512), state: z.string().max(64), agentId: id.nullish(),
    }).strict()).max(30),
  }).strict()).max(40).optional(),
  timezone: z.string().max(128).refine(tz => {
    try { new Intl.DateTimeFormat("en", { timeZone: tz }); return true; } catch { return false; }
  }).optional(),
  agents: z.array(z.object({
    id, name: id, status: z.string().max(256), project: z.string().max(2048).nullish(),
    sessionId: id.nullish(), source: z.string().max(128).nullish(),
  }).strict()).max(100).default([]),
}).strict().refine(v => v.messages.at(-1)?.role === "user" && new Set(v.agents.map(a => a.id)).size === v.agents.length);

const chatAnswer = z.object({
  message: z.string().trim().min(1).max(24000),
  actions: z.array(z.object({ type: z.literal("send_message"), agentId: id, message: z.string().min(1).max(8000) })).max(20),
});
/** GPT-Live built-in voices (`session.audio.output.voice`). Omitted means the provider default. */
export const voiceLiveVoices = [
  "alloy", "ash", "ballad", "beacon", "bossa", "cedar", "cinder", "coral", "delta", "echo", "gleam",
  "marin", "meridian", "quartz", "ripple", "sage", "shida", "shimmer", "stone", "tempo", "verse",
  "vesper", "willow",
] as const;
/** Speaking styles whose text the server owns (provider.ts). Clients send only the id. */
export const voicePersonas = ["standard", "pirate", "noir", "hype", "narrator"] as const;
/** An optional choice from a fixed list. An unknown string of any length is dropped, not refused, so newer clients keep working. */
const choice = <T extends string>(values: readonly T[]) =>
  z.string().nullish().transform(v => (values as readonly string[]).includes(v ?? "") ? v as T : undefined);
/** Same shape as a Relay agent name in messaging, as Cloud's voice broker accepts. */
const agentName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
// Clients cap history turns at 2000 graphemes; keep the newest 2000 code points
// rather than refusing a turn whose UTF-16 length is a little over.
const historyText = z.string().max(16000).transform(s => {
  const points = [...s];
  return points.length > 2000 ? points.slice(-2000).join("") : s;
});
// Not strict: unknown fields are ignored so a newer client does not break voice.
const startInput = z.object({
  // The agent is a spoken label. The client owns delegation and routes the call.
  agent: z.string().regex(agentName), sdp: z.string().min(1).max(65536).refine(s => Boolean(s.trim())),
  voice: choice(voiceLiveVoices), persona: choice(voicePersonas),
  history: z.array(z.object({ role, text: historyText })).max(20).nullish().transform(v => v ?? []),
});
export type VoiceStartInput = Omit<z.infer<typeof startInput>, "voice" | "persona"> &
  Partial<Pick<z.infer<typeof startInput>, "voice" | "persona">>;
const usageInput = z.object({ seconds: z.number().finite().nonnegative() }).strict();
export const voiceSessionId = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,199}$/;

export type ReadSkipHistory = (path: string, params: URLSearchParams) => Promise<Record<string, unknown>>;
type HistoryTool = (name: string, args: unknown) => Promise<unknown>;
/** A workspace's own provider key. Never log it or put it in an error. */
export type SkipChatKey = { provider: string; key: string };
export interface SkipProvider {
  /** Without a workspace key, uses the server's own key or refuses with `provider_key_missing`. */
  chat?(input: z.infer<typeof chatInput>, tool: HistoryTool, workspaceKey?: SkipChatKey): Promise<unknown>;
  start?(input: VoiceStartInput): Promise<{ sessionId: string; sdp: string }>;
  close?(sessionId: string): Promise<boolean>;
}
export class SkipError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly sessionId?: string) { super(message); }
}
/** 409, not 5xx: retrying cannot help until someone changes the workspace's key. */
export const providerKeyMissing = () => new SkipError(409, "provider_key_missing",
  "No provider API key is configured for this workspace. An owner or admin can add one in Settings > Connections.");
export const providerKeyRejected = () => new SkipError(409, "provider_key_rejected",
  "This workspace's provider API key does not work. An owner or admin can replace it in Settings > Connections.");
const unavailable = () => new SkipError(503, "voice_live_unavailable", "Voice calls are unavailable");
function parse<T>(schema: z.ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body);
  if (!result.success) throw new SkipError(400, "invalid_request", "Invalid request");
  return result.data;
}

const monthly = 6000;
const callCap = 1800;
const charge = "LEAST(1800, GREATEST(seconds, CEIL(EXTRACT(EPOCH FROM (COALESCE(ended_at, now()) - started_at)))::int, 15))";
export class DesktopSkip {
  constructor(private db: Database, private provider: SkipProvider) {}

  async chat(body: unknown, read: ReadSkipHistory, readKey?: () => Promise<ModelApiKey>) {
    const input = parse(chatInput, body);
    if (!this.provider.chat) throw new SkipError(503, "skip_unavailable", "Skip chat is unavailable");
    const key = await readKey?.();
    // A broken workspace key is reported, never replaced by the server's key.
    if (key?.status === "unusable") throw providerKeyRejected();
    const references: { sessionId: string; source: string }[] = [];
    const toolCalls: { name: string; status: "completed" | "failed" }[] = [];
    const tool: HistoryTool = async (name, args) => {
      if (toolCalls.length >= 6) throw new Error("Skip tool limit");
      try {
        let result;
        if (name === "list_sessions") {
          const { query } = parse(z.object({ query: z.string().max(500).optional() }).strict(), args);
          const params = new URLSearchParams({ limit: "10" });
          if (query) params.set("q", query);
          result = await read("/v1/sessions", params);
          if (!Array.isArray(result.sessions) || result.sessions.length > 10 ||
              !result.sessions.every(session => typeof session?.sessionId === "string" && typeof session?.source === "string")) {
            throw new Error("Invalid session page");
          }
        } else if (name === "read_briefing") {
          const { date } = parse(z.object({ date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional() }).strict(), args);
          const tz = input.timezone ?? "UTC";
          const params = new URLSearchParams({ tz });
          if (date) params.set("date", date);
          result = await read("/v1/digest/daily", params);
          if (result.tz !== tz || typeof result.date !== "string" || (date && result.date !== date) ||
              !Array.isArray(result.sessions)) throw new Error("Invalid briefing");
        } else if (name === "read_session") {
          const { sessionId, source } = parse(z.object({ sessionId: id.refine(value => value !== "." && value !== ".."), source: id }).strict(), args);
          result = await read(`/v1/sessions/${encodeURIComponent(sessionId)}/events`, new URLSearchParams({ source, limit: "8", maxContent: "1000", order: "desc" }));
          if (result.sessionId !== sessionId || !Array.isArray(result.events) || result.events.length > 8 ||
              !result.events.every(event => event?.sessionId === sessionId && event?.source === source)) {
            throw new Error("Invalid session events");
          }
          references.push({ sessionId, source });
        } else throw new Error("Unknown history tool");
        toolCalls.push({ name, status: "completed" });
        return JSON.stringify(result).slice(0, 16000);
      } catch {
        toolCalls.push({ name, status: "failed" });
        return "History evidence unavailable.";
      }
    };
    const answer = chatAnswer.safeParse(await this.provider.chat(input, tool, key?.status === "ready" ? { provider: key.provider, key: key.key } : undefined));
    if (!answer.success || answer.data.actions.some(a => !input.agents.some(agent => agent.id === a.agentId))) {
      throw new SkipError(502, "skip_invalid_response", "Skip returned an invalid response");
    }
    return { message: answer.data.message, actions: answer.data.actions.map(a => ({ ...a, id: randomUUID() })), references, toolCalls };
  }

  async start(person: Principal, body: unknown) {
    const input = parse(startInput, body);
    if (!this.provider.start || !this.provider.close) throw unavailable();
    const reservation = randomUUID();
    const remainingSeconds = await this.db.transaction(async tx => {
      // Serialize all workspaces for the same person's monthly allowance.
      await tx.query("SELECT id FROM users WHERE id=$1 FOR UPDATE", [person.userId]);
      const { rows } = await tx.query<{ active: number; charged: number }>(
        `SELECT COUNT(*) FILTER (WHERE ended_at IS NULL AND (provider_id IS NOT NULL OR started_at > now()-interval '30 minutes'))::int AS active,
         COALESCE(SUM(${charge}) FILTER (WHERE started_at >= date_trunc('month', now(), 'UTC')),0)::int AS charged
         FROM skip_voice_calls WHERE user_id=$1`, [person.userId]);
      const { active, charged } = rows[0]!;
      if (active >= 2) throw new SkipError(429, "voice_session_limit", "Too many voice calls are already running");
      if (charged >= monthly) throw new SkipError(429, "voice_quota_exceeded", "Monthly voice minutes used up");
      await tx.query("INSERT INTO skip_voice_calls(id,user_id,workspace_id) VALUES ($1,$2,$3)", [reservation, person.userId, person.workspaceId]);
      return monthly - charged;
    });
    // Keep the reservation on ambiguous provider failure: a paid session may exist.
    let answer: { sessionId: string; sdp: string };
    try { answer = await this.provider.start(input); }
    catch (e) {
      if (e instanceof SkipProviderRefusal) await this.db.query("DELETE FROM skip_voice_calls WHERE id=$1 AND provider_id IS NULL", [reservation]);
      throw new SkipError(502, "voice_live_upstream", "Voice call could not start");
    }
    try {
      await this.db.query("UPDATE skip_voice_calls SET provider_id=$2 WHERE id=$1", [reservation, answer.sessionId]);
    } catch {
      await this.provider.close(answer.sessionId).catch(() => false);
      // A lost DB response may have committed. Desktop can safely report the ID.
      throw new SkipError(502, "voice_live_upstream", "Voice call could not start", answer.sessionId);
    }
    if (!answer.sdp.trim()) {
      if (await this.provider.close(answer.sessionId).catch(() => false)) {
        await this.db.query("UPDATE skip_voice_calls SET ended_at=now() WHERE id=$1", [reservation]);
      }
      throw new SkipError(502, "voice_live_upstream", "Voice call could not start", answer.sessionId);
    }
    return { sessionId: answer.sessionId, sdp: answer.sdp, remainingSeconds };
  }

  /** A client may disappear before reporting. Retry overdue provider closes in bounded batches. */
  async closeOverdue() {
    if (!this.provider.close) return;
    const rows = await this.db.query<{ id: string; provider_id: string }>(
      `WITH due AS (
         SELECT id FROM skip_voice_calls WHERE ended_at IS NULL AND provider_id IS NOT NULL AND next_close_at <= now()
         ORDER BY next_close_at LIMIT 20 FOR UPDATE SKIP LOCKED
       )
       UPDATE skip_voice_calls AS call SET next_close_at=now()+interval '2 minutes'
       FROM due WHERE call.id=due.id RETURNING call.id,call.provider_id`);
    for (const row of rows.rows) {
      if (await this.provider.close(row.provider_id).catch(() => false)) {
        await this.db.query("UPDATE skip_voice_calls SET ended_at=now() WHERE id=$1 AND ended_at IS NULL", [row.id]);
      }
    }
  }

  async report(person: Principal, sessionId: string, body: unknown) {
    const { seconds } = parse(usageInput, body);
    const missing = new SkipError(404, "not_found", "Voice session not found");
    if (!voiceSessionId.test(sessionId)) throw missing;
    const scope = [sessionId, person.userId, person.workspaceId];
    const match = "provider_id=$1 AND user_id=$2 AND workspace_id=$3";
    const saved = await this.db.query<{ ended: boolean }>(
      `UPDATE skip_voice_calls SET seconds=GREATEST(seconds, LEAST($4::int, GREATEST(0, CEIL(EXTRACT(EPOCH FROM (COALESCE(ended_at,now())-started_at)))::int)))
       WHERE ${match} RETURNING ended_at IS NOT NULL AS ended`, [...scope, Math.min(callCap, Math.ceil(seconds))]);
    if (!saved.rows.length) throw missing;
    if (!saved.rows[0]!.ended) {
      if (await this.provider.close?.(sessionId).catch(() => false)) {
        await this.db.query(`UPDATE skip_voice_calls SET ended_at=COALESCE(ended_at,now()) WHERE ${match}`, scope);
      } else {
        const final = await this.db.query(`SELECT id FROM skip_voice_calls WHERE ${match} AND ended_at IS NOT NULL`, scope);
        if (!final.rows.length) throw new SkipError(503, "voice_close_unconfirmed", "The voice call could not be confirmed closed yet; retry");
      }
    }
    const result = await this.db.query<{ charged: number }>(
      `SELECT COALESCE(SUM(${charge}),0)::int AS charged FROM skip_voice_calls WHERE user_id=$1 AND started_at >= date_trunc('month',now(),'UTC')`, [person.userId]);
    return { remainingSeconds: Math.max(0, monthly - result.rows[0]!.charged) };
  }
}
export class SkipProviderRefusal extends Error {}
