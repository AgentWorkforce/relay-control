import { z } from "zod";
import type { SqlExecutor } from "../database.js";

type Time = string | Date | null | undefined;
type Transport = "webhook" | "polling" | "relaycast" | "desktop" | "amp" | "factory" | "replicas" | "shim_wake";
export type CallbackTimes = { callback_started_at: Time; callback_accepted_at: Time };
export const includeTiming = z.boolean().optional().describe(
  "Include UTC timing for each delivery. Missing observations are null. Acceptance does not establish thread start or reading.");

export function timingRequested(url?: string) {
  const flags = new URL(url ?? "/", "http://relay.invalid").searchParams.getAll("includeTiming");
  return flags.length === 1 && flags[0] === "true";
}

function iso(value: Time) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : null;
}

export function timingFields(enabled: boolean | undefined, transport: Transport,
  startedAt?: Time, acceptedAt?: Time, fetchedAt?: Time) {
  return enabled === true ? { timing: { transport, startedAt: iso(startedAt), acceptedAt: iso(acceptedAt), fetchedAt: iso(fetchedAt) } } : {};
}

// Only pass authorized, visible rows. The original observation wins even if
// two readers fetch the same page concurrently. Repeated polls skip the write.
export type FetchRow = { id: string; first_fetched_at: Time };
export async function recordFirstPickup(tx: SqlExecutor, source: "chat" | "grok" | "connect",
  owner: string, rows: FetchRow[], now: Date) {
  const missing = rows.filter(row => !row.first_fetched_at);
  if (!missing.length) return;
  const [table, key, scope, type] = {
    chat: ["mcp_chat_events", "id", "grant_id", "text"],
    grok: ["grok_bot_events", "event_id", "grant_id", "text"],
    connect: ["relay_connect_deliveries", "id", "seat_id", "uuid"],
  }[source];
  const where = `${scope}=$1 AND ${key}=ANY($2::${type}[])`;
  const args = [owner, missing.map(row => row.id)];
  const updated = await tx.query<FetchRow>(`UPDATE ${table} SET first_fetched_at=$3
    WHERE ${where} AND first_fetched_at IS NULL RETURNING ${key} AS id,first_fetched_at`, [...args, now]);
  const observed = updated.rows.length === missing.length ? updated.rows :
    (await tx.query<FetchRow>(`SELECT ${key} AS id,first_fetched_at FROM ${table} WHERE ${where}`, args)).rows;
  const times = new Map(observed.map(row => [row.id, row.first_fetched_at]));
  for (const row of missing) row.first_fetched_at = times.get(row.id);
}
