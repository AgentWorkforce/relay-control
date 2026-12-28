import { z } from "zod";
import { hashSecret } from "../crypto.js";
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

export function hostedDeliveryKey(realm: string, agent: string, delivery: string) {
  return hashSecret(JSON.stringify([realm, agent, delivery]));
}

export async function recordHostedPickup(tx: SqlExecutor, participant: string, keys: string[], enabled: boolean): Promise<Map<string, ReturnType<typeof timingFields>>> {
  if (!keys.length) return new Map();
  await tx.query(`INSERT INTO hosted_delivery_timing(participant_id,delivery_key,first_fetched_at)
    SELECT $1,k,statement_timestamp() FROM unnest($2::text[]) k
    WHERE NOT EXISTS (SELECT 1 FROM hosted_delivery_timing
      WHERE participant_id=$1 AND delivery_key=k AND first_fetched_at IS NOT NULL)
    ORDER BY k
    ON CONFLICT (participant_id,delivery_key) DO UPDATE SET first_fetched_at=excluded.first_fetched_at
    WHERE hosted_delivery_timing.first_fetched_at IS NULL`, [participant, [...new Set(keys)]]);
  if (!enabled) return new Map();
  const result = await tx.query<CallbackTimes & { delivery_key: string; first_fetched_at: Time }>(
    `SELECT delivery_key,first_fetched_at,callback_started_at,callback_accepted_at FROM hosted_delivery_timing
     WHERE participant_id=$1 AND delivery_key=ANY($2::text[])`, [participant, keys]);
  return new Map(result.rows.map(row => [row.delivery_key, timingFields(true, row.callback_started_at ? "webhook" : "polling",
    row.callback_started_at, row.callback_accepted_at, row.first_fetched_at)]));
}

// Other timestamps expire with their delivery rows. These two ledgers have
// long-lived parents, so retire their observations in bounded batches.
export async function pruneDeliveryTiming(db: SqlExecutor) {
  await db.query(`DELETE FROM hosted_delivery_timing WHERE (participant_id,delivery_key) IN (
    SELECT participant_id,delivery_key FROM hosted_delivery_timing
    WHERE created_at < now() - interval '30 days' ORDER BY created_at LIMIT 1000 FOR UPDATE SKIP LOCKED)`);
  await db.query(`DELETE FROM agent_wake_delivery_timing WHERE (webhook_id,event_id) IN (
    SELECT webhook_id,event_id FROM agent_wake_delivery_timing
    WHERE callback_started_at < now() - interval '30 days' ORDER BY callback_started_at LIMIT 1000 FOR UPDATE SKIP LOCKED)`);
}
