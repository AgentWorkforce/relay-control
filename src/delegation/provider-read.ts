import { z } from "zod";

// Exact, server-owned allowlist. Callers select a setting, never a provider
// path or query, and this protocol never reads or returns its value.
const targets = ["relayhistory-api:production:SEARCH_BACKEND"] as const;
export const providerReadTargetSchema = z.enum(targets);
export const providerReadActionSchema = z.object({
  class: z.literal("provider_read"),
  target: providerReadTargetSchema,
}).strict();

export type ProviderReadAction = z.infer<typeof providerReadActionSchema>;
export type ProviderReadRedemption =
  | { ok: true; consumed: true; request_id: string; action: ProviderReadAction; expires_at: string }
  | { ok: false; reason: "not_found" | "not_approved" | "out_of_scope" | "expired" | "revoked" | "consumed" };
