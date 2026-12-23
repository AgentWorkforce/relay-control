import { label, record } from "./fields.js";

/**
 * Subscription usage a relay-node host reports per harness, under
 * `metadata.live.usage` of its `spawn:<harness>` capability. The bounds mirror
 * the producer (AgentWorkforce/relay `crates/relay-node/src/relay/spawn/usage.rs`,
 * published per capability by `spawn/wire.rs`): percents finite 0..100, one to
 * six windows, trimmed non-blank labels of at most 64 characters, timestamps
 * exactly `YYYY-MM-DDTHH:MM:SSZ`, `exhausted` exactly when `used_percent` is
 * 100 and `limited_until` only when exhausted. Any bad field drops that
 * harness's entry whole; nothing here throws. Only the fields placement needs are
 * kept (`source` and `account` are not). A shared parser may later come from
 * `@agent-relay/spawn-placement`; this one stays local until then.
 */

/** usage.rs `MAX_WINDOWS`: the most windows one harness reports. */
export const MAX_USAGE_WINDOWS = 6;
/** usage.rs `MAX_LABEL`: the longest free-text field (`window`, `plan`) kept. */
export const MAX_USAGE_LABEL = 64;

export type UsageWindow = { window: string; used_percent: number; resets_at: string | null };
export type HarnessUsage = {
  used_percent: number;
  exhausted: boolean;
  limited_until: string | null;
  plan?: string;
  observed_at: string;
  windows: UsageWindow[];
};

/** Own properties only: a key inherited from a prototype never reads as a field. */
function own(raw: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(raw, key) ? raw[key] : undefined;
}
function percent(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100 ? value : null;
}
const SECONDS_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
/** usage.rs `iso`: exactly `YYYY-MM-DDTHH:MM:SSZ`, and a real calendar date and time. */
function timestamp(value: unknown): string | null {
  if (typeof value !== "string" || !SECONDS_UTC.test(value)) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === `${value.slice(0, -1)}.000Z` ? value : null;
}
/** Absent or null reads as null; anything else must be a timestamp, else the field is malformed (undefined). */
function optionalTimestamp(value: unknown): string | null | undefined {
  return value === undefined || value === null ? null : timestamp(value) ?? undefined;
}

function usageWindow(value: unknown): UsageWindow | null {
  const raw = record(value);
  if (!raw) return null;
  const window = label(own(raw, "window"), MAX_USAGE_LABEL);
  const used = percent(own(raw, "used_percent"));
  const resets = optionalTimestamp(own(raw, "resets_at"));
  return window !== null && used !== null && resets !== undefined ? { window, used_percent: used, resets_at: resets } : null;
}

/** One harness's usage reading, or null when it is absent or any field is malformed. */
export function harnessUsage(value: unknown): HarnessUsage | null {
  const raw = record(value);
  if (!raw) return null;
  const used = percent(own(raw, "used_percent"));
  const exhausted = own(raw, "exhausted");
  const observed = timestamp(own(raw, "observed_at"));
  const limitedUntil = optionalTimestamp(own(raw, "limited_until"));
  const rawPlan = own(raw, "plan");
  const plan = rawPlan === undefined || rawPlan === null ? null : label(rawPlan, MAX_USAGE_LABEL);
  const rawWindows = own(raw, "windows");
  if (used === null || typeof exhausted !== "boolean" || exhausted !== (used === 100) || observed === null ||
    limitedUntil === undefined || (limitedUntil !== null && !exhausted) || (rawPlan !== undefined && rawPlan !== null && plan === null) ||
    !Array.isArray(rawWindows) || rawWindows.length === 0 || rawWindows.length > MAX_USAGE_WINDOWS) {
    return null;
  }
  const windows = rawWindows.map(usageWindow);
  if (windows.some(window => window === null)) return null;
  return {
    used_percent: used,
    exhausted,
    limited_until: limitedUntil,
    ...(plan ? { plan } : {}),
    observed_at: observed,
    windows: windows as UsageWindow[],
  };
}

/**
 * Whether the login for this harness is used up now: exhausted, with no reset
 * time or one still ahead. A past `limited_until` means it has reset.
 */
export function usageLimited(usage: HarnessUsage | undefined, now: Date): boolean {
  // Unknown usage counts as unused: no penalty.
  if (!usage || usage.exhausted !== true) return false;
  return usage.limited_until === null || Date.parse(usage.limited_until) > now.getTime();
}
