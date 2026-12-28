import type { SqlExecutor } from "./database.js";

/** Opt-in for migrate-cli only, so a chart can set migration args without
 * adding environment shared by the API and migration Job. */
export function migrationTimeoutsEnabled(args: readonly string[]): boolean {
  if (args.length === 0) return false;
  if (args.length === 1 && args[0] === "--bounded-timeouts") return true;
  throw new Error("Migration CLI accepts only the optional --bounded-timeouts flag");
}

const CEILINGS = {
  lock_timeout: 1_000,
  statement_timeout: 10_000,
  transaction_timeout: 30_000,
} as const;
type Setting = keyof typeof CEILINGS;

async function readSettings(connection: SqlExecutor): Promise<Record<Setting, number>> {
  const result = await connection.query<{ name: string; setting: string; unit: string }>(
    "SELECT name, setting, unit FROM pg_settings WHERE name = ANY($1::text[])",
    [Object.keys(CEILINGS)],
  );
  const settings = {} as Record<Setting, number>;
  for (const row of result.rows) {
    if (!Object.hasOwn(CEILINGS, row.name) || Object.hasOwn(settings, row.name) ||
        row.unit !== "ms" || !/^\d+$/.test(row.setting) || !Number.isSafeInteger(Number(row.setting))) {
      throw new Error("Migration timeout settings could not be verified");
    }
    settings[row.name as Setting] = Number(row.setting);
  }
  if (Object.keys(settings).length !== Object.keys(CEILINGS).length) {
    throw new Error("Bounded migrations require PostgreSQL 17 or newer timeout settings");
  }
  return settings;
}

/** Session-level settings, on the checked-out transaction connection and
 * BEFORE BEGIN/advisory lock. Preserve stricter existing limits; verify the
 * actual server values, including transaction_timeout (PostgreSQL 17+).
 * The caller must discard the connection after use or any setup failure. */
export async function prepareMigrationTimeouts(connection: SqlExecutor): Promise<Record<Setting, number>> {
  const previous = await readSettings(connection);
  const expected = {} as Record<Setting, number>;
  for (const name of Object.keys(CEILINGS) as Setting[]) {
    const existing = previous[name];
    expected[name] = existing > 0 ? Math.min(existing, CEILINGS[name]) : CEILINGS[name];
    await connection.query("SELECT set_config($1, $2, false)", [name, `${expected[name]}ms`]);
  }
  const actual = await readSettings(connection);
  if ((Object.keys(CEILINGS) as Setting[]).some(name => actual[name] !== expected[name])) {
    throw new Error("Migration timeout settings did not take effect; migrations refused");
  }
  return actual;
}
