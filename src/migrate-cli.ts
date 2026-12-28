#!/usr/bin/env node
import {
  loadMigrationsDatabaseUrl,
  loadRuntimeDatabaseRole,
} from "./config.js";
import { PostgresDatabase } from "./database.js";
import {
  connectedAsDatabaseMaster,
  formatMasterLoginWarning,
  formatMissingRoleError,
} from "./migrate-diagnostics.js";
import { migrate } from "./migrations.js";
import { migrationTimeoutsEnabled, prepareMigrationTimeouts } from "./migration-timeouts.js";

const bounded = migrationTimeoutsEnabled(process.argv.slice(2));
const databaseUrl = loadMigrationsDatabaseUrl();
const runtimeRole = loadRuntimeDatabaseRole();
const database = new PostgresDatabase(databaseUrl, bounded ? {
  beforeBegin: async connection => {
    const timeouts = await prepareMigrationTimeouts(connection);
    console.log(JSON.stringify({ migration_timeouts_ms: timeouts }));
  },
} : {});

try {
  // Best effort: a login that is the database master still migrates, but the
  // per-service logins were most likely never created.
  const master = await connectedAsDatabaseMaster(database).catch(() => false);
  if (master) console.error(formatMasterLoginWarning());

  const applied = await migrate(database, undefined, { runtimeRole });
  console.log(JSON.stringify({ applied }));
} catch (error) {
  const lines = formatMissingRoleError(error);
  if (!lines) throw error;
  for (const line of lines) console.error(line);
  process.exitCode = 1;
} finally {
  await database.close();
}
