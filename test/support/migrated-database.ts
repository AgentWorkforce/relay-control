import { PGlite } from "@electric-sql/pglite";
import { migrate } from "../../src/migrations.js";
import { PGliteDatabase } from "./harness.js";

// Node runs each suite in its own process. Cache only the unseeded schema,
// never a live client or any fixture data. Migration tests that need an
// empty database should continue to construct PGliteDatabase directly.
let schema: Promise<Blob> | undefined;

async function migratedSchema(): Promise<Blob> {
  const seed = new PGliteDatabase();
  try {
    await migrate(seed);
    return await seed.client.dumpDataDir("none");
  } finally {
    await seed.close();
  }
}

export async function freshMigratedDatabase(): Promise<PGliteDatabase> {
  schema ??= migratedSchema();
  return new PGliteDatabase(new PGlite({ loadDataDir: await schema }));
}
