// Exercise the actual server startup, TLS bind and drain in an isolated child.
// A dead database URL now correctly prevents either listener from binding.
import { mock } from "node:test";
import { PostgresDatabase } from "../../src/database.js";
import { migrate } from "../../src/migrations.js";
import { PGliteDatabase } from "./harness.js";

const db = new PGliteDatabase();
await migrate(db);
for (const method of ["query", "exec", "transaction", "close"] as const) {
  mock.method(PostgresDatabase.prototype, method, db[method].bind(db));
}
await import("../../src/server.js");
