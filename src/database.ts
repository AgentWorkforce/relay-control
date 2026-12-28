import pg from "pg";

export type SqlResult<T> = {
  rows: T[];
};

export interface SqlExecutor {
  query<T extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params?: unknown[],
  ): Promise<SqlResult<T>>;
  exec(sql: string): Promise<void>;
}

export interface Database extends SqlExecutor {
  transaction<T>(run: (transaction: SqlExecutor) => Promise<T>, signal?: AbortSignal): Promise<T>;
  close(): Promise<void>;
}

export class PostgresDatabase implements Database {
  readonly #pool: pg.Pool;
  readonly #beforeBegin?: (connection: SqlExecutor) => Promise<void>;

  constructor(databaseUrl: string | pg.Pool, options: {
    /** Configure and verify this exact connection before BEGIN. Prepared
     * connections are destroyed on release so session settings cannot leak. */
    beforeBegin?: (connection: SqlExecutor) => Promise<void>;
  } = {}) {
    this.#beforeBegin = options.beforeBegin;
    this.#pool = typeof databaseUrl !== "string" ? databaseUrl : new pg.Pool({
      connectionString: databaseUrl,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
  }

  async query<T extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<SqlResult<T>> {
    const result = params.length > 0
      ? await this.#pool.query(sql, params)
      : await this.#pool.query(sql);
    return { rows: result.rows as T[] };
  }

  async transaction<T>(run: (transaction: SqlExecutor) => Promise<T>, signal?: AbortSignal): Promise<T> {
    signal?.throwIfAborted();
    const client = await this.#pool.connect();
    let destroyed = false;
    let began = false;
    // PostgreSQL transaction_timeout terminates the session, including while
    // application code is between queries. A prepared migration connection
    // must report that failure through its transaction, never an unhandled
    // client 'error' event or a second ROLLBACK on a dead connection.
    let connectionFailure: Error | undefined;
    const rememberFailure = (error: Error) => { connectionFailure ??= error; };
    if (this.#beforeBegin) client.on("error", rememberFailure);
    const checkConnection = () => {
      signal?.throwIfAborted();
      if (connectionFailure) throw connectionFailure;
    };
    const cancel = () => {
      destroyed = true;
      // Dispose of this checked-out connection to interrupt even a query
      // waiting on the network. PostgreSQL rolls back its open transaction.
      client.release(true);
    };
    signal?.addEventListener("abort", cancel, { once: true });
    try {
      checkConnection();
      const executor: SqlExecutor = {
        query: async <R extends Record<string, unknown>>(sql: string, params: unknown[] = []) => {
          checkConnection();
          const result = params.length > 0
            ? await client.query(sql, params)
            : await client.query(sql);
          return { rows: result.rows as R[] };
        },
        exec: async (sql: string) => {
          checkConnection();
          await client.query(sql);
        },
      };
      await this.#beforeBegin?.(executor);
      checkConnection();
      await client.query("BEGIN");
      began = true;
      const result = await run(executor);
      checkConnection();
      await client.query("COMMIT");
      return result;
    } catch (error) {
      signal?.throwIfAborted();
      // A failed ROLLBACK (typically a dead connection) must not mask the
      // original error: callers classify COMMIT failures by it.
      try {
        const fatal = this.#beforeBegin && typeof error === "object" && error !== null &&
          (error as {severity?: string}).severity === "FATAL";
        if ((!this.#beforeBegin || began) && !connectionFailure && !fatal) await client.query("ROLLBACK");
      } catch (rollbackError) {
        if (typeof error === "object" && error !== null) {
          try {
            Object.defineProperty(error, "rollbackError", { value: rollbackError, configurable: true });
          } catch {
            // A frozen or non-extensible error keeps its original shape.
          }
        }
      }
      throw error;
    } finally {
      signal?.removeEventListener("abort", cancel);
      if (!destroyed) {
        if (this.#beforeBegin) client.release(true);
        else client.release();
      }
      if (this.#beforeBegin) client.off("error", rememberFailure);
    }
  }

  async close(): Promise<void> {
    await this.#pool.end();
  }

  async exec(sql: string): Promise<void> {
    await this.#pool.query(sql);
  }
}

const UNAVAILABLE_SQLSTATES = new Set(["57P01", "57P02", "57P03", "53300"]);
const UNAVAILABLE_ERRNOS = new Set([
  "ECONNREFUSED",
  "ECONNRESET",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EPIPE",
]);

/**
 * True when `error` means the database could not be reached or dropped the
 * connection (SQLSTATE class 08, admin/crash shutdown, cannot connect now,
 * too many connections, socket errnos, pg-pool connect timeout, pg
 * "Connection terminated"), directly, inside an AggregateError or through
 * `cause`. False for everything else, including query and constraint errors.
 */
export function isDatabaseUnavailable(error: unknown): boolean {
  return unavailable(error, 0);
}

function unavailable(error: unknown, depth: number): boolean {
  if (depth > 8 || typeof error !== "object" || error === null) return false;
  const { code, message, cause } = error as { code?: unknown; message?: unknown; cause?: unknown };
  if (typeof code === "string" && (
    code.startsWith("08") || UNAVAILABLE_SQLSTATES.has(code) || UNAVAILABLE_ERRNOS.has(code)
  )) {
    return true;
  }
  if (typeof message === "string" && (
    /timeout exceeded when trying to connect/i.test(message) || /connection terminated/i.test(message)
  )) {
    return true;
  }
  if (error instanceof AggregateError && Array.isArray(error.errors) &&
    error.errors.some((inner) => unavailable(inner, depth + 1))) {
    return true;
  }
  return cause !== undefined && unavailable(cause, depth + 1);
}

/** The error's `code` (SQLSTATE or errno) for logs, else its constructor name. */
export function databaseErrorCause(error: unknown): string {
  let current = error;
  for (let depth = 0; depth <= 8 && typeof current === "object" && current !== null; depth += 1) {
    const { code, cause } = current as { code?: unknown; cause?: unknown };
    if (typeof code === "string" && code) return code;
    const next = current instanceof AggregateError && Array.isArray(current.errors)
      ? current.errors.find((item) => isDatabaseUnavailable(item))
      : undefined;
    if (next !== undefined) current = next;
    else if (cause !== undefined && isDatabaseUnavailable(cause)) current = cause;
    else return current instanceof Error ? current.name : "unknown";
  }
  return "unknown";
}
