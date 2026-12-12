import type { InboxDatabase, InboxSql } from "./engine.js";

/** A cancelled database wait may finish later; refuse its next query and roll back its callback. */
export function cancellableDatabase(database:InboxDatabase,signal:AbortSignal):InboxDatabase {
  const wrap=(sql:InboxSql):InboxSql=>({
    ...sql,
    async query<T extends Record<string,unknown>>(text:string,values?:unknown[]):Promise<{rows:T[]}>{
      signal.throwIfAborted();
      const result=await sql.query<T>(text,values);
      signal.throwIfAborted();
      return result;
    },
  });
  return {
    ...wrap(database),
    async transaction(run){
      signal.throwIfAborted();
      return database.transaction(async tx=>{
        signal.throwIfAborted();
        const result=await run(wrap(tx));
        signal.throwIfAborted();
        return result;
      }, signal);
    },
  };
}

