import type { InboxDatabase, InboxDeps, InboxSql } from "./engine.js";
import { createOwnerInboxAlertSink, type AlertFetch, type DecryptAlertProducer } from "./alert-transport.js";
import { flushInboxAlerts } from "./notifications.js";

type Result = {delivered:number;deferred:number;unavailable:boolean};

/** A cancelled database wait may finish later; refuse its next query and roll back its callback. */
function cancellableDatabase(database:InboxDatabase,signal:AbortSignal):InboxDatabase {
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
      });
    },
  };
}

/** Bounded caller lifetime, with at most one underlying dispatch even after a timed-out DB wait. */
export function createInboxAlertJob(deps:InboxDeps,decrypt:DecryptAlertProducer,fetchImpl?:AlertFetch) {
  let active:{promise:Promise<Result>;abort:()=>void}|null=null;
  let again=false,closed=false;
  return {
    run() {
      if(closed)return Promise.resolve({delivered:0,deferred:0,unavailable:false});
      if(active){again=true;return active.promise;}
      const controller=new AbortController();
      const scoped={...deps,database:cancellableDatabase(deps.database,controller.signal)};
      const send=createOwnerInboxAlertSink(scoped,decrypt,fetchImpl);
      const result:Result={delivered:0,deferred:0,unavailable:false};
      let finish!:(value:Result)=>void;
      const promise=new Promise<Result>(resolve=>{finish=resolve;});
      let deadline:ReturnType<typeof setTimeout>|undefined;
      const current={promise,abort:()=>{
        clearTimeout(deadline);
        controller.abort();
        finish({...result,unavailable:true});
      }};
      active=current;
      deadline=setTimeout(current.abort,20_000);
      const work=(async()=>{
        for(let pass=0;pass<2&&!closed&&!controller.signal.aborted;pass++){
          again=false;
          const next=await flushInboxAlerts(scoped,send,20,{configuredMobileOnly:true,signal:controller.signal});
          result.delivered+=next.delivered;result.deferred+=next.deferred;
          if(!again)break;
        }
      })();
      const drained=()=>{
        clearTimeout(deadline);
        // The public promise may already have timed out. Keep the slot until
        // underlying work drains, so repeated wakes cannot accumulate DB work.
        if(active===current)active=null;
        finish({...result});
      };
      void work.then(drained,()=>{result.unavailable=true;drained();});
      return promise;
    },
    async stop(){closed=true;const current=active;current?.abort();await current?.promise;},
  };
}
