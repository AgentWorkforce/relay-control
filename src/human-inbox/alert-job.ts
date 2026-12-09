import type { InboxDeps } from "./engine.js";
import { createOwnerInboxAlertSink, type AlertFetch, type DecryptAlertProducer } from "./alert-transport.js";
import { flushInboxAlerts } from "./notifications.js";

/** Coalesced bounded batches; service runtimes supply their own wake/cron lifecycle. */
export function createInboxAlertJob(deps:InboxDeps,decrypt:DecryptAlertProducer,fetchImpl?:AlertFetch) {
  const send=createOwnerInboxAlertSink(deps,decrypt,fetchImpl);
  let running:Promise<{delivered:number;deferred:number;unavailable:boolean}>|null=null;
  let again=false,closed=false,controller:AbortController|null=null;
  return {
    run() {
      if(closed)return Promise.resolve({delivered:0,deferred:0,unavailable:false});
      if(running){again=true;return running;}
      running=(async()=>{
        controller=new AbortController();
        const deadline=setTimeout(()=>controller?.abort(),20_000);
        const result={delivered:0,deferred:0,unavailable:false};
        try {
          // One additional batch absorbs a burst of post-commit wakes while
          // retaining a finite invocation. Timers/cron recover any remainder.
          for(let pass=0;pass<2&&!closed&&!controller.signal.aborted;pass++) {
            again=false;
            const next=await flushInboxAlerts(deps,send,20,{configuredMobileOnly:true,signal:controller.signal});
            result.delivered+=next.delivered;result.deferred+=next.deferred;
            if(!again)break;
          }
        } catch {result.unavailable=true;}
        finally {clearTimeout(deadline);controller=null;}
        return result;
      })().finally(()=>{running=null;});
      return running;
    },
    async stop(){closed=true;controller?.abort();await running;},
  };
}
