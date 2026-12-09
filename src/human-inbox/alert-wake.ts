let handler:(()=>void)|undefined;

/** Installed by the service runtime, never by a requester or a request body. */
export function registerInboxAlertWake(wake:()=>void):()=>void {
  handler=wake;
  return ()=>{if(handler===wake)handler=undefined;};
}
/** Call only after the request-creation transaction resolves successfully. */
export function signalInboxAlerts():void {
  try {handler?.();} catch {/* Notification health never changes request creation. */}
}
