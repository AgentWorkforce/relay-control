import { readSecret, serviceUrl } from "../config.js";
import { requiresDesktopBinding, verifyDesktopBinding, type DesktopOwner } from "./desktop-owner-recovery.js";

/** Never forward the internal credential to an origin supplied by the caller or an agent. */
export async function currentDesktopOwner(owner: DesktopOwner) {
  if (!requiresDesktopBinding(owner.workspaceId)) return true;
  const secret = readSecret(process.env, "RELAYCAST_INTERNAL_SECRET");
  if (!secret) throw new Error("Desktop binding verification unavailable");
  return verifyDesktopBinding({ origin: serviceUrl(process.env, "RELAYCAST_URL"), secret }, owner);
}
