import { claudeChatWakeResponse, DirectWakeCredentialRefused, type DirectWake } from "./claude-chat-direct-wake.js";
import type { DirectNodeCredential } from "./claude-chat-push-credentials.js";
import { observeClaudeChat, type ClaudeChatObserver } from "./claude-chat-observation.js";

export class ClaudeChatPushBusy extends Error {}
export type ClaudeChatPushStore = {
  acquire(): Promise<string | null>;
  get(lease: string, agentToken: string, mint: () => Promise<DirectNodeCredential>, refusedToken?: string): Promise<DirectNodeCredential>;
  renew(lease: string): Promise<boolean>;
  release(lease: string): Promise<void>;
};
export type ClaudeChatPushCredential = {
  token: string;
  mint(): Promise<DirectNodeCredential>;
  open(node: DirectNodeCredential): Promise<DirectWake>;
};

/** Shared orchestration contract: lease first, one explicit-refusal renewal,
 * and close/release on every failure before returning an SSE response. */
export async function claudeChatPushSession(input: {
  routeId: string; signal: AbortSignal; store: ClaudeChatPushStore;
  credential(): Promise<ClaudeChatPushCredential>; observe?: ClaudeChatObserver;
}): Promise<Response> {
  const observe = input.observe ?? observeClaudeChat;
  const live = () => { if (input.signal.aborted) throw new Error("Claude Chat push closed"); };
  live();
  const lease = await input.store.acquire();
  if (!lease) { observe("lease_contended"); throw new ClaudeChatPushBusy(); }
  let source: DirectWake | undefined, released: Promise<void> | undefined;
  const release = () => released ??= Promise.resolve().then(() => input.store.release(lease)).catch(() => { observe("lease_release_failed"); });
  try {
    live();
    const credential = await input.credential();
    live();
    const renew = async () => {
      live();
      if (!await input.store.renew(lease)) throw new Error("Claude Chat push route changed");
      live();
    };
    const mint = async () => {
      await renew(); observe("mint_started");
      const node = await credential.mint(); observe("mint_succeeded"); return node;
    };
    const open = async (node: DirectNodeCredential) => { await renew(); return credential.open(node); };
    let node = await input.store.get(lease, credential.token, mint);
    live();
    try { source = await open(node); }
    catch (error) {
      if (!(error instanceof DirectWakeCredentialRefused)) throw error;
      observe("credential_refused"); live();
      node = await input.store.get(lease, credential.token, mint, node.token);
      observe("credential_renewed"); live();
      source = await open(node); // A second refusal is final.
    }
    live();
    if (!await input.store.renew(lease)) throw new Error("Claude Chat push route changed");
    live(); observe("ready");
    return claudeChatWakeResponse({ routeId: input.routeId, source, signal: input.signal,
      authorize: () => input.store.renew(lease), onClose: release, observe });
  } catch (error) {
    source?.close(); await release();
    observe(error instanceof Error && error.name === "TimeoutError" ? "upstream_timeout" : "push_unavailable");
    throw error;
  }
}
