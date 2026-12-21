import { acceptedAudiences } from "../auth/introspect.js";
import type { Env, SelfhostConfig } from "../config.js";
import type { Database } from "../database.js";
import { loadFlowsConfig } from "./config.js";
import { FlowRunRelayfileCredentials } from "./relayfile-credentials.js";
import { FlowsStore } from "./store.js";

/**
 * The FlowsStore the API serves, built from the API's own configuration and
 * the Flows environment (loadFlowsConfig). server.ts and the operator command
 * (agent-relay-selfhost-flows) both use it, so a run either one creates gets
 * the same queue deadline, storage backend and keyring. server.ts also sets
 * `cliCredentials` from the admin module; it is read only when an assignment
 * payload is built, which happens in the API process at delivery time.
 */
export function createFlowsStore(
  database: Database,
  config: SelfhostConfig,
  env: Env = process.env,
): FlowsStore {
  const flowsConfig = loadFlowsConfig(env);
  const instance = new FlowsStore(
    database,
    config.encryptionKeyring,
    flowsConfig,
    config.relaycastPublicUrl,
  );
  instance.relayfileCredentials = new FlowRunRelayfileCredentials(database, () => new Date(), {
    ttlMs: flowsConfig.relayfileCredentialTtlMs,
    workerRelayfileUrl: flowsConfig.workerRelayfileUrl,
    audiences: () => acceptedAudiences(config),
  });
  return instance;
}
