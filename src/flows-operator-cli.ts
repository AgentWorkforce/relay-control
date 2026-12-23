#!/usr/bin/env node
// flows-operator (bin agent-relay-selfhost-flows): start and inspect
// Relayflows runs as an operator, from inside the API pod.
// docs/repository-guide.md, "Relayflows runs from the command line".
//
//   kubectl exec -i deploy/relay-control -- agent-relay-selfhost-flows \
//     run --workspace <ws> --file - --wait < hello.yaml
//   kubectl exec deploy/relay-control -- agent-relay-selfhost-flows \
//     status --workspace <ws> --run <run id>
//
// Exit 0: done (run --wait: completed). 1: not found, or the waited run failed
// or was cancelled. 2: usage or configuration error. 3: run --wait timed out.
import type { Env } from "./config.js";
import { PostgresDatabase } from "./database.js";
import { createFlowsStore } from "./flows/factory.js";
import type { FlowsStore } from "./flows/store.js";
import {
  FLOWS_USAGE,
  loadFlowsOperatorEnv,
  parseFlowsArgs,
  readLimited,
  runFlowsOperator,
  type FlowsArgs,
  type FlowsOperatorEnv,
} from "./flows-operator.js";
import { describeOperatorError, type OperatorLogger } from "./operator-cli.js";

// stdout carries only the command's JSON result.
const log: OperatorLogger = (event, fields) => {
  console.error(JSON.stringify({ event, ...fields }));
};

async function main(argv: readonly string[], env: Env): Promise<number> {
  let args: FlowsArgs;
  let loaded: FlowsOperatorEnv;
  try {
    args = parseFlowsArgs(argv);
    if (args.command === "help") {
      console.error(FLOWS_USAGE);
      return 0;
    }
    loaded = loadFlowsOperatorEnv(env);
  } catch (error) {
    // Usage and configuration errors name variables and flags, never values.
    log("flows_operator.usage_error", { error: error instanceof Error ? error.message : "invalid" });
    console.error(FLOWS_USAGE);
    return 2;
  }

  const database = new PostgresDatabase(loaded.databaseUrl);
  let store: FlowsStore;
  try {
    // Reads the Flows variables (SELFHOST_FLOWS_*) as the API does.
    store = createFlowsStore(database, loaded.config, env);
  } catch (error) {
    log("flows_operator.usage_error", { error: error instanceof Error ? error.message : "invalid" });
    await database.close();
    return 2;
  }
  try {
    return await runFlowsOperator(args, {
      store,
      database,
      flowsSelected: loaded.flowsSelected,
      readStdin: () => readLimited(process.stdin),
      stdinIsTty: process.stdin.isTTY === true,
      stdout: (text) => process.stdout.write(text),
      log,
    });
  } catch (error) {
    const { exitCode, fields } = describeOperatorError(error);
    log("flows_operator.error", fields);
    return exitCode;
  } finally {
    await database.close();
  }
}

process.exitCode = await main(process.argv.slice(2), process.env);
