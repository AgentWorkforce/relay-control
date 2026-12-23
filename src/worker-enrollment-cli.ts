#!/usr/bin/env node
// worker-enrollment (bin agent-relay-selfhost-worker-enrollment): mint, list and
// revoke Relayflows worker enrollment tokens as an operator, from inside the
// API pod. docs/repository-guide.md, "Worker enrollment tokens from the command line".
//
//   kubectl exec deploy/relay-control -- agent-relay-selfhost-worker-enrollment \
//     create --workspace <ws> --name <worker> \
//     | kubectl create secret generic relayflows-enrollment \
//         --from-file=AGENT_RELAY_WORKER_ENROLLMENT_TOKEN=/dev/stdin
//
// Exit 0: done. 1: workspace or token not found. 2: usage or configuration error.
import type { Env } from "./config.js";
import { PostgresDatabase } from "./database.js";
import {
  describeEnrollmentError,
  ENROLLMENT_USAGE,
  loadEnrollmentEnv,
  parseEnrollmentArgs,
  runWorkerEnrollment,
  type EnrollmentArgs,
  type EnrollmentEnv,
  type EnrollmentLogger,
} from "./worker-enrollment.js";

// stdout carries only the command's result (for create, the raw token).
const log: EnrollmentLogger = (event, fields) => {
  console.error(JSON.stringify({ event, ...fields }));
};

async function main(argv: readonly string[], env: Env): Promise<number> {
  let args: EnrollmentArgs;
  let config: EnrollmentEnv;
  try {
    args = parseEnrollmentArgs(argv);
    if (args.command === "help") {
      console.error(ENROLLMENT_USAGE);
      return 0;
    }
    config = loadEnrollmentEnv(env);
  } catch (error) {
    // Usage and configuration errors name variables and flags, never values.
    log("worker_enrollment.usage_error", { error: error instanceof Error ? error.message : "invalid" });
    console.error(ENROLLMENT_USAGE);
    return 2;
  }

  const database = new PostgresDatabase(config.databaseUrl);
  try {
    await runWorkerEnrollment(args, {
      database,
      defaultTtlMs: config.defaultTtlMs,
      publicBaseUrl: config.publicBaseUrl,
      flowsSelected: config.flowsSelected,
      stdout: (text) => process.stdout.write(text),
      stdoutIsTty: process.stdout.isTTY === true,
      log,
    });
    return 0;
  } catch (error) {
    const { exitCode, fields } = describeEnrollmentError(error);
    log("worker_enrollment.error", fields);
    return exitCode;
  } finally {
    await database.close();
  }
}

process.exitCode = await main(process.argv.slice(2), process.env);
