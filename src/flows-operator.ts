// Relayflows operator command (bin agent-relay-selfhost-flows). Lets an
// operator start and inspect Relayflows runs with `kubectl exec` into the API
// pod, without a workspace user's session. Every run route
// (POST /api/v1/workflows/run, /api/v1/flows*, GET /api/v1/workflows/runs)
// needs a signed-in member; an operator running someone else's install has no
// such login. docs/repository-guide.md, "Relayflows runs from the command line".
//
// Self-hosted installs of the agent-relay suite serve Flows from this
// service's src/flows (they do not ship relayfile-control), so the runs queued
// here are the ones their registered workers claim. A run is created through
// the same FlowsStore.createRun the routes use, with trigger "operator" and no
// creating user (created_by NULL). The command only queues the run: the API
// process builds each assignment payload when a worker claims it (workspace
// env vars, integration tokens, subscription logins, the Relayfile
// credential), so an operator run is dispatched exactly like a dashboard run.
//
// Nothing secret is logged or printed: logs carry ids, names, statuses and
// fixed codes; run records carry `hasEnvSecrets`, never env values, and the
// command accepts no env secrets. `status --logs` prints the run's own log
// output, as the dashboard shows it.
import { readFile, stat } from "node:fs/promises";
import { basename, extname } from "node:path";
import type { SqlExecutor } from "./database.js";
import { loadConfig, type Env, type SelfhostConfig } from "./config.js";
import { loadSelectedFeatures } from "./features.js";
import { validateObjectKey } from "./flows/objects.js";
import {
  cleanTags,
  isUuid,
  TERMINAL_RUN_STATUSES,
  type FlowsStore,
  type RunRecord,
  type RunStatus,
  type WorkerRecord,
} from "./flows/store.js";
import {
  listWorkspaces,
  OperatorCliError,
  parseFlags,
  resolveWorkspace,
  usageError,
  type OperatorLogger,
} from "./operator-cli.js";

export const FLOWS_USAGE = `Usage: agent-relay-selfhost-flows <command> [options]

Commands:
  workspaces                      List workspaces (id, name, slug, organization).
  run --workspace <ws>            Queue a run for the workspace's workers, as
                                  POST /api/v1/workflows/run does. One of:
      --file <path>|-             A workflow file, or - to read it from stdin.
        [--file-type yaml|ts]     Default: from the extension; stdin is yaml.
        [--name <run name>]       Default: the workflow's own name.
      --flow <flow id or name>    A saved flow (see the flows command).
      [--input <key>=<value>]...  Run inputs, as strings, recorded on the run as
                                  the API records them. The worker payload does
                                  not carry them yet. Stored and shown in plain
                                  text: never pass a secret.
      [--worker <id or name>]     Only this registered worker may claim it.
      [--tag <tag>]...            Only workers carrying every tag may claim it.
      [--wait]                    Wait for the run to finish.
        [--timeout-seconds <1..86400>]  How long to wait (default 1800).
  runs --workspace <ws>           Recent runs, newest first.
       [--limit <1..100>] [--status pending|running|completed|failed|cancelled]
  status --workspace <ws> --run <run id>
                                  The run, its worker, steps and recent events.
         [--logs [--log-file <key>]]  Include the run's log (default runner.log).
  cancel --workspace <ws> --run <run id>
                                  Cancel a run that has not finished.
  workers --workspace <ws>        Registered workers and their status.
  flows --workspace <ws>          Saved flows (id, name, file type, last run).

<ws> is a workspace id, or a workspace slug or name that matches exactly one
workspace (case-insensitive).

Reads the API's environment (the API pod already has it): DATABASE_URL, the
encryption keyring and the other variables the API loads, plus the Flows ones
(SELFHOST_FLOWS_QUEUE_WAIT_MS, SELFHOST_FLOWS_STORAGE, ...). Logs go to stderr
as JSON lines; stdout carries one JSON document. With --file -, pipe the
workflow in with kubectl exec -i and never -t.

Exit 0: done (run --wait: the run completed). 1: the workspace, run, flow or
worker was not found, or (run --wait) the run failed or was cancelled. 2:
usage, configuration or unexpected error. 3: run --wait timed out; the run
keeps going.`;

export const DEFAULT_WAIT_TIMEOUT_SECONDS = 1_800;
export const MAX_WAIT_TIMEOUT_SECONDS = 86_400;
const MAX_WORKFLOW_BYTES = 256 * 1024;
const MAX_INPUTS = 64;
const MAX_INPUT_VALUE = 16_384;
const LOG_TAIL_BYTES = 256 * 1024;
const RUN_STATUSES: readonly RunStatus[] = ["pending", "running", "completed", "failed", "cancelled"];

export type RunSource =
  | { kind: "file"; path: string; fileType?: "yaml" | "ts"; name?: string }
  | { kind: "flow"; flow: string };

export type FlowsArgs =
  | { command: "help" }
  | { command: "workspaces" }
  | {
    command: "run";
    workspace: string;
    source: RunSource;
    inputs: Record<string, string>;
    worker?: string;
    tags: string[];
    wait: boolean;
    timeoutSeconds: number;
  }
  | { command: "runs"; workspace: string; limit: number; status?: RunStatus }
  | { command: "status"; workspace: string; run: string; logs: boolean; logFile: string }
  | { command: "cancel"; workspace: string; run: string }
  | { command: "workers"; workspace: string }
  | { command: "flows"; workspace: string };

const COMMANDS = ["workspaces", "run", "runs", "status", "cancel", "workers", "flows"] as const;
type Command = (typeof COMMANDS)[number];

const SPECS: Record<Command, { values: string[]; repeatable?: string[]; switches?: string[] }> = {
  workspaces: { values: [] },
  run: {
    values: ["--workspace", "--file", "--file-type", "--name", "--flow", "--worker", "--timeout-seconds"],
    repeatable: ["--input", "--tag"],
    switches: ["--wait"],
  },
  runs: { values: ["--workspace", "--limit", "--status"] },
  status: { values: ["--workspace", "--run", "--log-file"], switches: ["--logs"] },
  cancel: { values: ["--workspace", "--run"] },
  workers: { values: ["--workspace"] },
  flows: { values: ["--workspace"] },
};

const KNOWN_FLAGS = [...new Set(Object.values(SPECS).flatMap((spec) => [
  ...spec.values, ...(spec.repeatable ?? []), ...(spec.switches ?? []),
]))];

function integer(value: string, flag: string, min: number, max: number): number {
  if (!/^\d{1,9}$/.test(value) || Number(value) < min || Number(value) > max) {
    throw usageError(`${flag} must be an integer from ${min} to ${max}`);
  }
  return Number(value);
}

function runId(value: string | undefined): string {
  const id = value?.trim();
  if (!id) throw usageError("--run is required");
  if (!isUuid(id)) throw usageError("--run must be a run id (a UUID)");
  return id;
}

function fileTypeOf(value: string): "yaml" | "ts" {
  if (value === "yaml" || value === "yml") return "yaml";
  if (value === "ts") return "ts";
  throw usageError("--file-type must be yaml or ts");
}

export function parseFlowsArgs(argv: readonly string[]): FlowsArgs {
  if (argv.length === 0) throw usageError("a command is required");
  if (argv.some((arg) => arg === "--help" || arg === "-h") || argv[0] === "help") return { command: "help" };
  const command = argv[0]!;
  if (!(COMMANDS as readonly string[]).includes(command)) {
    // Echo only a plain word: a stray positional could be a secret.
    throw usageError(/^[a-z-]{1,32}$/.test(command) ? `unknown command ${command}` : "unknown command");
  }
  const { values, repeated, switches } = parseFlags(command, argv.slice(1), SPECS[command as Command], KNOWN_FLAGS);

  if (command === "workspaces") return { command };

  const workspace = values.get("--workspace")?.trim();
  if (!workspace) throw usageError("--workspace is required");

  if (command === "workers" || command === "flows") return { command, workspace };
  if (command === "cancel") return { command, workspace, run: runId(values.get("--run")) };

  if (command === "status") {
    const logFile = values.get("--log-file");
    if (logFile !== undefined && !switches.has("--logs")) throw usageError("--log-file needs --logs");
    const key = logFile === undefined ? "runner.log" : validateObjectKey(logFile.trim());
    if (!key || !key.endsWith(".log")) throw usageError("--log-file must be a run log key ending in .log");
    return { command, workspace, run: runId(values.get("--run")), logs: switches.has("--logs"), logFile: key };
  }

  if (command === "runs") {
    const limitValue = values.get("--limit");
    const status = values.get("--status");
    if (status !== undefined && !(RUN_STATUSES as readonly string[]).includes(status)) {
      throw usageError(`--status must be one of ${RUN_STATUSES.join(", ")}`);
    }
    return {
      command,
      workspace,
      limit: limitValue === undefined ? 20 : integer(limitValue, "--limit", 1, 100),
      ...(status === undefined ? {} : { status: status as RunStatus }),
    };
  }

  // run
  const file = values.get("--file");
  const flow = values.get("--flow")?.trim();
  if ((file === undefined) === (flow === undefined)) throw usageError("run needs exactly one of --file or --flow");
  let source: RunSource;
  if (flow !== undefined) {
    if (!flow) throw usageError("--flow must not be empty");
    for (const flag of ["--file-type", "--name"]) {
      if (values.has(flag)) throw usageError(`${flag} goes with --file; a saved flow has its own`);
    }
    source = { kind: "flow", flow };
  } else {
    const path = file!.trim();
    if (!path) throw usageError("--file must not be empty");
    const declared = values.get("--file-type");
    let fileType: "yaml" | "ts" | undefined = declared === undefined ? undefined : fileTypeOf(declared);
    if (!fileType && path !== "-") {
      const extension = extname(path).toLowerCase();
      if (extension === ".yaml" || extension === ".yml") fileType = "yaml";
      else if (extension === ".ts") fileType = "ts";
      else throw usageError("pass --file-type yaml|ts: the file has no .yaml, .yml or .ts extension");
    }
    const rawName = values.get("--name");
    const name = rawName?.trim() || undefined;
    if (rawName !== undefined && !name) throw usageError("--name must not be empty");
    if (name !== undefined && name.length > 200) throw usageError("--name must be 200 characters or fewer");
    source = { kind: "file", path, ...(fileType ? { fileType } : {}), ...(name ? { name } : {}) };
  }

  const inputs: Record<string, string> = {};
  for (const entry of repeated.get("--input") ?? []) {
    const equals = entry.indexOf("=");
    const key = equals === -1 ? "" : entry.slice(0, equals).trim();
    // Never echo the entry: its value could be anything.
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(key)) {
      throw usageError("--input must be <key>=<value> with a key of letters, digits, _ . or - (starting with a letter or _)");
    }
    if (Object.hasOwn(inputs, key)) throw usageError(`--input ${key} given more than once`);
    const value = entry.slice(equals + 1);
    if (value.length > MAX_INPUT_VALUE) throw usageError(`--input ${key} is longer than ${MAX_INPUT_VALUE} characters`);
    inputs[key] = value;
  }
  if (Object.keys(inputs).length > MAX_INPUTS) throw usageError(`at most ${MAX_INPUTS} --input values`);

  const tagValues = repeated.get("--tag") ?? [];
  if (tagValues.some((tag) => !tag.trim())) throw usageError("--tag must not be empty");
  const rawWorker = values.get("--worker");
  const worker = rawWorker?.trim();
  if (rawWorker !== undefined && !worker) throw usageError("--worker must not be empty");
  if (worker !== undefined && worker.length > 128) throw usageError("--worker must be 128 characters or fewer");

  const wait = switches.has("--wait");
  const timeout = values.get("--timeout-seconds");
  if (timeout !== undefined && !wait) throw usageError("--timeout-seconds needs --wait");
  return {
    command: "run",
    workspace,
    source,
    inputs,
    ...(worker ? { worker } : {}),
    tags: cleanTags(tagValues),
    wait,
    timeoutSeconds: timeout === undefined
      ? DEFAULT_WAIT_TIMEOUT_SECONDS
      : integer(timeout, "--timeout-seconds", 1, MAX_WAIT_TIMEOUT_SECONDS),
  };
}

export type FlowsOperatorEnv = {
  databaseUrl: string;
  /** The API's own configuration, for createFlowsStore. */
  config: SelfhostConfig;
  /** False when SELFHOST_FEATURES is readable and leaves out flows. */
  flowsSelected: boolean | null;
};

/** Loads the API's configuration, as the API does at startup. Errors name variables, never values. */
export function loadFlowsOperatorEnv(env: Env): FlowsOperatorEnv {
  let flowsSelected: boolean | null;
  try {
    flowsSelected = loadSelectedFeatures(env).flows;
  } catch {
    // The API refuses to start with an invalid list; that is not this command's to report.
    flowsSelected = null;
  }
  const config = loadConfig(env);
  return { databaseUrl: config.databaseUrl, config, flowsSelected };
}

export type FlowsOperatorDeps = {
  /** The API's FlowsStore over the API database (createFlowsStore). */
  store: FlowsStore;
  /** The same database, for workspace resolution. */
  database: SqlExecutor;
  flowsSelected?: boolean | null;
  /** Reads --file <path>. */
  readFile?: (path: string) => Promise<Buffer>;
  /** Reads --file -. */
  readStdin: () => Promise<Buffer>;
  stdinIsTty?: boolean;
  /** Receives everything that belongs on stdout. */
  stdout: (text: string) => void;
  log: OperatorLogger;
  /** run --wait poll interval (default 2 s). */
  pollIntervalMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
};

const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`;

async function readWorkflowFile(path: string, read?: (path: string) => Promise<Buffer>): Promise<Buffer> {
  try {
    if (read) return await read(path);
    const info = await stat(path);
    if (!info.isFile()) throw new OperatorCliError("file_unreadable", 2, "--file is not a regular file");
    if (info.size > MAX_WORKFLOW_BYTES) {
      throw new OperatorCliError("workflow_too_large", 2, "the workflow exceeds 256 KiB");
    }
    return await readFile(path);
  } catch (error) {
    if (error instanceof OperatorCliError) throw error;
    const code = (error as { code?: unknown } | null)?.code;
    // The code only (ENOENT, EACCES): the path is the operator's own.
    throw new OperatorCliError(
      "file_unreadable",
      2,
      `--file could not be read${typeof code === "string" && /^[A-Z0-9_]{1,32}$/.test(code) ? ` (${code})` : ""}`,
    );
  }
}

/** Reads a stream to the end, refusing more than `limit` bytes. */
export async function readLimited(stream: AsyncIterable<Buffer | string>, limit = MAX_WORKFLOW_BYTES): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > limit) throw new OperatorCliError("workflow_too_large", 2, "the workflow exceeds 256 KiB");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

function decodeWorkflow(bytes: Buffer, fromStdin: boolean): string {
  if (bytes.length > MAX_WORKFLOW_BYTES) throw new OperatorCliError("workflow_too_large", 2, "the workflow exceeds 256 KiB");
  const text = bytes.toString("utf8").replace(/^﻿/, "");
  if (!text.trim()) {
    throw new OperatorCliError(
      "workflow_empty",
      2,
      fromStdin ? "the workflow on stdin is empty (pass -i to kubectl exec)" : "the workflow file is empty",
    );
  }
  return text;
}

async function resolveFlow(store: FlowsStore, workspaceId: string, reference: string) {
  if (isUuid(reference)) {
    const flow = await store.getFlow(workspaceId, reference);
    if (flow) return flow;
  }
  const flows = await store.listFlows(workspaceId);
  let matches = flows.filter((flow) => flow.name === reference);
  if (!matches.length) matches = flows.filter((flow) => flow.name.toLowerCase() === reference.toLowerCase());
  if (matches.length > 1) {
    throw new OperatorCliError(
      "flow_ambiguous",
      2,
      `${matches.length} flows match that name; pass --flow <id>, one of: ${matches.map((flow) => flow.id).join(", ")}`,
    );
  }
  const flow = matches[0] ? await store.getFlow(workspaceId, matches[0].id) : null;
  if (!flow) {
    throw new OperatorCliError("flow_not_found", 1, "no flow in that workspace has that id or name (run the flows command to list them)");
  }
  return flow;
}

/** The run fields an operator needs, without the definition or inputs. */
function runSummary(run: RunRecord) {
  return {
    runId: run.runId,
    workspaceId: run.workspaceId,
    workflowName: run.workflowName,
    fileType: run.fileType,
    flowId: run.flowId,
    trigger: run.trigger,
    status: run.status,
    assignmentStatus: run.assignmentStatus,
    workerId: run.workerId,
    workerName: run.workerName,
    requestedWorkerId: run.requestedWorkerId,
    requestedTags: run.requestedTags,
    createdBy: run.createdBy,
    createdAt: run.createdAt,
    queueDeadline: run.queueDeadline,
    startedAt: run.startedAt,
    completedAt: run.completedAt,
    exitCode: run.exitCode,
    durationMs: run.durationMs,
    summary: run.summary,
    error: run.error,
  };
}

function eligibleWorkers(workers: WorkerRecord[], requestedId: string | undefined, tags: string[]) {
  return workers.filter((worker) =>
    worker.status === "online" &&
    (!requestedId || worker.id === requestedId) &&
    tags.every((tag) => worker.tags.includes(tag)));
}

/**
 * An active worker of the workspace by exact id, else by exact name (a name
 * may itself look like a UUID).
 */
function resolveWorker(workers: WorkerRecord[], reference: string): WorkerRecord {
  const active = workers.filter((worker) => worker.status !== "revoked");
  const worker = active.find((entry) => entry.id.toLowerCase() === reference.toLowerCase()) ??
    active.find((entry) => entry.name === reference);
  if (!worker) {
    throw new OperatorCliError("worker_not_found", 1, "no active worker in that workspace has that id or name (run the workers command to list them)");
  }
  return worker;
}

/**
 * The worker that claimed the run's assignment, or nulls while none has. A
 * pinned run carries its requested worker on the queued assignment before any
 * claim, so the assignment's assigned_at decides.
 */
async function claimedBy(database: SqlExecutor, run: RunRecord): Promise<{ workerId: string | null; workerName: string | null }> {
  if (!run.workerId) return { workerId: null, workerName: null };
  const assignment = await database.query<{ assigned_at: unknown }>(
    "SELECT assigned_at FROM work_assignments WHERE run_id = $1",
    [run.runId],
  );
  return assignment.rows[0]?.assigned_at
    ? { workerId: run.workerId, workerName: run.workerName }
    : { workerId: null, workerName: null };
}

/**
 * Runs one parsed command and returns its exit code (0, or for run --wait 1
 * on failed/cancelled and 3 on timeout). Throws OperatorCliError or FlowsError
 * for not-found and usage failures.
 */
export async function runFlowsOperator(
  args: Exclude<FlowsArgs, { command: "help" }>,
  deps: FlowsOperatorDeps,
): Promise<0 | 1 | 3> {
  const { store, log } = deps;
  if (args.command === "workspaces") {
    const workspaces = await listWorkspaces(deps.database);
    deps.stdout(json({ workspaces }));
    log("flows_operator.workspaces", { count: workspaces.length });
    return 0;
  }

  if (deps.flowsSelected === false) {
    if (args.command === "run") {
      throw new OperatorCliError(
        "feature_not_enabled",
        2,
        "SELFHOST_FEATURES leaves out flows: workers cannot claim runs until it is selected",
      );
    }
    log("flows_operator.flows_not_selected", { hint: "SELFHOST_FEATURES leaves out flows; the Flows routes and worker protocol refuse" });
  }

  const workspace = await resolveWorkspace(deps.database, args.workspace);
  // As the Flows routes: expire queue entries past their deadline and fail work
  // whose worker vanished, before reading. Like the API's (which skips it while
  // Flows is not selected), this is installation-wide; with Flows left out the
  // command stays read-only.
  const maintain = async () => {
    if (deps.flowsSelected !== false) await store.maintenance();
  };

  if (args.command === "workers") {
    await maintain();
    const workers = await store.listWorkers(workspace.id);
    deps.stdout(json({ workers }));
    log("flows_operator.workers", {
      workspace_id: workspace.id,
      count: workers.length,
      online: workers.filter((worker) => worker.status === "online").length,
    });
    return 0;
  }

  if (args.command === "flows") {
    const flows = await store.listFlows(workspace.id);
    deps.stdout(json({
      flows: flows.map((flow) => ({
        id: flow.id,
        name: flow.name,
        description: flow.description,
        fileType: flow.fileType,
        stepCount: flow.stepCount,
        runCount: flow.runCount,
        lastRun: flow.lastRun,
        updatedAt: flow.updatedAt,
      })),
    }));
    log("flows_operator.flows", { workspace_id: workspace.id, count: flows.length });
    return 0;
  }

  if (args.command === "runs") {
    await maintain();
    const listed = await store.listRuns(workspace.id, { limit: args.limit, status: args.status });
    deps.stdout(json({
      runs: listed.runs.map(runSummary),
      totalRuns: listed.totalRuns,
      activeRuns: listed.activeRuns,
      failedRuns: listed.failedRuns,
    }));
    log("flows_operator.runs", { workspace_id: workspace.id, count: listed.runs.length, total: listed.totalRuns });
    return 0;
  }

  if (args.command === "status") {
    await maintain();
    const run = await store.getRun(workspace.id, args.run);
    if (!run) throw new OperatorCliError("run_not_found", 1, "run not found in that workspace");
    const worker = run.workerId ? await store.getWorker(workspace.id, run.workerId) : null;
    const steps = await store.listSteps(workspace.id, run.runId);
    const events = (await store.listEvents(run.runId, { sort: "desc", limit: 20 })).reverse();
    let logs: Record<string, unknown> | undefined;
    if (args.logs) {
      const objects = await store.objects.list(run.runId);
      const object = await store.objects.get(run.runId, args.logFile);
      const start = object ? Math.max(0, object.body.length - LOG_TAIL_BYTES) : 0;
      logs = {
        file: args.logFile,
        available: Boolean(object),
        totalSize: object?.body.length ?? 0,
        truncated: start > 0,
        content: object ? object.body.subarray(start).toString("utf8") : "",
        logFiles: objects.map((entry) => entry.key).filter((key) => key.endsWith(".log")),
      };
    }
    deps.stdout(json({
      run: { ...runSummary(run), inputs: run.inputs, result: run.result, hasEnvSecrets: run.hasEnvSecrets,
        hasCodeArchive: run.hasCodeArchive, resumedFromRunId: run.resumedFromRunId, cancelRequestedAt: run.cancelRequestedAt },
      worker: worker
        ? { id: worker.id, name: worker.name, status: worker.status, lastSeen: worker.lastSeen, tags: worker.tags }
        : null,
      steps: steps
        ? {
          source: steps.source,
          live: steps.live,
          steps: steps.steps.map((step) => ({
            stepName: step.stepName,
            status: step.status,
            stepType: step.stepType,
            durationMs: step.durationMs,
            exitCode: step.exitCode,
            error: step.error,
          })),
        }
        : null,
      events: events.map((event) => ({
        sequence: event.sequence,
        eventType: event.eventType,
        stepName: event.stepName,
        payload: event.payload,
        createdAt: event.createdAt,
      })),
      ...(logs ? { logs } : {}),
    }));
    log("flows_operator.status", { workspace_id: workspace.id, run_id: run.runId, status: run.status });
    return 0;
  }

  if (args.command === "cancel") {
    const run = await store.cancelRun(workspace.id, args.run, "operator");
    if (!run) throw new OperatorCliError("run_not_found", 1, "run not found in that workspace");
    deps.stdout(json({ runId: run.runId, status: run.status }));
    log("flows_operator.cancelled", { workspace_id: workspace.id, run_id: run.runId, status: run.status });
    return 0;
  }

  // run
  let created: Awaited<ReturnType<FlowsStore["createRun"]>>;
  const requestedId = args.worker === undefined ? undefined : resolveWorker(await store.listWorkers(workspace.id), args.worker).id;
  const common = {
    workspaceId: workspace.id,
    userId: null,
    trigger: "operator",
    ...(Object.keys(args.inputs).length ? { inputs: args.inputs } : {}),
    ...(requestedId ? { workerId: requestedId } : {}),
    tags: args.tags,
  };
  if (args.source.kind === "flow") {
    const flow = await resolveFlow(store, workspace.id, args.source.flow);
    created = await store.createRun({
      ...common,
      flowId: flow.id,
      workflow: flow.source,
      fileType: flow.fileType,
      workflowName: flow.name,
    });
  } else {
    const fromStdin = args.source.path === "-";
    if (fromStdin && deps.stdinIsTty) {
      throw usageError("--file - reads the workflow from stdin: pipe it in (kubectl exec -i, never -t)");
    }
    const bytes = fromStdin ? await deps.readStdin() : await readWorkflowFile(args.source.path, deps.readFile);
    created = await store.createRun({
      ...common,
      workflow: decodeWorkflow(bytes, fromStdin),
      fileType: args.source.fileType ?? "yaml",
      ...(args.source.name ? { workflowName: args.source.name } : {}),
      ...(fromStdin ? {} : { workflowFileName: basename(args.source.path) }),
    });
  }
  const runRecord = created.run;
  log("flows_operator.run_created", {
    workspace_id: workspace.id,
    run_id: runRecord.runId,
    assignment_id: created.assignmentId ?? null,
    workflow_name: runRecord.workflowName,
    file_type: runRecord.fileType,
    flow_id: runRecord.flowId,
    input_count: Object.keys(args.inputs).length,
    requested_worker_id: runRecord.requestedWorkerId,
    requested_tags: runRecord.requestedTags.join(","),
    queue_deadline: runRecord.queueDeadline,
  });
  if (Object.keys(args.inputs).length) {
    log("flows_operator.inputs_recorded_only", {
      run_id: runRecord.runId,
      hint: "inputs are recorded on the run, as the API records them; the worker assignment payload does not carry them",
    });
  }
  const workers = await store.listWorkers(workspace.id);
  const eligible = eligibleWorkers(workers, requestedId, args.tags);
  if (!eligible.length) {
    log("flows_operator.no_online_worker", {
      workspace_id: workspace.id,
      run_id: runRecord.runId,
      registered_workers: workers.filter((worker) => worker.status !== "revoked").length,
      hint: "no online worker can claim this run yet; it stays queued until one does or its queue deadline passes",
    });
  } else {
    log("flows_operator.eligible_workers", {
      workspace_id: workspace.id,
      run_id: runRecord.runId,
      count: eligible.length,
      names: eligible.map((worker) => worker.name).slice(0, 10).join(","),
    });
  }
  const result = async (run: RunRecord, extra: Record<string, unknown> = {}) => {
    const claimed = await claimedBy(deps.database, run);
    return {
      runId: run.runId,
      workspaceId: run.workspaceId,
      status: run.status,
      assignmentId: created.assignmentId ?? null,
      assignmentStatus: run.assignmentStatus,
      dispatchedTo: claimed.workerName,
      workerId: claimed.workerId,
      requestedWorkerId: run.requestedWorkerId,
      ...extra,
    };
  };
  if (!args.wait) {
    deps.stdout(json(await result(runRecord)));
    return 0;
  }

  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const interval = deps.pollIntervalMs ?? 2_000;
  const deadline = now() + args.timeoutSeconds * 1_000;
  let last = "";
  for (;;) {
    // So the wait sees a queue timeout or a vanished worker.
    await maintain();
    const run = await store.getRun(workspace.id, runRecord.runId);
    if (!run) throw new OperatorCliError("run_not_found", 1, "the run disappeared (its workspace was deleted?)");
    const claimed = await claimedBy(deps.database, run);
    const key = `${run.status}|${run.assignmentStatus}|${claimed.workerId}`;
    if (key !== last) {
      last = key;
      log("flows_operator.run_status", {
        run_id: run.runId,
        status: run.status,
        assignment_status: run.assignmentStatus,
        worker_id: claimed.workerId,
        worker_name: claimed.workerName,
      });
    }
    if (TERMINAL_RUN_STATUSES.includes(run.status)) {
      deps.stdout(json(await result(run, {
        exitCode: run.exitCode,
        durationMs: run.durationMs,
        summary: run.summary,
        error: run.error,
        completedAt: run.completedAt,
      })));
      log("flows_operator.run_finished", { run_id: run.runId, status: run.status, exit_code: run.exitCode });
      return run.status === "completed" ? 0 : 1;
    }
    const remaining = deadline - now();
    if (remaining <= 0) {
      deps.stdout(json(await result(run, { timedOut: true })));
      log("flows_operator.wait_timeout", {
        run_id: run.runId,
        status: run.status,
        timeout_seconds: args.timeoutSeconds,
        hint: "the run keeps going; check it with the status command or stop it with cancel",
      });
      return 3;
    }
    await sleep(Math.min(interval, remaining));
  }
}
