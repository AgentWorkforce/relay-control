import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createFlowsStore } from "../src/flows/factory.js";
import {
  loadFlowsOperatorEnv,
  parseFlowsArgs,
  readLimited,
  runFlowsOperator,
  type FlowsArgs,
  type FlowsOperatorDeps,
} from "../src/flows-operator.js";
import { describeOperatorError, OperatorCliError } from "../src/operator-cli.js";
import { openQueue, seedTenant, startControlPlane, type Api } from "./flows-helpers.js";

const FLOW = `version: '1.0'
name: hello-operator
description: Deterministic smoke flow
swarm:
  pattern: pipeline
workflows:
  - name: main
    steps:
      - name: generate
        type: deterministic
        command: printf 'hello\\n'
`;

// Values that must never reach stdout or the logs.
const WORKSPACE_SECRET = "sk-workspace-SECRET";
const INTEGRATION_TOKEN = "gho_integration_SECRET";
const RELAYCAST_KEY = "rk_live_primary";

type Command = Exclude<FlowsArgs, { command: "help" }>;

async function setup(t: test.TestContext) {
  // The API process: its store merges the workspace environment into each
  // assignment payload at delivery, as with SELFHOST_INTERNAL_TOKEN set.
  const cp = await startControlPlane({
    runtimeEnvironment: async () => ({
      env: { ANTHROPIC_API_KEY: WORKSPACE_SECRET, WORKFORCE_INTEGRATION_GITHUB_TOKEN: INTEGRATION_TOKEN },
      secretEnvNames: ["ANTHROPIC_API_KEY", "WORKFORCE_INTEGRATION_GITHUB_TOKEN"],
      skipped: [],
      integrationErrors: [],
    }),
  });
  t.after(() => cp.stop());
  const tenant = await seedTenant(cp.api);
  // The command's own store, as another process builds it: the shared
  // factory over the same database, with no SELFHOST_INTERNAL_TOKEN.
  const operatorStore = createFlowsStore(cp.database, cp.config, {});
  const transcript: string[] = [];
  const run = async (argv: string[], overrides: Partial<FlowsOperatorDeps> = {}) => {
    const stdout: string[] = [];
    const logs: Array<{ event: string; fields: Record<string, unknown> }> = [];
    const args = parseFlowsArgs(argv);
    assert.notEqual(args.command, "help");
    let error: unknown;
    let exitCode: number | undefined;
    try {
      exitCode = await runFlowsOperator(args as Command, {
        store: operatorStore,
        database: cp.database,
        readStdin: async () => Buffer.alloc(0),
        stdout: (text) => stdout.push(text),
        log: (event, fields) => logs.push({ event, fields }),
        pollIntervalMs: 20,
        ...overrides,
      });
    } catch (caught) {
      error = caught;
      exitCode = describeOperatorError(caught).exitCode;
    }
    const out = stdout.join("");
    transcript.push(out, JSON.stringify(logs), error instanceof Error ? error.message : "");
    return { stdout: out, json: out ? JSON.parse(out) : undefined, logs, error, exitCode };
  };
  return { cp, tenant, run, transcript, operatorStore };
}

async function registerWorker(api: Api, ownerToken: string, name: string, tags: string[] = []) {
  const enrollment = await api("/api/v1/workers/enrollment-tokens", {
    method: "POST",
    token: ownerToken,
    body: { name, tags },
  });
  assert.equal(enrollment.status, 200);
  const registered = await api("/api/v1/workers/register", {
    method: "POST",
    body: { enrollmentToken: enrollment.body.token, name },
  });
  assert.equal(registered.status, 200);
  const { workerId, workerToken } = registered.body as { workerId: string; workerToken: string };
  assert.equal((await api(`/api/v1/workers/${workerId}/heartbeat`, { method: "POST", token: workerToken })).status, 200);
  return { workerId, workerToken };
}

function report(api: Api, worker: { workerId: string; workerToken: string }, runId: string, body: Record<string, unknown>) {
  return api(`/api/v1/workers/${worker.workerId}/assignments/${runId}/status`, {
    method: "POST",
    token: worker.workerToken,
    body,
  });
}

test("parses each command, both flag forms, repeated inputs and tags, and switches", () => {
  assert.deepEqual(parseFlowsArgs(["workspaces"]), { command: "workspaces" });
  assert.deepEqual(parseFlowsArgs(["help"]), { command: "help" });
  assert.deepEqual(parseFlowsArgs(["run", "--help"]), { command: "help" });
  assert.deepEqual(
    parseFlowsArgs([
      "run", "--workspace", "primary", "--file=-", "--input", "task=smoke", "--input=empty=", "--input", "eq=a=b",
      "--tag", "linux", "--tag=gpu", "--tag", "linux", "--worker", "w1", "--wait", "--timeout-seconds", "60",
    ]),
    {
      command: "run",
      workspace: "primary",
      source: { kind: "file", path: "-" },
      inputs: { task: "smoke", empty: "", eq: "a=b" },
      worker: "w1",
      tags: ["linux", "gpu"],
      wait: true,
      timeoutSeconds: 60,
    },
  );
  assert.deepEqual(
    parseFlowsArgs(["run", "--workspace", "w", "--file", "flows/hello.yml", "--name", "Hello"]),
    {
      command: "run",
      workspace: "w",
      source: { kind: "file", path: "flows/hello.yml", fileType: "yaml", name: "Hello" },
      inputs: {},
      tags: [],
      wait: false,
      timeoutSeconds: 1800,
    },
  );
  assert.deepEqual(
    (parseFlowsArgs(["run", "--workspace", "w", "--file", "flow.ts"]) as { source: unknown }).source,
    { kind: "file", path: "flow.ts", fileType: "ts" },
  );
  assert.deepEqual(
    (parseFlowsArgs(["run", "--workspace", "w", "--file", "-", "--file-type", "ts"]) as { source: unknown }).source,
    { kind: "file", path: "-", fileType: "ts" },
  );
  assert.deepEqual(
    (parseFlowsArgs(["run", "--workspace", "w", "--flow", "hello"]) as { source: unknown }).source,
    { kind: "flow", flow: "hello" },
  );
  assert.deepEqual(parseFlowsArgs(["runs", "--workspace", "w"]), { command: "runs", workspace: "w", limit: 20 });
  assert.deepEqual(
    parseFlowsArgs(["runs", "--workspace", "w", "--limit", "5", "--status", "failed"]),
    { command: "runs", workspace: "w", limit: 5, status: "failed" },
  );
  const id = randomUUID();
  assert.deepEqual(
    parseFlowsArgs(["status", "--workspace", "w", "--run", id]),
    { command: "status", workspace: "w", run: id, logs: false, logFile: "runner.log" },
  );
  assert.deepEqual(
    parseFlowsArgs(["status", "--workspace", "w", "--run", id, "--logs", "--log-file", "generate/agent.log"]),
    { command: "status", workspace: "w", run: id, logs: true, logFile: "generate/agent.log" },
  );
  assert.deepEqual(parseFlowsArgs(["cancel", "--workspace", "w", "--run", id]), { command: "cancel", workspace: "w", run: id });
  assert.deepEqual(parseFlowsArgs(["workers", "--workspace", "w"]), { command: "workers", workspace: "w" });
  assert.deepEqual(parseFlowsArgs(["flows", "--workspace", "w"]), { command: "flows", workspace: "w" });
});

test("usage errors exit 2 and never echo a stray value", () => {
  const id = randomUUID();
  const cases: Array<[string[], RegExp]> = [
    [[], /a command is required/],
    [["start"], /unknown command start/],
    [["sh_wrk_SECRETVALUE"], /^unknown command$/],
    [["run"], /--workspace is required/],
    [["run", "--workspace", "w"], /exactly one of --file or --flow/],
    [["run", "--workspace", "w", "--file", "a.yaml", "--flow", "f"], /exactly one of --file or --flow/],
    [["run", "--workspace", "w", "--file", "flow.json"], /--file-type/],
    [["run", "--workspace", "w", "--file", "-", "--file-type", "json"], /yaml or ts/],
    [["run", "--workspace", "w", "--flow", "f", "--name", "x"], /--name goes with --file/],
    [["run", "--workspace", "w", "--file", "-", "--name", "x".repeat(201)], /200 characters/],
    [["run", "--workspace", "w", "--file", "-", "--input", "SECRETVALUE"], /<key>=<value>/],
    [["run", "--workspace", "w", "--file", "-", "--input", "=SECRETVALUE"], /<key>=<value>/],
    [["run", "--workspace", "w", "--file", "-", "--input", "k=SECRETVALUE", "--input", "k=SECRETVALUE"], /--input k given more than once/],
    [["run", "--workspace", "w", "--file", "-", "--input", `k=${"SECRETVALUE".repeat(2_000)}`], /longer than/],
    [["run", "--workspace", "w", "--file", "-", "--tag", " "], /--tag must not be empty/],
    [["run", "--workspace", "w", "--file", "-", "--timeout-seconds", "5"], /needs --wait/],
    [["run", "--workspace", "w", "--file", "-", "--wait", "--timeout-seconds", "0"], /1 to 86400/],
    [["run", "--workspace", "w", "--file", "-", "--wait", "--timeout-seconds", "86401"], /1 to 86400/],
    [["run", "--workspace", "w", "--file", "-", "--wait=yes"], /--wait takes no value/],
    [["run", "--workspace", "w", "--file", "-", "--wait", "--wait"], /given more than once/],
    [["run", "--workspace", "w", "--file", "-", "--run", id], /run does not take --run/],
    [["runs", "--workspace", "w", "--limit", "101"], /1 to 100/],
    [["runs", "--workspace", "w", "--status", "done"], /--status must be one of/],
    [["status", "--workspace", "w"], /--run is required/],
    [["status", "--workspace", "w", "--run", "not-a-uuid"], /UUID/],
    [["status", "--workspace", "w", "--run", id, "--log-file", "x.log"], /needs --logs/],
    [["status", "--workspace", "w", "--run", id, "--logs", "--log-file", "../x.log"], /ending in \.log/],
    [["status", "--workspace", "w", "--run", id, "--logs", "--log-file", "code.tar.gz"], /ending in \.log/],
    [["cancel", "--workspace", "w"], /--run is required/],
    [["workers", "--workspace", "w", "--wait"], /workers does not take --wait/],
    [["workspaces", "--workspace", "w"], /workspaces does not take --workspace/],
    [["run", "--workspace", "w", "--file", "-", "SECRETVALUE"], /^unexpected positional argument$/],
    [["run", "--env-secret=SECRETVALUE"], /^unknown argument --env-secret$/],
  ];
  for (const [argv, message] of cases) {
    assert.throws(() => parseFlowsArgs(argv), (error: unknown) => {
      assert.ok(error instanceof OperatorCliError, argv.join(" "));
      assert.equal(error.exitCode, 2);
      assert.match(error.message, message, argv.join(" "));
      assert.doesNotMatch(error.message, /SECRETVALUE/);
      return true;
    });
  }
});

test("environment loading reads the API's configuration and names variables only", () => {
  assert.throws(() => loadFlowsOperatorEnv({}), (error: unknown) => error instanceof Error && /is required/.test(error.message));
  const complete = {
    DATABASE_URL: "postgres://control:dbpass@postgres/control",
    SELFHOST_PUBLIC_URL: "https://control.selfhosted.company",
    RELAYCAST_URL: "http://relaycast.relay.svc.cluster.local",
    RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
    SESSION_READ_API_URL: "http://reader.sessions.svc.cluster.local:8080",
    SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company",
    SESSION_READ_API_SECRET: "reader-control-secret-".repeat(2),
    RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32),
    SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
    SELFHOST_ENCRYPTION_KEY_ID: "test-key",
    SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
  };
  const loaded = loadFlowsOperatorEnv(complete);
  assert.equal(loaded.databaseUrl, complete.DATABASE_URL);
  assert.equal(loaded.flowsSelected, false, "flows is not selected by default");
  assert.equal(loadFlowsOperatorEnv({ ...complete, SELFHOST_FEATURES: "flows" }).flowsSelected, true);
  assert.equal(loadFlowsOperatorEnv({ ...complete, SELFHOST_FEATURES: "nope" }).flowsSelected, null);
  assert.throws(
    () => loadFlowsOperatorEnv({ ...complete, SELFHOST_ENCRYPTION_KEY: undefined }),
    (error: unknown) => error instanceof Error && /SELFHOST_ENCRYPTION_KEY/.test(error.message) && !error.message.includes("dbpass"),
  );
  // The Flows variables load through the same factory as the API's store.
  assert.throws(
    () => createFlowsStore({} as never, loaded.config, { SELFHOST_FLOWS_QUEUE_WAIT_MS: "5" }),
    /SELFHOST_FLOWS_QUEUE_WAIT_MS must be an integer/,
  );
});

test("an operator run is queued and dispatched to a registered worker like a route-created run", async (t) => {
  const { cp, tenant, run, transcript } = await setup(t);
  const worker = await registerWorker(cp.api, tenant.ownerToken, "w1");
  const queue = openQueue(cp.origin, worker.workerId, worker.workerToken);
  t.after(() => queue.close());
  await queue.ready;
  await queue.next("ping");

  const created = await run(
    ["run", "--workspace", "primary", "--file", "/flows/hello.yaml", "--input", "task=smoke"],
    { readFile: async (path) => { assert.equal(path, "/flows/hello.yaml"); return Buffer.from(FLOW); } },
  );
  assert.equal(created.error, undefined);
  assert.equal(created.exitCode, 0);
  const runId = created.json.runId as string;
  assert.equal(created.json.status, "pending");
  assert.equal(created.json.workspaceId, tenant.workspaceId);
  assert.match(created.json.assignmentId, /^[0-9a-f-]{36}$/);
  assert.equal(created.json.dispatchedTo, null, "queued: no worker has claimed it yet");
  assert.deepEqual(created.logs.map((entry) => entry.event), [
    "flows_operator.run_created",
    "flows_operator.inputs_recorded_only",
    "flows_operator.eligible_workers",
  ]);
  assert.equal(created.logs[2]!.fields.names, "w1");

  // The API process's queue stream claims it, exactly as a dashboard run.
  const assignment = await queue.next("assignment");
  assert.equal(assignment.data.runId, runId);
  assert.equal(assignment.data.workerId, worker.workerId);
  const payload = JSON.parse(assignment.data.workflowRef.value);
  assert.equal(payload.workflow, FLOW);
  assert.equal(payload.workflowFileName, "hello.yaml");
  assert.equal(payload.relaycastApiKey, RELAYCAST_KEY);
  // Workspace env vars and integration tokens are merged at delivery by the
  // API's store: the command needs no SELFHOST_INTERNAL_TOKEN of its own.
  assert.equal(payload.envSecrets.ANTHROPIC_API_KEY, WORKSPACE_SECRET);
  assert.equal(payload.envSecrets.WORKFORCE_INTEGRATION_GITHUB_TOKEN, INTEGRATION_TOKEN);

  // A route-created run of the same workflow gets the same payload shape.
  const viaRoute = await cp.api("/api/v1/workflows/run", {
    method: "POST",
    token: tenant.memberToken,
    body: { workflow: FLOW, fileType: "yaml", workflowFileName: "hello.yaml", inputs: { task: "smoke" } },
  });
  assert.equal(viaRoute.status, 201);
  assert.equal((await report(cp.api, worker, runId, { phase: "completed", exitCode: 0 })).status, 200);
  const routeAssignment = await queue.next("assignment");
  assert.equal(routeAssignment.data.runId, viaRoute.body.runId);
  const routePayload = JSON.parse(routeAssignment.data.workflowRef.value);
  assert.deepEqual(Object.keys(payload).sort(), Object.keys(routePayload).sort());
  assert.deepEqual(
    { ...payload, runId: undefined },
    { ...routePayload, runId: undefined },
    "identical apart from the run id",
  );

  // The dashboard sees it, with trigger "operator" and no creating user.
  const viewed = await cp.api(`/api/v1/workflows/runs/${runId}`, { token: tenant.memberToken });
  assert.equal(viewed.body.trigger, "operator");
  assert.equal(viewed.body.createdBy, null);
  assert.deepEqual(viewed.body.inputs, { task: "smoke" });
  assert.equal(viewed.body.status, "completed");
  assert.equal(viewed.body.workerName, "w1");
  const events = await cp.api(`/api/v1/workflows/runs/${runId}/events`, { token: tenant.memberToken });
  const routeEvents = await cp.api(`/api/v1/workflows/runs/${viaRoute.body.runId}/events`, { token: tenant.memberToken });
  assert.deepEqual(
    events.body.events.map((event: { eventType: string }) => event.eventType).slice(0, 3),
    routeEvents.body.events.map((event: { eventType: string }) => event.eventType).slice(0, 3),
  );

  // runs and status from the command.
  const runs = await run(["runs", "--workspace", tenant.workspaceId, "--limit", "1"]);
  assert.equal(runs.json.runs.length, 1);
  assert.equal(runs.json.totalRuns, 2);
  const status = await run(["status", "--workspace", "primary", "--run", runId]);
  assert.equal(status.json.run.status, "completed");
  assert.equal(status.json.run.trigger, "operator");
  assert.equal(status.json.run.hasEnvSecrets, false);
  assert.equal(status.json.worker.name, "w1");
  assert.equal(status.json.worker.status, "online");
  assert.equal(status.json.steps.source, "declared");
  assert.deepEqual(status.json.steps.steps.map((step: { stepName: string }) => step.stepName), ["generate"]);
  assert.ok(status.json.events.some((event: { eventType: string }) => event.eventType === "run.assigned"));
  const workers = await run(["workers", "--workspace", "primary"]);
  assert.equal(workers.json.workers[0].name, "w1");

  for (const secret of [WORKSPACE_SECRET, INTEGRATION_TOKEN, RELAYCAST_KEY, worker.workerToken, "sh_wrk_"]) {
    assert.ok(!transcript.join("\n").includes(secret), `no ${secret.slice(0, 8)}… in stdout or logs`);
  }
});

test("run --wait exits 0 on completed, 1 on failed or cancelled, 3 on timeout", async (t) => {
  const { cp, tenant, run, transcript } = await setup(t);
  const worker = await registerWorker(cp.api, tenant.ownerToken, "w1");
  const queue = openQueue(cp.origin, worker.workerId, worker.workerToken);
  t.after(() => queue.close());
  await queue.ready;

  // The worker finishes the run while the command waits.
  const drive = (body: Record<string, unknown>) => {
    let runId: string | undefined;
    let done = false;
    return {
      sleep: async (ms: number) => {
        if (!done) {
          const assignment = await queue.next("assignment");
          runId = assignment.data.runId;
          await report(cp.api, worker, runId!, { phase: "running" });
          await report(cp.api, worker, runId!, body);
          done = true;
        }
        await new Promise((resolve) => setTimeout(resolve, ms));
      },
      get runId() {
        return runId;
      },
    };
  };
  const stdin = async () => Buffer.from(FLOW);

  const completed = drive({ phase: "completed", exitCode: 0, durationMs: 42, summary: "ok" });
  const ok = await run(["run", "--workspace", "primary", "--file", "-", "--wait"], { readStdin: stdin, sleep: completed.sleep });
  assert.equal(ok.error, undefined);
  assert.equal(ok.exitCode, 0);
  assert.equal(ok.json.runId, completed.runId);
  assert.equal(ok.json.status, "completed");
  assert.equal(ok.json.dispatchedTo, "w1");
  assert.equal(ok.json.workerId, worker.workerId);
  assert.equal(ok.json.exitCode, 0);
  const statuses = ok.logs.filter((entry) => entry.event === "flows_operator.run_status").map((entry) => entry.fields.status);
  assert.equal(statuses.at(-1), "completed");
  assert.equal(ok.logs.at(-1)!.event, "flows_operator.run_finished");

  const failed = drive({ phase: "failed", exitCode: 1, error: "step generate failed" });
  const bad = await run(["run", "--workspace", "primary", "--file", "-", "--wait"], { readStdin: stdin, sleep: failed.sleep });
  assert.equal(bad.error, undefined);
  assert.equal(bad.exitCode, 1);
  assert.equal(bad.json.status, "failed");
  assert.equal(bad.json.error, "step generate failed");

  // Timeout: no worker can claim it (it asks for a tag nobody has); the run keeps going.
  let clock = 0;
  const timedOut = await run(
    ["run", "--workspace", "primary", "--file", "-", "--tag", "gpu", "--wait", "--timeout-seconds", "5"],
    { readStdin: stdin, pollIntervalMs: 1_000, now: () => clock, sleep: async (ms) => { clock += ms; } },
  );
  assert.equal(timedOut.exitCode, 3);
  assert.equal(timedOut.json.timedOut, true);
  assert.equal(timedOut.json.status, "pending");
  assert.ok(timedOut.logs.some((entry) => entry.event === "flows_operator.no_online_worker"));
  assert.equal(timedOut.logs.at(-1)!.event, "flows_operator.wait_timeout");
  const pendingId = timedOut.json.runId as string;
  assert.equal((await run(["status", "--workspace", "primary", "--run", pendingId])).json.run.status, "pending");

  // Cancelled while waiting: exit 1.
  const cancelling = await run(
    ["run", "--workspace", "primary", "--file", "-", "--tag", "gpu", "--wait"],
    {
      readStdin: stdin,
      sleep: async () => {
        const runs = await run(["runs", "--workspace", "primary", "--status", "pending"]);
        for (const entry of runs.json.runs as Array<{ runId: string }>) {
          await run(["cancel", "--workspace", "primary", "--run", entry.runId]);
        }
      },
    },
  );
  assert.equal(cancelling.exitCode, 1);
  assert.equal(cancelling.json.status, "cancelled");
  assert.equal(cancelling.json.error, "Cancelled by operator");

  // A queue entry past its deadline fails the waited run (queue-timeout): exit 1.
  const expiring = await run(
    ["run", "--workspace", "primary", "--file", "-", "--tag", "gpu", "--wait"],
    {
      readStdin: stdin,
      sleep: async () => {
        await cp.database.query("UPDATE work_assignments SET queue_deadline = now() - interval '1 second' WHERE status = 'queued'");
      },
    },
  );
  assert.equal(expiring.exitCode, 1);
  assert.equal(expiring.json.status, "failed");
  assert.equal(expiring.json.error, "queue-timeout");

  assert.ok(!transcript.join("\n").includes(WORKSPACE_SECRET));
  assert.ok(!transcript.join("\n").includes(worker.workerToken));
});

test("runs are scoped to the resolved workspace: no reading or cancelling another workspace's run", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const created = await run(["run", "--workspace", "other", "--file", "-"], { readStdin: async () => Buffer.from(FLOW) });
  assert.equal(created.exitCode, 0);
  assert.equal(created.json.workspaceId, tenant.otherWorkspaceId);
  assert.ok(created.logs.some((entry) => entry.event === "flows_operator.no_online_worker"), "warns when nothing can claim it");
  const runId = created.json.runId as string;

  const status = await run(["status", "--workspace", "primary", "--run", runId]);
  assert.ok(status.error instanceof OperatorCliError);
  assert.equal(status.error.code, "run_not_found");
  assert.equal(status.exitCode, 1);
  assert.equal(status.stdout, "");
  const cancel = await run(["cancel", "--workspace", "primary", "--run", runId]);
  assert.equal(cancel.exitCode, 1);
  assert.equal((cancel.error as OperatorCliError).code, "run_not_found");
  assert.equal((await run(["runs", "--workspace", "primary"])).json.runs.length, 0);
  // The dashboard of the primary workspace does not see it either.
  assert.equal((await cp.api(`/api/v1/workflows/runs/${runId}`, { token: tenant.memberToken })).status, 404);

  // In its own workspace: visible and cancellable, once.
  assert.equal((await run(["runs", "--workspace", "other"])).json.runs[0].runId, runId);
  const cancelled = await run(["cancel", "--workspace", tenant.otherWorkspaceId, "--run", runId]);
  assert.deepEqual(cancelled.json, { runId, status: "cancelled" });
  const again = await run(["cancel", "--workspace", "other", "--run", runId]);
  assert.equal(again.exitCode, 2);
  assert.equal(describeOperatorError(again.error).fields.code, "run_already_terminal");
  const unknown = await run(["status", "--workspace", "other", "--run", randomUUID()]);
  assert.equal(unknown.exitCode, 1);

  // Workspace references: missing exits 1, ambiguous exits 2 and creates nothing.
  const missing = await run(["run", "--workspace", "nope", "--file", "-"], { readStdin: async () => Buffer.from(FLOW) });
  assert.equal(missing.exitCode, 1);
  assert.equal((missing.error as OperatorCliError).code, "workspace_not_found");
  await cp.database.query("UPDATE workspaces SET name = 'Primary' WHERE id = $1", [tenant.otherWorkspaceId]);
  const ambiguous = await run(["run", "--workspace", "primary", "--file", "-"], { readStdin: async () => Buffer.from(FLOW) });
  assert.equal(ambiguous.exitCode, 2);
  assert.equal((ambiguous.error as OperatorCliError).code, "workspace_ambiguous");
  const count = await cp.database.query<{ n: number }>("SELECT count(*)::int AS n FROM workflow_runs");
  assert.equal(count.rows[0]!.n, 1);
});

test("run --flow takes a saved flow by id or name; --worker pins the run", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const saved = await cp.api("/api/v1/flows", {
    method: "POST",
    token: tenant.memberToken,
    body: { name: "Hello Operator", source: FLOW },
  });
  assert.equal(saved.status, 201);
  const flowId = saved.body.flow.id as string;
  const listed = await run(["flows", "--workspace", "primary"]);
  assert.deepEqual(listed.json.flows.map((flow: { id: string; name: string }) => [flow.id, flow.name]), [[flowId, "Hello Operator"]]);

  for (const reference of [flowId, "Hello Operator", "hello operator"]) {
    const created = await run(["run", "--workspace", "primary", "--flow", reference]);
    assert.equal(created.exitCode, 0, reference);
    const viewed = await cp.api(`/api/v1/workflows/runs/${created.json.runId}`, { token: tenant.memberToken });
    assert.equal(viewed.body.flowId, flowId);
    assert.equal(viewed.body.workflowName, "Hello Operator");
  }
  const missingFlow = await run(["run", "--workspace", "primary", "--flow", "nope"]);
  assert.equal(missingFlow.exitCode, 1);
  assert.equal((missingFlow.error as OperatorCliError).code, "flow_not_found");
  const otherWorkspace = await run(["run", "--workspace", "other", "--flow", flowId]);
  assert.equal(otherWorkspace.exitCode, 1, "a flow of another workspace is not found");

  const worker = await registerWorker(cp.api, tenant.ownerToken, "pinned");
  const pinned = await run(["run", "--workspace", "primary", "--flow", flowId, "--worker", "pinned"]);
  assert.equal(pinned.exitCode, 0);
  // Pinned but not claimed: no worker has it yet.
  assert.equal(pinned.json.dispatchedTo, null);
  assert.equal(pinned.json.workerId, null);
  assert.equal(pinned.json.requestedWorkerId, worker.workerId);
  const pinnedStatus = await run(["status", "--workspace", "primary", "--run", pinned.json.runId]);
  assert.equal(pinnedStatus.json.run.requestedWorkerId, worker.workerId);
  const byId = await run(["run", "--workspace", "primary", "--flow", flowId, "--worker", worker.workerId]);
  assert.equal(byId.exitCode, 0);
  const noWorker = await run(["run", "--workspace", "primary", "--flow", flowId, "--worker", "ghost"]);
  assert.equal(noWorker.exitCode, 1);
  assert.equal(describeOperatorError(noWorker.error).fields.code, "worker_not_found");
  // A worker whose name looks like a UUID resolves by name.
  const uuidName = randomUUID();
  const uuidNamed = await registerWorker(cp.api, tenant.ownerToken, uuidName);
  const byUuidName = await run(["run", "--workspace", "primary", "--flow", flowId, "--worker", uuidName]);
  assert.equal(byUuidName.exitCode, 0);
  assert.equal(byUuidName.json.requestedWorkerId, uuidNamed.workerId);
  // A worker of another workspace is not found.
  const elsewhere = await run(["run", "--workspace", "other", "--flow", flowId, "--worker", worker.workerId]);
  assert.equal(elsewhere.exitCode, 1);
});

test("files and stdin: refuses a terminal, empty or oversized input, and reads a real file", async (t) => {
  const { cp, run } = await setup(t);
  const tty = await run(["run", "--workspace", "primary", "--file", "-"], {
    stdinIsTty: true,
    readStdin: async () => assert.fail("a terminal is never read"),
  });
  assert.equal(tty.exitCode, 2);
  assert.match((tty.error as Error).message, /kubectl exec -i, never -t/);
  const empty = await run(["run", "--workspace", "primary", "--file", "-"]);
  assert.equal(empty.exitCode, 2);
  assert.match((empty.error as Error).message, /stdin is empty \(pass -i/);
  await assert.rejects(
    readLimited(Readable.from([Buffer.alloc(200 * 1024), Buffer.alloc(100 * 1024)])),
    (error: unknown) => error instanceof OperatorCliError && error.code === "workflow_too_large",
  );
  assert.equal((await readLimited(Readable.from(["a", Buffer.from("b")]))).toString(), "ab");

  const directory = await mkdtemp(join(tmpdir(), "flows-operator-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, "smoke.yml");
  await writeFile(path, FLOW);
  const fromFile = await run(["run", "--workspace", "primary", "--file", path, "--name", "Smoke test"]);
  assert.equal(fromFile.exitCode, 0);
  const row = await cp.database.query<{ workflow: string; workflow_name: string; workflow_file_name: string; trigger: string; created_by: string | null }>(
    "SELECT workflow, workflow_name, workflow_file_name, trigger, created_by FROM workflow_runs WHERE id = $1",
    [fromFile.json.runId],
  );
  assert.deepEqual(row.rows[0], {
    workflow: FLOW,
    workflow_name: "Smoke test",
    workflow_file_name: "smoke.yaml",
    trigger: "operator",
    created_by: null,
  });
  const missing = await run(["run", "--workspace", "primary", "--file", join(directory, "missing.yaml")]);
  assert.equal(missing.exitCode, 2);
  assert.equal((missing.error as Error).message, "--file could not be read (ENOENT)");
  const big = join(directory, "big.yaml");
  await writeFile(big, `# ${"x".repeat(256 * 1024)}\n`);
  const tooBig = await run(["run", "--workspace", "primary", "--file", big]);
  assert.equal((tooBig.error as OperatorCliError).code, "workflow_too_large");
});

test("status --logs prints the run's log; Flows not selected refuses run", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const worker = await registerWorker(cp.api, tenant.ownerToken, "w1");
  const queue = openQueue(cp.origin, worker.workerId, worker.workerToken);
  t.after(() => queue.close());
  await queue.ready;
  const created = await run(["run", "--workspace", "primary", "--file", "-"], { readStdin: async () => Buffer.from(FLOW) });
  const runId = created.json.runId as string;
  await queue.next("assignment");
  for (const [key, body] of [["runner.log", "[step] generate started\n"], ["generate/agent.log", "agent says hi\n"]]) {
    const put = await cp.api(`/api/v1/workers/${worker.workerId}/assignments/${runId}/storage/${key}`, {
      method: "PUT",
      token: worker.workerToken,
      raw: body,
      headers: { "content-type": "text/plain" },
    });
    assert.equal(put.status, 200);
  }
  const withLogs = await run(["status", "--workspace", "primary", "--run", runId, "--logs"]);
  assert.equal(withLogs.json.logs.file, "runner.log");
  assert.equal(withLogs.json.logs.available, true);
  assert.equal(withLogs.json.logs.content, "[step] generate started\n");
  assert.deepEqual(withLogs.json.logs.logFiles.sort(), ["generate/agent.log", "runner.log"]);
  const stepLog = await run(["status", "--workspace", "primary", "--run", runId, "--logs", "--log-file", "generate/agent.log"]);
  assert.equal(stepLog.json.logs.content, "agent says hi\n");
  const absent = await run(["status", "--workspace", "primary", "--run", runId, "--logs", "--log-file", "none.log"]);
  assert.equal(absent.json.logs.available, false);
  assert.equal((await run(["status", "--workspace", "primary", "--run", runId])).json.logs, undefined);

  const refused = await run(["run", "--workspace", "primary", "--file", "-"], {
    flowsSelected: false,
    readStdin: async () => Buffer.from(FLOW),
  });
  assert.equal(refused.exitCode, 2);
  assert.equal((refused.error as OperatorCliError).code, "feature_not_enabled");
  // With Flows left out the listings stay read-only: no queue maintenance.
  const queued = await run(["run", "--workspace", "primary", "--file", "-", "--tag", "gpu", "--input", "task=x"], {
    readStdin: async () => Buffer.from(FLOW),
  });
  assert.ok(queued.logs.some((entry) => entry.event === "flows_operator.inputs_recorded_only"));
  await cp.database.query("UPDATE work_assignments SET queue_deadline = now() - interval '1 second' WHERE run_id = $1", [queued.json.runId]);
  for (const argv of [["runs", "--workspace", "primary"], ["workers", "--workspace", "primary"], ["status", "--workspace", "primary", "--run", queued.json.runId]]) {
    const read = await run(argv, { flowsSelected: false });
    assert.equal(read.exitCode, 0);
    assert.equal(read.logs[0]!.event, "flows_operator.flows_not_selected");
  }
  assert.equal((await run(["status", "--workspace", "primary", "--run", queued.json.runId], { flowsSelected: false })).json.run.status, "pending");
  // With Flows selected, status alone records the queue timeout.
  const expired = await run(["status", "--workspace", "primary", "--run", queued.json.runId]);
  assert.equal(expired.json.run.status, "failed");
  assert.equal(expired.json.run.error, "queue-timeout");
});

test("the CLI binary prints usage on stderr, and config and database errors exit 2 with no secret", () => {
  const cli = fileURLToPath(new URL("../src/flows-operator-cli.ts", import.meta.url));
  const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" };
  const help = spawnSync(process.execPath, ["--import", "tsx", cli, "--help"], { env, encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.equal(help.stdout, "");
  assert.match(help.stderr, /agent-relay-selfhost-flows/);

  const noConfig = spawnSync(process.execPath, ["--import", "tsx", cli, "runs", "--workspace", "primary"], { env, encoding: "utf8" });
  assert.equal(noConfig.status, 2);
  assert.equal(noConfig.stdout, "");
  assert.match(noConfig.stderr, /"event":"flows_operator.usage_error".*is required/);

  const badArg = spawnSync(process.execPath, ["--import", "tsx", cli, "run", "--input", "SECRETVALUE"], { env, encoding: "utf8" });
  assert.equal(badArg.status, 2);
  assert.doesNotMatch(badArg.stderr, /SECRETVALUE/);

  // A complete environment with an unreachable database: the error is a code, never the URL's password.
  const complete = {
    ...env,
    DATABASE_URL: "postgres://control:dbpass-SECRET@127.0.0.1:1/control",
    SELFHOST_PUBLIC_URL: "https://control.selfhosted.company",
    RELAYCAST_URL: "http://relaycast.relay.svc.cluster.local",
    RELAYCAST_PUBLIC_URL: "https://relaycast.selfhosted.company",
    SESSION_READ_API_URL: "http://reader.sessions.svc.cluster.local:8080",
    SESSION_READ_API_PUBLIC_URL: "https://history.selfhosted.company",
    SESSION_READ_API_SECRET: "reader-control-secret-".repeat(2),
    RELAYCONTROL_INTROSPECT_SECRET: "i".repeat(32),
    SELFHOST_BOOTSTRAP_TOKEN: "b".repeat(32),
    SELFHOST_ENCRYPTION_KEY_ID: "test-key",
    SELFHOST_ENCRYPTION_KEY: "00".repeat(32),
    SELFHOST_FEATURES: "flows",
  };
  const unreachable = spawnSync(process.execPath, ["--import", "tsx", cli, "workspaces"], { env: complete, encoding: "utf8", timeout: 30_000 });
  assert.equal(unreachable.status, 2);
  assert.equal(unreachable.stdout, "");
  assert.match(unreachable.stderr, /"event":"flows_operator.error"/);
  assert.doesNotMatch(unreachable.stderr, /dbpass-SECRET|reader-control-secret|iiiiiiii/);

  const badFlowsEnv = spawnSync(process.execPath, ["--import", "tsx", cli, "workspaces"], {
    env: { ...complete, SELFHOST_FLOWS_STORAGE: "s3" },
    encoding: "utf8",
  });
  assert.equal(badFlowsEnv.status, 2);
  assert.match(badFlowsEnv.stderr, /SELFHOST_FLOWS_STORAGE must be postgres or gcs/);
});
