import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { hashSecret } from "../src/crypto.js";
import { ENROLLMENT_TOKEN_PREFIX } from "../src/flows/store.js";
import {
  describeEnrollmentError,
  EnrollmentCliError,
  loadEnrollmentEnv,
  parseEnrollmentArgs,
  runWorkerEnrollment,
  type EnrollmentArgs,
  type EnrollmentDeps,
} from "../src/worker-enrollment.js";
import { seedTenant, startControlPlane } from "./flows-helpers.js";

const PUBLIC_URL = "https://control.selfhosted.company";
type Command = Exclude<EnrollmentArgs, { command: "help" }>;

async function setup(t: test.TestContext) {
  const cp = await startControlPlane();
  t.after(() => cp.stop());
  const tenant = await seedTenant(cp.api);
  const run = async (argv: string[], overrides: Partial<EnrollmentDeps> = {}) => {
    const stdout: string[] = [];
    const logs: Array<{ event: string; fields: Record<string, unknown> }> = [];
    const args = parseEnrollmentArgs(argv);
    assert.notEqual(args.command, "help");
    let error: unknown;
    try {
      await runWorkerEnrollment(args as Command, {
        database: cp.database,
        defaultTtlMs: 3_600_000,
        publicBaseUrl: () => PUBLIC_URL,
        stdout: (text) => stdout.push(text),
        log: (event, fields) => logs.push({ event, fields }),
        ...overrides,
      });
    } catch (caught) {
      error = caught;
    }
    return { stdout: stdout.join(""), logs, error };
  };
  return { cp, tenant, run };
}

test("parses each command, both flag forms and repeated tags", () => {
  assert.deepEqual(parseEnrollmentArgs(["workspaces"]), { command: "workspaces" });
  assert.deepEqual(parseEnrollmentArgs(["create", "--help"]), { command: "help" });
  assert.deepEqual(parseEnrollmentArgs(["help"]), { command: "help" });
  assert.deepEqual(
    parseEnrollmentArgs([
      "create", "--workspace", "primary", "--name=w1", "--tag", "linux", "--tag=gpu", "--tag", "linux",
      "--expires-in-minutes", "30",
    ]),
    { command: "create", workspace: "primary", name: "w1", tags: ["linux", "gpu"], expiresInMinutes: 30, output: "token" },
  );
  assert.deepEqual(
    parseEnrollmentArgs(["create", "--workspace", "primary", "--output", "json"]),
    { command: "create", workspace: "primary", tags: [], output: "json" },
  );
  assert.deepEqual(parseEnrollmentArgs(["list", "--workspace", "primary"]), { command: "list", workspace: "primary" });
  const id = randomUUID();
  assert.deepEqual(
    parseEnrollmentArgs(["revoke", "--workspace", "primary", "--id", id]),
    { command: "revoke", workspace: "primary", id },
  );
});

test("usage errors exit 2 and never echo a stray value", () => {
  const cases: Array<[string[], RegExp]> = [
    [[], /a command is required/],
    [["mint"], /unknown command mint/],
    [["sh_wrk_enr_SECRETVALUE"], /^unknown command$/],
    [["create"], /--workspace is required/],
    [["create", "--workspace"], /--workspace needs a value/],
    [["create", "--workspace", "a", "--workspace", "b"], /given more than once/],
    [["create", "--workspace", "a", "--expires-in-minutes", "0"], /1 to 10080/],
    [["create", "--workspace", "a", "--expires-in-minutes", "10081"], /1 to 10080/],
    [["create", "--workspace", "a", "--expires-in-minutes", "1.5"], /1 to 10080/],
    [["create", "--workspace", "a", "--output", "yaml"], /token or json/],
    [["create", "--workspace", "a", "--name", "   "], /--name must not be empty/],
    [["create", "--workspace", "a", "--name", "x".repeat(129)], /128 characters/],
    [["create", "--workspace", "a", "--id", randomUUID()], /create does not take --id/],
    [["list", "--workspace", "a", "--name", "w"], /list does not take --name/],
    [["workspaces", "--workspace", "a"], /workspaces does not take --workspace/],
    [["revoke", "--workspace", "a"], /--id is required/],
    [["revoke", "--workspace", "a", "--id", "not-a-uuid"], /UUID/],
    [["create", "--workspace", "a", "sh_wrk_enr_SECRETVALUE"], /^unexpected positional argument$/],
    [["create", "--token=sh_wrk_enr_SECRETVALUE"], /^unknown argument --token$/],
  ];
  for (const [argv, message] of cases) {
    assert.throws(() => parseEnrollmentArgs(argv), (error: unknown) => {
      assert.ok(error instanceof EnrollmentCliError, `${argv.join(" ")}`);
      assert.equal(error.exitCode, 2);
      assert.match(error.message, message, argv.join(" "));
      assert.doesNotMatch(error.message, /SECRETVALUE/);
      return true;
    });
  }
});

test("environment errors name variables only", () => {
  assert.throws(() => loadEnrollmentEnv({}), /DATABASE_URL is required/);
  assert.throws(
    () => loadEnrollmentEnv({ DATABASE_URL: "postgres://u:dbpass@h/db", SELFHOST_FLOWS_ENROLLMENT_TTL_MS: "5" }),
    (error: unknown) => error instanceof Error && /SELFHOST_FLOWS_ENROLLMENT_TTL_MS/.test(error.message) && !error.message.includes("dbpass"),
  );
  const env = loadEnrollmentEnv({ DATABASE_URL: "postgres://u:dbpass@h/db", SELFHOST_FEATURES: "usage" });
  assert.equal(env.defaultTtlMs, 3_600_000);
  assert.equal(env.flowsSelected, false);
  assert.throws(() => env.publicBaseUrl(), /SELFHOST_PUBLIC_URL is required/);
  assert.equal(loadEnrollmentEnv({ DATABASE_URL: "x", SELFHOST_FEATURES: "flows" }).flowsSelected, true);
  assert.equal(loadEnrollmentEnv({ DATABASE_URL: "x", SELFHOST_FEATURES: "nope" }).flowsSelected, null);
});

test("create prints only the raw token on stdout, and the token registers a worker", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const created = await run(["create", "--workspace", "primary", "--name", "w1", "--tag", "linux"]);
  assert.equal(created.error, undefined);
  const token = created.stdout;
  assert.match(token, new RegExp(`^${ENROLLMENT_TOKEN_PREFIX}[A-Za-z0-9_-]+$`), "stdout is the token alone, no newline when piped");

  // Stored hashed, in the resolved workspace, with no creating user.
  const stored = await cp.database.query<{ workspace_id: string; token_hash: string; created_by: string | null; tags: unknown; name: string }>(
    "SELECT workspace_id, token_hash, created_by, tags, name FROM worker_enrollment_tokens",
  );
  assert.equal(stored.rows.length, 1);
  assert.equal(stored.rows[0]!.workspace_id, tenant.workspaceId);
  assert.equal(stored.rows[0]!.token_hash, hashSecret(token));
  assert.equal(stored.rows[0]!.created_by, null);
  assert.equal(stored.rows[0]!.name, "w1");

  // Logs (stderr in the CLI) carry ids, never the token.
  assert.deepEqual(created.logs.map((entry) => entry.event), ["worker_enrollment.created"]);
  assert.doesNotMatch(JSON.stringify(created.logs), new RegExp(token));
  assert.doesNotMatch(JSON.stringify(created.logs), /sh_wrk_enr_/);

  // A terminal gets a trailing newline.
  const tty = await run(["create", "--workspace", "primary"], { stdoutIsTty: true });
  assert.match(tty.stdout, /^sh_wrk_enr_\S+\n$/);

  // The operator-minted token registers through the existing worker route.
  const registered = await cp.api("/api/v1/workers/register", {
    method: "POST",
    body: { enrollmentToken: token, name: "w1", hostInfo: { hostname: "box" } },
  });
  assert.equal(registered.status, 200);
  assert.match(registered.body.workerToken, /^sh_wrk_(?!enr_)/);
  const workers = await cp.api("/api/v1/workers", { token: tenant.ownerToken });
  assert.equal(workers.body.workers.length, 1);
  assert.equal(workers.body.workers[0].name, "w1");
  assert.deepEqual(workers.body.workers[0].tags, ["linux"]);
  assert.equal(workers.body.workers[0].registeredBy, null);
  const reused = await cp.api("/api/v1/workers/register", {
    method: "POST",
    body: { enrollmentToken: token, name: "w2" },
  });
  assert.equal(reused.status, 401, "single use");

  // The dashboard lists it as used, like a dashboard-minted token.
  const listed = await cp.api("/api/v1/workers/enrollment-tokens", { token: tenant.ownerToken });
  const row = listed.body.tokens.find((entry: { name: string | null }) => entry.name === "w1");
  assert.equal(row.status, "used");
  assert.equal(row.createdBy, null);
});

test("create --output json mirrors the HTTP response and honours the expiry", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const before = Date.now();
  const created = await run([
    "create", "--workspace", tenant.workspaceId, "--name", "w9", "--expires-in-minutes", "15", "--output", "json",
  ]);
  assert.equal(created.error, undefined);
  const body = JSON.parse(created.stdout);
  assert.deepEqual(Object.keys(body).sort(), [
    "cloudUrl", "createdAt", "expiresAt", "id", "registerCommand", "startCommand", "token",
  ]);
  assert.equal(body.cloudUrl, PUBLIC_URL);
  assert.equal(
    body.registerCommand,
    `agent-relay cloud worker register --token ${body.token} --name w9 --base-url ${PUBLIC_URL}`,
  );
  assert.equal(body.startCommand, `agent-relay cloud worker start --name w9 --base-url ${PUBLIC_URL}`);
  const ttl = Date.parse(body.expiresAt) - before;
  assert.ok(ttl > 14 * 60_000 && ttl <= 15 * 60_000 + 5_000, `ttl ${ttl}`);
  assert.doesNotMatch(JSON.stringify(created.logs), new RegExp(body.token));

  // The dashboard route answers with the same shape.
  const viaRoute = await cp.api("/api/v1/workers/enrollment-tokens", {
    method: "POST",
    token: tenant.ownerToken,
    body: { name: "w9" },
  });
  assert.equal(viaRoute.status, 200);
  assert.deepEqual(Object.keys(viaRoute.body).sort(), Object.keys(body).sort());
  assert.equal(viaRoute.body.startCommand, body.startCommand);
});

test("create --output json shell-quotes a worker name so the commands paste as written", async (t) => {
  const { tenant, run } = await setup(t);
  const name = "Build Worker's $HOME";
  const minted = await run(["create", "--workspace", tenant.workspaceId, "--name", name, "--output", "json"]);
  assert.equal(minted.error, undefined);
  const body = JSON.parse(minted.stdout);
  for (const command of [body.registerCommand, body.startCommand] as string[]) {
    // Let sh split the command exactly as a pasted line would be split.
    const split = spawnSync("sh", ["-c", `set -- ${command}; printf '%s\\0' "$@"`], { encoding: "utf8" });
    assert.equal(split.status, 0, split.stderr);
    const argv = split.stdout.split("\0").slice(0, -1);
    assert.equal(argv[argv.indexOf("--name") + 1], name);
    assert.equal(argv[argv.indexOf("--base-url") + 1], PUBLIC_URL);
  }
});

test("create --output json without SELFHOST_PUBLIC_URL is a config error and mints nothing", async (t) => {
  const { cp, run } = await setup(t);
  const result = await run(["create", "--workspace", "primary", "--output", "json"], {
    publicBaseUrl: () => {
      throw new Error("SELFHOST_PUBLIC_URL is required");
    },
  });
  assert.ok(result.error instanceof EnrollmentCliError);
  assert.equal(result.error.exitCode, 2);
  assert.equal(result.stdout, "");
  const count = await cp.database.query<{ n: number }>("SELECT count(*)::int AS n FROM worker_enrollment_tokens");
  assert.equal(count.rows[0]!.n, 0);
});

test("create warns on stderr when Flows is not selected", async (t) => {
  const { run } = await setup(t);
  const result = await run(["create", "--workspace", "primary"], { flowsSelected: false });
  assert.equal(result.error, undefined);
  assert.deepEqual(result.logs.map((entry) => entry.event), [
    "worker_enrollment.flows_not_selected",
    "worker_enrollment.created",
  ]);
  assert.match(result.stdout, /^sh_wrk_enr_/);
});

test("workspaces lists ids and names; references resolve by id, slug or name", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const listed = await run(["workspaces"]);
  const { workspaces } = JSON.parse(listed.stdout);
  assert.deepEqual(
    workspaces.map((workspace: { id: string; name: string }) => [workspace.name, workspace.id]).sort(),
    [["other", tenant.otherWorkspaceId], ["primary", tenant.workspaceId]].sort(),
  );
  assert.equal(workspaces[0].organizationName, "Acme");

  await cp.database.query("UPDATE workspaces SET slug = 'prod-ws' WHERE id = $1", [tenant.otherWorkspaceId]);
  for (const reference of [tenant.otherWorkspaceId, tenant.otherWorkspaceId.toUpperCase(), "prod-ws", "PROD-WS", "Other"]) {
    const result = await run(["list", "--workspace", reference]);
    assert.equal(result.error, undefined, reference);
    assert.equal(result.logs[0]!.fields.workspace_id, tenant.otherWorkspaceId, reference);
  }
});

test("a workspace that does not resolve exits 1; an ambiguous one exits 2 with the candidate ids", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const missing = await run(["create", "--workspace", "nope"]);
  assert.ok(missing.error instanceof EnrollmentCliError);
  assert.equal(missing.error.code, "workspace_not_found");
  assert.equal(describeEnrollmentError(missing.error).exitCode, 1);
  assert.equal(missing.stdout, "");
  const missingId = await run(["list", "--workspace", randomUUID()]);
  assert.equal((missingId.error as EnrollmentCliError).code, "workspace_not_found");

  // Two workspaces named alike (in different organizations, say).
  await cp.database.query("UPDATE workspaces SET name = 'Primary' WHERE id = $1", [tenant.otherWorkspaceId]);
  const ambiguous = await run(["create", "--workspace", "primary"]);
  assert.ok(ambiguous.error instanceof EnrollmentCliError);
  assert.equal(ambiguous.error.code, "workspace_ambiguous");
  assert.equal(describeEnrollmentError(ambiguous.error).exitCode, 2);
  assert.match(ambiguous.error.message, new RegExp(tenant.workspaceId));
  assert.match(ambiguous.error.message, new RegExp(tenant.otherWorkspaceId));
  assert.equal(ambiguous.stdout, "");
  const count = await cp.database.query<{ n: number }>("SELECT count(*)::int AS n FROM worker_enrollment_tokens");
  assert.equal(count.rows[0]!.n, 0, "nothing minted");
  // The id still resolves.
  const byId = await run(["create", "--workspace", tenant.otherWorkspaceId]);
  assert.equal(byId.error, undefined);
});

test("list shows no token material; revoke stops registration and is scoped to the workspace", async (t) => {
  const { cp, tenant, run } = await setup(t);
  const token = (await run(["create", "--workspace", "primary", "--name", "w1"])).stdout;
  const listed = await run(["list", "--workspace", "primary"]);
  const { tokens } = JSON.parse(listed.stdout);
  assert.equal(tokens.length, 1);
  assert.equal(tokens[0].status, "active");
  assert.equal(tokens[0].tokenHint, `${ENROLLMENT_TOKEN_PREFIX}…${token.slice(-4)}`);
  assert.doesNotMatch(listed.stdout, new RegExp(token));
  const id = tokens[0].id as string;

  // Not in the other workspace.
  const wrongWorkspace = await run(["revoke", "--workspace", "other", "--id", id]);
  assert.ok(wrongWorkspace.error instanceof EnrollmentCliError);
  assert.equal(wrongWorkspace.error.code, "token_not_found");
  assert.equal(wrongWorkspace.error.exitCode, 1);

  const revoked = await run(["revoke", "--workspace", tenant.workspaceId, "--id", id]);
  assert.equal(revoked.error, undefined);
  assert.deepEqual(JSON.parse(revoked.stdout), { id, status: "revoked" });
  assert.equal(JSON.parse((await run(["list", "--workspace", "primary"])).stdout).tokens[0].status, "revoked");

  const register = await cp.api("/api/v1/workers/register", {
    method: "POST",
    body: { enrollmentToken: token, name: "w1" },
  });
  assert.equal(register.status, 401);

  const again = await run(["revoke", "--workspace", "primary", "--id", id]);
  assert.equal((again.error as EnrollmentCliError).code, "token_not_found");
  const unknown = await run(["revoke", "--workspace", "primary", "--id", randomUUID()]);
  assert.equal((unknown.error as EnrollmentCliError).exitCode, 1);
});

test("unexpected errors report a code only", () => {
  const pgError = Object.assign(new Error("password authentication failed for user secret-user"), { code: "28P01" });
  assert.deepEqual(describeEnrollmentError(pgError), { exitCode: 2, fields: { code: "28P01" } });
  assert.deepEqual(describeEnrollmentError(new Error("dbpass leaked")), { exitCode: 2, fields: { code: "unexpected" } });
});

test("the CLI binary prints usage on stderr, and a config error exits 2 with empty stdout", () => {
  const cli = fileURLToPath(new URL("../src/worker-enrollment-cli.ts", import.meta.url));
  const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" };
  const help = spawnSync(process.execPath, ["--import", "tsx", cli, "--help"], { env, encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.equal(help.stdout, "");
  assert.match(help.stderr, /agent-relay-selfhost-worker-enrollment/);

  const noDb = spawnSync(process.execPath, ["--import", "tsx", cli, "create", "--workspace", "primary"], { env, encoding: "utf8" });
  assert.equal(noDb.status, 2);
  assert.equal(noDb.stdout, "");
  assert.match(noDb.stderr, /"event":"worker_enrollment.usage_error".*DATABASE_URL is required/);

  const badArg = spawnSync(process.execPath, ["--import", "tsx", cli, "create", "sh_wrk_enr_SECRETVALUE"], { env, encoding: "utf8" });
  assert.equal(badArg.status, 2);
  assert.doesNotMatch(badArg.stderr, /SECRETVALUE/);
});
