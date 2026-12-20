// Worker enrollment operator command (bin agent-relay-selfhost-worker-enrollment).
// Lets an operator mint, list and revoke Relayflows worker enrollment tokens
// with `kubectl exec` into the API pod, without a workspace user's session.
// The dashboard route (POST /api/v1/workers/enrollment-tokens) needs a signed-in
// owner or admin; an operator running someone else's install has no such login.
// docs/repository-guide.md, "Worker enrollment tokens from the command line".
//
// Self-hosted installs of the agent-relay suite serve the worker protocol from
// this service's src/flows (they do not ship relayfile-control), so the tokens
// minted here are the ones POST /api/v1/workers/register redeems. Minting goes
// through the same createEnrollmentToken the route uses: same prefix, hash,
// last-4 hint and TTL clamp. Operator mints record created_by NULL.
//
// Nothing secret is logged: the raw token reaches stdout only, once, from
// `create`, and logs and errors carry ids, names and fixed codes.
import type { SqlExecutor } from "./database.js";
import { loadEnrollmentTokenTtlMs } from "./flows/config.js";
import {
  cleanTags,
  createEnrollmentToken,
  enrollmentTokenResponse,
  FlowsError,
  isUuid,
  listEnrollmentTokens,
  revokeEnrollmentToken,
} from "./flows/store.js";
import { loadDatabaseUrl, serviceUrl, type Env } from "./config.js";
import { loadSelectedFeatures } from "./features.js";

export const ENROLLMENT_USAGE = `Usage: agent-relay-selfhost-worker-enrollment <command> [options]

Commands:
  workspaces                      List workspaces (id, name, slug, organization).
  create --workspace <ws>         Mint a single-use worker enrollment token.
         [--name <worker name>]   Worker name shown in the register command.
         [--tag <tag>]...         Tags the registered worker carries (repeatable).
         [--expires-in-minutes <1..10080>]
                                  Lifetime (default SELFHOST_FLOWS_ENROLLMENT_TTL_MS, 60 min).
         [--output token|json]    token (default): only the raw token on stdout.
                                  json: the POST /api/v1/workers/enrollment-tokens body.
  list --workspace <ws>           List the workspace's enrollment tokens (no token material).
  revoke --workspace <ws> --id <token id>
                                  Revoke an unused enrollment token.

<ws> is a workspace id, or a workspace slug or name that matches exactly one
workspace (case-insensitive).

Reads DATABASE_URL (or DATABASE_URL_FILE); create --output json also reads
SELFHOST_PUBLIC_URL. Logs go to stderr as JSON lines and never hold a token.

Exit 0: done. 1: the workspace or token was not found. 2: usage, configuration
or unexpected error.`;

export const MAX_EXPIRES_IN_MINUTES = 7 * 24 * 60;

export type EnrollmentOutput = "token" | "json";

export type EnrollmentArgs =
  | { command: "help" }
  | { command: "workspaces" }
  | {
    command: "create";
    workspace: string;
    name?: string;
    tags: string[];
    expiresInMinutes?: number;
    output: EnrollmentOutput;
  }
  | { command: "list"; workspace: string }
  | { command: "revoke"; workspace: string; id: string };

/** A failure with a fixed code, an exit code, and a message holding no secret. */
export class EnrollmentCliError extends Error {
  constructor(readonly code: string, readonly exitCode: 1 | 2, message: string) {
    super(message);
  }
}

const usage = (message: string) => new EnrollmentCliError("usage_error", 2, message);

const COMMANDS = ["workspaces", "create", "list", "revoke"] as const;

/** Flags each command accepts. */
const FLAGS: Record<(typeof COMMANDS)[number], readonly string[]> = {
  workspaces: [],
  create: ["--workspace", "--name", "--tag", "--expires-in-minutes", "--output"],
  list: ["--workspace"],
  revoke: ["--workspace", "--id"],
};

export function parseEnrollmentArgs(argv: readonly string[]): EnrollmentArgs {
  if (argv.length === 0) throw usage("a command is required");
  if (argv.some((arg) => arg === "--help" || arg === "-h") || argv[0] === "help") return { command: "help" };
  const command = argv[0]!;
  if (!(COMMANDS as readonly string[]).includes(command)) {
    // Echo only a plain word: a stray positional could be a secret.
    throw usage(/^[a-z-]{1,32}$/.test(command) ? `unknown command ${command}` : "unknown command");
  }
  const allowed = FLAGS[command as (typeof COMMANDS)[number]];
  const values = new Map<string, string>();
  const tags: string[] = [];
  for (let index = 1; index < argv.length; index += 1) {
    const raw = argv[index]!;
    if (!raw.startsWith("--")) throw usage("unexpected positional argument");
    const equals = raw.indexOf("=");
    const flag = equals === -1 ? raw : raw.slice(0, equals);
    if (!/^--[a-z-]{1,32}$/.test(flag)) throw usage("unknown argument");
    if (!allowed.includes(flag)) {
      throw usage(FLAGS.create.includes(flag) || FLAGS.revoke.includes(flag)
        ? `${command} does not take ${flag}`
        : `unknown argument ${flag}`);
    }
    let value: string;
    if (equals !== -1) {
      value = raw.slice(equals + 1);
    } else {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) throw usage(`${flag} needs a value`);
      value = next;
      index += 1;
    }
    if (flag === "--tag") {
      tags.push(value);
      continue;
    }
    if (values.has(flag)) throw usage(`${flag} given more than once`);
    values.set(flag, value);
  }

  if (command === "workspaces") return { command };

  const workspace = values.get("--workspace")?.trim();
  if (!workspace) throw usage("--workspace is required");

  if (command === "list") return { command, workspace };

  if (command === "revoke") {
    const id = values.get("--id")?.trim();
    if (!id) throw usage("--id is required");
    if (!isUuid(id)) throw usage("--id must be an enrollment token id (a UUID)");
    return { command, workspace, id };
  }

  // create
  const output = values.get("--output") ?? "token";
  if (output !== "token" && output !== "json") throw usage("--output must be token or json");
  let expiresInMinutes: number | undefined;
  const expires = values.get("--expires-in-minutes");
  if (expires !== undefined) {
    if (!/^\d{1,6}$/.test(expires) || Number(expires) < 1 || Number(expires) > MAX_EXPIRES_IN_MINUTES) {
      throw usage(`--expires-in-minutes must be an integer from 1 to ${MAX_EXPIRES_IN_MINUTES}`);
    }
    expiresInMinutes = Number(expires);
  }
  const rawName = values.get("--name");
  const name = rawName?.trim() || undefined;
  if (rawName !== undefined && !name) throw usage("--name must not be empty");
  if (name !== undefined && name.length > 128) throw usage("--name must be 128 characters or fewer");
  if (tags.some((tag) => !tag.trim())) throw usage("--tag must not be empty");
  return {
    command: "create",
    workspace,
    ...(name === undefined ? {} : { name }),
    tags: cleanTags(tags),
    ...(expiresInMinutes === undefined ? {} : { expiresInMinutes }),
    output,
  };
}

export type EnrollmentEnv = {
  databaseUrl: string;
  defaultTtlMs: number;
  /** SELFHOST_PUBLIC_URL, read only for create --output json. */
  publicBaseUrl: () => string;
  /** False when SELFHOST_FEATURES is readable and leaves out flows. */
  flowsSelected: boolean | null;
};

export function loadEnrollmentEnv(env: Env): EnrollmentEnv {
  let flowsSelected: boolean | null;
  try {
    flowsSelected = loadSelectedFeatures(env).flows;
  } catch {
    // The API refuses to start with an invalid list; that is not this command's to report.
    flowsSelected = null;
  }
  return {
    databaseUrl: loadDatabaseUrl(env),
    defaultTtlMs: loadEnrollmentTokenTtlMs(env),
    publicBaseUrl: () => serviceUrl(env, "SELFHOST_PUBLIC_URL"),
    flowsSelected,
  };
}

/** Only non-secret scalars ever reach the log. */
export type EnrollmentLogger = (event: string, fields: Record<string, string | number | boolean | null>) => void;

export type EnrollmentDeps = {
  database: SqlExecutor;
  defaultTtlMs: number;
  publicBaseUrl: () => string;
  flowsSelected?: boolean | null;
  /** Receives everything that belongs on stdout. */
  stdout: (text: string) => void;
  /** Whether stdout is a terminal: the bare token gets a newline only then. */
  stdoutIsTty?: boolean;
  log: EnrollmentLogger;
};

export type WorkspaceRow = {
  id: string;
  name: string;
  slug: string | null;
  organizationId: string;
  organizationName: string;
};

export async function listWorkspaces(database: SqlExecutor): Promise<WorkspaceRow[]> {
  const result = await database.query<{
    id: string;
    name: string;
    slug: string | null;
    organization_id: string;
    organization_name: string;
  }>(
    `SELECT w.id, w.name, w.slug, w.organization_id, o.name AS organization_name
       FROM workspaces w
       JOIN organizations o ON o.id = w.organization_id
      ORDER BY o.name, w.name, w.id`,
  );
  return result.rows.map((row) => ({
    id: String(row.id),
    name: row.name,
    slug: row.slug ?? null,
    organizationId: String(row.organization_id),
    organizationName: row.organization_name,
  }));
}

/**
 * Resolves a workspace id, or a slug or name (case-insensitive) that matches
 * exactly one workspace. An exact id match wins over any slug or name.
 */
export async function resolveWorkspace(database: SqlExecutor, reference: string): Promise<WorkspaceRow> {
  const value = reference.trim();
  const all = await listWorkspaces(database);
  if (isUuid(value)) {
    const byId = all.find((workspace) => workspace.id.toLowerCase() === value.toLowerCase());
    if (byId) return byId;
  }
  const needle = value.toLowerCase();
  const matches = all.filter((workspace) =>
    workspace.slug?.toLowerCase() === needle || workspace.name.toLowerCase() === needle);
  if (matches.length === 1) return matches[0]!;
  if (matches.length === 0) {
    throw new EnrollmentCliError(
      "workspace_not_found",
      1,
      "no workspace has that id, slug or name (run the workspaces command to list them)",
    );
  }
  throw new EnrollmentCliError(
    "workspace_ambiguous",
    2,
    `${matches.length} workspaces match that slug or name; pass --workspace <id>, one of: ${matches.map((workspace) => workspace.id).join(", ")}`,
  );
}

const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`;

/** Runs one parsed command. Throws EnrollmentCliError for not-found and usage failures. */
export async function runWorkerEnrollment(args: Exclude<EnrollmentArgs, { command: "help" }>, deps: EnrollmentDeps): Promise<void> {
  const { database, log } = deps;
  if (args.command === "workspaces") {
    const workspaces = await listWorkspaces(database);
    deps.stdout(json({ workspaces }));
    log("worker_enrollment.workspaces", { count: workspaces.length });
    return;
  }

  const workspace = await resolveWorkspace(database, args.workspace);

  if (args.command === "list") {
    const tokens = await listEnrollmentTokens(database, workspace.id);
    deps.stdout(json({ tokens }));
    log("worker_enrollment.list", { workspace_id: workspace.id, count: tokens.length });
    return;
  }

  if (args.command === "revoke") {
    if (!await revokeEnrollmentToken(database, workspace.id, args.id)) {
      throw new EnrollmentCliError(
        "token_not_found",
        1,
        "enrollment token not found in that workspace, or already used or revoked",
      );
    }
    deps.stdout(json({ id: args.id, status: "revoked" }));
    log("worker_enrollment.revoked", { workspace_id: workspace.id, token_id: args.id });
    return;
  }

  // create: read SELFHOST_PUBLIC_URL before minting so a config error leaves no token behind.
  let publicBaseUrl: string | null = null;
  if (args.output === "json") {
    try {
      publicBaseUrl = deps.publicBaseUrl();
    } catch (error) {
      // serviceUrl messages name the variable, never its value.
      throw new EnrollmentCliError("config_error", 2, error instanceof Error ? error.message : "SELFHOST_PUBLIC_URL is invalid");
    }
  }
  if (deps.flowsSelected === false) {
    log("worker_enrollment.flows_not_selected", {
      workspace_id: workspace.id,
      hint: "SELFHOST_FEATURES leaves out flows; POST /api/v1/workers/register refuses until it is selected",
    });
  }
  const created = await createEnrollmentToken(database, {
    workspaceId: workspace.id,
    createdBy: null,
    name: args.name,
    tags: args.tags,
    ttlMs: args.expiresInMinutes === undefined ? undefined : args.expiresInMinutes * 60_000,
  }, deps.defaultTtlMs);
  log("worker_enrollment.created", {
    workspace_id: workspace.id,
    token_id: created.id,
    name: args.name ?? null,
    tags: args.tags.join(","),
    expires_at: created.expiresAt,
  });
  if (publicBaseUrl !== null) {
    deps.stdout(json(enrollmentTokenResponse(created, publicBaseUrl, args.name)));
  } else {
    // No trailing newline when piped, so `--from-file=KEY=/dev/stdin` stores the token alone.
    deps.stdout(deps.stdoutIsTty ? `${created.token}\n` : created.token);
  }
}

/** Maps an error to its exit code and a log line holding no secret value. */
export function describeEnrollmentError(error: unknown): { exitCode: 1 | 2; fields: Record<string, string> } {
  if (error instanceof EnrollmentCliError) {
    return { exitCode: error.exitCode, fields: { code: error.code, error: error.message } };
  }
  if (error instanceof FlowsError) {
    // Fixed validation messages ("name must be 128 characters or fewer").
    return { exitCode: 2, fields: { code: error.code, error: error.message } };
  }
  // Anything else (a database error, say) reports its code only.
  const code = (error as { code?: unknown } | null)?.code;
  return {
    exitCode: 2,
    fields: typeof code === "string" && /^[A-Za-z0-9_]{1,64}$/.test(code)
      ? { code }
      : { code: "unexpected" },
  };
}
