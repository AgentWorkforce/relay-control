// Shared pieces of the operator commands that run inside the API pod with
// `kubectl exec` (agent-relay-selfhost-worker-enrollment,
// agent-relay-selfhost-flows): the error type with its exit code, workspace
// resolution, flag parsing and the error-to-log mapping. Nothing here logs or
// echoes a value an operator passed, only flag names, ids and fixed codes.
import type { SqlExecutor } from "./database.js";
import { FlowsError, isUuid } from "./flows/store.js";

/** A failure with a fixed code, an exit code, and a message holding no secret. */
export class OperatorCliError extends Error {
  constructor(readonly code: string, readonly exitCode: 1 | 2, message: string) {
    super(message);
  }
}

export const usageError = (message: string) => new OperatorCliError("usage_error", 2, message);

/** Only non-secret scalars ever reach the log. */
export type OperatorLogger = (event: string, fields: Record<string, string | number | boolean | null>) => void;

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
    throw new OperatorCliError(
      "workspace_not_found",
      1,
      "no workspace has that id, slug or name (run the workspaces command to list them)",
    );
  }
  throw new OperatorCliError(
    "workspace_ambiguous",
    2,
    `${matches.length} workspaces match that slug or name; pass --workspace <id>, one of: ${matches.map((workspace) => workspace.id).join(", ")}`,
  );
}

export type FlagSpec = {
  /** Flags that take a value. */
  values: readonly string[];
  /** Value flags that may repeat; their values collect in order. */
  repeatable?: readonly string[];
  /** Flags that take no value. */
  switches?: readonly string[];
};

export type ParsedFlags = {
  values: Map<string, string>;
  repeated: Map<string, string[]>;
  switches: Set<string>;
};

/**
 * Parses `--flag value`, `--flag=value` and bare `--switch` arguments for one
 * command. `known` lists every flag of every command, so a flag that belongs to
 * another command gets "<command> does not take <flag>" instead of "unknown".
 * Errors name flags only: a stray positional or value could be a secret.
 */
export function parseFlags(command: string, argv: readonly string[], spec: FlagSpec, known: readonly string[]): ParsedFlags {
  const values = new Map<string, string>();
  const repeated = new Map<string, string[]>();
  const switches = new Set<string>();
  const repeatable = spec.repeatable ?? [];
  const switchFlags = spec.switches ?? [];
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index]!;
    if (!raw.startsWith("--")) throw usageError("unexpected positional argument");
    const equals = raw.indexOf("=");
    const flag = equals === -1 ? raw : raw.slice(0, equals);
    if (!/^--[a-z-]{1,32}$/.test(flag)) throw usageError("unknown argument");
    const isSwitch = switchFlags.includes(flag);
    if (!isSwitch && !spec.values.includes(flag) && !repeatable.includes(flag)) {
      throw usageError(known.includes(flag) ? `${command} does not take ${flag}` : `unknown argument ${flag}`);
    }
    if (isSwitch) {
      if (equals !== -1) throw usageError(`${flag} takes no value`);
      if (switches.has(flag)) throw usageError(`${flag} given more than once`);
      switches.add(flag);
      continue;
    }
    let value: string;
    if (equals !== -1) {
      value = raw.slice(equals + 1);
    } else {
      const next = argv[index + 1];
      // A lone "-" is a value (stdin), not a flag.
      if (next === undefined || next.startsWith("--")) throw usageError(`${flag} needs a value`);
      value = next;
      index += 1;
    }
    if (repeatable.includes(flag)) {
      repeated.set(flag, [...(repeated.get(flag) ?? []), value]);
      continue;
    }
    if (values.has(flag)) throw usageError(`${flag} given more than once`);
    values.set(flag, value);
  }
  return { values, repeated, switches };
}

/**
 * Maps an error to its exit code and a log line holding no secret value.
 * A Flows 404 (run, flow or worker not found) is exit 1 like a missing workspace.
 */
export function describeOperatorError(error: unknown): { exitCode: 1 | 2; fields: Record<string, string> } {
  if (error instanceof OperatorCliError) {
    return { exitCode: error.exitCode, fields: { code: error.code, error: error.message } };
  }
  if (error instanceof FlowsError) {
    // Fixed validation messages ("name must be 128 characters or fewer").
    return { exitCode: error.status === 404 ? 1 : 2, fields: { code: error.code, error: error.message } };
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
