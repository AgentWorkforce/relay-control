import type { Database, SqlExecutor } from "./database.js";
import { recordAudit, type AuditActor } from "./admin/audit.js";

/**
 * Operator capture policy (docs/capture-policy.md). Only keys present in
 * `settings` are enforced; an absent key means the member chooses. Nothing is
 * defaulted in storage; the one served default is the deployment sharing mode
 * (SELFHOST_DEFAULT_SHARING_MODE), applied per caller by
 * capturePolicyForCaller and only when configured.
 */
export type CaptureSettings = {
  sharing_mode?: "all" | "new" | "selected";
  upload_control?: "operator" | "user";
  oops_window_seconds?: number;
  user_retroactive_delete?: boolean;
};

export type CapturePolicy = {
  version: 1;
  revision: number;
  settings: CaptureSettings;
  /**
   * When `sharing_mode` last became `new` (ISO 8601). Present only while it
   * is `new`; the sessions pipeline refuses a session that started earlier.
   */
  sharing_mode_since?: string;
  /**
   * Organization routes only: keys of `settings` the server filled in with a
   * default (projectSettings) rather than read from storage, so the admin UI can
   * show them as not set. Absent when nothing was defaulted.
   */
  defaulted?: (keyof CaptureSettings)[];
};

type CapturePolicyRow = { revision: number | string; settings: unknown; sharing_mode_since?: Date | string | null };

export const UNSET_CAPTURE_POLICY: CapturePolicy = Object.freeze({
  version: 1,
  revision: 1,
  settings: Object.freeze({}),
}) as CapturePolicy;

export class CapturePolicyError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

const ENUMS: Record<string, readonly string[]> = {
  sharing_mode: ["all", "new", "selected"],
  upload_control: ["operator", "user"],
};
const MAX_OOPS_WINDOW_SECONDS = 86_400;

function invalid(message: string): CapturePolicyError {
  return new CapturePolicyError(400, "invalid_policy", message);
}

/** Validates a full settings object (unknown keys, enums, ranges). */
export function parseCaptureSettings(value: unknown): CaptureSettings {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw invalid("settings must be a JSON object");
  }
  const settings: CaptureSettings = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (key === "sharing_mode" || key === "upload_control") {
      if (typeof entry !== "string" || !ENUMS[key]!.includes(entry)) {
        throw invalid(`${key} must be one of ${ENUMS[key]!.join(", ")}`);
      }
      (settings as Record<string, unknown>)[key] = entry;
    } else if (key === "oops_window_seconds") {
      if (typeof entry !== "number" || !Number.isInteger(entry) || entry < 0 || entry > MAX_OOPS_WINDOW_SECONDS) {
        throw invalid(`oops_window_seconds must be an integer from 0 to ${MAX_OOPS_WINDOW_SECONDS}`);
      }
      settings.oops_window_seconds = entry;
    } else if (key === "user_retroactive_delete") {
      if (typeof entry !== "boolean") throw invalid("user_retroactive_delete must be a boolean");
      settings.user_retroactive_delete = entry;
    } else {
      throw invalid(`Unknown capture policy key: ${key.slice(0, 64)}`);
    }
  }
  return settings;
}

/** `If-Match: 7` or `If-Match: "7"`; undefined when absent. */
export function parseIfMatch(header: string | string[] | undefined): number | undefined {
  if (header === undefined) return undefined;
  const raw = (Array.isArray(header) ? header[0] ?? "" : header).trim();
  const match = /^"?([1-9][0-9]{0,8})"?$/.exec(raw);
  if (!match) throw new CapturePolicyError(400, "invalid_request", "If-Match must be a policy revision number");
  return Number(match[1]);
}

/**
 * The served policy for a stored row (absent: unset). Shared with token
 * introspection, which joins the row onto the token session.
 */
export function capturePolicyFromRow(row: CapturePolicyRow | null | undefined): CapturePolicy {
  if (!row || row.revision === null || row.revision === undefined) return { ...UNSET_CAPTURE_POLICY, settings: {} };
  const settings = storedSettings(row);
  const since = settings.sharing_mode === "new" && row.sharing_mode_since
    ? new Date(row.sharing_mode_since).toISOString()
    : undefined;
  return {
    version: 1,
    revision: Number(row.revision),
    settings: projectSettings(settings),
    ...(since ? { sharing_mode_since: since } : {}),
  };
}

function storedSettings(row: CapturePolicyRow | null | undefined): CaptureSettings {
  return row?.settings && typeof row.settings === "object" && !Array.isArray(row.settings)
    ? row.settings as CaptureSettings
    : {};
}

/** Default oops window (15 min) served when the operator mandates upload. */
export const DEFAULT_OOPS_WINDOW_SECONDS = 900;

/**
 * Served settings: stored settings plus `oops_window_seconds: 900` when
 * `upload_control` is `operator` and no window was set. Storage is untouched.
 */
export function projectSettings(settings: CaptureSettings): CaptureSettings {
  if (defaultedKeys(settings).length > 0) {
    return { ...settings, oops_window_seconds: DEFAULT_OOPS_WINDOW_SECONDS };
  }
  return settings;
}

/** The keys projectSettings fills in for these stored settings. */
export function defaultedKeys(settings: CaptureSettings): (keyof CaptureSettings)[] {
  return settings.upload_control === "operator" && settings.oops_window_seconds === undefined
    ? ["oops_window_seconds"]
    : [];
}

/** An organization-route answer: the served policy plus `defaulted` when any key was defaulted. */
function withDefaulted(policy: CapturePolicy, stored: CaptureSettings): CapturePolicy {
  const keys = defaultedKeys(stored);
  return keys.length > 0 ? { ...policy, defaulted: keys } : policy;
}

/** An organization role as served (`owner`, `admin`, `member`, `guest`). */
type CallerRole = string | null | undefined;

/**
 * The deployment sharing-mode values (SELFHOST_DEFAULT_SHARING_MODE and
 * SELFHOST_SHARING_MODE_OVERRIDE_ROLES). Both absent: every served policy is
 * exactly the stored one.
 */
export type SharingDeployment = {
  defaultSharingMode?: "all" | "new" | "selected";
  overrideRoles?: readonly ("owner" | "admin")[];
  /** SELFHOST_UPLOAD_CONTROL_OVERRIDE_ROLES: roles never locked on upload control or the oops window. */
  uploadControlOverrideRoles?: readonly ("owner" | "admin")[];
};

/** The deployment values from the loaded config. */
export function sharingDeployment(config: {
  defaultSharingMode?: "all" | "new" | "selected";
  sharingModeOverrideRoles?: readonly ("owner" | "admin")[];
  uploadControlOverrideRoles?: readonly ("owner" | "admin")[];
}): SharingDeployment {
  return {
    defaultSharingMode: config.defaultSharingMode,
    overrideRoles: config.sharingModeOverrideRoles,
    ...(config.uploadControlOverrideRoles ? { uploadControlOverrideRoles: config.uploadControlOverrideRoles } : {}),
  };
}

/** Whether any per-caller value is configured, so the caller's role is needed. */
export function sharingDeploymentConfigured(deployment: SharingDeployment): boolean {
  return deployment.defaultSharingMode !== undefined || deployment.overrideRoles !== undefined ||
    deployment.uploadControlOverrideRoles !== undefined;
}

/**
 * `settings` without the upload-control lock (`upload_control` and its
 * `oops_window_seconds`, stored or defaulted) for a role exempt from it;
 * otherwise, or with nothing to remove, `settings` itself.
 */
export function withoutUploadControl<T extends { upload_control?: unknown; oops_window_seconds?: unknown }>(
  settings: T,
  role: CallerRole,
  deployment: SharingDeployment,
): T {
  const exempt = typeof role === "string" && (deployment.uploadControlOverrideRoles ?? []).some((entry) => entry === role);
  if (!exempt || (settings.upload_control === undefined && settings.oops_window_seconds === undefined)) return settings;
  const { upload_control: _control, oops_window_seconds: _window, ...rest } = settings;
  return rest as T;
}

/** Whether `role` is exempt from a sharing-mode lock. Unknown or missing roles are not. */
export function sharingModeOverridden(role: CallerRole, deployment: SharingDeployment): boolean {
  return typeof role === "string" && (deployment.overrideRoles ?? []).some((entry) => entry === role);
}

/**
 * The capture policy as served to one caller. Effective sharing mode = the
 * stored one, else the deployment default. A caller whose role is in the
 * override roles is served no `sharing_mode` (and no `sharing_mode_since`);
 * every other caller is served the effective mode. A deployment default never
 * carries `sharing_mode_since`. A role exempt from upload control is served
 * neither `upload_control` nor `oops_window_seconds`. The revision never moves. Returns `policy`
 * itself when nothing applies; never mutates it.
 */
export function capturePolicyForCaller(
  stored: CapturePolicy,
  role: CallerRole,
  deployment: SharingDeployment,
): CapturePolicy {
  const unlocked = withoutUploadControl(stored.settings, role, deployment);
  const policy = unlocked === stored.settings ? stored : { ...stored, settings: unlocked };
  if (sharingModeOverridden(role, deployment)) {
    if (policy.settings.sharing_mode === undefined && policy.sharing_mode_since === undefined) return policy;
    const { sharing_mode: _mode, ...settings } = policy.settings;
    const { sharing_mode_since: _since, ...rest } = policy;
    return { ...rest, settings };
  }
  const fallback = deployment.defaultSharingMode;
  if (policy.settings.sharing_mode !== undefined || fallback === undefined) return policy;
  return { ...policy, settings: { sharing_mode: fallback, ...policy.settings } };
}

export async function readCapturePolicy(database: SqlExecutor, organizationId: string): Promise<CapturePolicy> {
  const result = await database.query<CapturePolicyRow>(
    "SELECT revision, settings, sharing_mode_since FROM capture_policies WHERE organization_id = $1",
    [organizationId],
  );
  return capturePolicyFromRow(result.rows[0]);
}

/**
 * GET /api/v1/organizations/{org}/capture-policy: the served policy, plus
 * `defaulted` naming any key that is a served default rather than stored.
 */
export async function readOrganizationCapturePolicy(database: Database, organizationId: string): Promise<CapturePolicy> {
  const result = await database.query<CapturePolicyRow>(
    "SELECT revision, settings, sharing_mode_since FROM capture_policies WHERE organization_id = $1",
    [organizationId],
  );
  return withDefaulted(capturePolicyFromRow(result.rows[0]), storedSettings(result.rows[0]));
}

/**
 * Replaces (or, with `settings` empty and action cleared, resets) the policy
 * in one transaction. Revision is previous + 1; an absent row counts as the
 * unset revision 1, so the first write is revision 2.
 */
export async function writeCapturePolicy(database: Database, input: {
  organizationId: string;
  settings: CaptureSettings;
  expectedRevision?: number;
  actor: AuditActor;
  action: "capture_policy.set" | "capture_policy.cleared";
}): Promise<CapturePolicy> {
  return database.transaction(async (tx) => {
    // Serializes writers per organization, including the first insert.
    await tx.query("SELECT id FROM organizations WHERE id = $1 FOR UPDATE", [input.organizationId]);
    const current = capturePolicyFromRow((await tx.query<CapturePolicyRow>(
      "SELECT revision, settings, sharing_mode_since FROM capture_policies WHERE organization_id = $1",
      [input.organizationId],
    )).rows[0]);
    if (input.expectedRevision !== undefined && input.expectedRevision !== current.revision) {
      throw new CapturePolicyError(409, "revision_mismatch",
        `Capture policy is at revision ${current.revision}, not ${input.expectedRevision}`);
    }
    const revision = current.revision + 1;
    const userId = input.actor.kind === "user" ? input.actor.userId : null;
    // sharing_mode_since: kept while sharing_mode stays `new`, set when it
    // becomes `new`, cleared otherwise. clock_timestamp(), not now(): now() is
    // the transaction start, before the organization lock wait above, so it
    // could predate the moment `new` takes effect and admit older sessions.
    // The workspace policy revision (docs/workspace-policy.md) also advances:
    // the capture section is part of that document.
    const written = await tx.query<{ sharing_mode_since: Date | string | null }>(
      `INSERT INTO capture_policies
         (organization_id, revision, settings, set_by_user_id, updated_at, sharing_mode_since, workspace_revision)
       VALUES ($1, $2, $3::jsonb, $4, now(), CASE WHEN $3::jsonb->>'sharing_mode' = 'new' THEN clock_timestamp() END, 2)
       ON CONFLICT (organization_id) DO UPDATE
         SET revision = EXCLUDED.revision, settings = EXCLUDED.settings,
             set_by_user_id = EXCLUDED.set_by_user_id, updated_at = now(),
             workspace_revision = capture_policies.workspace_revision + 1,
             sharing_mode_since = CASE
               WHEN EXCLUDED.settings->>'sharing_mode' IS DISTINCT FROM 'new' THEN NULL
               WHEN capture_policies.settings->>'sharing_mode' = 'new'
                 THEN COALESCE(capture_policies.sharing_mode_since, clock_timestamp())
               ELSE clock_timestamp()
             END
       RETURNING sharing_mode_since`,
      [input.organizationId, revision, JSON.stringify(input.settings), userId],
    );
    // The audit row names the keys, never their values.
    const keys = Object.keys(input.settings).sort();
    await recordAudit(tx, {
      organizationId: input.organizationId,
      actor: input.actor,
      action: input.action,
      target: `${input.organizationId} revision=${revision}${keys.length ? ` keys=${keys.join(",")}` : ""}`,
    });
    return withDefaulted(
      capturePolicyFromRow({ revision, settings: input.settings, sharing_mode_since: written.rows[0]?.sharing_mode_since ?? null }),
      input.settings,
    );
  });
}

/**
 * The header Agent Relay Desktop sends with each upload and each
 * direct-upload credentials ask: the policy revision it applies.
 */
export const CAPTURE_POLICY_REVISION_HEADER = "x-agent-relay-capture-policy-revision";

/** SELFHOST_CAPTURE_POLICY_UPLOADS: log a stale upload (`report`) or refuse it (`enforce`). */
export type CapturePolicyUploadsMode = "report" | "enforce";

/**
 * How an upload's applied revision compares with the organization's policy.
 * `unset`: no setting is mandated, so no revision is needed. `missing`: the
 * header is absent or not a revision. `stale`: older than the current one.
 */
export function uploadPolicyVerdict(
  policy: CapturePolicy,
  header: string | string[] | undefined,
): "current" | "unset" | "missing" | "stale" {
  if (Object.keys(policy.settings).length === 0) return "unset";
  const raw = (Array.isArray(header) ? header[0] ?? "" : header ?? "").trim();
  // A revision is a non-negative integer; 0 is one (always older than a set policy's).
  if (!/^(?:0|[1-9][0-9]{0,9})$/.test(raw)) return "missing";
  return Number(raw) < policy.revision ? "stale" : "current";
}
