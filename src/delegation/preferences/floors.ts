// Ported from AgentWorkforce/cloud#7407 at 46e1a4fc (read-only reference).
import { REPO_PREFIX, type ActionFeatures } from "./features.js";

/**
 * Hard floors: action kinds that are never recommended for "always allow" and,
 * in later phases, never auto-approved. Absolute: there is no owner opt-in
 * (permissionsgrok for Khaliq, 2026-12-25). A floored pattern still appears in
 * the owner's report, labelled with its reason, so the owner sees the whole
 * picture.
 *
 * An ALLOWLIST, not a deny-list (review H1): only the classes below can ever
 * be learned. Every other class, including `external_comms` and any class
 * added to DELEGATION_CLASSES later, is floored as `class_not_learnable`
 * until someone deliberately adds it here.
 */
export const LEARNABLE_CLASSES: readonly string[] = Object.freeze(["merge", "pr_ops", "deploy", "push"]);

/** Specific reasons for classes that are never learnable, for a clearer report. Anything else unlisted is `class_not_learnable`. */
export const FLOOR_REASONS: Readonly<Record<string, string>> = Object.freeze({
  destructive: "destructive",
  secret_change: "secret_change",
  credential_lease: "credential_lease",
  spend: "spend",
  config_change: "config_change",
  release: "release",
  // Prompt targets are unique per prompt and the request holds no prompt
  // content, so there is nothing to learn safely from Cloud data alone.
  prompt_approval: "prompt_approval_unlearnable",
});

/** Environments a deploy may be learned for. Anything else, including unknown, is production for this purpose. */
export const NON_PRODUCTION_ENVIRONMENTS: readonly string[] = ["staging", "dev", "development", "preview", "test", "local"];

/**
 * pr_ops labels that start workflows (the merge train, full CI), and so lead
 * toward merges and deploys. Labelling or unlabelling them is never learned.
 */
const WORKFLOW_LABEL = /^(?:ci:run|ready:check|merge-train:.*)$/iu;
const LABEL_OP = /#[1-9][0-9]*:(?:label|unlabel)=(.+)$/u;

export function isWorkflowLabelTarget(target: string): boolean {
  const label = LABEL_OP.exec(target)?.[1];
  return label !== undefined && WORKFLOW_LABEL.test(label);
}

/**
 * Whether a deploy may be learned (review 8078185644 M3). The request's
 * `environment` is only what the requester declares as its redeem target:
 * Cloud does not prove where a deploy runs. So both must agree: the declared
 * environment is non-production AND the target itself names that same
 * non-production environment as a segment AFTER the `owner/repo:` prefix
 * (`a/b:staging`), with no such segment naming production. The org and repo
 * names never count (review 8079160119 M2): `a/staging` or `staging/app`
 * names no environment. A target that names no environment (`a/b`,
 * `a/b:live`, `a/staging`) is treated as production.
 *
 * PHASE 2 GATE: this is still requester-supplied text. Before any phase acts
 * on a deploy pattern, deploy learnability must key on a Cloud-verified
 * environment (for example the deployment control that enforces it).
 */
export function deployIsNonProduction(features: Pick<ActionFeatures, "target" | "environment">): boolean {
  if (!NON_PRODUCTION_ENVIRONMENTS.includes(features.environment)) return false;
  const rest = REPO_PREFIX.exec(features.target)?.[2];
  if (rest === undefined) return false;
  const segments = rest.toLowerCase().split(/[:/#@]/u);
  // Intentionally broad (review 8079504402 N5): `product`, `reproduce` and similar also floor. That fails closed.
  if (segments.some(segment => /prod/u.test(segment))) return false;
  return segments.includes(features.environment);
}

/**
 * The floor an action falls under, or null. Fails closed: an unlisted class,
 * or a target that does not parse, is floored rather than learned.
 */
export function floorReason(features: Pick<ActionFeatures, "class" | "target" | "shape" | "environment">): string | null {
  if (!LEARNABLE_CLASSES.includes(features.class)) return FLOOR_REASONS[features.class] ?? "class_not_learnable";
  if (features.class === "pr_ops" && isWorkflowLabelTarget(features.target)) return "workflow_label";
  if (features.class === "deploy") return deployIsNonProduction(features) ? null : "production_deploy";
  if (features.class === "push") {
    // parsePushTarget refuses main, trunk, release/* and other shared branches, so they arrive as `unparsed`.
    return features.shape === "unparsed" ? "shared_or_unparsed_push" : null;
  }
  if (features.shape === "other") return "unparsed_target";
  return null;
}

/**
 * PHASE 2 GATES, written down here so they do not depend on someone remembering
 * a caveat string (review 8079160119 M3). Shadow mode only reports these
 * patterns. Before any phase recommends or acts on one, the gate must be
 * closed in code by flooring the pattern or adding the stated live check.
 * `PHASE_2_GATES` is the canonical list; the matching caveat marks each
 * affected pattern in the report.
 */
export const PHASE_2_GATES: Readonly<Record<string, string>> = Object.freeze({
  // CI reruns on `main` lead into deploy.yml (cloud CLAUDE.md), so a rerun can start a production deploy.
  rerun_ci_may_deploy: "pr_ops rerun_ci: floor it, or require a live check that the PR's base branch is not main or another deploy branch",
  // A merge whose PR targets main (for example the trunk-to-main promotion) is a production deploy.
  merge_may_deploy: "merge: floor merges into main or another default-deploy branch, using a live base-branch read",
  protected_paths_checked_per_request: "merge and push: a live GitHub read must confirm no protected or CODEOWNERS paths",
  deploy_environment_unverified: "deploy: key learnability on a Cloud-verified environment, not the requester-declared one",
  requester_family_unverified: "L1 patterns: a verified requester lineage before family patterns can be acted on",
  // Review 8079504402 N3: sweep.ts HISTORY_LIMIT counts action rows, not requests, so a many-action request uses many
  // rows and truncation can drop an old L0 denial, weakening specific_deny.
  history_truncated_by_action_row: "sweep: cap history by request (or cache per-owner history) so truncation never drops a specific denial",
});

/**
 * Caveats that do not floor a pattern in shadow mode but must be checked per
 * request before any later phase acts on it: merges and pushes can touch
 * protected or CODEOWNERS paths, which only a live GitHub read can tell, and a
 * merge to a default branch can start a production deploy.
 */
export function patternCaveats(features: Pick<ActionFeatures, "class"> & { target?: string }): string[] {
  if (features.class === "merge") return ["merge_may_deploy", "protected_paths_checked_per_request"];
  if (features.class === "pr_ops" && features.target?.endsWith(":rerun_ci")) return ["rerun_ci_may_deploy"];
  if (features.class === "deploy") return ["deploy_environment_unverified"];
  return features.class === "push" ? ["protected_paths_checked_per_request"] : [];
}
