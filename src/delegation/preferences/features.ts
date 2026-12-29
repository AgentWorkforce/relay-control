// Ported from AgentWorkforce/cloud#7407 at 46e1a4fc (read-only reference).
import { parsePushTarget } from "../push-target.js";
import { PR_TARGET, REPO_TARGET, conditionSchema, prOpsTarget } from "../scope.js";

/**
 * Structured, Cloud-verified features of one approval action. Free text the
 * requester controls (the request `note`) is never read here: learning from it
 * would let an agent word requests to look like ones the owner approves.
 */
export type PreferenceAction = { class: string; target: string; conditions?: unknown[] };

export type PreferenceRequestFacts = {
  requesterAgentName: string;
  requesterAgentId: string;
  requesterOauthGrantId: string | null;
  environment: string | null;
};

export type ActionFeatures = {
  class: string;
  target: string;
  repo: string | null;
  org: string | null;
  shape: string;
  conditions: string[];
  environment: string;
  requester: string;
  requesterFamily: string;
  viaConnector: boolean;
};

export type PatternKeys = { l0: string; l1: string; l2: string };

/** The pattern levels, most specific first. */
export const PATTERN_LEVELS = ["l0", "l1", "l2"] as const;
export type PatternLevel = (typeof PATTERN_LEVELS)[number];

const ID_SEGMENT = [
  /^[0-9]+$/u, // worker-3, pr-7403
  // codex-a1b2c3d4: a hex id has at least one digit, so English words that are valid hex (facade, decade) stay.
  /^(?=[0-9a-f]*[0-9])[0-9a-f]{6,}$/u,
  /^[0-9]{8}(?:t[0-9]{2,6}z?)?$/u, // 20261225, 20261225t1012z
  /^r[0-9]+$/u, // retry suffixes: -r2
  /^v[0-9]+$/u, // -v2
] as const;

/**
 * The family a spawned agent belongs to: its name lowercased, with trailing
 * id-like segments (numbers, hex ids with a digit, dates, uuids, `r2`/`v2`)
 * removed until none is left. The first segment is always kept.
 * Deterministic, so the same name always lands in the same family.
 *
 * LIMITATION (review H3): the agent name is free-form. Cloud verifies it only
 * as the label an agent registered under, not as a lineage, so any agent that
 * registers as `codex-<hex>` lands in the `codex` family. That is acceptable
 * in shadow mode (Phase 1 acts on nothing), but it is NOT a trust signal.
 * Phase 2 must not act on an L1 (family) pattern until the family comes from
 * a verified attribute (spawner/parent identity, registered persona or
 * template, or a Relay-attested agent kind); until then the name-derived
 * family is for reporting only. L0 keys on the requester's agent id.
 */
export function requesterFamily(name: string): string {
  let value = name.trim().toLowerCase().replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u, "")
    .replace(/[-_.\s]+$/u, "");
  for (;;) {
    const match = /^(.+?)[-_.]([^-_.]+)$/u.exec(value);
    if (!match || !ID_SEGMENT.some(pattern => pattern.test(match[2]!))) break;
    value = match[1]!;
  }
  return value || "unknown";
}

/**
 * Conditions as sorted tokens. Presence matters, values mostly do not: a
 * request carrying `head_sha` pins a commit whichever commit it is, while
 * `reviews_approved` keeps its minimum. Anything malformed becomes `invalid`,
 * a pattern of its own.
 */
export function conditionTokens(conditions: unknown[] | undefined): string[] {
  const tokens = new Set<string>();
  for (const raw of conditions ?? []) {
    const parsed = conditionSchema.safeParse(raw);
    if (!parsed.success) { tokens.add("invalid"); continue; }
    tokens.add(parsed.data.type === "reviews_approved" ? `reviews_approved>=${parsed.data.min}` : parsed.data.type);
  }
  return [...tokens].sort();
}

export const REPO_PREFIX = /^([A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}):(.*)$/u;

function orgOf(repo: string | null): string | null {
  return repo ? repo.split("/")[0]!.toLowerCase() : null;
}

/** The repo a target names, and its shape: what kind of thing the action does, without the instance. */
export function targetShape(actionClass: string, target: string): { repo: string | null; shape: string } {
  switch (actionClass) {
    case "merge":
      return PR_TARGET.test(target) ? { repo: target.split("#")[0]!.toLowerCase(), shape: "pr" } : { repo: null, shape: "other" };
    case "pr_ops": {
      // The op keeps its value (`op:label=docs`, `op:request_review=alice`): a cosmetic label and one that
      // starts a workflow must never share a pattern (review H2).
      const match = prOpsTarget(target);
      if (!match) return { repo: null, shape: "other" };
      return { repo: match.pr.split("#")[0]!.toLowerCase(), shape: `op:${match.op.toLowerCase()}` };
    }
    case "push": {
      const push = parsePushTarget(target);
      if (!push) return { repo: REPO_PREFIX.exec(target)?.[1]?.toLowerCase() ?? null, shape: "unparsed" };
      return { repo: push.repo.toLowerCase(), shape: push.op === "pr_open" ? "pr_open" : "feature_branch" };
    }
    case "release": {
      const match = REPO_PREFIX.exec(target);
      return { repo: match?.[1]?.toLowerCase() ?? null, shape: match ? `channel:${match[2]!.split(":")[0]}` : "other" };
    }
    case "prompt_approval":
      return { repo: null, shape: target.endsWith(":deny") ? "prompt:deny" : "prompt:approve" };
    case "config_change": {
      const setting = /^[^\s:*#/=]{1,200}:([A-Za-z0-9_.-]{1,100})=/u.exec(target)?.[1];
      return { repo: null, shape: setting ? `setting:${setting.toLowerCase()}` : "other" };
    }
    default: {
      if (REPO_TARGET.test(target)) return { repo: target.toLowerCase(), shape: "repo" };
      if (PR_TARGET.test(target)) return { repo: target.split("#")[0]!.toLowerCase(), shape: "pr" };
      const match = REPO_PREFIX.exec(target);
      return match ? { repo: match[1]!.toLowerCase(), shape: "repo_scoped" } : { repo: null, shape: "other" };
    }
  }
}

export function actionFeatures(action: PreferenceAction, request: PreferenceRequestFacts): ActionFeatures {
  const { repo, shape } = targetShape(action.class, action.target);
  return {
    class: action.class,
    target: action.target,
    repo,
    org: action.class === "credential_lease" ? repo : orgOf(repo),
    shape,
    conditions: conditionTokens(action.conditions),
    environment: (request.environment ?? "default").toLowerCase(),
    // L0 keys on the agent id, the stricter identity: two agents sharing a name never share an L0 pattern.
    requester: request.requesterAgentId,
    requesterFamily: requesterFamily(request.requesterAgentName || request.requesterAgentId),
    viaConnector: request.requesterOauthGrantId !== null,
  };
}

/**
 * Three levels, most specific first. L0: the exact target and the exact
 * requester (agent id). For merge and pr_ops the exact target names one PR,
 * so L0 rarely reaches support and mostly serves the denial veto; coverage
 * comes from L1 and L2. L1: the repo and target shape, and the requester's
 * family (see requesterFamily's limitation). L2:
 * the org and target shape, any requester. Every level keeps the class, the
 * condition set and the environment, so a merge with `ci_green` is never the
 * same pattern as one without.
 */
export function patternKeys(features: ActionFeatures): PatternKeys {
  const conditions = features.conditions.join(",");
  return {
    l0: JSON.stringify(["l0", features.class, features.target, conditions, features.environment, features.requester]),
    l1: JSON.stringify(["l1", features.class, features.repo ?? "-", features.shape, conditions, features.environment, features.requesterFamily]),
    l2: JSON.stringify(["l2", features.class, features.org ?? "-", features.shape, conditions, features.environment]),
  };
}

/** A pattern key in words, for the owner's report. */
export function describePatternKey(key: string): string {
  try {
    const parts = JSON.parse(key) as string[];
    const [level, actionClass] = parts;
    if (level === "l0") return `${actionClass} ${parts[2]} [${parts[3] || "no conditions"}] env=${parts[4]} by ${parts[5]}`;
    if (level === "l1") return `${actionClass} ${parts[2]} (${parts[3]}) [${parts[4] || "no conditions"}] env=${parts[5]} by ${parts[6]}*`;
    return `${actionClass} ${parts[2]}/* (${parts[3]}) [${parts[4] || "no conditions"}] env=${parts[5]} by anyone`;
  } catch {
    return key;
  }
}
