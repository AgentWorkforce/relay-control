import { approvalEnvironment, releaseTargetSha, REPO_TARGET, type Action } from "./scope.js";
import type { DecisionState } from "./service.js";

/** Release gate registration and operational approval use the same Relay authority. */
export function qualifiedGateOwner(role: string | null): role is "owner" | "admin" {
  return role === "owner" || role === "admin";
}

export type OperationalApproval = {
  workspace_id: string;
  source_sha: string;
  action: { class: "deploy" | "release"; target: string };
} & ({ source: "owner"; request_id: string } |
  { source: "delegate"; grant_id: string; delegate_agent_id: string });

/** Only called inside the final locked decision after authorization and single-use
 * consumption. Generic standing also applies to ordinary members and must never
 * become dispatch authority by itself. The caller still checks the trusted
 * workspace, workflow, immutable revision and environment before dispatch. */
export function operationalReceipt(state: DecisionState, action: Pick<Action, "class" | "target">,
  requestId?: string): { operational_approval?: OperationalApproval } {
  const { approval, grant } = state;
  if (!approval || !qualifiedGateOwner(state.grantOwnerRole ?? null) ||
      (action.class !== "release" && action.class !== "deploy")) return {};
  let source_sha: string;
  if (action.class === "deploy") {
    const [repo, workflow, environment, sha, ...rest] = action.target.split(":");
    if (!repo || !REPO_TARGET.test(repo) || !workflow || !/^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml$/u.test(workflow) ||
        environment !== approvalEnvironment(approval.environment) || !sha || !/^[a-f0-9]{40}$/u.test(sha) || rest.length) return {};
    source_sha = sha;
  } else {
    const release = releaseTargetSha(action.target);
    if (release?.form !== "candidate") return {};
    source_sha = release.sha;
  }
  const binding = { workspace_id: approval.workspace_id, source_sha, action: { class: action.class, target: action.target } } as const;
  if (requestId && approval.tier === "O" && approval.single_use) {
    return { operational_approval: { ...binding, source: "owner", request_id: requestId } };
  }
  // A wildcard, implicit trust rule, or legacy special approver must not
  // silently acquire the ability to authorize an operational dispatch.
  if (requestId || approval.tier !== "D" || !grant || grant.trust_rule_id ||
      (grant.kind != null && grant.kind !== "delegate") || grant.id !== approval.grant_id ||
      grant.owner_user_id !== approval.owner_user_id || grant.workspace_id !== approval.workspace_id ||
      !grant.scopes.some(scope => scope.class === action.class && scope.targets.includes(action.target))) return {};
  return { operational_approval: { ...binding, source: "delegate", grant_id: grant.id,
    delegate_agent_id: grant.delegate_agent_id } };
}
