import {
  GITHUB_BRANCH_EVENT, GITHUB_BRANCH_EVENT_DEFINITION, GITHUB_BRANCH_NEXT_STEPS,
  githubBranchEventFrom, isGitHubBranchWebhook, matchesGitHubBranchFilter, parseGitHubBranchArguments,
} from "./github-branch.js";
import type { GitHubEvent, GitHubWebhookInput } from "./github-event-common.js";
import {
  GITHUB_ISSUE_EVENT, GITHUB_ISSUE_EVENT_DEFINITION, GITHUB_ISSUE_NEXT_STEPS,
  githubIssueEventFrom, isGitHubIssueWebhook, matchesGitHubIssueFilter, parseGitHubIssueArguments,
} from "./github-issue.js";
import {
  GITHUB_PULL_REQUEST_EVENT, GITHUB_PULL_REQUEST_EVENT_DEFINITION, GITHUB_PULL_REQUEST_NEXT_STEPS,
  githubPullRequestEventFrom, isGitHubPullRequestWebhook, matchesGitHubPullRequestFilter,
  parseGitHubPullRequestArguments,
} from "./github-pull-request.js";

export { GitHubEventArgumentError, type GitHubWebhookInput } from "./github-event-common.js";

// The GitHub MCP Events this server offers. They share one ingress, one
// workspace lock and one ingest (service.ts ingestGitHubWebhook), and no
// webhook is ever more than one of them.

type Args = Record<string, unknown>;
export type GitHubEventType = {
  name: string;
  definition: { name: string; description: string; delivery: readonly string[]; inputSchema: unknown; payloadSchema: unknown };
  /** Names the event's data block in get_event. */
  label: string;
  nextSteps: string;
  isWebhook(eventType: string, payload: Record<string, unknown>): boolean;
  eventFrom(input: GitHubWebhookInput): GitHubEvent | null;
  /** Throws GitHubEventArgumentError. */
  parseArguments(raw: Args): Args;
  matches(args: Args, data: Record<string, unknown>): boolean;
};

export const GITHUB_EVENT_TYPES: readonly GitHubEventType[] = [
  { name: GITHUB_PULL_REQUEST_EVENT, definition: GITHUB_PULL_REQUEST_EVENT_DEFINITION, label: "GitHub pull request activity",
    nextSteps: GITHUB_PULL_REQUEST_NEXT_STEPS, isWebhook: isGitHubPullRequestWebhook, eventFrom: githubPullRequestEventFrom,
    parseArguments: parseGitHubPullRequestArguments, matches: matchesGitHubPullRequestFilter },
  { name: GITHUB_ISSUE_EVENT, definition: GITHUB_ISSUE_EVENT_DEFINITION, label: "GitHub issue activity",
    nextSteps: GITHUB_ISSUE_NEXT_STEPS, isWebhook: isGitHubIssueWebhook, eventFrom: githubIssueEventFrom,
    parseArguments: parseGitHubIssueArguments, matches: matchesGitHubIssueFilter },
  { name: GITHUB_BRANCH_EVENT, definition: GITHUB_BRANCH_EVENT_DEFINITION, label: "GitHub branch activity",
    nextSteps: GITHUB_BRANCH_NEXT_STEPS, isWebhook: isGitHubBranchWebhook, eventFrom: githubBranchEventFrom,
    parseArguments: parseGitHubBranchArguments, matches: matchesGitHubBranchFilter },
];

/** The GitHub event by that name, or undefined for any other event. */
export function githubEventType(name: unknown): GitHubEventType | undefined {
  return GITHUB_EVENT_TYPES.find((type) => type.name === name);
}

/** The GitHub event a normalized webhook is, or undefined when it is none of them. */
export function githubEventTypeOfWebhook(eventType: string, payload: Record<string, unknown>): GitHubEventType | undefined {
  return GITHUB_EVENT_TYPES.find((type) => type.isWebhook(eventType, payload));
}
