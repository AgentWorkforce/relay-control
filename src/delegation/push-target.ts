/**
 * Branch grammar and `push` targets, as Cloud's push-target.ts: a change to
 * one needs the other.
 */
export const MAX_TARGET_LENGTH = 256;
export const REPO_PART = "[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_.-]{1,100}";
export const SHA40 = "[0-9a-f]{40}";
/**
 * A branch name as `git check-ref-format --branch` accepts it: no control
 * character, space, `~ ^ : ? * [ \`, `..` or `@{`; no component starting with
 * `.` or ending in `.lock`; no leading `-` or `/`, no `//`, no trailing `/` or
 * `.`; not `@` or `HEAD`. Git forbids `:`, so the branch always ends at the `:` before
 * the head sha, and the target's separators stay unambiguous.
 */
export const BRANCH = String.raw`(?![-./])(?![^:]*\.\.)(?![^:]*@\{)(?![^:]*/\.)(?![^:]*\.lock(?:/|:))(?![^:]*//)(?![^:]*[/.]:)(?!@:)(?!HEAD:)[^\s\x00-\x1f\x7f~^:?*[\\]{1,200}`;
/**
 * `push` targets: the two steps of feature-branch work that come before a PR
 * number exists, so `pr_ops` cannot name them.
 * - `<repo>:<branch>@<sha40>`: push that commit to that branch. Git allows `@`
 *   in a branch, so the sha is what follows the last one.
 * - `<repo>:pr-open:<head>[-><base>]`: open a PR. Git also allows `->` in a
 *   branch, so a branch holding one is refused rather than guessed at.
 * The branch pushed, and a PR's head, is never a shared branch
 * (isSharedBranch), forced or not. No name list knows a repository's default
 * or protected branches, and relay-control reads no GitHub state, so redeeming
 * a branch push answers condition_unavailable here (service.ts).
 */
export type PushTarget =
  | { op: "push"; repo: string; branch: string; sha: string }
  | { op: "pr_open"; repo: string; head: string; base: string | null };
const PUSH_REF = new RegExp(`^(${REPO_PART}):(.+)@(${SHA40})$`, "u");
const PR_OPEN = new RegExp(`^(${REPO_PART}):pr-open:(.+)$`, "u");
const WHOLE_BRANCH = new RegExp(`^${BRANCH}:$`, "u");
/**
 * Git allows these in a branch, but a delegate line cannot show them exactly
 * (`]` would close it; the rest are invisible, reorder text or have no assigned form), so the node
 * refuses the whole approval. Refused here instead, when it is requested.
 */
const NOT_SHOWABLE = /[\]\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const isBranch = (name: string) => WHOLE_BRANCH.test(`${name}:`) && !NOT_SHOWABLE.test(name) && !name.includes("->") &&
  // `git push origin refs/heads/main` pushes main, and `git push origin +main` forces it:
  // a qualified ref or a leading `+` is not a branch name here.
  !/^(?:\+|(?:refs|heads|remotes|tags)\/)/iu.test(name);
const SHARED_BRANCHES: ReadonlySet<string> = new Set(["main", "master", "trunk", "dev", "develop", "development",
  "production", "prod", "live", "staging", "stage", "stable", "next", "canary", "alpha", "beta", "preview", "release", "deploy", "gh-pages"]);
/** A branch others build or deploy from, by name: never a `push` target. */
export function isSharedBranch(name: string): boolean {
  const branch = name.toLowerCase();
  return SHARED_BRANCHES.has(branch) || /^(?:releases?|deploy|trunk-train|gh-readonly-queue)\//u.test(branch);
}

export function parsePushTarget(target: string): PushTarget | null {
  if (target.length > MAX_TARGET_LENGTH) return null;
  const open = PR_OPEN.exec(target);
  if (open) {
    const [head = "", base = null, ...rest] = open[2]!.split("->");
    if (rest.length || !isBranch(head) || isSharedBranch(head) || (base !== null && (!isBranch(base) || base === head))) return null;
    return { op: "pr_open", repo: open[1]!, head, base };
  }
  const push = PUSH_REF.exec(target);
  if (!push || !isBranch(push[2]!) || isSharedBranch(push[2]!)) return null;
  return { op: "push", repo: push[1]!, branch: push[2]!, sha: push[3]! };
}
