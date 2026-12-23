import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import { loadMcpOAuthConfig } from "../src/mcp/oauth/config.js";
import { appIntakeRepo, controlIntakeRepo } from "../src/shepherd/ci-intake.js";
import { rotatingWakeFixture } from "./chatgpt-events.fixture.js";

const privateKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const permissions = {
  contents: "read",
  pull_requests: "read",
  checks: "read",
  statuses: "read",
  issues: "read",
  actions: "read",
  metadata: "read",
};
const secret = "ghs_fixture_private";
const pageInfo = { hasNextPage: false };
export const head = "a".repeat(40);
const pull = {
  number: 7,
  state: "OPEN",
  isDraft: true,
  mergeable: "CONFLICTING",
  title: secret,
  labels: { pageInfo, nodes: [{ name: "merge-train:hold" }, { name: secret }] },
  commits: { nodes: [{ commit: { statusCheckRollup: { state: "FAILURE" } } }] },
};
const run = { id: 123, head_sha: head, run_attempt: 2, status: "completed", conclusion: "cancelled", name: secret };
export const job = { ...run, id: 2, run_id: 123, conclusion: "failure" };

export async function pilot(t: test.TestContext, app = false, postgresUrl?: string) {
  const { repo, repoId } = app ? appIntakeRepo : controlIntakeRepo;
  const slug = repo.split("/")[1];
  const id = Number(repoId);
  const repository = { id, full_name: repo, node_id: "R1" };
  const state = {
    snapshot: { id: "R1", nameWithOwner: repo, pullRequests: { totalCount: 1, pageInfo, nodes: [pull] } },
    run: { ...run, repository },
    jobs: { total_count: 1, jobs: [job] },
    after: async () => {},
  };
  const calls: string[] = [];
  const f = await rotatingWakeFixture(t, postgresUrl, "gpt-repo-" + slug + "-shepherd", async (url, options) => {
    const path = new URL(String(url)).pathname;
    calls.push(path);
    if (path === "/app/installations/42/access_tokens")
      return Response.json(
        {
          token: secret,
          expires_at: new Date(Date.now() + 1800000).toISOString(),
          permissions,
        },
        { status: 201 },
      );
    if (path === "/installation/repositories") return Response.json({ total_count: 1, repositories: [{ id }] });
    const base = "/repositories/" + id;
    if (path === base) return Response.json(repository);
    if (path === "/graphql") {
      assert.deepEqual(JSON.parse(String(options?.body)).variables, { id: "R1" });
      await state.after();
      return Response.json({ data: { node: state.snapshot } });
    }
    if (path === base + "/actions/runs/123") return Response.json(state.run);
    if (path === base + "/actions/runs/123/attempts/2/jobs") {
      await state.after();
      return Response.json(state.jobs);
    }
    throw Error(secret);
  });
  const b = f.binding;
  const pin = { workspaceId: b.workspaceId, repoId, repo };
  Object.assign(b, pin, { workflow: app ? "branches" : "pulls" });
  const raw = JSON.stringify([b]);
  const config = (enable?: string, env = "staging", workspace = b.workspaceId, triage = "on") =>
    loadMcpOAuthConfig(
      {
        SELFHOST_ENVIRONMENT: env,
        SELFHOST_MCP_EVENTS: "on",
        SELFHOST_REPO_SHEPHERDS: raw,
        SELFHOST_SHEPHERD_CI_INTAKE_WORKSPACE: workspace,
        SELFHOST_SHEPHERD_EVENT_TRIAGE: triage,
        SELFHOST_SHEPHERD_WAKE_EVIDENCE: enable,
      },
      () => undefined,
    ).shepherds![0]!;
  Object.assign(b, config("on"));
  f.config.shepherdReadApp = {
    appId: "24",
    installationId: "42",
    privateKey,
    allowlist: [pin],
    optionalReads: ["actions"],
  };
  const read = async (text: string, trusted = true) => {
    const dm = await f.deliver(text, trusted);
    const event = await f.get(dm.alias, "pool");
    return { ...dm, event, evidence: event.githubEvidence };
  };
  return { ...f, b, calls, read, state, configFor: config };
}
