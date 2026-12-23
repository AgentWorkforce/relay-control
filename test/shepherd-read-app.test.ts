import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { mintGithubInstallationToken } from "../src/admin/github-app.js";
import type { McpContext } from "../src/mcp/context.js";
import { runShepherdGithub } from "../src/shepherd/github.js";
import { loadShepherdReadApp, shepherdGithub, type ShepherdReadApp } from "../src/shepherd/read-app.js";
import { scanGithub } from "../src/shepherd/watch.js";

const privateKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const pin = { repoId: "12", repo: "acme/test", workspaceId: randomUUID() };
const app: ShepherdReadApp = { privateKey, appId: "24", installationId: "42", allowlist: [pin], optionalReads: [] };
const permissions = { contents: "read", pull_requests: "read", checks: "read", statuses: "read", issues: "read" };
const token = "ghs_private_installation_fixture";
const selected = { total_count: 1, repositories: [{ id: 12 }] };
const mint = (overrides = {}) => Response.json({
  token, expires_at: new Date(Date.now() + 1800000).toISOString(), permissions: { ...permissions, metadata: "read" }, ...overrides,
}, { status: 201 });

test("only a complete file-based installation with exact pinned allowlist entries can start", t => {
  const dir = mkdtempSync(join(tmpdir(), "read-app-test-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const file = join(dir, "private-fixture.pem");
  writeFileSync(file, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  const env = {
    SELFHOST_SHEPHERD_GITHUB_APP_ID: "24",
    SELFHOST_SHEPHERD_GITHUB_APP_INSTALLATION_ID: "42",
    SELFHOST_SHEPHERD_GITHUB_APP_PRIVATE_KEY_FILE: file,
    SELFHOST_SHEPHERD_GITHUB_APP_ALLOWLIST: JSON.stringify([pin]),
  };
  const load = (changes = {}) => loadShepherdReadApp({ ...env, ...changes }, [pin]);
  assert.equal(loadShepherdReadApp({ SELFHOST_GITHUB_APP_ID: "24" }), null);
  assert.deepEqual(load()?.allowlist, [pin]);
  assert.deepEqual(load()?.optionalReads, []);
  assert.deepEqual(load({ SELFHOST_SHEPHERD_GITHUB_APP_OPTIONAL_READS: "actions,deployments" })?.optionalReads,
    ["actions", "deployments"]);
  for (const change of [
    { SELFHOST_SHEPHERD_GITHUB_APP_ID: undefined }, { SELFHOST_SHEPHERD_GITHUB_APP_INSTALLATION_ID: "../other" },
    { SELFHOST_SHEPHERD_GITHUB_APP_PRIVATE_KEY_FILE: "private-fixture-unreadable" },
    { SELFHOST_SHEPHERD_GITHUB_APP_PRIVATE_KEY: "private-fixture" },
    { SELFHOST_SHEPHERD_GITHUB_APP_OPTIONAL_READS: "workflows" },
    ...[[], [pin, pin], [{ ...pin, repoId: "13" }], [{ ...pin, repo: "acme/other" }],
      [{ ...pin, workspaceId: randomUUID() }], [{ repoId: "12" }]]
      .map(rows => ({ SELFHOST_SHEPHERD_GITHUB_APP_ALLOWLIST: JSON.stringify(rows) })),
  ]) assert.throws(() => load(change), e => e instanceof Error && !e.message.includes("private-fixture"));
  writeFileSync(file, "private-fixture-invalid");
  assert.throws(() => load(), /RSA 2048/);
});

function transport(responses: Response[]) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const fetchImpl: typeof fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    const reply = responses.shift();
    if (!reply) throw new Error("unexpected request");
    return reply;
  };
  return { calls, fetchImpl };
}

test("one repository, exact read permissions, independent verification before GraphQL sweep", async () => {
  const f = transport([mint(), Response.json(selected), Response.json({ id: 12, full_name: pin.repo, node_id: "R12" }),
    Response.json({ data: { node: { id: "R12", nameWithOwner: pin.repo, changes: {
      nodes: [], pageInfo: { hasNextPage: false, endCursor: null },
    } } } })]);
  const github = shepherdGithub(app, f.fetchImpl)(pin);
  const scan = await scanGithub(github, { ...pin, workflow: "pulls" });
  assert.deepEqual(scan.errors, []);
  assert.equal(scan.wrapped, true);
  assert.deepEqual(f.calls.map(c => c.url), [
    "https://api.github.com/app/installations/42/access_tokens",
    "https://api.github.com/installation/repositories?per_page=2",
    "https://api.github.com/repositories/12", "https://api.github.com/graphql",
  ]);
  assert.deepEqual(JSON.parse(String(f.calls[0]?.init?.body)), { repository_ids: [12], permissions });
  for (const { init } of f.calls) assert.equal(init?.redirect, "error");
  for (const { init } of f.calls.slice(1)) assert.equal(new Headers(init?.headers).get("authorization"), "Bearer " + token);
  assert.ok(!JSON.stringify(scan).includes(token));
});

test("reject and revoke wider or missing permissions, mismatched repository set and missing proof", async () => {
  for (const [response, proof] of [
    [mint({ permissions: { ...permissions, checks: "write" } }), Response.json(selected)],
    [mint({ permissions: { ...permissions, actions: "read" } }), Response.json(selected)],
    [mint({ permissions: { ...permissions, metadata: "write" } }), Response.json(selected)],
    [mint({ permissions: { ...permissions, checks: undefined } }), Response.json(selected)],
    [mint({ repositories: [{ id: 13 }] }), Response.json(selected)],
    [mint(), Response.json({ total_count: 2, repositories: [{ id: 12 }, { id: 13 }] })],
    [mint(), new Response("untrusted", { status: 403 })],
  ] as const) {
    const f = transport([response, proof, new Response(null, { status: 204 })]);
    await assert.rejects(shepherdGithub(app, f.fetchImpl)(pin).token(pin.workspaceId), /installation_scope_invalid/);
    assert.equal(f.calls.at(-1)?.url, "https://api.github.com/installation/token");
    assert.equal(f.calls.at(-1)?.init?.method, "DELETE");
  }
});

test("denial, a missing optional permission and upstream failure never use the default reader", async () => {
  const f = transport([new Response("sensitive", { status: 403 })]);
  let fallback = 0;
  const provider = shepherdGithub(app, f.fetchImpl);
  const ctx = {
    workspace: { id: pin.workspaceId }, shepherdGithub: provider,
    taskGithub: { token: async () => { fallback++; return null; }, fetchImpl: f.fetchImpl },
  } as unknown as McpContext;
  for (const override of [{ workspaceId: randomUUID() }, { repoId: "13" }, { repo: "acme/other" }]) {
    await assert.rejects(provider({ ...pin, ...override }).token(pin.workspaceId), /shepherd_repo_denied/);
  }
  const excluded = { ...pin, repoId: "13" };
  for (const action of ["repo", "runs", "deployments"]) {
    assert.deepEqual(await runShepherdGithub(ctx, excluded, { action }), { error: "shepherd_repo_denied" });
  }
  const scan = await scanGithub(provider(excluded), { ...excluded, workflow: "pulls" });
  assert.deepEqual(scan.errors, ["shepherd_repo_denied"]);
  assert.deepEqual(scan.items, []);
  assert.equal(scan.wrapped, false);
  for (const [action, expected] of [["runs", "github_actions_unavailable"], ["deployments", "github_deployments_unavailable"]]) {
    assert.deepEqual(await runShepherdGithub(ctx, pin, { action }), { error: expected });
  }
  assert.equal(f.calls.length, 0);
  assert.deepEqual(await runShepherdGithub(ctx, pin, { action: "repo" }), { error: "github_unavailable" });
  assert.equal(f.calls.length, 1);
  assert.equal(fallback, 0);
});

test("optional settings grant precisely the selected extra read and leave scoped write callers unchanged", async () => {
  for (const read of ["actions", "deployments"] as const) {
    const expected = { ...permissions, [read]: "read" };
    const f = transport([mint({ permissions: expected }), Response.json(selected)]);
    const github = shepherdGithub({ ...app, optionalReads: [read] }, f.fetchImpl)(pin);
    assert.equal(await github.token(pin.workspaceId), token);
    assert.deepEqual(JSON.parse(String(f.calls[0]?.init?.body)).permissions, expected);
  }
  for (const workflows of [true, false]) {
    const expected = { contents: "write", pull_requests: "write", ...(workflows ? { workflows: "write" } : {}) };
    const f = transport([mint({ permissions: expected }), Response.json(selected)]);
    const result = await mintGithubInstallationToken(app, "42", f.fetchImpl, { repositoryId: 12, workflows });
    assert.equal(result.accessToken, token);
    assert.deepEqual(JSON.parse(String(f.calls[0]?.init?.body)).permissions, expected);
  }
});

test("a wake deadline covers mint and verification but leaves rejected token cleanup independent", async () => {
  for (const stage of ["POST","GET"]) {
    const deadline = new AbortController();
    const calls: string[] = [];
    const github = shepherdGithub(app, async (_url, init) => {
      const method = init?.method!;
      calls.push(method);
      if (method === "DELETE") {
        assert.equal(init?.signal?.aborted, false);
        return new Response(null, {status:204});
      }
      if (method === stage) {
        deadline.abort();
        assert.equal(init?.signal?.aborted, true);
      }
      if (method === "POST") return mint();
      init?.signal?.throwIfAborted();
      return Response.json(selected);
    })(pin, deadline.signal);
    await assert.rejects(github.token(pin.workspaceId));
    assert.deepEqual(calls, stage === "POST" ? ["POST","DELETE"] : ["POST","GET","DELETE"]);
  }
});
