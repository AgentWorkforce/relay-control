import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createApp } from "../src/app.js";
import type { SelfhostConfig } from "../src/config.js";
import { migrate } from "../src/migrations.js";
import { LINEAR_PLUGIN_PATH, renderComment, sha256 } from "../src/pipeline-plugins/linear-contract.js";
import type { SessionShareCheck } from "../src/sessions/share-check.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const token = "synthetic-provider-credential";
const webhookSecret = "synthetic-webhook-key";
const providerOrg = randomUUID();
const providerActor = randomUUID();
const teamId = randomUUID();
const issueId = randomUUID();
const unknownIssue = randomUUID();
const fixture = { id: issueId, identifier: "ENG-123", title: "Repair timeout", team: { id: teamId },
  updatedAt: new Date().toISOString(), description: "provider description must never cross Control" };
const active = { enabled: true, dryRun: false, suggestions: true, optedOutTeams: [], optedOutIssues: [] };
const aggregate = { sessions: 2, lastCompletedOn: "2026-12-28" };
const sessionId = "fixture-verified-session";
const pages = { hasNextPage: false, endCursor: null };

async function setup(t: TestContext) {
  const db = new PGliteDatabase();
  await migrate(db);
  const config: SelfhostConfig = {
    databaseUrl: "unused", publicBaseUrl: "https://control.example.test",
    relaycastUrl: "http://relaycast.internal", relaycastPublicUrl: "https://relay.example.test",
    relayhistoryUrl: "http://history.internal", relayhistoryPublicUrl: "https://history.example.test",
    sessionReadApi: { url: "http://history.internal", publicUrl: "https://history.example.test", secret: "fixture-read-key" },
    bootstrapToken: "fixture-bootstrap-key",
    encryptionKeyring: { active: { id: "test", key: Buffer.alloc(32, 5) } },
    internalServiceToken: "fixture-service-key", port: 3000, host: "127.0.0.1",
    oauthRedirectUrl: "https://control.example.test/callback", dashboardUrl: "https://app.example.test",
  };
  const store = new ControlPlaneStore(db, config.encryptionKeyring, 0, { tenancy: "multi" });
  const org = await store.createOrganization({ name: "Fixture tenant", ownerEmail: "owner@example.test", ownerName: "Owner" });
  const ws = await store.createWorkspace({ organizationId: org.id, name: "Fixture workspace", relaycastApiKey: "fixture-relay-key" });
  const other = await store.createWorkspace({ organizationId: org.id, name: "Other workspace", relaycastApiKey: "fixture-other-key" });
  const session = await db.transaction((tx) => store.issueBrowserSession(tx, {
    userId: org.owner.id, organizationId: org.id, workspaceId: ws.id, label: "linear-plugin-test",
  }));
  const comments = new Map<string, string>();
  const replies = new Map<string, string[]>();
  const operations: string[] = [];
  const flags: { loseCreateResponse?: boolean; hideComments?: boolean; issueLookup: "live" | "missing" | "auth" | "forbidden" | "outage" | "network" | "mixed" | "wrong-identity" } = { issueLookup: "live" };
  const linearPluginFetch = (async (url: string, init: RequestInit) => {
    assert.equal(url, "https://api.linear.app/graphql");
    assert.equal(new Headers(init.headers).get("authorization"), token);
    assert.equal(init.redirect, "error");
    const { query, variables } = JSON.parse(String(init.body));
    assert.doesNotMatch(query, /description|issueUpdate/u);
    const operation = query.match(/(?:query|mutation) (\w+)/u)?.[1];
    operations.push(operation);
    const respond = (data: unknown) => Response.json({ data });
    switch (operation) {
      case "PluginViewer": return respond({ viewer: { id: providerActor,
        organization: { id: flags.issueLookup === "wrong-identity" ? randomUUID() : providerOrg } } });
      case "PluginList":
      case "PluginIssue":
      case "PluginIssueId":
        return respond({ issues: { nodes: variables.id === unknownIssue || variables.key === "OTH-1" ? [] : [fixture], pageInfo: pages } });
      case "PluginPullRequest": return respond({ attachmentsForURL: { nodes: [{ issue: fixture }], pageInfo: pages } });
      case "PluginFindComment": {
        const missing = { message: "Entity not found: Issue", path: ["issue"], extensions: { code: "ENTITY_NOT_FOUND" } };
        switch (flags.issueLookup) {
          case "missing":
          case "wrong-identity": return Response.json({ data: null, errors: [missing] });
          case "auth": return Response.json({ data: null, errors: [missing] }, { status: 401 });
          case "forbidden": return Response.json({ data: null, errors: [{ ...missing, extensions: { code: "FORBIDDEN" } }] });
          case "outage": return Response.json({ data: null, errors: [missing] }, { status: 503 });
          case "mixed": return Response.json({ data: null, errors: [missing, { message: "upstream unavailable" }] });
          case "network": throw new Error("provider connection lost");
        }
        const body = flags.hideComments ? undefined : comments.get(variables.id);
        return respond({ issue: { id: variables.issue,
          comments: { nodes: body ? [{ id: variables.id, body, user: { id: providerActor } }] : [], pageInfo: pages } } });
      }
      case "PluginCreateComment":
        comments.set(variables.input.id, variables.input.body);
        if (flags.loseCreateResponse) throw new Error("provider response lost");
        return respond({ commentCreate: { success: true, comment: { id: variables.input.id, issue: { id: variables.input.issueId } } } });
      case "PluginUpdateComment":
        comments.set(variables.id, variables.input.body);
        return respond({ commentUpdate: { success: true, comment: { id: variables.id, issue: { id: issueId } } } });
      case "PluginDeleteComment":
        comments.delete(variables.id);
        replies.delete(variables.id);
        return respond({ commentDelete: { success: true } });
      default: throw new Error("unexpected GraphQL operation");
    }
  }) as typeof fetch;
  const owners = new Map([[sessionId, org.owner.id]]);
  const shareCheck: SessionShareCheck = {
    async verify(identity, reader, purpose) {
      assert.equal(reader, identity.ownerUserId);
      assert.equal(purpose, "create");
      return identity.source === "claude" && identity.ownerOrganizationId === org.id && identity.ownerWorkspaceId === ws.id &&
        owners.get(identity.sessionId) === reader
        ? { outcome: "owned_live_readable", attested: identity }
        : { outcome: "refused", reason: "not_owner" };
    },
    async events() { throw new Error("unexpected event fetch"); },
  };
  const server = createServer(createApp({ config, store, linearPluginFetch, sessionAudienceEngine: null, shareCheck }));
  const origin = await listen(server);
  t.after(async () => { await close(server); await db.close(); });
  const adminPath = `/api/v1/workspaces/${ws.id}/pipeline-plugins/linear`;
  const admin = (suffix: string, body?: unknown) => request(origin, adminPath + suffix, {
    method: body ? "PUT" : "GET", token: session.accessToken, body,
  });
  const installed = await admin("/install", { token, webhookSecret, teamIds: [teamId] });
  assert.equal(installed.status, 200, installed.raw);
  const runner = installed.body.runnerBearer as string;
  const scope = { orgId: org.id, workspaceId: ws.id };
  const run = (operation: string, input: unknown, workspaceId = ws.id, bearer = runner) =>
    request(origin, `${LINEAR_PLUGIN_PATH}/${operation}`, { method: "POST", token: bearer, body: { scope: { ...scope, workspaceId }, input } });
  const suggestion = { ownerId: org.owner.id, sessionId, source: "claude", issueId, dedupeKey: sha256("fixture"), score: 0.75 };
  const deleteWorkspace = () => store.deleteWorkspace({ organizationId: org.id, workspaceId: ws.id,
    allowLast: false, actor: { kind: "bootstrap" } });
  return { db, origin, admin, run, installed, other, scope, ownerId: org.owner.id,
    comments, replies, operations, flags, owners, suggestion, deleteWorkspace };
}

test("fixed ops enforce tenant, dry run, provider custody, idempotency and disabled erasure", async (t) => {
  const f = await setup(t);
  const comment = { issueId, commentId: randomUUID() };
  assert(!f.installed.raw.includes(token));
  const sealed = (await f.db.query<{ encrypted_credentials: string }>("SELECT encrypted_credentials FROM linear_plugin_installs")).rows[0];
  assert(sealed && !sealed.encrypted_credentials.includes(token));
  assert.equal((await f.run("getConfig", {})).body.dryRun, true);
  assert.equal((await f.run("getConfig", {}, f.other.id)).status, 403);
  assert.equal((await f.run("getConfig", {}, undefined, token)).status, 401);
  assert.equal((await f.run("issueUpdate", {})).status, 404);
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 403);
  assert.equal((await f.admin("", active)).status, 200);
  const page = await f.run("listIssues", { cursor: null });
  assert.deepEqual(page.body, { issues: [{ id: issueId, key: "ENG-123", title: fixture.title }], cursor: null });
  assert.deepEqual((await f.run("getIssue", { pullRequest: "https://github.com/example/repo/pull/12" })).body, { issues: page.body.issues });

  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 200);
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 200);
  assert.equal(f.operations.filter((operation) => operation === "PluginCreateComment").length, 1);
  assert.equal((await f.run("updateComment", { ...comment, issueId: unknownIssue, aggregate, erasure: false })).status, 403);
  assert.equal((await f.run("findComment", comment)).body.digest, sha256(renderComment(aggregate)));

  await f.admin("", { ...active, enabled: false, dryRun: true });
  const grows = await f.run("updateComment", { ...comment, aggregate: { ...aggregate, sessions: 3 }, erasure: true });
  assert.equal(grows.status, 409);
  assert.equal(grows.body.error, "linear_plugin_erase_rewrite_requires_delete");
  for (const lastCompletedOn of ["2026-12-29", "2026-12-27"]) {
    const rewrite = { ...aggregate, lastCompletedOn };
    assert.equal((await f.run("updateComment", { ...comment, aggregate: rewrite, erasure: true })).status, 200);
    assert.equal((await f.run("findComment", comment)).body.digest, sha256(renderComment(rewrite)));
  }
  assert.equal((await f.run("updateComment", { ...comment, aggregate: { ...aggregate, sessions: 1 }, erasure: true })).status, 200);
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  const absent = { ...comment, commentId: randomUUID() };
  assert.equal((await f.run("deleteComment", { ...absent, erasure: true })).status, 200);
  await f.admin("", active);
  assert.equal((await f.run("createComment", { ...absent, aggregate })).status, 403);
  assert.match(f.comments.get(comment.commentId)!, /^Agent Relay removed its work-group update\./u);
  assert(!f.operations.includes("PluginDeleteComment"));
});

test("signed webhook stores only issue identifiers and titles; suggestions stay in the owner inbox", async (t) => {
  const f = await setup(t);
  const path = `/webhooks/pipeline-plugins/linear/${f.installed.body.webhookId}`;
  const webhook = (timestamp: number, action = "create", bad = false) => {
    const rawBody = JSON.stringify({
      organizationId: providerOrg, webhookTimestamp: timestamp, type: "Issue", action, data: { ...fixture, teamId },
    });
    const signature = createHmac("sha256", webhookSecret).update(rawBody).digest("hex");
    return request(f.origin, path, { method: "POST", rawBody, headers: { "linear-signature": bad ? "a".repeat(64) : signature } });
  };
  assert.equal((await webhook(Date.now(), "create", true)).status, 401);
  assert.equal((await webhook(Date.now() - 120_000)).status, 401);
  const current = Date.now();
  assert.equal((await webhook(current)).status, 200);
  assert.deepEqual((await f.db.query("SELECT issue_id, issue_key, title FROM linear_plugin_issue_intake")).rows,
    [{ issue_id: issueId, issue_key: fixture.identifier, title: fixture.title }]);
  assert.equal((await webhook(current + 1, "remove")).status, 200);
  assert.equal((await webhook(current)).status, 200);
  assert.deepEqual((await f.db.query("SELECT issue_key, title FROM linear_plugin_issue_intake")).rows,
    [{ issue_key: null, title: null }]);

  await f.admin("", active);
  const suggestion = f.suggestion;
  assert.equal((await f.run("publishSuggestion", suggestion)).status, 200);
  assert.equal((await f.run("publishSuggestion", suggestion)).status, 200);
  const inbox = await f.db.query<{ question: string }>("SELECT question FROM human_inbox_questions");
  assert.equal(inbox.rows.length, 1);
  assert.match(inbox.rows[0]!.question, /ENG-123/u);
  assert(!inbox.rows[0]!.question.includes(fixture.description));
  await f.admin("/opt-out", { optedOut: true });
  assert.equal((await f.run("publishSuggestion", { ...suggestion, dedupeKey: sha256("after opt-out") })).status, 403);
  assert.equal(f.comments.size, 0);
});

test("B3 erased issue confirms comment absence while provider or credential failure stays retryable", async (t) => {
  const f = await setup(t);
  assert.equal((await f.admin("", active)).status, 200);
  const comment = { issueId, commentId: randomUUID() };
  assert.equal((await f.run("createComment", { ...comment, aggregate: { sessions: 1, lastCompletedOn: "2026-12-28" } })).status, 200);

  for (const failure of ["auth", "forbidden", "outage", "network", "mixed", "wrong-identity"] as const) {
    f.flags.issueLookup = failure;
    const find = await f.run("findComment", comment);
    assert.equal(find.status, 502, failure);
    assert.equal(find.body.error, "linear_upstream_unavailable");
  }

  f.comments.clear();
  f.flags.issueLookup = "missing";
  await f.admin("", { ...active, enabled: false, dryRun: true });
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  assert(f.operations.includes("PluginViewer"));
  assert(!f.operations.includes("PluginDeleteComment"));
});

test("C1 reads the base settings route and refuses GET on admin action suffixes", async (t) => {
  const f = await setup(t);
  const response = await f.admin("");
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.installed, true);
  assert.equal(response.body.config.enabled, false);
  assert.equal(response.body.config.dryRun, true);
  assert.equal((await f.admin("/install")).status, 404);
  assert.equal((await f.admin("/opt-out")).status, 404);
});

test("C2 workspace deletion cascades verified erasures and fences unfinished retractions", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  const comment = { issueId, commentId: randomUUID() };
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 200);
  assert.equal(await f.deleteWorkspace(), "in_use");
  f.flags.issueLookup = "outage";
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 502);
  assert.equal(await f.deleteWorkspace(), "in_use");
  f.flags.issueLookup = "live";
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.equal(await f.deleteWorkspace(), "deleted");
  assert.equal((await f.db.query("SELECT 1 FROM linear_plugin_comment_bindings")).rows.length, 0);
  assert.equal((await f.run("getConfig", {})).status, 403);
});

test("C3 more than 1,000 opt-outs preserve authorization and erasure", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  const comment = { issueId, commentId: randomUUID() };
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 200);
  await f.db.query(`
    WITH added AS (
      INSERT INTO users (id,email,name)
      SELECT gen_random_uuid(), 'opt-out-' || n || '@example.test', 'Fixture member'
      FROM generate_series(1, 1000) n RETURNING id
    )
    INSERT INTO linear_plugin_user_opt_outs (workspace_id,user_id) SELECT $1,id FROM added`, [f.scope.workspaceId]);
  assert.equal((await f.admin("/opt-out", { optedOut: true })).status, 200);
  const config = await f.run("getConfig", {});
  assert.equal(config.status, 200, config.raw);
  assert.equal(config.body.optedOutUsers.length, 1000);
  assert.equal(config.body.dryRun, true);
  assert.equal((await f.admin("")).body.optOutListOverflow, true);
  assert.equal((await f.run("listIssues", { cursor: null })).status, 200);
  assert.equal((await f.run("createComment", { ...comment, commentId: randomUUID(), aggregate })).status, 403);
  assert.equal((await f.run("publishSuggestion", f.suggestion)).status, 403);
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
});

test("C4 the same owner UUID in uppercase still honors the opt-out", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  assert.equal((await f.admin("/opt-out", { optedOut: true })).status, 200);
  assert.equal((await f.run("publishSuggestion", { ...f.suggestion, ownerId: f.ownerId.toUpperCase() })).status, 403);
  assert.equal((await f.db.query("SELECT 1 FROM human_inbox_questions")).rows.length, 0);
  await f.admin("/opt-out", { optedOut: false });
  assert.equal((await f.run("publishSuggestion", { ...f.suggestion, ownerId: f.ownerId.toUpperCase() })).status, 200);
});

test("C5 refused creates cannot claim an existing same-author comment", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  for (const issue of [unknownIssue, issueId]) {
    const comment = { issueId: issue, commentId: randomUUID() };
    const unchanged = renderComment(aggregate);
    f.comments.set(comment.commentId, unchanged);
    assert.equal((await f.run("createComment", { ...comment, aggregate })).status, issue === unknownIssue ? 403 : 409);
    assert.equal((await f.db.query("SELECT 1 FROM linear_plugin_comment_bindings WHERE comment_id=$1", [comment.commentId])).rows.length, 0);
    assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
    assert.equal(f.comments.get(comment.commentId), unchanged);
  }
  assert(!f.operations.includes("PluginUpdateComment"));
  assert(!f.operations.includes("PluginDeleteComment"));
});

test("C5 an uncertain create is recoverable only with its Control-issued marker", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  const comment = { issueId, commentId: randomUUID() };
  f.flags.loseCreateResponse = true;
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 502);
  const genuine = f.comments.get(comment.commentId)!;
  assert.match(genuine, /Agent Relay reference:/u);
  f.comments.set(comment.commentId, renderComment(aggregate));
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 409);
  assert.equal(f.comments.get(comment.commentId), renderComment(aggregate));
  f.comments.set(comment.commentId, genuine);
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
});

test("C6 pending inbox quota returns 429", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  for (let n = 0; n < 20; n++) {
    const response = await f.run("publishSuggestion", { ...f.suggestion, dedupeKey: sha256(String(n)) });
    assert.equal(response.status, 200, response.raw);
  }
  const exceeded = await f.run("publishSuggestion", { ...f.suggestion, dedupeKey: sha256("over quota") });
  assert.equal(exceeded.status, 429, exceeded.raw);
  assert.equal(exceeded.body.error, "pending_question_limit");
});

test("suggestions require the verified owner of the exact source session", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  f.owners.set(sessionId, randomUUID());
  const wrongOwner = await f.run("publishSuggestion", f.suggestion);
  assert.equal(wrongOwner.status, 403, wrongOwner.raw);
  f.owners.set(sessionId, f.ownerId);
  assert.equal((await f.run("publishSuggestion", { ...f.suggestion, source: "codex" })).status, 403);
  assert.equal((await f.run("publishSuggestion", { ...f.suggestion, sessionId: "unverified" })).status, 403);
  assert.equal((await f.db.query("SELECT 1 FROM human_inbox_questions")).rows.length, 0);
  assert.equal((await f.run("publishSuggestion", f.suggestion)).status, 200);
});

test("erasure retracts plugin text without deleting human replies or replaying a write", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  const comment = { issueId, commentId: randomUUID() };
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 200);
  f.replies.set(comment.commentId, ["Human reply"]);
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.match(f.comments.get(comment.commentId)!, /^Agent Relay removed its work-group update\./u);
  assert(!f.comments.get(comment.commentId)!.includes(renderComment(aggregate)));
  assert.deepEqual(f.replies.get(comment.commentId), ["Human reply"]);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  assert.equal((await f.run("deleteComment", { ...comment, erasure: true })).status, 200);
  assert.equal(f.operations.filter((op) => op === "PluginUpdateComment").length, 1);
  assert(!f.operations.includes("PluginDeleteComment"));
});

test("C7 a repeated erasure retracts a plugin comment that became visible late", async (t) => {
  const f = await setup(t);
  await f.admin("", active);
  const comment = { issueId, commentId: randomUUID() };
  const erase = () => f.run("deleteComment", { ...comment, erasure: true });
  f.flags.hideComments = true;
  f.flags.loseCreateResponse = true;
  assert.equal((await f.run("createComment", { ...comment, aggregate })).status, 502);
  assert.match(f.comments.get(comment.commentId)!, /Agent Relay reference:/u);
  assert.equal((await erase()).status, 200);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  assert(!f.operations.includes("PluginUpdateComment"));

  f.flags.hideComments = false;
  f.replies.set(comment.commentId, ["Human reply"]);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: true, digest: sha256(renderComment(aggregate)) });
  assert.equal((await erase()).status, 200);
  assert.match(f.comments.get(comment.commentId)!, /^Agent Relay removed its work-group update\./u);
  assert.deepEqual(f.replies.get(comment.commentId), ["Human reply"]);
  assert.deepEqual((await f.run("findComment", comment)).body, { present: false });
  const operations = f.operations.length;
  assert.equal((await erase()).status, 200);
  assert.deepEqual(f.operations.slice(operations), ["PluginFindComment"]);
  assert.equal(f.operations.filter((op) => op === "PluginUpdateComment").length, 1);
});
