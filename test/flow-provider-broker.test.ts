import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { ConnectionStore } from "../src/admin/connections.js";
import { ProviderRegistry } from "../src/admin/providers.js";
import { FlowProviderBroker } from "../src/flow-provider-broker.js";
import { handleFlowsBroker } from "../src/flows-broker.js";
import { ControlPlaneStore } from "../src/store.js";
import { encryptSecret } from "../src/crypto.js";
import type { SqlExecutor } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

const app = {
  appId: "fixture-app",
  privateKey: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey,
};
const keys = { active: { id: "test", key: Buffer.alloc(32, 4) } };
const secret = "fixture-provider-broker-service-secret";
const repo = {
  host: "github" as const,
  owner: "example",
  repo: "project",
  baseBranch: "main",
  baseSha: "a".repeat(40),
  branch: "relayflow/proof",
};

async function setup(t: TestContext) {
  const db = new PGliteDatabase();
  await migrate(db);
  const control = new ControlPlaneStore(db, keys, 0, { tenancy: "multi" });
  const org = await control.createOrganization({
    name: "Fixture",
    ownerName: "Owner",
    ownerEmail: "owner@fixture.test",
  });
  const workspace = await control.createWorkspace({
    organizationId: org.id,
    name: "Primary",
    relaycastApiKey: "fixture-relaycast-key",
  });
  const other = await control.createWorkspace({
    organizationId: org.id,
    name: "Other",
    relaycastApiKey: "fixture-other-key",
  });
  const memberId = randomUUID();
  await db.query(
    "INSERT INTO users(id,email,name) VALUES($1,'member@fixture.test','Member')",
    [memberId],
  );
  await db.query(
    "INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'member')",
    [org.id, memberId],
  );
  const calls: Array<{
    url: string;
    method: string;
    body: any;
    authorization: string | null;
  }> = [];
  let slackFailure: string | null = null;
  let githubFailure: Record<string, string> | null = null;
  let badPermissions = false;
  let extraRepository = false;
  let revokeAlreadyDone = false;
  let revokeUnavailable = false;
  let revokeWait: (() => void) | undefined;
  let mrTarget = "main";
  let revokeAtMrRead = false;
  let refreshAtMrRead = false;
  let projectWait: { started: () => void; gate: Promise<void> } | undefined;
  let mintGate: Promise<void> | undefined;
  let mintStarted: (() => void) | undefined;
  const connections = new ConnectionStore(
    db,
    keys,
    new ProviderRegistry(),
    "https://control.test/callback",
    fetcher,
    {},
    app,
  );
  const imported = await connections.importGithubAppConnection({
    workspaceId: workspace.id,
    organizationId: org.id,
    installationId: "12345",
    actor: { kind: "service", subject: "fixture" },
  });
  async function fetcher(url: string, init: RequestInit) {
    let body =
      typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    const parsedUrl = new URL(url);
    if (parsedUrl.hostname === "slack.com" && init.method === "GET")
      body = Object.fromEntries(parsedUrl.searchParams);
    calls.push({
      url,
      method: init.method ?? "GET",
      body,
      authorization: new Headers(init.headers).get("authorization"),
    });
    if (body?.repository_ids && mintGate) {
      mintStarted?.();
      await mintGate;
    }
    if (url.endsWith("/access_tokens"))
      return Response.json({
        token: body?.repository_ids
          ? "fixture-scoped-token"
          : "fixture-installation-token",
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        permissions: {
          contents: "write",
          pull_requests: "write",
          metadata: "read",
          ...(body?.permissions?.workflows ? { workflows: "write" } : {}),
          ...(badPermissions ? { administration: "write" } : {}),
        },
      });
    if (url.includes("/installation/repositories"))
      return Response.json({
        total_count: extraRepository ? 2 : 1,
        repositories: extraRepository ? [{ id: 7 }, { id: 8 }] : [{ id: 7 }],
      });
    if (url.endsWith("/installation/token") && revokeWait) {
      revokeWait();
      await new Promise((_, reject) => {
        if (init.signal?.aborted) reject(new Error("aborted"));
        else
          init.signal?.addEventListener(
            "abort",
            () => reject(new Error("aborted")),
            { once: true },
          );
      });
    }
    if (url.endsWith("/installation/token"))
      return new Response(null, {
        status: revokeUnavailable ? 503 : revokeAlreadyDone ? 401 : 204,
      });
    if (/\/repos\/example\/(?:project|\.github)$/i.test(url)) {
      if (projectWait) {
        const waiting = projectWait;
        projectWait = undefined;
        waiting.started();
        await waiting.gate;
      }
      if (githubFailure)
        return Response.json({}, { status: 403, headers: githubFailure });
      return Response.json({
        id: 7,
        full_name: parsedUrl.pathname.slice("/repos/".length),
      });
    }
    if (url.includes("/git/ref/heads/"))
      return Response.json({ object: { sha: repo.baseSha } });
    if (url === "https://gitlab.com/api/v4/projects/example%2Fproject")
      return Response.json({
        id: 7,
        path_with_namespace: "example/project",
        permissions: { project_access: { access_level: 30 } },
      });
    if (url.includes("/api/v4/projects/7/repository/branches/"))
      return Response.json({ commit: { id: repo.baseSha } });
    if (
      url === "https://gitlab.com/api/v4/projects/7/merge_requests/1" &&
      init.method === "GET"
    ) {
      if (revokeAtMrRead) await providers.revoke(identity.runId);
      if (refreshAtMrRead) {
        const original = connections.runtimeToken.bind(connections);
        connections.runtimeToken = async (input) => {
          const current = await original(input);
          return input.provider === "gitlab"
            ? { ...current, accessToken: "fixture-refreshed-gitlab-token" }
            : current;
        };
      }
      return Response.json({
        source_project_id: 7,
        target_project_id: 7,
        source_branch: repo.branch,
        target_branch: mrTarget,
      });
    }
    if (
      url === "https://gitlab.com/api/v4/projects/7/merge_requests/1" &&
      init.method === "PUT"
    )
      return Response.json({ id: 1 });
    if (url === "https://gitlab.com/api/v4/projects/7/merge_requests")
      return Response.json({ id: 1 });
    if (url.startsWith("https://gitlab.com/example/project.git/"))
      return new Response("fixture-pack");
    if (parsedUrl.hostname === "slack.com" && slackFailure)
      return Response.json({ ok: false, error: slackFailure });
    if (url === "https://slack.com/api/auth.test")
      return Response.json({ ok: true, team_id: "T0FIXTURE" });
    if (parsedUrl.pathname === "/api/users.info") {
      assert.equal(init.method, "GET");
      assert.ok(body?.user);
      return Response.json({
        ok: true,
        user: { id: body.user, is_bot: body.user === "U0BOTUSER" },
      });
    }
    if (url.endsWith("/conversations.open"))
      return Response.json({ ok: true, channel: { id: "D0APPROVER" } });
    if (url.endsWith("/chat.postMessage"))
      return Response.json({ ok: true, ts: "1700000000.000100" });
    if (
      ["/api/conversations.history", "/api/conversations.replies"].includes(
        parsedUrl.pathname,
      )
    )
      return Response.json({
        ok: true,
        messages: [
          {
            client_msg_id: "00000000-0000-4000-8000-000000000001",
            ts: "1700000000.000100",
          },
        ],
      });
    throw new Error(`Unexpected fixture request ${url}`);
  }
  const providers = new FlowProviderBroker({
    database: db,
    keyring: keys,
    connections,
    githubApp: app,
    fetchImpl: fetcher,
    membership: (workspaceId, userId) =>
      control.workspaceMembershipForUser(workspaceId, userId),
  });
  const owner = {
    workspaceId: workspace.id,
    organizationId: org.id,
    userId: org.owner.id,
  };
  await providers.allow(
    { ...owner, host: "github", owner: repo.owner, repo: repo.repo },
    true,
  );
  const server = createServer(async (req, res) => {
    const json = (_res: typeof res, status: number, body: unknown) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": "no-store",
      });
      res.end(JSON.stringify(body));
    };
    try {
      const handled = await handleFlowsBroker(
        req,
        res,
        req.method!,
        new URL(req.url!, "http://fixture").pathname,
        {
          secret,
          admin: {
            flowProviders: providers,
            logins: { revokeRun: async () => undefined } as never,
            runtimeEnvironment: async () => ({
              workspaceId: workspace.id,
              env: {},
              secretEnvNames: [],
              skipped: [],
              integrationErrors: [],
            }),
          },
          relayfileCredentials: () => null,
          relaycastBinding: async () => null,
          requireFlows: () => undefined,
          bearer: (request) =>
            /^Bearer (.+)$/.exec(request.headers.authorization ?? "")?.[1] ??
            null,
          requestObject: async (request) => {
            const chunks = [];
            for await (const chunk of request) chunks.push(Buffer.from(chunk));
            return JSON.parse(Buffer.concat(chunks).toString());
          },
          json,
        },
      );
      if (!handled) json(res, 404, { error: "not_found" });
    } catch {
      json(res, 500, { error: "internal" });
    }
  });
  const origin = await listen(server);
  t.after(async () => {
    await close(server);
    await db.close();
  });
  const identity = {
    workspaceId: workspace.id,
    organizationId: org.id,
    userId: memberId,
    runId: randomUUID(),
  };
  const post = (action: string, body: unknown, token = secret) =>
    request(origin, `/internal/v1/flows/credentials/${action}`, {
      method: "POST",
      token,
      body,
    });
  const seedOAuth = async (provider: string) => {
    const connectionId = randomUUID();
    await db.query(
      `INSERT INTO integration_connections(id,workspace_id,provider,auth_mode,status,credentials_ciphertext,token_type,metadata)
      VALUES($1,$2,$3,'oauth2','ready',$4,'Bearer','{}')`,
      [
        connectionId,
        workspace.id,
        provider,
        encryptSecret(
          JSON.stringify({ accessToken: `fixture-${provider}-token` }),
          keys.active,
        ),
      ],
    );
    return connectionId;
  };
  return {
    db,
    providers,
    connections,
    control,
    workspace,
    other,
    org,
    owner,
    identity,
    calls,
    imported,
    post,
    seedOAuth,
    setSlackFailure: (code: string) => {
      slackFailure = code;
    },
    setGithubFailure: (headers: Record<string, string>) => {
      githubFailure = headers;
    },
    holdMint: () => {
      let release!: () => void;
      mintGate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const started = new Promise<void>((resolve) => {
        mintStarted = resolve;
      });
      return { release, started };
    },
    badPermissions: () => {
      badPermissions = true;
    },
    extraRepository: () => {
      extraRepository = true;
    },
    holdProject: () => {
      let started!: () => void;
      let release!: () => void;
      const entered = new Promise<void>((r) => {
        started = r;
      });
      const gate = new Promise<void>((r) => {
        release = r;
      });
      projectWait = { started, gate };
      return { entered, release };
    },
    refreshAtMrRead: () => {
      refreshAtMrRead = true;
    },
    setMrTarget: (value: string) => {
      mrTarget = value;
    },
    setRevokeAtMrRead: () => {
      revokeAtMrRead = true;
    },
    holdRevoke: (started?: () => void) => {
      revokeWait = started;
    },
    setRevokeUnavailable: (value: boolean) => {
      revokeUnavailable = value;
    },
    revokeAlreadyDone: () => {
      revokeAlreadyDone = true;
    },
  };
}

test("the broker admits a member and mints only the approved numeric repository at launch and refresh", async (t) => {
  const cp = await setup(t);
  assert.equal(
    (
      await cp.post(
        "repository/admit",
        { ...cp.identity, repository: repo },
        "wrong-service-secret",
      )
    ).status,
    401,
  );
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  assert.equal(admitted.status, 200);
  for (const phase of ["launch", "refresh"]) {
    const result = await cp.post("repository/credential", {
      grant: admitted.body,
      phase,
    });
    assert.equal(result.status, 200);
    assert.equal(result.body.token, "fixture-scoped-token");
    assert.equal(result.body.repositoryId, 7);
  }
  const scoped = cp.calls.filter(
    (c) => c.url.endsWith("/access_tokens") && c.body?.repository_ids,
  );
  assert.equal(scoped.length, 3); // Admission preflight plus launch and refresh.
  for (const call of scoped)
    assert.deepEqual(call.body, {
      repository_ids: [7],
      permissions: { contents: "write", pull_requests: "write" },
    });
  const stored = (
    await cp.db.query<{ token_ciphertext: string }>(
      "SELECT token_ciphertext FROM flow_repository_tokens",
    )
  ).rows;
  assert.equal(stored.length, 2);
  assert.ok(
    stored.every(
      (row) => !row.token_ciphertext.includes("fixture-scoped-token"),
    ),
  );
  cp.revokeAlreadyDone();
  assert.equal(
    (await cp.post("revoke", { runId: cp.identity.runId })).status,
    200,
  );
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
      )
    ).rows.length,
    0,
  );
});

test("canonical membership removal and tenant/repository mismatches refuse grants before scoped token mint", async (t) => {
  const cp = await setup(t);
  for (const changed of [
    { organizationId: randomUUID() },
    { workspaceId: cp.other.id },
    { userId: randomUUID() },
  ]) {
    assert.equal(
      (
        await cp.post("repository/admit", {
          ...cp.identity,
          ...changed,
          repository: repo,
        })
      ).status,
      403,
    );
  }
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  assert.equal(admitted.status, 200);
  await cp.db.query(
    "DELETE FROM organization_memberships WHERE user_id=$1 AND organization_id=$2",
    [cp.identity.userId, cp.org.id],
  );
  for (const phase of ["launch", "refresh"])
    assert.equal(
      (await cp.post("repository/credential", { grant: admitted.body, phase }))
        .status,
      403,
    );
  assert.equal(cp.calls.filter((c) => c.body?.repository_ids).length, 1); // Admission only.
});

test("an active admin can approve and run an ordinary repository, while a member cannot change approval policy", async (t) => {
  const cp = await setup(t);
  const input = {
    ...cp.identity,
    host: "github" as const,
    owner: repo.owner,
    repo: repo.repo,
  };
  await assert.rejects(cp.providers.allow(input, true), {
    code: "flow_repository_forbidden",
  });
  await cp.db.query(
    "UPDATE organization_memberships SET role='guest' WHERE organization_id=$1 AND user_id=$2",
    [cp.org.id, cp.identity.userId],
  );
  await assert.rejects(cp.providers.allow(input, true), {
    code: "flow_repository_forbidden",
  });
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    403,
  );
  await cp.db.query(
    "UPDATE organization_memberships SET role='admin' WHERE organization_id=$1 AND user_id=$2",
    [cp.org.id, cp.identity.userId],
  );
  assert.equal((await cp.providers.allow(input, true)).enabled, true);
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    200,
  );
});

test("reauthorization changes the grant revision, while a token refresh does not", async (t) => {
  const cp = await setup(t);
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  assert.equal(admitted.status, 200);
  await cp.connections.runtimeToken({
    workspaceId: cp.workspace.id,
    provider: "github",
    actor: { kind: "service", subject: "fixture" },
    forceRefresh: true,
  });
  assert.equal(
    (
      await cp.post("repository/credential", {
        grant: admitted.body,
        phase: "refresh",
      })
    ).status,
    200,
  );
  await cp.connections.importGithubAppConnection({
    workspaceId: cp.workspace.id,
    organizationId: cp.org.id,
    installationId: "12345",
    actor: { kind: "service", subject: "fixture" },
  });
  assert.equal(
    (
      await cp.post("repository/credential", {
        grant: admitted.body,
        phase: "refresh",
      })
    ).status,
    409,
  );
});

test("a saved workflow-file opt-in does not survive owner demotion", async (t) => {
  const cp = await setup(t);
  await cp.providers.allow(
    {
      ...cp.owner,
      host: "github",
      owner: repo.owner,
      repo: repo.repo,
      workflows: true,
    },
    true,
  );
  const input = {
    ...cp.owner,
    runId: randomUUID(),
    repository: { ...repo, workflows: true },
  };
  const admitted = await cp.post("repository/admit", input);
  assert.equal(admitted.status, 200);
  await cp.db.query(
    "UPDATE organization_memberships SET role='owner' WHERE organization_id=$1 AND user_id=$2",
    [cp.org.id, cp.identity.userId],
  );
  await cp.db.query(
    "UPDATE organization_memberships SET role='member' WHERE organization_id=$1 AND user_id=$2",
    [cp.org.id, cp.owner.userId],
  );
  assert.equal((await cp.post("repository/admit", input)).status, 403);
  for (const phase of ["launch", "refresh"])
    assert.equal(
      (await cp.post("repository/credential", { grant: admitted.body, phase }))
        .status,
      403,
    );
});

test("a provider response that widens permissions or repository selection is revoked and never returned", async (t) => {
  for (const wider of ["permissions", "repositories"]) {
    const cp = await setup(t);
    const admitted = await cp.post("repository/admit", {
      ...cp.identity,
      repository: repo,
    });
    assert.equal(admitted.status, 200);
    if (wider === "permissions") cp.badPermissions();
    else cp.extraRepository();
    const result = await cp.post("repository/credential", {
      grant: admitted.body,
      phase: "launch",
    });
    assert.equal(result.status, 503);
    assert.equal(result.body.error, "installation_scope_invalid");
    assert.equal(
      cp.calls.filter(
        (c) => c.url.endsWith("/installation/token") && c.method === "DELETE",
      ).length,
      2,
    );
    assert.equal(
      (await cp.db.query("SELECT id FROM flow_repository_tokens")).rows.length,
      0,
    );
  }
});

test("terminal revocation wins a delayed token mint and prevents all later credentials", async (t) => {
  const cp = await setup(t);
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  const gate = cp.holdMint();
  const request = cp.post("repository/credential", {
    grant: admitted.body,
    phase: "launch",
  });
  await Promise.race([
    gate.started,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("mint did not start")), 5000).unref(),
    ),
  ]);
  assert.equal(
    (await cp.post("revoke", { runId: cp.identity.runId })).status,
    200,
  );
  gate.release();
  const refused = await request;
  assert.equal(refused.status, 403);
  assert.equal(refused.body.error, "flow_run_revoked");
  assert.equal(
    (await cp.db.query("SELECT id FROM flow_repository_tokens")).rows.length,
    0,
  );
  assert.equal(
    (
      await cp.post("repository/credential", {
        grant: admitted.body,
        phase: "refresh",
      })
    ).status,
    403,
  );
});

test("GitLab API access stays in the granted project and rejects cross-project body selectors", async (t) => {
  const cp = await setup(t);
  await cp.seedOAuth("gitlab");
  await cp.providers.allow(
    { ...cp.owner, host: "gitlab", owner: repo.owner, repo: repo.repo },
    true,
  );
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: { ...repo, host: "gitlab" },
  });
  assert.equal(admitted.status, 200);
  const input = {
    grant: admitted.body,
    method: "POST",
    path: "/api/v4/projects/7/merge_requests",
    contentType: "application/json",
  };
  const body = {
    title: "Fixture",
    source_branch: repo.branch,
    target_branch: "main",
  };
  for (const changed of [
    { target_project_id: 8 },
    { source_project_id: 8 },
    { start_project: 8 },
    { source_branch: "main" },
  ]) {
    assert.equal(
      (
        await cp.post("repository/gitlab", {
          ...input,
          body: Buffer.from(JSON.stringify({ ...body, ...changed })).toString(
            "base64",
          ),
        })
      ).status,
      400,
    );
  }
  assert.equal(
    cp.calls.filter((c) => c.url.endsWith("/merge_requests")).length,
    0,
  );
  assert.equal(
    (
      await cp.post("repository/gitlab", {
        ...input,
        body: Buffer.from(JSON.stringify(body)).toString("base64"),
      })
    ).status,
    200,
  );
  await cp.post("revoke", { runId: cp.identity.runId });
  assert.equal(
    (
      await cp.post("repository/gitlab", {
        ...input,
        body: Buffer.from(JSON.stringify(body)).toString("base64"),
      })
    ).status,
    403,
  );
});

test("Slack resolution, delivery reconciliation and ingress mapping pin the live workspace team and connection", async (t) => {
  const cp = await setup(t);
  const connectionId = await cp.seedOAuth("slack");
  const resolved = await cp.post("slack", {
    ...cp.identity,
    action: "resolve",
    user: "U0APPROVER",
  });
  assert.equal(resolved.status, 200);
  const { userId: _recipient, ...target } = resolved.body;
  assert.equal(target.connectionId, connectionId);
  assert.equal(target.teamId, "T0FIXTURE");
  const messageId = "00000000-0000-4000-8000-000000000001";
  assert.equal(
    (
      await cp.post("slack", {
        ...cp.identity,
        ...target,
        action: "post",
        text: "Approve?",
        messageId,
      })
    ).status,
    200,
  );
  const found = await cp.post("slack", {
    ...cp.identity,
    ...target,
    action: "lookup",
    messageId,
  });
  assert.equal(found.body.ts, "1700000000.000100");
  assert.equal(
    (
      await cp.post("slack/workspace", {
        workspaceId: cp.workspace.id,
        connectionId,
        teamId: "T0OTHERTEAM",
      })
    ).status,
    403,
  );
  await cp.db.query(
    "UPDATE integration_connections SET authorization_revision=1 WHERE id=$1",
    [connectionId],
  );
  assert.equal(
    (
      await cp.post("slack", {
        ...cp.identity,
        ...target,
        action: "post",
        text: "Approve?",
        messageId,
      })
    ).status,
    409,
  );
  assert.equal(
    cp.calls.filter((c) => c.url.endsWith("/chat.postMessage")).length,
    1,
  );
});

test("Slack reads use query arguments, threaded lookup uses replies, and bot accounts are refused", async (t) => {
  const cp = await setup(t);
  await cp.seedOAuth("slack");
  const resolved = await cp.post("slack", {
    ...cp.identity,
    action: "resolve",
    user: "U0APPROVER",
  });
  assert.equal(resolved.status, 200);
  const { userId: _recipient, ...target } = resolved.body;
  const found = await cp.post("slack", {
    ...cp.identity,
    ...target,
    action: "lookup",
    threadTs: "1699999999.000100",
    messageId: "00000000-0000-4000-8000-000000000001",
  });
  assert.equal(found.status, 200);
  assert.equal(found.body.ts, "1700000000.000100");
  const lookup = cp.calls.find(
    (c) => new URL(c.url).pathname === "/api/conversations.replies",
  )!;
  assert.equal(lookup.method, "GET");
  assert.equal(new URL(lookup.url).searchParams.get("ts"), "1699999999.000100");
  assert.equal(
    (
      await cp.post("slack", {
        ...cp.identity,
        ...target,
        action: "human",
        user: "U0BOTUSER",
      })
    ).status,
    404,
  );
  const human = await cp.post("slack", {
    ...cp.identity,
    ...target,
    action: "human",
    user: "U0APPROVER",
  });
  assert.equal(human.body.human, true);
});

test("Slack transient error codes remain retryable while permission errors are refused", async (t) => {
  for (const code of [
    "internal_error",
    "service_unavailable",
    "missing_scope",
  ]) {
    const cp = await setup(t);
    await cp.seedOAuth("slack");
    cp.setSlackFailure(code);
    const result = await cp.post("slack", {
      ...cp.identity,
      action: "resolve",
      user: "U0APPROVER",
    });
    assert.equal(result.status, code === "missing_scope" ? 409 : 503);
    assert.equal(
      result.body.error,
      code === "missing_scope"
        ? "slack_operation_failed"
        : "provider_unavailable",
    );
  }
});

test("GitLab smart Git uses OAuth Basic authentication while its project REST API uses Bearer", async (t) => {
  const cp = await setup(t);
  await cp.seedOAuth("gitlab");
  await cp.providers.allow(
    { ...cp.owner, host: "gitlab", owner: repo.owner, repo: repo.repo },
    true,
  );
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: { ...repo, host: "gitlab" },
  });
  assert.equal(admitted.status, 200);
  assert.equal(
    (
      await cp.post("repository/gitlab", {
        grant: admitted.body,
        method: "GET",
        path: "/info/refs?service=git-upload-pack",
      })
    ).status,
    200,
  );
  const smart = cp.calls.find((c) => c.url.includes("/example/project.git/"))!;
  assert.equal(
    smart.authorization,
    `Basic ${Buffer.from("oauth2:fixture-gitlab-token").toString("base64")}`,
  );
  const metadata = cp.calls.find(
    (c) => c.url === "https://gitlab.com/api/v4/projects/example%2Fproject",
  )!;
  assert.equal(metadata.authorization, "Bearer fixture-gitlab-token");
});

test("GitHub approval keys are case-insensitive and accept .github without path traversal", async (t) => {
  const cp = await setup(t);
  assert.equal(
    (
      await cp.post("repository/admit", {
        ...cp.identity,
        repository: { ...repo, owner: "Example", repo: "Project" },
      })
    ).status,
    200,
  );
  await cp.providers.allow(
    { ...cp.owner, host: "github", owner: "EXAMPLE", repo: "PROJECT" },
    false,
  );
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    403,
  );
  await cp.providers.allow(
    { ...cp.owner, host: "github", owner: "example", repo: ".github" },
    true,
  );
  assert.equal(
    (
      await cp.post("repository/admit", {
        ...cp.identity,
        repository: { ...repo, repo: ".github" },
      })
    ).status,
    200,
  );
  for (const name of [".", "..", "../other"])
    assert.equal(
      (
        await cp.post("repository/admit", {
          ...cp.identity,
          repository: { ...repo, repo: name },
        })
      ).status,
      400,
    );
});

test("GitHub primary and secondary throttling are outages and an ordinary 403 stays a refusal", async (t) => {
  const cp = await setup(t);
  for (const headers of [
    { "x-ratelimit-remaining": "0" },
    { "retry-after": "1" },
    {},
  ] as Array<Record<string, string>>) {
    cp.setGithubFailure(headers);
    const result = await cp.post("repository/admit", {
      ...cp.identity,
      repository: repo,
    });
    assert.equal(result.status, Object.keys(headers).length ? 503 : 403);
  }
});

test("failed preflight revocation is encrypted and retried without fencing the run", async (t) => {
  const cp = await setup(t);
  cp.setRevokeUnavailable(true);
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  assert.equal(admitted.status, 503);
  const held = (
    await cp.db.query<{ token_ciphertext: string }>(
      "SELECT token_ciphertext FROM flow_repository_tokens WHERE revoked_at IS NULL",
    )
  ).rows;
  assert.equal(held.length, 1);
  assert.doesNotMatch(held[0]!.token_ciphertext, /fixture-scoped-token/);
  cp.setRevokeUnavailable(false);
  await cp.providers.cleanup();
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
      )
    ).rows.length,
    0,
  );
  assert.equal(
    (
      await cp.db.query(
        "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
        [cp.identity.runId],
      )
    ).rows.length,
    0,
  );
});

test("local cache expiry never skips provider revocation", async (t) => {
  const cp = await setup(t);
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  const credential = await cp.post("repository/credential", {
    grant: admitted.body,
    phase: "launch",
  });
  assert.equal(credential.status, 200);
  assert.equal(credential.body.token, "fixture-scoped-token");
  assert.equal(credential.body.repositoryId, 7);
  await cp.db.query(
    "UPDATE flow_repository_tokens SET expires_at=now()-interval '1 minute'",
  );
  const before = cp.calls.filter((c) =>
    c.url.endsWith("/installation/token"),
  ).length;
  assert.equal(
    (await cp.post("revoke", { runId: cp.identity.runId })).status,
    200,
  );
  assert.equal(
    cp.calls.filter((c) => c.url.endsWith("/installation/token")).length,
    before + 1,
  );
});

test("rejected token scope retains encrypted cleanup if provider deletion fails", async (t) => {
  const cp = await setup(t);
  cp.badPermissions();
  cp.setRevokeUnavailable(true);
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    503,
  );
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
      )
    ).rows.length,
    1,
  );
  cp.setRevokeUnavailable(false);
  await cp.providers.cleanup();
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
      )
    ).rows.length,
    0,
  );
});

test("GitLab MR update rechecks the target branch and terminal fence after its preflight read", async (t) => {
  for (const revoke of [false, true]) {
    const cp = await setup(t);
    await cp.seedOAuth("gitlab");
    await cp.providers.allow(
      { ...cp.owner, host: "gitlab", owner: repo.owner, repo: repo.repo },
      true,
    );
    const admitted = await cp.post("repository/admit", {
      ...cp.identity,
      repository: { ...repo, host: "gitlab" },
    });
    if (revoke) cp.setRevokeAtMrRead();
    else cp.setMrTarget("another-base");
    const result = await cp.post("repository/gitlab", {
      grant: admitted.body,
      method: "PUT",
      path: "/api/v4/projects/7/merge_requests/1",
      body: Buffer.from(JSON.stringify({ title: "changed" })).toString(
        "base64",
      ),
    });
    assert.equal(result.status, 403);
    assert.equal(
      cp.calls.filter(
        (c) => c.url.endsWith("/merge_requests/1") && c.method === "PUT",
      ).length,
      0,
    );
  }
});

test("Slack human proof requires all connection, revision and team pins", async (t) => {
  const cp = await setup(t);
  await cp.seedOAuth("slack");
  for (const pins of [
    {},
    { connectionId: cp.imported.connectionId },
    { teamId: "T0FIXTURE" },
  ]) {
    const result = await cp.post("slack", {
      ...cp.identity,
      action: "human",
      user: "U0APPROVER",
      ...pins,
    });
    assert.equal(result.status, 400);
  }
});

test("an ingress revision pin cannot silently rebind after Slack reauthorization", async (t) => {
  const cp = await setup(t);
  const connectionId = await cp.seedOAuth("slack");
  await cp.db.query(
    "UPDATE integration_connections SET authorization_revision=1 WHERE id=$1",
    [connectionId],
  );
  assert.equal(
    (
      await cp.post("slack/workspace", {
        workspaceId: cp.workspace.id,
        connectionId,
        authorizationRevision: "0",
        teamId: "T0FIXTURE",
      })
    ).status,
    409,
  );
});

test("failed cleanup persistence is retried and returns a fixed outage without publishing a token", async (t) => {
  const cp = await setup(t);
  cp.badPermissions();
  cp.setRevokeUnavailable(true);
  const original = cp.db.transaction.bind(cp.db);
  let attempts = 0;
  cp.db.transaction = async <T>(
    run: (transaction: SqlExecutor) => Promise<T>,
  ): Promise<T> =>
    original((tx) =>
      run({
        ...tx,
        query: async <R extends Record<string, unknown>>(
          sql: string,
          params: unknown[] = [],
        ) => {
          if (sql.includes("INSERT INTO flow_repository_tokens")) {
            attempts++;
            throw new Error("fixture storage failure");
          }
          return tx.query<R>(sql, params);
        },
      }),
    );
  const result = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  cp.db.transaction = original;
  assert.equal(result.status, 503);
  assert.equal(result.body.error, "provider_cleanup_unavailable");
  assert.equal(attempts, 3);
  assert.doesNotMatch(
    JSON.stringify(result.body),
    /fixture-scoped-token|fixture storage failure/,
  );
});

test(
  "shutdown aborts an in-flight provider sweep and leaves encrypted cleanup retryable",
  { timeout: 10000 },
  async (t) => {
    const cp = await setup(t);
    const admitted = await cp.post("repository/admit", {
      ...cp.identity,
      repository: repo,
    });
    assert.equal(
      (
        await cp.post("repository/credential", {
          grant: admitted.body,
          phase: "launch",
        })
      ).status,
      200,
    );
    await cp.db.query(
      "INSERT INTO flow_repository_run_revocations(run_id) VALUES($1)",
      [cp.identity.runId],
    );
    let started!: () => void;
    const entered = new Promise<void>((resolve) => {
      started = resolve;
    });
    cp.holdRevoke(started);
    const abort = new AbortController();
    const cleanup = cp.providers.cleanup(abort.signal);
    await entered;
    abort.abort();
    await assert.rejects(cleanup, /provider_unavailable/);
    assert.equal(
      (
        await cp.db.query(
          "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
        )
      ).rows.length,
      1,
    );
    cp.holdRevoke();
    await cp.providers.cleanup();
    assert.equal(
      (
        await cp.db.query(
          "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL",
        )
      ).rows.length,
      0,
    );
  },
);

test(
  "a stale approval cannot overwrite a reconnected repository revision",
  { timeout: 10000 },
  async (t) => {
    const cp = await setup(t);
    const gate = cp.holdProject();
    const old = cp.providers.allow(
      { ...cp.owner, host: "github", owner: repo.owner, repo: repo.repo },
      true,
    );
    const rejected = assert.rejects(old, /flow_connection_changed/);
    await gate.entered;
    await cp.db.query(
      "UPDATE integration_connections SET authorization_revision=1 WHERE id=$1",
      [cp.imported.connectionId],
    );
    await cp.providers.allow(
      { ...cp.owner, host: "github", owner: repo.owner, repo: repo.repo },
      true,
    );
    gate.release();
    await rejected;
    const saved = (
      await cp.db.query(
        "SELECT authorization_revision FROM flow_repository_allowlists WHERE workspace_id=$1",
        [cp.workspace.id],
      )
    ).rows[0]!;
    assert.equal(String(saved.authorization_revision), "1");
  },
);

test("private cleanup does not fence admission retries and explicit revocation still does", async (t) => {
  const cp = await setup(t);
  cp.setRevokeUnavailable(true);
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    503,
  );
  cp.setRevokeUnavailable(false);
  const retry = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  assert.equal(retry.status, 200);
  assert.equal(
    (
      await cp.post("repository/credential", {
        grant: retry.body,
        phase: "launch",
      })
    ).status,
    200,
  );
  await cp.providers.cleanup();
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NULL AND NOT cleanup_required",
      )
    ).rows.length,
    1,
  );
  assert.equal(
    (await cp.post("revoke", { runId: cp.identity.runId })).status,
    200,
  );
  assert.equal(
    (await cp.post("repository/admit", { ...cp.identity, repository: repo }))
      .status,
    403,
  );
});

test("one unreadable credential never blocks revocation of a sibling token", async (t) => {
  const cp = await setup(t);
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: repo,
  });
  await cp.db.query(
    "INSERT INTO flow_repository_tokens(id,workspace_id,run_id,token_ciphertext,expires_at) VALUES($1,$2,$3,'unreadable-retired-key',now()-interval '1 hour')",
    [randomUUID(), cp.workspace.id, cp.identity.runId],
  );
  assert.equal(
    (
      await cp.post("repository/credential", {
        grant: admitted.body,
        phase: "launch",
      })
    ).status,
    200,
  );
  const before = cp.calls.filter((c) =>
    c.url.endsWith("/installation/token"),
  ).length;
  assert.equal(
    (await cp.post("revoke", { runId: cp.identity.runId })).status,
    503,
  );
  assert.equal(
    cp.calls.filter((c) => c.url.endsWith("/installation/token")).length,
    before + 1,
  );
  assert.equal(
    (
      await cp.db.query(
        "SELECT id FROM flow_repository_tokens WHERE revoked_at IS NOT NULL",
      )
    ).rows.length,
    1,
  );
});

test("GitLab dispatch uses the credential returned after its MR preflight refresh", async (t) => {
  const cp = await setup(t);
  await cp.seedOAuth("gitlab");
  await cp.providers.allow(
    { ...cp.owner, host: "gitlab", owner: repo.owner, repo: repo.repo },
    true,
  );
  const admitted = await cp.post("repository/admit", {
    ...cp.identity,
    repository: { ...repo, host: "gitlab" },
  });
  cp.refreshAtMrRead();
  const result = await cp.post("repository/gitlab", {
    grant: admitted.body,
    method: "PUT",
    path: "/api/v4/projects/7/merge_requests/1",
    body: Buffer.from(JSON.stringify({ title: "changed" })).toString("base64"),
  });
  assert.equal(result.status, 200);
  assert.equal(
    cp.calls.find((c) => c.method === "PUT")!.authorization,
    "Bearer fixture-refreshed-gitlab-token",
  );
});

test("maintenance SQL is locally bounded and abort starts no new transactions", async (t) => {
  const cp = await setup(t);
  const execs: string[] = [];
  const original = cp.db.transaction.bind(cp.db);
  cp.db.transaction = async <T>(run: (tx: SqlExecutor) => Promise<T>) =>
    original((tx) =>
      run({
        ...tx,
        exec: async (sql) => {
          execs.push(sql);
          await tx.exec(sql);
        },
      }),
    );
  await cp.providers.cleanup();
  assert.equal(execs.length, 2);
  assert.ok(
    execs.every((sql) => sql.includes("500ms") && sql.includes("250ms")),
  );
  await cp.providers.revoke(randomUUID()); // Normal revocation is bounded even without a shutdown signal.
  assert.equal(execs.length, 3);
  const abort = new AbortController();
  abort.abort();
  await assert.rejects(
    cp.providers.cleanup(abort.signal),
    /provider_unavailable/,
  );
  assert.equal(execs.length, 3);
  cp.db.transaction = original;
});
