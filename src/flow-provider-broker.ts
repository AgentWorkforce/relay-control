import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { Database, SqlExecutor } from "./database.js";
import {
  decryptSecret,
  encryptSecret,
  type EncryptionKeyring,
} from "./crypto.js";
import type {
  ConnectionStore,
  FetchLike,
  RuntimeToken,
} from "./admin/connections.js";
import {
  GithubAppTokenError,
  mintGithubInstallationToken,
  type GithubAppConfig,
} from "./admin/github-app.js";
import { recordAudit } from "./admin/audit.js";
import { drainBody } from "./drain-body.js";

const id = z.uuid();
const coordinate = z
  .string()
  .min(1)
  .max(240)
  .refine((v) =>
    v.split(/[./]/).every((part) => /^[A-Za-z0-9_-]+$/.test(part)),
  );
const repositoryName = z
  .string()
  .min(1)
  .max(240)
  .regex(/^[A-Za-z0-9_.-]+$/)
  .refine((v) => v !== "." && v !== "..");
const repositoryKey = (host: string, owner: string, repo: string) =>
  host === "github" ? `${owner}/${repo}`.toLowerCase() : `${owner}/${repo}`;
const ref = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_./-]*$/)
  .refine(
    (v) =>
      !v.includes("..") &&
      !v.includes("//") &&
      !v.endsWith("/") &&
      !v.endsWith(".lock"),
  );
export const repositoryRequestSchema = z
  .strictObject({
    host: z.enum(["github", "gitlab"]).default("github"),
    owner: coordinate,
    repo: repositoryName,
    baseBranch: ref,
    baseSha: z.string().regex(/^[a-f0-9]{40}$/),
    branch: ref.refine((v) => v.startsWith("relayflow/")),
    workflows: z.boolean().optional(),
  })
  .refine((v) => v.baseBranch !== v.branch && !v.repo.includes("/"));
const identity = z.object({
  workspaceId: id,
  organizationId: id,
  userId: id,
  runId: id,
});
const grantSchema = z.object({
  ...identity.shape,
  repository: repositoryRequestSchema,
  repositoryId: z.number().int().positive().safe(),
  connectionId: id,
  authorizationRevision: z.string().regex(/^\d+$/),
});
export type FlowRepositoryGrant = z.infer<typeof grantSchema>;
type Identity = z.infer<typeof identity>;
type Membership = {
  organizationId: string;
  role: "owner" | "admin" | "member";
};
type TokenRow = Record<string, unknown> & {
  id: string;
  token_ciphertext: string;
};
type AllowRow = Record<string, unknown> & {
  repository_id: string | number;
  connection_id: string;
  authorization_revision: string | number;
  workflows: boolean;
};
const actor = { kind: "service", subject: "relayfile-control" } as const;
const object = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {};

export class FlowProviderError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}
const refuse = (code = "flow_repository_forbidden", status = 403): never => {
  throw new FlowProviderError(status, code);
};

/** Canonical provider authority. Only the authenticated Flows broker calls execute. */
export class FlowProviderBroker {
  constructor(
    private readonly deps: {
      database: Database;
      keyring: EncryptionKeyring;
      connections: ConnectionStore;
      githubApp: GithubAppConfig | null;
      membership(
        workspaceId: string,
        userId: string,
      ): Promise<Membership | null>;
      fetchImpl?: FetchLike;
    },
  ) {}

  private async member(input: Identity, owner = false): Promise<Membership> {
    const member = await this.deps.membership(input.workspaceId, input.userId);
    if (
      !member ||
      member.organizationId !== input.organizationId ||
      (owner
        ? member.role !== "owner"
        : !["owner", "admin", "member"].includes(member.role))
    )
      refuse();
    return member!;
  }

  private async connection(
    workspaceId: string,
    provider: string,
  ): Promise<{ token: RuntimeToken; revision: string }> {
    const token = await this.deps.connections.runtimeToken({
      workspaceId,
      provider,
      actor,
    });
    const row = (
      await this.deps.database.query<{
        authorization_revision: string | number;
      }>(
        "SELECT authorization_revision FROM integration_connections WHERE workspace_id=$1 AND provider=$2 AND id=$3",
        [workspaceId, provider, token.connectionId],
      )
    ).rows[0];
    if (
      !row ||
      token.authorizationRevision !== String(row.authorization_revision)
    )
      refuse("flow_connection_changed", 409);
    return { token, revision: String(row!.authorization_revision) };
  }

  private async fetch(
    url: string,
    token: string,
    method = "GET",
    body?: unknown,
  ): Promise<Response> {
    let response: Response;
    try {
      response = await (this.deps.fetchImpl ?? globalThis.fetch)(url, {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(30_000),
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          "user-agent": "relay-control",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch {
      return refuse("provider_unavailable", 503);
    }
    const throttled =
      response.status === 403 &&
      new URL(url).hostname === "api.github.com" &&
      (response.headers.get("x-ratelimit-remaining") === "0" ||
        response.headers.has("retry-after"));
    if (!response.ok) {
      await drainBody(response, "flow-provider.refused");
      refuse(
        throttled || response.status === 429 || response.status >= 500
          ? "provider_unavailable"
          : "provider_permission_denied",
        throttled || response.status === 429 || response.status >= 500
          ? 503
          : 403,
      );
    }
    return response;
  }

  private async revokeToken(token: string) {
    const response = await this.fetch(
      "https://api.github.com/installation/token",
      token,
      "DELETE",
    );
    await drainBody(response, "flow-provider.revoke-token");
  }

  private async json(
    url: string,
    token: string,
    method = "GET",
    body?: unknown,
  ): Promise<Record<string, unknown>> {
    const response = await this.fetch(url, token, method, body);
    try {
      return object(await response.json());
    } catch {
      return refuse("provider_invalid_response", 503);
    }
  }

  private async project(
    host: "github" | "gitlab",
    repository: string,
    token: RuntimeToken,
  ) {
    const url =
      host === "github"
        ? `https://api.github.com/repos/${repository}`
        : `https://gitlab.com/api/v4/projects/${encodeURIComponent(repository)}`;
    const data = await this.json(url, token.accessToken);
    if (!Number.isSafeInteger(data.id) || Number(data.id) <= 0)
      refuse("provider_invalid_response", 503);
    if (host === "gitlab") {
      const permissions = object(data.permissions);
      const level = Math.max(
        Number(object(permissions.project_access).access_level ?? 0),
        Number(object(permissions.group_access).access_level ?? 0),
      );
      if (level < 30 || data.path_with_namespace !== repository) refuse();
    } else if (
      String(data.full_name).toLowerCase() !== repository.toLowerCase() ||
      token.authMode !== "github_app"
    ) {
      refuse("github_app_required");
    }
    return Number(data.id);
  }

  /** Workspace admins approve one connected repository; workflow-file writes require an owner. */
  async allow(
    input: {
      workspaceId: string;
      organizationId: string;
      userId: string;
      host: "github" | "gitlab";
      owner: string;
      repo: string;
      workflows?: boolean;
    },
    enabled: boolean,
  ) {
    const validation = z
      .object({
        ...identity.omit({ runId: true }).shape,
        host: z.enum(["github", "gitlab"]),
        owner: coordinate,
        repo: repositoryName,
        workflows: z.boolean().optional(),
      })
      .safeParse(input);
    if (!validation.success)
      throw new FlowProviderError(400, "invalid_request");
    const parsed = validation.data;
    const member = await this.member(
      { ...parsed, runId: randomUUID() },
      parsed.workflows === true,
    );
    if (member.role === "member") refuse();
    const repository = repositoryKey(parsed.host, parsed.owner, parsed.repo);
    if (!enabled) {
      await this.deps.database.transaction(async (tx) => {
        await tx.query(
          "DELETE FROM flow_repository_allowlists WHERE workspace_id=$1 AND host=$2 AND repository=$3",
          [parsed.workspaceId, parsed.host, repository],
        );
        await recordAudit(tx, {
          workspaceId: parsed.workspaceId,
          actor: { kind: "user", userId: parsed.userId },
          action: "flow.repository.disallow",
          target: repository,
        });
      });
      return { enabled: false };
    }
    if (parsed.host === "gitlab" && parsed.workflows)
      refuse("workflows_unsupported", 400);
    const { token, revision } = await this.connection(
      parsed.workspaceId,
      parsed.host,
    );
    const repositoryId = await this.project(parsed.host, repository, token);
    await this.deps.database.transaction(async (tx) => {
      const live = (
        await tx.query<{ id: string; authorization_revision: string | number }>(
          "SELECT id,authorization_revision FROM integration_connections WHERE workspace_id=$1 AND provider=$2 AND status='ready' FOR UPDATE",
          [parsed.workspaceId, parsed.host],
        )
      ).rows[0];
      if (
        !live ||
        live.id !== token.connectionId ||
        String(live.authorization_revision) !== revision
      )
        refuse("flow_connection_changed", 409);
      await tx.query(
        `INSERT INTO flow_repository_allowlists
      (workspace_id,host,repository,repository_id,connection_id,authorization_revision,workflows,allowed_by)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(workspace_id,host,repository) DO UPDATE SET
      repository_id=EXCLUDED.repository_id,connection_id=EXCLUDED.connection_id,authorization_revision=EXCLUDED.authorization_revision,
      workflows=EXCLUDED.workflows,allowed_by=EXCLUDED.allowed_by,updated_at=now()`,
        [
          parsed.workspaceId,
          parsed.host,
          repository,
          repositoryId,
          token.connectionId,
          revision,
          parsed.workflows === true,
          parsed.userId,
        ],
      );
      await recordAudit(tx, {
        workspaceId: parsed.workspaceId,
        actor: { kind: "user", userId: parsed.userId },
        action: "flow.repository.allow",
        target: repository,
      });
    });
    return { enabled: true, repositoryId };
  }

  private async checked(
    input: Identity,
    request: z.infer<typeof repositoryRequestSchema>,
    expectedSnapshot?: FlowRepositoryGrant,
  ) {
    await this.member(input, request.workflows === true);
    if (request.host === "github" && request.owner.includes("/"))
      refuse("invalid_request", 400);
    const repository = repositoryKey(request.host, request.owner, request.repo);
    const allow = (
      await this.deps.database.query<AllowRow>(
        "SELECT * FROM flow_repository_allowlists WHERE workspace_id=$1 AND host=$2 AND repository=$3",
        [input.workspaceId, request.host, repository],
      )
    ).rows[0];
    if (!allow || (request.workflows && !allow.workflows))
      refuse("flow_repository_not_allowlisted");
    const { token, revision } = await this.connection(
      input.workspaceId,
      request.host,
    );
    if (
      allow!.connection_id !== token.connectionId ||
      String(allow!.authorization_revision) !== revision
    )
      refuse("flow_connection_changed", 409);
    const repositoryId = await this.project(request.host, repository, token);
    if (repositoryId !== Number(allow!.repository_id))
      refuse("flow_connection_changed", 409);
    const grant: FlowRepositoryGrant = {
      ...input,
      repository: request,
      repositoryId,
      connectionId: token.connectionId,
      authorizationRevision: revision,
    };
    if (
      expectedSnapshot &&
      JSON.stringify(grant) !== JSON.stringify(expectedSnapshot)
    )
      refuse("flow_repository_grant_changed", 409);
    return { grant, token };
  }

  async admit(value: unknown): Promise<FlowRepositoryGrant> {
    const input = identity
      .extend({ repository: repositoryRequestSchema })
      .parse(value);
    const { grant, token } = await this.checked(
      identity.parse(input),
      input.repository,
    );
    await this.assertRunOpen(grant.runId);
    await this.verifyBase(grant, token);
    // Admission proves the installation can issue the same limited write authority
    // that launch will use. The preflight credential never leaves this service.
    if (grant.repository.host === "github") {
      const scoped = await this.mint(grant, token);
      try {
        await this.revokeToken(scoped.accessToken);
      } catch (error) {
        await this.retainCleanup(grant, scoped.accessToken, scoped.expiresAt);
        throw error;
      }
    }
    await this.assertRunOpen(grant.runId);
    return grant;
  }

  private async assertRunOpen(runId: string) {
    if (
      (
        await this.deps.database.query(
          "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
          [runId],
        )
      ).rows.length
    )
      refuse("flow_run_revoked", 403);
  }

  private async mint(grant: FlowRepositoryGrant, token: RuntimeToken) {
    if (!this.deps.githubApp || !token.installationId)
      refuse("github_app_required");
    try {
      return await mintGithubInstallationToken(
        this.deps.githubApp!,
        token.installationId!,
        this.deps.fetchImpl ?? globalThis.fetch,
        {
          repositoryId: grant.repositoryId,
          workflows: grant.repository.workflows,
          onRevocationFailed: (accessToken, expiresAt) =>
            this.retainCleanup(grant, accessToken, expiresAt),
        },
      );
    } catch (error) {
      if (error instanceof GithubAppTokenError)
        throw new FlowProviderError(error.status, error.code);
      throw error;
    }
  }

  private async verifyBase(grant: FlowRepositoryGrant, token: RuntimeToken) {
    const r = grant.repository;
    const base =
      r.host === "github"
        ? await this.json(
            `https://api.github.com/repos/${r.owner}/${r.repo}/git/ref/heads/${encodeURIComponent(r.baseBranch)}`,
            token.accessToken,
          )
        : await this.json(
            `https://gitlab.com/api/v4/projects/${grant.repositoryId}/repository/branches/${encodeURIComponent(r.baseBranch)}`,
            token.accessToken,
          );
    const sha =
      r.host === "github" ? object(base.object).sha : object(base.commit).id;
    if (sha !== r.baseSha) refuse("flow_repository_base_moved", 409);
  }

  async credential(value: unknown) {
    const input = z
      .object({ grant: grantSchema, phase: z.enum(["launch", "refresh"]) })
      .parse(value);
    const { grant, token } = await this.checked(
      identity.parse(input.grant),
      input.grant.repository,
      input.grant,
    );
    if (
      (
        await this.deps.database.query(
          "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
          [grant.runId],
        )
      ).rows.length
    )
      refuse("flow_run_revoked", 403);
    if (input.phase === "launch") await this.verifyBase(grant, token);
    if (grant.repository.host === "gitlab")
      return { host: "gitlab", repositoryId: grant.repositoryId, proxy: true };
    const minted = await this.mint(grant, token);
    try {
      // Provider calls may outlive a disconnect or a membership change.
      await this.checked(identity.parse(grant), grant.repository, grant);
      await this.deps.database.transaction(async (tx) => {
        await tx.query(
          "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
          [grant.runId],
        );
        if (
          (
            await tx.query(
              "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
              [grant.runId],
            )
          ).rows.length
        )
          refuse("flow_run_revoked", 403);
        await tx.query(
          `INSERT INTO flow_repository_tokens(id,workspace_id,run_id,token_ciphertext,expires_at) VALUES($1,$2,$3,$4,$5)`,
          [
            randomUUID(),
            grant.workspaceId,
            grant.runId,
            encryptSecret(minted.accessToken, this.deps.keyring.active),
            minted.expiresAt.toISOString(),
          ],
        );
      });
    } catch (error) {
      try {
        await this.revokeToken(minted.accessToken);
      } catch {
        await this.retainCleanup(grant, minted.accessToken, minted.expiresAt);
      }
      throw error;
    }
    return {
      host: "github",
      repositoryId: grant.repositoryId,
      token: minted.accessToken,
      expiresAt: minted.expiresAt.toISOString(),
    };
  }

  private async retainCleanup(
    grant: FlowRepositoryGrant,
    accessToken: string,
    expiresAt: Date,
  ) {
    const tokenId = randomUUID();
    const ciphertext = encryptSecret(accessToken, this.deps.keyring.active);
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await this.deps.database.transaction(async (tx) => {
          await tx.query(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            [grant.runId],
          );
          await tx.query(
            `INSERT INTO flow_repository_tokens(id,workspace_id,run_id,token_ciphertext,expires_at,cleanup_required) VALUES($1,$2,$3,$4,$5,true) ON CONFLICT(id) DO NOTHING`,
            [tokenId, grant.workspaceId, grant.runId, ciphertext, expiresAt],
          );
        });
        return;
      } catch {
        if (attempt < 2)
          await new Promise((resolve) =>
            setTimeout(resolve, 25 * (attempt + 1)),
          );
      }
    }
    // No token is published if both independent systems are unavailable.
    // Retry provider cleanup once more before returning a classified outage.
    try {
      await this.revokeToken(accessToken);
    } catch {
      /* Private token remains bounded by provider expiry. */
    }
    throw new FlowProviderError(503, "provider_cleanup_unavailable");
  }

  /** Bound maintenance SQL and stop starting queries after shutdown. */
  private async maintenanceTransaction<T>(
    signal: AbortSignal | undefined,
    run: (tx: SqlExecutor) => Promise<T>,
  ): Promise<T> {
    if (signal?.aborted)
      throw new FlowProviderError(503, "provider_unavailable");
    return this.deps.database.transaction(async (tx) => {
      if (signal?.aborted)
        throw new FlowProviderError(503, "provider_unavailable");
      if (signal)
        await tx.exec(
          "SET LOCAL statement_timeout='500ms'; SET LOCAL lock_timeout='250ms'",
        );
      if (signal?.aborted)
        throw new FlowProviderError(503, "provider_unavailable");
      return run(tx);
    });
  }

  /** Retry private cleanup and terminal revocations without changing a run's fence. */
  async cleanup(signal: AbortSignal = new AbortController().signal) {
    const rows = await this.maintenanceTransaction(signal, (tx) =>
      tx.query<TokenRow>(`SELECT t.id,t.token_ciphertext FROM flow_repository_tokens t
      WHERE t.revoked_at IS NULL AND (t.cleanup_required OR EXISTS(SELECT 1 FROM flow_repository_run_revocations r WHERE r.run_id=t.run_id))
      ORDER BY t.expires_at LIMIT 100`),
    );
    let failed = false;
    try {
      await this.revokeRows(rows.rows, signal);
    } catch {
      failed = true;
    }
    if (!signal.aborted)
      await this.maintenanceTransaction(signal, (tx) =>
        tx.query(
          "DELETE FROM flow_repository_tokens WHERE revoked_at < now()-interval '7 days'",
        ),
      );
    if (failed || signal.aborted)
      throw new FlowProviderError(503, "provider_unavailable");
  }

  async revoke(runId: string, signal?: AbortSignal) {
    const rows = await this.maintenanceTransaction(signal, async (tx) => {
      await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [
        runId,
      ]);
      await tx.query(
        "INSERT INTO flow_repository_run_revocations(run_id) VALUES($1) ON CONFLICT DO NOTHING",
        [runId],
      );
      return tx.query<TokenRow>(
        "SELECT id,token_ciphertext FROM flow_repository_tokens WHERE run_id=$1 AND revoked_at IS NULL",
        [runId],
      );
    });
    await this.revokeRows(rows.rows, signal);
  }

  private async revokeRows(rows: TokenRow[], signal?: AbortSignal) {
    let failed = false;
    for (const row of rows) {
      if (signal?.aborted) {
        failed = true;
        break;
      }
      try {
        // Local expiry or a broken sibling row must never skip this credential.
        const token = decryptSecret(row.token_ciphertext, this.deps.keyring);
        const response = await (this.deps.fetchImpl ?? globalThis.fetch)(
          "https://api.github.com/installation/token",
          {
            method: "DELETE",
            redirect: "error",
            signal: signal
              ? AbortSignal.any([signal, AbortSignal.timeout(15000)])
              : AbortSignal.timeout(15000),
            headers: { authorization: `Bearer ${token}` },
          },
        );
        await drainBody(response, "flow-provider.revoke-run-token");
        if (!response.ok && ![401, 404].includes(response.status))
          throw new FlowProviderError(503, "provider_unavailable");
        await this.maintenanceTransaction(signal, (tx) =>
          tx.query(
            "UPDATE flow_repository_tokens SET revoked_at=now() WHERE id=$1",
            [row.id],
          ),
        );
      } catch {
        failed = true;
      }
    }
    if (failed) throw new FlowProviderError(503, "provider_unavailable");
  }

  /** GitLab's broad OAuth token stays here. Only the granted project's git/API routes cross the seam. */
  async gitlab(value: unknown) {
    const input = z
      .object({
        grant: grantSchema,
        method: z.enum(["GET", "POST", "PUT"]),
        path: z.string().max(2048),
        body: z.string().max(24_000_000).optional(),
        contentType: z.string().max(100).optional(),
      })
      .parse(value);
    if (input.grant.repository.host !== "gitlab") refuse();
    const { grant, token } = await this.checked(
      identity.parse(input.grant),
      input.grant.repository,
      input.grant,
    );
    if (
      (
        await this.deps.database.query(
          "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
          [grant.runId],
        )
      ).rows.length
    )
      refuse("flow_run_revoked", 403);
    const project = `${grant.repository.owner}/${grant.repository.repo}`;
    let target: string;
    let smartGit = false;
    if (
      (input.path === "/info/refs?service=git-upload-pack" &&
        input.method === "GET") ||
      (input.path === "/info/refs?service=git-receive-pack" &&
        input.method === "GET") ||
      (input.path === "/git-upload-pack" && input.method === "POST") ||
      (input.path === "/git-receive-pack" && input.method === "POST")
    ) {
      target = `https://gitlab.com/${project}.git${input.path}`;
      smartGit = true;
    } else {
      // No query-supplied path, redirect, repository selector or project escape.
      const prefix = `/api/v4/projects/${grant.repositoryId}`;
      if (
        !input.path.startsWith(`${prefix}/`) ||
        /[?%\\\u0000-\u001f]/.test(input.path) ||
        input.path.includes("..")
      )
        refuse();
      const suffix = input.path.slice(prefix.length);
      if (input.method === "GET") {
        if (
          input.body !== undefined ||
          !/^\/(?:merge_requests(?:\/\d+)?|repository\/(?:branches|commits)(?:\/[A-Za-z0-9_-]+)?)$/.test(
            suffix,
          )
        )
          refuse();
      } else {
        // The provider token is broad. Accept only explicit same-project MR
        // operations, never GitLab's target_project_id/start_project selectors.
        let body: unknown;
        try {
          body = JSON.parse(
            Buffer.from(input.body ?? "", "base64").toString("utf8"),
          );
        } catch {
          return refuse("invalid_request", 400);
        }
        const common = {
          title: z.string().min(1).max(255).optional(),
          description: z.string().max(100_000).optional(),
        };
        const parsed =
          input.method === "POST" && suffix === "/merge_requests"
            ? z
                .strictObject({
                  ...common,
                  title: z.string().min(1).max(255),
                  source_branch: z.literal(grant.repository.branch),
                  target_branch: z.literal(grant.repository.baseBranch),
                })
                .safeParse(body)
            : input.method === "PUT" && /^\/merge_requests\/\d+$/.test(suffix)
              ? z
                  .strictObject({
                    ...common,
                    state_event: z.enum(["close", "reopen"]).optional(),
                  })
                  .safeParse(body)
              : null;
        if (!parsed?.success) refuse("invalid_request", 400);
        if (input.method === "PUT") {
          const existing = await this.json(
            `https://gitlab.com${input.path}`,
            token.accessToken,
          );
          if (
            existing.source_project_id !== grant.repositoryId ||
            existing.target_project_id !== grant.repositoryId ||
            existing.source_branch !== grant.repository.branch ||
            existing.target_branch !== grant.repository.baseBranch
          )
            refuse();
        }
        input.body = Buffer.from(JSON.stringify(parsed!.data)).toString(
          "base64",
        );
        input.contentType = "application/json";
      }
      target = `https://gitlab.com${input.path}`;
    }
    // A preliminary MR lookup may have outlived cancellation or a policy change.
    const dispatchToken = (
      await this.checked(identity.parse(grant), grant.repository, grant)
    ).token;
    if (
      (
        await this.deps.database.query(
          "SELECT run_id FROM flow_repository_run_revocations WHERE run_id=$1",
          [grant.runId],
        )
      ).rows.length
    )
      refuse("flow_run_revoked", 403);
    let response: Response;
    try {
      response = await (this.deps.fetchImpl ?? globalThis.fetch)(target, {
        method: input.method,
        redirect: "error",
        signal: AbortSignal.timeout(60_000),
        headers: {
          authorization: smartGit
            ? `Basic ${Buffer.from(`oauth2:${dispatchToken.accessToken}`).toString("base64")}`
            : `Bearer ${dispatchToken.accessToken}`,
          "content-type": input.contentType ?? "application/json",
        },
        ...(input.body === undefined
          ? {}
          : { body: new Uint8Array(Buffer.from(input.body, "base64")) }),
      });
    } catch {
      return refuse("provider_unavailable", 503);
    }
    if (response.status >= 300 && response.status < 400) {
      await drainBody(response, "flow-provider.gitlab-redirect");
      refuse("provider_redirect_refused", 502);
    }
    let bytes: Buffer;
    try {
      bytes = await boundedResponse(response, 32 * 1024 * 1024);
    } catch (error) {
      if (error instanceof FlowProviderError) throw error;
      throw new FlowProviderError(503, "provider_unavailable");
    }
    return {
      status: response.status,
      contentType:
        response.headers.get("content-type") ?? "application/octet-stream",
      body: bytes.toString("base64"),
    };
  }

  private async slackCall(
    token: RuntimeToken,
    endpoint: string,
    body: Record<string, unknown>,
  ) {
    const read = new Set([
      "auth.test",
      "users.info",
      "users.list",
      "conversations.info",
      "conversations.list",
      "conversations.history",
      "conversations.replies",
    ]).has(endpoint);
    const url = new URL(`https://slack.com/api/${endpoint}`);
    if (read)
      for (const [key, value] of Object.entries(body))
        url.searchParams.set(key, String(value));
    const result = await this.json(
      url.toString(),
      token.accessToken,
      read ? "GET" : "POST",
      read ? undefined : body,
    );
    if (result.ok !== true) {
      if (
        [
          "internal_error",
          "service_unavailable",
          "request_timeout",
          "timeout",
          "ratelimited",
          "fatal_error",
        ].includes(String(result.error))
      )
        refuse("provider_unavailable", 503);
      refuse("slack_operation_failed", 409);
    }
    return result;
  }

  async slack(value: unknown) {
    const input = z
      .object({
        ...identity.shape,
        action: z.enum(["resolve", "post", "lookup", "human"]),
        user: z.string().max(100).optional(),
        channel: z
          .string()
          .regex(/^[CDG][A-Z0-9]{6,}$/)
          .optional(),
        channelName: z
          .string()
          .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/)
          .optional(),
        threadTs: z
          .string()
          .regex(/^\d+\.\d+$/)
          .optional(),
        text: z.string().min(1).max(12_000).optional(),
        messageId: id.optional(),
        connectionId: id.optional(),
        authorizationRevision: z.string().optional(),
        teamId: z.string().optional(),
      })
      .parse(value);
    if (
      input.action !== "resolve" &&
      (!input.connectionId ||
        input.authorizationRevision === undefined ||
        !input.teamId)
    )
      refuse("invalid_request", 400);
    await this.member(input);
    const { token, revision } = await this.connection(
      input.workspaceId,
      "slack",
    );
    if (
      input.connectionId &&
      (input.connectionId !== token.connectionId ||
        input.authorizationRevision !== revision)
    )
      refuse("flow_connection_changed", 409);
    const auth = await this.slackCall(token, "auth.test", {});
    if (input.teamId && input.teamId !== auth.team_id)
      refuse("flow_connection_changed", 409);
    const binding = {
      connectionId: token.connectionId,
      authorizationRevision: revision,
      teamId: String(auth.team_id),
    };
    if (input.action === "human") {
      if (!input.user || !/^[UW][A-Z0-9]{6,}$/.test(input.user))
        refuse("invalid_request", 400);
      const info = object(
        (await this.slackCall(token, "users.info", { user: input.user })).user,
      );
      if (
        info.id !== input.user ||
        info.deleted === true ||
        info.is_bot === true ||
        info.is_app_user === true
      )
        refuse("slack_user_not_found", 404);
      return { ...binding, human: true, userId: input.user };
    }
    if (input.action === "resolve") {
      if (input.user) {
        let user = input.user.replace(/^@/, "");
        if (!/^[UW][A-Z0-9]{6,}$/.test(user)) {
          let cursor: string | undefined;
          let found: string | undefined;
          for (let page = 0; page < 125; page++) {
            const result = await this.slackCall(token, "users.list", {
              limit: 200,
              ...(cursor ? { cursor } : {}),
            });
            const members = Array.isArray(result.members) ? result.members : [];
            const match = members
              .map(object)
              .find(
                (m) =>
                  m.deleted !== true &&
                  m.is_bot !== true &&
                  String(m.name).toLowerCase() === user.toLowerCase(),
              );
            if (match) {
              found = String(match.id);
              break;
            }
            cursor = String(object(result.response_metadata).next_cursor ?? "");
            if (!cursor) break;
          }
          if (!found) refuse("slack_user_not_found", 404);
          user = found!;
        }
        const info = object(
          (await this.slackCall(token, "users.info", { user })).user,
        );
        if (
          info.deleted === true ||
          info.is_bot === true ||
          info.is_app_user === true ||
          info.id !== user
        )
          refuse("slack_user_not_found", 404);
        const opened = await this.slackCall(token, "conversations.open", {
          users: user,
        });
        return {
          ...binding,
          userId: user,
          channel: String(object(opened.channel).id),
          dm: true,
        };
      }
      let channelId = input.channel;
      if (!channelId && input.channelName) {
        let cursor: string | undefined;
        for (let page = 0; page < 125; page++) {
          const result = await this.slackCall(token, "conversations.list", {
            limit: 200,
            types: "public_channel,private_channel",
            exclude_archived: true,
            ...(cursor ? { cursor } : {}),
          });
          const found = (Array.isArray(result.channels) ? result.channels : [])
            .map(object)
            .find((c) => c.name === input.channelName);
          if (found) {
            channelId = String(found.id);
            break;
          }
          cursor = String(object(result.response_metadata).next_cursor ?? "");
          if (!cursor) break;
        }
      }
      if (!channelId) refuse("slack_channel_unavailable", 404);
      const channel = object(
        (
          await this.slackCall(token, "conversations.info", {
            channel: channelId,
          })
        ).channel,
      );
      if (channel.is_archived === true || channel.is_member !== true)
        refuse("slack_channel_unavailable", 404);
      return { ...binding, channel: channelId, dm: false };
    }
    if (
      !input.channel ||
      !input.connectionId ||
      !input.teamId ||
      !input.messageId
    )
      refuse("invalid_request", 400);
    if (input.action === "lookup") {
      let cursor: string | undefined;
      for (let page = 0; page < 10; page++) {
        const history = await this.slackCall(
          token,
          input.threadTs ? "conversations.replies" : "conversations.history",
          {
            channel: input.channel,
            limit: 100,
            ...(input.threadTs ? { ts: input.threadTs } : {}),
            ...(cursor ? { cursor } : {}),
          },
        );
        const found = (Array.isArray(history.messages) ? history.messages : [])
          .map(object)
          .find((m) => m.client_msg_id === input.messageId);
        if (found)
          return { ...binding, ts: String(found.ts), channel: input.channel };
        const next = object(history.response_metadata).next_cursor;
        if (typeof next !== "string" || !next || next === cursor) break;
        cursor = next;
      }
      // A bounded miss stays ambiguous in the consumer; never authorize repost.
      return null;
    }
    if (!input.text) refuse("invalid_request", 400);
    const posted = await this.slackCall(token, "chat.postMessage", {
      channel: input.channel,
      text: input.text,
      client_msg_id: input.messageId,
      ...(input.threadTs ? { thread_ts: input.threadTs } : {}),
      unfurl_links: false,
    });
    return { ...binding, channel: input.channel, ts: String(posted.ts) };
  }

  async slackWorkspace(value: unknown) {
    const input = z
      .object({
        workspaceId: z.string().min(1).max(140),
        connectionId: id.optional(),
        authorizationRevision: z.string().regex(/^\d+$/).optional(),
        teamId: z.string().regex(/^T[A-Z0-9]{6,}$/),
      })
      .parse(value);
    const rows = await this.deps.database.query<{
      id: string;
      organization_id: string;
    }>(
      `SELECT id,organization_id FROM workspaces
      WHERE id::text=$1 OR cloud_relay_workspace_id=$1 OR relaycast_workspace_id=$1`,
      [input.workspaceId],
    );
    if (rows.rows.length !== 1) refuse("workspace_not_found", 404);
    const workspace = rows.rows[0]!;
    const { token, revision } = await this.connection(workspace.id, "slack");
    if (
      (input.connectionId && input.connectionId !== token.connectionId) ||
      (input.authorizationRevision !== undefined &&
        input.authorizationRevision !== revision)
    )
      refuse("flow_connection_changed", 409);
    const auth = await this.slackCall(token, "auth.test", {});
    if (auth.team_id !== input.teamId) refuse("slack_team_mismatch", 403);
    return {
      workspaceId: workspace.id,
      organizationId: workspace.organization_id,
      connectionId: token.connectionId,
      authorizationRevision: revision,
      teamId: input.teamId,
    };
  }

  async execute(action: string, value: unknown): Promise<unknown> {
    switch (action) {
      case "repository/admit":
        return this.admit(value);
      case "repository/credential":
        return this.credential(value);
      case "repository/gitlab":
        return this.gitlab(value);
      case "slack":
        return this.slack(value);
      case "slack/workspace":
        return this.slackWorkspace(value);
      case "membership":
        return this.member(identity.parse(value));
      default:
        return refuse("not_found", 404);
    }
  }
}

async function boundedResponse(
  response: Response,
  limit: number,
): Promise<Buffer> {
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      size += next.value.length;
      if (size > limit) {
        await reader.cancel();
        refuse("provider_response_too_large", 502);
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}
