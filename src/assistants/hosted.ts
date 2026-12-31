import { randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import { signWebhook } from "../amp/webhook.js";
import { decryptSecret, encryptSecret, hashSecret, opaqueToken, secureEqual, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { AssistantRelay, type Actor, type AssistantChange, type Binding } from "./client.js";
import { workspaceAssistants } from "./directory.js";
import { AssistantHostError } from "./errors.js";
import type { AssistantInboxes, Owner } from "./inbox.js";
import { queueNotice } from "./notices.js";
import { retainedRequest } from "./retention.js";

/** Setup links are short-lived: a partner makes a new one for every attempt. */
export const CONNECT_MINUTES = 30;
export const MAX_APPS_PER_WORKSPACE = 20;
const MAX_ATTEMPTS = 12;
const LEASE_SECONDS = 60;
const WEBHOOK_TIMEOUT_MS = 8_000;

const missing = () => new AssistantHostError(404, "not_found");
const externalId = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);

export type App = { id: string; organization_id: string; workspace_id: string; name: string; environment: "test" | "live";
  return_origins: string[]; webhook_ciphertext: string | null; disabled_at: Date | null; created_at: Date };
export type Link = { id: string; scope: string; app_id: string; external_organization_id: string; external_user_id: string;
  user_id: string; organization_id: string; workspace_id: string };
type Session = { id: string; app_id: string; external_organization_id: string; external_user_id: string; secret_hash: string;
  return_url: string | null; expires_at: Date; link_id: string | null; connection_id: string | null };
type Webhook = { url: string; secret: string };

const createApp = z.object({
  name: z.string().trim().min(1).max(80).refine(value => !/[\p{Cc}\p{Cf}]/u.test(value)),
  environment: z.enum(["test", "live"]),
  returnOrigins: z.array(z.string().max(255)).max(10).default([]),
  webhookUrl: z.string().max(2048).optional(),
}).strict();
const createSession = z.object({ returnUrl: z.string().max(2048).optional() }).strict();

function httpsUrl(value: string): URL {
  let url: URL;
  try { url = new URL(value); } catch { throw new AssistantHostError(400, "invalid_request"); }
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new AssistantHostError(400, "invalid_request");
  return url;
}
function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new AssistantHostError(400, "invalid_request");
  return parsed.data;
}
const scopeOf = (app: App, actor: Actor) => JSON.stringify([app.id, app.environment, actor.organizationId, actor.userId]);

export type HostedDeps = {
  museEnabled?: boolean;
  database: Database; keyring: EncryptionKeyring; publicOrigin: string;
  /** Where the customer signs in, so their session cookie reaches the hosted pages. */
  pageOrigin: string; inboxes: AssistantInboxes;
  webhookOrigins: readonly string[]; fetchImpl?: typeof fetch;
  /** Invite-only beta: omission or an empty list admits no partner workspace. */
  partnerWorkspaces?: readonly string[];
};

/** Hosted partner applications (docs/assistant-partner-api.md). */
export class HostedAssistants {
  constructor(private readonly deps: HostedDeps) {}

  private invited(workspaceId: string) { return this.deps.partnerWorkspaces?.includes(workspaceId) === true; }

  // ---- Partner applications, managed by an owner or admin of the partner's workspace ----

  private async admin(tx: SqlExecutor, actor: Owner) {
    const row = (await tx.query(`SELECT 1 FROM workspaces w JOIN organization_memberships m ON m.organization_id=w.organization_id
      WHERE w.id=$1 AND w.organization_id=$2 AND m.user_id=$3 AND m.role IN ('owner','admin') FOR UPDATE OF w`,
    [actor.workspaceId, actor.organizationId, actor.userId])).rows[0];
    if (!row) throw new AssistantHostError(403, "forbidden");
  }

  private appView(app: App) {
    return { id: app.id, name: app.name, environment: app.environment, returnOrigins: app.return_origins,
      webhookUrl: app.webhook_ciphertext ? (JSON.parse(decryptSecret(app.webhook_ciphertext, this.deps.keyring)) as Webhook).url : null,
      disabled: app.disabled_at !== null, createdAt: app.created_at.toISOString() };
  }

  async createApp(actor: Owner, body: unknown) {
    if (!this.invited(actor.workspaceId)) throw new AssistantHostError(403, "partner_invitation_required");
    const input = parse(createApp, body);
    const origins = [...new Set(input.returnOrigins.map(value => {
      const url = httpsUrl(value);
      if (url.pathname !== "/" || url.search) throw new AssistantHostError(400, "invalid_request");
      return url.origin;
    }))];
    const webhook: Webhook | null = input.webhookUrl === undefined ? null
      : { url: httpsUrl(input.webhookUrl).href, secret: `whsec_${randomBytes(32).toString("base64")}` };
    if (webhook && !this.deps.webhookOrigins.includes(new URL(webhook.url).origin)) {
      throw new AssistantHostError(400, "webhook_origin_not_allowed");
    }
    const apiKey = opaqueToken(`ar_assistant_${input.environment}_`);
    const app = await this.deps.database.transaction(async tx => {
      await this.admin(tx, actor);
      const { count } = (await tx.query<{ count: number }>("SELECT count(*)::int AS count FROM assistant_apps WHERE workspace_id=$1",
        [actor.workspaceId])).rows[0]!;
      if (count >= MAX_APPS_PER_WORKSPACE) throw new AssistantHostError(409, "limit_reached");
      return (await tx.query<App>(`INSERT INTO assistant_apps(id,organization_id,workspace_id,created_by,name,environment,key_hash,
          return_origins,webhook_ciphertext) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [randomUUID(), actor.organizationId, actor.workspaceId, actor.userId, input.name, input.environment, hashSecret(apiKey), origins,
        webhook && encryptSecret(JSON.stringify(webhook), this.deps.keyring.active)])).rows[0]!;
    });
    // The only time either secret is shown.
    return { ...this.appView(app), apiKey, webhookSecret: webhook?.secret ?? null };
  }

  async listApps(actor: Owner) {
    return this.deps.database.transaction(async tx => {
      await this.admin(tx, actor);
      const rows = (await tx.query<App>("SELECT * FROM assistant_apps WHERE workspace_id=$1 ORDER BY created_at,id", [actor.workspaceId])).rows;
      return { apps: rows.map(row => this.appView(row)) };
    });
  }

  /** Stops the key, new setups, owner access and webhooks at once. History is kept. */
  async disableApp(actor: Owner, id: string) {
    return this.deps.database.transaction(async tx => {
      await this.admin(tx, actor);
      const row = (await tx.query<App>(`UPDATE assistant_apps SET disabled_at=COALESCE(disabled_at,now())
        WHERE id=$1 AND workspace_id=$2 RETURNING *`, [id, actor.workspaceId])).rows[0];
      if (!row) throw missing();
      return this.appView(row);
    });
  }

  /** What this application can already read with its key, plus webhook delivery. Never a draft or a private decision. */
  async activity(actor: Owner, id: string) {
    if (!this.invited(actor.workspaceId)) throw new AssistantHostError(403, "partner_invitation_required");
    return this.deps.database.transaction(async tx => {
      await this.admin(tx, actor);
      const app = (await tx.query<App>("SELECT * FROM assistant_apps WHERE id=$1 AND workspace_id=$2", [id, actor.workspaceId])).rows[0];
      if (!app) throw missing();
      const connections = (await tx.query<{ id: string; provider: string; organization_id: string; user_id: string; created_at: Date; revoked_at: Date | null }>(
        `SELECT c.id,c.provider,l.external_organization_id AS organization_id,l.external_user_id AS user_id,c.created_at,c.revoked_at
           FROM assistant_links l JOIN assistant_connections c ON c.scope=l.scope WHERE l.app_id=$1 ORDER BY c.created_at DESC,c.id LIMIT 100`, [id])).rows;
      const requests = (await tx.query<{ id: string; thread_id: string; connection_id: string; organization_id: string; user_id: string; question: string;
        answer: string | null; status: string; created_at: Date; expires_at: Date }>(
        `SELECT r.id,r.thread_id,r.connection_id,l.external_organization_id AS organization_id,l.external_user_id AS user_id,r.question,r.answer,r.created_at,r.expires_at,
                CASE WHEN r.approved_at IS NOT NULL THEN 'answered' WHEN r.cancelled_at IS NOT NULL THEN 'cancelled'
                     WHEN r.expires_at<=now() THEN 'expired' ELSE 'pending' END AS status
           FROM assistant_links l JOIN assistant_requests r ON r.scope=l.scope WHERE l.app_id=$1 AND ${retainedRequest("r")} ORDER BY r.created_at DESC,r.id LIMIT 100`, [id])).rows;
      // An expiry waiting for its deadline is not an event yet.
      const events = app.webhook_ciphertext ? (await tx.query<{ id: string; type: string; attempts: number; delivered_at: Date | null; failed_at: Date | null; created_at: Date }>(
        `SELECT id,type,attempts,delivered_at,failed_at,GREATEST(created_at,(payload->>'createdAt')::timestamptz) AS created_at FROM assistant_events
          WHERE app_id=$1 AND NOT (type='request.expired' AND attempts=0 AND next_attempt_at>now()) ORDER BY 6 DESC,id LIMIT 50`, [id])).rows : [];
      return { app: this.appView(app),
        connections: connections.map(row => ({ id: row.id, provider: row.provider, organizationId: row.organization_id, userId: row.user_id,
          connectedAt: row.created_at.toISOString(), revokedAt: row.revoked_at?.toISOString() ?? null })),
        requests: requests.map(row => ({ id: row.id, threadId: row.thread_id, connectionId: row.connection_id, organizationId: row.organization_id,
          userId: row.user_id, status: row.status, question: row.question, ...(row.answer === null ? {} : { answer: row.answer }),
          createdAt: row.created_at.toISOString(), expiresAt: row.expires_at.toISOString() })),
        events: events.map(row => ({ id: row.id, type: row.type, attempts: row.attempts, createdAt: row.created_at.toISOString(),
          status: row.delivered_at ? "delivered" : row.failed_at ? "failed" : row.attempts ? "retrying" : "queued" })) };
    });
  }

  async appForKey(key: string): Promise<App | null> {
    return (await this.deps.database.query<App>("SELECT * FROM assistant_apps WHERE key_hash=$1 AND disabled_at IS NULL AND workspace_id=ANY($2::uuid[])",
      [hashSecret(key), this.deps.partnerWorkspaces ?? []])).rows[0] ?? null;
  }

  private async app(id: string): Promise<App> {
    const row = (await this.deps.database.query<App>("SELECT * FROM assistant_apps WHERE id=$1 AND disabled_at IS NULL", [id])).rows[0];
    if (!row) throw missing();
    return row;
  }

  // ---- Connect sessions ----

  async createSession(app: App, actor: Actor, body: unknown) {
    if (!this.invited(app.workspace_id)) throw missing();
    const input = parse(createSession, body);
    parse(externalId, actor.organizationId); parse(externalId, actor.userId);
    if (input.returnUrl !== undefined && !app.return_origins.includes(httpsUrl(input.returnUrl).origin)) {
      throw new AssistantHostError(400, "return_origin_not_allowed");
    }
    const id = randomUUID(), secret = opaqueToken("acs_");
    const row = (await this.deps.database.query<Session>(`INSERT INTO assistant_connect_sessions
        (id,app_id,external_organization_id,external_user_id,secret_hash,return_url,expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,now()+make_interval(mins => $7)) RETURNING *`,
    [id, app.id, actor.organizationId, actor.userId, hashSecret(secret), input.returnUrl ?? null, CONNECT_MINUTES])).rows[0]!;
    // The secret stays in the fragment, so it reaches no server or access log.
    return { id, url: `${this.deps.pageOrigin}/cloud/assistants/connect/${id}#${secret}`, expiresAt: row.expires_at.toISOString() };
  }

  async session(app: App, actor: Actor, id: string) {
    const row = (await this.deps.database.query<Session>(`SELECT * FROM assistant_connect_sessions
      WHERE id=$1 AND app_id=$2 AND external_organization_id=$3 AND external_user_id=$4`,
    [id, app.id, actor.organizationId, actor.userId])).rows[0];
    if (!row) throw missing();
    if (row.connection_id) return { id, status: "connected", connectionId: row.connection_id };
    // Whether someone opened the link stays private: it is only pending until it expires.
    return { id, status: row.expires_at.getTime() <= Date.now() ? "expired" : "pending" };
  }

  /** The signed-in customer opens a setup link. The first Relay account to do so is this customer's owner for good. */
  async claim(owner: Owner, id: string, secret: unknown) {
    const given = parse(z.string().min(1).max(128), secret);
    return this.deps.database.transaction(async tx => {
      const row = (await tx.query<Session>(`SELECT s.* FROM assistant_connect_sessions s JOIN assistant_apps a ON a.id=s.app_id
        WHERE s.id=$1 AND a.disabled_at IS NULL FOR UPDATE OF s`, [id])).rows[0];
      if (!row || !secureEqual(row.secret_hash, hashSecret(given))) throw missing();
      if (row.connection_id || row.expires_at.getTime() <= Date.now()) throw new AssistantHostError(410, "setup_expired");
      const app = (await tx.query<App>("SELECT * FROM assistant_apps WHERE id=$1", [row.app_id])).rows[0]!;
      if (!this.invited(app.workspace_id)) throw missing();
      const actor = { organizationId: row.external_organization_id, userId: row.external_user_id };
      const scope = scopeOf(app, actor);
      await tx.query(`INSERT INTO assistant_links(id,scope,app_id,external_organization_id,external_user_id,user_id,organization_id,workspace_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (scope) DO NOTHING`,
      [randomUUID(), scope, app.id, actor.organizationId, actor.userId, owner.userId, owner.organizationId, owner.workspaceId]);
      const link = (await tx.query<Link>("SELECT * FROM assistant_links WHERE scope=$1", [scope])).rows[0]!;
      if (link.user_id !== owner.userId || link.workspace_id !== owner.workspaceId || link.organization_id !== owner.organizationId) {
        throw new AssistantHostError(409, "wrong_account");
      }
      await tx.query("UPDATE assistant_connect_sessions SET link_id=$2 WHERE id=$1", [id, link.id]);
      return { linkId: link.id, applicationName: app.name, environmentName: app.environment, userId: actor.userId,
        organizationId: actor.organizationId, expiresAt: row.expires_at.toISOString(), returnUrl: row.return_url,
        inboxName: this.deps.inboxes.name(owner) };
    });
  }

  // ---- Owner access ----

  async links(owner: Owner) {
    const rows = (await this.deps.database.query<{ id: string; name: string; environment: string; external_user_id: string }>(
      `SELECT l.id,a.name,a.environment,l.external_user_id FROM assistant_links l JOIN assistant_apps a ON a.id=l.app_id
       WHERE l.user_id=$1 AND l.workspace_id=$2 AND l.organization_id=$3 AND a.disabled_at IS NULL ORDER BY l.created_at DESC,l.id LIMIT 100`,
      [owner.userId, owner.workspaceId, owner.organizationId])).rows;
    return { links: rows.map(row => ({ id: row.id, applicationName: row.name, environmentName: row.environment, userId: row.external_user_id })) };
  }

  /** Owner operations on one link. Only a live setup session claimed by this owner can add a connection. */
  async ownerRelay(owner: Owner, input: { linkId: string } | { sessionId: string }) {
    const bySession = "sessionId" in input;
    const link = (await this.deps.database.query<Link>(`SELECT l.* FROM assistant_links l
      ${bySession ? "JOIN assistant_connect_sessions s ON s.link_id=l.id AND s.id=$1 AND s.expires_at>now()" : ""}
      WHERE ${bySession ? "" : "l.id=$1 AND "}l.user_id=$2 AND l.workspace_id=$3 AND l.organization_id=$4`,
    [bySession ? input.sessionId : input.linkId, owner.userId, owner.workspaceId, owner.organizationId])).rows[0];
    if (!link) throw missing();
    const app = await this.app(link.app_id);
    // Existing owners can still review and disconnect after an invitation is removed.
    if (bySession && !this.invited(app.workspace_id)) throw missing();
    return { relay: this.relay(app, bySession ? input.sessionId : null), canConnect: bySession,
      actor: { organizationId: link.external_organization_id, userId: link.external_user_id } };
  }

  /** Everything this owner could link, split by whether it resolves right now. */
  async choices(owner: Owner): Promise<{ choices: Binding[]; unavailable: Array<{ provider: Binding["provider"]; bindingId: string; error: string }> }> {
    const candidates = (await this.deps.database.query<{ provider: Binding["provider"]; binding_id: string; agent_name: string; agent_remote_id: string }>(
      `SELECT 'dot' AS provider,i.id::text AS binding_id,p.agent_name,p.agent_remote_id FROM mcp_chat_identities i
         JOIN hosted_relay_participants p ON p.id=i.participant_id AND p.chat_grant_id=i.grant_id JOIN mcp_oauth_grants g ON g.id=i.grant_id
        WHERE g.user_id=$1 AND g.workspace_id=$2 AND g.organization_id=$3 AND p.workspace_id=$2 AND g.revoked_at IS NULL AND g.chatgpt_events
       UNION ALL SELECT CASE WHEN EXISTS (SELECT 1 FROM muse_polling mp WHERE mp.grant_id=g.id) THEN 'muse' ELSE 'grok-bot' END,g.id::text,g.agent_name,g.agent_remote_id FROM grok_bot_routines r JOIN mcp_oauth_grants g ON g.id=r.grant_id
        WHERE g.user_id=$1 AND g.workspace_id=$2 AND g.organization_id=$3 AND g.revoked_at IS NULL AND g.agent_remote_id IS NOT NULL
       ORDER BY 1,2 LIMIT 50`, [owner.userId, owner.workspaceId, owner.organizationId])).rows;
    const resolve = this.resolver(async () => owner);
    const checked = await Promise.all(candidates.map(async row => {
      const id = { provider: row.provider, bindingId: row.binding_id };
      const address = await this.deps.inboxes.address(owner, row.agent_name, row.agent_remote_id);
      if (!address) return { ...id, error: "no_exact_address" };
      try {
        await resolve({ organizationId: "", userId: "" }, { ...id, address });
        return { ...id, address };
      } catch (error) {
        return { ...id, error: error instanceof Error && error.message === "Assistant sender excluded" ? "sender_excluded" : "not_eligible" };
      }
    }));
    return { choices: checked.flatMap(item => "address" in item ? [item as Binding] : []),
      unavailable: checked.flatMap(item => "error" in item ? [item as { provider: Binding["provider"]; bindingId: string; error: string }] : []) };
  }

  private resolver(owner: (actor: Actor) => Promise<Owner>) {
    return workspaceAssistants(this.deps.database, this.deps.publicOrigin, { owner, museEnabled: this.deps.museEnabled,
      inbox: (who, remoteId) => this.deps.inboxes.open(who, remoteId) });
  }

  relay(app: App, sessionId: string | null = null): AssistantRelay {
    const resolve = this.resolver(async actor => {
      const link = (await this.deps.database.query<Link>("SELECT * FROM assistant_links WHERE scope=$1", [scopeOf(app, actor)])).rows[0];
      if (!link) throw new Error("Assistant resource unavailable");
      return { userId: link.user_id, organizationId: link.organization_id, workspaceId: link.workspace_id };
    });
    return new AssistantRelay(this.deps.database, app.id, app.environment, resolve, async (tx, actor, change) => {
      if (change.type === "connection.created") {
        // One setup makes one connection, for the customer it was issued to.
        const done = (await tx.query(`UPDATE assistant_connect_sessions s SET connection_id=$2 FROM assistant_links l
          WHERE s.id=$1 AND s.connection_id IS NULL AND s.expires_at>now() AND l.id=s.link_id AND l.scope=$3 RETURNING s.id`,
        [sessionId, change.connectionId, scopeOf(app, actor)])).rows[0];
        if (!done) throw new AssistantHostError(410, "setup_expired");
      }
      await this.record(tx, app.id, actor, change, sessionId);
      if (change.type === "request.created") await queueNotice(tx, scopeOf(app, actor));
    });
  }

  // ---- Events ----

  private async record(tx: SqlExecutor, appId: string, actor: Actor, change: AssistantChange, sessionId: string | null) {
    // A question's expiry is queued when it is asked, due at its own deadline, and withdrawn once it is answered or
    // cancelled. So it is the same event whether the customer kept a reply private or never saw the question.
    if (change.type === "request.answered" || change.type === "request.cancelled") {
      await tx.query("DELETE FROM assistant_events WHERE app_id=$1 AND type='request.expired' AND subject_id=ANY($2::uuid[])",
        [appId, change.type === "request.answered" ? [change.requestId] : change.requestIds]);
      if (change.type === "request.cancelled") return;
    }
    const id = randomUUID(), now = new Date().toISOString();
    const event = change.type === "request.created"
      ? { type: "request.expired", subject: change.requestId, at: change.expiresAt,
          data: { requestId: change.requestId, threadId: change.threadId, connectionId: change.connectionId } }
      : change.type === "request.answered"
        ? { type: change.type, subject: change.requestId, at: now,
            data: { requestId: change.requestId, threadId: change.threadId, connectionId: change.connectionId } }
        : { type: change.type, subject: change.connectionId, at: now,
            data: { connectionId: change.connectionId, provider: change.provider,
              ...(change.type === "connection.created" ? { sessionId } : { status: "revoked" }) } };
    const payload = { id, type: event.type, createdAt: event.at, organizationId: actor.organizationId, userId: actor.userId, data: event.data };
    await tx.query(`INSERT INTO assistant_events(id,app_id,type,subject_id,payload,next_attempt_at)
      VALUES ($1,$2,$3,$4,$5,CASE WHEN $3='request.expired' THEN $6::timestamptz ELSE now() END)
      ON CONFLICT (app_id,type,subject_id) DO NOTHING`, [id, appId, event.type, event.subject, JSON.stringify(payload), event.at]);
  }

  /** At-least-once delivery. A claim is a lease, so a crashed replica's event is retried by another. */
  async deliver(): Promise<number> {
    const { database, keyring, fetchImpl = fetch } = this.deps;
    const due = (await database.query<{ id: string; payload: unknown; attempts: number; webhook_ciphertext: string }>(`
      WITH claimed AS (
        SELECT e.id FROM assistant_events e JOIN assistant_apps a ON a.id=e.app_id
         WHERE e.delivered_at IS NULL AND e.failed_at IS NULL AND e.next_attempt_at<=now()
           AND a.disabled_at IS NULL AND a.webhook_ciphertext IS NOT NULL AND a.workspace_id=ANY($2::uuid[])
         ORDER BY e.next_attempt_at LIMIT 20 FOR UPDATE OF e SKIP LOCKED)
      UPDATE assistant_events e SET attempts=e.attempts+1,next_attempt_at=now()+make_interval(secs => $1)
        FROM claimed c, assistant_apps a WHERE e.id=c.id AND a.id=e.app_id
      RETURNING e.id,e.payload,e.attempts,a.webhook_ciphertext`, [LEASE_SECONDS, this.deps.partnerWorkspaces ?? []])).rows;
    await Promise.all(due.map(async event => {
      let ok = false;
      try {
        const webhook = JSON.parse(decryptSecret(event.webhook_ciphertext, keyring)) as Webhook;
        // Re-checked on every send, so removing an origin stops delivery to it.
        if (this.deps.webhookOrigins.includes(new URL(webhook.url).origin)) {
          const body = JSON.stringify(event.payload), timestamp = Math.floor(Date.now() / 1000);
          const response = await fetchImpl(webhook.url, { method: "POST", body, redirect: "manual",
            signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS), headers: { "content-type": "application/json", "webhook-id": event.id,
              "webhook-timestamp": String(timestamp), "webhook-signature": signWebhook(webhook.secret, event.id, timestamp, body) } });
          ok = response.status >= 200 && response.status < 300;
          await response.body?.cancel().catch(() => {});
        }
      } catch { /* Retried below. The URL and payload stay out of logs. */ }
      const backoff = Math.min(6 * 60 * 60, 15 * 4 ** (event.attempts - 1));
      // Only the attempt that holds the lease may record the outcome.
      await database.query(ok
        ? "UPDATE assistant_events SET delivered_at=now() WHERE id=$1 AND attempts=$2 AND delivered_at IS NULL"
        : `UPDATE assistant_events SET next_attempt_at=now()+make_interval(secs => ${backoff}),
            failed_at=CASE WHEN attempts>=${MAX_ATTEMPTS} THEN now() END WHERE id=$1 AND attempts=$2 AND delivered_at IS NULL`,
      [event.id, event.attempts]);
    }));
    return due.length;
  }
}
