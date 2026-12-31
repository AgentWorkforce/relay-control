import { museSettings, type MusePollingRow } from "./muse-service.js";
import { senderFilterKey } from "./sender-filter.js";
import { WORKSPACE_MOVED, WORKSPACE_RECHECK_MS } from "./chatgpt-events/workspace.js";
import { randomBytes } from "node:crypto";
import type { SelfhostConfig } from "../config.js";
import { decryptSecret, encryptSecret, hashSecret, type EncryptionKeyring } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { page } from "../identity/pages.js";
import { createRelaycastClient, RelaycastCallError, type HostedDelivery, type RelaycastClient } from "../messaging/relaycast.js";
import { isBindingOwnedIdentity } from "../messaging/binding-identities.js";
import { lockOrganization, lockUser, type TenancyMode } from "../tenancy.js";
import { admissionConnectorKind, isGrokRoutineKind, usedRedirectUrisSql } from "./oauth/connector-kind.js";
import { enrolHostedAtGate, type GateEnrolment } from "./hosted-gate.js";
import type { McpConsentPrincipal } from "./oauth/consent.js";
import {
  GrokRoutineError, grokInboxPrompt, grokRoutineHeaders, grokRoutinePrompt, parseGrokRoutineCredentials, parseGrokRoutineDetails,
  parseGrokRoutineUrl,
} from "./grok-routine.js";
import { REPLY_MODES, type ReplyMode } from "./grok-events-policy.js";
import { grokBootstrapPrompt } from "../agent-rules/service.js";
import { loadAgentRules } from "../agent-rules/bundle.js";
import {
  GROK_EVENT_RETENTION_MS, eventFromDelivery, getEvent, insertEvent, ownedSenders, pendingWakes, recentEvents, wakeBody, wakesRoutine,
} from "./grok-events.js";
import { ownerHash, HOSTED_SOURCE } from "./relay-participants.js";

// Shared dashboard ingresses route /cloud/api to Control, and /cloud to the UI.
export const GROK_SETUP_PATH = "/cloud/api/v1/grok-bot/routine";
type Owner = Pick<McpConsentPrincipal, "userId" | "organizationId" | "workspaceId">;
/** `kind`: the kind the grant is admitted as (grok-bot, or cursor-cloud for a Grok Bot running as a Cursor cloud agent). */
type Grant = { id: string; agent_name: string; agent_remote_id: string | null; kind: RoutineKind };
type RoutineKind = "grok-bot" | "cursor-cloud" | "muse";
/**
 * `cloud_copy`: saved under SELFHOST_GROK_ROUTINES_CLOUD_COPY (Cloud's prompt, event log, one wake per
 * message). Rows saved without it keep the inbox-batch behaviour whatever the flag says now, so turning
 * the flag on never changes a routine whose pasted prompt reads the inbox.
 */
type Routine = { connection_wake_after?: Date | string | null; relay_workspace_id: string | null; relay_rebound_at: Date | string | null; relay_left_at: Date | string | null; credentials_ciphertext: string | null; notified_delivery_ids: string[]; failures: number;
  last_delivered_at: Date | string | null; last_error: string | null; cloud_copy: boolean;
  delivery_mode: "webhook" | "polling"; reply_mode: ReplyMode; from_filter: string | null; polling_since: Date | string | null };
/** A gated participant to enrol again at relaygate after the delivery transaction ends (GrokRoutines.recover). */
type Recovery = { participantId: string; tokenCiphertext: string; relaygateAgentId: string; agentName: string; admittedClients: string[]; kind: RoutineKind };
/** Deliveries to acknowledge after the scan's transaction commits, through the client and token the scan used. */
type Acknowledgement = { via: RelaycastClient; token: string; ids: string[] };

const DUPLICATE_ROUTINE = "This Grok routine is already connected to another Agent Relay connection. Disconnect it there first, or use a different routine.";
const ROUTINE_URL_INDEX = "grok_bot_routines_routine_url";
const FROM = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,511}$/;
export const GROK_ROUTINE_SCAN_LIMIT = 100;
export const GROK_ROUTINE_SCAN_CONCURRENCY = 5;
export const GROK_ROUTINE_SCAN_INTERVAL_MS = 1_000;
export const GROK_ROUTINE_MAX_BACKOFF_MS = 30_000;
const GROK_ROUTINE_RETENTION_SWEEP_MS = 60 * 60_000;

export async function runGrokRoutineTasks<T>(values: readonly T[], concurrency: number,
  visit: (value: T) => Promise<void>): Promise<void> {
  let cursor = 0;
  const worker = async () => {
    while (cursor < values.length) {
      const value = values[cursor++];
      if (value !== undefined) await visit(value);
    }
  };
  const results = await Promise.allSettled(Array.from({ length: Math.min(concurrency, values.length) }, worker));
  const failure = results.find((result): result is PromiseRejectedResult => result.status === "rejected");
  if (failure) throw failure.reason;
}

const json = (value: unknown, status = 200) => Response.json(value, { status, headers: { "cache-control": "no-store" } });
const escape = (value: string) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
  .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
/** The routine-URL uniqueness index refused a concurrent save of the same routine. */
export const isDuplicateRoutine = (error: unknown) => {
  const value = error as { code?: unknown; constraint?: unknown; message?: unknown } | null;
  return value?.code === "23505" && (value.constraint === ROUTINE_URL_INDEX || String(value.message ?? "").includes(ROUTINE_URL_INDEX));
};

/** One encrypted routine per grant. User -> organization -> grant locks fence every delivery against revocation. */
/** A gated participant's rg_ token (24 h at relaygate) is renewed once it is this old. */
const GATE_TOKEN_REFRESH_AFTER_MS = 12 * 3_600_000;
/** How long one scan holds a routine while its participant enrols again at relaygate, so another scan does not race it. */
const GATE_RECOVERY_LEASE_MS = 60_000;

export type GrokRoutinesOptions = GrokRoutines["options"];

/**
 * The one place GrokRoutines options are built from config, for the server and createApp alike, so a gate-only install
 * (relaygate public URL set) always gets a gate client and a required cursor run identity is always enforced.
 * `fetchImpl` is used for the gate client only; `client` is the Relaycast client for non-gated participants.
 */
export function grokRoutinesOptions(config: SelfhostConfig,
  deps: { database: Database; tenancyMode: TenancyMode; client: RelaycastClient; fetchImpl?: typeof fetch; now?: () => Date },
): GrokRoutinesOptions {
  return {
    database: deps.database, keyring: config.encryptionKeyring, client: deps.client,
    cursorRunIdentityRequired: config.cursorCloud?.enabled !== false && config.cursorCloud?.runIdentity === "required",
    ...(config.relaygatePublicUrl
      ? { gate: createRelaycastClient({ internalOrigin: config.relaygatePublicUrl, fetchImpl: deps.fetchImpl }) } : {}),
    publicOrigin: new URL(config.publicBaseUrl).origin, dashboardOrigin: new URL(config.dashboardUrl).origin, tenancyMode: deps.tenancyMode,
    ...(deps.now ? { now: deps.now } : {}),
    // SELFHOST_GROK_ROUTINES_CLOUD_COPY (docs/grok-bot.md); off unless set.
    cloudCopy: config.mcpOAuth?.grokCloudCopy === true,
    museEnabled: config.mcpOAuth?.eventsEnabled === true,
    // SELFHOST_GROK_DYNAMIC_PROMPT (docs/agent-rules.md): the bundle's bootstrap version, read once here.
    ...(config.mcpOAuth?.grokDynamicPrompt ? { dynamicPrompt: { bootstrapVersion: loadAgentRules().bootstrapVersion } } : {}),
  };
}

export class GrokRoutines {
  constructor(readonly options: { database: Database; keyring: EncryptionKeyring; client: RelaycastClient;
    museEnabled?: boolean;
    /** Gate-only installs: participants enrolled through relaygate (relaygate_agent_id set) are read through it. */
    gate?: RelaycastClient;
    /**
     * SELFHOST_CURSOR_CLOUD_RUN_IDENTITY=required: a cursor-cloud grant acts only as verified runs and never pins
     * its approved agent, so it has no identity a routine could wake; its routine setup is refused.
     */
    cursorRunIdentityRequired?: boolean;
    publicOrigin: string; dashboardOrigin?: string; tenancyMode: TenancyMode; fetchImpl?: typeof fetch; now?: () => Date; requestTimeoutMs?: number;
    /** SELFHOST_GROK_ROUTINES_CLOUD_COPY: Cloud's copied prompt, polling, event log and wakes (spec Phase 1). Default off. */
    cloudCopy?: boolean;
    /**
     * SELFHOST_GROK_DYNAMIC_PROMPT (requires the Cloud copy): the pasted routine
     * prompt is the bootstrap that calls get_agent_rules on every run (spec Phase 2).
     */
    dynamicPrompt?: { bootstrapVersion: number } }) {}

  get cloudCopy(): boolean { return this.options.cloudCopy === true; }

  private now() { return this.options.now?.() ?? new Date(); }
  private lastRetentionSweep?: number;

  async grant(tx: SqlExecutor, id: string, owner: Owner): Promise<Grant> {
    await lockUser(tx, owner.userId);
    await lockOrganization(tx, owner.organizationId);
    const row = (await tx.query<Grant & { client_name: string | null; redirect_uris: string[]; used: string[] }>(`SELECT g.id,g.agent_name,g.agent_remote_id,c.client_name,c.redirect_uris,
        ${usedRedirectUrisSql("g.id", "g.client_id")} AS used
      FROM mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.client_id=g.client_id
      JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
      JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.role <> 'guest'
      WHERE g.id=$1 AND g.user_id=$2 AND g.organization_id=$3 AND g.workspace_id=$4
        AND g.revoked_at IS NULL AND ('relay:mcp'=ANY(g.scopes) OR 'relay:events'=ANY(g.scopes))
        AND g.resource=ANY($5::text[])
        AND EXISTS (SELECT 1 FROM mcp_oauth_sessions s WHERE s.grant_id=g.id AND s.token_family_id=g.token_family_id
          AND s.revoked_at IS NULL AND s.refresh_token_expires_at>$7 AND ('relay:mcp'=ANY(s.scopes) OR 'relay:events'=ANY(s.scopes)))
        AND ($6::text='multi' OR NOT EXISTS (SELECT 1 FROM organizations other WHERE other.id<>g.organization_id))
      FOR UPDATE OF g`, [id, owner.userId, owner.organizationId, owner.workspaceId,
      [this.options.publicOrigin + "/mcp", this.options.publicOrigin + "/cloud/api/v1/mcp/shared-sessions",
        this.options.publicOrigin + "/cloud/api/v1/mcp/relay-events"],
      this.options.tenancyMode, this.now()])).rows[0];
    const kind = row ? admissionConnectorKind({ clientName: row.client_name, redirectUris: row.redirect_uris }, row.used ?? []) : "mcp";
    if (!row || (!isGrokRoutineKind(kind) && kind !== "muse") || (kind === "muse" && this.options.museEnabled === false)) {
      throw new GrokRoutineError("This Grok Bot connection is no longer available. Reconnect it in this workspace.");
    }
    return { ...row, kind: kind as RoutineKind };
  }

  get setupOrigin(): string {
    return this.options.dashboardOrigin ?? this.options.publicOrigin;
  }

  setupUrl(grantId: string, from?: string, mode?: "webhook"): string {
    return `${this.setupOrigin}${GROK_SETUP_PATH}?${new URLSearchParams({ grant: grantId, ...(mode ? { mode } : {}), ...(from ? { from } : {}) })}`;
  }

  /**
   * What the person pastes into Grok: with dynamic rules, the bootstrap for any routine that runs the copy (a row
   * saved under it, or a new one); otherwise the full procedure.
   */
  pastePrompt(agent: string, routine?: Pick<Routine, "delivery_mode" | "polling_since" | "from_filter" | "cloud_copy">): string {
    const copy = routine ? routine.cloud_copy && this.cloudCopy : this.cloudCopy;
    return copy && this.options.dynamicPrompt
      ? grokBootstrapPrompt(agent, this.options.dynamicPrompt.bootstrapVersion) : this.prompt(agent, routine);
  }

  /** The grant's message-handling procedure for get_agent_rules' grok-inbox section; records which rules it read. */
  async procedure(grantId: string, owner: Owner, rulesVersion: string | null): Promise<string> {
    return this.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      const routine = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [grantId])).rows[0];
      if (routine && rulesVersion) {
        await tx.query("UPDATE grok_bot_routines SET rules_version_last_fetched=$2 WHERE grant_id=$1", [grantId, rulesVersion]);
      }
      // The copy's procedure, also for a routine not yet saved (the bootstrap is only pasted with the copy on).
      return this.prompt(grant.agent_name, routine && routine.cloud_copy ? routine : undefined);
    });
  }

  /** The non-secret routine procedure for this grant: Cloud's copy for a row saved under it (or a new one with the flag on), else the inbox prompt. */
  prompt(agent: string, routine?: Pick<Routine, "delivery_mode" | "polling_since" | "from_filter" | "cloud_copy">): string {
    const copy = routine ? routine.cloud_copy && this.cloudCopy : this.cloudCopy;
    if (!copy) return grokInboxPrompt(agent);
    // Every self-hosted Grok grant holds relay:mcp, so send_relay_message is available.
    return routine?.delivery_mode === "polling" && routine.polling_since
      ? grokRoutinePrompt(agent, { canReply: true, mode: "polling", since: new Date(routine.polling_since).toISOString(),
        ...(routine.from_filter ? { from: routine.from_filter } : {}) })
      : grokRoutinePrompt(agent, { canReply: true });
  }

  /** Routine setup for a cursor-cloud grant needs its approved agent, which required run identity never uses. */
  private assertSetupAllowed(grant: Grant): void {
    if (grant.kind === "muse") throw new GrokRoutineError("Use connect_muse_polling for this Muse connection.");
    if (grant.kind === "cursor-cloud" && this.options.cursorRunIdentityRequired) {
      throw new GrokRoutineError("Grok Bot routines on a Cursor connection need SELFHOST_CURSOR_CLOUD_RUN_IDENTITY=optional on this server: with required run identity the connection has no shared agent to wake.");
    }
  }

  /**
   * `setup`: the caller is starting a new routine (connect_grok_bot_routine), refused under required run identity.
   * Reading the status, the setup page and disconnecting stay available, so an owner can still remove a routine
   * saved before the setting changed.
   */
  async status(grantId: string, owner: Owner, options: { setup?: boolean } = {}) {
    return this.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      if (options.setup) this.assertSetupAllowed(grant);
      const routine = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [grantId])).rows[0];
      const base = { agent: grant.agent_name, configured: Boolean(routine && (routine.credentials_ciphertext || routine.delivery_mode === "polling")),
        webhook_accepted: Boolean(routine?.last_delivered_at),
        last_delivered_at: routine?.last_delivered_at ?? null, last_error: routine?.last_error ?? null,
        setup_url: this.setupUrl(grantId), routine_prompt: this.pastePrompt(grant.agent_name, routine) };
      return this.cloudCopy ? { ...base, mode: routine?.delivery_mode ?? null, reply_mode: routine?.reply_mode ?? "notes-only",
        from: routine?.from_filter ?? null, cloud_copy: routine?.cloud_copy ?? null,
        ...(this.options.dynamicPrompt ? { rules_version_last_fetched: (routine as { rules_version_last_fetched?: string | null } | undefined)?.rules_version_last_fetched ?? null } : {}) } : base;
    });
  }

  /** Deleting the routine row also deletes its events (grok_bot_events references it ON DELETE CASCADE). */
  async disconnect(grantId: string, owner: Owner, input: { mode?: "webhook" | "polling"; webhookUrl?: string } = {}) {
    return this.options.database.transaction(async tx => {
      await this.grant(tx, grantId, owner);
      // Cloud's disconnect_grok_bot_routine: mode or webhook_url narrows it; neither stops both.
      if (input.webhookUrl !== undefined) {
        // Match the saved URL itself, so a routine saved before URL hashes were stored is found too.
        const url = parseGrokRoutineUrl(input.webhookUrl);
        const row = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1 AND delivery_mode='webhook' FOR UPDATE", [grantId])).rows[0];
        let saved: string | null = null;
        try { saved = row?.credentials_ciphertext ? parseGrokRoutineUrl(JSON.parse(decryptSecret(row.credentials_ciphertext, this.options.keyring)).url) : null; }
        catch { saved = null; }
        if (saved !== url) return { removed: 0 };
        await tx.query("DELETE FROM grok_bot_routines WHERE grant_id=$1", [grantId]);
        return { removed: 1 };
      }
      const result = await tx.query(`DELETE FROM grok_bot_routines WHERE grant_id=$1 AND ($2::text IS NULL OR delivery_mode=$2)
        RETURNING grant_id`, [grantId, input.mode ?? null]);
      return { removed: result.rows.length };
    });
  }

  /** Cloud's polling mode: an ingest-only row with no credential. Replaces a webhook routine for this grant. */
  async connectPolling(grantId: string, owner: Owner, from: string | undefined) {
    if (from !== undefined && !FROM.test(from)) throw new GrokRoutineError("from must be an Agent Relay agent name.");
    return this.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      this.assertSetupAllowed(grant);
      const now = this.now();
      await tx.query(`INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext,delivery_mode,from_filter,polling_since,next_attempt_at,updated_at,cloud_copy,relay_workspace_id)
        VALUES ($1,NULL,'polling',$2,$3,$3,$3,true,(SELECT nullif(btrim(w.relaycast_workspace_id), '') FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id WHERE g.id=$1)) ON CONFLICT (grant_id) DO UPDATE SET credentials_ciphertext=NULL,routine_url_hash=NULL,
        delivery_mode='polling',from_filter=$2,polling_since=$3,next_attempt_at=$3,updated_at=$3,failures=0,last_error=NULL,last_delivered_at=NULL,
        notified_delivery_ids='{}',cloud_copy=true,
        relay_rebound_at=CASE WHEN grok_bot_routines.relay_left_at IS NOT NULL OR (grok_bot_routines.relay_workspace_id IS NOT NULL AND grok_bot_routines.relay_workspace_id IS DISTINCT FROM EXCLUDED.relay_workspace_id) THEN $3 ELSE grok_bot_routines.relay_rebound_at END,
        relay_workspace_id=EXCLUDED.relay_workspace_id,relay_left_at=NULL`, [grantId, from ?? null, now]);
      return { agent: grant.agent_name, since: now.toISOString(),
        routine_prompt: this.pastePrompt(grant.agent_name, { delivery_mode: "polling", polling_since: now, from_filter: from ?? null, cloud_copy: true }) };
    });
  }

  async event(grantId: string, owner: Owner, eventId: string, privateDrafts = false) {
    return this.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      const routine = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [grantId])).rows[0];
      const workspace = (await tx.query<{ relaycast_workspace_id: string }>("SELECT relaycast_workspace_id FROM workspaces WHERE id=$1",
        [owner.workspaceId])).rows[0];
      if (!workspace) return null;
      const muse = grant.kind === "muse" ? (await tx.query<MusePollingRow>("SELECT * FROM muse_polling WHERE grant_id=$1", [grantId])).rows[0] : undefined;
      return getEvent(tx, this.options.keyring, grant, muse?.reply_mode ?? routine?.reply_mode ?? "notes-only", eventId, this.retainedSince(),
        { userId: owner.userId, workspaceId: owner.workspaceId, relaycastWorkspaceId: workspace.relaycast_workspace_id },
        grant.kind === "muse" ? museSettings(muse) : undefined, privateDrafts);
    });
  }

  async recent(grantId: string, owner: Owner, input: { since?: string; limit: number; scheduled?: boolean }) {
    return this.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      const routine = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1", [grantId])).rows[0] ?? null;
      const muse = grant.kind === "muse" ? (await tx.query<MusePollingRow>("SELECT * FROM muse_polling WHERE grant_id=$1", [grantId])).rows[0] : undefined;
      if (grant.kind === "muse" && input.scheduled) {
        if (!muse?.enabled || muse.delivery_paused) return { events: [], cursor: input.since ?? null,
          polling_active: muse?.enabled ?? false, delivery_paused: muse?.delivery_paused ?? false };
      }
      const result = await recentEvents(tx, this.options.keyring, grant, routine, input, this.retainedSince(), grant.kind === "muse");
      if (grant.kind === "muse" && input.scheduled && result.polling_active) {
        await tx.query("UPDATE muse_polling SET last_polled_at=$2 WHERE grant_id=$1", [grantId, this.now()]);
      }
      return result;
    });
  }

  private retainedSince(): Date { return new Date(this.now().getTime() - GROK_EVENT_RETENTION_MS); }

  /** Called only behind the OAuth module's browser account and live workspace admission. */
  async handle(request: Request, owner: Owner): Promise<Response> {
    const url = new URL(request.url);
    const grantId = url.searchParams.get("grant") ?? "";
    if (!/^[0-9a-f-]{36}$/i.test(grantId)) return json({ error: "not_found" }, 404);
    const origin = request.headers.get("origin");
    if (request.method !== "GET" && origin !== this.setupOrigin && origin !== this.options.publicOrigin) return json({ error: "forbidden" }, 403);
    try {
      await this.options.database.transaction(async tx => {
        const grant = await this.grant(tx, grantId, owner);
        if (grant.kind === "muse") throw new GrokRoutineError("Use the Muse polling tools for this connection.");
      });
      if (request.method === "POST") {
        let body: Record<string, unknown>;
        try { body = await request.json(); } catch { return json({ error: "invalid_request" }, 400); }
        if (!body || typeof body !== "object" || Array.isArray(body)) return json({ error: "invalid_request" }, 400);
        // A polling routine has no webhook credential. Saving its policy must
        // not reconnect it, reset its cursor, or change its delivery mode.
        const hasCredentials = [body.routine_details, body.webhook_url, body.authorization]
          .some(value => value !== undefined && (typeof value !== "string" || value.trim() !== ""));
        if (this.cloudCopy && !hasCredentials && url.searchParams.get("mode") !== "webhook") {
          const allowed = new Set(["reply_mode", "from", "routine_details", "webhook_url", "authorization"]);
          if (Object.keys(body).some(key => !allowed.has(key)) || (body.reply_mode === undefined && body.from === undefined)) {
            throw new GrokRoutineError("Send a reply mode or sender filter to save polling settings.");
          }
          if (body.reply_mode !== undefined && !REPLY_MODES.includes(body.reply_mode as ReplyMode)) {
            throw new GrokRoutineError("Choose how to reply: notes-only, acknowledge or answer.");
          }
          if (body.from !== undefined && (typeof body.from !== "string" || (body.from.trim() && !FROM.test(body.from.trim())))) {
            throw new GrokRoutineError("from must be an Agent Relay agent name.");
          }
          await this.options.database.transaction(async tx => {
            const grant = await this.grant(tx, grantId, owner);
            this.assertSetupAllowed(grant);
            const saved = await tx.query(`UPDATE grok_bot_routines SET reply_mode=COALESCE($2,reply_mode),
              from_filter=CASE WHEN $3::boolean THEN $4 ELSE from_filter END,updated_at=$5
              WHERE grant_id=$1 AND delivery_mode='polling' RETURNING grant_id`,
            [grantId, body.reply_mode ?? null, body.from !== undefined,
              typeof body.from === "string" ? body.from.trim() || null : null, this.now()]);
            if (!saved.rows.length) throw new GrokRoutineError("This polling routine is no longer configured. Refresh the page and try again.");
          });
          return json({ configured: true, mode: "polling", message: "Polling settings saved." });
        }
        // Cloud copy: one paste box (parseGrokRoutineDetails) as well as the two fields, a reply mode, and a sender filter.
        const pasted = this.cloudCopy && typeof body.routine_details === "string" && body.routine_details.trim() ? body.routine_details : null;
        const credentials = pasted
          ? (({ webhookUrl, apiKey }) => ({ url: webhookUrl, key: apiKey }))(parseGrokRoutineDetails(pasted))
          : parseGrokRoutineCredentials(body.webhook_url, body.authorization);
        const replyMode: ReplyMode = !this.cloudCopy || body.reply_mode === undefined || body.reply_mode === "" ? "notes-only"
          : REPLY_MODES.includes(body.reply_mode as ReplyMode) ? body.reply_mode as ReplyMode
          : (() => { throw new GrokRoutineError("Choose how to reply: notes-only, acknowledge or answer."); })();
        const rawFrom = this.cloudCopy ? (typeof body.from === "string" && body.from.trim() ? body.from.trim() : url.searchParams.get("from")) : null;
        if (rawFrom && !FROM.test(rawFrom)) throw new GrokRoutineError("from must be an Agent Relay agent name.");
        // The URL hash is kept for every save, so the one-routine-one-connection rule also covers rows saved without the copy.
        const urlHash = hashSecret(credentials.url);
        try {
          await this.options.database.transaction(async tx => {
            const grant = await this.grant(tx, grantId, owner);
            this.assertSetupAllowed(grant);
            if (!grant.agent_remote_id) throw new GrokRoutineError("Call join_relay from this bot before saving its routine.");
            if ((await tx.query("SELECT 1 FROM grok_bot_routines WHERE routine_url_hash=$1 AND grant_id<>$2", [urlHash, grantId])).rows.length) {
              throw new GrokRoutineError(DUPLICATE_ROUTINE);
            }
            await tx.query(`INSERT INTO grok_bot_routines(grant_id,credentials_ciphertext,next_attempt_at,updated_at,delivery_mode,reply_mode,from_filter,routine_url_hash,cloud_copy,relay_workspace_id)
              VALUES ($1,$2,$3,$3,'webhook',$4,$5,$6,$7,(SELECT nullif(btrim(w.relaycast_workspace_id), '') FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id WHERE g.id=$1)) ON CONFLICT (grant_id) DO UPDATE SET credentials_ciphertext=$2,
              next_attempt_at=$3,updated_at=$3,failures=0,last_error=NULL,last_delivered_at=NULL,notified_delivery_ids='{}',
              delivery_mode='webhook',reply_mode=$4,from_filter=$5,routine_url_hash=$6,polling_since=NULL,cloud_copy=$7,
              relay_rebound_at=CASE WHEN grok_bot_routines.relay_left_at IS NOT NULL OR (grok_bot_routines.relay_workspace_id IS NOT NULL AND grok_bot_routines.relay_workspace_id IS DISTINCT FROM EXCLUDED.relay_workspace_id) THEN $3 ELSE grok_bot_routines.relay_rebound_at END,
              relay_workspace_id=EXCLUDED.relay_workspace_id,relay_left_at=NULL`,
            [grantId, encryptSecret(JSON.stringify(credentials), this.options.keyring.active), this.now(), replyMode, rawFrom ?? null, urlHash, this.cloudCopy]);
          });
        } catch (error) {
          // Two saves of one routine at once: the unique index refuses the second.
          if (isDuplicateRoutine(error)) throw new GrokRoutineError(DUPLICATE_ROUTINE);
          throw error;
        }
        return json({ configured: true, message: "Saved. Send this bot a Relay message to verify delivery in Grok." });
      }
      if (request.method === "DELETE") return json(await this.disconnect(grantId, owner));
      if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);
      const state = await this.status(grantId, owner) as Awaited<ReturnType<GrokRoutines["status"]>> & {
        reply_mode?: ReplyMode; cloud_copy?: boolean | null; mode?: string | null; from?: string | null;
      };
      const polling = state.mode === "polling" && url.searchParams.get("mode") !== "webhook";
      const nonce = randomBytes(18).toString("base64url");
      const legacyNote = this.cloudCopy && state.cloud_copy === false
        ? `<p><strong>This routine still uses the earlier instructions.</strong> Replace the routine's instructions with the ones below and save the routine again here; until then it keeps its current behaviour.</p>` : "";
      const html = page("Grok Bot wake-ups", `<h1>Wake up ${escape(state.agent)}</h1>${legacyNote}
${polling ? `<p>This bot checks Agent Relay on a schedule. Saving these settings keeps polling connected. Use these instructions in its scheduled routine:</p>`
  : `<p>Create a Grok Bot routine named <strong>Agent Relay inbox</strong> with <strong>When a webhook fires</strong>. Use these instructions:</p>`}
<blockquote>${escape(polling || !this.cloudCopy ? state.routine_prompt : this.pastePrompt(state.agent))}</blockquote>
${polling ? "" : `<p>Copy the routine's <strong>POST to</strong> URL and <strong>Authorization</strong> header into this page. Keep the key out of chat.</p>`}
<form id="routine">${polling ? "" : `${this.cloudCopy ? `<p><label>Paste the routine's webhook details (URL and Authorization header) <textarea name="routine_details" rows="3" autocomplete="off" spellcheck="false"></textarea></label></p>
<p>Or enter them separately:</p>` : ""}<p><label>Webhook URL <input name="webhook_url" type="text" inputmode="url"${this.cloudCopy ? "" : " required"} autocomplete="off"></label></p>
<p><label>Authorization header <input name="authorization" type="password"${this.cloudCopy ? "" : " required"} autocomplete="off"></label></p>`}${this.cloudCopy ? `
<p><label>How to reply <select name="reply_mode"><option value="notes-only"${state.reply_mode === "notes-only" ? " selected" : ""}>Notes only: never reply, just tell me</option><option value="acknowledge"${state.reply_mode === "acknowledge" ? " selected" : ""}>Acknowledge my own agents</option><option value="answer"${state.reply_mode === "answer" ? " selected" : ""}>Answer my own agents</option></select></label></p>
${polling ? `<p><label>Only from agent (optional) <input name="from" type="text" value="${escape(state.from ?? "")}" maxlength="512" autocomplete="off"></label></p><p>Leave empty to check messages from any agent. If you change this filter, update the scheduled routine with the instructions shown after saving.</p>` : ""}
<p>Automatic replies go only to agents you own. Register this routine in one place: a routine saved here and in another Agent Relay deployment wakes twice.</p>` : ""}
<div class="actions"><button class="btn" type="submit">${polling ? "Save settings" : "Save wake-ups"}</button><button class="btn secondary" id="disconnect" type="button">Disconnect</button></div></form>
${polling ? `<p><a href="${escape(this.setupUrl(grantId, state.from ?? undefined, "webhook"))}">Set up webhook delivery instead</a></p>` : ""}
<p id="status" role="status">${polling ? "Polling is connected." : state.configured ? state.last_error ? "Delivery failed. Check the routine URL and header, then save again." : state.webhook_accepted ? "Grok accepted a wake-up. Confirm the message appeared in the bot's chat." : "Saved. Send this bot a Relay message to verify delivery in Grok." : "No routine saved yet."}</p>`,
`const form=document.getElementById('routine'),status=document.getElementById('status');
async function change(method){const buttons=document.querySelectorAll('button');buttons.forEach(b=>b.disabled=true);try{const response=await fetch(location.pathname+location.search,{method,headers:{'content-type':'application/json'},...(method==='POST'?{body:JSON.stringify(Object.fromEntries(new FormData(form)))}:{})});const data=await response.json();status.textContent=response.ok?(data.message||'Wake-ups disconnected.'):(data.error_description||'Could not save wake-ups.');if(response.ok)location.reload();}catch{status.textContent='Could not save wake-ups. Try again.';}buttons.forEach(b=>b.disabled=false);}
form.addEventListener('submit',e=>{e.preventDefault();change('POST');});document.getElementById('disconnect').addEventListener('click',()=>change('DELETE'));`, "", nonce);
      return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
        "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` } });
    } catch (error) {
      if (error instanceof GrokRoutineError) return json({ error: "invalid_request", error_description: error.message }, 400);
      throw error;
    }
  }

  /**
   * Bounded round-robin scan. Inbox-batch routines dedupe accepted wakes by persisted pending IDs without acknowledging
   * the agent's inbox; Cloud-copy routines ingest into their event log and acknowledge after commit. A Cloud-copy row
   * is not scanned while the copy is off, so it can neither wake nor starve the scan.
   */
  async tick(signal?: AbortSignal): Promise<void> {
    // Retention holds whatever the flag says and whether or not a routine still exists to scan. The worker now scans
    // every second, so keep retention cleanup hourly instead of putting two DELETEs on every pass.
    const now = this.now();
    if (this.lastRetentionSweep === undefined || now.getTime() - this.lastRetentionSweep >= GROK_ROUTINE_RETENTION_SWEEP_MS) {
      await this.options.database.query("DELETE FROM grok_bot_events WHERE created_at<$1", [this.retainedSince()]);
      await this.options.database.query("DELETE FROM grok_bot_answered_messages WHERE answered_at<$1", [this.retainedSince()]);
      await this.options.database.query("DELETE FROM muse_hint_limits WHERE window_start<$1", [new Date(now.getTime() - 60_000)]);
      this.lastRetentionSweep = now.getTime();
    }
    const candidates = await this.options.database.query<{ grant_id: string; user_id: string; organization_id: string; workspace_id: string }>(
      `SELECT r.grant_id,g.user_id,g.organization_id,g.workspace_id FROM grok_bot_routines r
       JOIN mcp_oauth_grants g ON g.id=r.grant_id WHERE r.next_attempt_at<=$1
         AND ($2::boolean OR NOT r.cloud_copy OR EXISTS (SELECT 1 FROM muse_polling m WHERE m.grant_id=r.grant_id))
         AND NOT EXISTS (SELECT 1 FROM muse_polling m WHERE m.grant_id=r.grant_id AND (NOT m.enabled OR NOT $4::boolean))
       ORDER BY r.next_attempt_at,r.grant_id LIMIT $3`, [this.now(), this.cloudCopy, GROK_ROUTINE_SCAN_LIMIT, this.options.museEnabled !== false]);
    const acknowledgements: Acknowledgement[] = [];
    await runGrokRoutineTasks(candidates.rows, GROK_ROUTINE_SCAN_CONCURRENCY, async candidate => {
      if (signal?.aborted) return;
      const owner: Owner = { userId: candidate.user_id, organizationId: candidate.organization_id, workspaceId: candidate.workspace_id };
      const recovery = await this.options.database.transaction(async (tx): Promise<Recovery | null> => {
        let grant: Grant;
        try { grant = await this.grant(tx, candidate.grant_id, owner); } catch (error) {
          if (!(error instanceof GrokRoutineError)) throw error;
          // Its events go with it (ON DELETE CASCADE).
          await tx.query("DELETE FROM grok_bot_routines WHERE grant_id=$1", [candidate.grant_id]);
          return null;
        }
        const routine = (await tx.query<Routine>(`SELECT * FROM grok_bot_routines WHERE grant_id=$1 AND next_attempt_at<=$2
          AND ($3::boolean OR NOT cloud_copy OR EXISTS (SELECT 1 FROM muse_polling m WHERE m.grant_id=grok_bot_routines.grant_id))
          AND NOT EXISTS (SELECT 1 FROM muse_polling m WHERE m.grant_id=grok_bot_routines.grant_id AND NOT m.enabled) FOR UPDATE`, [grant.id, this.now(), this.cloudCopy])).rows[0];
        if (!routine) return null;
        // A live binding and the setup-time snapshot are independent of a participant that can be rebound in place.
        const connection = (await tx.query<{ realm: string | null; wake_after: Date | string | null }>("SELECT nullif(btrim(relaycast_workspace_id), '') AS realm, mcp_relay_wake_after AS wake_after FROM workspaces WHERE id=$1", [owner.workspaceId])).rows[0];
        const connectionCutoff=connection?.wake_after;
        const bound=connection?.realm;
        routine.connection_wake_after=connectionCutoff;
        if (bound && routine.relay_left_at && bound === routine.relay_workspace_id?.trim()) {
          routine.relay_rebound_at=this.now();
          routine.relay_left_at=null;
          await tx.query("UPDATE grok_bot_routines SET relay_rebound_at=$2,relay_left_at=NULL WHERE grant_id=$1",[grant.id,this.now()]);
        }
        const knownMoved = Boolean(bound && routine.relay_workspace_id && bound !== routine.relay_workspace_id.trim());
        if (knownMoved) await tx.query(`UPDATE grok_bot_events SET notified_at=$2,withheld_after_move_at=coalesce(withheld_after_move_at,$2)
          WHERE grant_id=$1 AND notified_at IS NULL`, [grant.id,this.now()]);
        if (!bound || !routine.relay_workspace_id || knownMoved) {
          await tx.query("UPDATE grok_bot_routines SET next_attempt_at=$2,last_error=$3,relay_left_at=CASE WHEN $4 THEN coalesce(relay_left_at,$5) ELSE relay_left_at END WHERE grant_id=$1",
            [grant.id,new Date(+this.now()+WORKSPACE_RECHECK_MS),knownMoved ? WORKSPACE_MOVED : "relay_workspace_unknown",knownMoved,this.now()]);
          return null;
        }
        if (connectionCutoff && (!routine.relay_rebound_at || new Date(connectionCutoff)>new Date(routine.relay_rebound_at)))
          routine.relay_rebound_at=connectionCutoff;
        // A failing statement must not abort the scan's transaction: roll back to here, record the failure, go on.
        await tx.query("SAVEPOINT grok_routine_scan");
        try {
          // One budget bounds all remote reads, response bodies and the wake
          // while the revocation fence is held. stop() aborts the same requests.
          const deadline = AbortSignal.timeout(this.options.requestTimeoutMs ?? 5_000);
          const requestSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
          const participant = (await tx.query<{ id: string; token_ciphertext: string; relaycast_workspace_id: string;
            relaygate_agent_id: string | null; agent_name: string; admitted_clients: string[]; stale: boolean }>(
            `SELECT p.id,p.token_ciphertext,p.relaycast_workspace_id,p.relaygate_agent_id,p.agent_name,p.admitted_clients,
              p.updated_at < $5 AS stale
            FROM hosted_relay_participants p JOIN workspaces w ON w.id=p.workspace_id AND w.organization_id=$4
            WHERE p.workspace_id=$1 AND p.user_id=$2 AND p.agent_remote_id=$3
              AND p.relaycast_workspace_id=w.relaycast_workspace_id`,
          [candidate.workspace_id, candidate.user_id, grant.agent_remote_id, candidate.organization_id,
            new Date(this.now().getTime() - GATE_TOKEN_REFRESH_AFTER_MS)])).rows[0];
          if (!participant) throw new Error("identity_unavailable");
          // A participant enrolled through relaygate holds an rg_ token: it reads through relaygate only.
          const gated = participant.relaygate_agent_id !== null;
          if (gated && !this.options.gate) throw new Error("identity_unavailable");
          const via = gated ? this.options.gate! : this.options.client;
          let token = decryptSecret(participant.token_ciphertext, this.options.keyring);
          // relaygate enrolled this participant for other hosted clients only, or rejects its token (it lapsed
          // while the routine was idle): enrol it again as Grok Bot once this transaction ends (recover).
          const recover = async (rejected: boolean): Promise<Recovery> => {
            await tx.query("UPDATE grok_bot_routines SET next_attempt_at=$2,updated_at=$3 WHERE grant_id=$1",
              [grant.id, new Date(this.now().getTime() + GATE_RECOVERY_LEASE_MS), this.now()]);
            return { participantId: participant.id, tokenCiphertext: participant.token_ciphertext, relaygateAgentId: participant.relaygate_agent_id!,
              agentName: participant.agent_name,
              admittedClients: rejected ? [grant.kind] : [...new Set([...(participant.admitted_clients ?? []), grant.kind])], kind: grant.kind };
          };
          if (gated && !(participant.admitted_clients ?? []).includes(grant.kind)) return await recover(false);
          let remote: Awaited<ReturnType<RelaycastClient["authenticatedAgent"]>>;
          try {
            if (gated && participant.stale) {
              // rg_ tokens last 24 hours; a routine may poll an idle participant for longer, so renew it at half-life.
              token = await via.refreshGateToken(token, requestSignal);
              await tx.query("UPDATE hosted_relay_participants SET token_ciphertext=$2, updated_at=now() WHERE id=$1",
                [participant.id, encryptSecret(token, this.options.keyring.active)]);
              // relaygate revoked the old token when it issued this one, so a later failure in this scan must not roll
              // the stored token back: move the rollback target to after the write.
              await tx.query("RELEASE SAVEPOINT grok_routine_scan");
              await tx.query("SAVEPOINT grok_routine_scan");
            }
            remote = await via.authenticatedAgent(token, requestSignal);
          } catch (error) {
            if (gated && error instanceof RelaycastCallError && error.status === 401) return await recover(true);
            throw error;
          }
          if (remote.id !== grant.agent_remote_id || remote.workspaceId !== participant.relaycast_workspace_id || remote.status === "released" ||
              isBindingOwnedIdentity(remote.metadata) ||
              remote.metadata.source !== HOSTED_SOURCE || remote.metadata.owner_hash !== ownerHash(candidate.user_id) ||
              remote.metadata.cloud_workspace_id !== candidate.workspace_id) throw new Error("identity_unavailable");
          if (routine.cloud_copy) {
            // The same client and (possibly renewed) token as every read above: a gated participant never talks
            // to Relaycast directly.
            const ingested = await this.copyScan(tx, { grant, routine, remote, via, token, owner,
              relaycastWorkspaceId: participant.relaycast_workspace_id, signal: requestSignal });
            if (ingested.length) acknowledgements.push({ via, token, ids: ingested });
            return null;
          }
          if (!routine.credentials_ciphertext) throw new Error("routine_unavailable");
          const credentialsCiphertext = routine.credentials_ciphertext;
          const inbox = (await via.readHostedInbox(token, requestSignal)).slice(0, 100).filter(message => message.sender_id !== remote.id
            && (!routine.relay_rebound_at || (message.created_at && new Date(message.created_at) >= new Date(routine.relay_rebound_at))));
          const current = (await tx.query<{realm:string|null;wake_after:Date|string|null}>(
            "SELECT nullif(btrim(relaycast_workspace_id), '') AS realm,mcp_relay_wake_after AS wake_after FROM workspaces WHERE id=$1",[owner.workspaceId])).rows[0];
          const live=current?.realm;
          if (!live || live !== participant.relaycast_workspace_id || live !== routine.relay_workspace_id) {
            await tx.query("UPDATE grok_bot_routines SET next_attempt_at=$2,last_error=$3,relay_left_at=CASE WHEN $4 THEN coalesce(relay_left_at,$5) ELSE relay_left_at END WHERE grant_id=$1",
              [grant.id,new Date(+this.now()+WORKSPACE_RECHECK_MS),live ? WORKSPACE_MOVED : "relay_workspace_unknown",Boolean(live),this.now()]);
            return null;
          }
          const eligible=inbox.filter(message=>!current?.wake_after || (message.created_at && new Date(message.created_at)>=new Date(current.wake_after)));
          const ids = eligible.map(message => message.delivery_id).sort();
          const fresh = ids.filter(id => !routine.notified_delivery_ids.includes(id));
          if (fresh.length) {
            const saved = JSON.parse(decryptSecret(credentialsCiphertext, this.options.keyring));
            const credentials = parseGrokRoutineCredentials(saved.url, saved.key);
            const eventId = hashSecret(JSON.stringify([grant.id, fresh]));
            const response = await (this.options.fetchImpl ?? fetch)(credentials.url, { method: "POST", redirect: "error",
              signal: requestSignal,
              headers: { "content-type": "application/json", Authorization: `Bearer ${credentials.key}`, "webhook-id": eventId },
              body: JSON.stringify({ eventId, name: "relay.inbox", agent: remote.name, pending_count: ids.length }) });
            await response.body?.cancel();
            if (!response.ok) throw new Error("webhook_unavailable");
          }
          await tx.query(`UPDATE grok_bot_routines SET notified_delivery_ids=$2,failures=0,last_error=NULL,
            next_attempt_at=$3,updated_at=$4,last_delivered_at=CASE WHEN $5 THEN $4 ELSE last_delivered_at END WHERE grant_id=$1`,
          [grant.id, ids, new Date(this.now().getTime() + 5_000), this.now(), fresh.length > 0]);
        } catch {
          await tx.query("ROLLBACK TO SAVEPOINT grok_routine_scan");
          await this.failed(tx, grant.id, routine.failures);
        }
        return null;
      });
      if (recovery) await this.recover(owner, candidate.grant_id, recovery);
    });
    // Cloud copy: acknowledge only deliveries whose events have committed. A failed acknowledgement is retried on the
    // next scan; the event id is stable per delivery, so the re-read inserts nothing new. Each routine's acknowledgements
    // share one budget, and stop() aborts them, so one hung connection cannot hold the scan.
    await runGrokRoutineTasks(acknowledgements, GROK_ROUTINE_SCAN_CONCURRENCY, async ({ via, token, ids }) => {
      const deadline = AbortSignal.timeout(this.options.requestTimeoutMs ?? 5_000);
      const ackSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
      for (const id of ids) {
        if (signal?.aborted) return;
        try { await via.acknowledgeDelivery(token, id, ackSignal); } catch { break; }
      }
    });
  }

  /**
   * Cloud copy, inside the grant fence: ingest this inbox page into the event log, then wake a webhook routine once
   * per new event (Cloud's relay.message / relay.channel_message body and grokRoutineHeaders). Returns every delivery
   * id on the page to acknowledge after commit, the bot's own sends included, so they cannot fill the page. Throws to
   * record a retry with backoff.
   */
  private async copyScan(tx: SqlExecutor, input: { grant: Grant; routine: Routine; via: RelaycastClient; token: string;
    remote: { id: string; name: string; channels: Array<{ id: string; name: string }> }; owner: Owner; relaycastWorkspaceId: string;
    signal: AbortSignal }): Promise<string[]> {
    const { grant, routine, remote } = input;
    const now = this.now();
    const page: HostedDelivery[] = (await input.via.readHostedInbox(input.token, input.signal)).slice(0, 100);
    const inbox = page.filter(message => message.sender_id !== remote.id);
    if (inbox.length) {
      // Sender kind comes from rows this service owns, never from agent metadata a sender could set. Trust is not
      // stored: get_event decides it from current rows.
      const senders = await ownedSenders(tx, { ...input.owner, relaycastWorkspaceId: input.relaycastWorkspaceId },
        inbox.flatMap(message => message.sender_id ? [message.sender_id] : []));
      const channels = new Map(remote.channels.map(row => [row.id, row.name]));
      for (const message of inbox) {
        const event = eventFromDelivery({ grantId: grant.id, agent: remote.name, message, now,
          channel: message.channel_id ? channels.get(message.channel_id) ?? null : null,
          senderKind: message.sender_id && senders.people.has(message.sender_id) ? "person" : "agent" });
        const inserted = await insertEvent(tx, this.options.keyring, grant.id, event, wakesRoutine(event)
          && (!routine.connection_wake_after || (Boolean(message.created_at) && !Number.isNaN(new Date(message.created_at!).getTime())))
          && (!routine.relay_rebound_at || event.occurredAt >= new Date(routine.relay_rebound_at)), now, input.relaycastWorkspaceId);
        if (inserted && grant.kind === "muse" && wakesRoutine(event)
          && (!routine.from_filter || senderFilterKey(message.sender ?? "") === senderFilterKey(routine.from_filter))
          && (!routine.connection_wake_after || (Boolean(message.created_at) && !Number.isNaN(new Date(message.created_at!).getTime())))
          && (!routine.relay_rebound_at || event.occurredAt >= new Date(routine.relay_rebound_at))) {
          // Hint failure must not lose a committed event or block scheduled recovery.
          await tx.query("SAVEPOINT muse_hint");
          try { await tx.query("UPDATE muse_polling SET sequence=sequence+1 WHERE grant_id=$1 AND enabled AND hint_enabled AND NOT delivery_paused", [grant.id]); }
          catch { await tx.query("ROLLBACK TO SAVEPOINT muse_hint"); }
          finally { await tx.query("RELEASE SAVEPOINT muse_hint"); }
        }
      }
    }
    let woke = false;
    let failure = false;
    if (routine.delivery_mode === "webhook" && routine.credentials_ciphertext) {
      const saved = JSON.parse(decryptSecret(routine.credentials_ciphertext, this.options.keyring));
      const credentials = parseGrokRoutineCredentials(saved.url, saved.key);
      for (const row of await pendingWakes(tx, grant.id)) {
        const current=(await tx.query<{realm:string|null;wake_after:Date|string|null}>("SELECT nullif(btrim(relaycast_workspace_id), '') AS realm,mcp_relay_wake_after AS wake_after FROM workspaces WHERE id=$1",[input.owner.workspaceId])).rows[0];
        const live=current?.realm;
        if (!live) {
          await tx.query("UPDATE grok_bot_routines SET next_attempt_at=$2,last_error='relay_workspace_unknown' WHERE grant_id=$1",[grant.id,new Date(+this.now()+WORKSPACE_RECHECK_MS)]);
          return page.map(message=>message.delivery_id);
        }
        if (!row.relay_workspace_id) continue; // Legacy unknown content stays closed; no routing inference.
        if (live !== row.relay_workspace_id || live !== routine.relay_workspace_id || (current?.wake_after && new Date(row.occurred_at)<new Date(current.wake_after))) {
          await tx.query(`UPDATE grok_bot_events SET notified_at=$3,withheld_after_move_at=coalesce(withheld_after_move_at,$3)
            WHERE grant_id=$1 AND event_id=$2`,[grant.id,row.event_id,now]);
          continue;
        }
        // An event whose payload cannot be read (a removed key) is skipped rather than blocking later wakes.
        const body = wakeBody(row, this.options.keyring, remote.name);
        // Cloud's `from` narrows which messages wake the routine; others stay readable through get_recent_events.
        let sent = false;
        if (body && (!routine.from_filter || row.sender === routine.from_filter)) {
          await tx.query("UPDATE grok_bot_events SET wake_attempts=wake_attempts+1 WHERE grant_id=$1 AND event_id=$2",
            [grant.id, row.event_id]);
          try {
            const response = await (this.options.fetchImpl ?? fetch)(credentials.url, { method: "POST", redirect: "error", signal: input.signal,
              headers: { "content-type": "application/json", ...grokRoutineHeaders(credentials.key, grant.id, row.event_id) },
              body: JSON.stringify(body) });
            await response.body?.cancel();
            if (!response.ok) throw new Error("webhook_unavailable");
          } catch { failure = true; break; }
          woke = true;
          sent = true;
        }
        await tx.query(`UPDATE grok_bot_events SET notified_at=$3,wake_sent_at=CASE WHEN $4 THEN $3 ELSE wake_sent_at END
          WHERE grant_id=$1 AND event_id=$2`, [grant.id, row.event_id, now, sent]);
      }
    } else if (routine.delivery_mode === "polling") {
      // A schedule reads the log itself; nothing is pending a wake.
      await tx.query("UPDATE grok_bot_events SET notified_at=$2 WHERE grant_id=$1 AND notified_at IS NULL", [grant.id, now]);
    }
    if (failure) {
      await this.failed(tx, grant.id, routine.failures);
    } else {
      await tx.query(`UPDATE grok_bot_routines SET failures=0,last_error=NULL,next_attempt_at=$2,updated_at=$3,
        last_delivered_at=CASE WHEN $4 THEN $3 ELSE last_delivered_at END WHERE grant_id=$1`,
      [grant.id, new Date(now.getTime() + 5_000), now, woke]);
    }
    return page.map(message => message.delivery_id);
  }

  /** Neither provider error bodies nor URLs/keys are ever stored or logged. */
  private async failed(tx: SqlExecutor, grantId: string, failures: number): Promise<void> {
    await tx.query(`UPDATE grok_bot_routines SET failures=failures+1,last_error='delivery_unavailable',next_attempt_at=$2,updated_at=$3
      WHERE grant_id=$1`, [grantId, new Date(this.now().getTime() + Math.min(GROK_ROUTINE_MAX_BACKOFF_MS, 5_000 * 2 ** Math.min(failures + 1, 6))), this.now()]);
  }

  /**
   * Enrols a gated participant again at relaygate as its grant's kind (Grok Bot, or Cursor cloud for a Cursor-hosted Grok Bot; the kind its
   * grant is admitted as), with no transaction open: relaygate introspects
   * the hosted credential with this service. The new token is adopted, under
   * the same user, organization, grant and routine locks as a delivery, only
   * if relaygate answered with the stored relaygate agent and the grant's
   * Relaycast agent and the row is unchanged. Anything else, including a
   * relaygate refusal, records a delivery failure; nothing is released.
   */
  private async recover(owner: Owner, grantId: string, recovery: Recovery): Promise<void> {
    let enrolled: GateEnrolment | null = null;
    if (this.options.gate) {
      try {
        enrolled = await enrolHostedAtGate({ database: this.options.database, gate: this.options.gate }, {
          workspaceId: owner.workspaceId, organizationId: owner.organizationId, userId: owner.userId,
          agentName: recovery.agentName, client: recovery.kind });
      } catch {
        enrolled = null;
      }
    }
    await this.options.database.transaction(async tx => {
      let grant: Grant;
      try { grant = await this.grant(tx, grantId, owner); } catch (error) {
        if (error instanceof GrokRoutineError) return;
        throw error;
      }
      const routine = (await tx.query<Routine>("SELECT * FROM grok_bot_routines WHERE grant_id=$1 FOR UPDATE", [grant.id])).rows[0];
      if (!routine) return;
      const current = (await tx.query<{ token_ciphertext: string; relaygate_agent_id: string | null; agent_remote_id: string }>(
        `SELECT token_ciphertext,relaygate_agent_id,agent_remote_id FROM hosted_relay_participants
          WHERE id=$1 AND workspace_id=$2 AND user_id=$3 FOR UPDATE`, [recovery.participantId, owner.workspaceId, owner.userId])).rows[0];
      if (enrolled && current && current.token_ciphertext === recovery.tokenCiphertext
          && current.relaygate_agent_id === recovery.relaygateAgentId && enrolled.relaygateAgentId === recovery.relaygateAgentId
          && current.agent_remote_id === grant.agent_remote_id && enrolled.relaycastAgentId === current.agent_remote_id) {
        await tx.query("UPDATE hosted_relay_participants SET token_ciphertext=$2,admitted_clients=$3::text[],updated_at=now() WHERE id=$1",
          [recovery.participantId, encryptSecret(enrolled.token, this.options.keyring.active), recovery.admittedClients]);
        await tx.query("UPDATE grok_bot_routines SET next_attempt_at=$2,updated_at=$2 WHERE grant_id=$1", [grant.id, this.now()]);
        return;
      }
      await this.failed(tx, grant.id, routine.failures);
    });
  }

  private timer?: ReturnType<typeof setTimeout>;
  private active?: Promise<void>;
  private abort?: AbortController;
  start(): void {
    if (this.abort) return;
    this.abort = new AbortController();
    const run = () => {
      if (this.abort?.signal.aborted) return;
      this.active = this.tick(this.abort?.signal).catch(() => console.warn("[grok-routines] scan unavailable")).finally(() => {
        if (!this.abort?.signal.aborted) { this.timer = setTimeout(run, GROK_ROUTINE_SCAN_INTERVAL_MS); this.timer.unref(); }
      });
    };
    run();
  }
  async stop(): Promise<void> {
    this.abort?.abort();
    clearTimeout(this.timer);
    await this.active;
    this.abort = undefined;
  }
}
