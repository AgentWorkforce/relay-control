import { randomBytes } from "node:crypto";
import type { SqlExecutor } from "../database.js";
import type { McpConsentPrincipal } from "./oauth/consent.js";
import type { GrokRoutines } from "./grok-routines.js";
import { GrokRoutineError } from "./grok-routine.js";
import type { EventsSettings, ReplyConsent, ReplyMode } from "./grok-events-policy.js";
import { MUSE_LAST_POLL, MUSE_POLL_INTERVAL, musePollingEvidence } from "./muse-polling.js";
import { normalizeSenderFilter, senderFilterKey } from "./sender-filter.js";

type Owner = Pick<McpConsentPrincipal, "userId" | "organizationId" | "workspaceId">;
export type MusePollingRow = { grant_id: string; feed_id: string; enabled: boolean; hint_enabled: boolean;
  sequence: number | string; interval_minutes: number; last_polled_at: Date | string | null;
  reply_mode: ReplyMode; reply_consent: ReplyConsent; delivery_paused: boolean };
export function museSettings(row?: MusePollingRow): EventsSettings & { deliveryPaused: boolean } {
  return { replyMode: row?.reply_mode ?? "answer", replyConsent: row?.reply_consent ?? "unasked",
    autoReplyTo: "trusted", trustWorkspaceMembers: false, noteEveryMessage: true, deliveryPaused: row?.delivery_paused ?? false };
}

/** All writes use the same user -> organization -> grant fence as ingestion and revocation. */
export class MusePolling {
  constructor(private readonly routines: GrokRoutines) {}
  private now() { return this.routines.options.now?.() ?? new Date(); }
  private async grant(tx: SqlExecutor, grantId: string, owner: Owner) {
    const grant = await this.routines.grant(tx, grantId, owner);
    if (grant.kind !== "muse") throw new GrokRoutineError("This tool requires a Muse OAuth connection.");
    return grant;
  }
  private async ensure(tx: SqlExecutor, grantId: string) {
    await tx.query("INSERT INTO muse_polling(grant_id,feed_id) VALUES ($1,$2) ON CONFLICT (grant_id) DO NOTHING",
      [grantId, `sub_${randomBytes(16).toString("hex")}`]);
  }
  async connect(grantId: string, owner: Owner, interval: number, from?: string) {
    if (!Number.isInteger(interval) || interval < 1 || interval > 1440) throw new GrokRoutineError("interval_minutes must be between 1 and 1440.");
    const normalized = from ? normalizeSenderFilter(from) : null;
    if (from !== undefined && (!normalized || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(normalized))) {
      throw new GrokRoutineError("from must be an Agent Relay agent name or address.");
    }
    return this.routines.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      const filter = normalized && senderFilterKey(normalized) !== senderFilterKey(grant.agent_name) ? normalized.toLowerCase() : null;
      const old = (await tx.query<{ from_filter: string | null }>("SELECT from_filter FROM grok_bot_routines WHERE grant_id=$1", [grantId])).rows[0];
      await this.ensure(tx, grantId);
      await tx.query(`UPDATE muse_polling SET enabled=true,last_polled_at=CASE
        WHEN enabled AND interval_minutes=$2 AND $3::boolean THEN last_polled_at ELSE NULL END,interval_minutes=$2 WHERE grant_id=$1`,
        [grantId, interval, (old?.from_filter ?? null) === filter]);
      const row = (await tx.query<{ polling_since: Date | string }>(`INSERT INTO grok_bot_routines
        (grant_id,credentials_ciphertext,delivery_mode,from_filter,polling_since,next_attempt_at,updated_at,cloud_copy,relay_workspace_id)
        VALUES ($1,NULL,'polling',$2,$3,$3,$3,true,(SELECT nullif(btrim(w.relaycast_workspace_id),'')
          FROM mcp_oauth_grants g JOIN workspaces w ON w.id=g.workspace_id WHERE g.id=$1))
        ON CONFLICT (grant_id) DO UPDATE SET credentials_ciphertext=NULL,routine_url_hash=NULL,delivery_mode='polling',
          from_filter=$2,polling_since=coalesce(grok_bot_routines.polling_since,$3),next_attempt_at=$3,updated_at=$3,
          failures=0,last_error=NULL,last_delivered_at=NULL,notified_delivery_ids='{}',cloud_copy=true,
          relay_rebound_at=CASE WHEN grok_bot_routines.relay_left_at IS NOT NULL OR
            (grok_bot_routines.relay_workspace_id IS NOT NULL AND grok_bot_routines.relay_workspace_id IS DISTINCT FROM EXCLUDED.relay_workspace_id)
            THEN $3 ELSE grok_bot_routines.relay_rebound_at END,
          relay_workspace_id=EXCLUDED.relay_workspace_id,relay_left_at=NULL RETURNING polling_since`, [grantId, filter, this.now()])).rows[0]!;
      return { agent: grant.agent_name, since: new Date(row.polling_since).toISOString(), from: filter ?? undefined };
    });
  }
  async configureHint(grantId: string, owner: Owner, enabled: boolean) {
    return this.routines.options.database.transaction(async tx => {
      await this.grant(tx, grantId, owner);
      const row = (await tx.query<{ feed_id: string }>(`UPDATE muse_polling SET hint_enabled=$2
        WHERE grant_id=$1 AND enabled RETURNING feed_id`, [grantId, enabled])).rows[0];
      if (!row) throw new GrokRoutineError("Register Muse polling before configuring its hint feed.");
      return { hint_path: enabled ? `/api/v1/muse-hints/${row.feed_id}` : null };
    });
  }
  async disconnect(grantId: string, owner: Owner) {
    return this.routines.options.database.transaction(async tx => {
      await this.grant(tx, grantId, owner);
      await this.ensure(tx, grantId);
      const rows = await tx.query("UPDATE muse_polling SET enabled=false,hint_enabled=false,last_polled_at=NULL WHERE grant_id=$1 AND enabled RETURNING grant_id", [grantId]);
      // Retain the log and its never-reused sequence; retire any legacy webhook credential too.
      await tx.query("UPDATE grok_bot_routines SET credentials_ciphertext=NULL,routine_url_hash=NULL,delivery_mode='polling' WHERE grant_id=$1", [grantId]);
      return { removed: rows.rows.length };
    });
  }
  async status(grantId: string, owner: Owner) {
    return this.routines.options.database.transaction(async tx => {
      const grant = await this.grant(tx, grantId, owner);
      const row = (await tx.query<MusePollingRow>("SELECT * FROM muse_polling WHERE grant_id=$1", [grantId])).rows[0];
      const settings = museSettings(row);
      const evidence = musePollingEvidence({ [MUSE_POLL_INTERVAL]: row?.interval_minutes,
        [MUSE_LAST_POLL]: row?.last_polled_at ? new Date(row.last_polled_at).toISOString() : null }, this.now());
      return { provider: "muse", agent: grant.agent_name, inbox_address: grant.agent_name,
        polling: { registered: row?.enabled ?? false, active: Boolean(row?.enabled && !row.delivery_paused && evidence.active),
          interval_minutes: evidence.intervalMinutes, last_checked_at: evidence.lastCheckedAt },
        settings: { reply_mode: settings.replyMode, reply_consent: settings.replyConsent, delivery_paused: settings.deliveryPaused },
        values: settings };
    });
  }
  async update(grantId: string, owner: Owner, input: { reply?: boolean; replyMode?: ReplyMode; deliveryPaused?: boolean }) {
    return this.routines.options.database.transaction(async tx => {
      await this.grant(tx, grantId, owner);
      await this.ensure(tx, grantId);
      await tx.query(`UPDATE muse_polling SET
        reply_consent=CASE WHEN $2::boolean IS NOT NULL THEN CASE WHEN $2 THEN 'yes' ELSE 'no' END
          WHEN $3::text IS NOT NULL AND $3<>reply_mode THEN CASE WHEN $3='notes-only' THEN 'no' ELSE 'yes' END ELSE reply_consent END,
        reply_mode=CASE WHEN $2::boolean=false THEN 'notes-only' WHEN $2::boolean=true AND reply_mode='notes-only' THEN 'answer'
          ELSE coalesce($3,reply_mode) END,delivery_paused=coalesce($4,delivery_paused)
        WHERE grant_id=$1`, [grantId, input.reply ?? null, input.replyMode ?? null, input.deliveryPaused ?? null]);
      const row = (await tx.query<MusePollingRow>("SELECT * FROM muse_polling WHERE grant_id=$1", [grantId])).rows[0];
      return { values: museSettings(row) };
    });
  }
  async readHint(feed: string): Promise<number | null> {
    if (this.routines.options.museEnabled === false) return null;
    const row = (await this.routines.options.database.query<{ sequence: number | string }>(`SELECT m.sequence FROM muse_polling m
      JOIN grok_bot_routines r ON r.grant_id=m.grant_id AND r.delivery_mode='polling'
      JOIN mcp_oauth_grants g ON g.id=m.grant_id AND g.revoked_at IS NULL
      JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
        AND nullif(btrim(w.relaycast_workspace_id),'')=nullif(btrim(r.relay_workspace_id),'')
      JOIN organization_memberships membership ON membership.organization_id=g.organization_id AND membership.user_id=g.user_id AND membership.role<>'guest'
      WHERE m.feed_id=$1 AND m.enabled AND m.hint_enabled AND r.relay_left_at IS NULL
        AND ('relay:events'=ANY(g.scopes) OR 'relay:mcp'=ANY(g.scopes))
        AND g.resource=ANY($3::text[])
        AND ($4::text='multi' OR NOT EXISTS (SELECT 1 FROM organizations other WHERE other.id<>g.organization_id))
        AND EXISTS (SELECT 1 FROM mcp_oauth_sessions s WHERE s.grant_id=g.id AND s.token_family_id=g.token_family_id
          AND s.revoked_at IS NULL AND s.refresh_token_expires_at>$2
          AND ('relay:events'=ANY(s.scopes) OR 'relay:mcp'=ANY(s.scopes)))`, [feed, this.now(),
      [this.routines.options.publicOrigin + "/mcp", this.routines.options.publicOrigin + "/cloud/api/v1/mcp/shared-sessions",
        this.routines.options.publicOrigin + "/cloud/api/v1/mcp/relay-events"], this.routines.options.tenancyMode])).rows[0];
    return row ? Number(row.sequence) : null;
  }

  async admitHint(feed: string): Promise<number | null> {
    const now = this.now();
    const row = (await this.routines.options.database.query<{ requests: number; window_start: Date | string }>(`
      INSERT INTO muse_hint_limits(feed_id,window_start,requests) VALUES ($1,$2,1)
      ON CONFLICT (feed_id) DO UPDATE SET
        requests=CASE WHEN muse_hint_limits.window_start<=$2::timestamptz-interval '1 minute' THEN 1
          ELSE least(muse_hint_limits.requests+1,31) END,
        window_start=CASE WHEN muse_hint_limits.window_start<=$2::timestamptz-interval '1 minute' THEN $2
          ELSE muse_hint_limits.window_start END RETURNING requests,window_start`, [feed, now])).rows[0]!;
    return row.requests <= 30 ? null : Math.max(1, Math.ceil((new Date(row.window_start).getTime() + 60_000 - now.getTime()) / 1000));
  }
}
