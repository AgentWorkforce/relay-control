import { hashSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { hasOtherSenderFilter, shepherdWakeData } from "../mcp/chatgpt-events/protocol.js";
import { providerAllowed, relayEvent } from "../mcp/chatgpt-events/service.js";
import type { ShepherdBinding } from "./bindings.js";
import { sweepLedger } from "./ledger.js";

const PERIOD = 10 * 60_000;
type Health = "ok" | "subscription_unavailable" | "delivery_failed" | "sweep_failed";
type Result = { health: Health; queued: number };

async function reconcile(tx: SqlExecutor, b: ShepherdBinding, now: Date): Promise<Result> {
  // Serialize with subscription handover and grant revocation before taking
  // the ledger's workspace lock. Never fall back to the default participant.
  const grant = await tx.query(`SELECT id FROM mcp_oauth_grants WHERE id=$1 AND workspace_id=$2 AND user_id=$3
    AND revoked_at IS NULL AND chatgpt_events AND scopes @> ARRAY['relay:events','relay:mcp']::text[] FOR UPDATE`,
  [b.grantId, b.workspaceId, b.userId]);
  const unavailable = { health: "subscription_unavailable", queued: 0 } as const;
  if (!grant.rows.length) return unavailable;
  const subscriptions = await tx.query<{id: string; sender_filter: string | null}>(`
    SELECT s.id,s.sender_filter FROM mcp_chat_event_subscriptions s
    JOIN mcp_oauth_grants g ON g.id=s.grant_id
    JOIN workspaces w ON w.id=g.workspace_id AND w.organization_id=g.organization_id
    JOIN organization_memberships m ON m.organization_id=g.organization_id AND m.user_id=g.user_id AND m.role <> 'guest'
    JOIN hosted_relay_participants p ON p.id=s.participant_id AND p.workspace_id=w.id AND p.user_id=g.user_id
      AND p.relaycast_workspace_id=w.relaycast_workspace_id AND p.agent_name=s.agent_name AND p.chat_grant_id=g.id
    JOIN mcp_chat_identities i ON i.id=s.chat_identity_id AND i.grant_id=g.id AND i.participant_id=p.id
    WHERE g.id=$1 AND p.id=$2 AND i.id=$3 AND p.agent_name=$4 AND p.agent_remote_id=$5
      AND s.event_name='relay.message' AND s.status='active' AND NOT s.retired AND s.refresh_before>$6
    FOR SHARE OF s,p,i,m,w`, [b.grantId, b.participantId, b.identityId, b.agentName, b.agentId, now]);
  const sub = subscriptions.rows[0];
  if (!sub || subscriptions.rows.length !== 1 || hasOtherSenderFilter(sub.sender_filter, b.agentName)) return unavailable;

  const subscriptionId = sub.id;
  const failed = (await tx.query<{id:string; name:string; data:Record<string,unknown>; arguments:Record<string,unknown>}>(`
    SELECT e.id,s.event_name AS name,s.arguments,e.payload->'data' AS data FROM mcp_chat_events e
    JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id
    WHERE e.grant_id=$1 AND e.participant_id=$2 AND s.grant_id=$1 AND s.participant_id=$2
      AND s.chat_identity_id=$3 AND s.status='active' AND NOT s.retired AND s.refresh_before>$4
      AND d.status='failed' AND NOT EXISTS (SELECT 1 FROM mcp_chat_event_deliveries other
        WHERE other.event_id=e.id AND other.status='delivered')
    ORDER BY e.created_at DESC,e.id LIMIT 50`, [b.grantId, b.participantId, b.identityId, now])).rows;
  const health = failed.length ? "delivery_failed" : "ok";
  const sweep = await sweepLedger(tx, b, now);
  let queued = 0;
  async function enqueue(key: unknown, count: number, detail: Record<string, unknown>) {
    const id = "evt_" + hashSecret(JSON.stringify(["shepherd", b.grantId, b.participantId, b.identityId, b.repoId, key])).slice(0,32);
    const payload = relayEvent(id, now, shepherdWakeData(id, b.agentName, count), "relay.message", {repoId:b.repoId, ...detail});
    const inserted = await tx.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload)
      VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING RETURNING id`,
    [id,b.grantId,b.participantId,b.agentName,now,payload]);
    if (!inserted.rows.length) return;
    await tx.query(`INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id,next_attempt_at) VALUES ($1,$2,$3)`,
      [id,subscriptionId,now]);
    queued++;
  }
  if (sweep.items.length) {
    await enqueue([Math.floor(now.getTime()/PERIOD),sweep.items], sweep.items.length, sweep);
  }
  // Alert once per set of failed provider deliveries. An exhausted wake
  // callback itself must never create a chain of synthetic alerts.
  const missed = failed.filter(row => row.name !== "relay.message" && providerAllowed(b,row.name,row.arguments)
    && providerAllowed(b,row.name,row.data ?? {})).map(row => row.id);
  if (missed.length) await enqueue(["provider",missed], missed.length, {failedProviderEventIds:missed});
  return {health,queued};
}

export class ShepherdReconciler {
  private timer?: ReturnType<typeof setTimeout>;
  private active?: Promise<void>;
  private readonly controller = new AbortController();

  constructor(private readonly database: Database, private readonly bindings: readonly ShepherdBinding[]) {}

  async runOnce(now?: Date) {
    const results: Result[] = [];
    for (const binding of this.bindings) {
      if (this.controller.signal.aborted) break;
      try {
        const signal = AbortSignal.any([this.controller.signal, AbortSignal.timeout(10_000)]);
        results.push(await this.database.transaction(tx => reconcile(tx, binding, now ?? new Date()), signal));
      } catch {
        results.push({health:"sweep_failed",queued:0});
      }
    }
    return results;
  }

  start() {
    if (this.active || this.timer || this.controller.signal.aborted || !this.bindings.length) return;
    const cycle = () => {
      this.timer = undefined;
      this.active = this.runOnce().then(results => {
        results.forEach(({health},index) => {
          if (health !== "ok") console.warn("[shepherd] reconciliation degraded", {binding:index,health});
        });
      }).finally(() => {
        this.active = undefined;
        if (!this.controller.signal.aborted) this.timer = setTimeout(cycle,PERIOD).unref();
      });
    };
    cycle();
  }

  async stop() {
    clearTimeout(this.timer);
    this.controller.abort();
    await this.active;
  }
}
