import { retainPriorFailures } from "./prior-runs.js";
import { expiredReplyWatches } from "./reply-gaps.js";
import { unreadReviews } from "./review-gaps.js";
import { pinnedSubscription } from "./subscription.js";
import { assignWorker } from "./assignment.js";
import { drainCiFailures,eligibleIntake } from "./ci-intake.js";
import { scanClosures, type ClosureBatch } from "./closures.js";
import { pilotOpen } from "./worker-pilot.js";
import { READABLE_EVENT_WORKSPACE, RELAY_WAKE_ALLOWED } from "../mcp/chatgpt-events/workspace.js";
import { replyPreference } from "../mcp/chatgpt-events/replies.js";
import type { ShepherdGithub } from "./read-app.js";
import { checkpoint, saveBatch, type WatchBatch } from "./watch-state.js";
import { scanGithub, type WatchScan } from "./watch.js";
import type { TaskGithub } from "../mcp/relay-task-github.js";
import { hashSecret } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { SHEPHERD_DELIVERY_ALERT_MS, shepherdWakeData } from "../mcp/chatgpt-events/protocol.js";
import { providerAllowed, relayEvent } from "../mcp/chatgpt-events/service.js";
import type { ShepherdBinding } from "./bindings.js";
import { deliverFollowUp, type FollowUpTransport } from "./follow-up.js";
import { pendingAssignments, sweepLedger, type FollowUp } from "./ledger.js";

const PERIOD = 10 * 60_000;
const REPLY_CHECK_MS = 60_000;

function watchesReplies(b: ShepherdBinding) {
  return b.stagingReplyReminder === true && eligibleIntake(b, b.stagingEventTriageWorkspace) &&
    !b.stagingWriterReplies && b.writerEpoch === undefined && !b.assignmentTrial && !b.assignmentWorkers;
}

type Health = "ok" | "writer_fenced" | "subscription_unavailable" | "delivery_failed" | "wake_stalled" | "sweep_failed";
type Result = { health: Health; queued: number };

function wakeQueue(tx:SqlExecutor, b:ShepherdBinding, now:Date, subscriptionId:string) {
  const wakeId = (key: unknown) => "evt_" + hashSecret(JSON.stringify(["shepherd", b.grantId, b.participantId, b.identityId, b.repoId, key])).slice(0,32);
  async function enqueue(key: unknown, count: number, detail: Record<string, unknown>) {
    const id = wakeId(key);
    const payload = relayEvent(id, now, shepherdWakeData(id, b.agentName, count), "relay.message", {repoId:b.repoId, ...detail});
    const inserted = await tx.query(`INSERT INTO mcp_chat_events (id,grant_id,participant_id,agent_name,created_at,payload,relay_workspace_id)
      VALUES ($1,$2,$3,$4,$5,$6,(SELECT nullif(btrim(relaycast_workspace_id), '') FROM workspaces WHERE id = $7)) ON CONFLICT (id) DO NOTHING RETURNING id`,
    [id,b.grantId,b.participantId,b.agentName,now,payload,b.workspaceId]);
    if (!inserted.rows.length) return 0;
    await tx.query(`INSERT INTO mcp_chat_event_deliveries (event_id,subscription_id,next_attempt_at) VALUES ($1,$2,$3)`,
      [id,subscriptionId,now]);
    return 1;
  }
  return {wakeId,enqueue};
}

async function reconcile(tx: SqlExecutor, b: ShepherdBinding, now: Date, batch?:WatchBatch, targets?:FollowUp[], recoveryCursor?:{after?:string}): Promise<Result> {
  const subscriptionId = await pinnedSubscription(tx,b,now);
  if (!subscriptionId) return { health: "subscription_unavailable", queued: 0 };
  const failed = (await tx.query<{id:string; name:string; data:Record<string,unknown>; arguments:Record<string,unknown>}>(`
    SELECT e.id,s.event_name AS name,s.arguments,e.payload->'data' AS data FROM mcp_chat_events e
    JOIN mcp_chat_event_deliveries d ON d.event_id=e.id
    LEFT JOIN mcp_chat_event_failures failure ON failure.event_id=e.id
    JOIN mcp_chat_event_subscriptions s ON s.id=d.subscription_id
    WHERE e.grant_id=$1 AND e.participant_id=$2 AND s.grant_id=$1 AND s.participant_id=$2
      AND ${READABLE_EVENT_WORKSPACE} AND ${RELAY_WAKE_ALLOWED}
      AND s.chat_identity_id=$3 AND s.status='active' AND NOT s.retired AND s.refresh_before>$4
      -- Intentionally suppressed callbacks retain a terminal marker for
      -- retry isolation. Never let them consume the 50-slot alert window.
      AND d.disposition IS DISTINCT FROM 'coalesced_pr_edit'
      AND (d.status='failed' OR (d.status IN ('pending','sending') AND failure.first_failed_at <= $5
        AND NOT coalesce(e.payload->>'name' = 'relay.message' AND e.payload->'data'->'shepherdWake' = 'true'::jsonb, false)))
      AND NOT EXISTS (SELECT 1 FROM mcp_chat_event_deliveries other
        WHERE other.event_id=e.id AND other.status='delivered')
    ORDER BY e.created_at DESC,e.id LIMIT 50`, [b.grantId, b.participantId, b.identityId, now, new Date(+now-SHEPHERD_DELIVERY_ALERT_MS)])).rows;
  const stalled = (await tx.query(`SELECT 1 FROM mcp_chat_events e
    WHERE e.grant_id=$1 AND e.participant_id=$2 AND e.wake_stalled_at IS NOT NULL
      AND (e.wake_read_at IS NULL OR (e.wake_reply_reserved_at IS NOT NULL AND e.wake_reply_message_id IS NULL))
      AND ${READABLE_EVENT_WORKSPACE} LIMIT 1`, [b.grantId, b.participantId])).rows.length > 0;
  const health = failed.length ? "delivery_failed" : stalled ? "wake_stalled" : "ok";
  const queue = wakeQueue(tx,b,now,subscriptionId);
  let queued = 0;
  async function enqueue(key:unknown, count:number, detail:Record<string,unknown>) {
    queued += await queue.enqueue(key,count,detail);
  }
  if(batch && b.workflow) {
    const change=await saveBatch(tx,b,now,batch);
    if(change) await enqueue(["github",b.workflow,batch.prior?.generation??"0"],Math.max(1,change.count),{github:change});
  }
  const canContact = targets && (b.mode === "lead" || pilotOpen(b,now)) && b.wakeSubscriptionIds?.includes(subscriptionId)
    && await replyPreference(tx, b.grantId, b.participantId) === "workspace";
  // Revocation stops new reminders. Only the fenced staging lead can
  // still gather prior, committed reminder attempts for receipt checks.
  const outbound = canContact ? targets : undefined;
  const sweep = await sweepLedger(tx, b, now, outbound, recoveryCursor,
    b.stagingWriterReplies && b.writerEpoch && b.mode === "lead" ? targets : outbound);
  if (sweep.fenced) return {health:"writer_fenced",queued:0};
  if (sweep.items.length) {
    await enqueue([Math.floor(now.getTime()/PERIOD),sweep.items], sweep.items.length, sweep);
  }
  // The second pass after a GitHub scan must not enqueue another page.
  if (!batch && stalled && b.workflow === "pulls" && b.wakeSubscriptionIds?.length) {
    const gaps = await unreadReviews(tx,b,now,b.wakeSubscriptionIds);
    if (gaps.length) await enqueue(["unread_reviews",gaps.map(g=>[g.receipt,g.round])],gaps.length,{
      unreadReviews:gaps, guidance:"Missed GitHub reads. Verify current reviews, review_comments or comments by ID, even after merge. Observation only. Never replay or reply.",
    });
  }
  // Alert only when this chat has not already been told about an event.
  // A shrinking set during recovery must not create fresh synthetic turns.
  const missed = failed.filter(row => row.name !== "relay.message" && providerAllowed(b,row.name,row.arguments)
    && providerAllowed(b,row.name,row.data ?? {})).map(row => row.id);
  if (missed.length) {
    const prior = (await tx.query<{id:string; ids:unknown}>(`SELECT id,payload->'detail'->'failedProviderEventIds' AS ids
      FROM mcp_chat_events WHERE grant_id=$1 AND participant_id=$2 AND payload->>'name'='relay.message'
        AND payload->'data'->'shepherdWake'='true'::jsonb AND payload->'detail' ? 'failedProviderEventIds'`,
    [b.grantId,b.participantId])).rows;
    const told = new Set<string>();
    for (const row of prior) if (Array.isArray(row.ids) && row.ids.every((id):id is string => typeof id === "string")
      // The existing id pins the original chat and repo even if its subscription moves later.
      && row.id === queue.wakeId(["provider",row.ids])) for (const id of row.ids) told.add(id);
    if (missed.some(id => !told.has(id))) await enqueue(["provider",missed], missed.length, {failedProviderEventIds:missed});
  }
  return {health,queued};
}

export class ShepherdReconciler {
  private readonly assignmentAfter = new WeakMap<ShepherdBinding,string>();
  private readonly recoveryAfter = new WeakMap<ShepherdBinding,string>();
  private timer?: ReturnType<typeof setTimeout>;
  private active?: Promise<void>;
  private replyTimer?: ReturnType<typeof setTimeout>;
  private replyActive?: Promise<void>;
  private readonly checkingReplies = new WeakSet<ShepherdBinding>();
  private readonly controller = new AbortController();

  constructor(private readonly database: Database, private readonly bindings: readonly ShepherdBinding[],
    private readonly github?:TaskGithub | ShepherdGithub, private readonly transport?:FollowUpTransport, private readonly stagingCiIntake?:string) {}

  private async poll(b:ShepherdBinding, at:Date, cycleStartedAt:Date): Promise<Result | undefined> {
    if (b.assignmentTrial) return;
    const scoped=typeof this.github === "function" ? this.github(b) : undefined;
    const github=scoped ?? (typeof this.github === "function" ? undefined : this.github);
    if(!github || !b.workflow) return;
    const prior=await checkpoint(this.database,b);
    // One cadence for every repository. Completion and per-binding start
    // times vary with provider latency, including reads of earlier repos.
    if (prior?.checked_at) {
      const finished = +new Date(prior.checked_at);
      const saved = prior.cycleStartedAt;
      const previous = typeof saved === "number" && Number.isSafeInteger(saved) && saved >= 0 && saved <= finished
        ? saved : finished; // Older checkpoints only recorded completion.
      if (previous > +cycleStartedAt - PERIOD) return;
    }
    const scan:WatchScan={items:[],errors:[],wrapped:false,next:prior?.cursor??{}};
    const start=Date.now();
    let token:Promise<string|null>|undefined;
    const client={fetchImpl:github.fetchImpl,token:(workspaceId:string)=>token??=github.token(workspaceId)};
    let closures:ClosureBatch|undefined;
    if (b.workflow==="pulls") {
      for (let page=0;page<4 && Date.now()-start<30000;page++) {
        if (this.controller.signal.aborted) return;
        const part=await scanClosures(client,b,at,closures?.checkpoint ?? prior?.closures,prior?.checked_at);
        if (part.error) {
          scan.errors.push(part.error);
          closures={checkpoint:part.checkpoint,items:closures?.items ?? []};
          break;
        }
        const items:WatchScan["items"]=[...(closures?.items??[]),...part.items];
        if (new Set(items.map(i=>i.key)).size!==items.length) {
          scan.errors.push("duplicate_closure");
          closures={checkpoint:{from:part.checkpoint.from,since:closures!.checkpoint.since},items:closures!.items};
          break;
        }
        closures={checkpoint:part.checkpoint,items};
        if (!part.checkpoint.pending) break;
      }
    }
    try {
      // Bound cost and time. Compare-and-swap rejects stale replica results.
      for(let page=0;page<48 && Date.now()-start<90000;page++) {
        if(this.controller.signal.aborted) return;
        const part=await scanGithub(client,{workspaceId:b.workspaceId,repo:b.repo,repoId:b.repoId,workflow:b.workflow},scan.next);
        scan.items.push(...part.items);
        scan.errors.push(...part.errors);
        const stationary=part.next.after===scan.next.after;
        scan.next=part.next;
        scan.wrapped=part.wrapped;
        if(part.wrapped || stationary || !part.next.after) break;
      }
    } catch { scan.errors.push("provider_unavailable"); }
    scan.items=Array.from(new Map(scan.items.map(i=>[i.key,i])).values());
    // A reminder may become due while scanning GitHub. Both passes must
    // collect and deliver due targets before advancing to another cycle.
    const checkedAt=new Date(Math.max(+at,Date.now()));
    const result=await this.sweep(b,checkedAt,undefined,{prior,scan,closures,startedAt:at,cycleStartedAt,stagingCiIntake:this.stagingCiIntake});
    // Reuse the scoped reader only. An unavailable history supplement must
    // never undo the current scan or prevent normal failure intake.
    // A stalled wake or unrelated delivery failure is not a GitHub fault.
    if (scoped && prior?.completed_at && scan.wrapped && !scan.errors.length &&
        result.health!=="subscription_unavailable" && result.health!=="writer_fenced") {
      try {
        const signal=AbortSignal.any([this.controller.signal,AbortSignal.timeout(4000)]);
        await retainPriorFailures(this.database,b,this.stagingCiIntake,{...scoped,...client},
          ()=>new Date(Math.max(+checkedAt,Date.now())),signal);
      } catch { console.warn("[shepherd] prior_ci_history_unavailable"); }
    }
    return result;
  }

  private async sweep(binding:ShepherdBinding, at:Date, now?:Date, batch?:WatchBatch):Promise<Result> {
    const signal = AbortSignal.any([this.controller.signal, AbortSignal.timeout(10_000)]);
    const targets: FollowUp[] | undefined = this.transport && (binding.mode === "lead" || pilotOpen(binding,at)) &&
      binding.wakeSubscriptionIds?.length ? [] : undefined;
    const cursor = {after:this.recoveryAfter.get(binding)};
    const result=await this.database.transaction(tx => reconcile(tx, binding, at, batch, targets, cursor), signal);
    const transport = this.transport;
    if (!transport || !targets) return result;
    // Independent budgets. Slow receipt lookups must never consume the send window.
    for (const recovering of [false,true]) {
      const budget = AbortSignal.any([this.controller.signal, AbortSignal.timeout(10_000)]);
      for (const item of targets) {
        if (Boolean(item.recovery) !== recovering) continue;
        if (budget.aborted) { result.health = "sweep_failed"; break; }
        // Even a failed attempt yields its place. On timeout resume immediately
        // after the last attempted task, not after the entire selected page.
        if (recovering) this.recoveryAfter.set(binding,item.taskId);
        try {
          await deliverFollowUp(this.database, transport, binding, item, pinnedSubscription, budget, now);
        } catch {
          result.health = "sweep_failed";
        }
      }
    }
    if (!batch && binding.writerEpoch && binding.assignmentWorkers?.length && result.health !== "subscription_unavailable") {
      // Recovery never sends. A frozen writer may finish previously admitted work.
      const budget = AbortSignal.any([this.controller.signal,AbortSignal.timeout(10_000)]);
      const pending = await this.database.transaction(tx =>
        pendingAssignments(tx,binding,at,this.assignmentAfter.get(binding)),budget);
      for (const task of pending) {
        if (budget.aborted) { result.health = "sweep_failed"; break; }
        this.assignmentAfter.set(binding,task.taskId);
        try {
          const recovered = await assignWorker(this.database,transport,binding,task,work =>
            this.database.transaction(tx=>work(tx,now ?? new Date()),budget),budget);
          if ("error" in recovered) result.health = "sweep_failed";
        } catch { result.health = "sweep_failed"; }
      }
    }
    if (cursor.after && !targets.some(item => item.recovery)) this.recoveryAfter.set(binding,cursor.after);
    return result;
  }

  async runOnce(now?: Date) {
    return this.runCycle(now ?? new Date(), now);
  }

  private async alertMissingReplies(b:ShepherdBinding, now:Date):Promise<number> {
    // A slow poll may bring either pass to this binding while the other
    // is checking it. The grant lock still serializes different replicas.
    if (!watchesReplies(b) || this.controller.signal.aborted || this.checkingReplies.has(b)) return 0;
    this.checkingReplies.add(b);
    // Cancellation destroys the connection. Keep this diagnostic outside
    // the ledger transaction and reacquire the active grant and pin here.
    const signal=AbortSignal.any([this.controller.signal,AbortSignal.timeout(2_000)]);
    try {
      return await this.database.transaction(async tx=>{
        await tx.query("SET LOCAL lock_timeout = '500ms'");
        const subscriptionId=await pinnedSubscription(tx,b,now);
        if (!subscriptionId) return 0;
        const overdue=await expiredReplyWatches(tx,b,now,subscriptionId);
        if (!overdue.length) return 0;
        return wakeQueue(tx,b,now,subscriptionId).enqueue(["missing_replies",overdue.map(row=>row.receipt)],overdue.length,{
          missingReplies: overdue,
          guidance: "No automatic reply receipt by expiry. Check manual handling or intentional silence privately. Observation only. Never replay or reply.",
        });
      },signal);
    } catch {
      if (!this.controller.signal.aborted) console.warn("[shepherd-wake] reply_gap_alert_unavailable");
      return 0;
    } finally {
      this.checkingReplies.delete(b);
    }
  }

  private async checkReplies() {
    for (const binding of this.bindings) {
      if (this.controller.signal.aborted) break;
      if (watchesReplies(binding)) await this.alertMissingReplies(binding, new Date());
    }
  }

  private async runCycle(cycleStartedAt: Date, now?: Date) {
    const results: Result[] = [];
    for (const binding of this.bindings) {
      if (this.controller.signal.aborted) break;
      try {
        const at=now??new Date();
        const result=await this.sweep(binding,at,now);
        if(result.health!=="subscription_unavailable" && result.health!=="writer_fenced") {
          result.queued += await this.alertMissingReplies(binding,now??new Date());
          try {
            const polled=await this.poll(binding,at,cycleStartedAt);
            if(polled) {
              result.queued+=polled.queued;
              if(polled.health!=="ok") result.health=polled.health;
            }
            if(eligibleIntake(binding,this.stagingCiIntake)) {
              const current=now??new Date();
              await this.database.transaction(async tx=>{
                if(await pinnedSubscription(tx,binding,current))await drainCiFailures(tx,binding,current,this.stagingCiIntake);
              },AbortSignal.any([this.controller.signal,AbortSignal.timeout(10_000)]));
            }
          } catch {
            // The ledger transaction above already committed its deliveries.
            result.health="sweep_failed";
          }
        }
        results.push(result);
      } catch {
        results.push({health:"sweep_failed",queued:0});
      }
    }
    return results;
  }

  start() {
    if (this.active || this.timer || this.controller.signal.aborted || !this.bindings.length) return;
    const cycle = (due=0) => {
      this.timer = undefined;
      const started=Date.now();
      // If the timer fires early, wait out the remainder instead of
      // skipping the full interval on the persisted due check.
      if (started < due) {
        this.timer = setTimeout(cycle, due-started, due).unref();
        return;
      }
      this.active = this.runCycle(new Date(started)).then(results => {
        results.forEach(({health},index) => {
          if (health !== "ok") console.warn("[shepherd] reconciliation degraded", {binding:index,health});
        });
      }).catch(()=>{console.warn("[shepherd] cycle failed");}).finally(() => {
        this.active = undefined;
        const next=started+PERIOD;
        if (!this.controller.signal.aborted) this.timer = setTimeout(cycle,Math.max(1000,next-Date.now()),next).unref();
      });
    };
    cycle();
    if (!this.bindings.some(watchesReplies)) return;
    // Offset from the ten-minute sweep. Never wait on GitHub or run the
    // ledger, CI intake, assignment or provider paths on this timer.
    const check = () => {
      this.replyTimer = undefined;
      if (this.controller.signal.aborted) return;
      const started = Date.now();
      this.replyActive = this.checkReplies().catch(() => {
        console.warn("[shepherd-wake] reply_gap_alert_unavailable");
      }).finally(() => {
        this.replyActive = undefined;
        if (!this.controller.signal.aborted) {
          this.replyTimer = setTimeout(check, Math.max(1000, started + REPLY_CHECK_MS - Date.now())).unref();
        }
      });
    };
    this.replyTimer = setTimeout(check, REPLY_CHECK_MS / 2).unref();
  }

  async stop() {
    clearTimeout(this.timer);
    clearTimeout(this.replyTimer);
    this.controller.abort();
    await Promise.all([this.active, this.replyActive]);
  }
}
