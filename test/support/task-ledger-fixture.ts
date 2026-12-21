import { randomUUID } from "node:crypto";
import type test from "node:test";
import { migrate } from "../../src/migrations.js";
import { ApprovalRequestRefused, getApprovalRequest, openApprovalRequest } from "../../src/delegation/approval-requests.js";
import { fileTaskEscalation, InboxKeyConflict, openQuestion, readQuestion } from "../../src/human-inbox/questions.js";
import { listPendingOwnerRequests } from "../../src/human-inbox/inbox.js";
import { ownerInbox } from "../../src/human-inbox/requests.js";
import { ackTaskEvents, claimTaskEvents, feedTaskEvents, grantTaskController, listTaskControllers, replayTaskEvents, resolveInputSchema,
  escalationInputSchema, resolveOwnerRequest, revokeTaskController, taskLineageSchema, type EscalationInput, type ResolveInput, type TaskActor,
  type TaskLineage } from "../../src/human-inbox/task-ledger.js";
import type { InboxActor } from "../../src/human-inbox/engine.js";
import type { Database } from "../../src/database.js";
import { PGliteDatabase } from "./harness.js";

/** The Control adapter for runOwnerInboxTaskLedgerContract: production stores, real migrations, a test clock. */
/** Contract errors surface as {code,status}, whatever class each store throws. */
async function normalized<T>(run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (error instanceof InboxKeyConflict) throw { code: "idempotency_conflict", status: 409 };
    if (error instanceof ApprovalRequestRefused) throw { code: error.code, status: error.code === "idempotency_conflict" ? 409 : 403 };
    throw error;
  }
}

export async function taskLedgerFixture(t: test.TestContext, db: Database = new PGliteDatabase()) {
  t.after(() => db.close()); await migrate(db);
  const owner = { workspaceId: randomUUID(), ownerUserId: randomUUID() }, org = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'ledger-owner@example.test','Owner')", [owner.ownerUserId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Ledger')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'owner')", [org, owner.ownerUserId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Ledger','ledger','unused')",
    [owner.workspaceId, org]);
  await db.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES ($1,true)", [owner.workspaceId]);
  let time = Date.now(); const origin = "https://inbox.example.test";
  const clock = () => new Date(time);
  const service = ownerInbox(db, origin, clock);
  const human: InboxActor = { kind: "owner", authMethod: "test_verified", client: "owner-client", authorize: async () => true };
  const requester = (agentId: string): InboxActor => ({ kind: "requester", authMethod: "agent_token", client: "agent-client", agentId,
    authorize: async () => true });
  const ownerActor: TaskActor & { kind: "owner" } = { kind: "owner", authMethod: "test_verified", client: "owner-client", authorize: async () => true };
  const agent = (agentId: string): TaskActor => ({ kind: "agent", agentId, authMethod: "agent_token", client: "agent-client", authorize: async () => true });
  const f = {
    owner, db, clock, service,
    advance: (ms: number) => { time += ms; },
    /** A user of this workspace's installation who is not (or no longer) a member of it. */
    departedOwner: async () => {
      const id = randomUUID();
      await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Departed')", [id, `departed-${id}@example.test`]);
      return id;
    },
    query: (sql: string, params?: unknown[]) => db.query(sql, params),
    parseTask: (value: unknown) => taskLineageSchema.safeParse(value),
    ask: (agentId: string, input: { question?: string; severity?: "normal" | "urgent" | "blocking"; idempotency_key: string;
      expires_in_minutes?: number; task?: TaskLineage }) => normalized(() => openQuestion(db, owner, { agentId, name: `Agent ${agentId}` },
      { question: input.question ?? "Which branch?", severity: input.severity ?? "normal", idempotency_key: input.idempotency_key,
        inbox_version: 1, expires_in_minutes: input.expires_in_minutes }, clock, { task: input.task })),
    requestApproval: (agentId: string, input: { idempotency_key?: string; expires_in_minutes?: number; task?: TaskLineage }) =>
      normalized(() => openApprovalRequest(db, { ...owner, authMethod: "mcp", origin, requester: { agentId, name: `Agent ${agentId}` },
        request: { actions: [{ class: "merge", target: "acme/web#7", conditions: [{ type: "ci_green" }] }], severity: "normal",
          idempotency_key: input.idempotency_key, expires_in_minutes: input.expires_in_minutes }, task: input.task }, clock())),
    get: (id: string) => service.get(owner, id, human),
    list: () => service.list(owner, human),
    legacyList: () => db.transaction(tx => listPendingOwnerRequests(tx, owner, 100, clock(), clock)),
    decide: async (id: string, decision: "approve" | "deny" | "answer", answer?: string) => {
      const item = await service.get(owner, id, human);
      const card = await service.prepare(owner, id, human, { decision, action_digest: item.action_digest, answer });
      return service.confirm(owner, id, card.confirmation_id, human, card);
    },
    cancel: (id: string, agentId: string) => service.cancel(owner, id, requester(agentId)),
    prepare: async (id: string, decision: "approve" | "deny" | "answer", answer?: string) => {
      const item = await service.get(owner, id, human);
      return service.prepare(owner, id, human, { decision, action_digest: item.action_digest, answer });
    },
    confirm: (id: string, card: { confirmation_id: string; confirmation_token: string; action_digest: string }) =>
      service.confirm(owner, id, card.confirmation_id, human, card),
    parseResolve: (value: unknown) => resolveInputSchema.safeParse(value),
    grant: (agentId: string, role: "orchestrator" | "reconciler", group: string | null, receiveEvents?: boolean) =>
      grantTaskController(service.deps, owner, ownerActor, { agent_id: agentId, role, ...(group ? { task_group_id: group } : {}),
        ...(receiveEvents === undefined ? {} : { receive_events: receiveEvents }) }).then(result => result.controller),
    revokeController: (id: string) => revokeTaskController(service.deps, owner, ownerActor, id),
    controllers: () => listTaskControllers(service.deps, owner, ownerActor),
    resolve: (agentId: string, id: string, body: ResolveInput) => resolveOwnerRequest(service.deps, owner, id, agent(agentId), body),
    dismiss: (id: string, body: { idempotency_key: string; reason_detail?: string }) => resolveOwnerRequest(service.deps, owner, id, ownerActor,
      { resolution: "dismissed", reason: "owner_dismissed", ...body }),
    expireLegacy: (id: string) => getApprovalRequest(db, owner.workspaceId, id, clock()),
    parseEscalation: (value: unknown) => escalationInputSchema.safeParse(value),
    file: (agentId: string, body: unknown) => normalized(() => {
      const parsed = escalationInputSchema.parse(body) as EscalationInput;
      return fileTaskEscalation(db, owner, { agentId, name: `Agent ${agentId}` }, parsed, clock);
    }),
    readQuestion: (agentId: string, id: string) => readQuestion(db, owner, agentId, id, clock),
    inRollback: (run: (tx: { query: typeof db.query }) => Promise<unknown>) => db.transaction(async tx => {
      await run(tx); throw new Error("rolled back by the contract");
    }),
    claim: (agentId: string, input: { limit?: number; lease_seconds?: number } = {}) =>
      claimTaskEvents(service.deps, owner.workspaceId, agent(agentId) as TaskActor & { kind: "agent" }, input),
    ack: (agentId: string, input: { lease_id: string; delivery_ids: string[]; outcome: "delivered" | "retry" }) =>
      ackTaskEvents(service.deps, owner.workspaceId, agent(agentId) as TaskActor & { kind: "agent" }, input),
    replay: (who: string, input: { delivery_ids?: string[]; from_seq?: number; include_delivered?: boolean }) => who === "owner"
      ? replayTaskEvents(service.deps, { owner, actor: ownerActor }, input)
      : replayTaskEvents(service.deps, { workspaceId: owner.workspaceId, actor: agent(who) as TaskActor & { kind: "agent" } }, input),
    feed: (who: string, input: { after?: string; limit?: number } = {}) => who === "owner"
      ? feedTaskEvents(service.deps, { owner, actor: ownerActor }, input)
      : feedTaskEvents(service.deps, { workspaceId: owner.workspaceId, actor: agent(who) as TaskActor & { kind: "agent" } }, input),
    sweep: () => service.sweep(),
    approvalCount: async () => Number((await db.query<{ n: string }>("SELECT count(*)::text n FROM delegation_approvals")).rows[0]!.n),
    audit: async () => (await db.query("SELECT event,data FROM delegation_audit_events ORDER BY id")).rows,
  };
  return f;
}
