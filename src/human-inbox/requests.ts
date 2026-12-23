import { createHash } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { approvalRequestRefusal, insertOwnerApproval } from "../delegation/approval-requests.js";
import { loadPolicy, memberRole, recordDelegationAudit } from "../delegation/service.js";
import { approvalEnvironment, type Action } from "../delegation/scope.js";
import { InboxError, OwnerInbox, type InboxActor } from "./engine.js";
import { TaskAwareOwnerInbox } from "./task-ledger.js";

export function inboxClientBinding(credential: string): string {
  return createHash("sha256").update(credential).digest("hex");
}

export function ownerInbox(database: Database, origin: string, clock?: () => Date) {
  return new TaskAwareOwnerInbox({ database, origin, clock,
    member: (tx, owner) => memberRole(tx as SqlExecutor, owner.workspaceId, owner.ownerUserId, true).then(Boolean),
    audit: (tx, owner, event, actor, data) => recordDelegationAudit(tx as SqlExecutor, {
      ...owner, event, actorUserId: actor ? owner.ownerUserId : null, actorAgentId: actor?.agentId,
      authMethod: actor?.authMethod ?? "system", data: { ...data, client: actor?.client ?? "system",
        actor_kind: actor?.kind ?? "system", ...(actor?.grantId ? { oauth_grant_id: actor.grantId } : {}) },
    }),
    validateApproval: async (tx, owner, row) => {
      const actions = row.actions as Action[];
      const refused = approvalRequestRefusal(actions, await loadPolicy(tx as SqlExecutor, owner.workspaceId, true));
      if (refused) throw new InboxError(refused.code, 403, refused.error);
    },
    approve: (tx, owner, row, actor, expiresAt) => {
      return insertOwnerApproval(tx as SqlExecutor, { ...owner, actions:row.actions as Action[], singleUse: true, expiresAt,
        actorUserId: owner.ownerUserId, authMethod: actor.authMethod, requestId: row.id,
        delegateeAgentId: row.delegatee_agent_id,
        environment: approvalEnvironment(row.environment as string | null) });
    },
  });
}

/** Agent-facing mutation tools deliberately return only a safe human detail link. */
export async function ownerConfirmationRequired(service: OwnerInbox, owner: { workspaceId: string; ownerUserId: string },
  id: string, actor: InboxActor) {
  const request = await service.get(owner, id, actor);
  return { code: "confirmation_required", approve_url: request.approve_url, request_id: id, action_digest: request.action_digest };
}
