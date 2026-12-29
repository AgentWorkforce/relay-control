import { z } from "zod";
import type { ChatIdentity } from "../mcp/chatgpt-events/identities.js";
import type { McpOAuthConnection } from "../mcp/oauth/admission.js";

// PostgreSQL returns canonical UUIDs. All routing and writer checks use
// exact string equality. Preserve opaque Relay identifiers separately.
const id = z.string().uuid().toLowerCase();
const label = z.string().trim().min(1).max(128);
const instant = z.string().datetime({precision:3}).refine(t=>t.endsWith(".000Z") && new Date(t).toISOString()===t);
const workerId = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const workerPilot = z.strictObject({
  startsAt: instant, expiresAt: instant,
  workers: z.tuple([
    z.strictObject({ id:workerId, name:z.literal("gpt-shepherd-test-a") }),
    z.strictObject({ id:workerId, name:z.literal("gpt-shepherd-test-b") }),
  ]),
}).refine(p => p.workers[0].id !== p.workers[1].id &&
  Date.parse(p.startsAt) < Date.parse(p.expiresAt) && Date.parse(p.expiresAt)-Date.parse(p.startsAt)<=7200000);
const binding = z.strictObject({
  workspaceId: id, userId: id, grantId: id, participantId: id, identityId: id,
  // Pinned by the operator after verifying an automation probe in the intended thread.
  wakeSubscriptionIds: z.array(z.string().regex(/^sub_[a-f0-9]{32}$/)).min(1).max(50).optional(),
  // A second named transport for callback proofs only. Never grant assigned() rights.
  wakeOnlyIdentityId: id.optional(),
  automationIdentityIds: z.array(id).max(8).default([]),
  agentName: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/),
  agentId: label, repoId: z.string().regex(/^[1-9]\d{0,19}$/),
  repo: z.string().regex(/^[a-zA-Z0-9-]+\/[a-zA-Z0-9_.-]+$/).max(160),
  slackChannelIds: z.array(z.string().regex(/^C[A-Z0-9]{8,}$/)).max(50).default([]),
  historySync: z.enum(["activity","messages"]).optional(),
  wakeLedgerCounts: z.literal(true).optional(),
  wakeStatusBrief: z.literal(true).optional(),
  coalescePrEdits: z.literal(true).optional(),
  workflow: z.enum(["pulls","branches"]).optional(),
  workerPilot: workerPilot.optional(),
  // A pre-created synthetic task and a worker-authored root. Never client input.
  assignmentTrial: z.strictObject({
    taskId: id, parentId: z.string().regex(/^[1-9][0-9]{0,19}$/),
    startsAt: instant, expiresAt: instant,
  }).refine(t => Date.parse(t.startsAt) < Date.parse(t.expiresAt) &&
    Date.parse(t.expiresAt) - Date.parse(t.startsAt) <= 7200000).optional(),
  assignmentWorkers: z.array(z.strictObject({
    id: workerId, name: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/),
  })).min(1).max(64).optional(),
  // Server pin only. Never infer the current epoch from a database read.
  writerEpoch: z.string().regex(/^[1-9][0-9]{0,18}$/)
    .refine(value => BigInt(value) <= 9223372036854775807n).optional(),
  mode: z.enum(["observe","lead"]).default("observe"),
  targets: z.array(z.strictObject({ node: label, harness: label,
    cwd: z.string().startsWith("/").max(512).refine(p => !p.split("/").includes("..")) })).max(16).default([]),
});
// Runtime-only scope. The strict binding JSON cannot opt into a staging capability.
export type ShepherdBinding = z.infer<typeof binding> & {
  stagingEventTriageWorkspace?: string;
  stagingWakeEvidence?: true;
  stagingReplyReminder?: true;
  stagingWriterReplies?: true;
};

export function parseShepherds(raw?: string): ShepherdBinding[] {
  if (!raw) return [];
  try {
    const rows = z.array(binding).max(100).parse(JSON.parse(raw));
    const used = new Set<string>();
    for (const row of rows) {
      if (row.writerEpoch !== undefined && (row.mode !== "lead" || !row.wakeSubscriptionIds?.length ||
          row.automationIdentityIds.length || row.workerPilot || row.targets.length)) throw Error();
      if (row.assignmentTrial && (row.assignmentWorkers?.length !== 1 || !row.writerEpoch)) throw Error();
      if (row.assignmentWorkers) {
        const ids = new Set<string>(), names = new Set<string>();
        if (!row.writerEpoch) throw Error();
        for (const worker of row.assignmentWorkers) {
          const name = worker.name.toLowerCase();
          if (ids.has(worker.id) || names.has(name) || rows.some(b => b.workspaceId === row.workspaceId &&
              (b.agentId === worker.id || b.agentName.toLowerCase() === name))) throw Error();
          ids.add(worker.id);
          names.add(name);
        }
      }
      if (row.wakeLedgerCounts && (row.mode !== "observe" || !row.wakeSubscriptionIds?.length)) throw Error();
      if (row.wakeStatusBrief && (!row.wakeLedgerCounts || !row.workflow || row.workerPilot)) throw Error();
      if (row.coalescePrEdits && (row.mode !== "observe" || row.workflow !== "pulls" || !row.wakeSubscriptionIds?.length)) throw Error();
      if (row.workerPilot) {
        const pilot = row.repo==="AgentWorkforce/relay-control" ? ["relay-control","pulls"] :
          row.repo==="AgentWorkforce/relay-app" ? ["relay-app","branches"] : undefined;
        if (!pilot || row.mode!=="observe" || !row.wakeSubscriptionIds?.length || row.slackChannelIds.length ||
            row.workflow!==pilot[1] || row.agentName!=="gpt-repo-"+pilot[0]+"-shepherd" ||
            row.workerPilot.workers.some(worker=>rows.some(other=>other.agentId===worker.id || other.agentName===worker.name)))
          throw Error();
      }
      if (row.mode === "observe" && row.targets.length) throw Error();
      if (row.wakeSubscriptionIds && row.automationIdentityIds.length) throw Error();
      if (row.wakeOnlyIdentityId && (!row.wakeSubscriptionIds || (row.mode !== "observe" && !row.writerEpoch))) throw Error();
      const ids = [row.identityId, ...row.automationIdentityIds, row.participantId];
      if (row.wakeOnlyIdentityId) ids.push(row.wakeOnlyIdentityId);
      for (const key of [...(row.wakeSubscriptionIds ?? []),...ids.map(value => value.toLowerCase()),
        row.workspaceId+":name:"+row.agentName.toLowerCase(), row.workspaceId+":agent:"+row.agentId,
        row.workspaceId.toLowerCase()+":repo:"+row.repoId,row.workspaceId+":slug:"+row.repo.toLowerCase()]) {
        if (used.has(key)) throw Error();
        used.add(key);
      }
    }
    return rows;
  } catch { throw new Error("Invalid or overlapping SELFHOST_REPO_SHEPHERDS configuration"); }
}

export function assigned(rows: readonly ShepherdBinding[], oauth: McpOAuthConnection, i: ChatIdentity | null) {
  const { grantId, principal } = oauth.access;
  return i && rows.find(b => b.workspaceId === principal.workspaceId && b.userId === principal.userId &&
    b.grantId === grantId && b.participantId === i.participant_id &&
    b.agentId === i.agent_remote_id && b.agentName === i.agent_name &&
    (b.identityId === i.id || b.automationIdentityIds.includes(i.id)));
}
