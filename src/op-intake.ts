import { createHash } from "node:crypto";
import { z } from "zod";
import { secureEqual } from "./crypto.js";

export const enrollmentPath = "/internal/v1/op-runtime-enrollments/resolve";
export const verifierPath = "/internal/v1/credential-intake/verify";
const ref = z.string().regex(/^[!-~]{1,255}$/);
const actor = z.string().regex(/^[0-9]{6,32}$/);
const workspace = ref;
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const key = z.string().regex(/^[A-Za-z0-9_-]{43}$/).refine(v => Buffer.from(v, "base64url").toString("base64url") === v);
const timestamp = z.iso.datetime();
const enrollmentRequest = z.strictObject({
  purpose: z.literal("op-runtime-enrollment:resolve"),
  operation: z.enum(["enroll", "renew", "send"]),
  approved_enrollment_ref: ref, workspace_id: workspace, agent_id: actor,
  runtime_public_key: key, sender_incarnation_id: ref.nullable(),
}).refine(v => v.operation === "enroll" || v.sender_incarnation_id !== null);
const messageRequest = z.strictObject({ messageId: actor });
const binding = z.object({
  active: z.literal(true), principalType: z.literal("person"), enrollmentFamily: ref, ownerId: ref, appWorkspaceId: z.uuid(), workspaceId: workspace,
  agentId: actor, runtimeKey: key, enrollmentRef: ref, revision: ref, logicalRuntimeId: ref,
  translatorId: ref.nullable(), epoch: ref.nullable(), validFrom: timestamp, validUntil: timestamp,
});
const observation = z.object({
  status: z.literal("bound"), purpose: z.literal("op-credential-intake.v3"), message_id: actor,
  workspace_id: workspace, agent_id: actor, registration_epoch: ref, approved_enrollment_ref: ref,
  logical_runtime_id: ref, accepted_at: timestamp, original_proof_sha256: digest, accepted_request_sha256: digest,
  content: z.object({ accepted_text_sha256: digest, current_text_sha256: digest, unchanged: z.boolean() }),
  current: z.object({ local_observed_at: timestamp, local_epoch_active: z.boolean(), retired_at: timestamp.nullable(),
    enrollment_revision: ref, observed_at: timestamp, valid_until: timestamp }),
});

const profileRequest = z.object({
  provider: z.literal("onepassword"), profile: z.string().regex(/^[a-z][a-z0-9-]{2,63}$/),
  targetHostId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$/), grantMinutes: z.number().int().positive(),
});
const scope = z.object({
  active: z.literal(true), orderingQualified: z.literal(true), environment: z.enum(["development", "test"]),
  ownerId: ref, appWorkspaceId: z.uuid(), workspaceId: workspace, agentId: actor, hostId: ref,
  epoch: ref, enrollmentRevision: ref, profile: ref, maxGrantMinutes: z.number().int().min(1).max(60),
  validFrom: timestamp, validUntil: timestamp,
});

type Purpose = "op-runtime-enrollment:resolve" | "credential-intake:verify";
export interface OpAuthority {
  // Dedicated service credentials only. Each secret identifies one caller and purpose.
  callers: readonly { caller: "engine" | "gate" | "broker"; purpose: Purpose; audience: string; token: string }[];
  // Return current operator-approved records including canonical person/app-to-Relay mapping.
  enrollment(ref: string, operation: "enroll" | "renew" | "send"): Promise<unknown>;
  observeMessage(id: string): Promise<unknown>;
  readMessage(id: string): Promise<{ id: string; actor: string; workspace: string; text: string } | null>;
  // Re-read canonical enrollment and grant together, including ordering and exact profile scope
  // derived from the independently read text. Return null if that ordering cannot be qualified.
  authorizeMessage(input: { messageId: string; enrollmentRef: string; workspaceId: string; agentId: string; epoch: string; revision: string; acceptedAt: string; observedAt: string; localObservedAt: string; profile: string }): Promise<{
    enrollment: unknown; grant: unknown;
  } | null>;
}

export function authenticatedCaller(authority: OpAuthority, path: string, origin: string, header?: string) {
  const purpose = path === enrollmentPath ? "op-runtime-enrollment:resolve" : "credential-intake:verify";
  const matches = authority.callers.filter(c => c.token.length >= 32 && secureEqual(header ?? "", "Bearer " + c.token));
  if (matches.length !== 1 || (path !== verifierPath && path !== enrollmentPath)) return false;
  const c = matches[0];
  return !!c && origin.startsWith("https://") && c.audience === origin && c.purpose === purpose &&
    (path === enrollmentPath ? c.caller === "engine" || c.caller === "gate" : c.caller === "broker");
}

const denied = { status: 403, body: { error: "op_authority_denied" } };
const invalid = { status: 400, body: { error: "invalid_request" } };
export const unavailable = { status: 503, body: { error: "op_authority_unavailable" } };

export async function decideOpRequest(path: string, body: unknown, authority: OpAuthority, clock = Date.now) {
  if (path === enrollmentPath) {
    const parsed = enrollmentRequest.safeParse(body);
    if (!parsed.success) return invalid;
    const q = parsed.data;
    const record = binding.safeParse(await authority.enrollment(q.approved_enrollment_ref, q.operation));
    if (!record.success) return denied;
    const b = record.data;
    const now = clock();
    const end = Math.min(now + 60_000, Date.parse(b.validUntil));
    if (b.enrollmentRef !== q.approved_enrollment_ref || b.workspaceId !== q.workspace_id || b.agentId !== q.agent_id ||
        b.runtimeKey !== q.runtime_public_key || b.epoch !== q.sender_incarnation_id ||
        now < Date.parse(b.validFrom) || now >= end) return denied;
    return { status: 200, body: { active: true, enrollment_ref: b.enrollmentRef, revision: b.revision,
      workspace_id: b.workspaceId, agent_id: b.agentId, logical_runtime_id: b.logicalRuntimeId,
      runtime_public_key: b.runtimeKey, allowed_translator_id: b.translatorId,
      observed_at: new Date(now).toISOString(), valid_until: new Date(end).toISOString() } };
  }
  const parsed = messageRequest.safeParse(body);
  if (path !== verifierPath || !parsed.success) return invalid;
  const { messageId } = parsed.data;
  const obs = observation.safeParse(await authority.observeMessage(messageId));
  if (!obs.success || obs.data.message_id !== messageId) return denied;
  const o = obs.data;
  const accepted = o.content.accepted_text_sha256;
  if (!o.current.local_epoch_active || o.current.retired_at !== null || !o.content.unchanged || accepted !== o.content.current_text_sha256) return denied;
  const m = await authority.readMessage(messageId);
  if (!m || m.id !== messageId || m.actor !== o.agent_id || m.workspace !== o.workspace_id ||
      createHash("sha256").update(m.text, "utf8").digest("hex") !== accepted) return denied;
  let intent: unknown;
  try {
    intent = JSON.parse(m.text.trim().replace(/^```(?:json)?\s*\n([\s\S]*)\n```$/, "$1").trim());
  } catch { return denied; }
  const profile = profileRequest.safeParse(intent);
  if (!profile.success) return denied;
  const grant = await authority.authorizeMessage({ messageId, enrollmentRef: o.approved_enrollment_ref, workspaceId: o.workspace_id,
    agentId: o.agent_id, epoch: o.registration_epoch, revision: o.current.enrollment_revision, acceptedAt: o.accepted_at, observedAt: o.current.observed_at, localObservedAt: o.current.local_observed_at, profile: profile.data.profile });
  if (!grant) return denied;
  const scoped = scope.safeParse(grant.grant);
  if (!scoped.success) return denied;
  const g = scoped.data;
  const record = binding.safeParse(grant.enrollment);
  if (!record.success) return denied;
  const b = record.data;
  const now = clock();
  const acceptedAt = Date.parse(o.accepted_at);
  const observed = Date.parse(o.current.observed_at);
  const local = Date.parse(o.current.local_observed_at);
  const end = Math.min(now + 60_000, observed + 60_000, local + 60_000, Date.parse(o.current.valid_until),
    Date.parse(g.validUntil), Date.parse(b.validUntil));
  if (g.ownerId !== b.ownerId || g.appWorkspaceId !== b.appWorkspaceId || g.workspaceId !== b.workspaceId ||
      g.agentId !== b.agentId || g.epoch !== b.epoch || g.enrollmentRevision !== b.revision ||
      g.hostId !== b.logicalRuntimeId || g.hostId !== profile.data.targetHostId || g.profile !== profile.data.profile ||
      g.maxGrantMinutes < profile.data.grantMinutes || Date.parse(g.validFrom) > now) return denied;
  if (b.enrollmentRef !== o.approved_enrollment_ref || b.workspaceId !== o.workspace_id || b.agentId !== o.agent_id ||
      b.revision !== o.current.enrollment_revision || b.logicalRuntimeId !== o.logical_runtime_id ||
      b.epoch !== o.registration_epoch || Date.parse(b.validFrom) > acceptedAt || acceptedAt > local ||
      local > now || observed > now || end <= now) return denied;
  return { status: 200, body: { messageId, agentId: b.agentId, workspaceId: b.workspaceId, ownerId: b.ownerId,
    hostId: b.logicalRuntimeId, registrationEpoch: b.epoch, taskId: "relay:" + messageId,
    acceptedTextSha256: accepted, validUntil: new Date(end).toISOString() } };
}

// Observer metadata is small; the separate DM envelope has a larger, still bounded
// budget for UTF-8 request text. These are byte limits on the decoded HTTP body,
// independent of Content-Length (which may be missing or describe compressed bytes).
const observerBodyLimit = 64 * 1024;
const messageBodyLimit = 256 * 1024;

async function readEvidenceJson(response: Response, limit: number): Promise<unknown> {
  if (Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel().catch(() => {});
    throw new Error("OP observer unavailable");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("OP observer unavailable");
  try {
    // One fixed-size buffer also bounds bookkeeping for very small/empty chunks.
    const body = Buffer.alloc(limit);
    let bytes = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      // Refuse before retaining the chunk or decoding/parsing any JSON.
      if (value.byteLength > limit - bytes) {
        await reader.cancel().catch(() => {});
        throw new Error("OP observer unavailable");
      }
      body.set(value, bytes);
      bytes += value.byteLength;
    }
    return JSON.parse(body.subarray(0, bytes).toString("utf8"));
  } catch {
    // Parse and stream errors can contain upstream data; never propagate them.
    throw new Error("OP observer unavailable");
  } finally {
    reader.releaseLock();
  }
}

// Each client is pinned to one Engine origin, workspace and broker actor. The original
// message API exposes the workspace-bound DM channel, not a workspace_id on the row.
export function engineEvidenceClient(config: {
  origin: string; workspaceId: string; brokerAgentId: string; observerToken: string;
}, fetchImpl: typeof fetch = fetch): Pick<OpAuthority, "observeMessage" | "readMessage"> {
  const origin = new URL(config.origin);
  if (origin.protocol !== "https:" || origin.origin !== config.origin || !workspace.safeParse(config.workspaceId).success ||
      !actor.safeParse(config.brokerAgentId).success || !config.observerToken || /\s/.test(config.observerToken)) {
    throw new Error("invalid OP observer configuration");
  }
  async function get(id: string, suffix: string) {
    if (!actor.safeParse(id).success) return null;
    const res = await fetchImpl(new URL("/v1/messages/" + id + suffix, origin), {
      headers: { Authorization: "Bearer " + config.observerToken, Accept: "application/json" },
      redirect: "error", signal: AbortSignal.timeout(5000),
    });
    if ([403, 404, 410].includes(res.status)) {
      await res.body?.cancel().catch(() => {});
      return null;
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      throw new Error("OP observer unavailable");
    }
    const body = await readEvidenceJson(res, suffix ? observerBodyLimit : messageBodyLimit);
    if (body === null) throw new Error("OP observer unavailable");
    return body;
  }
  return {
    async observeMessage(id) {
      const raw = await get(id, "/sender-incarnation");
      if (raw === null) return null;
      const result = z.object({ ok: z.literal(true), data: z.union([observation, z.object({ status: z.literal("unknown") })]) }).safeParse(raw);
      if (!result.success) throw new Error("OP observer unavailable");
      if (result.data.data.status === "bound" && result.data.data.workspace_id !== config.workspaceId) return null;
      return result.data.data;
    },
    async readMessage(id) {
      const raw = await get(id, "");
      if (raw === null) return null;
      const result = z.object({ ok: z.literal(true), data: z.object({
        id: actor, agent_id: actor, channel_id: ref, text: z.string(),
      }) }).safeParse(raw);
      if (!result.success) throw new Error("OP message read unavailable");
      const row = result.data.data;
      const pair = [row.agent_id, config.brokerAgentId].sort().join(":");
      const channel = "dmch_" + createHash("sha256").update(config.workspaceId + ":" + pair).digest("hex").slice(0, 24);
      if (row.id !== id || row.agent_id === config.brokerAgentId || row.channel_id !== channel) return null;
      return { id, actor: row.agent_id, workspace: config.workspaceId, text: row.text };
    },
  };
}
