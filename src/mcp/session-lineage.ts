import { z } from "zod";
import { SESSION_GRAPH_RELATIONSHIPS, sessionGraphKey, recordedReplayToolId } from "./session-lineage-contracts.js";

const id = z.string().min(1).max(512);
const source = z.string().min(1).max(128);
const nullableText = z.string().max(4096).nullable().optional();
const RelationshipSchema = z.object({
  relationshipUid: id,
  parentSessionId: id,
  childSessionId: id.nullable(),
  relationship: z.string().max(128),
  source: source.optional(),
  workspaceId: id.optional(),
  childAgentName: nullableText,
  childAgentType: nullableText,
  spawnedAt: z.string().max(64).nullable().optional(),
  evidenceKind: nullableText,
  evidenceRef: nullableText,
  toolUseId: z.string().min(1).max(1024).nullable().optional(),
});
const CatalogSchema = z.object({
  workspaceId: id, source, sessionId: id,
  parents: z.array(RelationshipSchema).max(200),
  children: z.array(RelationshipSchema).max(200),
  truncated: z.boolean().optional(),
});
// Replay metadata is optional enrichment, never a reason to reject a transcript.
const ReplayIdSchema = z.unknown().optional();
const ProbeSchema = z.object({
  sessionId: id,
  events: z.array(z.object({ sessionId: id, source, eventId: z.string().min(1).max(1024).optional(),
    toolUseId: ReplayIdSchema, tool_use_id: ReplayIdSchema, callId: ReplayIdSchema, call_id: ReplayIdSchema, toolCallId: ReplayIdSchema, tool_call_id: ReplayIdSchema, toolCalls: z.unknown().optional(),
  })).min(1).max(100),
});
export const SessionLineageSchema = z.object({
  coverage: z.enum(["complete", "partial", "unavailable"]),
  nodes: z.array(z.object({ source, session_id: id })).max(20),
  relationships: z.array(z.object({
    relationship_id: id, source, parent_session_id: id, child_session_id: id,
    relationship: z.enum(SESSION_GRAPH_RELATIONSHIPS),
    spawned_at: z.string().max(64).nullable(),
    evidence_kind: z.string().max(4096).nullable(),
    evidence_ref: z.string().max(4096).nullable(),
    tool_use_id: z.string().min(1).max(1024).nullable(),
  })).max(100),
});

/**
 * Bounded connected-component traversal. Catalog membership alone grants no access:
 * an attested exact transcript probe must succeed for BOTH endpoints before any
 * relationship or identifier is released. The supplied reader enforces workspace
 * authorization, attestation, response-size limits and Reader privacy fences.
 * Failed/limited reads reveal only partial coverage, never hidden ids or counts.
 */
export async function readSessionLineage({ workspaceId, source: provider, sessionId, read }: {
  workspaceId: string; source: string; sessionId: string;
  read: (path: string) => Promise<unknown>;
}): Promise<z.infer<typeof SessionLineageSchema>> {
  const nodes = new Map<string, { source: string; session_id: string }>();
  const replayIds = new Map<string, Map<string, string>>();
  const edges = new Map<string, z.infer<typeof RelationshipSchema>>();
  const conflicts = new Set<string>();
  const pending = [sessionId];
  const scheduled = new Set(pending);
  let partial = false;
  let rootLoaded = false;
  const started = Date.now();
  const counts = {verified: 0, rejected_probe: 0, rejected_catalog: 0, identity_mismatch: 0,
    truncated: 0, limit_sessions: 0, limit_edges: 0, deadline: 0, conflicts: 0};
  // At most 20 exact catalog/probe pairs, 100 returned edges and 8 seconds of
  // scheduling. Each upstream read also has the transport's bounded timeout.
  while (pending.length && Date.now() - started < 8_000) {
    const batch = pending.splice(0, 4);
    const outcomes = await Promise.allSettled(batch.map(async (current) => {
      const params = new URLSearchParams({ source: provider, workspace: workspaceId });
      const base = `/v1/sessions/${encodeURIComponent(current)}`;
      const probe = await (async () => {
        try { return ProbeSchema.parse(await read(`${base}/events?${params}&limit=50&order=desc&maxContent=100&includeMessageId=true`)); }
        catch (error) { counts.rejected_probe++; throw error; }
      })();
      if (probe.sessionId !== current || probe.events.some(event => event.sessionId !== current || event.source !== provider)) {
        counts.identity_mismatch++;
        throw new Error("Session identity mismatch");
      }
      const catalog = await (async () => {
        try { return CatalogSchema.parse(await read(`${base}/catalog?${params}`)); }
        catch (error) { counts.rejected_catalog++; throw error; }
      })();
      if (catalog.workspaceId !== workspaceId || catalog.source !== provider || catalog.sessionId !== current) {
        counts.identity_mismatch++;
        throw new Error("Catalog identity mismatch");
      }
      return { current, catalog, probe };
    }));
    for (const outcome of outcomes) {
      if (outcome.status === "rejected") { partial = true; continue; }
      const { current, catalog, probe } = outcome.value;
      replayIds.set(current, new Map(probe.events.flatMap(event => {
        const recorded = recordedReplayToolId(event);
        const toolId = recorded && recorded.length <= 1024 ? recorded : null;
        return event.eventId && toolId ? [[event.eventId, toolId] as const] : [];
      })));
      counts.verified++;
      if (current === sessionId) rootLoaded = true;
      nodes.set(sessionGraphKey(provider, current), {source: provider, session_id: current});
      if (catalog.truncated !== false) { partial = true; counts.truncated++; }
      for (const edge of [...catalog.parents, ...catalog.children]) {
        if ((edge.source !== undefined && edge.source !== provider) ||
            (edge.workspaceId !== undefined && edge.workspaceId !== workspaceId) ||
            edge.parentSessionId === edge.childSessionId ||
            (edge.parentSessionId !== current && edge.childSessionId !== current)) { partial = true; continue; }
        if (!edge.childSessionId) { partial = true; continue; }
        if (edges.size >= 100 && !edges.has(edge.relationshipUid)) { partial = true; counts.limit_edges++; continue; }
        if (conflicts.has(edge.relationshipUid)) { partial = true; continue; }
        const existing = edges.get(edge.relationshipUid);
        if (existing && (existing.parentSessionId !== edge.parentSessionId || existing.childSessionId !== edge.childSessionId || existing.relationship !== edge.relationship ||
            (existing.toolUseId && edge.toolUseId && existing.toolUseId !== edge.toolUseId))) {
          // Conflicting catalog evidence is unavailable, never silently relabelled.
          partial = true; counts.conflicts++; conflicts.add(edge.relationshipUid); edges.delete(edge.relationshipUid); continue;
        }
        edges.set(edge.relationshipUid, {...edge,
          toolUseId: existing?.toolUseId ?? edge.toolUseId,
          evidenceRef: existing?.evidenceRef ?? edge.evidenceRef,
          evidenceKind: existing?.evidenceKind ?? edge.evidenceKind,
        });
        for (const related of [edge.parentSessionId, edge.childSessionId]) {
          if (scheduled.has(related)) continue;
          if (scheduled.size >= 20) { partial = true; counts.limit_sessions++; continue; }
          scheduled.add(related); pending.push(related);
        }
      }
    }
  }
  if (pending.length) { partial = true; counts.deadline++; }
  const relationships = [...edges.values()].flatMap(edge => {
    if (!edge.childSessionId || !nodes.has(sessionGraphKey(provider, edge.parentSessionId)) || !nodes.has(sessionGraphKey(provider, edge.childSessionId))) {
      partial = true; return [];
    }
    return [{
      relationship_id: edge.relationshipUid, source: provider,
      parent_session_id: edge.parentSessionId, child_session_id: edge.childSessionId,
      relationship: SESSION_GRAPH_RELATIONSHIPS.find(kind => kind === edge.relationship) ?? "unknown",
      spawned_at: edge.spawnedAt ?? null, evidence_kind: edge.evidenceKind ?? null,
      evidence_ref: edge.evidenceRef ?? null,
      // Only an exact recorded parent event reference correlates catalog and replay.
      tool_use_id: edge.toolUseId ?? (edge.evidenceRef ? replayIds.get(edge.parentSessionId)?.get(edge.evidenceRef) : undefined) ?? null,
    }];
  });
  // Nothing discovered through an unverified root is released.
  const log = counts.identity_mismatch ? console.warn : console.info;
  log("[shared-sessions-mcp] Lineage read", {...counts, durationMs: Math.max(0, Date.now() - started)});
  return rootLoaded ? { coverage: partial ? "partial" : "complete", nodes: [...nodes.values()], relationships }
    : { coverage: "unavailable", nodes: [], relationships: [] };
}
