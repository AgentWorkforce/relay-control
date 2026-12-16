import { createHash } from "node:crypto";
import { SHARE_ANALYSIS_ALLOWLIST } from "./share-analysis-allowlist.js";

type RecordValue = Record<string, unknown>;
const record = (value: unknown): value is RecordValue => !!value && typeof value === "object" && !Array.isArray(value);

/** Explicit identifiers discovered in foreign-session metadata or evidence. */
export function foreignSessionIds(value: unknown, ownSessionId: string): Set<string> {
  const found = new Set<string>();
  const visit = (item: unknown): void => {
    if (Array.isArray(item)) { for (const entry of item) visit(entry); return; }
    if (!record(item)) return;
    for (const [key, entry] of Object.entries(item)) {
      if (/^(?:sessionId|parentSessionId|childSessionId|relatedSessionId)$/i.test(key) && typeof entry === "string" && entry !== ownSessionId) {
        found.add(entry);
      } else if (/^(?:childSessionIds|relatedSessionIds)$/i.test(key) && Array.isArray(entry)) {
        for (const id of entry) if (typeof id === "string" && id !== ownSessionId) found.add(id);
      }
      visit(entry);
    }
  };
  visit(value);
  return found;
}

/** A second egress barrier: ingest scrubs strings individually and cannot see assembled secrets. */
export function redactShareText(value: string, foreignIds: ReadonlySet<string> = new Set()): string {
  let text = value;
  for (const id of foreignIds) if (id) text = text.replaceAll(id, "[other session]");
  return text
    .replace(/\b(?:sh_(?:at|rt|wk|sr)_[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b/g, "[credential]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]{12,}/gi, "Bearer [credential]")
    .replace(/\b(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret)\s*[:=]\s*(?:["']?)[^\s"',;]+/gi, "[credential]")
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, "[credential]")
    .replace(/\b(?:https?:\/\/)[^\s/@:]+:[^\s/@]+@[^\s]+/gi, "[credential-bearing remote]")
    .replace(/\bhttps?:\/\/[^\s]+[?&](?:token|key|password|secret|auth)=[^\s&#]+/gi, "[credential-bearing remote]")
    .replace(/(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)[^\s"'<>]+/g, "[private path]")
    .replace(/\b(?:ses_|(?:(?:parent|child)[-_])?(?:session|thread|conversation|resume)[-_])[A-Za-z0-9_-]{6,}\b/gi, "[identifier]")
    .replace(/(^|[\s"'(])(?:~\/|\.\.?\/)?[A-Za-z0-9_.-]+\/(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+(?=$|[\s"'),;])/gm, "$1[private path]")
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi, "[identifier]");
}

export type ShareEvent = {
  eventId: string; ts: string; source: string; type?: string; kind?: string;
  role?: string; actorRole?: string; content?: string | null; contentTruncated?: boolean;
  toolName?: string; toolStatus?: string; messageId?: string; toolUseId?: string;
};

const opaqueId = (value: string): string => createHash("sha256").update(value).digest("hex").slice(0, 32);

function privateIdentifiers(value: RecordValue): Set<string> {
  const identifiers = new Set<string>();
  for (const key of ["machineId", "userId", "projectId", "nativeResumeId", "resumeId", "parentSessionId", "childSessionId", "repositoryRemote"] as const) {
    if (typeof value[key] === "string" && value[key]) identifiers.add(value[key] as string);
  }
  return identifiers;
}

/** Only fields the shared transcript may render cross-org; everything else is discarded. */
export function projectShareEvent(value: unknown, identity: { sessionId: string; source: string }, foreignIds: ReadonlySet<string>): ShareEvent | null {
  if (!record(value) || typeof value.eventId !== "string" || typeof value.ts !== "string" || !Number.isFinite(Date.parse(value.ts))) return null;
  if (value.sessionId !== undefined && value.sessionId !== identity.sessionId) return null;
  if (value.source !== undefined && value.source !== identity.source) return null;
  const blocked = new Set([...foreignIds, ...privateIdentifiers(value)]);
  const result: ShareEvent = { eventId: opaqueId(value.eventId), ts: value.ts, source: identity.source };
  for (const key of ["type", "kind", "role", "actorRole", "toolName", "toolStatus"] as const) {
    if (typeof value[key] === "string") result[key] = redactShareText(value[key] as string, blocked);
  }
  if (typeof value.content === "string") result.content = redactShareText(value.content, blocked);
  else if (value.content === null) result.content = null;
  if (typeof value.contentTruncated === "boolean") result.contentTruncated = value.contentTruncated;
  for (const key of ["messageId", "toolUseId"] as const) {
    if (typeof value[key] === "string") result[key] = opaqueId(value[key] as string);
  }
  return result;
}

export type ShareSummary =
  | { status: "ready"; summary: string; model: string; builtAt: string }
  | { status: "empty" | "unavailable" };

export function projectShareSummary(value: unknown, foreignIds: ReadonlySet<string>, ownSessionId?: string): ShareSummary {
  if (!record(value)) return { status: "unavailable" };
  if (ownSessionId && foreignSessionIds(value, ownSessionId).size > 0) return { status: "unavailable" };
  if (value.status === "empty") return { status: "empty" };
  if (value.status !== "ready" || typeof value.summary !== "string" || !value.summary.trim() ||
      typeof value.model !== "string" || !value.model.trim() ||
      typeof value.builtAt !== "string" || !Number.isFinite(Date.parse(value.builtAt))) return { status: "unavailable" };
  return { status: "ready", summary: redactShareText(value.summary, foreignIds),
    model: redactShareText(value.model, foreignIds), builtAt: value.builtAt };
}

/**
 * A full Pipeline analysis has derived metrics and model claims. If any source
 * evidence belongs to another session, suppress the whole result: removing a
 * reference alone cannot prove those derived statements remain accurate.
 */
export function projectShareAnalysis(value: unknown, identity: { sessionId: string; source: string }): { status: "ready"; result: RecordValue } | { status: "empty" | "unavailable" } {
  if (value === null) return { status: "empty" };
  if (!record(value) || !record(value.analysis) || value.analysis.sessionId !== identity.sessionId || value.analysis.source !== identity.source) {
    return { status: "unavailable" };
  }
  const foreign = foreignSessionIds(value, identity.sessionId);
  if (foreign.size > 0) return { status: "unavailable" };
  // Schema-derived allow-list, applied recursively before any value reaches a
  // recipient. Future Pipeline fields cannot silently cross this boundary.
  const allow = (item: unknown, rule: unknown): unknown => {
    if (rule === true) {
      if (item === null || typeof item === "number" || typeof item === "boolean") return item;
      return typeof item === "string" ? redactShareText(item) : undefined;
    }
    if (Array.isArray(rule)) return Array.isArray(item) ? item.map(entry => allow(entry, rule[0])) : undefined;
    if (!record(rule) || !record(item)) return undefined;
    return Object.fromEntries(Object.entries(rule).flatMap(([key, child]) => {
      if (!Object.hasOwn(item, key)) return [];
      const projected = allow(item[key], child);
      return projected === undefined ? [] : [[key, projected]];
    }));
  };
  const clone = allow(value, SHARE_ANALYSIS_ALLOWLIST) as RecordValue;
  if (!record(clone) || !record(clone.analysis)) return { status: "unavailable" };
  const analysis = clone.analysis as RecordValue;
  const evidence = analysis.evidence;
  if (record(evidence) && Array.isArray(evidence.references)) {
    const referenceIds = new Map<string, string>();
    const rawEvidence = (value.analysis as RecordValue).evidence as RecordValue;
    if (!record(rawEvidence) || !Array.isArray(rawEvidence.references) || rawEvidence.references.length !== evidence.references.length) {
      return { status: "unavailable" };
    }
    for (const ref of rawEvidence.references) {
      if (!record(ref) || typeof ref.id !== "string" || ref.sessionId !== identity.sessionId ||
          (ref.source !== undefined && ref.source !== identity.source) ||
          typeof ref.kind !== "string" || typeof ref.summary !== "string" ||
          (ref.detail !== null && typeof ref.detail !== "string") ||
          (ref.at !== null && typeof ref.at !== "string") || typeof ref.truncated !== "boolean") {
        return { status: "unavailable" };
      }
      referenceIds.set(ref.id, opaqueId(ref.id));
    }
    evidence.references = (evidence.references as RecordValue[]).map((ref) => ({
      id: referenceIds.get(ref.id as string), kind: ref.kind,
      at: ref.at, summary: redactShareText(ref.summary as string, foreign),
      detail: typeof ref.detail === "string" ? redactShareText(ref.detail, foreign) : null,
      truncated: ref.truncated, isError: ref.isError ?? null,
      toolCallId: typeof ref.toolCallId === "string" ? opaqueId(ref.toolCallId) : null,
    }));
    let unsupportedClaim = false;
    const rewriteClaims = (item: unknown): unknown => {
      if (Array.isArray(item)) return item.map(rewriteClaims);
      if (!record(item)) return item;
      return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key,
        key === "evidenceIds" && Array.isArray(entry)
          ? entry.map(id => {
              const mapped = typeof id === "string" ? referenceIds.get(id) : null;
              if (!mapped) unsupportedClaim = true;
              return mapped;
            }).filter(Boolean)
          : key === "triggerEvidenceId" && typeof entry === "string"
            ? referenceIds.get(entry) ?? (unsupportedClaim = true, null)
          : (key === "supersededBy" || key === "id") && typeof entry === "string"
            ? opaqueId(entry)
          : rewriteClaims(entry)]));
    };
    clone.analysis = rewriteClaims(analysis);
    if (unsupportedClaim) return { status: "unavailable" };
  } else {
    return { status: "unavailable" };
  }
  const projected = clone.analysis as RecordValue;
  if (record(projected.metrics) && Array.isArray(projected.metrics.filesChanged)) {
    for (const file of projected.metrics.filesChanged) if (record(file) && typeof file.path === "string") file.path = "[file]";
  }
  const scrub = (item: unknown): unknown => {
    if (typeof item === "string") return redactShareText(item, foreign);
    if (Array.isArray(item)) return item.map(scrub);
    if (!record(item)) return item;
    return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key, scrub(entry)]));
  };
  return { status: "ready", result: scrub(clone) as RecordValue };
}
