// Fence-authority marker provisioning for NEW organizations
// (AgentWorkforce/relayhistory-pipeline#627).
//
// The pipeline's ingest edge admits an organization's direct uploads only
// once its per-org marker `<keyRoot>/.ledger/fence-authority/<org>.json`
// exists (ledger-s3.ts requireFenceAuthority). For an existing organization
// that marker is written by the protected backlog-ops `marker-execute` run,
// after the backfills prove the SQL ledger is mirrored into S3. Control writes
// a NEW organization's marker while it creates the organization: inside the
// creating transaction, after the INSERT and before COMMIT.
//
// Why that is the empty-ledger proof, with writers excluded through
// publication: Control mints the id (randomUUID) and the INSERT just proved it
// unused. Until COMMIT the id exists only in this transaction, so no member,
// desktop, upload credential, privacy journal, legacy HTTP admission, queue
// message, erase or reset can name it: no SQL ledger row and no queued work
// for it can exist, and none can appear before the marker is published.
// Control has no access to the pipeline's SQL ledger and does not need it.
//
// Fail closed, never overwrite, in this order:
// 1. Existing authority at the key is verified, never replaced: a valid
//    marker for the org is `present`, anything else skips (left alone).
// 2. Any object, old version or delete marker under `<keyRoot>/<org>/`,
//    `<keyRoot>/.admission-inbox/<org>/` or `<keyRoot>/.upload-inbox/<org>/`
//    skips: the id is not fresh after all.
// 3. The deployment-wide stop `.ledger/fence-authority/.stop.json`, present in
//    any form, skips.
// 4. `rearmSweeper: "live"` must be PROVEN, exactly as the pipeline's marker
//    tool proves it: a fresh, clean, full pass receipt of the expected sweeper
//    (protected config, never the store) in the org's own scope or `.all`
//    (src/history-upload/rearm-receipt.ts), its age re-judged at the clock
//    reading the doc carries. Control only READS receipts; it never writes
//    under `.ledger/rearm-sweeper/`.
// 5. Create-only PUT (If-None-Match: *), SSE-KMS naming the bucket's key,
//    then read back and compared byte for byte.
//
// Any skip or failure BEFORE the PUT commits the organization without a
// marker: it stays gated (admission refuses fence_authority_missing) and
// takes the protected manual process, as every organization does today. A
// PUT whose result is unknown (a timeout, a 5xx, an unreadable or mismatched
// readback, an unexplained lost race) is `uncertain` and ABORTS the creation:
// the write might still land after COMMIT, when writers could exist, so the
// id must never be committed. An orphaned marker for an uncommitted id
// authorizes nothing: no organization, member or writer can ever hold that
// id. Only the four creation paths call this; imported and existing
// organizations never do.
//
// What remains a deployment attestation (as in the protected run's ATTEST
// clause), checked by the pipeline owners before the flag is turned on, not
// by this code: controlMirror "on" (INGEST_S3_FENCE_MIRROR on in every
// serving Worker) and workerHttpAdmission "off" for new orgs (the Worker's
// legacy HTTP admission refuses an org that has a marker:
// INGEST_HTTP_ADMISSION_STOPPED_BY_MARKER live everywhere). See
// docs/sessions-read-api.md, "New-organization fence authority".
import { DefaultAwsCredentialProvider, encodeRfc3986, signV4, sha256Hex, type AwsCredentialProvider } from "../aws/sigv4.js";
import { ADMISSION_INBOX_NAMESPACE, assertTenantSegment, UPLOAD_INBOX_NAMESPACE } from "./credentials.js";
import { freshSweeperPass, rearmReceiptAge, RECEIPT_READ_MAX_BYTES, type ReceiptReader, type RearmPassExpectation } from "./rearm-receipt.js";

/** Pin: relayhistory-pipeline src/session-ingest/ledger-s3.ts orgFenceAuthorityKey @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500 */
export const orgFenceAuthorityKey = (keyRoot: string, orgId: string) => `${keyRoot}/.ledger/fence-authority/${orgId}.json`;
/** Pin: relayhistory-pipeline src/session-ingest/ledger-s3.ts fenceAuthorityStopKey @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500 */
export const fenceAuthorityStopKey = (keyRoot: string) => `${keyRoot}/.ledger/fence-authority/.stop.json`;

/** Pin: relayhistory-pipeline src/session-ingest/ledger-s3.ts OrgFenceAuthorityDoc @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500 */
export interface OrgFenceAuthorityDoc {
  v: 1;
  fenceBackfill: "complete";
  revisionBackfill: "complete";
  ownershipBackfill: "complete";
  controlMirror: "on";
  rearmSweeper: "live";
  revisionLayout: "4096";
  workerHttpAdmission: "off";
  writtenAtMs: number;
  orgId: string;
}

/**
 * The exact doc, in the pipeline's key order.
 * Pin: relayhistory-pipeline src/session-ingest/fence-authority-marker.ts orgMarkerDoc @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500
 */
export function orgMarkerDoc(orgId: string, writtenAtMs: number): OrgFenceAuthorityDoc {
  return {
    v: 1, fenceBackfill: "complete", revisionBackfill: "complete", ownershipBackfill: "complete", controlMirror: "on",
    rearmSweeper: "live", revisionLayout: "4096", workerHttpAdmission: "off", writtenAtMs, orgId,
  };
}

const AUTHORITY_FIELDS = ["v", "fenceBackfill", "revisionBackfill", "ownershipBackfill", "controlMirror", "rearmSweeper",
  "revisionLayout", "workerHttpAdmission", "writtenAtMs", "orgId"];

/**
 * A marker admission accepts for `orgId`.
 * Mirror of relayhistory-pipeline ledger-s3.ts validOrgFenceAuthority plus the claim's orgId check @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500
 */
export function validOrgMarkerFor(value: unknown, orgId: string): value is OrgFenceAuthorityDoc {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys = Object.keys(v);
  return keys.length === AUTHORITY_FIELDS.length && AUTHORITY_FIELDS.every((k) => Object.hasOwn(v, k))
    && v.v === 1 && v.fenceBackfill === "complete" && v.revisionBackfill === "complete" && v.ownershipBackfill === "complete"
    && v.controlMirror === "on" && v.rearmSweeper === "live" && v.revisionLayout === "4096" && v.workerHttpAdmission === "off"
    && typeof v.writtenAtMs === "number" && Number.isSafeInteger(v.writtenAtMs) && v.writtenAtMs > 0
    && typeof v.orgId === "string" && v.orgId === orgId;
}

/** The most a marker or stop read takes (the pipeline's MARKER_READ_MAX_BYTES). */
export const MARKER_READ_MAX_BYTES = 64 * 1024;

export type MarkerRead = { kind: "absent" } | { kind: "present"; bytes: Uint8Array } | { kind: "too_large" };

/** The three object-store operations provisioning needs. Every method throws on anything it cannot classify. */
export interface FenceAuthorityStore {
  /** The object, at most `maxBytes` (more is `too_large`). */
  get(key: string, maxBytes: number, signal: AbortSignal): Promise<MarkerRead>;
  /** Create-only PUT (If-None-Match: *): `exists` when an object is already at the key. */
  putCreateOnly(key: string, bytes: Uint8Array, signal: AbortSignal): Promise<"created" | "exists">;
  /** Whether any object version or delete marker exists under `prefix` (ends with `/`). */
  anyUnder(prefix: string, signal: AbortSignal): Promise<boolean>;
}

export class FenceAuthorityStoreError extends Error {
  constructor(readonly operation: "get" | "put" | "list", readonly status: number | null) {
    super(`fence authority store ${operation} failed${status === null ? "" : ` (${status})`}`);
    this.name = "FenceAuthorityStoreError";
  }
}

const REQUEST_TIMEOUT_MS = 3_000;

async function limitedBytes(response: Response, maxBytes: number): Promise<Uint8Array | null> {
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * Signed S3 requests against the history-upload (Locker) bucket, with the
 * process credentials Control already reads privacy journals with. Writes
 * are SSE-KMS naming the configured key when one is set (always on AWS).
 */
export class S3FenceAuthorityStore implements FenceAuthorityStore {
  #credentials: AwsCredentialProvider | null = null;

  constructor(
    private readonly options: {
      bucket: string;
      region: string;
      kmsKeyArn: string | null;
      credentials?: AwsCredentialProvider;
      /** Path-style requests to this origin (S3-compatible stores, tests). */
      endpoint?: string;
      fetchImpl?: typeof fetch;
      now?: () => Date;
      requestTimeoutMs?: number;
    },
  ) {}

  url(key: string | null, query?: Record<string, string>): URL {
    const path = key === null ? "" : key.split("/").map(encodeRfc3986).join("/");
    const url = this.options.endpoint
      ? new URL(`${this.options.endpoint.replace(/\/+$/, "")}/${this.options.bucket}/${path}`)
      : new URL(`https://${this.options.bucket}.s3.${this.options.region}.amazonaws.com/${path}`);
    for (const [k, v] of Object.entries(query ?? {})) url.searchParams.set(k, v);
    return url;
  }

  private async send(method: string, url: URL, signal: AbortSignal, body?: Uint8Array, headers?: Record<string, string>): Promise<Response> {
    const credentials = await (this.#credentials ??= this.options.credentials ?? new DefaultAwsCredentialProvider()).get();
    const payload = body ? Buffer.from(body) : "";
    const signed = signV4({
      method,
      url,
      region: this.options.region,
      service: "s3",
      body: payload,
      payloadHash: sha256Hex(payload),
      credentials,
      now: this.options.now?.() ?? new Date(),
      ...(headers ? { extraHeaders: headers } : {}),
    });
    return (this.options.fetchImpl ?? fetch)(url.toString(), {
      method,
      headers: signed,
      ...(body ? { body: Buffer.from(body) } : {}),
      signal: AbortSignal.any([signal, AbortSignal.timeout(this.options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS)]),
    });
  }

  async get(key: string, maxBytes: number, signal: AbortSignal): Promise<MarkerRead> {
    const response = await this.send("GET", this.url(key), signal);
    if (response.status === 404) {
      await response.body?.cancel().catch(() => undefined);
      return { kind: "absent" };
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw new FenceAuthorityStoreError("get", response.status);
    }
    const bytes = await limitedBytes(response, maxBytes);
    return bytes === null ? { kind: "too_large" } : { kind: "present", bytes };
  }

  async putCreateOnly(key: string, bytes: Uint8Array, signal: AbortSignal): Promise<"created" | "exists"> {
    const headers: Record<string, string> = { "content-type": "application/json", "if-none-match": "*" };
    if (this.options.kmsKeyArn) {
      headers["x-amz-server-side-encryption"] = "aws:kms";
      headers["x-amz-server-side-encryption-aws-kms-key-id"] = this.options.kmsKeyArn;
    }
    const response = await this.send("PUT", this.url(key), signal, bytes, headers);
    await response.body?.cancel().catch(() => undefined);
    if (response.status === 200) return "created";
    // 412 PreconditionFailed: an object is there. 409 ConditionalRequestConflict:
    // a concurrent conditional write on the key; the caller re-reads either way.
    if (response.status === 412 || response.status === 409) return "exists";
    throw new FenceAuthorityStoreError("put", response.status);
  }

  async anyUnder(prefix: string, signal: AbortSignal): Promise<boolean> {
    // ListObjectVersions, so a deleted object (a delete marker or an old
    // version) still counts as history.
    const response = await this.send("GET", this.url(null, { versions: "", prefix, "max-keys": "1" }), signal);
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw new FenceAuthorityStoreError("list", response.status);
    }
    const bytes = await limitedBytes(response, 256 * 1024);
    if (bytes === null) throw new FenceAuthorityStoreError("list", response.status);
    return listingHasHistory(decodeUtf8Strict(bytes), prefix);
  }
}

// ---- a strict, minimal XML reader for one ListObjectVersions body ----

type XmlElement = { name: string; attributes: Record<string, string>; children: XmlElement[]; text: string };

const XML_NAME = /^[A-Za-z_][A-Za-z0-9._:-]*/;
const XML_MAX_DEPTH = 16;
/** XML 1.0 `S`: only these four, never other Unicode spaces. */
const XML_SPACE = /^[ \t\r\n]$/;
/**
 * Anything outside XML 1.0 `Char` (#x9 | #xA | #xD | [#x20-#xD7FF] |
 * [#xE000-#xFFFD] | [#x10000-#x10FFFF]); with the `u` flag a lone surrogate
 * is its own code point and matches too.
 */
const XML_NOT_CHAR = /[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;
/**
 * XML 1.0 `XMLDecl` (2.8), narrowed: version exactly 1.0 (1.1 has other
 * character rules), encoding only UTF-8 (the bytes are decoded as UTF-8),
 * standalone yes or no, in that order, separated by `S` only.
 */
const XML_DECLARATION = new RegExp(
  "^<\\?xml"
  + "[ \\t\\r\\n]+version[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:\"1\\.0\"|'1\\.0')"
  + "(?:[ \\t\\r\\n]+encoding[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:\"[Uu][Tt][Ff]-8\"|'[Uu][Tt][Ff]-8'))?"
  + "(?:[ \\t\\r\\n]+standalone[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:\"(?:yes|no)\"|'(?:yes|no)'))?"
  + "[ \\t\\r\\n]*\\?>",
);

function xmlFail(): never {
  throw new FenceAuthorityStoreError("list", 200);
}

/** UTF-8 or refuse: a malformed byte never becomes U+FFFD, and a byte-order mark is kept (and then refused). */
function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return xmlFail();
  }
}

/** Trim XML whitespace (`S`) only. */
function xmlTrim(value: string): string {
  return value.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}

function xmlChar(code: number): boolean {
  return code === 0x9 || code === 0xa || code === 0xd || (code >= 0x20 && code <= 0xd7ff)
    || (code >= 0xe000 && code <= 0xfffd) || (code >= 0x10000 && code <= 0x10ffff);
}

/**
 * Character data (or an attribute value) with only the five predefined
 * entities and numeric references whose value is an XML 1.0 `Char`; anything
 * else refuses. Character data may not contain `]]>`.
 */
function xmlText(raw: string, kind: "text" | "attribute"): string {
  if (raw.includes("<") || (kind === "text" && raw.includes("]]>"))) xmlFail();
  return raw.replace(/&([^;]*);?/g, (match, ref: string) => {
    if (!match.endsWith(";")) xmlFail();
    const named: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: "\"", apos: "'" };
    if (Object.hasOwn(named, ref)) return named[ref]!;
    const code = /^#x[0-9A-Fa-f]{1,6}$/.test(ref) ? Number.parseInt(ref.slice(2), 16)
      : /^#[0-9]{1,7}$/.test(ref) ? Number(ref.slice(1)) : Number.NaN;
    if (!Number.isInteger(code) || !xmlChar(code)) xmlFail();
    return String.fromCodePoint(code);
  });
}

/**
 * Parses a whole document or throws: an optional XML declaration (strict
 * XML 1.0 grammar, first byte of the document), exactly one root element,
 * only whitespace after it. Every character, raw or by numeric reference,
 * must be an XML 1.0 `Char`. Elements, attributes, character data and the
 * predefined entities only: no comments, CDATA, processing instructions or
 * DOCTYPE. Every element must be closed by its own name.
 */
export function parseXmlStrict(input: string): XmlElement {
  if (XML_NOT_CHAR.test(input)) xmlFail();
  let at = 0;
  const rest = () => input.slice(at);
  const skipSpace = () => { while (at < input.length && XML_SPACE.test(input[at]!)) at++; };
  const declaration = XML_DECLARATION.exec(input);
  if (declaration) at = declaration[0].length;
  else if (input.startsWith("<?")) xmlFail();
  skipSpace();
  const element = (depth: number): XmlElement => {
    if (depth > XML_MAX_DEPTH || input[at] !== "<") xmlFail();
    at++;
    const name = XML_NAME.exec(rest())?.[0] ?? xmlFail();
    at += name.length;
    // Null prototype: an attribute named __proto__ (or constructor, toString...)
    // is an own key like any other, so it is seen, counted and refused.
    const attributes: Record<string, string> = Object.create(null) as Record<string, string>;
    for (;;) {
      const before = at;
      skipSpace();
      if (input.startsWith("/>", at)) {
        at += 2;
        return { name, attributes, children: [], text: "" };
      }
      if (input[at] === ">") {
        at++;
        break;
      }
      if (at === before) xmlFail(); // an attribute must follow whitespace
      const attribute = /^([A-Za-z_][A-Za-z0-9._:-]*)[ \t\r\n]*=[ \t\r\n]*(?:"([^"<]*)"|'([^'<]*)')/.exec(rest()) ?? xmlFail();
      if (Object.hasOwn(attributes, attribute[1]!)) xmlFail();
      attributes[attribute[1]!] = xmlText(attribute[2] ?? attribute[3] ?? "", "attribute");
      at += attribute[0].length;
    }
    const children: XmlElement[] = [];
    let text = "";
    for (;;) {
      if (at >= input.length) xmlFail();
      if (input.startsWith("</", at)) {
        at += 2;
        if (!input.startsWith(name, at)) xmlFail();
        at += name.length;
        skipSpace();
        if (input[at] !== ">") xmlFail();
        at++;
        return { name, attributes, children, text };
      }
      if (input.startsWith("<!", at) || input.startsWith("<?", at)) xmlFail();
      if (input[at] === "<") {
        children.push(element(depth + 1));
        continue;
      }
      const next = input.indexOf("<", at);
      if (next === -1) xmlFail();
      text += xmlText(input.slice(at, next), "text");
      at = next;
    }
  };
  const root = element(0);
  skipSpace();
  if (at !== input.length) xmlFail();
  return root;
}

/** The direct children a ListVersionsResult for a prefix-only, max-keys=1 request may carry. */
const LIST_VERSIONS_LEAVES = new Set(["Name", "Prefix", "KeyMarker", "VersionIdMarker", "NextKeyMarker", "NextVersionIdMarker", "MaxKeys", "IsTruncated"]);
const LIST_VERSIONS_ENTRIES = new Set(["Version", "DeleteMarker"]);

/**
 * Judge a ListObjectVersions body for `prefix`. The body must be well-formed
 * XML whose root is ListVersionsResult with only known direct children:
 * leaves (no attributes, no child elements) and Version or DeleteMarker
 * entries (self-closing ones included). It must echo exactly the requested
 * Prefix once and carry exactly one IsTruncated of true or false. Empty
 * (false) only then, with IsTruncated false and no entry; any entry, or
 * IsTruncated true, is history (true). Anything else throws: the caller then
 * sends nothing and the org stays gated.
 */
export function listingHasHistory(body: string, prefix: string): boolean {
  const root = parseXmlStrict(body);
  if (root.name !== "ListVersionsResult" || xmlTrim(root.text) !== "") xmlFail();
  if (Object.keys(root.attributes).some((name) => name !== "xmlns")) xmlFail();
  let entries = 0;
  const leaves = new Map<string, string[]>();
  for (const child of root.children) {
    if (LIST_VERSIONS_ENTRIES.has(child.name)) {
      entries++;
      continue;
    }
    if (!LIST_VERSIONS_LEAVES.has(child.name) || child.children.length > 0 || Object.keys(child.attributes).length > 0) xmlFail();
    leaves.set(child.name, [...(leaves.get(child.name) ?? []), child.text]);
  }
  const prefixes = leaves.get("Prefix") ?? [];
  if (prefixes.length !== 1 || prefixes[0] !== prefix) xmlFail();
  const truncated = leaves.get("IsTruncated") ?? [];
  if (truncated.length !== 1 || !["true", "false"].includes(xmlTrim(truncated[0]!))) xmlFail();
  return entries > 0 || xmlTrim(truncated[0]!) === "true";
}

/**
 * What happened, and what it means for the organization being created:
 *
 * Commit, marker in place (the org uploads with no manual step):
 * - `written`: our exact bytes are at the key, read back.
 * - `present`: a valid marker for the org was already there (verified, never replaced).
 *
 * Commit, NO marker (the org stays gated: the protected manual process):
 * - `skipped_invalid_present`: something other than a valid marker for the org is at the key (left alone).
 * - `skipped_not_empty`: an object, old version or delete marker exists under one of the org's prefixes.
 * - `skipped_stopped`: the deployment-wide stop is present.
 * - `skipped_sweeper`: no fresh pass receipt of the expected sweeper covers the org (`reason`: the refusal).
 * - `failed`: nothing was sent, or the PUT was definitively refused (a 4xx) and nothing is there.
 *
 * Abort the creation (the id is never committed, so no writer can ever hold it):
 * - `uncertain`: the PUT was sent and its result is unknown. It might still
 *   land later, after writers exist, so committing the org would be unsafe.
 */
export type ProvisionOutcome = "written" | "present" | "skipped_invalid_present" | "skipped_not_empty" | "skipped_stopped"
  | "skipped_sweeper" | "failed" | "uncertain";

/** Readback GETs after the PUT (a failed GET is retried; any answer is final). */
export const READBACK_ATTEMPTS = 3;
/** The budget before the PUT: it runs inside the creating transaction. */
export const PROVISION_DEADLINE_MS = 10_000;
/** The readback's own budget, so a slow PUT still gets read back before the transaction decides. */
export const READBACK_DEADLINE_MS = 6_000;

export type ProvisionLog = (event: { event: "history_upload.org_fence_authority"; outcome: ProvisionOutcome; organization_id: string; reason?: string }) => void;

const defaultLog: ProvisionLog = (event) => {
  const line = JSON.stringify(event);
  if (event.outcome === "written" || event.outcome === "present") console.log(line);
  else console.warn(line);
};

const parse = (bytes: Uint8Array): unknown => {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
};
const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const errorReason = (error: unknown) => error instanceof FenceAuthorityStoreError
  ? `${error.operation}${error.status === null ? "" : `_${error.status}`}`
  : error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError") ? "timeout" : "error";

export interface OrgFenceAuthorityRearm {
  /** The serving sweeper, from protected deployment config (never from the store). */
  expectation: RearmPassExpectation;
  /** A receipt's pass must have started and finished within this long before the write. */
  maxAgeMs: number;
}

export class OrgFenceAuthorityProvisioner {
  constructor(
    private readonly options: {
      store: FenceAuthorityStore;
      keyRoot: string;
      rearm: OrgFenceAuthorityRearm;
      now?: () => number;
      log?: ProvisionLog;
      readbackDelayMs?: number;
      deadlineMs?: number;
      readbackDeadlineMs?: number;
    },
  ) {}

  /**
   * Provision the marker of the organization the caller has just inserted
   * and not yet committed. Never throws: the caller decides with
   * commitAllowed (or provisionBeforeCommit does).
   */
  async provision(organizationId: string): Promise<ProvisionOutcome> {
    let outcome: ProvisionOutcome;
    let reason: string | undefined;
    try {
      ({ outcome, reason } = await this.#provision(organizationId));
    } catch (error) {
      // Only reads happen before the PUT, and the PUT's own errors are
      // handled in #provision, so a throw here means nothing was sent.
      outcome = "failed";
      reason = errorReason(error);
    }
    try {
      (this.options.log ?? defaultLog)({ event: "history_upload.org_fence_authority", outcome, organization_id: organizationId,
        ...(reason ? { reason } : {}) });
    } catch { /* logging never changes the outcome */ }
    return outcome;
  }

  async #provision(org: string): Promise<{ outcome: ProvisionOutcome; reason?: string }> {
    const { store, keyRoot } = this.options;
    const now = this.options.now ?? Date.now;
    try {
      assertTenantSegment(keyRoot, org);
    } catch {
      return { outcome: "failed", reason: "org_not_a_segment" };
    }
    const signal = AbortSignal.timeout(this.options.deadlineMs ?? PROVISION_DEADLINE_MS);
    const key = orgFenceAuthorityKey(keyRoot, org);
    // 1. Existing authority is verified, never replaced.
    const existing = await store.get(key, MARKER_READ_MAX_BYTES, signal);
    if (existing.kind === "present") {
      return validOrgMarkerFor(parse(existing.bytes), org) ? { outcome: "present" } : { outcome: "skipped_invalid_present" };
    }
    if (existing.kind === "too_large") return { outcome: "skipped_invalid_present" };
    // 2. No history of any kind for the id: canonical layout (legacy and
    //    drained writes), the admission inbox (fences, erase and reset
    //    state, privacy journals, the S3 ledger) and the upload inbox.
    for (const [prefix, name] of [
      [`${keyRoot}/${org}/`, "canonical"],
      [`${keyRoot}/${ADMISSION_INBOX_NAMESPACE}/${org}/`, "admission_inbox"],
      [`${keyRoot}/${UPLOAD_INBOX_NAMESPACE}/${org}/`, "upload_inbox"],
    ] as const) {
      if (await store.anyUnder(prefix, signal)) return { outcome: "skipped_not_empty", reason: name };
    }
    // 3. The deployment-wide stop, present in any form.
    if ((await store.get(fenceAuthorityStopKey(keyRoot), MARKER_READ_MAX_BYTES, signal)).kind !== "absent") {
      return { outcome: "skipped_stopped" };
    }
    // 4. rearmSweeper "live": a fresh, clean, full pass of the expected
    //    sweeper over the org (its own scope, else `.all`). Read only.
    const read: ReceiptReader = async (receiptKey) => {
      const got = await store.get(receiptKey, RECEIPT_READ_MAX_BYTES, signal);
      if (got.kind === "too_large") throw new FenceAuthorityStoreError("get", null);
      return got.kind === "present" ? got.bytes : null;
    };
    const { expectation, maxAgeMs } = this.options.rearm;
    const pass = await freshSweeperPass(read, keyRoot, org, now(), maxAgeMs, expectation);
    if (!pass.ok) return { outcome: "skipped_sweeper", reason: `rearm_${pass.reason}` };
    signal.throwIfAborted();
    // 5. ONE clock reading after every read: the receipt re-judged at it, and
    //    the doc carries it. Nothing is awaited between here and the PUT.
    const writtenAtMs = now();
    if (!Number.isSafeInteger(writtenAtMs) || writtenAtMs <= 0) return { outcome: "failed", reason: "clock" };
    const aged = rearmReceiptAge(pass.receipt, writtenAtMs, maxAgeMs);
    if (aged !== null) return { outcome: "skipped_sweeper", reason: `rearm_${aged}` };
    const bytes = new TextEncoder().encode(JSON.stringify(orgMarkerDoc(org, writtenAtMs)));
    const ours = (r: MarkerRead) => r.kind === "present" && sameBytes(r.bytes, bytes);
    const valid = (r: MarkerRead) => r.kind === "present" && validOrgMarkerFor(parse(r.bytes), org);
    // 6. Create-only PUT; from here on, anything unconfirmed is `uncertain`.
    let put: "created" | "exists";
    try {
      put = await store.putCreateOnly(key, bytes, signal);
    } catch (error) {
      const definite = error instanceof FenceAuthorityStoreError && error.status !== null && error.status >= 400 && error.status < 500;
      const after = await this.#readBack(key);
      if (after !== undefined && ours(after)) return { outcome: "written" };
      if (after !== undefined && valid(after)) return { outcome: "present" };
      if (definite && after?.kind === "absent") return { outcome: "failed", reason: errorReason(error) };
      return { outcome: "uncertain", reason: errorReason(error) };
    }
    if (put === "exists") {
      // Lost a create race: a valid marker for the org, whoever wrote it, is
      // what admission needs; anything else is unexplained.
      const raced = await this.#readBack(key);
      return raced !== undefined && valid(raced) ? { outcome: "present" } : { outcome: "uncertain", reason: "lost_race" };
    }
    const back = await this.#readBack(key);
    if (back === undefined) return { outcome: "uncertain", reason: "readback_unreadable" };
    return ours(back) ? { outcome: "written" } : { outcome: "uncertain", reason: "readback_mismatch" };
  }

  /** `undefined` when every attempt failed. */
  async #readBack(key: string): Promise<MarkerRead | undefined> {
    const signal = AbortSignal.timeout(this.options.readbackDeadlineMs ?? READBACK_DEADLINE_MS);
    const delay = this.options.readbackDelayMs ?? 250;
    for (let attempt = 0; attempt < READBACK_ATTEMPTS; attempt++) {
      if (signal.aborted) return undefined;
      if (attempt > 0 && delay > 0) await new Promise((resolve) => setTimeout(resolve, delay * attempt));
      try {
        return await this.options.store.get(key, MARKER_READ_MAX_BYTES, signal);
      } catch { /* retried */ }
    }
    return undefined;
  }
}

/** What the organization stores call: the provisioner, or a test double. */
export type OrgFenceAuthorityHook = Pick<OrgFenceAuthorityProvisioner, "provision">;

/** The creation is refused so the id is never committed (`uncertain`). */
export class OrgFenceAuthorityUncertainError extends Error {
  readonly status = 503;
  readonly code = "org_fence_authority_uncertain";
  constructor() {
    super("The organization could not be set up for session uploads. Try again in a minute.");
    this.name = "OrgFenceAuthorityUncertainError";
  }
}

/**
 * Run the hook for an organization inserted but not committed. Every
 * outcome but `uncertain` lets the creation commit (with the marker, or
 * gated without one); `uncertain` throws so the transaction rolls back.
 */
export async function provisionBeforeCommit(hook: OrgFenceAuthorityHook | null | undefined, organizationId: string,
  uncertain: () => Error = () => new OrgFenceAuthorityUncertainError()): Promise<void> {
  if (!hook) return;
  if ((await hook.provision(organizationId)) === "uncertain") throw uncertain();
}
