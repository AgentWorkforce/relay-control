// Read-only check of the S3 ledger re-arm sweeper's pass receipts, for the
// fence-authority marker's `rearmSweeper: "live"` field
// (src/history-upload/fence-authority.ts). Control NEVER writes a receipt or
// anything else under `<keyRoot>/.ledger/rearm-sweeper/`: a receipt is
// evidence only while the sweeper role is the one principal that can write
// there, and Control's IAM grant has no write on that prefix.
//
// Vendored verbatim in behaviour from relayhistory-pipeline
// src/session-ingest/rearm-sweeper-receipt.ts (freshSweeperPass and its
// validators) and src/session-ingest/rearm-sweeper.ts (rearmScopes,
// rearmScopeHash) @ 609ad91f7995b23f7faa43a2b5ef462bfb1f0500. Keep them in
// step: test/history-upload-org-fence-authority.test.ts pins the shapes.
import { createHash } from "node:crypto";
import { ADMISSION_INBOX_NAMESPACE } from "./credentials.js";

export const REARM_ALL_ORGS = ".all";
export const REARM_RECEIPT_FUTURE_SKEW_MS = 30_000;
export const REARM_RECEIPT_MAX_AGE_LIMIT_MS = 7 * 24 * 60 * 60_000;
export const RECEIPT_READ_MAX_BYTES = 64 * 1024;

export const rearmPassesPrefix = (keyRoot: string) => `${keyRoot}/.ledger/rearm-sweeper/passes`;
export const rearmPassReceiptKey = (keyRoot: string, scope: string, startedAtMs: number) => `${rearmPassesPrefix(keyRoot)}/${scope}/${startedAtMs}.json`;
export const rearmPassLatestKey = (keyRoot: string, scope: string) => `${rearmPassesPrefix(keyRoot)}/${scope}/latest.json`;
export const rearmBucketHash = (bucket: string) => createHash("sha256").update(`rearm-sweeper-bucket:${bucket}`).digest("hex").slice(0, 32);
/** rearm-sweeper.ts rearmScopes(keyRoot, null): the every-org scope set. */
export const rearmAllScopes = (keyRoot: string) => [`${keyRoot}/${ADMISSION_INBOX_NAMESPACE}`];
export const rearmScopeHash = (scopes: readonly string[]) => createHash("sha256").update(JSON.stringify(scopes)).digest("hex").slice(0, 32);

const ORG = /^[A-Za-z0-9._-]{1,128}$/;
const KEY_ROOT = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const DNS_NAME = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LAMBDA_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const validOrg = (org: unknown): org is string => typeof org === "string" && ORG.test(org) && !org.startsWith(".");

export interface RearmPassReceipt {
  v: 1;
  kind: "rearm-sweeper-pass";
  org: string;
  enabled: true;
  dryRun: false;
  complete: true;
  fromStart: true;
  failures: 0;
  startedAtMs: number;
  finishedAtMs: number;
  scopeHash: string;
  scopes: number;
  keyRoot: string;
  bucketHash: string;
  ledgerBucketHash?: string;
  revision: { gitSha?: string; imageDigest?: string };
  workload: { cronJobName?: string; jobName?: string; jobUid?: string; podName?: string; podUid?: string; namespace?: string; lambdaFunction?: string };
  counts: Record<string, number>;
}

/**
 * The CURRENT serving sweeper, from Control's protected deployment config
 * (never from the store): SELFHOST_HISTORY_UPLOAD_REARM_* (src/config.ts).
 */
export interface RearmPassExpectation {
  bucket: string;
  ledgerBucket: string | null;
  writer: { namespace: string; cronJobName: string };
  revisions: { imageDigests?: readonly string[]; gitShas?: readonly string[] };
}

export const REARM_COUNT_KEYS = ["listed", "erased", "superseded", "alreadyDone", "pending", "resetRunning", "reenabled",
  "fenceAbsent", "fenceUnreadable", "corrupt", "ownerMissing", "machineMismatch", "machineUnbound", "layoutCollision", "layoutScanTooLarge",
  "machineDerived", "emptyUnbound", "deferred", "gone", "failed", "wouldErase", "wouldSupersede", "versions"] as const;
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const ms = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) > 0;
const nonNeg = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0;
const onlyKeys = (o: Record<string, unknown>, allowed: readonly string[], required: readonly string[]) =>
  Object.keys(o).every((k) => allowed.includes(k)) && required.every((k) => k in o);

function validCounts(c: unknown): boolean {
  return isObj(c) && onlyKeys(c, REARM_COUNT_KEYS, REARM_COUNT_KEYS) && REARM_COUNT_KEYS.every((k) => nonNeg(c[k])) && c.failed === 0
    && c.deferred === 0 && c.wouldErase === 0 && c.wouldSupersede === 0;
}
function validRevision(r: unknown): boolean {
  return isObj(r) && onlyKeys(r, ["gitSha", "imageDigest"], [])
    && (r.gitSha === undefined || (typeof r.gitSha === "string" && /^[0-9a-f]{40}$/.test(r.gitSha)))
    && (r.imageDigest === undefined || (typeof r.imageDigest === "string" && /^sha256:[0-9a-f]{64}$/.test(r.imageDigest)));
}
function validWorkload(w: unknown): boolean {
  if (!isObj(w) || !onlyKeys(w, ["cronJobName", "jobName", "jobUid", "podName", "podUid", "namespace", "lambdaFunction"], [])) return false;
  const ok = (k: string, re: RegExp) => w[k] === undefined || (typeof w[k] === "string" && re.test(w[k] as string));
  return ok("cronJobName", DNS_NAME) && ok("jobName", DNS_NAME) && ok("jobUid", UUID) && ok("podName", DNS_NAME) && ok("podUid", UUID)
    && ok("namespace", DNS_NAME) && ok("lambdaFunction", LAMBDA_NAME);
}

const RECEIPT_KEYS = ["v", "kind", "org", "enabled", "dryRun", "complete", "fromStart", "failures", "startedAtMs", "finishedAtMs", "scopeHash",
  "scopes", "keyRoot", "bucketHash", "ledgerBucketHash", "revision", "workload", "counts"] as const;
const RECEIPT_REQUIRED = RECEIPT_KEYS.filter((k) => k !== "ledgerBucketHash");

export function validRearmPassReceipt(v: unknown, keyRoot: string, scope: string): v is RearmPassReceipt {
  return isObj(v) && onlyKeys(v, RECEIPT_KEYS, RECEIPT_REQUIRED) && v.v === 1 && v.kind === "rearm-sweeper-pass" && v.org === scope
    && v.enabled === true && v.dryRun === false && v.complete === true && v.fromStart === true && v.failures === 0
    && ms(v.startedAtMs) && ms(v.finishedAtMs) && (v.finishedAtMs as number) >= (v.startedAtMs as number)
    && typeof v.scopeHash === "string" && HEX32.test(v.scopeHash) && Number.isSafeInteger(v.scopes) && (v.scopes as number) >= 1
    && (scope !== REARM_ALL_ORGS || (v.scopes === 1 && v.scopeHash === rearmScopeHash(rearmAllScopes(keyRoot))))
    && v.keyRoot === keyRoot && typeof v.bucketHash === "string" && HEX32.test(v.bucketHash)
    && (v.ledgerBucketHash === undefined || (typeof v.ledgerBucketHash === "string" && HEX32.test(v.ledgerBucketHash)))
    && validRevision(v.revision) && validWorkload(v.workload) && validCounts(v.counts);
}

const LATEST_KEYS = ["v", "kind", "org", "startedAtMs", "finishedAtMs", "receiptSha256"] as const;
export function validRearmPassLatest(v: unknown, scope: string): v is { v: 1; kind: "rearm-sweeper-latest"; org: string; startedAtMs: number; finishedAtMs: number; receiptSha256: string } {
  return isObj(v) && onlyKeys(v, LATEST_KEYS, LATEST_KEYS) && v.v === 1 && v.kind === "rearm-sweeper-latest" && v.org === scope
    && ms(v.startedAtMs) && ms(v.finishedAtMs) && (v.finishedAtMs as number) >= (v.startedAtMs as number)
    && typeof v.receiptSha256 === "string" && HEX64.test(v.receiptSha256);
}

export function validRearmExpectation(e: unknown): e is RearmPassExpectation {
  if (!isObj(e)) return false;
  const x = e as unknown as RearmPassExpectation;
  const list = (l: unknown, re: RegExp) => l === undefined || (Array.isArray(l) && l.every((v) => typeof v === "string" && re.test(v)));
  return onlyKeys(e, ["bucket", "ledgerBucket", "writer", "revisions"], ["bucket", "ledgerBucket", "writer", "revisions"])
    && typeof x.bucket === "string" && BUCKET.test(x.bucket)
    && (x.ledgerBucket === null || (typeof x.ledgerBucket === "string" && BUCKET.test(x.ledgerBucket) && x.ledgerBucket !== x.bucket))
    && isObj(x.writer) && typeof x.writer.namespace === "string" && DNS_NAME.test(x.writer.namespace)
    && typeof x.writer.cronJobName === "string" && DNS_NAME.test(x.writer.cronJobName)
    && isObj(x.revisions) && list(x.revisions.imageDigests, /^sha256:[0-9a-f]{64}$/) && list(x.revisions.gitShas, /^[0-9a-f]{40}$/)
    && ((x.revisions.imageDigests?.length ?? 0) + (x.revisions.gitShas?.length ?? 0)) > 0;
}

function matches(r: RearmPassReceipt, keyRoot: string, scope: string, e: RearmPassExpectation): boolean {
  const w = r.workload;
  const pinned = (list: readonly string[] | undefined, got: string | undefined) => list === undefined || list.length === 0 || (got !== undefined && list.includes(got));
  const rev = pinned(e.revisions.imageDigests, r.revision.imageDigest) && pinned(e.revisions.gitShas, r.revision.gitSha);
  return r.org === scope && r.keyRoot === keyRoot
    && r.bucketHash === rearmBucketHash(e.bucket)
    && (e.ledgerBucket === null ? r.ledgerBucketHash === undefined : r.ledgerBucketHash === rearmBucketHash(e.ledgerBucket))
    && w.namespace === e.writer.namespace && w.cronJobName === e.writer.cronJobName
    && w.jobName !== undefined && w.jobName.startsWith(`${e.writer.cronJobName}-`) && w.jobUid !== undefined
    && rev;
}

export function rearmReceiptAge(r: { startedAtMs?: unknown; finishedAtMs?: unknown } | null | undefined, nowMs: number, maxAgeMs: number): "stale" | "future" | "malformed" | null {
  const started = r?.startedAtMs, finished = r?.finishedAtMs;
  if (!ms(started) || !ms(finished) || !ms(nowMs) || !Number.isSafeInteger(maxAgeMs)) return "malformed";
  if (started - nowMs > REARM_RECEIPT_FUTURE_SKEW_MS || finished - nowMs > REARM_RECEIPT_FUTURE_SKEW_MS) return "future";
  if (nowMs - started > maxAgeMs || nowMs - finished > maxAgeMs) return "stale";
  return null;
}

export type FreshSweeperPassRefusal = "invalid_request" | "not_covered" | "malformed" | "mismatch" | "stale" | "future";
export type FreshSweeperPass =
  | { ok: true; ageMs: number; scope: string; receipt: RearmPassReceipt }
  | { ok: false; reason: FreshSweeperPassRefusal };

/** Bytes at `key`, null when absent; throws on anything else (fail closed). */
export type ReceiptReader = (key: string) => Promise<Uint8Array | null>;

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const json = (b: Uint8Array): unknown => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b));

type ScopeVerdict = { ok: true; receipt: RearmPassReceipt } | { ok: false; reason: "missing" | "malformed" };
async function readScope(read: ReceiptReader, keyRoot: string, scope: string): Promise<ScopeVerdict> {
  const latest = await read(rearmPassLatestKey(keyRoot, scope));
  if (!latest) return { ok: false, reason: "missing" };
  let pointer: unknown;
  try { pointer = json(latest); } catch { return { ok: false, reason: "malformed" }; }
  if (!validRearmPassLatest(pointer, scope)) return { ok: false, reason: "malformed" };
  const got = await read(rearmPassReceiptKey(keyRoot, scope, pointer.startedAtMs));
  if (!got || sha256(got) !== pointer.receiptSha256) return { ok: false, reason: "malformed" };
  let receipt: unknown;
  try { receipt = json(got); } catch { return { ok: false, reason: "malformed" }; }
  if (!validRearmPassReceipt(receipt, keyRoot, scope) || receipt.startedAtMs !== pointer.startedAtMs || receipt.finishedAtMs !== pointer.finishedAtMs) {
    return { ok: false, reason: "malformed" };
  }
  return { ok: true, receipt };
}

type ScopeJudgement = { ok: true; ageMs: number; scope: string; receipt: RearmPassReceipt }
  | { ok: false; reason: "missing" | Exclude<FreshSweeperPassRefusal, "invalid_request" | "not_covered"> };
async function judgeScope(read: ReceiptReader, keyRoot: string, scope: string, nowMs: number, maxAgeMs: number, e: RearmPassExpectation): Promise<ScopeJudgement> {
  const got = await readScope(read, keyRoot, scope);
  if (!got.ok) return got;
  if (got.receipt.org !== scope || got.receipt.keyRoot !== keyRoot) return { ok: false, reason: "malformed" };
  const verdict = rearmReceiptAge(got.receipt, nowMs, maxAgeMs);
  if (verdict !== null) return { ok: false, reason: verdict };
  if (!matches(got.receipt, keyRoot, scope, e)) return { ok: false, reason: "mismatch" };
  return { ok: true, ageMs: Math.max(0, nowMs - got.receipt.finishedAtMs), scope, receipt: got.receipt };
}

/**
 * The pipeline's freshSweeperPass: the org's own scope first (proving, or
 * refusing as malformed / mismatch / future, decides); `.all` only when the
 * own pointer is absent or merely stale. Neither holding a receipt is
 * `not_covered`. Reads only; any read error propagates (fail closed).
 */
export async function freshSweeperPass(read: ReceiptReader, keyRoot: string, org: string, nowMs: number, maxAgeMs: number,
  expected: RearmPassExpectation): Promise<FreshSweeperPass> {
  if (!KEY_ROOT.test(keyRoot) || !validOrg(org) || !ms(nowMs) || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 1 || maxAgeMs > REARM_RECEIPT_MAX_AGE_LIMIT_MS
    || !validRearmExpectation(expected)) {
    return { ok: false, reason: "invalid_request" };
  }
  const own = await judgeScope(read, keyRoot, org, nowMs, maxAgeMs, expected);
  if (own.ok) return own;
  if (own.reason !== "missing" && own.reason !== "stale") return { ok: false, reason: own.reason };
  const all = await judgeScope(read, keyRoot, REARM_ALL_ORGS, nowMs, maxAgeMs, expected);
  if (all.ok) return all;
  if (all.reason !== "missing") return { ok: false, reason: all.reason };
  return { ok: false, reason: own.reason === "stale" ? "stale" : "not_covered" };
}
