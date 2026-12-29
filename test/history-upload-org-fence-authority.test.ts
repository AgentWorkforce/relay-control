// New-organization fence-authority markers (src/history-upload/fence-authority.ts,
// AgentWorkforce/relayhistory-pipeline#627). Every value here is a fake test fixture.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import test, { type TestContext } from "node:test";
import { StaticAwsCredentialProvider } from "../src/aws/sigv4.js";
import { loadHistoryUploadConfig } from "../src/config.js";
import {
  fenceAuthorityStopKey,
  FenceAuthorityStoreError,
  listingHasHistory,
  OrgFenceAuthorityProvisioner,
  OrgFenceAuthorityUncertainError,
  orgFenceAuthorityKey,
  orgMarkerDoc,
  provisionBeforeCommit,
  S3FenceAuthorityStore,
  validOrgMarkerFor,
  type FenceAuthorityStore,
  type MarkerRead,
  type OrgFenceAuthorityHook,
  type ProvisionLog,
  type ProvisionOutcome,
} from "../src/history-upload/fence-authority.js";
import {
  REARM_COUNT_KEYS,
  rearmAllScopes,
  rearmBucketHash,
  rearmPassLatestKey,
  rearmPassReceiptKey,
  rearmScopeHash,
  type RearmPassExpectation,
} from "../src/history-upload/rearm-receipt.js";
import { IdentityStore } from "../src/identity/store.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { close, listen, PGliteDatabase } from "./support/harness.js";

const KEY_ROOT = "96bulls";
const BUCKET = "history-upload-test";
const KMS_ARN = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555";
const NOW = 1_800_000_000_000;
const DIGEST = `sha256:${"a".repeat(64)}`;
const EXPECTATION: RearmPassExpectation = {
  bucket: BUCKET,
  ledgerBucket: null,
  writer: { namespace: "agent-relay-prod", cronJobName: "agent-relay-rearm-sweeper" },
  revisions: { imageDigests: [DIGEST] },
};
const MAX_AGE_MS = 1_800_000;
const ORG = "6f1c2a3b-0000-4000-8000-000000000001";
const enc = (value: unknown) => new TextEncoder().encode(typeof value === "string" ? value : JSON.stringify(value));
const dec = (bytes: Uint8Array | undefined) => (bytes ? new TextDecoder().decode(bytes) : undefined);

// ---- an in-memory bucket with create-only PUTs and version history -------------------

type Fault = (key: string) => Promise<void> | void;

class MemoryBucket implements FenceAuthorityStore {
  objects = new Map<string, Uint8Array>();
  /** Keys with any history (a deleted object leaves a delete marker). */
  history = new Set<string>();
  puts: { key: string; result: string }[] = [];
  gets: string[] = [];
  lists: string[] = [];
  onGet?: Fault;
  onList?: Fault;
  /** Runs before the PUT is applied; throwing fails it without storing. */
  beforePut?: Fault;
  /** Runs after the PUT is applied; throwing loses its answer. */
  afterPut?: Fault;

  seed(key: string, value: unknown) {
    this.objects.set(key, enc(value));
    this.history.add(key);
  }

  erase(key: string) {
    this.objects.delete(key);
    this.history.add(key);
  }

  async get(key: string, maxBytes: number, signal: AbortSignal): Promise<MarkerRead> {
    signal.throwIfAborted();
    this.gets.push(key);
    await this.onGet?.(key);
    await Promise.resolve();
    const bytes = this.objects.get(key);
    if (!bytes) return { kind: "absent" };
    return bytes.length > maxBytes ? { kind: "too_large" } : { kind: "present", bytes };
  }

  async putCreateOnly(key: string, bytes: Uint8Array, signal: AbortSignal): Promise<"created" | "exists"> {
    signal.throwIfAborted();
    await this.beforePut?.(key);
    await Promise.resolve();
    // Create-only is atomic: the check and the set happen in one tick.
    if (this.objects.has(key)) {
      this.puts.push({ key, result: "exists" });
      return "exists";
    }
    this.objects.set(key, bytes);
    this.history.add(key);
    this.puts.push({ key, result: "created" });
    await this.afterPut?.(key);
    return "created";
  }

  async anyUnder(prefix: string, signal: AbortSignal): Promise<boolean> {
    signal.throwIfAborted();
    this.lists.push(prefix);
    await this.onList?.(prefix);
    await Promise.resolve();
    return [...this.history].some((key) => key.startsWith(prefix));
  }
}

// ---- sweeper receipts as the pipeline writes them ---------------------------------------

function seedReceipt(bucket: MemoryBucket, options: {
  scope?: string;
  startedAtMs?: number;
  finishedAtMs?: number;
  receipt?: Record<string, unknown>;
  pointerSha?: string;
} = {}) {
  const scope = options.scope ?? ".all";
  const startedAtMs = options.startedAtMs ?? NOW - 120_000;
  const finishedAtMs = options.finishedAtMs ?? NOW - 60_000;
  const receipt = {
    v: 1, kind: "rearm-sweeper-pass", org: scope, enabled: true, dryRun: false, complete: true, fromStart: true, failures: 0,
    startedAtMs, finishedAtMs,
    scopeHash: scope === ".all" ? rearmScopeHash(rearmAllScopes(KEY_ROOT)) : "b".repeat(32),
    scopes: 1, keyRoot: KEY_ROOT, bucketHash: rearmBucketHash(BUCKET),
    revision: { imageDigest: DIGEST },
    workload: { namespace: "agent-relay-prod", cronJobName: "agent-relay-rearm-sweeper", jobName: "agent-relay-rearm-sweeper-29000000",
      jobUid: "0b9c6a51-1111-4222-8333-444455556666" },
    counts: Object.fromEntries(REARM_COUNT_KEYS.map((k) => [k, 0])),
    ...options.receipt,
  };
  const bytes = enc(receipt);
  bucket.objects.set(rearmPassReceiptKey(KEY_ROOT, scope, startedAtMs), bytes);
  bucket.objects.set(rearmPassLatestKey(KEY_ROOT, scope), enc({
    v: 1, kind: "rearm-sweeper-latest", org: scope, startedAtMs, finishedAtMs,
    receiptSha256: options.pointerSha ?? createHash("sha256").update(bytes).digest("hex"),
  }));
}

function provisioner(bucket: MemoryBucket, options: { now?: () => number; deadlineMs?: number; readbackDeadlineMs?: number } = {}) {
  const logs: Parameters<ProvisionLog>[0][] = [];
  const p = new OrgFenceAuthorityProvisioner({
    store: bucket,
    keyRoot: KEY_ROOT,
    rearm: { expectation: EXPECTATION, maxAgeMs: MAX_AGE_MS },
    now: options.now ?? (() => NOW),
    log: (event) => logs.push(event),
    readbackDelayMs: 0,
    ...(options.deadlineMs ? { deadlineMs: options.deadlineMs } : {}),
    ...(options.readbackDeadlineMs ? { readbackDeadlineMs: options.readbackDeadlineMs } : {}),
  });
  return { p, logs };
}

/** A bucket where a new org is eligible: a fresh `.all` pass and nothing else. */
function eligible() {
  const bucket = new MemoryBucket();
  seedReceipt(bucket);
  return bucket;
}

const markerKey = (org = ORG) => orgFenceAuthorityKey(KEY_ROOT, org);
const expectedBytes = (org = ORG, at = NOW) => JSON.stringify(orgMarkerDoc(org, at));

// ---- the doc ----------------------------------------------------------------------------

test("the marker doc is byte-identical to the pipeline's orgMarkerDoc", () => {
  assert.equal(
    JSON.stringify(orgMarkerDoc("org-x", 1_767_225_600_000)),
    '{"v":1,"fenceBackfill":"complete","revisionBackfill":"complete","ownershipBackfill":"complete","controlMirror":"on",'
      + '"rearmSweeper":"live","revisionLayout":"4096","workerHttpAdmission":"off","writtenAtMs":1767225600000,"orgId":"org-x"}',
  );
  assert.equal(markerKey("org-x"), "96bulls/.ledger/fence-authority/org-x.json");
  assert.equal(fenceAuthorityStopKey(KEY_ROOT), "96bulls/.ledger/fence-authority/.stop.json");
  const doc = orgMarkerDoc("org-x", 5);
  const valid = (value: unknown, org: string): boolean => validOrgMarkerFor(value, org);
  assert.ok(valid(doc, "org-x"));
  assert.ok(!valid(doc, "org-y"), "another org's marker");
  assert.ok(!valid({ ...doc, extra: 1 }, "org-x"));
  assert.ok(!valid({ ...doc, controlMirror: "off" }, "org-x"));
  assert.ok(!valid({ ...doc, writtenAtMs: 0 }, "org-x"));
  const { rearmSweeper: _dropped, ...missing } = doc;
  assert.ok(!valid(missing, "org-x"));
});

// ---- the happy path ---------------------------------------------------------------------

test("a fresh org with a fresh .all sweeper pass gets exactly the doc, create-only, and Control writes nothing else", async () => {
  const bucket = eligible();
  const { p, logs } = provisioner(bucket);
  assert.equal(await p.provision(ORG), "written");
  assert.equal(dec(bucket.objects.get(markerKey())), expectedBytes());
  assert.deepEqual(bucket.puts, [{ key: markerKey(), result: "created" }], "one PUT, at the marker key only");
  assert.ok(!bucket.puts.some((put) => put.key.includes(".ledger/rearm-sweeper/")), "never a sweeper receipt");
  assert.deepEqual(bucket.lists, [`${KEY_ROOT}/${ORG}/`, `${KEY_ROOT}/.admission-inbox/${ORG}/`, `${KEY_ROOT}/.upload-inbox/${ORG}/`]);
  assert.deepEqual(logs, [{ event: "history_upload.org_fence_authority", outcome: "written", organization_id: ORG }]);
});

test("the org's own fresh sweeper scope proves it too", async () => {
  const bucket = new MemoryBucket();
  seedReceipt(bucket, { scope: ORG });
  assert.equal(await provisioner(bucket).p.provision(ORG), "written");
});

// ---- existing authority: verified, never replaced -----------------------------------------

test("retry: an existing valid marker for the org is verified and left alone", async () => {
  const bucket = eligible();
  bucket.seed(markerKey(), orgMarkerDoc(ORG, NOW - 5_000));
  const before = dec(bucket.objects.get(markerKey()));
  assert.equal(await provisioner(bucket).p.provision(ORG), "present");
  assert.equal(bucket.puts.length, 0);
  assert.equal(dec(bucket.objects.get(markerKey())), before);
});

test("anything else at the key is never overwritten and the org stays gated", async () => {
  for (const content of [orgMarkerDoc("another-org", NOW), { v: 1 }, "not json", "x".repeat(70 * 1024)]) {
    const bucket = eligible();
    bucket.seed(markerKey(), content);
    const before = dec(bucket.objects.get(markerKey()));
    assert.equal(await provisioner(bucket).p.provision(ORG), "skipped_invalid_present");
    assert.equal(bucket.puts.length, 0);
    assert.equal(dec(bucket.objects.get(markerKey())), before);
  }
});

// ---- empty-ledger evidence: legacy writes, erase, uploads ---------------------------------

test("any history under the org's prefixes keeps it gated: legacy writes, erase and reset state, uploads", async () => {
  const cases: [string, (bucket: MemoryBucket) => void, string][] = [
    ["legacy canonical write", (b) => b.seed(`${KEY_ROOT}/${ORG}/sessions/s1/manifest.json`, {}), "canonical"],
    ["erased canonical object (delete marker only)", (b) => {
      b.seed(`${KEY_ROOT}/${ORG}/sessions/s1/manifest.json`, {});
      b.erase(`${KEY_ROOT}/${ORG}/sessions/s1/manifest.json`);
    }, "canonical"],
    ["erase / reset fence", (b) => b.seed(`${KEY_ROOT}/.admission-inbox/${ORG}/v1/ws=w/m=srv_${"0".repeat(32)}/upload-fences.json`, {}), "admission_inbox"],
    ["privacy journal", (b) => b.seed(`${KEY_ROOT}/.admission-inbox/${ORG}/v1/ws=w/m=srv_${"0".repeat(32)}/privacy-journal.json`, {}), "admission_inbox"],
    ["S3 ledger batch", (b) => b.seed(`${KEY_ROOT}/.admission-inbox/${ORG}/v1/ws=w/m=srv_${"0".repeat(32)}/ledger/batches/x.json`, {}), "admission_inbox"],
    ["direct upload", (b) => b.seed(`${KEY_ROOT}/.upload-inbox/${ORG}/v1/ws=w/u=${"0".repeat(32)}/o=x/b=y/d=z-w1.json.zst`, {}), "upload_inbox"],
  ];
  for (const [name, seed, reason] of cases) {
    const bucket = eligible();
    seed(bucket);
    const { p, logs } = provisioner(bucket);
    assert.equal(await p.provision(ORG), "skipped_not_empty", name);
    assert.equal(logs[0]?.reason, reason, name);
    assert.equal(bucket.puts.length, 0, name);
  }
});

test("tenant isolation: another org's history, marker or sweeper scope never decides this org", async () => {
  const bucket = eligible();
  const neighbour = `${ORG}0`; // shares a string prefix, not a key prefix
  bucket.seed(`${KEY_ROOT}/${neighbour}/sessions/s1/manifest.json`, {});
  bucket.seed(`${KEY_ROOT}/.upload-inbox/${neighbour}/v1/x`, {});
  bucket.seed(markerKey(neighbour), orgMarkerDoc(neighbour, NOW));
  assert.equal(await provisioner(bucket).p.provision(ORG), "written");
  assert.equal(dec(bucket.objects.get(markerKey(neighbour))), expectedBytes(neighbour), "the neighbour's marker is untouched");

  // Another org's own-scope receipt never covers this org.
  const other = new MemoryBucket();
  seedReceipt(other, { scope: neighbour });
  const { p, logs } = provisioner(other);
  assert.equal(await p.provision(ORG), "skipped_sweeper");
  assert.equal(logs[0]?.reason, "rearm_not_covered");
});

test("a first upload that lands between the checks and the PUT is caught by the next prefix check", async () => {
  // Pre-commit no writer can know the id; this shows the checks still look
  // at every prefix rather than trusting the first.
  const bucket = eligible();
  bucket.onList = (prefix) => {
    if (prefix === `${KEY_ROOT}/${ORG}/`) bucket.seed(`${KEY_ROOT}/.upload-inbox/${ORG}/v1/raced`, {});
  };
  assert.equal(await provisioner(bucket).p.provision(ORG), "skipped_not_empty");
  assert.equal(bucket.puts.length, 0);
});

test("the deployment-wide stop, valid or not, keeps the org gated", async () => {
  for (const stop of [{ v: 1, stop: "all", writtenAtMs: NOW }, "garbage"]) {
    const bucket = eligible();
    bucket.seed(fenceAuthorityStopKey(KEY_ROOT), stop);
    assert.equal(await provisioner(bucket).p.provision(ORG), "skipped_stopped");
    assert.equal(bucket.puts.length, 0);
  }
});

// ---- rearmSweeper "live" must be proven, never manufactured -------------------------------

test("no fresh, matching sweeper pass: no marker", async () => {
  const cases: [string, (bucket: MemoryBucket) => void, string][] = [
    ["no receipt anywhere", () => {}, "rearm_not_covered"],
    ["stale .all pass", (b) => seedReceipt(b, { startedAtMs: NOW - MAX_AGE_MS - 60_000, finishedAtMs: NOW - MAX_AGE_MS - 1 }), "rearm_stale"],
    ["receipt from the future", (b) => seedReceipt(b, { startedAtMs: NOW + 60_000, finishedAtMs: NOW + 61_000 }), "rearm_future"],
    ["another CronJob wrote it", (b) => seedReceipt(b, { receipt: { workload: { namespace: "agent-relay-prod", cronJobName: "impostor",
      jobName: "impostor-1", jobUid: "0b9c6a51-1111-4222-8333-444455556666" } } }), "rearm_mismatch"],
    ["an untrusted image", (b) => seedReceipt(b, { receipt: { revision: { imageDigest: `sha256:${"c".repeat(64)}` } } }), "rearm_mismatch"],
    ["another bucket's sweeper", (b) => seedReceipt(b, { receipt: { bucketHash: rearmBucketHash("other-bucket") } }), "rearm_mismatch"],
    ["a dry run", (b) => seedReceipt(b, { receipt: { dryRun: true } }), "rearm_malformed"],
    ["a failed pass", (b) => seedReceipt(b, { receipt: { counts: { ...Object.fromEntries(REARM_COUNT_KEYS.map((k) => [k, 0])), failed: 1 } } }), "rearm_malformed"],
    ["pointer hash mismatch", (b) => seedReceipt(b, { pointerSha: "0".repeat(64) }), "rearm_malformed"],
    ["own scope malformed overrides a fresh .all", (b) => {
      seedReceipt(b);
      seedReceipt(b, { scope: ORG, pointerSha: "0".repeat(64) });
    }, "rearm_malformed"],
  ];
  for (const [name, seed, reason] of cases) {
    const bucket = new MemoryBucket();
    seed(bucket);
    const { p, logs } = provisioner(bucket);
    assert.equal(await p.provision(ORG), "skipped_sweeper", name);
    assert.equal(logs[0]?.reason, reason, name);
    assert.equal(bucket.puts.length, 0, name);
  }
});

test("the receipt is re-judged at the clock reading the doc carries", async () => {
  const bucket = new MemoryBucket();
  seedReceipt(bucket, { startedAtMs: NOW - MAX_AGE_MS + 1_000, finishedAtMs: NOW - 60_000 });
  let calls = 0;
  // Fresh when the pass is proven; stale by the time the doc is stamped.
  const { p, logs } = provisioner(bucket, { now: () => (calls++ === 0 ? NOW : NOW + 2_000) });
  assert.equal(await p.provision(ORG), "skipped_sweeper");
  assert.equal(logs[0]?.reason, "rearm_stale");
  assert.equal(bucket.puts.length, 0);
});

// ---- concurrency --------------------------------------------------------------------------

test("concurrent provisioning of one org: one create, the other verifies it", async () => {
  const bucket = eligible();
  const outcomes = await Promise.all([provisioner(bucket).p.provision(ORG), provisioner(bucket).p.provision(ORG)]);
  assert.deepEqual([...outcomes].sort(), ["present", "written"]);
  assert.equal(bucket.puts.filter((put) => put.result === "created").length, 1);
  assert.equal(dec(bucket.objects.get(markerKey())), expectedBytes());
});

test("concurrent creation of many orgs: each gets only its own marker", async () => {
  const bucket = eligible();
  const orgs = Array.from({ length: 24 }, (_, i) => `6f1c2a3b-0000-4000-8000-${String(i).padStart(12, "0")}`);
  const outcomes = await Promise.all(orgs.map((org) => provisioner(bucket).p.provision(org)));
  assert.deepEqual(outcomes, orgs.map(() => "written"));
  for (const org of orgs) assert.equal(dec(bucket.objects.get(markerKey(org))), expectedBytes(org));
});

// ---- partial failure and retries -----------------------------------------------------------

test("a PUT that landed but lost its answer is read back as written", async () => {
  const bucket = eligible();
  bucket.afterPut = () => { throw new TypeError("fetch failed"); };
  assert.equal(await provisioner(bucket).p.provision(ORG), "written");
});

test("a PUT with an unknown result is uncertain (abort), and a retry with the same id only verifies", async () => {
  const bucket = eligible();
  bucket.beforePut = () => { throw Object.assign(new Error("timed out"), { name: "TimeoutError" }); };
  assert.equal(await provisioner(bucket).p.provision(ORG), "uncertain");
  assert.equal(bucket.objects.has(markerKey()), false);

  // A 5xx is not a definite refusal either.
  bucket.beforePut = () => { throw new FenceAuthorityStoreError("put", 503); };
  assert.equal(await provisioner(bucket).p.provision(ORG), "uncertain");

  // The write landed but no readback could confirm it: uncertain.
  bucket.beforePut = undefined;
  let landed = false;
  bucket.afterPut = () => { landed = true; };
  bucket.onGet = (key) => { if (landed && key === markerKey()) throw new TypeError("fetch failed"); };
  assert.equal(await provisioner(bucket).p.provision(ORG), "uncertain");
  // Retry: the marker that did land is verified, never rewritten.
  bucket.onGet = undefined;
  bucket.afterPut = undefined;
  const puts = bucket.puts.length;
  assert.equal(await provisioner(bucket).p.provision(ORG), "present");
  assert.equal(bucket.puts.length, puts);
});

test("a definite refusal (4xx) with nothing written keeps the org gated without aborting", async () => {
  const bucket = eligible();
  bucket.beforePut = () => { throw new FenceAuthorityStoreError("put", 403); };
  const { p, logs } = provisioner(bucket);
  assert.equal(await p.provision(ORG), "failed");
  assert.equal(logs[0]?.reason, "put_403");
});

test("a lost create race is present only when the winner's marker is valid for the org", async () => {
  const valid = eligible();
  valid.beforePut = (key) => { valid.objects.set(key, enc(orgMarkerDoc(ORG, NOW - 1))); };
  assert.equal(await provisioner(valid).p.provision(ORG), "present");

  const invalid = eligible();
  invalid.beforePut = (key) => { invalid.objects.set(key, enc({ v: 1 })); };
  assert.equal(await provisioner(invalid).p.provision(ORG), "uncertain");
});

test("any read failure or timeout before the PUT sends nothing and keeps the org gated", async () => {
  const listFails = eligible();
  listFails.onList = () => { throw new FenceAuthorityStoreError("list", 403); };
  const listed = provisioner(listFails);
  assert.equal(await listed.p.provision(ORG), "failed");
  assert.equal(listed.logs[0]?.reason, "list_403");
  assert.equal(listFails.puts.length, 0);

  const receiptFails = eligible();
  receiptFails.onGet = (key) => { if (key.includes("rearm-sweeper")) throw new FenceAuthorityStoreError("get", 500); };
  assert.equal(await provisioner(receiptFails).p.provision(ORG), "failed");
  assert.equal(receiptFails.puts.length, 0);

  const hangs = eligible();
  hangs.onList = () => new Promise((resolve) => setTimeout(resolve, 200));
  const slow = provisioner(hangs, { deadlineMs: 50 });
  assert.equal(await slow.p.provision(ORG), "failed");
  assert.equal(slow.logs[0]?.reason, "timeout");
  assert.equal(hangs.puts.length, 0);
});

test("an org id that is not one key segment is refused without any I/O", async () => {
  const bucket = eligible();
  for (const org of ["", ".stop", "a/b", "x".repeat(200)]) assert.equal(await provisioner(bucket).p.provision(org), "failed");
  assert.equal(bucket.gets.length + bucket.lists.length + bucket.puts.length, 0);
});

test("provisionBeforeCommit aborts only on uncertain", async () => {
  const hook = (outcome: ProvisionOutcome): OrgFenceAuthorityHook => ({ provision: async () => outcome });
  for (const outcome of ["written", "present", "skipped_invalid_present", "skipped_not_empty", "skipped_stopped", "skipped_sweeper", "failed"] as const) {
    await provisionBeforeCommit(hook(outcome), ORG);
  }
  await provisionBeforeCommit(null, ORG);
  await assert.rejects(provisionBeforeCommit(hook("uncertain"), ORG), OrgFenceAuthorityUncertainError);
});

// ---- the S3 requests ------------------------------------------------------------------------

type Recorded = { method: string; url: string; headers: IncomingMessage["headers"]; body: string };

async function fakeS3(t: TestContext, respond: (req: Recorded) => { status: number; body?: string | Buffer }) {
  const requests: Recorded[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const recorded = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      requests.push(recorded);
      const { status, body } = respond(recorded);
      res.writeHead(status, { "content-type": "application/xml" });
      res.end(body ?? "");
    });
  });
  const origin = await listen(server);
  t.after(() => close(server));
  const store = new S3FenceAuthorityStore({
    bucket: BUCKET, region: "us-east-1", kmsKeyArn: KMS_ARN, endpoint: origin,
    credentials: new StaticAwsCredentialProvider({ accessKeyId: "AKIDEXAMPLEFAKE", secretAccessKey: "fake-control-secret-key" }),
  });
  return { requests, store };
}

test("S3: the PUT is create-only SSE-KMS JSON with every condition header signed; 412 is exists", async (t) => {
  let status = 200;
  const { requests, store } = await fakeS3(t, () => ({ status }));
  const signal = AbortSignal.timeout(5_000);
  const bytes = enc(orgMarkerDoc(ORG, NOW));
  assert.equal(await store.putCreateOnly(markerKey(), bytes, signal), "created");
  const put = requests[0]!;
  assert.equal(put.method, "PUT");
  assert.equal(put.url, `/${BUCKET}/${markerKey()}`);
  assert.equal(put.body, expectedBytes());
  assert.equal(put.headers["if-none-match"], "*");
  assert.equal(put.headers["content-type"], "application/json");
  assert.equal(put.headers["x-amz-server-side-encryption"], "aws:kms");
  assert.equal(put.headers["x-amz-server-side-encryption-aws-kms-key-id"], KMS_ARN);
  const signed = /SignedHeaders=([^,]+)/.exec(String(put.headers.authorization))?.[1]?.split(";") ?? [];
  for (const header of ["content-type", "if-none-match", "x-amz-server-side-encryption", "x-amz-server-side-encryption-aws-kms-key-id"]) {
    assert.ok(signed.includes(header), header);
  }
  status = 412;
  assert.equal(await store.putCreateOnly(markerKey(), bytes, signal), "exists");
  status = 403;
  await assert.rejects(store.putCreateOnly(markerKey(), bytes, signal), (error: unknown) =>
    error instanceof FenceAuthorityStoreError && error.operation === "put" && error.status === 403);
});

test("S3: GET maps 404 to absent and other statuses to errors; listing counts versions and delete markers", async (t) => {
  let next: { status: number; body?: string } = { status: 404 };
  const { requests, store } = await fakeS3(t, () => next);
  const signal = AbortSignal.timeout(5_000);
  assert.deepEqual(await store.get(markerKey(), 1024, signal), { kind: "absent" });
  next = { status: 200, body: expectedBytes() };
  const got = await store.get(markerKey(), 1024, signal);
  assert.equal(got.kind === "present" ? dec(got.bytes) : got.kind, expectedBytes());
  assert.equal((await store.get(markerKey(), 10, signal)).kind, "too_large");
  next = { status: 403 };
  await assert.rejects(store.get(markerKey(), 1024, signal), FenceAuthorityStoreError);

  const prefix = `${KEY_ROOT}/.admission-inbox/${ORG}/`;
  next = { status: 200, body: emptyListing(prefix) };
  assert.equal(await store.anyUnder(prefix, signal), false);
  const list = new URL(requests.at(-1)!.url, "http://x");
  assert.equal(list.pathname, `/${BUCKET}/`);
  assert.equal(list.searchParams.get("prefix"), prefix);
  assert.equal(list.searchParams.get("max-keys"), "1");
  assert.ok(list.searchParams.has("versions"));
  next = { status: 200, body: listing(prefix, "false", `<DeleteMarker><Key>${prefix}x</Key></DeleteMarker>`) };
  assert.equal(await store.anyUnder(prefix, signal), true);
  next = { status: 200, body: listing(prefix, "true", `<Version><Key>${prefix}x</Key></Version>`) };
  assert.equal(await store.anyUnder(prefix, signal), true);
  next = { status: 403 };
  await assert.rejects(store.anyUnder(prefix, signal), FenceAuthorityStoreError);
  next = { status: 200, body: `<ListVersionsResult><Prefix>${prefix}</Prefix><IsTruncated>false</IsTruncated>${"<Name>x</Name>".repeat(30_000)}</ListVersionsResult>` };
  await assert.rejects(store.anyUnder(prefix, signal), FenceAuthorityStoreError, "an oversized listing is not judged");
});

const listing = (prefix: string, truncated: string, entries = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${BUCKET}</Name>`
  + `<Prefix>${prefix}</Prefix><KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker><MaxKeys>1</MaxKeys>`
  + `<IsTruncated>${truncated}</IsTruncated>${entries}</ListVersionsResult>`;
const emptyListing = (prefix: string) => listing(prefix, "false");

test("listing: empty only for a complete result for exactly the prefix with IsTruncated false and no entries", () => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  assert.equal(listingHasHistory(emptyListing(prefix), prefix), false);
  assert.equal(listingHasHistory(listing(prefix, "true"), prefix), true, "truncated with no entry shown is history");
  assert.equal(listingHasHistory(listing(prefix, "false", "<Version><Key>k</Key></Version>"), prefix), true);
  assert.equal(listingHasHistory(listing(prefix, "false", "<DeleteMarker><Key>k</Key></DeleteMarker>"), prefix), true);
  assert.equal(listingHasHistory(listing(prefix, "false", "<DeleteMarker/>"), prefix), true, "a self-closing delete marker is history");
  assert.equal(listingHasHistory(listing(prefix, "false", "<Version />"), prefix), true, "a self-closing version is history");
  assert.equal(listingHasHistory(`<ListVersionsResult>\n  <Prefix>${prefix}</Prefix>\n  <IsTruncated> false </IsTruncated>\n</ListVersionsResult>\n`, prefix), false);
  const malformed: [string, string][] = [
    ["only an opening tag", "<ListVersionsResult>"],
    ["opening tag with attributes only", `<?xml version="1.0"?><ListVersionsResult xmlns="x">`],
    ["cut off mid-document", emptyListing(prefix).slice(0, -25)],
    ["no closing tag", emptyListing(prefix).replace("</ListVersionsResult>", "")],
    ["trailing junk", `${emptyListing(prefix)}<x/>`],
    ["nested result", `<ListVersionsResult><ListVersionsResult></ListVersionsResult><Prefix>${prefix}</Prefix><IsTruncated>false</IsTruncated></ListVersionsResult>`],
    ["an error document", "<Error><Code>InternalError</Code></Error>"],
    ["empty body", ""],
    ["no IsTruncated", emptyListing(prefix).replace("<IsTruncated>false</IsTruncated>", "")],
    ["IsTruncated not a boolean", emptyListing(prefix).replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>no</IsTruncated>")],
    ["IsTruncated twice", emptyListing(prefix).replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>false</IsTruncated><IsTruncated>false</IsTruncated>")],
    ["no Prefix", emptyListing(prefix).replace(`<Prefix>${prefix}</Prefix>`, "")],
    ["another prefix", emptyListing(`${KEY_ROOT}/`)],
    ["a nested prefix", emptyListing(`${prefix}v1/`)],
    ["two prefixes", emptyListing(prefix).replace("<MaxKeys>", `<Prefix>${prefix}</Prefix><MaxKeys>`)],
    ["empty prefix", emptyListing(prefix).replace(`<Prefix>${prefix}</Prefix>`, "<Prefix/>")],
    ["another root element", emptyListing(prefix).replaceAll("ListVersionsResult", "ListBucketResult")],
    ["an unclosed element before the close", emptyListing(prefix).replace("</ListVersionsResult>", "<Other></ListVersionsResult>")],
    ["an unknown well-formed child", emptyListing(prefix).replace("</ListVersionsResult>", "<Other>x</Other></ListVersionsResult>")],
    ["an unknown self-closing child", emptyListing(prefix).replace("</ListVersionsResult>", "<CommonPrefixes/></ListVersionsResult>")],
    ["mismatched close tag", emptyListing(prefix).replace("</MaxKeys>", "</MaxKey>")],
    ["close tag with a longer name", emptyListing(prefix).replace("</MaxKeys>", "</MaxKeysX>")],
    ["a comment", emptyListing(prefix).replace("<MaxKeys>", "<!-- x --><MaxKeys>")],
    ["CDATA", emptyListing(prefix).replace("<MaxKeys>1", "<MaxKeys><![CDATA[1]]>")],
    ["a DOCTYPE", `<!DOCTYPE x>${emptyListing(prefix).replace(/^<\?xml[^>]*>/, "")}`],
    ["a processing instruction inside", emptyListing(prefix).replace("<MaxKeys>", "<?pi x?><MaxKeys>")],
    ["an unknown entity", emptyListing(prefix).replace("<Name>", "<Name>&bogus;")],
    ["a bare ampersand", emptyListing(prefix).replace("<Name>", "<Name>a & b")],
    ["an attribute on a child", emptyListing(prefix).replace("<IsTruncated>", '<IsTruncated a="1">')],
    ["an unexpected root attribute", emptyListing(prefix).replace("<ListVersionsResult ", '<ListVersionsResult foo="1" ')],
    ["a duplicate attribute", emptyListing(prefix).replace("<ListVersionsResult ", '<ListVersionsResult xmlns="a" ')],
    ["text directly in the root", emptyListing(prefix).replace("<MaxKeys>", "junk<MaxKeys>")],
    ["an element inside a leaf", emptyListing(prefix).replace("<MaxKeys>1</MaxKeys>", "<MaxKeys><b>1</b></MaxKeys>")],
    ["Prefix with an element inside", emptyListing(prefix).replace(`<Prefix>${prefix}</Prefix>`, `<Prefix>${prefix}<x/></Prefix>`)],
    ["an unclosed entry", listing(prefix, "false", "<DeleteMarker><Key>k</Key>")],
    ["two roots", `${emptyListing(prefix)}${emptyListing(prefix).replace(/^<\?xml[^>]*>/, "")}`],
  ];
  for (const [name, body] of malformed) assert.throws(() => listingHasHistory(body, prefix), FenceAuthorityStoreError, name);
});

test("listing: strict XML 1.0 declaration grammar; valid declarations are accepted", () => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  const body = (declaration: string) => `${declaration}${emptyListing(prefix).replace(/^<\?xml[^>]*\?>/, "")}`;
  const valid = [
    "",
    '<?xml version="1.0"?>',
    "<?xml version='1.0'?>",
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<?xml version="1.0" encoding="utf-8"?>',
    "<?xml version = '1.0' encoding = 'UTF-8' standalone = 'yes' ?>",
    '<?xml version="1.0" standalone="no"?>',
    '<?xml\tversion="1.0"\r\nencoding="UTF-8"\n?>',
  ];
  for (const declaration of valid) assert.equal(listingHasHistory(body(declaration), prefix), false, JSON.stringify(declaration));
  const malformed = [
    '<?xml?>',
    '<?xml ?>',
    '<?xml version="1.1"?>',
    '<?xml version="2.0"?>',
    '<?xml version="1.0?>',
    "<?xml version=\"1.0'?>",
    '<?xml version=1.0?>',
    '<?xml encoding="UTF-8"?>',
    '<?xml encoding="UTF-8" version="1.0"?>',
    '<?xml version="1.0" standalone="yes" encoding="UTF-8"?>',
    '<?xml version="1.0" encoding="ISO-8859-1"?>',
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<?xml version="1.0" encoding=""?>',
    '<?xml version="1.0" standalone="maybe"?>',
    '<?xml version="1.0" foo="bar"?>',
    '<?xml version="1.0" version="1.0"?>',
    '<?xml version="1.0"encoding="UTF-8"?>',
    '<?XML version="1.0"?>',
    '<?xml version="1.0" ?',
    '<?xml version="1.0">',
    ' <?xml version="1.0"?>',
    '\uFEFF<?xml version="1.0"?>',
    '<?xml\u00A0version="1.0"?>',
    '<?xml version="1.0"\u2028?>',
    '<?xml-stylesheet href="x"?>',
    '<?xml version="1.0"?><?xml version="1.0"?>',
  ];
  for (const declaration of malformed) {
    assert.throws(() => listingHasHistory(body(declaration), prefix), FenceAuthorityStoreError, JSON.stringify(declaration));
  }
});

test("listing: every character, raw or by numeric reference, must be an XML 1.0 Char", () => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  const withName = (name: string) => emptyListing(prefix).replace(`<Name>${BUCKET}</Name>`, `<Name>${name}</Name>`);
  const valid = ["a\tb", "a\nb", "a\rb", "\u0020", "\uD7FF", "\uE000", "\uFFFD", "\u{10000}", "\u{10FFFF}", "é",
    "&#9;", "&#xA;", "&#13;", "&#x20;", "&#xD7FF;", "&#xE000;", "&#xFFFD;", "&#x10000;", "&#x10FFFF;", "&#65;", "&#x41;", "&amp;&lt;&gt;&quot;&apos;", "a]]b", "a]>b"];
  for (const name of valid) assert.equal(listingHasHistory(withName(name), prefix), false, JSON.stringify(name));
  assert.equal(listingHasHistory(emptyListing(prefix).replace("<ListVersionsResult ", '<ListVersionsResult xmlns="a]]>b&#x9;" ').replace(/ xmlns="http[^"]*"/, ""), prefix), false,
    "]]> is legal in an attribute value");
  const illegal: [string, string][] = [
    ["NUL", "a\u0000b"], ["a C0 control", "a\u0001b"], ["vertical tab", "a\u000Bb"], ["form feed", "a\u000Cb"], ["ESC", "a\u001Bb"],
    ["a lone high surrogate", "a\uD800b"], ["a lone low surrogate", "a\uDC00b"], ["reversed surrogates", "a\uDC00\uD800b"],
    ["U+FFFE", "a\uFFFEb"], ["U+FFFF", "a\uFFFFb"],
    ["&#0;", "&#0;"], ["&#x0;", "&#x0;"], ["&#1;", "&#1;"], ["&#x8;", "&#x8;"], ["&#xB;", "&#xB;"], ["&#x1F;", "&#x1F;"],
    ["&#xD800;", "&#xD800;"], ["&#xDFFF;", "&#xDFFF;"], ["&#55296;", "&#55296;"], ["&#xFFFE;", "&#xFFFE;"], ["&#xFFFF;", "&#xFFFF;"],
    ["&#x110000;", "&#x110000;"], ["&#1114112;", "&#1114112;"], ["&#x;", "&#x;"], ["&#;", "&#;"], ["&#-1;", "&#-1;"], ["&#x-1;", "&#x-1;"],
    ["&#X41; (uppercase X)", "&#X41;"], ["&#x 41;", "&#x 41;"], ["&#65 (no semicolon)", "&#65"], ["]]> in character data", "a]]>b"],
  ];
  for (const [name, value] of illegal) assert.throws(() => listingHasHistory(withName(value), prefix), FenceAuthorityStoreError, name);
  for (const [name, value] of [["NUL in an attribute", "\u0000"], ["&#0; in an attribute", "&#0;"], ["&#xFFFE; in an attribute", "&#xFFFE;"], ["a lone surrogate in an attribute", "\uD800"]]) {
    assert.throws(() => listingHasHistory(emptyListing(prefix).replace('xmlns="http://s3.amazonaws.com/doc/2006-03-01/"', `xmlns="${value}"`), prefix),
      FenceAuthorityStoreError, name);
  }
  assert.throws(() => listingHasHistory(emptyListing(prefix).replace("<MaxKeys>", "\u0007<MaxKeys>"), prefix), FenceAuthorityStoreError, "a control between elements");
  assert.throws(() => listingHasHistory(emptyListing(prefix).replace("<IsTruncated>false", "<IsTruncated>\u00A0false"), prefix), FenceAuthorityStoreError,
    "IsTruncated padded with a non-XML space");
  assert.throws(() => listingHasHistory(`${emptyListing(prefix)}\u0000`, prefix), FenceAuthorityStoreError, "NUL after the root");
});

test("a malformed declaration, an illegal character or invalid UTF-8 through the real S3 store fails closed with zero PUTs; valid controls write", async (t) => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  const empty = emptyListing(prefix);
  const bareRoot = empty.replace(/^<\?xml[^>]*\?>\n?/, "");
  const cases: [string, string | Buffer, ProvisionOutcome][] = [
    ["a malformed declaration (version 1.1)", `<?xml version="1.1"?>${bareRoot}`, "failed"],
    ["a malformed declaration (encoding ISO-8859-1)", `<?xml version="1.0" encoding="ISO-8859-1"?>${bareRoot}`, "failed"],
    ["a malformed declaration (no version)", `<?xml encoding="UTF-8"?>${bareRoot}`, "failed"],
    ["a malformed declaration (junk pseudo-attribute)", `<?xml version="1.0" x="y"?>${bareRoot}`, "failed"],
    ["a byte-order mark", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(empty)]), "failed"],
    ["a raw NUL", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}\u0000`), "failed"],
    ["a raw U+FFFE", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}\uFFFE`), "failed"],
    ["&#0;", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}&#0;`), "failed"],
    ["&#xD800;", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}&#xD800;`), "failed"],
    ["&#x110000;", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}&#x110000;`), "failed"],
    ["invalid UTF-8 (lone continuation byte)", Buffer.concat([Buffer.from(empty.split(`<Name>${BUCKET}`)[0]! + "<Name>"), Buffer.from([0x80]), Buffer.from(`${BUCKET}${empty.split(`<Name>${BUCKET}`)[1]!}`)]), "failed"],
    ["invalid UTF-8 (encoded surrogate)", Buffer.concat([Buffer.from(empty.split(`<Name>${BUCKET}`)[0]! + "<Name>"), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from(`${BUCKET}${empty.split(`<Name>${BUCKET}`)[1]!}`)]), "failed"],
    ["invalid UTF-8 (overlong)", Buffer.concat([Buffer.from(empty.split(`<Name>${BUCKET}`)[0]! + "<Name>"), Buffer.from([0xc0, 0xbc]), Buffer.from(`${BUCKET}${empty.split(`<Name>${BUCKET}`)[1]!}`)]), "failed"],
    ["a valid control: S3's own declaration", empty, "written"],
    ["a valid control: no declaration", bareRoot, "written"],
    ["a valid control: full declaration, single quotes", `<?xml version='1.0' encoding='utf-8' standalone='yes'?>${bareRoot}`, "written"],
    ["a valid control: legal references and astral text", empty.replace(`<Name>${BUCKET}`, `<Name>${BUCKET}&#x9;&#xFFFD;&#x10FFFF;\u{1F600}é`), "written"],
  ];
  for (const [name, body, outcome] of cases) {
    const bucket = new MemoryBucket();
    seedReceipt(bucket);
    const { requests, store } = await fakeS3(t, (req) => {
      if (req.method === "GET" && req.url.includes("versions")) {
        // Each of the org's prefixes is listed; the body echoes the one asked for
        // (bytes kept exact through latin1, so a malformed byte stays malformed).
        const asked = new URL(req.url, "http://x").searchParams.get("prefix")!;
        const echo = (text: string) => text.replace(`<Prefix>${prefix}</Prefix>`, `<Prefix>${asked}</Prefix>`);
        return { status: 200, body: typeof body === "string" ? echo(body) : Buffer.from(echo(body.toString("latin1")), "latin1") };
      }
      const key = decodeURIComponent(new URL(req.url, "http://x").pathname.slice(`/${BUCKET}/`.length));
      if (req.method === "PUT") {
        bucket.objects.set(key, Buffer.from(req.body));
        return { status: 200 };
      }
      const stored = bucket.objects.get(key);
      return stored ? { status: 200, body: Buffer.from(stored) } : { status: 404 };
    });
    const p = new OrgFenceAuthorityProvisioner({
      store, keyRoot: KEY_ROOT, rearm: { expectation: EXPECTATION, maxAgeMs: MAX_AGE_MS }, now: () => NOW, log: () => {}, readbackDelayMs: 0,
    });
    assert.equal(await p.provision(ORG), outcome, name);
    assert.equal(requests.filter((req) => req.method === "PUT").length, outcome === "written" ? 1 : 0, name);
  }
});

const PROTO_ATTRIBUTE_CASES = (prefix: string): [string, string][] => {
  const empty = emptyListing(prefix);
  const root = (attributes: string) => empty.replace('<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">', `<ListVersionsResult${attributes}>`);
  const leaf = (attributes: string) => empty.replace("<IsTruncated>", `<IsTruncated${attributes}>`);
  return [
    ["root: a single __proto__", root(' __proto__="x"')],
    ["root: __proto__ beside xmlns", root(' xmlns="http://s3.amazonaws.com/doc/2006-03-01/" __proto__="x"')],
    ["root: duplicate __proto__", root(' __proto__="x" __proto__="y"')],
    ["root: duplicate __proto__ beside xmlns", root(' xmlns="http://s3.amazonaws.com/doc/2006-03-01/" __proto__="x" __proto__="y"')],
    ["root: constructor", root(' constructor="x"')],
    ["leaf: a single __proto__", leaf(' __proto__="x"')],
    ["leaf: duplicate __proto__", leaf(' __proto__="x" __proto__="y"')],
    ["leaf: hasOwnProperty", leaf(' hasOwnProperty="x"')],
    ["entry: duplicate __proto__ on a delete marker", listing(prefix, "false", '<DeleteMarker __proto__="x" __proto__="y"/>')],
  ];
};

test("listing: an unexpected __proto__ attribute (single or duplicate) on the root or a leaf is refused", () => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  for (const [name, body] of PROTO_ATTRIBUTE_CASES(prefix)) {
    assert.throws(() => listingHasHistory(body, prefix), FenceAuthorityStoreError, name);
  }
  // Valid controls are unchanged: xmlns on the root, none on the leaves.
  assert.equal(listingHasHistory(emptyListing(prefix), prefix), false);
  assert.equal(listingHasHistory(emptyListing(prefix).replace(' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"', ""), prefix), false);
  assert.equal(listingHasHistory(listing(prefix, "false", "<DeleteMarker/>"), prefix), true);
});

test("an unexpected __proto__ attribute through the real S3 store fails closed with zero PUTs; the valid control writes", async (t) => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  const cases: [string, string, ProvisionOutcome][] = [
    ...PROTO_ATTRIBUTE_CASES(prefix).map(([name, body]): [string, string, ProvisionOutcome] => [name, body, "failed"]),
    ["the valid control", emptyListing(prefix), "written"],
  ];
  for (const [name, body, outcome] of cases) {
    const bucket = new MemoryBucket();
    seedReceipt(bucket);
    const { requests, store } = await fakeS3(t, (req) => {
      const url = new URL(req.url, "http://x");
      if (req.method === "GET" && url.searchParams.has("versions")) {
        return { status: 200, body: body.replace(`<Prefix>${prefix}</Prefix>`, `<Prefix>${url.searchParams.get("prefix")!}</Prefix>`) };
      }
      const key = decodeURIComponent(url.pathname.slice(`/${BUCKET}/`.length));
      if (req.method === "PUT") {
        bucket.objects.set(key, Buffer.from(req.body));
        return { status: 200 };
      }
      const stored = bucket.objects.get(key);
      return stored ? { status: 200, body: Buffer.from(stored) } : { status: 404 };
    });
    const p = new OrgFenceAuthorityProvisioner({
      store, keyRoot: KEY_ROOT, rearm: { expectation: EXPECTATION, maxAgeMs: MAX_AGE_MS }, now: () => NOW, log: () => {}, readbackDelayMs: 0,
    });
    assert.equal(await p.provision(ORG), outcome, name);
    assert.equal(requests.filter((req) => req.method === "PUT").length, outcome === "written" ? 1 : 0, name);
  }
});

test("a malformed or truncated 200 listing through the real S3 store fails closed with zero PUTs", async (t) => {
  const prefix = `${KEY_ROOT}/${ORG}/`;
  for (const [name, body, outcome] of [
    ["opening tag only", "<ListVersionsResult>", "failed"],
    ["truncated document", emptyListing(prefix).slice(0, 120), "failed"],
    ["no IsTruncated", emptyListing(prefix).replace("<IsTruncated>false</IsTruncated>", ""), "failed"],
    ["truncated listing", listing(prefix, "true"), "skipped_not_empty"],
    ["an unclosed <Other> before the close", emptyListing(prefix).replace("</ListVersionsResult>", "<Other></ListVersionsResult>"), "failed"],
    ["an unknown child", emptyListing(prefix).replace("</ListVersionsResult>", "<Other>x</Other></ListVersionsResult>"), "failed"],
    ["a self-closing <DeleteMarker/>", listing(prefix, "false", "<DeleteMarker/>"), "skipped_not_empty"],
  ] as const) {
    const { requests, store } = await fakeS3(t, (req) => req.method === "GET" && req.url.includes("versions") ? { status: 200, body } : { status: 404 });
    const p = new OrgFenceAuthorityProvisioner({
      store, keyRoot: KEY_ROOT, rearm: { expectation: EXPECTATION, maxAgeMs: MAX_AGE_MS }, now: () => NOW, log: () => {}, readbackDelayMs: 0,
    });
    assert.equal(await p.provision(ORG), outcome, name);
    assert.equal(requests.filter((req) => req.method === "PUT").length, 0, name);
  }
});

// ---- the creation paths ---------------------------------------------------------------------

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };

/** A database whose transactions record whether the body is still running (not yet committed). */
async function trackedDatabase() {
  const database = new PGliteDatabase();
  await migrate(database);
  const state = { open: false };
  const tracked: typeof database = Object.create(database);
  tracked.transaction = (async (run: Parameters<typeof database.transaction>[0]) => database.transaction(async (tx) => {
    state.open = true;
    try {
      return await run(tx);
    } finally {
      state.open = false;
    }
  })) as typeof database.transaction;
  const organizations = async () =>
    (await database.query<{ id: string }>("SELECT id FROM organizations ORDER BY id")).rows.map((row) => row.id);
  return { database: tracked, raw: database, state, organizations };
}

function recordingHook(state: { open: boolean }, outcome: ProvisionOutcome = "written") {
  const calls: { organizationId: string; open: boolean }[] = [];
  const hook: OrgFenceAuthorityHook = {
    async provision(organizationId) {
      calls.push({ organizationId, open: state.open });
      return outcome;
    },
  };
  return { calls, hook };
}

test("createOrganization provisions the new id before COMMIT; uncertain rolls the organization back", async () => {
  const db = await trackedDatabase();
  const { calls, hook } = recordingHook(db.state);
  const store = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: hook });
  const created = await store.createOrganization({ name: "Acme", ownerEmail: "owner@acme.test", ownerName: "Owner" });
  assert.deepEqual(calls, [{ organizationId: created.id, open: true }]);
  assert.deepEqual(await db.organizations(), [created.id]);

  const gated = recordingHook(db.state, "skipped_sweeper");
  const gatedStore = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: gated.hook });
  const kept = await gatedStore.createOrganization({ name: "Gated", ownerEmail: "gated@acme.test", ownerName: "Gated" });
  assert.ok((await db.organizations()).includes(kept.id), "a gated org is still created");

  const uncertain = recordingHook(db.state, "uncertain");
  const failing = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: uncertain.hook });
  const before = await db.organizations();
  await assert.rejects(failing.createOrganization({ name: "Doomed", ownerEmail: "doomed@acme.test", ownerName: "Doomed" }),
    OrgFenceAuthorityUncertainError);
  assert.equal(uncertain.calls.length, 1);
  assert.deepEqual(await db.organizations(), before, "the id was never committed");
  await db.raw.close();
});

test("late PUT after rollback: the dead id is never committed and the retry gets a new id and its own marker", async () => {
  const db = await trackedDatabase();
  const bucket = eligible();
  let deadKey: string | undefined;
  bucket.beforePut = (key) => {
    deadKey = key;
    throw Object.assign(new Error("timed out"), { name: "TimeoutError" });
  };
  const { p } = provisioner(bucket);
  const store = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: p });
  await assert.rejects(store.createOrganization({ name: "Late", ownerEmail: "late@acme.test", ownerName: "Late" }),
    OrgFenceAuthorityUncertainError);
  const deadId = /fence-authority\/(.+)\.json$/.exec(deadKey!)![1]!;
  assert.deepEqual(await db.organizations(), []);
  // The timed-out PUT lands after the rollback.
  bucket.objects.set(deadKey!, enc(orgMarkerDoc(deadId, NOW)));

  bucket.beforePut = undefined;
  const retried = await store.createOrganization({ name: "Late", ownerEmail: "late@acme.test", ownerName: "Late" });
  assert.notEqual(retried.id, deadId, "an orphaned id is never reused");
  assert.deepEqual(await db.organizations(), [retried.id]);
  assert.equal(dec(bucket.objects.get(markerKey(retried.id))), expectedBytes(retried.id));
  assert.equal(dec(bucket.objects.get(deadKey!)), expectedBytes(deadId), "the late marker names only the dead id");
  await db.raw.close();
});

test("commit failure after a successful PUT: the orphaned marker names an id that never exists; the retry gets a new id", async () => {
  const db = await trackedDatabase();
  const bucket = eligible();
  const { p } = provisioner(bucket);
  const failing: typeof db.database = Object.create(db.database);
  failing.transaction = (async (run: Parameters<typeof db.database.transaction>[0]) => db.database.transaction(async (tx) => {
    await run(tx);
    throw Object.assign(new Error("could not serialize access due to read/write dependencies"), { code: "40001" });
  })) as typeof db.database.transaction;
  const doomed = new ControlPlaneStore(failing, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: p });
  await assert.rejects(doomed.createOrganization({ name: "Doomed", ownerEmail: "doomed@acme.test", ownerName: "Doomed" }),
    (error: { code?: string }) => error.code === "40001");
  const orphans = bucket.puts.filter((put) => put.result === "created").map((put) => put.key);
  assert.equal(orphans.length, 1, "the marker was written before COMMIT failed");
  assert.deepEqual(await db.organizations(), [], "the org never exists");

  const ids = new Set<string>();
  const store = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi", orgFenceAuthority: p });
  for (let i = 0; i < 5; i++) {
    const created = await store.createOrganization({ name: `Retry ${i}`, ownerEmail: `retry${i}@acme.test`, ownerName: "Retry" });
    assert.ok(!orphans.includes(markerKey(created.id)), "an orphaned id is never reused");
    ids.add(created.id);
  }
  assert.equal(ids.size, 5);
  assert.deepEqual((await db.organizations()).sort(), [...ids].sort());
  await db.raw.close();
});

test("the bootstrap organization is provisioned once, when created; an existing one never is", async () => {
  const db = await trackedDatabase();
  const { calls, hook } = recordingHook(db.state);
  const identity = new IdentityStore(db.database, KEYRING, {
    inviteTtlMs: 60_000,
    autoJoinDomains: [],
    issueSession: async () => { throw new Error("unused"); },
    orgFenceAuthority: hook,
  });
  const bootstrap = { organizationName: "Acme", adminEmail: null, adminEmails: [], adminName: "Admin", workspaceName: "Default" };
  const first = await identity.ensureOrganization(bootstrap);
  assert.ok(first.organizationId && "created" in first && first.created);
  assert.deepEqual(calls, [{ organizationId: first.organizationId, open: true }]);
  const again = await identity.ensureOrganization(bootstrap);
  assert.equal(again.organizationId, first.organizationId);
  assert.equal(calls.length, 1, "an existing organization takes the protected path");
  await db.raw.close();
});

test("without the flag no store calls a provisioner", async () => {
  const db = await trackedDatabase();
  const store = new ControlPlaneStore(db.database, KEYRING, 0, { tenancy: "multi" });
  await store.createOrganization({ name: "Plain", ownerEmail: "plain@acme.test", ownerName: "Plain" });
  assert.equal((await db.organizations()).length, 1);
  await db.raw.close();
});

// ---- config ---------------------------------------------------------------------------------

const BASE_ENV = {
  SELFHOST_HISTORY_UPLOAD_DIRECT: "on",
  SELFHOST_HISTORY_UPLOAD_BUCKET: BUCKET,
  SELFHOST_HISTORY_UPLOAD_REGION: "us-east-1",
  SELFHOST_HISTORY_UPLOAD_ROLE_ARN: "arn:aws:iam::123456789012:role/history-upload-test",
  SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN: KMS_ARN,
  SELFHOST_HISTORY_UPLOAD_WITNESS_KEY: "d2l0bmVzcy10ZXN0LWtleS0wMTIzNDU2Nzg5YWJjZGU",
};
const REARM_ENV = {
  SELFHOST_HISTORY_UPLOAD_REARM_NAMESPACE: "agent-relay-prod",
  SELFHOST_HISTORY_UPLOAD_REARM_CRONJOB: "agent-relay-rearm-sweeper",
  SELFHOST_HISTORY_UPLOAD_REARM_IMAGE_DIGESTS: DIGEST,
};

test("config: the flag is off by default, needs direct uploads and the sweeper expectation", () => {
  assert.equal(loadHistoryUploadConfig(BASE_ENV)?.orgFenceAuthority, undefined);
  assert.equal(loadHistoryUploadConfig({ ...BASE_ENV, SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "off" })?.orgFenceAuthority, undefined);
  assert.throws(() => loadHistoryUploadConfig({ ...BASE_ENV, SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "yes" }), /must be off or on/);
  assert.throws(() => loadHistoryUploadConfig({ SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" }), /requires SELFHOST_HISTORY_UPLOAD_DIRECT/);
  assert.throws(() => loadHistoryUploadConfig({ ...BASE_ENV, SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" }), /REARM_NAMESPACE/);
  assert.throws(() => loadHistoryUploadConfig({ ...BASE_ENV, ...REARM_ENV, SELFHOST_HISTORY_UPLOAD_REARM_IMAGE_DIGESTS: "latest",
    SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" }), /REARM_IMAGE_DIGESTS/);
  assert.throws(() => loadHistoryUploadConfig({ ...BASE_ENV, ...REARM_ENV, SELFHOST_HISTORY_UPLOAD_REARM_LEDGER_BUCKET: BUCKET,
    SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" }), /another bucket/);
  assert.throws(() => loadHistoryUploadConfig({ ...BASE_ENV, ...REARM_ENV, SELFHOST_HISTORY_UPLOAD_REARM_MAX_AGE_SECONDS: "3600",
    SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" }), /60 to 1800/);
  const on = loadHistoryUploadConfig({ ...BASE_ENV, ...REARM_ENV, SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY: "on" });
  assert.deepEqual(on?.orgFenceAuthority, { rearm: { expectation: EXPECTATION, maxAgeMs: 1_800_000 } });
});
