// Offline, report only. Never imports credentials or invokes a worker.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';

const id = z.string().trim().min(1).max(512);
const sha = z.string().regex(/^[0-9a-f]{64}$/);
const categories = ['tasks', 'commitments', 'approvals', 'branches', 'reviews',
  'releases', 'timers', 'workers', 'routes', 'subscriptions', 'holds'];
const coverage = z.strictObject(Object.fromEntries(categories.map(k => [k, id])));
const record = z.strictObject({
  category: z.enum(categories), key: sha, state: sha,
  disposition: z.enum(['tracked', 'held', 'uncertain', 'incumbent-only']),
});
const assessment = z.strictObject({
  sources: coverage, items: z.array(record), canDispatch: z.boolean(), canLand: z.boolean(),
});
const ledger = z.array(z.record(z.string(), z.unknown()));
const snapshot = z.strictObject({
  version: z.literal(1), workspace: id, repository: id, incumbent: id, shepherd: id,
  sweep: z.int().positive(), capturedAt: z.iso.datetime(), fenceReceipt: id,
  ledger, layered: assessment, thread: assessment,
  closed: z.array(z.strictObject({ category: z.enum(categories), key: sha, evidence: id })),
});
const bindings = new Map([
  ['AgentWorkforce/relay-control', ['layered-control', 'gpt-repo-relay-control-shepherd']],
  ['AgentWorkforce/relay-app', ['layered-relay-app', 'gpt-repo-relay-app-shepherd']],
]);
const digest = data => createHash('sha256').update(JSON.stringify(data, (_, value) =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
    : value)).digest('hex');
const issues = [];
const issue = (reason, key) => issues.push({ reason, key });
const read = file => JSON.parse(readFileSync(file, 'utf8'));
const identity = row => row.category + '/' + row.key;

const present = v => typeof v === 'string' && v.trim().length > 0;
const managedRow = row => row.tracking_version === 1 && present(row.activity_id);
const verified = v => present(v) || (Array.isArray(v) && v.length > 0 && v.every(present));
const closedStatuses = new Set(['done', 'dropped', 'failed', 'closed', 'merged', 'superseded']);

// Same fields and states as kit/ledger-reconcile.py. A completed native
// turn is a receipt, never acceptance of the work.
function checkNative(slot, receipt, expected, key) {
  if (!expected || receipt?.task_id !== expected) issue('native-task-mismatch', key);
  if (!present(receipt?.sender) || (slot === 'followup' && receipt.sender !== 'ledger-reconcile') ||
      !Number.isFinite(receipt?.updated) || !['queued', 'running', 'completed', 'failed', 'in_doubt'].includes(receipt.state) ||
      receipt.review_required !== ['completed', 'failed', 'in_doubt'].includes(receipt.state)) {
    issue('invalid-native-receipt', key);
  }
  if (receipt?.state === 'in_doubt') issue('reconcile-native-receipt', key);
}

function checkReceipts(row, key) {
  const native = row.native_receipts;
  if (native !== undefined && (!native || typeof native !== 'object' || Array.isArray(native))) {
    issue('invalid-native-receipts', key);
  } else for (const [slot, receipt] of Object.entries(native ?? {})) {
    const expected = slot === 'dispatch' ? row.dispatch_task_id :
      slot === 'followup' && present(row.checkpoint) ? 'ledger-' + row.activity_id + '-' + row.checkpoint.replace(/[:-]/g, '') : null;
    checkNative(slot, receipt, expected, key);
  }
  if (row.history !== undefined && !Array.isArray(row.history)) {
    issue('invalid-history', key);
    return;
  }
  // A whole receipt lifetime can fall between observations.
  for (const entry of row.history ?? []) {
    if (entry?.action !== 'native-receipt-retired') continue;
    const context = entry.context;
    const expected = entry.slot === 'dispatch' && Number.isSafeInteger(context?.delegation) && context.delegation > 0
      ? row.activity_id + '-d' + context.delegation
      : entry.slot === 'followup' && present(context?.checkpoint)
        ? 'ledger-' + row.activity_id + '-' + context.checkpoint.replace(/[:-]/g, '') : null;
    if (!expected || entry.task_id !== expected) issue('native-task-mismatch', key);
    checkNative(entry.slot, entry.receipt, entry.task_id, key);
  }
}

function inventory(rows) {
  const archived = [], items = [];
  const seen = new Set(), resources = new Set();
  for (const [i, row] of ledger.parse(rows).entries()) {
    const managed = managedRow(row);
    const key = digest(managed ? row.activity_id : ['legacy', i, row]);
    const state = digest(row);
    if (seen.has(key)) issue('duplicate-activity', key);
    seen.add(key);
    if (managed) {
      if (!Number.isSafeInteger(row.delegation) || row.delegation < 1 ||
          row.dispatch_task_id !== row.activity_id + '-d' + row.delegation) issue('dispatch-generation-mismatch', key);
      checkReceipts(row, key);
    }
    const dispatch = row.dispatch?.state;
    const uncertain = ['sending', 'uncertain'].includes(dispatch);
    const settled = ['none', 'not-sent'].includes(dispatch)
      || (dispatch === 'sent' && present(row.dispatch.message_id));
    if (closedStatuses.has(row.status) && !uncertain) {
      // Preserve the archive digest even when the row still needs investigation.
      if (!settled && (managed || row.dispatch !== undefined)) issue('unverified-dispatch', key);
      if (managed) {
        const evidence = row.closure?.evidence;
        const hasEvidence = verified(evidence);
        // Layered permits an explicit disposition note for failed or dropped work.
        const noted = ['failed', 'dropped'].includes(row.status) && present(row.closure?.note);
        if (row.closure?.outcome !== row.status || !(hasEvidence || noted)) issue('unverified-closure', key);
      }
      archived.push({ key, state, managed });
      continue;
    }
    for (const resource of [
      ...(Array.isArray(row.claims) ? row.claims.map(c => ['claim', c]) : []),
      ...['work_key', 'branch', 'pr', 'dispatch_task_id'].filter(k => row[k]).map(k => [k, row[k]]),
    ]) {
      const ref = digest(resource);
      if (resources.has(ref)) issue('overlapping-resource', key);
      resources.add(ref);
    }
    const complete = managed && ['open', 'working', 'waiting', 'blocked', 'review'].includes(row.status)
      && (present(row.branch) || present(row.pr) || present(row.non_code)) && [row.agent, row.work_key, row.done_when, row.checkpoint,
      row.dispatch_task_id].every(present) && Number.isSafeInteger(row.delegation) && row.delegation > 0
      && Array.isArray(row.claims) && row.claims.every(present)
      && settled;
    const disposition = uncertain ? 'uncertain' : complete ? 'tracked' : 'held';
    if (disposition !== 'tracked') issue(uncertain ? 'reconcile-original-dispatch' : 'retain-incumbent-hold', key);
    items.push({ category: managed ? 'tasks' : 'holds', key, state, disposition });
  }
  return { items, archived };
}

function index(assessment, label) {
  const map = new Map();
  for (const row of assessment.items) {
    const key = identity(row);
    if (map.has(key)) issue(label + '-duplicate', key);
    map.set(key, row);
    if (row.category === 'approvals') {
      if (row.disposition !== 'incumbent-only') issue('approval-transfer-forbidden', key);
    } else if (row.category === 'holds' || row.disposition !== 'tracked') {
      issue(label + '-unresolved', key);
    }
  }
  return map;
}

function inspect(s, writer) {
  const pair = bindings.get(s.repository);
  if (!pair || pair[0] !== s.incumbent || pair[1] !== s.shepherd) issue('binding-mismatch');
  for (const side of ['layered', 'thread']) {
    if (s[side].canDispatch !== (side === writer) || s[side].canLand !== (side === writer)) {
      issue(side + '-writer-fence');
    }
  }
  const incumbentSources = new Set(Object.values(s.layered.sources));
  for (const category of categories) {
    if (incumbentSources.has(s.thread.sources[category])) issue('shared-assessment-' + category);
  }
  const layered = index(s.layered, 'layered');
  const thread = index(s.thread, 'thread');
  for (const category of ['routes', 'subscriptions', 'timers']) {
    if (!s.layered.items.some(row => row.category === category)) issue('missing-' + category);
  }
  for (const key of new Set([...layered.keys(), ...thread.keys()])) {
    if (!isDeepStrictEqual(layered.get(key), thread.get(key))) issue('assessment-mismatch', key);
  }
  for (const row of inventory(s.ledger).items) {
    if (!isDeepStrictEqual(layered.get(identity(row)), row)) issue('missing-ledger-state', identity(row));
  }
  return layered;
}

// Replay only the new bookkeeping entries. No transport or task operations.
// A reassignment snapshots dispatch before resetting its attempt counter.
function dispatchMatches(original, added, current) {
  let state = original?.state, attempt = original?.attempt, betweenOwners = false;
  const matches = d => d?.state === state && d?.attempt === attempt;
  for (const h of added) {
    if (!present(h?.action)) return false;
    if (h.action === 'previous-owner') {
      if (betweenOwners || !matches(h.dispatch)) return false;
      betweenOwners = true;
    } else if (h.action === 'reassign') {
      if (!betweenOwners) return false;
      betweenOwners = false;
      state = 'none';
      attempt = 0;
    } else if (h.action.startsWith('dispatch:')) {
      if (betweenOwners) return false;
      const action = h.action.slice('dispatch:'.length);
      if (action === 'begin') {
        if (!['none', 'not-sent'].includes(state) || !Number.isSafeInteger(attempt) || attempt < 0) return false;
        state = 'sending';
        attempt++;
      } else {
        if (!['sending', 'uncertain'].includes(state) || !['sent', 'not-sent', 'uncertain'].includes(action) ||
            (state === 'uncertain' && !verified(h.evidence)) || (action !== 'sent' && !present(h.note))) return false;
        state = action;
      }
    }
  }
  return !betweenOwners && matches(current);
}

// Both reports can match a damaged second ledger. Compare the source rows
// themselves, including activities closed during the handoff window.
function continuity(before, after) {
  const current = new Map(after.filter(managedRow).map(r => [r.activity_id, r]));
  const baseline = new Map(before.filter(managedRow).map(r => [r.activity_id, r]));
  for (const [id, row] of current) {
    if (baseline.has(id)) continue;
    // Layered starts each new or adopted activity unsent at generation one.
    const initial = Array.isArray(row.history) && row.history.find(h => h?.action === 'previous-owner');
    baseline.set(id, { activity_id: id, work_key: row.work_key, agent: initial ? initial.owner : row.agent,
      delegation: 1, dispatch: { state: 'none', attempt: 0 } });
  }
  for (const old of baseline.values()) {
    const key = digest(old.activity_id);
    const row = current.get(old.activity_id);
    if (!row) { issue('missing-activity', key); continue; }
    if (closedStatuses.has(old.status)) {
      if (!isDeepStrictEqual(old, row)) issue('archive-changed', key);
      continue;
    }
    if (old.work_key !== row.work_key) issue('work-key-changed', key);
    const prior = old.history ?? [], history = row.history ?? [];
    if (!Array.isArray(prior) || !Array.isArray(history) ||
        !isDeepStrictEqual(prior, history.slice(0, prior.length))) {
      issue('history-rewritten', key);
      continue;
    }
    const added = history.slice(prior.length);
    if (!dispatchMatches(old.dispatch, added, row.dispatch)) issue('dispatch-history-mismatch', key);
    for (const [slot, receipt] of Object.entries(old.native_receipts ?? {})) {
      const live = row.native_receipts?.[slot];
      // Native status may have advanced since the previous observation.
      const retirement = added.find(h => h?.action === 'native-receipt-retired' &&
        h.slot === slot && h.task_id === receipt?.task_id);
      const retained = live?.task_id === receipt?.task_id ? live : retirement?.receipt;
      if (!retained || !receipt) { issue('lost-native-receipt', key); continue; }
      if (retained.sender !== receipt.sender || retained.updated < receipt.updated ||
          (retained.state !== receipt.state && (receipt.review_required || retained.updated === receipt.updated))) {
        issue('native-receipt-drift', key);
      }
    }
    if (!Number.isSafeInteger(row.delegation) || row.delegation < old.delegation) {
      issue('generation-regressed', key);
      continue;
    }
    const changes = added.filter(h => ['previous-owner', 'reassign'].includes(h?.action));
    const count = row.delegation - old.delegation;
    if (count === 0 && old.agent !== row.agent) issue('owner-without-reassignment', key);
    if (changes.length !== count * 2) { issue('missing-handoff', key); continue; }
    if (old.dispatch?.state === 'sent' && !isDeepStrictEqual(old.dispatch,
        count ? changes[0].dispatch : row.dispatch)) issue('lost-sent-receipt', key);
    for (let i = 0; i < changes.length; i += 2) {
      const previous = changes[i], change = changes[i + 1];
      const nextOwner = i + 2 < changes.length ? changes[i + 2].owner : row.agent;
      const sent = previous.dispatch?.state === 'sent';
      if (previous.action !== 'previous-owner' || previous.delegation !== old.delegation + i / 2 ||
          (i === 0 && previous.owner !== old.agent) || !present(previous.owner) ||
          !present(nextOwner) || previous.owner === nextOwner || change.action !== 'reassign' ||
          (sent ? !present(previous.dispatch.message_id) || !verified(change.evidence)
            : !['none', 'not-sent'].includes(previous.dispatch?.state))) issue('invalid-handoff', key);
    }
  }
}

function check(before, after, rollback) {
  continuity(before.ledger, after.ledger);
  const a = inspect(before, rollback ? 'thread' : 'layered');
  const b = inspect(after, rollback ? null : 'layered');
  for (const field of ['workspace', 'repository', 'incumbent', 'shepherd']) {
    if (before[field] !== after[field]) issue('scope-mismatch');
  }
  const elapsed = Date.parse(after.capturedAt) - Date.parse(before.capturedAt);
  if (before.sweep + 1 !== after.sweep || elapsed <= 0 || elapsed > 15 * 60000 ||
      (!rollback && elapsed < 10 * 60000) || Date.parse(after.capturedAt) > Date.now()) issue('invalid-sweep-window');
  const priorSources = new Set([before.fenceReceipt, ...Object.values(before.layered.sources),
    ...Object.values(before.thread.sources)]);
  if (priorSources.has(after.fenceReceipt)) issue('replayed-fence-receipt');
  for (const side of ['layered', 'thread']) {
    for (const category of categories) {
      if (priorSources.has(after[side].sources[category])) issue('replayed-' + side + '-' + category);
    }
  }
  const closed = new Set();
  for (const row of after.closed) {
    const key = identity(row);
    if (closed.has(key) || b.has(key) || !a.has(key)) issue('invalid-closure', key);
    closed.add(key);
  }
  for (const key of a.keys()) {
    if (!b.has(key) && !closed.has(key)) issue('lost-without-evidence', key);
  }
  return { before: a.size, after: b.size, closed: closed.size };
}

const [mode, ...paths] = process.argv.slice(2);
try {
  let result;
  if (mode === 'inventory' && paths.length === 1) result = inventory(read(paths[0]));
  else if (mode === 'fingerprint' && paths.length === 1) result = { digest: digest(read(paths[0])) };
  else if (['compare', 'rollback'].includes(mode) && paths.length === 2) {
    result = check(snapshot.parse(read(paths[0])), snapshot.parse(read(paths[1])), mode === 'rollback');
  } else throw new Error();
  console.log(JSON.stringify({ mode, authorized: false, ...result, issues }));
  process.exitCode = issues.length ? 1 : 0;
} catch {
  console.error(JSON.stringify({ authorized: false, error: 'Invalid arguments or input. See docs/shepherd-handoff.md' }));
  process.exitCode = 2;
}
