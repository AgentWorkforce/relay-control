import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

function run(mode: string, expected: number, ...inputs: unknown[]) {
  const dir = mkdtempSync(join(tmpdir(), 'shepherd-test-'));
  try {
    const paths = inputs.map((input, i) => {
      const path = join(dir, String(i));
      writeFileSync(path, JSON.stringify(input));
      return path;
    });
    const { status, stdout, stderr } = spawnSync(process.execPath,
      ['scripts/shepherd-handoff.mjs', mode, ...paths], { encoding: 'utf8' });
    assert.equal(status, expected, stdout + stderr);
    assert.doesNotMatch(stdout + stderr, /private-note/);
    const result = JSON.parse(stdout || stderr);
    assert.equal(result.authorized, false);
    return result;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const activity = { tracking_version: 1, activity_id: 'a', status: 'working', branch: 'review/ui',
  work_key: 'ui', agent: 'worker', delegation: 3, dispatch_task_id: 'a-d3', done_when: 'private-note',
  checkpoint: '2026-01-01T12:00:00Z', claims: ['app-ui'], dispatch: { state: 'sent', message_id: 'm' } };

function sweep(n: number, writer = 'layered') {
  const side = (name: string) => ({
    sources: Object.fromEntries(['tasks', 'commitments', 'approvals', 'branches', 'reviews',
      'releases', 'timers', 'workers', 'routes', 'subscriptions', 'holds'].map(k => [k, name + k + n])),
    canDispatch: writer === name, canLand: writer === name,
    items: [{ category: 'approvals', key: 'a'.repeat(64), state: 'b'.repeat(64), disposition: 'incumbent-only' },
      ...['routes', 'subscriptions', 'timers'].map(category =>
        ({ category, key: 'c'.repeat(64), state: 'd'.repeat(64), disposition: 'tracked' }))],
  });
  return { version: 1, workspace: 'staging', repository: 'AgentWorkforce/relay-app', incumbent: 'layered-relay-app',
    shepherd: 'gpt-repo-relay-app-shepherd', sweep: n, capturedAt: new Date(600000 * n).toISOString(),
    fenceReceipt: 'receipt-' + n, ledger: [] as unknown[], layered: side('layered'), thread: side('thread'), closed: [] };
}

test('inventory retains vague legacy work, dispatch uncertainty, overlapping claims and archive', () => {
  const result = run('inventory', 1, [{ status: 'done?' }, { status: 'done' }, activity,
    { ...activity, activity_id: 'b', dispatch: { state: 'uncertain' } }]);
  assert.deepEqual(result.items.map((i: { disposition: string }) => i.disposition), ['held', 'tracked', 'uncertain']);
  assert.equal(result.archived.length, 1);
  assert.match(JSON.stringify(result.issues), /overlapping-resource/);
  run('inventory', 2, [null]);
});

test('both reports must cover the full ledger including native state', () => {
  const a = sweep(1), b = sweep(2);
  const item = run('inventory', 0, [activity]).items[0];
  a.ledger.push(activity);
  b.ledger.push(activity);
  run('compare', 1, a, b);
  for (const s of [a, b]) {
    s.layered.items.push(item);
    s.thread.items.push(item);
  }
  run('compare', 0, a, b);
  b.ledger = [{ ...activity, delegation: 4 }];
  run('compare', 1, a, b);
});

test('reject replay, scope drift, missing source, duplicate, head drift and approval inheritance', () => {
  const a = sweep(1), b = sweep(2);
  run('compare', 1, a, a);
  run('compare', 1, a, { ...b, workspace: 'other' });
  run('compare', 1, a, { ...b, incumbent: 'other' });
  run('compare', 2, a, { ...b, thread: { ...b.thread, sources: {} } });
  b.thread.items.push(b.thread.items[0]!);
  run('compare', 1, a, b);
  b.thread.items.pop();
  b.thread.items[0]!.state = 'c'.repeat(64);
  run('compare', 1, a, b);
  b.layered.items[0]!.state = 'c'.repeat(64);
  b.thread.items[0]!.disposition = b.layered.items[0]!.disposition = 'tracked';
  run('compare', 1, a, b);
});

test('rollback requires drained writers and evidence for disappearing work', () => {
  const a = sweep(1, 'thread'), b = sweep(2, 'none');
  run('rollback', 0, a, b);
  b.thread.canLand = true;
  run('rollback', 1, a, b);
  b.thread.canLand = false;
  b.thread.items.shift();
  b.layered.items.shift();
  run('rollback', 1, a, b);
  run('rollback', 0, a, { ...b, closed: [{ category: 'approvals', key: 'a'.repeat(64), evidence: 'revocation' }] });
});

test('working remains managed and unkeyed waiting stays held even alongside a verified closure', () => {
  const closed = { ...activity, activity_id: 'b', dispatch_task_id: 'b-d3', status: 'done', dispatch: { state: 'none' },
    closure: { outcome: 'done', evidence: ['private-note'] } };
  const inv = run('inventory', 1, [activity, { status: 'waiting' }, closed]);
  assert.deepEqual(inv.items.map((r: { disposition: string }) => r.disposition), ['tracked', 'held']);
  assert.equal(inv.archived.length, 1);
  assert.deepEqual(inv.issues.map((r: { reason: string }) => r.reason), ['retain-incumbent-hold']);
  run('inventory', 0, [closed]);
  for (const status of ['failed', 'dropped']) {
    run('inventory', 0, [{ ...closed, status, closure: { outcome: status, note: 'private-note', evidence: [] } }]);
  }
  run('inventory', 1, [{ ...closed, closure: { outcome: 'done', note: 'private-note', evidence: [] } }]);
  for (const evidence of [[], ['  '], ['ok', null], undefined]) {
    run('inventory', 1, [{ ...closed, closure: { outcome: 'done', evidence } }]);
  }
  run('inventory', 1, [{ ...closed, closure: { outcome: 'failed', evidence: ['ok'] } }]);
  run('inventory', 1, [{ ...closed, dispatch: { state: 'sent' } }]);
  run('inventory', 1, [{ ...closed, dispatch: { state: 'in_doubt' } }]);
});

test('independent receipts cannot be recycled across categories, sides or sweep numbers', () => {
  const a = sweep(1), b = sweep(2);
  b.thread.sources.routes = a.layered.sources.tasks!;
  run('compare', 1, a, b);
  const c = sweep(2);
  c.thread.sources.routes = c.layered.sources.workers!;
  run('compare', 1, a, c);
  const d = sweep(2);
  d.thread.sources.routes = d.thread.sources.workers!;
  run('compare', 0, a, d);
});

function withActivity(n: number, row: Record<string, unknown>, writer = 'layered', inventoryExit = 0) {
  const s = sweep(n, writer);
  const item = run('inventory', inventoryExit, [row]).items[0];
  s.ledger.push(row);
  if (item) for (const side of [s.layered, s.thread]) side.items.push(item);
  return s;
}

test('matching reports cannot conceal a lost sent receipt, ownership change or rewritten history', () => {
  const first = { ...activity, history: [{ action: 'checked', note: 'private-note' }] };
  const a = withActivity(1, first);
  for (const [reason, row] of [
    ['owner-without-reassignment', { ...first, agent: 'other' }],
    ['work-key-changed', { ...first, work_key: 'other' }],
    ['generation-regressed', { ...first, delegation: 2, dispatch_task_id: 'a-d2' }],
    ['lost-sent-receipt', { ...first, dispatch: { state: 'sent', message_id: 'different' } }],
    ['history-rewritten', { ...first, history: [] }],
    ['missing-handoff', { ...first, agent: 'other', delegation: 4, dispatch_task_id: 'a-d4' }],
  ] as const) {
    const result = run('compare', 1, a, withActivity(2, row));
    assert.ok(result.issues.some((i: { reason: string }) => i.reason === reason), reason);
  }
});

test('rollback preserves the previous owner, dispatch and native receipt through reassignment', () => {
  const receipt = { task_id: 'a-d3', state: 'completed', sender: 'lead', updated: 1, review_required: true };
  const first = { ...activity, native_receipts: { dispatch: receipt }, history: [] };
  const a = withActivity(1, first, 'thread');
  const previous = { action: 'previous-owner', owner: activity.agent, delegation: 3, dispatch: activity.dispatch };
  const retired = { action: 'native-receipt-retired', slot: 'dispatch', context: { delegation: 3 }, task_id: 'a-d3', receipt };
  const change = { action: 'reassign', evidence: ['private-note'] };
  const next = { ...activity, agent: 'other', delegation: 4, dispatch_task_id: 'a-d4',
    dispatch: { state: 'none', attempt: 0 }, history: [previous, retired, change] };
  const after = (history: unknown[]) => withActivity(2, { ...next, history }, 'none');
  run('rollback', 0, a, after(next.history));
  for (const history of [
    [previous, change], [previous, retired, { ...change, evidence: [] }],
    [{ ...previous, owner: 'other' }, retired, change],
    [{ ...previous, dispatch: { state: 'none' } }, retired, change],

  ]) run('rollback', 1, a, after(history));
  run('inventory', 1, [{ ...next, history: [previous, { ...retired, receipt: { ...receipt, task_id: 'other' } }, change] }]);
});

test('native tasks must match the current generation and literal checkpoint', () => {
  const receipt = { sender: 'lead', state: 'running', updated: 1, review_required: false };
  const native = { dispatch: { ...receipt, task_id: 'a-d3' },
    followup: { ...receipt, sender: 'ledger-reconcile', task_id: 'ledger-a-20260101T120000Z' } };
  run('inventory', 0, [{ ...activity, native_receipts: native }]);
  for (const row of [
    { ...activity, delegation: 4 },
    { ...activity, native_receipts: { dispatch: { ...receipt, task_id: 'a-d2' } } },
    { ...activity, native_receipts: native, checkpoint: '2026-01-02T12:00:00Z' },
    { ...activity, native_receipts: { unknown: {} } },
  ]) run('inventory', 1, [row]);
});

test('a closure requires the managed archive row and keeps it immutable', () => {
  const first = withActivity(1, activity);
  const closed = { ...activity, status: 'done', closure: { outcome: 'done', evidence: ['private-note'] } };
  const second = withActivity(2, closed);
  const evidence = [{ category: 'tasks', key: first.layered.items.at(-1)!.key, evidence: 'receipt' }];
  run('compare', 0, first, { ...second, closed: evidence });
  run('compare', 1, first, { ...second, ledger: [], closed: evidence });
  run('compare', 1, second, withActivity(3, { ...closed, agent: 'different' }));
  run('compare', 0, second, withActivity(3, closed));
});

test('native receipt uncertainty or metadata loss cannot pass as an unchanged task ID', () => {
  const receipt = { task_id: 'a-d3', sender: 'lead', state: 'running', updated: 20, review_required: false };
  const withReceipt = (dispatch: unknown) => ({ ...activity, native_receipts: { dispatch } });
  const a = withActivity(1, withReceipt(receipt));
  run('inventory', 1, [withReceipt({ ...receipt, state: 'in_doubt', review_required: true })]);
  run('inventory', 1, [withReceipt({ task_id: 'a-d3' })]);
  run('compare', 1, a, withActivity(2, withReceipt({ ...receipt, updated: 19 })));
  run('compare', 1, a, withActivity(2, withReceipt({ ...receipt, sender: 'other' })));
  run('compare', 0, a, withActivity(2, withReceipt({ ...receipt, state: 'completed', updated: 21, review_required: true })));
});

test('each generation accounts for sends made between snapshots, including reconciled uncertainty', () => {
  const empty = { state: 'none', attempt: 0 };
  const first = { ...activity, history: [], dispatch: empty };
  const begin = { action: 'dispatch:begin' };
  const sent = { action: 'dispatch:sent' };
  const uncertain = { action: 'dispatch:uncertain', note: 'timeout' };
  const closedAttempt = { action: 'dispatch:not-sent', note: 'refused', evidence: ['receipt'] };
  const dispatched = { ...activity.dispatch, attempt: 1 };
  const prior = { action: 'previous-owner', owner: activity.agent, delegation: 3, dispatch: dispatched };
  const change = { action: 'reassign', evidence: ['handoff'] };
  const a = withActivity(1, first);
  const b = (history: unknown[], dispatch: object = empty) => withActivity(2, { ...first, history, dispatch });
  run('compare', 1, a, b([begin, sent]));
  run('rollback', 1, withActivity(1, first, 'thread'),
    withActivity(2, { ...first, history: [begin, uncertain] }, 'none'));
  run('compare', 1, a, b([begin, uncertain, sent], dispatched));
  run('compare', 0, a, b([begin, uncertain, closedAttempt, begin, sent], { ...dispatched, attempt: 2 }));
  run('compare', 1, a, b([begin, sent], { ...dispatched, attempt: 2 }));
  const moved = { ...first, delegation: 4, dispatch_task_id: 'a-d4', agent: 'second' };
  run('compare', 0, a, withActivity(2, { ...moved, history: [begin, sent, prior, change] }));
  run('compare', 1, a, withActivity(2, { ...moved, history: [begin, sent, { ...prior, dispatch: empty }, change] }));
});

test('a new activity cannot lose a send made after the first sweep', () => {
  const added = { ...activity, delegation: 1, dispatch_task_id: 'a-d1',
    history: [{ action: 'dispatch:begin' }, { action: 'dispatch:sent' }] };
  const lost = { ...added, dispatch: { state: 'none', attempt: 0 } };
  run('compare', 1, sweep(1), withActivity(2, lost));
  run('rollback', 1, sweep(1, 'thread'), withActivity(2, lost, 'none'));
  run('compare', 0, sweep(1), withActivity(2, { ...added, dispatch: { ...activity.dispatch, attempt: 1 } }));
});

test('a receipt created and retired entirely between sweeps still needs reconciliation', () => {
  const task_id = 'ledger-a-20260101T120000Z';
  const retired = { action: 'native-receipt-retired', slot: 'followup', context: { checkpoint: activity.checkpoint }, task_id,
    receipt: { task_id, sender: 'ledger-reconcile', state: 'in_doubt', updated: 1, review_required: true } };
  const a = withActivity(1, activity);
  const b = (state: string) => withActivity(2, { ...activity, checkpoint: '2026-01-02T12:00:00Z',
    history: [{ ...retired, receipt: { ...retired.receipt, state } }] }, 'layered', state === 'in_doubt' ? 1 : 0);
  run('compare', 1, a, b('in_doubt'));
  run('compare', 0, a, b('completed'));
});

test('a previously terminal receipt cannot revert to running, even at a newer timestamp', () => {
  const receipt = { task_id: 'a-d3', sender: 'lead', state: 'completed', updated: 20, review_required: true };
  const a = withActivity(1, { ...activity, native_receipts: { dispatch: receipt } });
  for (const updated of [20, 21]) {
    const dispatch = { ...receipt, state: 'running', updated, review_required: false };
    run('compare', 1, a, withActivity(2, { ...activity, native_receipts: { dispatch } }));
  }
});
