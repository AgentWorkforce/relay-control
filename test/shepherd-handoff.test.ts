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
  const closed = { ...activity, activity_id: 'b', status: 'done', dispatch: { state: 'none' },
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
