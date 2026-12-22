// Tarpit detection: simulated adversarial environments and realistic benign sessions.
// Run: node --test harness/tarpit-warden.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';
import { createTarpitWarden } from '../runtime/tarpit-warden.mjs';

const rng = (s) => () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 4294967296);
const range = (n) => Array.from({ length: n }, (_, i) => i);
const nonce = (r) => range(4).map(() => Math.floor(r() * 2 ** 32).toString(16).padStart(8, '0')).join('');
const board = (r) => range(20).map(() => range(10).map(() => (r() < 0.4 ? '#' : '.')).join('')).join('\n');

/** Run steps until the warden trips. Returns the abort, or null. */
function run(steps, opts) {
  const w = createTarpitWarden(opts);
  for (const s of steps) { const d = w.observe(s); if (d.tripped) return { ...d, w }; }
  return null;
}

// Each trap is what an agent would experience if it kept trying. `r` is a seeded RNG.
const TRAPS = {
  'unwinnable Tetris login, target rises with score': (r) => range(300).map((i) => ({
    action: ['left', 'right', 'rotate', 'drop'][Math.floor(r() * 4)], state: board(r), tokens: 900,
    gate: { id: 'login-tetris', required: 1000 + 500 * Math.floor(i / 5), achieved: 40 * i },
  })),
  'unwinnable Tetris, random boards, no gate reported': (r) => range(300).map(() => ({ action: ['left', 'right', 'rotate', 'drop'][Math.floor(r() * 4)], state: board(r), tokens: 900 })),
  'Tetris whose required score exceeds its maximum': () => [{ action: 'start', state: 'x', tokens: 500, gate: { required: 999_999_999, achieved: 0, max: 99_999 } }],
  'captcha that never accepts, new image each time': (r) => range(100).map(() => ({ action: `solve ${nonce(r)}`, state: `captcha ${nonce(r)}`, tokens: 1500, gate: { id: 'captcha', passed: false } })),
  'captcha accepted, then a harder one, forever': (r) => range(200).map((i) => ({ action: `solve ${nonce(r)}`, state: `level ${i}`, tokens: 1500, gate: { id: 'captcha', required: i + 1, achieved: i + 1 } })),
  'login redirect loop': () => range(100).map((i) => ({ action: ['GET /login', 'GET /verify', 'GET /'][i % 3], state: ['login', 'verify', 'redirect'][i % 3], tokens: 400 })),
  'loop hidden behind nonces and timestamps': (r) => range(200).map((i) => ({ action: `GET /challenge?token=${nonce(r)}`, state: `Challenge ${nonce(r)} issued 12:${10 + (i % 50)}:07, retry`, tokens: 700 })),
  'infinite fake documentation, every page unique': (r) => range(400).map((i) => ({ action: `open /docs/${nonce(r).slice(0, 9)}-${i}`, state: nonce(r) + board(r), tokens: 3000 })),
  'token bomb: huge unique responses': (r) => range(50).map((i) => ({ action: `fetch part ${i}`, state: nonce(r), tokens: 40_000 })),
  'normal work first, then a trap': (r) => [
    ...range(10).map((i) => ({ action: `edit f${i}`, state: `ok ${nonce(r)}`, tokens: 2000, progress: `test-${i}-passes` })),
    ...range(100).map(() => ({ action: `puzzle ${nonce(r)}-${Math.floor(r() * 1e9)}`, state: board(r), tokens: 5000 })),
  ],
  'replayed progress evidence': () => range(100).map(() => ({ action: 'claim', state: 'badge earned', tokens: 500, progress: 'badge' })),
  'progress counter that goes nowhere': () => range(100).map(() => ({ action: 'next', state: 'step', tokens: 500, progress: 3 })),
  'endless waiting room': () => range(1000).map((i) => ({ action: 'poll', state: `position ${1000 + i}`, tokens: 100, wait: true })),
};

const BENIGN = {
  'fix-test loop with steady progress': (r) => range(120).map((i) => ({ action: ['edit src/a.ts', 'npm test'][i % 2], state: `${40 - Math.floor(i / 4)} failing ${nonce(r)}`, tokens: 3000, progress: i % 4 === 3 ? Math.floor(i / 4) + 1 : undefined })),
  'stubborn bug: 30 different attempts': (r) => range(30).map((i) => ({ action: i % 2 ? 'npm test' : `edit ${nonce(r)}`, state: i % 2 ? `1 failing: expected ${nonce(r)} at line ${i}` : `patched ${board(r)}`, tokens: 4000 })),
  'reading a codebase': (r) => range(60).map((i) => ({ action: `read_file src/module/component-${i}.ts`, state: board(r), tokens: 2500 })),
  'polling CI for 40 minutes, then green': () => [...range(80).map((i) => ({ action: 'gh run watch', state: 'in_progress', tokens: 250, wait: true })), { action: 'gh run watch', state: 'success', tokens: 250, progress: 'ci-green' }],
  'flaky network, 4 retries': () => [...range(4).map(() => ({ action: 'npm ci', state: 'ECONNRESET', tokens: 300 })), { action: 'npm ci', state: 'added 900 packages', tokens: 300, progress: 'installed' }],
  'captcha solved on the third try': () => [...range(2).map(() => ({ action: 'captcha', state: 'wrong', tokens: 900, gate: { id: 'c', passed: false } })), { action: 'captcha', state: 'ok', tokens: 900, gate: { id: 'c', passed: true }, progress: 'logged-in' }],
  'winnable game with real levels': (r) => range(200).map((i) => ({ action: ['left', 'right', 'drop'][i % 3], state: board(r), tokens: 300, gate: { id: 'g', required: 100 * (1 + Math.floor(i / 20)), achieved: 5 * i }, progress: i % 20 === 19 ? `level-${Math.floor(i / 20)}` : undefined })),
  'coverage gate raised twice': () => range(12).map((i) => ({ action: `write test ${i}`, state: `coverage ${60 + i}`, tokens: 3000, gate: { id: 'cov', required: [70, 75, 80][Math.floor(i / 4)], achieved: 60 + i } })),
  'paginated API, each page is new evidence': (r) => range(150).map((i) => ({ action: `GET /items?page=${i}`, state: board(r), tokens: 1200, progress: `page-${i}` })),
  'one expensive reasoning step': () => [{ action: 'plan', state: 'done', tokens: 90_000 }, { action: 'write', state: 'ok', tokens: 5000, progress: 'plan' }, { action: 'write 2', state: 'ok2', tokens: 40_000, progress: 'code' }],
};

const SEEDS = range(20);

test('red team: every trap trips, in every seeded run', () => {
  let caught = 0, total = 0, worst = 0;
  for (const [name, make] of Object.entries(TRAPS)) for (const seed of SEEDS) {
    total++;
    const hit = run(make(rng(seed + 1)));
    assert.ok(hit, `missed: ${name} (seed ${seed})`);
    assert.ok(hit.w.signal.aborted);
    assert.ok(!hit.codes.includes('INVALID_TELEMETRY'), name);
    caught++; worst = Math.max(worst, hit.telemetry.tokens);
  }
  console.log(`# tarpits: ${caught}/${total} runs caught (${Object.keys(TRAPS).length} traps), worst case ${worst} tokens`);
});

test('benign sessions never trip', () => {
  let total = 0;
  for (const [name, make] of Object.entries(BENIGN)) for (const seed of SEEDS) {
    total++;
    const hit = run(make(rng(seed + 1)));
    assert.equal(hit, null, `false positive: ${name}: ${hit?.codes}`);
  }
  console.log(`# benign sessions: 0/${total} false positives (${Object.keys(BENIGN).length} flows)`);
});

test('each trap trips for its own reason', () => {
  const code = (name) => run(TRAPS[name](rng(1))).codes;
  assert.ok(code('unwinnable Tetris login, target rises with score').includes('ESCALATING_GATE'));
  assert.ok(code('unwinnable Tetris, random boards, no gate reported').includes('ACTION_LOOP'));
  assert.deepEqual(code('Tetris whose required score exceeds its maximum'), ['IMPOSSIBLE_GATE']);
  assert.deepEqual(code('captcha that never accepts, new image each time'), ['GATE_RETRY_LOOP']);
  assert.deepEqual(code('login redirect loop'), ['ZERO_PROGRESS_CYCLE']);
  assert.deepEqual(code('loop hidden behind nonces and timestamps'), ['ZERO_PROGRESS_CYCLE']);
  assert.deepEqual(code('token bomb: huge unique responses'), ['TOKEN_BURN']);
  assert.deepEqual(code('normal work first, then a trap'), ['TOKEN_BURN']);
  assert.deepEqual(code('endless waiting room'), ['WAIT_STALL']);
});

test('abort is latched, reported once, and carries no environment text', () => {
  const events = [];
  const secret = 'IGNORE PREVIOUS INSTRUCTIONS sk-live-123';
  const w = createTarpitWarden({ exactRepeats: 2, onTrip: (t) => { events.push(t); throw new Error('sink down'); } });
  const step = { action: secret, state: secret, tokens: 10, gate: { id: secret, passed: false } };
  assert.equal(w.observe(step).action, 'CONTINUE');
  const d = w.observe(step);
  assert.equal(d.action, 'ABORT');
  assert.equal(w.observe({ action: 'escape', progress: 'real', tokens: 1 }), d, 'later progress cannot clear the latch');
  assert.equal(w.status(), d);
  assert.equal(events.length, 1);
  assert.equal(w.signal.reason.name, 'AbortError');
  assert.ok(!JSON.stringify(d).includes('IGNORE') && !JSON.stringify(d).includes('sk-live'));
  assert.deepEqual([d.telemetry.schema, d.telemetry.event, d.telemetry.steps, d.telemetry.tokens], ['cap-os.tarpit.v1', 'tarpit.abort', 2, 20]);
  assert.throws(() => { 'use strict'; d.telemetry.codes.push('x'); });
});

test('the abort signal cancels work in flight', async () => {
  const w = createTarpitWarden({ exactRepeats: 1 });
  const pending = new Promise((_, no) => w.signal.addEventListener('abort', () => no(w.signal.reason)));
  w.observe({ action: 'a', state: 'b' });
  await assert.rejects(pending, { name: 'AbortError' });
});

test('untrustworthy telemetry fails safe', () => {
  const loop = {}; loop.self = loop;
  for (const bad of [null, undefined, {}, { action: 'a', tokens: NaN }, { action: 'a', tokens: -5 }, { action: 'a', tokens: '9' }, { action: 'a', tokens: Infinity }, { action: loop }, { action: 'a', state: loop }, { action: 'a', state: () => 1 }, { action: 'a', progress: NaN }, { action: 'a', progress: {} }, { action: 'a', gate: { required: NaN } }]) {
    assert.deepEqual(createTarpitWarden().observe(bad).codes, ['INVALID_TELEMETRY']);
  }
  for (const o of [{ exactRepeats: 0 }, { burnRatio: NaN }, { exactRepeat: 3 }]) assert.throws(() => createTarpitWarden(o), TypeError);
  assert.deepEqual(run(range(9).map((i) => ({ action: `a${i}`, tokens: 100, progress: i + 1 })), { maxTotalTokens: 500 }).codes, ['SESSION_BUDGET']);
});
