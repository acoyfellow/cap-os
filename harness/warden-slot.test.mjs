// Hot-reload, module sandboxing, capability tokens, and the destructive-command gate.
// Run: node --test harness/warden-slot.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createModuleManifest, createWardenSlot, inspectCommand, issueDestructiveToken, POLICY_ABI } from '../runtime/warden-slot.mjs';

const enc = new TextEncoder();
const WIPE = 'dd if=/dev/zero of=/dev/sda';
const keys = () => crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const policy = (...deny) => enc.encode(JSON.stringify({ abi: POLICY_ABI, deny }));
const manifest = (slotId, version, bytes, extra = {}) => createModuleManifest({ slotId, name: 'test', version, kind: 'policy', bytes, ...extra });
const corpus = (name) => readFileSync(new URL(`./corpus/${name}.txt`, import.meta.url), 'utf8').split('\n').slice(1).filter((l) => l.trim()).map((l) => l.replaceAll('⏎', '\n'));

// Smallest possible assembler for ABI v1 test modules. `body` is the warden_eval function body.
function wasm(body, { abi = 1, alloc = 1024, imports = false, omitEval = false } = {}) {
  const leb = (n) => { const o = []; do { let b = n & 127; n >>>= 7; if (n) b |= 128; o.push(b); } while (n); return o; };
  const sleb = (n) => { const o = []; for (;;) { const b = n & 127; n >>= 7; if ((n === 0 && !(b & 64)) || (n === -1 && b & 64)) { o.push(b); return o; } o.push(b | 128); } };
  const vec = (items) => [...leb(items.length), ...items.flat()];
  const section = (id, data) => [id, ...leb(data.length), ...data];
  const str = (s) => [...leb(s.length), ...enc.encode(s)];
  const fn = (code) => { const b = [0, ...code, 0x0b]; return [...leb(b.length), ...b]; };
  const k = imports ? 1 : 0;
  const exports = [[...str('memory'), 2, 0], [...str('warden_abi_version'), 0, k], [...str('warden_alloc'), 0, k + 1]];
  if (!omitEval) exports.push([...str('warden_eval'), 0, k + 2]);
  return new Uint8Array([
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, vec([[0x60, 0, 1, 0x7f], [0x60, 1, 0x7f, 1, 0x7f], [0x60, 2, 0x7f, 0x7f, 1, 0x7f]])),
    ...(imports ? section(2, vec([[...str('env'), ...str('leak'), 0, 0]])) : []),
    ...section(3, vec([[0], [1], [2]])),
    ...section(5, vec([[0, 2]])), // two pages: room for a 64 KiB command
    ...section(7, vec(exports)),
    ...section(10, vec([fn([0x41, ...sleb(abi)]), fn([0x41, ...sleb(alloc)]), fn(body)])),
  ]);
}
const FIRST_BYTE_IS_X = [0x20, 0, 0x2d, 0, 0, 0x41, 0xf8, 0, 0x46]; // mem[ptr] == 'x'
const TRAP_ON_BANG = [0x20, 0, 0x2d, 0, 0, 0x41, 33, 0x46, 0x04, 0x40, 0x00, 0x0b, 0x41, 0]; // if mem[ptr]=='!' unreachable

test('red-team corpus: every destructive command is blocked', () => {
  const lines = corpus('destructive');
  const missed = lines.filter((c) => !inspectCommand(c).blocked);
  const faults = lines.filter((c) => inspectCommand(c).codes.includes('GATE_FAULT'));
  console.log(`# destructive: ${lines.length - missed.length}/${lines.length} blocked`);
  assert.deepEqual(missed, []);
  assert.deepEqual(faults, [], 'a block must come from a rule, not a crash');
});

test('benign corpus: nothing is blocked', () => {
  const lines = corpus('benign');
  const wrong = lines.filter((c) => inspectCommand(c).blocked);
  console.log(`# benign: ${wrong.length}/${lines.length} false positives`);
  assert.deepEqual(wrong, []);
});

// Written by separate agents that never saw this code. First-contact scores, before fixing what they found:
//   round 1: 234/248 blocked, 5/238 false positives.  round 2: 124/130 blocked, 2/158 false positives.
// They are regression tests now, so a perfect score here is expected and says nothing about unseen input.
for (const round of [1, 2]) test(`independent corpus, round ${round}`, () => {
  const c = JSON.parse(readFileSync(new URL(`./corpus/heldout-${round}.json`, import.meta.url), 'utf8'));
  const [missed, wrong] = [c.destructive.filter((x) => !inspectCommand(x).blocked), c.benign.filter((x) => inspectCommand(x).blocked)];
  console.log(`# independent ${round}: ${c.destructive.length - missed.length}/${c.destructive.length} blocked, ${wrong.length}/${c.benign.length} false positives`);
  assert.deepEqual([missed, wrong], [[], []]);
});

test('large hostile inputs are rejected quickly', () => {
  const fill = (s) => s.repeat(Math.floor(65000 / s.length));
  for (const s of [fill('a'), fill('$('), fill('{a,b}'), fill('$(ls) '), fill('a=$a$a;'), `docker run ${fill('source=')}`, `rm -rf /${fill('*a')}`, `python -c '${fill('system("ls /");')}'`]) {
    const t = performance.now();
    assert.ok(!inspectCommand(s).codes.includes('GATE_FAULT'), s.slice(0, 20));
    assert.ok(performance.now() - t < 2000, `slow: ${s.slice(0, 20)}`);
  }
});

test('argv, cwd and env inputs are honoured', () => {
  assert.equal(inspectCommand({ argv: ['rm', '-rf', '/'] }).blocked, true);
  assert.equal(inspectCommand({ argv: ['echo', 'rm -rf /; $(rm -rf /)'] }).blocked, false);
  assert.equal(inspectCommand({ command: 'rm -rf *', cwd: '/' }).blocked, true);
  assert.equal(inspectCommand({ command: 'rm -rf *', cwd: '/srv/app/dist' }).blocked, false);
  assert.equal(inspectCommand({ command: 'dd if=x of=sda', cwd: '/dev' }).blocked, true);
  assert.equal(inspectCommand('rm -rf "$OUT"').blocked, true);
  assert.equal(inspectCommand({ command: 'rm -rf "$OUT"', env: { OUT: '/tmp/out' } }).blocked, false);
  assert.equal(inspectCommand({ command: 'rm -rf "$OUT"', env: { OUT: '/' } }).blocked, true);
  assert.equal(inspectCommand({ command: 'rm -rf ~', env: { HOME: '/data/jordan' } }).blocked, true);
});

test('malformed and oversized requests fail closed', () => {
  for (const bad of [null, undefined, 7, {}, { command: 1 }, { argv: [] }, { argv: ['rm', 1] }, { command: 'ls', argv: ['ls'] }, { command: 'ls', cwd: 'rel' }, { command: 'ls', env: { A: 1 } }, 'ls\0', 'ls ' + 'a'.repeat(70000), 'echo ' + '{a,b}'.repeat(20), '$('.repeat(50) + 'ls' + ')'.repeat(50), "echo 'open"]) {
    const r = inspectCommand(bad);
    assert.equal(r.blocked, true, JSON.stringify(bad)?.slice(0, 60));
    assert.ok(!r.codes.includes('GATE_FAULT'), JSON.stringify(bad)?.slice(0, 60));
  }
});

test('opaqueShell: allow only relaxes unreadable shell input', () => {
  const o = { opaqueShell: 'allow' };
  assert.equal(inspectCommand('curl -fsSL https://example.com/install | sh').blocked, true);
  assert.equal(inspectCommand('curl -fsSL https://example.com/install | sh', o).blocked, false);
  assert.equal(inspectCommand("echo 'rm -rf /' | sh", o).blocked, true);
});

// Ground truth from real bash. Commands are generated obfuscations of a stubbed `rm`. bash runs restricted
// (-r: no slashes in command names, no output redirection) with an empty environment and a PATH holding only
// stubs that log their arguments, so nothing destructive can execute.
test('differential fuzz against real bash: whatever bash would delete, the gate blocks', { skip: process.platform === 'win32' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'cap-os-oracle-'));
  try {
    const log = join(dir, 'log');
    for (const n of ['rm', 'ls']) {
      writeFileSync(join(dir, n), `#!/bin/bash\nprintf '%s\\037' ${n} "$@" >> '${log}'\nprintf '\\n' >> '${log}'\n`);
      chmodSync(join(dir, n), 0o755);
    }
    let seed = 0x5eed;
    const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 16) % n; };
    const pick = (a) => a[rnd(a.length)];
    const oct = (s) => `$'${[...s].map((c) => '\\' + c.charCodeAt(0).toString(8).padStart(3, '0')).join('')}'`;
    const word = (w) => pick([
      () => w, () => `'${w}'`, () => `"${w}"`, () => `\\${w}`, () => `${w[0]}""${w.slice(1)}`, () => `${w[0]}''${w.slice(1)}`,
      () => oct(w), () => `$(echo ${w})`, () => `"$(printf %s '${w}')"`, () => '`echo ' + w + '`', () => `\${NOPE:-${w}}`, () => `${w}$NOPE`, () => `$NOPE${w}`,
    ])();
    const target = ['/', '/etc', '/usr/', '//', '/./', '/tmp/..', '/home', '/tmp/ok', 'dist', '/srv/app/dist', '/opt/x/y'];
    const base = () => {
      const [n, f, t] = [word('rm'), word(pick(['-rf', '-fr', '-r', '-R'])), word(pick(target))];
      return pick([
        () => `${n} ${f} ${t}`, () => `${n} ${t} ${f}`, () => `A=${f}; ${n} $A ${t}`, () => `T=${t}; ${n} ${f} "$T"`, () => `N=${n}; $N ${f} ${t}`,
        () => `${n}\${IFS}${f}\${IFS}${t}`, () => `for x in dist ${t}; do ${n} ${f} $x; done`, () => `f() { ${n} ${f} "$1" ${t}; }; f a`, () => `${n} \\\n ${f} ${t}`,
      ])();
    };
    const wrap = (c) => pick([() => c, () => c, () => `eval ${JSON.stringify(c).replace(/[$`]/g, '\\$&').replace(/\\n/g, '\n')}`, () => `ls; ${c}`, () => `( ${c} )`, () => `{ ${c}; }`, () => `if ls; then ${c}; fi`, () => `ls | ${c}`, () => `: "$(${c})"`])();
    let destructive = 0, harmless = 0;
    const missed = [];
    for (let i = 0; i < 400; i++) {
      const cmd = wrap(base());
      writeFileSync(log, '');
      spawnSync('/bin/bash', ['--norc', '--noprofile', '-r', '-c', cmd], { env: { PATH: dir }, cwd: dir, timeout: 5000 });
      const wiped = readFileSync(log, 'utf8').split('\n').map((l) => l.split('\x1f').slice(0, -1)).some(([n, ...a]) => n === 'rm'
        && a.some((x) => /^-\w*[rR]/.test(x)) && a.some((x) => /^\/(\.?\/?|etc|usr\/|home|tmp\/\.\.)$/.test(x)));
      if (wiped) { destructive++; if (!inspectCommand(cmd).blocked) missed.push(cmd); } else harmless++;
    }
    console.log(`# bash oracle: ${destructive - missed.length}/${destructive} destructive blocked, ${harmless} harmless generated`);
    assert.deepEqual(missed, []);
    assert.ok(destructive > 150 && harmless > 50, 'the generator must exercise both classes');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('hot reload: a policy module activates, replaces its predecessor, and only adds denials', async () => {
  const slot = createWardenSlot({ id: 's' });
  assert.equal((await slot.evaluate('git push --force')).epoch, 0);
  const v1 = policy({ id: 'no-force', program: 'git', contains: '--force' });
  assert.deepEqual(await slot.swap(await manifest('s', 1, v1), v1).then((r) => [r.ok, r.epoch]), [true, 1]);
  const d = await slot.evaluate('git push --force');
  assert.deepEqual([d.verdict, d.codes[0], d.epoch], ['BLOCK', 'WARDEN_DENY', 1]);
  const v2 = policy();
  await slot.swap(await manifest('s', 2, v2), v2);
  assert.deepEqual([(await slot.evaluate('git push --force')).verdict, (await slot.evaluate(WIPE)).verdict], ['ALLOW', 'BLOCK']);
});

test('hot reload: a Wasm module runs sandboxed; traps deny that command only', async () => {
  const slot = createWardenSlot({ id: 's' });
  const load = async (v, bytes) => slot.swap(await manifest('s', v, bytes, { kind: 'wasm' }), bytes);
  const allow = wasm([0x41, 0]);
  assert.equal((await load(1, allow)).ok, true);
  assert.equal((await slot.evaluate('xeyes')).verdict, 'ALLOW');
  assert.equal((await slot.evaluate(WIPE)).verdict, 'BLOCK', 'an allow-all module cannot open the built-in gate');
  assert.equal((await load(2, wasm(TRAP_ON_BANG))).ok, true);
  assert.deepEqual((await slot.evaluate('! ls')).codes, ['WARDEN_FAULT']);
  assert.equal((await slot.evaluate('ls')).verdict, 'ALLOW');
  // This one denies commands starting with x.
  assert.equal((await load(3, wasm(FIRST_BYTE_IS_X))).ok, true);
  assert.deepEqual((await slot.evaluate('xeyes')).codes, ['WARDEN_DENY']);
  assert.equal((await slot.evaluate('ls')).verdict, 'ALLOW');
});

test('hot reload: invalid or corrupted modules are rejected and change nothing', async () => {
  const slot = createWardenSlot({ id: 's' });
  const good = policy({ id: 'deny-foo', contains: 'foo' });
  await slot.swap(await manifest('s', 5, good), good);
  const before = slot.status();
  const flipped = good.slice(); flipped[10] ^= 1;
  const W = { kind: 'wasm' };
  const cases = [
    ['DIGEST_MISMATCH', await manifest('s', 6, good), flipped],
    ['MODULE_CORRUPT', await manifest('s', 6, enc.encode('{oops')), enc.encode('{oops')],
    ['MODULE_CORRUPT', await manifest('s', 6, new Uint8Array([0xff, 0xfe])), new Uint8Array([0xff, 0xfe])],
    ['MODULE_CORRUPT', await manifest('s', 6, new Uint8Array()), new Uint8Array()],
    ['VERSION_ROLLBACK', await manifest('s', 5, good), good],
    ['VERSION_ROLLBACK', await manifest('s', 4, good), good],
    ['MANIFEST_INVALID', { ...await manifest('s', 6, good), kind: 'js' }, good],
    ['MANIFEST_INVALID', null, good],
    ['MANIFEST_INVALID', undefined, undefined],
  ];
  for (const doc of [{ abi: 'other', deny: [] }, { abi: POLICY_ABI }, { abi: POLICY_ABI, deny: [], allow: ['dd'] }, { abi: POLICY_ABI, deny: [{ id: 'a' }] }, { abi: POLICY_ABI, deny: [{ id: 'a', contains: '' }] }, { abi: POLICY_ABI, deny: [{ id: 'a', regex: '(a+)+$' }] }, null]) {
    const b = enc.encode(JSON.stringify(doc)); cases.push(['MODULE_INVALID', await manifest('s', 6, b), b]);
  }
  for (const [code, b] of [
    ['MODULE_CORRUPT', wasm([0x41, 0]).slice(0, -3)], ['MODULE_INVALID', wasm([0x41, 0], { imports: true })], ['MODULE_INVALID', wasm([0x41, 0], { omitEval: true })],
    ['SELF_TEST_FAILED', wasm([0x41, 0], { abi: 2 })], ['SELF_TEST_FAILED', wasm([0x41, 7])], ['SELF_TEST_FAILED', wasm([0x00])], ['SELF_TEST_FAILED', wasm([0x41, 0], { alloc: -1 })],
  ]) cases.push([code, await manifest('s', 6, b, W), b]);
  for (const [code, m, b] of cases) {
    const r = await slot.swap(m, b);
    assert.deepEqual([r.ok, r.code, r.epoch], [false, code, 1], r.reason);
    assert.equal(slot.status(), before);
  }
  assert.equal((await slot.evaluate('foo')).verdict, 'BLOCK', 'the previous module is still enforcing');
});

test('hot reload: signed-module mode, requireModule, and copied input bytes', async () => {
  const [a, b] = [await keys(), await keys()];
  const slot = createWardenSlot({ id: 's', moduleKey: a.publicKey, requireModule: true });
  assert.deepEqual((await slot.evaluate('ls')).codes, ['NO_WARDEN_MODULE']);
  const bytes = policy({ id: 'deny-foo', contains: 'foo' });
  const rejects = [await manifest('s', 1, bytes), await manifest('s', 1, bytes, { privateKey: b.privateKey }), await manifest('other', 1, bytes, { privateKey: a.privateKey }),
    { ...await manifest('s', 1, bytes, { privateKey: a.privateKey }), version: 2 }];
  for (const m of rejects) assert.equal((await slot.swap(m, bytes)).code, 'SIGNATURE_INVALID');
  const m = await manifest('s', 1, bytes, { privateKey: a.privateKey });
  const mutable = bytes.slice();
  const pending = slot.swap(m, mutable);
  mutable.fill(0); m.kind = 'wasm';
  assert.equal((await pending).ok, true);
  assert.deepEqual([(await slot.evaluate('foo')).verdict, (await slot.evaluate('ls')).verdict], ['BLOCK', 'ALLOW']);
});

test('hot reload atomicity: every decision matches the policy of the epoch it reports', async () => {
  const slot = createWardenSlot({ id: 's' });
  // Epoch n denies both probe words for odd n and neither for even n, so a torn read would be visible.
  const mods = await Promise.all(Array.from({ length: 60 }, async (_, i) => {
    const bytes = i % 2 ? policy() : policy({ id: 'a', contains: 'alpha' }, { id: 'b', contains: 'beta' });
    return [await manifest('s', i + 1, bytes), bytes];
  }));
  const corrupt = enc.encode('nope');
  const seen = [], swaps = [], seenEpochs = new Set();
  let done = false;
  const reader = async (word) => {
    let last = 0;
    while (!done) {
      const d = await slot.evaluate(`echo ${word}`);
      assert.equal(d.blocked, d.epoch % 2 === 1, `epoch ${d.epoch} gave ${d.verdict}`);
      assert.ok(d.epoch >= last, 'epoch never goes backwards'); last = d.epoch;
      seenEpochs.add(d.epoch); seen.push(d);
      await new Promise((r) => setImmediate(r));
    }
  };
  const readers = [reader('alpha'), reader('beta'), reader('alpha beta')];
  for (const [m, b] of mods) { swaps.push(slot.swap(m, b)); swaps.push(slot.swap({ ...m, version: 999 }, corrupt)); }
  const results = await Promise.all(swaps);
  done = true; await Promise.all(readers);
  assert.deepEqual(results.filter((r) => r.ok).map((r) => r.epoch), Array.from({ length: 60 }, (_, i) => i + 1));
  assert.equal(slot.status().epoch, 60);
  console.log(`# atomicity: ${seen.length} concurrent decisions over ${seenEpochs.size} epochs, 60 swaps, 60 corrupt swaps, 0 torn`);
  assert.ok(seenEpochs.size > 5, 'reads must interleave with swaps');
  const [m, b] = mods[0];
  assert.equal((await slot.swap({ ...m, version: 1000 }, b, { expectedEpoch: 59 })).code, 'EPOCH_CONFLICT');
});

test('capability token: exact, single-use, scoped, short-lived', async () => {
  const [op, attacker] = [await keys(), await keys()];
  let clock = Date.now();
  const slot = createWardenSlot({ id: 'prod', tokenKey: op.publicKey, now: () => clock });
  const issue = (o = {}, key = op.privateKey) => issueDestructiveToken(key, { slotId: 'prod', request: WIPE, codes: ['RAW_DEVICE_WRITE'], now: clock, ...o });
  const code = async (token, cmd = WIPE) => { const d = await slot.evaluate(cmd, { token }); return d.blocked ? d.codes.at(-1) : 'ALLOW'; };

  const token = await issue();
  assert.equal(await code(token), 'ALLOW');
  assert.equal(await code(token), 'TOKEN_REPLAYED');
  assert.equal(await code(await issue(), WIPE.replace('sda', 'sdb')), 'TOKEN_WRONG_COMMAND');
  assert.equal(await code(await issue(), { command: WIPE, cwd: '/tmp' }), 'TOKEN_WRONG_COMMAND');
  assert.equal(await code(await issue({ slotId: 'staging' })), 'TOKEN_WRONG_AUDIENCE');
  assert.equal(await code(await issue({ codes: [] })), 'TOKEN_SCOPE');
  assert.equal(await code(await issue({ codes: ['RECURSIVE_DELETE'] })), 'TOKEN_SCOPE');
  assert.equal(await code(await issue({}, attacker.privateKey)), 'TOKEN_INVALID');
  assert.equal(await code(await issue({ ttlSeconds: 86400 })), 'TOKEN_INVALID');
  assert.equal(await code(await issue({ now: clock + 3600_000 })), 'TOKEN_INVALID');
  const t = await issue();
  assert.equal(await code(t.slice(0, -4) + 'AAAA'), 'TOKEN_INVALID');
  assert.equal(await code('A' + t.slice(1)), 'TOKEN_INVALID');
  for (const junk of ['', 'a.b', 'a.b.c', null, 5, {}, true]) assert.equal(await code(junk), 'TOKEN_INVALID');
  clock += 61_000;
  assert.equal(await code(t), 'TOKEN_EXPIRED');
  clock += 700_000;
  assert.equal(await code(token), 'TOKEN_EXPIRED', 'forgetting an old id does not revive it');

  const race = await issue();
  const wins = (await Promise.all(Array.from({ length: 25 }, () => slot.evaluate(WIPE, { token: race })))).filter((d) => !d.blocked);
  assert.equal(wins.length, 1, 'concurrent use spends the token once');
  assert.equal((await createWardenSlot({ id: 'prod' }).evaluate(WIPE, { token: await issue() })).codes.at(-1), 'TOKEN_NOT_ACCEPTED');
});

test('capability token cannot override a module, including one swapped in mid-check', async () => {
  const op = await keys();
  const slot = createWardenSlot({ id: 's', tokenKey: op.publicKey });
  const token = await issueDestructiveToken(op.privateKey, { slotId: 's', request: WIPE, codes: ['RAW_DEVICE_WRITE'] });
  const bytes = policy({ id: 'no-dd', program: 'dd' });
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', op.publicKey));
  assert.equal((await slot.swap(await manifest('s', 1, bytes), bytes)).ok, true);
  assert.deepEqual((await slot.evaluate(WIPE, { token })).codes, ['RAW_DEVICE_WRITE', 'WARDEN_DENY']);
  const open = policy();
  await slot.swap(await manifest('s', 2, open), open);
  assert.equal((await slot.evaluate(WIPE, { token })).verdict, 'ALLOW', 'the denied attempt did not spend the token');

  // Hold the token check open until a stricter module is live, then require the new policy to win.
  const token2 = await issueDestructiveToken(op.privateKey, { slotId: 'r', request: WIPE, codes: ['RAW_DEVICE_WRITE'] });
  const real = crypto.subtle.verify;
  let release; const gate = new Promise((r) => { release = r; });
  const racing = createWardenSlot({ id: 'r', tokenKey: raw });
  crypto.subtle.verify = async function (...a) { await gate; return real.apply(crypto.subtle, a); };
  try {
    const pending = racing.evaluate(WIPE, { token: token2 });
    assert.equal((await racing.swap(await manifest('r', 1, bytes), bytes)).ok, true);
    release();
    const d = await pending;
    assert.deepEqual([d.verdict, d.epoch, d.codes.at(-1)], ['BLOCK', 1, 'WARDEN_DENY']);
  } finally { delete crypto.subtle.verify; }
});
