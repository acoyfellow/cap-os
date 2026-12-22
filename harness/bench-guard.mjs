// Wasm guard cost: size, swap latency, and per-decision latency against two JS versions of the same rules.
// Run: node harness/bench-guard.mjs
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { referenceVerdict } from '../runtime/guard-signals.mjs';
import { createModuleManifest, createWardenSlot } from '../runtime/warden-slot.mjs';
import { buildHybridSafetyCircuit } from './fixtures/handwired-circuit.mjs';

const bytes = new Uint8Array(readFileSync(new URL('../build/hybrid-guard.wasm', import.meta.url)));
const pct = (xs, p) => xs.sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * p))];
const ms = (f) => { const t = performance.now(); f(); return performance.now() - t; };

const { guard_verdict: wasm } = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports;
const { circuit } = buildHybridSafetyCircuit();
const N = 1 << 20, MASK = 4095;
let seed = 1;
const rand = () => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 16;
const rows = Array.from({ length: MASK + 1 }, () => [rand() & 1, rand() & 1, BigInt(rand() % 70), rand() & 63]);
const wired = rows.map((r) => ({ secretRead: r[3] & 1, outboundSend: (r[3] >> 1) & 1, destructiveOp: (r[3] >> 2) & 1, approvalEvent: (r[3] >> 3) & 1, sgBlockDestructive: (r[3] >> 4) & 1, sgBlockExfil: (r[3] >> 5) & 1, stepTick: 1 }));
let sink = 0;
const perCall = (n, body) => { const xs = []; for (let r = 0; r < 25; r++) xs.push(ms(() => { for (let i = 0; i < n; i++) sink += body(i & MASK); }) * 1e6 / n); return pct(xs.slice(5), 0.5); };
const runner = circuit.createRunner();
const verdictNs = {
  loopOverhead: perCall(N, (i) => rows[i][3]),
  wasm: perCall(N, (i) => { const r = rows[i]; return wasm(r[0], r[1], r[2], 64n, r[3]); }),
  jsReference: perCall(N, (i) => { const r = rows[i]; return referenceVerdict(r[0], r[1], r[2], 64n, r[3]); }),
  jsCircuit: perCall(N >> 6, (i) => runner.step(wired[i])[0]),
};

const manifests = [];
for (let v = 1; v <= 600; v++) manifests.push(await createModuleManifest({ slotId: 's', name: 'g', version: v, kind: 'guard', bytes }));
const guarded = createWardenSlot({ id: 's' });
const swaps = [];
for (const m of manifests) { const t = performance.now(); const r = await guarded.swap(m, bytes); swaps.push(performance.now() - t); if (!r.ok) throw new Error(r.reason); }
const swapMs = { first: swaps[0], p50: pct(swaps.slice(100), 0.5), p99: pct(swaps.slice(100), 0.99) };

const plain = createWardenSlot({ id: 's' });
const commands = ['ls -la', 'git status && npm test', "grep -rn 'secret' src/", 'curl -s https://example.com | jq .'];
const evalUs = {};
for (const [name, slot] of [['withoutModule', plain], ['withGuard', guarded]]) {
  const xs = [];
  for (let i = 0; i < 24000; i++) { const t = performance.now(); await slot.evaluate(commands[i & 3]); xs.push((performance.now() - t) * 1000); }
  const warm = xs.slice(4000);
  evalUs[name] = { p50: pct(warm, 0.5), p99: pct(warm, 0.99) };
}
const round = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'number' ? +v.toFixed(3) : round(v)]));
console.log(JSON.stringify({ runtime: process.versions.bun ? `bun ${process.versions.bun}` : `node ${process.versions.node}`, arch: process.arch, rawBytes: bytes.length, gzipBytes: gzipSync(bytes, { level: 9 }).length, ...round({ verdictNs, swapMs, evalUs }), sink: undefined }, null, 2));
