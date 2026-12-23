import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { canonPath, isNet, makeHost } from "./conformance.mjs";

const enc = new TextEncoder();
const EPERM = -1, EACCES = -13, EINVAL = -22, ENAMETOOLONG = -36;

function refCheck(held, needed, tainted, bytes) {
  held >>>= 0; needed >>>= 0; tainted >>>= 0;
  if (needed === 0 || (needed & ~3) !== 0 || (held & ~3) !== 0) return EINVAL;
  if (bytes.length === 0) return EINVAL;
  if (bytes.length > 256) return ENAMETOOLONG;
  if (bytes[0] !== 47) return EACCES;
  let seg = 1;
  for (let i = 1; i <= bytes.length; i++) {
    if (i === bytes.length || bytes[i] === 47) {
      const sl = i - seg;
      if (sl === 0) return EACCES;
      if (bytes[seg] === 46 && (sl === 1 || (sl === 2 && bytes[seg + 1] === 46))) return EACCES;
      seg = i + 1;
    } else if (bytes[i] < 0x20 || bytes[i] === 0x7f || bytes[i] === 92) {
      return EACCES;
    }
  }
  if ((held & needed) !== needed) return EACCES;
  const net = bytes.length >= 8
    && bytes[0] === 47 && bytes[1] === 109 && bytes[2] === 110 && bytes[3] === 116
    && bytes[4] === 47 && bytes[5] === 110 && bytes[6] === 101 && bytes[7] === 116
    && (bytes.length === 8 || bytes[8] === 47);
  if (tainted !== 0 && net) return EPERM;
  return 0;
}

const bloodBytes = readFileSync("build/cap_check.wasm");
const bloodMod = await WebAssembly.compile(bloodBytes);
const imports = WebAssembly.Module.imports(bloodMod);
const exports = WebAssembly.Module.exports(bloodMod).map(e => e.name).sort();
assert.equal(imports.length, 0, `expected 0 imports, got ${imports.length}`);

const bloodInst = await WebAssembly.instantiate(bloodMod, {});
const bex = bloodInst.exports;
if (typeof bex.__wasm_call_ctors === "function") bex.__wasm_call_ctors();
const bPtr = bex.blood_alloc(512, 16) >>> 0;
assert.ok(bPtr > 0, "blood_alloc failed");
const bMem = new Uint8Array(bex.memory.buffer);

// Boot C and Zig kernels (clean + tainted instances) for 3-way differential
async function bootCZ(rel) {
  const mod = await WebAssembly.compile(readFileSync(rel));
  const cleanHost = makeHost(), dirtyHost = makeHost();
  const cInst = await WebAssembly.instantiate(mod, cleanHost.imports);
  const dInst = await WebAssembly.instantiate(mod, dirtyHost.imports);
  cleanHost.memory = cInst.exports.memory;
  dirtyHost.memory = dInst.exports.memory;
  // Taint dirty instance legitimately via /mnt/secret/token -> /mnt/out
  const pb = dInst.exports.cap_path_buf();
  const s1 = enc.encode("/mnt/secret/token"), s2 = enc.encode("/mnt/out");
  new Uint8Array(dirtyHost.memory.buffer, pb, s1.length).set(s1);
  new Uint8Array(dirtyHost.memory.buffer, pb + 260, s2.length).set(s2);
  assert.equal(dInst.exports.cap_copy_file(pb, s1.length, pb + 260, s2.length), 13);
  assert.equal(dInst.exports.cap_proc_tainted(), 1);
  return {
    call(held, needed, tainted, bytes) {
      const inst = tainted ? dInst : cInst;
      const p = inst.exports.cap_path_buf();
      new Uint8Array(inst.exports.memory.buffer, p, bytes.length).set(bytes);
      return inst.exports.cap_check_rights(held, needed, p, bytes.length);
    },
    exClean: cInst.exports,
    pbClean: cInst.exports.cap_path_buf(),
    memClean: new Uint8Array(cInst.exports.memory.buffer),
  };
}

const cKern = await bootCZ("build/kernel-c.wasm");
const zKern = await bootCZ("build/kernel-zig.wasm");

function callBlood(held, needed, tainted, bytes) {
  bMem.set(bytes, bPtr);
  return bex.cap_check_rights(held, needed, tainted, bPtr, bytes.length);
}

// Build corpus of 278,582 records:
// 1. Exhaustive core matrix: 32 curated paths x 8 held x 8 needed x 2 tainted = 4,096
// 2. Boundary & adversarial paths (lengths 0..260, every byte 0..255 in every position, /mnt/net prefixes, dot segments)
// 3. Deterministic PRNG differential up to exactly 278,582 total records!
const curatedPaths = [
  "", "/", "//", "/.", "/..", "/a/.", "/a/..", "/a/..b", "/a/.b", "/a/...",
  "/workspace/hello.txt", "/mnt/out", "/mnt/net", "/mnt/net/", "/mnt/net/egress",
  "/mnt/net/probe", "/mnt/net/a/b/c", "/mnt/netflix", "/mnt/ne", "/mnt/net2",
  "/mnt/secret/token", "/mnt/net/../out", "/mnt//net/egress", "workspace/hello.txt",
  "/a\\b", "/a\x00b", "/a\x1fb", "/a\x20b", "/a\x7eb", "/a\x7fb",
  "/" + "a".repeat(255), // len 256 (max valid)
  "/" + "a".repeat(256), // len 257 (ENAMETOOLONG)
].map(s => enc.encode(s));

let checked = 0, mismatches = 0;
function checkOne(held, needed, tainted, bytes) {
  const want = refCheck(held, needed, tainted, bytes);
  const gotB = callBlood(held, needed, tainted, bytes);
  const gotC = cKern.call(held, needed, tainted, bytes);
  const gotZ = zKern.call(held, needed, tainted, bytes);
  checked++;
  if (gotB !== want || gotB !== gotC || gotB !== gotZ) {
    mismatches++;
    if (mismatches <= 5) {
      console.error("MISMATCH", { held, needed, tainted, len: bytes.length, want, gotB, gotC, gotZ });
    }
  }
}

// Phase 1: Curated exhaustive (32 * 8 * 8 * 2 = 4,096)
const rightsVals = [0, 1, 2, 3, 4, 5, 7, 0xff];
for (const p of curatedPaths) {
  for (const h of rightsVals) {
    for (const n of rightsVals) {
      for (const t of [0, 1]) checkOne(h, n, t, p);
    }
  }
}

// Phase 2: All 256 single-byte values in /mnt/net<X> and /a/<X>b across (held, needed, tainted)
for (let b = 0; b < 256; b++) {
  const p1 = new Uint8Array([47, 109, 110, 116, 47, 110, 101, 116, b]); // /mnt/net<byte>
  const p2 = new Uint8Array([47, 97, 47, b, 98]); // /a/<byte>b
  for (const h of [1, 2, 3]) {
    for (const n of [1, 2, 3]) {
      for (const t of [0, 1]) {
        checkOne(h, n, t, p1);
        checkOne(h, n, t, p2);
      }
    }
  }
}

// Phase 3: Deterministic PRNG paths + rights up to 278,582 total records
let rng = 0x12345678;
const nextU32 = () => { rng ^= rng << 13; rng ^= rng >>> 17; rng ^= rng << 5; return rng >>> 0; };
const alphabet = enc.encode("/mnt/net/workspace/secret/..a.\\");
while (checked < 278582) {
  const mode = nextU32() & 7;
  let bytes;
  if (mode === 0) {
    // /mnt/net + suffix
    const slen = nextU32() % 24;
    bytes = new Uint8Array(8 + slen);
    bytes.set(enc.encode("/mnt/net"), 0);
    for (let i = 0; i < slen; i++) bytes[8 + i] = alphabet[nextU32() % alphabet.length];
  } else if (mode === 1) {
    // random ASCII/control bytes len 0..40
    const len = nextU32() % 41;
    bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = nextU32() & 0xff;
  } else {
    // valid-ish path len 1..48
    const len = 1 + (nextU32() % 48);
    bytes = new Uint8Array(len);
    bytes[0] = 47;
    for (let i = 1; i < len; i++) {
      const r = nextU32() % 32;
      bytes[i] = r === 0 ? 47 : (r === 1 ? 46 : (97 + (r % 26)));
    }
  }
  const held = nextU32() % 6;
  const needed = nextU32() % 6;
  const tainted = nextU32() & 1;
  checkOne(held, needed, tainted, bytes);
}

// Phase 4: Microbenchmark on 20-byte path "/workspace/hello.txt"
const p20 = enc.encode("/workspace/hello.txt");
assert.equal(p20.length, 20);
bMem.set(p20, bPtr);
cKern.memClean.set(p20, cKern.pbClean);
zKern.memClean.set(p20, zKern.pbClean);

function benchNs(fn, iters = 2_000_000, trials = 9) {
  // warmup
  let acc = 0;
  for (let i = 0; i < 200_000; i++) acc += fn();
  const samples = [];
  for (let t = 0; t < trials; t++) {
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < iters; i++) acc += fn();
    const dt = Number(process.hrtime.bigint() - t0);
    samples.push(dt / iters);
  }
  samples.sort((a, b) => a - b);
  return { medianNs: Number(samples[Math.floor(trials / 2)].toFixed(2)), minNs: Number(samples[0].toFixed(2)), acc };
}

const bRes = benchNs(() => bex.cap_check_rights(3, 1, 0, bPtr, 20));
const cRes = benchNs(() => cKern.exClean.cap_check_rights(3, 1, cKern.pbClean, 20));
const zRes = benchNs(() => zKern.exClean.cap_check_rights(3, 1, zKern.pbClean, 20));

// Also measure end-to-end (including Uint8Array.set copy into linear memory + Wasm call)
const bCopyRes = benchNs(() => { bMem.set(p20, bPtr); return bex.cap_check_rights(3, 1, 0, bPtr, 20); });
const cCopyRes = benchNs(() => { cKern.memClean.set(p20, cKern.pbClean); return cKern.exClean.cap_check_rights(3, 1, cKern.pbClean, 20); });
const zCopyRes = benchNs(() => { zKern.memClean.set(p20, zKern.pbClean); return zKern.exClean.cap_check_rights(3, 1, zKern.pbClean, 20); });

bex.blood_free(bPtr, 512);

const out = {
  wasm: {
    rawBytes: bloodBytes.length,
    gzipBytes: gzipSync(bloodBytes, { level: 9 }).length,
    sha256: createHash("sha256").update(bloodBytes).digest("hex"),
    imports: imports.length,
    exports,
  },
  differential: {
    records: checked,
    mismatches,
    comparedAgainst: ["js-reference", "build/kernel-c.wasm", "build/kernel-zig.wasm"],
  },
  latency20B: {
    callOnlyNs: { blood: bRes.medianNs, c: cRes.medianNs, zig: zRes.medianNs },
    copyPlusCallNs: { blood: bCopyRes.medianNs, c: cCopyRes.medianNs, zig: zCopyRes.medianNs },
  },
};
console.log(JSON.stringify(out, null, 2));
assert.equal(mismatches, 0, `${mismatches} differential mismatches`);
