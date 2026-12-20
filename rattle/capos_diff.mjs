// 3-way differential oracle for cap-os path confinement & rights:
//   proved Rattle ELF  vs  build/kernel-c.wasm  vs  build/kernel-zig.wasm  vs  runtime/cap-os.mjs
// Usage: node rattle/capos_diff.mjs <path-to-proved-capos_path-elf>
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { canonPath, isNetPath } from "../runtime/cap-os.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const BIN = process.argv[2];
if (!BIN) {
  console.error("Usage: node rattle/capos_diff.mjs <path-to-proved-capos_path-elf>");
  process.exit(2);
}
const enc = new TextEncoder();

async function kernel(file, tainted) {
  let ex;
  const imports = {
    cap: {
      cap_open: () => 3,
      cap_read: () => 0,
      cap_write: () => 0,
      cap_close: () => 0,
      cap_is_tainted: () => (tainted ? 1 : 0),
    },
  };
  const { instance } = await WebAssembly.instantiate(readFileSync(file), imports);
  ex = instance.exports;
  if (tainted) {
    const pb = ex.cap_path_buf();
    const m = new Uint8Array(ex.memory.buffer);
    m.set(enc.encode("/a"), pb);
    m.set(enc.encode("/b"), pb + 16);
    ex.cap_copy_file(pb, 2, pb + 16, 2);
    if (ex.cap_proc_tainted() !== 1) throw new Error("taint latch not set");
  }
  return (held, needed, bytes) => {
    const pb = ex.cap_path_buf();
    new Uint8Array(ex.memory.buffer).set(bytes, pb);
    return -ex.cap_check_rights(held, needed, pb, bytes.length);
  };
}

const K = {
  c0: await kernel(ROOT + "build/kernel-c.wasm", false),
  c1: await kernel(ROOT + "build/kernel-c.wasm", true),
  z0: await kernel(ROOT + "build/kernel-zig.wasm", false),
  z1: await kernel(ROOT + "build/kernel-zig.wasm", true),
};

const cases = [];
const A7 = [47, 46, 97, 92, 31, 127, 0];
function* words(alpha, n) {
  if (n === 0) { yield []; return; }
  for (const w of words(alpha, n - 1)) for (const a of alpha) yield [...w, a];
}
for (let n = 0; n <= 6; n++) for (const w of words(A7, n)) cases.push([3, 1, 0, Uint8Array.from(w)]);
for (const w of words([47, 46, 97, 92, 31], 7)) cases.push([3, 1, 0, Uint8Array.from(w)]);
const NET = [
  "/mnt/net", "/mnt/net/", "/mnt/net/x", "/mnt/netx", "/mnt/ne", "/mnt/net/..", "/mnt/net/./a",
  "/mnt//net", "/mnt/net/a/b", "/mnt/NET", "/mnt/net\\x", "/a", "/mnt", "/mnt/", "/%2e%2e/etc",
  "/.%2e/x", "/x/..", "/x/...", "/.hidden", "/a/.b/c", "/", "//", "",
  "/" + "é".repeat(200), "/" + "é".repeat(127),
];
for (const p of NET)
  for (let held = 0; held < 8; held++)
    for (let needed = 0; needed < 8; needed++)
      for (const t of [0, 1]) cases.push([held, needed, t, enc.encode(p)]);

let s = 0x2545f491 >>> 0;
const rnd = () => ((s ^= s << 13), (s ^= s >>> 17), (s ^= s << 5), s >>> 0);
const ALPHA = [47, 47, 47, 46, 46, 97, 109, 110, 101, 116, 92, 31, 127, 0, 200, 37, 50];
for (let t = 0; t < 60000; t++) {
  const len = rnd() % 8 === 0 ? 240 + (rnd() % 30) : rnd() % 40;
  const b = new Uint8Array(len);
  for (let i = 0; i < len; i++) b[i] = ALPHA[rnd() % ALPHA.length];
  if (len && rnd() % 2) b[0] = 47;
  if (rnd() % 4 === 0) b.set(enc.encode("/mnt/net").slice(0, Math.min(8, len)));
  cases.push([rnd() % 4, rnd() % 5, rnd() % 2, b]);
}

const REC = 512, recs = cases.length, padded = Math.ceil(recs / 8) * 8;
const wire = Buffer.alloc(padded * REC);
cases.forEach(([h, n, t, b], i) => {
  const o = i * REC;
  wire[o] = h; wire[o + 1] = n; wire[o + 2] = t;
  wire[o + 3] = b.length & 255; wire[o + 4] = b.length >> 8;
  wire.set(b, o + 8);
});
for (let i = recs; i < padded; i++) { wire[i * REC + 3] = 255; wire[i * REC + 4] = 255; }

const t0 = performance.now();
const out = execFileSync(BIN, { input: wire, maxBuffer: 1 << 30 });
const tRt = performance.now() - t0;
if (out.length !== recs) throw new Error(`ELF gave ${out.length} codes for ${recs} records`);

const mm = { kernel_c: 0, kernel_zig: 0, runtime_canonPath: 0 };
const ex = { kernel_c: [], kernel_zig: [], runtime_canonPath: [] };
const codes = {};
const utf8Strict = new TextDecoder("utf-8", { fatal: true });
const latin1 = new TextDecoder("latin1");

cases.forEach(([h, n, t, b], i) => {
  const r = out[i];
  codes[r] = (codes[r] || 0) + 1;
  const c = (t ? K.c1 : K.c0)(h, n, b);
  const z = (t ? K.z1 : K.z0)(h, n, b);
  if (c !== r) { mm.kernel_c++; if (ex.kernel_c.length < 5) ex.kernel_c.push({ path: latin1.decode(b), h, n, t, rattle: r, c }); }
  if (z !== r) { mm.kernel_zig++; if (ex.kernel_zig.length < 5) ex.kernel_zig.push({ path: latin1.decode(b), h, n, t, rattle: r, z }); }
  if (h === 3 && n === 1) {
    let p = null;
    try { p = utf8Strict.decode(b); } catch {}
    if (p !== null) {
      let js = -canonPath(p);
      if (js === 0 && t && isNetPath(p)) js = 1;
      if (js !== r) {
        mm.runtime_canonPath++;
        if (ex.runtime_canonPath.length < 5) ex.runtime_canonPath.push({ path: JSON.stringify(p), bytes: b.length, rattle: r, canonPath: js });
      }
    }
  }
});

const res = {
  kernel: "cap-os check_path/is_net/cap_check_rights",
  records: recs,
  codeHistogram: codes,
  mismatches: mm,
  examples: ex,
  rattleMs: +tRt.toFixed(1),
  outSha256: createHash("sha256").update(out).digest("hex"),
};
console.log(JSON.stringify(res, null, 1));
process.exit(mm.kernel_c === 0 && mm.kernel_zig === 0 && mm.runtime_canonPath === 0 ? 0 : 1);
