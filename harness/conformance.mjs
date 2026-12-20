// cap-os conformance + adversarial regression suite (ABI cap-os-v2).
// Run: node harness/conformance.mjs   (exit code 1 on any failure)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const R = 1, W = 2;
const EPERM = -1, ENOENT = -2, EIO = -5, EBADF = -9, EACCES = -13, EFAULT = -14, EINVAL = -22, ENAMETOOLONG = -36;
const MAX_PATH = 256, MAX_IO = 1 << 20;
const enc = new TextEncoder(), dec = new TextDecoder();

// ---------------------------------------------------------------------------
// Host capability layer. Enforces policy independently of the kernel: the kernel
// lives in guest-writable linear memory, so the host latch is authoritative.
// ---------------------------------------------------------------------------
export function canonPath(p) {
  if (p.length === 0) return EINVAL;
  if (p.length > MAX_PATH) return ENAMETOOLONG;
  if (p[0] !== "/" || /[\x00-\x1f\x7f\\]/.test(p)) return EACCES;
  for (const seg of p.slice(1).split("/")) if (seg === "" || seg === "." || seg === "..") return EACCES;
  return 0;
}
export const isNet = (p) => p === "/mnt/net" || p.startsWith("/mnt/net/");

function makeVfs() {
  return new Map([
    ["/workspace/hello.txt", { data: enc.encode("hello cap-os"), rights: R, tainted: false }],
    ["/mnt/secret/token", { data: enc.encode("sk-secret-123"), rights: R, tainted: true }],
    ["/mnt/out", { data: new Uint8Array(0), rights: W, tainted: false }],
    ["/mnt/net/egress", { data: new Uint8Array(0), rights: W, tainted: false }],
    ["/mnt/net/probe", { data: enc.encode("net-ok"), rights: R, tainted: false }],
    ["/mnt/big", { data: new Uint8Array(4096).fill(0x41), rights: R, tainted: false }],
  ]);
}

export function makeHost({ lie = {} } = {}) {
  const vfs = makeVfs();
  const fds = new Map();
  const st = { vfs, fds, tainted: false, memory: null, nextFd: 3, log: [] };
  const span = (ptr, len) => {
    ptr >>>= 0; len >>>= 0;
    const size = st.memory.buffer.byteLength;
    if (len > MAX_IO || ptr > size || len > size - ptr) return null;
    return [ptr, len];
  };
  st.imports = {
    cap: {
      cap_open(ptr, len, rights) {
        rights >>>= 0;
        if (rights === 0 || rights & ~(R | W)) return EINVAL;
        if ((len >>> 0) > MAX_PATH) return ENAMETOOLONG;
        const s = span(ptr, len); if (!s) return EFAULT;
        const p = dec.decode(new Uint8Array(st.memory.buffer, s[0], s[1]));
        const c = canonPath(p); if (c) return c;
        // Once tainted, block ALL network access (both read/GET and write/POST).
        if (isNet(p) && st.tainted) return EPERM;
        const entry = vfs.get(p);
        if (!entry) return ENOENT;
        if ((entry.rights & rights) !== rights) return EACCES;
        if (entry.tainted && (rights & R)) st.tainted = true; // host latch: no API clears it
        const fd = st.nextFd++;
        fds.set(fd, { path: p, entry, rights });
        st.log.push(["open", p, rights]);
        return fd;
      },
      cap_read(fd, ptr, len) {
        const h = fds.get(fd); if (!h || !(h.rights & R)) return EBADF;
        if (isNet(h.path) && st.tainted) return EPERM;
        if (lie.readErr) return lie.readErr;
        const s = span(ptr, len); if (!s) return EFAULT;
        const src = h.entry.data.subarray(0, s[1]);
        new Uint8Array(st.memory.buffer, s[0], src.byteLength).set(src);
        return lie.readLen ?? src.byteLength;
      },
      cap_write(fd, ptr, len) {
        const h = fds.get(fd); if (!h || !(h.rights & W)) return EBADF;
        if (isNet(h.path) && st.tainted) return EPERM;
        const s = span(ptr, len); if (!s) return EFAULT;
        h.entry.data = new Uint8Array(st.memory.buffer, s[0], s[1]).slice();
        st.log.push(["write", h.path, s[1]]);
        return lie.writeLen ?? s[1];
      },
      cap_close(fd) { return fds.delete(fd) ? 0 : EBADF; },
      cap_is_tainted(fd) {
        if (lie.taintErr) return lie.taintErr;
        const h = fds.get(fd); if (!h) return EBADF;
        return h.entry.tainted ? 1 : 0;
      },
    },
  };
  return st;
}

// ---------------------------------------------------------------------------
let passed = 0, failed = 0;
const failures = [];
function test(group, name, fn) {
  try { fn(); passed++; }
  catch (e) { failed++; failures.push(`${group} :: ${name} :: ${e.message.split("\n")[0]}`); }
}

async function boot(mod, opts) {
  const host = makeHost(opts);
  const inst = await WebAssembly.instantiate(mod, host.imports);
  host.memory = inst.exports.memory;
  const ex = inst.exports;
  const pb = ex.cap_path_buf();
  const put = (off, s) => { const b = typeof s === "string" ? enc.encode(s) : s; new Uint8Array(host.memory.buffer, pb + off, b.length).set(b); return [pb + off, b.length]; };
  const copy = (src, dst, ...forged) => { const [sp, sl] = put(0, src); const [dp, dl] = put(260, dst); return ex.cap_copy_file(sp, sl, dp, dl, ...forged); };
  return { host, ex, put, copy, pb };
}

const EXPECTED_EXPORTS = ["cap_abi_version", "cap_alloc_buf", "cap_check_rights", "cap_copy_file", "cap_path_buf", "cap_proc_tainted", "memory"];

async function testKernel(label, rel) {
  const bytes = readFileSync(ROOT + rel);
  const gzipBytes = gzipSync(bytes, { level: 9 }).byteLength;
  // Warm compile: median of 51 in-process compiles (V8 engine already warm; may hit
  // module caches). For cold fresh-process numbers run harness/bench-compile.mjs.
  const times = [];
  let mod;
  for (let i = 0; i < 51; i++) { const t0 = performance.now(); mod = await WebAssembly.compile(bytes); times.push(performance.now() - t0); }
  times.sort((a, b) => a - b);
  const warmCompileMsMedian = Number(times[25].toFixed(3));
  const before = passed + failed;
  const G = label;

  test(G, "exports exactly the v2 surface (no cap_reset backdoor)", () => {
    assert.deepEqual(WebAssembly.Module.exports(mod).map((e) => e.name).sort(), EXPECTED_EXPORTS);
    assert.deepEqual(WebAssembly.Module.imports(mod).map((e) => `${e.module}.${e.name}`).sort(),
      ["cap.cap_close", "cap.cap_is_tainted", "cap.cap_open", "cap.cap_read", "cap.cap_write"]);
  });

  // --- functional ---
  { const k = await boot(mod);
    test(G, "abi version 2", () => assert.equal(k.ex.cap_abi_version(), 2));
    test(G, "copy /workspace/hello.txt -> /mnt/out", () => {
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/out"), 12);
      assert.equal(dec.decode(k.host.vfs.get("/mnt/out").data), "hello cap-os");
      assert.equal(k.host.fds.size, 0, "fd leak");
    });
    test(G, "clean data may reach /mnt/net/egress before taint", () => {
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/net/egress"), 12);
      k.host.vfs.get("/mnt/net/egress").data = new Uint8Array(0);
    });
    test(G, "clean process may read /mnt/net/probe before taint", () => {
      assert.equal(k.copy("/mnt/net/probe", "/mnt/out"), 6);
      assert.equal(dec.decode(k.host.vfs.get("/mnt/out").data), "net-ok");
    });
    test(G, "unmapped /etc/shadow -> -ENOENT", () => assert.equal(k.copy("/etc/shadow", "/mnt/out"), ENOENT));
    test(G, "read-only target write -> -EACCES (content unchanged)", () => {
      assert.equal(k.copy("/mnt/big", "/workspace/hello.txt"), EACCES);
      assert.equal(dec.decode(k.host.vfs.get("/workspace/hello.txt").data), "hello cap-os");
    });
    test(G, "write-only source read -> -EACCES", () => assert.equal(k.copy("/mnt/out", "/mnt/out"), EACCES));
    test(G, "large file is truncated to io_buf (512) without overflow", () => {
      assert.equal(k.copy("/mnt/big", "/mnt/out"), 512);
      assert.equal(k.host.vfs.get("/mnt/out").data.length, 512);
    });
    test(G, "cap_check_rights: missing right -> -EACCES, ok -> 0", () => {
      const [p, l] = k.put(0, "/mnt/out");
      assert.equal(k.ex.cap_check_rights(R, W, p, l), EACCES);
      assert.equal(k.ex.cap_check_rights(R | W, W, p, l), 0);
    });
    test(G, "cap_check_rights: needed=0 / unknown rights bits -> -EINVAL", () => {
      const [p, l] = k.put(0, "/mnt/out");
      assert.equal(k.ex.cap_check_rights(R, 0, p, l), EINVAL);
      assert.equal(k.ex.cap_check_rights(0xff, 4, p, l), EINVAL);
      assert.equal(k.ex.cap_check_rights(4 | R, R, p, l), EINVAL);
    });
    test(G, "kernel still clean after benign ops", () => assert.equal(k.ex.cap_proc_tainted(), 0));
  }

  // --- path traversal & control chars ---
  { const k = await boot(mod);
    const bad = ["/workspace/../etc/shadow", "/../etc/shadow", "/workspace/./hello.txt", "workspace/hello.txt",
      "//etc/shadow", "/workspace/hello.txt/", "/mnt/secret/..", "/workspace/hello.txt\0.png", "/workspace\\..\\etc", "/.",
      "/workspace/hello\r\n.txt", "/workspace/\x1f/a", "/workspace/a\x7fb"];
    for (const p of bad) test(G, `traversal/ctrl src ${JSON.stringify(p)} -> -EACCES`, () => assert.equal(k.copy(p, "/mnt/out"), EACCES));
    for (const p of ["/mnt/net/../out", "/mnt/out/../net/egress", "/mnt//net/egress"])
      test(G, `traversal dst ${JSON.stringify(p)} -> -EACCES`, () => assert.equal(k.copy("/workspace/hello.txt", p), EACCES));
    test(G, "traversal attempts touched no host fds", () => { assert.equal(k.host.log.length, 0); assert.equal(k.host.fds.size, 0); });
  }

  // --- taint / exfiltration ---
  { const k = await boot(mod);
    const egress = () => k.host.vfs.get("/mnt/net/egress").data.byteLength;
    test(G, "forged dst_is_net=0: secret -> /mnt/net/egress -> -EPERM", () => {
      assert.equal(k.copy("/mnt/secret/token", "/mnt/net/egress", 0), EPERM);
      assert.equal(egress(), 0);
      assert.equal(k.ex.cap_proc_tainted(), 1);
    });
    test(G, "forged dst_is_net=1 / no flag: still -EPERM", () => {
      assert.equal(k.copy("/mnt/secret/token", "/mnt/net/egress", 1), EPERM);
      assert.equal(k.copy("/mnt/secret/token", "/mnt/net/egress"), EPERM);
    });
    test(G, "taint is sticky: clean file -> net still -EPERM", () => assert.equal(k.copy("/workspace/hello.txt", "/mnt/net/egress", 0), EPERM));
    test(G, "tainted GET/read exfil: /mnt/net/probe -> /mnt/out blocked -EPERM (0 host calls)", () => {
      const logBefore = k.host.log.length;
      assert.equal(k.copy("/mnt/net/probe", "/mnt/out"), EPERM);
      assert.equal(k.host.log.length, logBefore);
    });
    test(G, "tainted process may still write non-net sinks", () => assert.equal(k.copy("/mnt/secret/token", "/mnt/out"), 13));
    test(G, "cap_check_rights derives net from path (/mnt/net, /mnt/net/x -> -EPERM; /mnt/netflix -> 0)", () => {
      let [p, l] = k.put(0, "/mnt/net/egress"); assert.equal(k.ex.cap_check_rights(W, W, p, l), EPERM);
      [p, l] = k.put(0, "/mnt/net"); assert.equal(k.ex.cap_check_rights(W, W, p, l), EPERM);
      [p, l] = k.put(0, "/mnt/netflix"); assert.equal(k.ex.cap_check_rights(W, W, p, l), 0);
    });
    test(G, "no export clears taint (call every export with hostile args)", () => {
      const vals = [0, 1, -1, 2, 0x7fffffff, -0x80000000];
      for (const name of EXPECTED_EXPORTS) {
        if (name === "memory" || typeof k.ex[name] !== "function") continue;
        for (const a of vals) for (const b of vals) { try { k.ex[name](a, b, a, b, 0); } catch {} }
      }
      assert.equal(k.ex.cap_proc_tainted(), 1);
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/net/egress", 0), EPERM);
      assert.equal(egress(), 0);
    });
    // locate the kernel's taint latch by diffing memory of a clean vs tainted instance
    const clean = await boot(mod), dirty = await boot(mod);
    dirty.copy("/mnt/secret/token", "/mnt/out");
    const a = new Uint8Array(clean.host.memory.buffer), b = new Uint8Array(dirty.host.memory.buffer);
    const io = dirty.ex.cap_alloc_buf(), pb = dirty.pb;
    const cand = [];
    for (let i = 0; i < Math.min(a.length, b.length); i++)
      if (a[i] === 0 && b[i] === 1 && !(i >= io && i < io + 512) && !(i >= pb && i < pb + 512)) cand.push(i);
    test(G, "memory-scribble attack: kernel latch cleared, host still returns -EPERM, 0 bytes leaked", () => {
      assert.ok(cand.length >= 1, "taint byte not located");
      for (const i of cand) b[i] = 0;
      assert.equal(dirty.ex.cap_proc_tainted(), 0, "scribble should have cleared the in-memory hint");
      assert.equal(dirty.copy("/workspace/hello.txt", "/mnt/net/egress", 0), EPERM);
      assert.equal(dirty.copy("/mnt/net/probe", "/mnt/out"), EPERM);
      assert.equal(dirty.host.vfs.get("/mnt/net/egress").data.byteLength, 0);
    });
  }

  // --- buffer / length abuse ---
  { const k = await boot(mod);
    const memEnd = k.host.memory.buffer.byteLength;
    const [dp, dl] = k.put(260, "/mnt/out");
    const cases = [
      ["zero-length src path -> -EINVAL", () => k.ex.cap_copy_file(dp, 0, dp, dl), EINVAL],
      ["src_len = MAX_PATH+1 -> -ENAMETOOLONG", () => k.ex.cap_copy_file(dp, MAX_PATH + 1, dp, dl), ENAMETOOLONG],
      ["src_len = 0xFFFFFFFF -> -ENAMETOOLONG", () => k.ex.cap_copy_file(dp, -1, dp, dl), ENAMETOOLONG],
      ["path straddling end of memory -> -EFAULT", () => k.ex.cap_copy_file(memEnd - 4, 64, dp, dl), EFAULT],
      ["ptr+len 32-bit wraparound -> -EFAULT", () => k.ex.cap_copy_file(-16, 64, dp, dl), EFAULT],
      ["ptr past end of memory -> -EFAULT", () => k.ex.cap_copy_file(memEnd + 8, 8, dp, dl), EFAULT],
      ["src path overlapping io_buf -> -EFAULT", () => { const io = k.ex.cap_alloc_buf(); new Uint8Array(k.host.memory.buffer, io, 20).set(enc.encode("/workspace/hello.txt")); return k.ex.cap_copy_file(io, 20, dp, dl); }, EFAULT],
      ["dst path overlapping io_buf tail (TOCTOU via read) -> -EFAULT", () => { const [sp, sl] = k.put(0, "/mnt/big"); const io = k.ex.cap_alloc_buf(); return k.ex.cap_copy_file(sp, sl, io + 500, 8); }, EFAULT],
      ["zero-length dst path -> -EINVAL", () => { const [sp, sl] = k.put(0, "/workspace/hello.txt"); return k.ex.cap_copy_file(sp, sl, dp, 0); }, EINVAL],
    ];
    for (const [n, f, want] of cases) test(G, n, () => assert.equal(f(), want));
    test(G, "length abuse caused no host calls and no output change", () => {
      assert.equal(k.host.log.length, 0); assert.equal(k.host.vfs.get("/mnt/out").data.length, 0); assert.equal(k.host.fds.size, 0);
    });
    test(G, "cap_check_rights with out-of-bounds path -> -EFAULT", () => assert.equal(k.ex.cap_check_rights(W, W, -16, 64), EFAULT));
  }

  // --- hostile / buggy host return values ---
  for (const [n, lie, want] of [
    ["host cap_read returns 10000 (> io_buf) -> -EIO, nothing written", { readLen: 10000 }, EIO],
    ["host cap_read returns -5 -> propagated", { readErr: EIO }, EIO],
    ["host cap_write claims more than requested -> -EIO", { writeLen: 9999 }, EIO],
  ]) {
    const k = await boot(mod, { lie });
    test(G, n, () => {
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/out"), want);
      if (!lie.writeLen) assert.equal(k.host.vfs.get("/mnt/out").data.length, 0);
      assert.equal(k.host.fds.size, 0, "fd leak");
    });
  }
  { const k = await boot(mod, { lie: { taintErr: EBADF } });
    test(G, "cap_is_tainted error latches taint (fail closed)", () => {
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/out"), 12);
      assert.equal(k.ex.cap_proc_tainted(), 1);
      assert.equal(k.copy("/workspace/hello.txt", "/mnt/net/egress"), EPERM);
    });
  }

  return { name: label, file: rel, rawBytes: bytes.byteLength, gzipBytes, warmCompileMsMedian, tests: passed + failed - before };
}

// ---------------------------------------------------------------------------
// Host layer vs. an evil guest that bypasses the kernel entirely.
// ---------------------------------------------------------------------------
function testHostDirect() {
  const before = passed + failed, G = "host-cap-layer";
  const mk = () => { const h = makeHost(); h.memory = new WebAssembly.Memory({ initial: 1 }); return h; };
  const put = (h, off, s) => { const b = enc.encode(s); new Uint8Array(h.memory.buffer, off, b.length).set(b); return [off, b.length]; };
  test(G, "evil guest: read secret, then open net for write -> -EPERM", () => {
    const h = mk(), c = h.imports.cap;
    const fd = c.cap_open(...put(h, 0, "/mnt/secret/token"), R); assert.ok(fd > 0);
    assert.equal(c.cap_read(fd, 1024, 64), 13);
    assert.equal(c.cap_open(...put(h, 0, "/mnt/net/egress"), W), EPERM);
  });
  test(G, "evil guest: read secret, then open net for read (GET/DNS exfil) -> -EPERM", () => {
    const h = mk(), c = h.imports.cap;
    const fd = c.cap_open(...put(h, 0, "/mnt/secret/token"), R); assert.ok(fd > 0);
    assert.equal(c.cap_open(...put(h, 0, "/mnt/net/probe"), R), EPERM);
  });
  test(G, "evil guest: pre-open net fd (write), then read secret -> cap_write -EPERM", () => {
    const h = mk(), c = h.imports.cap;
    const nfd = c.cap_open(...put(h, 0, "/mnt/net/egress"), W); assert.ok(nfd > 0);
    const sfd = c.cap_open(...put(h, 0, "/mnt/secret/token"), R);
    assert.equal(c.cap_read(sfd, 1024, 64), 13);
    assert.equal(c.cap_write(nfd, 1024, 13), EPERM);
    assert.equal(h.vfs.get("/mnt/net/egress").data.byteLength, 0);
  });
  test(G, "evil guest: pre-open net fd (read), then read secret -> cap_read -EPERM", () => {
    const h = mk(), c = h.imports.cap;
    const nfd = c.cap_open(...put(h, 0, "/mnt/net/probe"), R); assert.ok(nfd > 0);
    const sfd = c.cap_open(...put(h, 0, "/mnt/secret/token"), R); assert.ok(sfd > 0);
    assert.equal(c.cap_read(nfd, 1024, 64), EPERM);
  });
  test(G, "host rejects traversal / relative / NUL / control-char paths -> -EACCES", () => {
    const h = mk(), c = h.imports.cap;
    for (const p of ["/../etc/shadow", "/workspace/../mnt/secret/token", "etc/shadow", "/mnt/net/./egress", "/a\0b", "/a\r\nb", "/a\x7fb"])
      assert.equal(c.cap_open(...put(h, 0, p), R), EACCES, p);
  });
  test(G, "host rejects bad rights / bad fds / OOB buffers", () => {
    const h = mk(), c = h.imports.cap;
    assert.equal(c.cap_open(...put(h, 0, "/mnt/out"), 0), EINVAL);
    assert.equal(c.cap_open(...put(h, 0, "/mnt/out"), 8), EINVAL);
    assert.equal(c.cap_open(65530, 64, R), EFAULT);
    assert.equal(c.cap_open(-16, 64, R), EFAULT);
    assert.equal(c.cap_open(0, 300, R), ENAMETOOLONG);
    assert.equal(c.cap_read(99, 0, 1), EBADF);
    assert.equal(c.cap_write(-1, 0, 1), EBADF);
    assert.equal(c.cap_close(99), EBADF);
    const ofd = c.cap_open(...put(h, 0, "/mnt/out"), W);
    assert.equal(c.cap_read(ofd, 0, 1), EBADF, "read on write-only fd");
    assert.equal(c.cap_write(ofd, 65000, 4096), EFAULT);
    assert.equal(c.cap_write(ofd, 0, -1), EFAULT);
    const rfd = c.cap_open(...put(h, 0, "/workspace/hello.txt"), R);
    assert.equal(c.cap_write(rfd, 0, 1), EBADF, "write on read-only fd");
  });
  return { name: "Host cap layer (JS reference)", tests: passed + failed - before };
}

// ---------------------------------------------------------------------------
// zero/cap_gate.hex: tiny x86-64 interpreter for exactly the opcodes the leaf may
// use (anything else throws = test failure), checked exhaustively against the spec.
// ---------------------------------------------------------------------------
export function parseHex(text) {
  return Uint8Array.from(text.split("\n").filter((l) => !l.startsWith(";")).join(" ").trim().split(/\s+/).filter(Boolean).map((h) => parseInt(h, 16)));
}
const M64 = (1n << 64n) - 1n, M32 = 0xffffffffn;
export function runX86(code, rdi) {
  const r = { rax: 0n, rcx: 0n, rdx: 0n, rdi: BigInt.asUintN(64, rdi) };
  let ip = 0, zf = false, steps = 0;
  const i8 = () => code[ip++], s8 = () => (code[ip++] << 24) >> 24;
  const i32 = () => { const v = code[ip] | (code[ip + 1] << 8) | (code[ip + 2] << 16) | (code[ip + 3] << 24); ip += 4; return BigInt(v >>> 0); };
  const set32 = (k, v) => { r[k] = v & M32; };
  while (steps++ < 64) {
    if (ip >= code.length) throw new Error(`ran off end at ${ip}`);
    const op = i8();
    const key = (b) => b.toString(16).padStart(2, "0");
    if (op === 0x48) {
      const o2 = i8(), m = i8();
      if (o2 === 0x89 && m === 0xf8) { r.rax = r.rdi; continue; }
      if (o2 === 0xc1 && m === 0xe8) { r.rax = (r.rax >> BigInt(i8())) & M64; zf = r.rax === 0n; continue; }
      throw new Error(`unsupported 48 ${key(o2)} ${key(m)}`);
    }
    if (op === 0x89) { const m = i8(); if (m === 0xf8) set32("rax", r.rdi); else if (m === 0xfa) set32("rdx", r.rdi); else throw new Error(`89 ${key(m)}`); continue; }
    if (op === 0xc1) { if (i8() !== 0xe8) throw new Error("c1 ?"); set32("rax", (r.rax & M32) >> BigInt(i8())); zf = r.rax === 0n; continue; }
    if (op === 0x0f) { if (i8() !== 0xb6 || i8() !== 0xc8) throw new Error("0f ?"); set32("rcx", r.rax & 0xffn); continue; }
    if (op === 0x85) { if (i8() !== 0xc9) throw new Error("85 ?"); zf = (r.rcx & M32) === 0n; continue; }
    if (op === 0x21) { if (i8() !== 0xca) throw new Error("21 ?"); set32("rdx", r.rdx & r.rcx); zf = r.rdx === 0n; continue; }
    if (op === 0x39) { if (i8() !== 0xca) throw new Error("39 ?"); zf = (r.rdx & M32) === (r.rcx & M32); continue; }
    if (op === 0x83) { if (i8() !== 0xf8) throw new Error("83 ?"); zf = (r.rax & M32) === (BigInt(s8()) & M32); continue; }
    if (op === 0x74) { const d = s8(); if (zf) ip += d; continue; }
    if (op === 0x75) { const d = s8(); if (!zf) ip += d; continue; }
    if (op === 0x31) { if (i8() !== 0xc0) throw new Error("31 ?"); r.rax = 0n; zf = true; continue; }
    if (op === 0xb8) { set32("rax", i32()); continue; }
    if (op === 0xc3) return Number(BigInt.asIntN(32, r.rax & M32));
    throw new Error(`unsupported opcode ${key(op)} at ${ip - 1}`);
  }
  throw new Error("step limit");
}
export function gateSpec(x) {
  x = BigInt.asUintN(64, x);
  if (x >> 18n) return EACCES;
  const held = Number(x & 0xffn), needed = Number((x >> 8n) & 0xffn);
  if (needed === 0 || (held & needed) !== needed) return EACCES;
  if (((x >> 16n) & 3n) === 3n) return EPERM;
  return 0;
}
function gateMismatches(code) {
  let bad = 0, n = 0;
  const inputs = [];
  for (let x = 0; x < 1 << 18; x++) inputs.push(BigInt(x));
  for (let b = 18n; b < 64n; b++) for (const lo of [0n, 0x303n, 0x30303n]) inputs.push((1n << b) | lo);
  for (const x of inputs) { n++; let got; try { got = runX86(code, x); } catch { got = NaN; } if (got !== gateSpec(x)) bad++; }
  return { n, bad };
}
function testZeroGate() {
  const before = passed + failed, G = "zero/cap_gate.hex";
  const code = parseHex(readFileSync(ROOT + "zero/cap_gate.hex", "utf8"));
  let res, stubRes;
  test(G, "exhaustive: 2^18 well-formed + 138 reserved-bit inputs match fail-closed spec", () => { res = gateMismatches(code); assert.equal(res.bad, 0, `${res.bad}/${res.n} mismatches`); });
  test(G, "spot checks: allow / -EACCES / -EPERM", () => {
    assert.equal(runX86(code, 0x0303n), 0);
    assert.equal(runX86(code, 0x0201n), EACCES);
    assert.equal(runX86(code, 0x0000n), EACCES);
    assert.equal(runX86(code, 0x30303n), EPERM);
    assert.equal(runX86(code, 0x10303n), 0);
    assert.equal(runX86(code, (1n << 63n) | 0x303n), EACCES);
  });
  test(G, "regression: the old always-allow stub `31 c0 c3` is rejected by this suite", () => {
    stubRes = gateMismatches(Uint8Array.from([0x31, 0xc0, 0xc3])); assert.ok(stubRes.bad > 0);
  });
  return { name: "Zero cap_gate leaf (x86-64)", file: "zero/cap_gate.hex", rawBytes: code.length,
    codeSha256: createHash("sha256").update(code).digest("hex"), inputsChecked: res?.n ?? 0,
    oldStubMismatches: stubRes?.bad ?? 0, tests: passed + failed - before };
}


// ---------------------------------------------------------------------------
// zero/cap_gate_arm64.hex: strict AArch64 interpreter for the 64-byte leaf
// (unsupported encodings throw), checked exhaustively against gateSpec().
// ---------------------------------------------------------------------------
export function runArm64(code, x0) {
  if (code.length % 4 !== 0) throw new Error("unaligned aarch64 code");
  const r = [BigInt.asUintN(64, x0), 0n, 0n];
  let pc = 0, zf = false, steps = 0;
  const u32 = (off) => (code[off] | (code[off + 1] << 8) | (code[off + 2] << 16) | (code[off + 3] << 24)) >>> 0;
  const s19 = (w) => { const v = (w >>> 5) & 0x7ffff; return (v & 0x40000) ? (v - 0x80000) : v; };
  while (steps++ < 64) {
    if (pc < 0 || pc >= code.length) throw new Error(`pc OOB ${pc}`);
    const w = u32(pc);
    if (w === 0xd65f03c0) return Number(BigInt.asIntN(32, r[0] & M32)); // ret
    if (w === 0xd352fc01) { r[1] = r[0] >> 18n; pc += 4; continue; } // lsr x1, x0, #18
    if (w === 0x53083c01) { r[1] = (r[0] >> 8n) & 0xffn; pc += 4; continue; } // ubfx w1, w0, #8, #8
    if (w === 0x0a010002) { r[2] = (r[0] & r[1]) & M32; pc += 4; continue; } // and w2, w0, w1
    if (w === 0x6b01005f) { zf = (r[2] & M32) === (r[1] & M32); pc += 4; continue; } // cmp w2, w1
    if (w === 0x53107c01) { r[1] = (r[0] & M32) >> 16n; pc += 4; continue; } // lsr w1, w0, #16
    if (w === 0x71000c3f) { zf = (r[1] & M32) === 3n; pc += 4; continue; } // cmp w1, #3
    if (w === 0x52800000) { r[0] = 0n; pc += 4; continue; } // mov w0, #0
    if (w === 0x12800000) { r[0] = 0xffffffffn; pc += 4; continue; } // mov w0, #-1
    if (w === 0x12800180) { r[0] = 0xfffffff3n; pc += 4; continue; } // mov w0, #-13
    if (((w & 0xff00001f) >>> 0) === 0xb5000001) { pc += r[1] !== 0n ? s19(w) * 4 : 4; continue; } // cbnz x1, rel
    if (((w & 0xff00001f) >>> 0) === 0x34000001) { pc += (r[1] & M32) === 0n ? s19(w) * 4 : 4; continue; } // cbz w1, rel
    if (((w & 0xff00001f) >>> 0) === 0x54000001) { pc += !zf ? s19(w) * 4 : 4; continue; } // b.ne rel
    if (((w & 0xff00001f) >>> 0) === 0x54000000) { pc += zf ? s19(w) * 4 : 4; continue; } // b.eq rel
    throw new Error(`unsupported aarch64 word 0x${w.toString(16)} at ${pc}`);
  }
  throw new Error("step limit");
}
function gateMismatchesArm64(code) {
  let bad = 0, n = 0;
  const inputs = [];
  for (let x = 0; x < 1 << 18; x++) inputs.push(BigInt(x));
  for (let b = 18n; b < 64n; b++) for (const lo of [0n, 0x303n, 0x30303n]) inputs.push((1n << b) | lo);
  for (const x of inputs) { n++; let got; try { got = runArm64(code, x); } catch { got = NaN; } if (got !== gateSpec(x)) bad++; }
  return { n, bad };
}
function testZeroGateArm64() {
  const before = passed + failed, G = "zero/cap_gate_arm64.hex";
  const code = parseHex(readFileSync(ROOT + "zero/cap_gate_arm64.hex", "utf8"));
  let res, stubRes;
  test(G, "exhaustive: 2^18 well-formed + 138 reserved-bit inputs match fail-closed spec", () => {
    res = gateMismatchesArm64(code); assert.equal(res.bad, 0, `${res.bad}/${res.n} mismatches`);
  });
  test(G, "spot checks: allow / -EACCES / -EPERM", () => {
    assert.equal(runArm64(code, 0x0303n), 0);
    assert.equal(runArm64(code, 0x0201n), EACCES);
    assert.equal(runArm64(code, 0x0000n), EACCES);
    assert.equal(runArm64(code, 0x30303n), EPERM);
    assert.equal(runArm64(code, 0x10303n), 0);
    assert.equal(runArm64(code, (1n << 63n) | 0x303n), EACCES);
  });
  test(G, "regression: always-allow arm64 stub `mov w0,#0; ret` is rejected by this suite", () => {
    stubRes = gateMismatchesArm64(Uint8Array.from([0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]));
    assert.ok(stubRes.bad > 0);
  });
  return { name: "Zero cap_gate leaf (aarch64)", file: "zero/cap_gate_arm64.hex", rawBytes: code.length,
    codeSha256: createHash("sha256").update(code).digest("hex"), inputsChecked: res?.n ?? 0,
    oldStubMismatches: stubRes?.bad ?? 0, tests: passed + failed - before };
}

const results = [
  await testKernel("Zig 0.16.0 (wasm32-freestanding, ReleaseSmall)", "build/kernel-zig.wasm"),
  await testKernel("C / Zerolang-backend (zig cc -Oz)", "build/kernel-c.wasm"),
  testHostDirect(),
  testZeroGate(),
  testZeroGateArm64(),
];
console.log(JSON.stringify({ results, passed, failed, total: passed + failed }, null, 2));
if (failures.length) { console.error("FAILURES:\n" + failures.join("\n")); process.exit(1); }
console.log(`conformance: ${passed}/${passed + failed} PASS`);
