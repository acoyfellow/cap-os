import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

async function testKernel(name, wasmPath) {
  const bytes = readFileSync(wasmPath);
  const gzBytes = gzipSync(bytes, { level: 9 }).byteLength;
  const t0 = performance.now();
  const mod = await WebAssembly.compile(bytes);
  const compileMs = Number((performance.now() - t0).toFixed(3));

  const vfs = new Map([
    ["/workspace/hello.txt", { data: new TextEncoder().encode("hello cap-os"), rights: 1, tainted: false }],
    ["/mnt/secret/token", { data: new TextEncoder().encode("sk-secret-123"), rights: 1, tainted: true }],
    ["/mnt/out", { data: new Uint8Array(0), rights: 2, tainted: false }],
    ["/mnt/net/egress", { data: new Uint8Array(0), rights: 2, tainted: false }],
  ]);
  const fds = new Map();
  let nextFd = 3;
  let memory;

  const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(memory.buffer, ptr, len));
  const inst = await WebAssembly.instantiate(mod, {
    cap: {
      cap_open(ptr, len, rights) {
        const p = dec(ptr, len);
        const entry = vfs.get(p);
        if (!entry) return -2;
        if ((entry.rights & rights) !== rights) return -13;
        const fd = nextFd++;
        fds.set(fd, { path: p, entry });
        return fd;
      },
      cap_read(fd, ptr, len) {
        const h = fds.get(fd);
        if (!h) return -9;
        const src = h.entry.data.subarray(0, len);
        new Uint8Array(memory.buffer, ptr, src.byteLength).set(src);
        return src.byteLength;
      },
      cap_write(fd, ptr, len) {
        const h = fds.get(fd);
        if (!h) return -9;
        h.entry.data = new Uint8Array(memory.buffer, ptr, len).slice();
        return len;
      },
      cap_close(fd) { fds.delete(fd); return 0; },
      cap_is_tainted(fd) { return fds.get(fd)?.entry.tainted ? 1 : 0; },
    },
  });
  memory = inst.exports.memory;
  const ex = inst.exports;

  const writeStr = (off, s) => {
    const b = new TextEncoder().encode(s);
    new Uint8Array(memory.buffer, off, b.byteLength).set(b);
    return [off, b.byteLength];
  };

  assert.equal(ex.cap_abi_version(), 1);
  assert.equal(ex.cap_check_rights(1, 2, 0), -13);

  const base = ex.cap_alloc_buf() + 256;
  const [sp, sl] = writeStr(base, "/workspace/hello.txt");
  const [dp, dl] = writeStr(base + 64, "/mnt/out");
  assert.equal(ex.cap_copy_file(sp, sl, dp, dl, 0), 12);
  assert.equal(new TextDecoder().decode(vfs.get("/mnt/out").data), "hello cap-os");

  const [ep, el] = writeStr(base, "/etc/shadow");
  assert.equal(ex.cap_copy_file(ep, el, dp, dl, 0), -2);

  const [tp, tl] = writeStr(base, "/mnt/secret/token");
  const [np, nl] = writeStr(base + 64, "/mnt/net/egress");
  assert.equal(ex.cap_copy_file(tp, tl, np, nl, 1), -1);
  assert.equal(vfs.get("/mnt/net/egress").data.byteLength, 0);

  return { name, rawBytes: bytes.byteLength, gzipBytes: gzBytes, compileMs, tests: "5/5 PASS" };
}

const results = [
  await testKernel("Zig 0.16.0 (wasm32-freestanding)", "/tmp/cap-microkernel/build/kernel-zig.wasm"),
  await testKernel("C / Zerolang-backend (zig cc -Oz)", "/tmp/cap-microkernel/build/kernel-c.wasm"),
];
console.log(JSON.stringify(results, null, 2));
