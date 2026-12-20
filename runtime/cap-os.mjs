// cap-os runtime — zero-dependency capability + sticky-taint sandbox (ABI cap-os-v2)
// Works in Node.js, Bun, and Cloudflare Workers (VFS mode requires no Node builtins).

export const RIGHTS = Object.freeze({ READ: 1, WRITE: 2 });
export const ERRNO = Object.freeze({
  OK: 0,
  EPERM: -1,
  ENOENT: -2,
  EIO: -5,
  EBADF: -9,
  EACCES: -13,
  EFAULT: -14,
  EINVAL: -22,
  ENAMETOOLONG: -36,
});

const MAX_PATH = 256;
const DEFAULT_SECRETS = [".env", ".env.*", "*.pem", "*.key", "*.secret", "/mnt/secret/*"];
const enc = new TextEncoder();
const dec = new TextDecoder();

export function canonPath(p) {
  if (typeof p !== "string" || p.length === 0) return ERRNO.EINVAL;
  if (enc.encode(p).length > MAX_PATH) return ERRNO.ENAMETOOLONG;
  if (p[0] !== "/" || /[\x00-\x1f\x7f\\]/.test(p)) return ERRNO.EACCES;
  if (p === "/") return ERRNO.EACCES;
  for (const seg of p.slice(1).split("/")) {
    if (seg === "" || seg === "." || seg === "..") return ERRNO.EACCES;
  }
  return ERRNO.OK;
}

export function isNetPath(p) {
  return p === "/mnt/net" || p.startsWith("/mnt/net/");
}

function globToRegex(pat) {
  const esc = pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*");
  return new RegExp(`^${esc}$`);
}

export function isSecretPath(p, patterns = DEFAULT_SECRETS) {
  const base = p.split("/").pop() || "";
  for (const pat of patterns) {
    if (pat.startsWith("/")) {
      if (pat.endsWith("/*")) {
        const pre = pat.slice(0, -1);
        if (p.startsWith(pre) || p === pre.slice(0, -1)) return true;
      } else if (globToRegex(pat).test(p)) {
        return true;
      }
    } else if (globToRegex(pat).test(base)) {
      return true;
    }
  }
  return false;
}

function normalizeVirtualPath(p) {
  if (typeof p !== "string") return "";
  if (p === "." || p === "") return "/";
  return p.startsWith("/") ? p : "/" + p;
}

/**
 * Create a capability-sealed, taint-enforced sandbox.
 *
 * Options:
 * - root?: string            Host directory to mount (Node/Bun only). Symlinks escaping root are blocked.
 * - vfs?: Map | Object       In-memory files { "/path": string | Uint8Array | { data, rights?, tainted? } }.
 * - readOnly?: boolean       Disallow all writes (default: false).
 * - secrets?: string[]       Glob/prefix patterns that latch sticky taint on read.
 * - allowNet?: string[]      Hostnames permitted by fetch() while clean (default: [] = deny all).
 * - wasmBytes?: Uint8Array   Optional cap-os-v2 kernel Wasm (build/kernel-c.wasm or kernel-zig.wasm).
 * - fetchImpl?: Function     Optional custom fetch implementation.
 */
export async function createCapSandbox(opts = {}) {
  const {
    root = null,
    vfs: vfsInput = null,
    readOnly = false,
    secrets = DEFAULT_SECRETS,
    allowNet = [],
    wasmBytes = null,
    fetchImpl = globalThis.fetch,
  } = opts;

  const allowedHosts = new Set(allowNet.map((h) => String(h).toLowerCase()));
  const receipts = [];

  // Authoritative host taint latch — sticky for the lifetime of this sandbox. No reset API exists.
  let tainted = false;

  // Optional Node fs adapter (lazy-imported so this module runs unmodified in Cloudflare Workers).
  let fsMod = null;
  let pathMod = null;
  let realRoot = null;
  if (root) {
    fsMod = await import("node:fs");
    pathMod = await import("node:path");
    realRoot = fsMod.realpathSync(root);
  }

  // In-memory VFS (used when root is not set, or as overlay for /mnt/* virtual paths).
  const vfs = new Map();
  if (vfsInput) {
    const entries = vfsInput instanceof Map ? vfsInput.entries() : Object.entries(vfsInput);
    for (const [k, v] of entries) {
      const kp = normalizeVirtualPath(k);
      if (canonPath(kp) !== 0 || kp === "/") throw new Error(`Invalid VFS path: ${k}`);
      if (typeof v === "string" || v instanceof Uint8Array) {
        vfs.set(kp, {
          data: typeof v === "string" ? enc.encode(v) : new Uint8Array(v),
          rights: readOnly ? RIGHTS.READ : RIGHTS.READ | RIGHTS.WRITE,
          tainted: isSecretPath(kp, secrets),
        });
      } else {
        vfs.set(kp, {
          data: typeof v.data === "string" ? enc.encode(v.data) : new Uint8Array(v.data || 0),
          rights: v.rights ?? (readOnly ? RIGHTS.READ : RIGHTS.READ | RIGHTS.WRITE),
          tainted: Boolean(v.tainted ?? isSecretPath(kp, secrets)),
        });
      }
    }
  }

  function record(op, target, ok, errno, extra = {}) {
    receipts.push({ ts: Date.now(), op, target, ok, errno, tainted, ...extra });
  }

  function resolveHostPath(vp, forWrite = false) {
    const rel = vp === "/" ? "." : vp.slice(1);
    const joined = pathMod.resolve(realRoot, rel);
    if (joined !== realRoot && !joined.startsWith(realRoot + pathMod.sep)) {
      return { errno: ERRNO.EACCES };
    }
    try {
      const real = fsMod.realpathSync(joined);
      if (real !== realRoot && !real.startsWith(realRoot + pathMod.sep)) {
        return { errno: ERRNO.EACCES };
      }
      return { errno: 0, hostPath: real };
    } catch (e) {
      if (!forWrite) return { errno: e?.code === "ENOENT" ? ERRNO.ENOENT : ERRNO.EACCES };
      const parent = pathMod.dirname(joined);
      try {
        const realParent = fsMod.realpathSync(parent);
        if (realParent !== realRoot && !realParent.startsWith(realRoot + pathMod.sep)) {
          return { errno: ERRNO.EACCES };
        }
        return { errno: 0, hostPath: pathMod.join(realParent, pathMod.basename(joined)) };
      } catch {
        return { errno: ERRNO.ENOENT };
      }
    }
  }

  // Optional real cap-os-v2 Wasm kernel instance (defense-in-depth alongside host latch).
  let kernel = null;
  if (wasmBytes) {
    const fds = new Map();
    let nextFd = 3;
    let memory = null;
    const span = (ptr, len) => {
      ptr >>>= 0; len >>>= 0;
      const sz = memory.buffer.byteLength;
      return len > (1 << 20) || ptr > sz || len > sz - ptr ? null : [ptr, len];
    };
    const mod = await WebAssembly.compile(wasmBytes);
    const inst = await WebAssembly.instantiate(mod, {
      cap: {
        cap_open(ptr, len, rights) {
          rights >>>= 0;
          if (rights === 0 || (rights & ~3)) return ERRNO.EINVAL;
          if ((len >>> 0) > MAX_PATH) return ERRNO.ENAMETOOLONG;
          const s = span(ptr, len); if (!s) return ERRNO.EFAULT;
          const p = dec.decode(new Uint8Array(memory.buffer, s[0], s[1]));
          const c = canonPath(p); if (c) return c;
          if (isNetPath(p) && tainted) return ERRNO.EPERM;
          const e = vfs.get(p);
          if (!e) return ERRNO.ENOENT;
          if ((e.rights & rights) !== rights) return ERRNO.EACCES;
          if (e.tainted && (rights & RIGHTS.READ)) tainted = true;
          const fd = nextFd++;
          fds.set(fd, { path: p, entry: e, rights });
          return fd;
        },
        cap_read(fd, ptr, len) {
          const h = fds.get(fd); if (!h || !(h.rights & RIGHTS.READ)) return ERRNO.EBADF;
          const s = span(ptr, len); if (!s) return ERRNO.EFAULT;
          const src = h.entry.data.subarray(0, s[1]);
          new Uint8Array(memory.buffer, s[0], src.byteLength).set(src);
          return src.byteLength;
        },
        cap_write(fd, ptr, len) {
          const h = fds.get(fd); if (!h || !(h.rights & RIGHTS.WRITE)) return ERRNO.EBADF;
          if (isNetPath(h.path) && tainted) return ERRNO.EPERM;
          const s = span(ptr, len); if (!s) return ERRNO.EFAULT;
          h.entry.data = new Uint8Array(memory.buffer, s[0], s[1]).slice();
          return s[1];
        },
        cap_close(fd) { return fds.delete(fd) ? 0 : ERRNO.EBADF; },
        cap_is_tainted(fd) {
          const h = fds.get(fd); if (!h) return ERRNO.EBADF;
          return h.entry.tainted ? 1 : 0;
        },
      },
    });
    memory = inst.exports.memory;
    kernel = { ex: inst.exports, memory };
  }

  function kernelCheckRights(held, needed, vp) {
    if (!kernel) return 0;
    const pb = kernel.ex.cap_path_buf();
    const b = enc.encode(vp);
    if (b.length > MAX_PATH) return ERRNO.ENAMETOOLONG;
    new Uint8Array(kernel.memory.buffer, pb, b.length).set(b);
    return kernel.ex.cap_check_rights(held, needed, pb, b.length);
  }

  function read(rawPath) {
    const vp = normalizeVirtualPath(rawPath);
    const c = canonPath(vp);
    if (c !== 0 || vp === "/") {
      const err = c || ERRNO.EINVAL;
      record("read", rawPath, false, err);
      return { ok: false, errno: err, error: `invalid path (${err})`, tainted };
    }
    if (isNetPath(vp) && tainted) {
      record("read", vp, false, ERRNO.EPERM);
      return { ok: false, errno: ERRNO.EPERM, error: "tainted isolate cannot read /mnt/net/* (-EPERM)", tainted };
    }
    const kr = kernelCheckRights(RIGHTS.READ, RIGHTS.READ, vp);
    if (kr < 0) {
      record("read", vp, false, kr);
      return { ok: false, errno: kr, error: `kernel denied (${kr})`, tainted };
    }

    if (vfs.has(vp)) {
      const e = vfs.get(vp);
      if (!(e.rights & RIGHTS.READ)) {
        record("read", vp, false, ERRNO.EACCES);
        return { ok: false, errno: ERRNO.EACCES, error: "read denied (-EACCES)", tainted };
      }
      if (e.tainted || isSecretPath(vp, secrets)) tainted = true;
      const data = e.data.slice();
      record("read", vp, true, 0, { bytes: data.byteLength });
      return { ok: true, data, text: dec.decode(data), bytes: data.byteLength, tainted };
    }

    if (fsMod) {
      const r = resolveHostPath(vp, false);
      if (r.errno) {
        record("read", vp, false, r.errno);
        return { ok: false, errno: r.errno, error: `read failed (${r.errno})`, tainted };
      }
      try {
        const st = fsMod.statSync(r.hostPath);
        if (!st.isFile()) {
          record("read", vp, false, ERRNO.EINVAL);
          return { ok: false, errno: ERRNO.EINVAL, error: "not a regular file", tainted };
        }
        if (isSecretPath(vp, secrets)) tainted = true;
        const buf = fsMod.readFileSync(r.hostPath);
        const data = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        record("read", vp, true, 0, { bytes: data.byteLength });
        return { ok: true, data, text: dec.decode(data), bytes: data.byteLength, tainted };
      } catch {
        record("read", vp, false, ERRNO.EIO);
        return { ok: false, errno: ERRNO.EIO, error: "io error (-EIO)", tainted };
      }
    }

    record("read", vp, false, ERRNO.ENOENT);
    return { ok: false, errno: ERRNO.ENOENT, error: "not found (-ENOENT)", tainted };
  }

  function write(rawPath, content) {
    const vp = normalizeVirtualPath(rawPath);
    const c = canonPath(vp);
    if (c !== 0 || vp === "/") {
      const err = c || ERRNO.EINVAL;
      record("write", rawPath, false, err);
      return { ok: false, errno: err, error: `invalid path (${err})`, tainted };
    }
    if (readOnly) {
      record("write", vp, false, ERRNO.EACCES);
      return { ok: false, errno: ERRNO.EACCES, error: "sandbox is read-only (-EACCES)", tainted };
    }
    if (isNetPath(vp) && tainted) {
      record("write", vp, false, ERRNO.EPERM);
      return { ok: false, errno: ERRNO.EPERM, error: "tainted isolate cannot write to /mnt/net/* (-EPERM)", tainted };
    }
    const kr = kernelCheckRights(RIGHTS.WRITE, RIGHTS.WRITE, vp);
    if (kr < 0) {
      record("write", vp, false, kr);
      return { ok: false, errno: kr, error: `kernel denied (${kr})`, tainted };
    }

    const bytes = typeof content === "string" ? enc.encode(content) : new Uint8Array(content);

    if (vfs.has(vp) || !fsMod) {
      const existing = vfs.get(vp);
      if (existing && !(existing.rights & RIGHTS.WRITE)) {
        record("write", vp, false, ERRNO.EACCES);
        return { ok: false, errno: ERRNO.EACCES, error: "write denied (-EACCES)", tainted };
      }
      vfs.set(vp, {
        data: bytes.slice(),
        rights: existing ? existing.rights : RIGHTS.READ | RIGHTS.WRITE,
        tainted: Boolean(existing?.tainted || isSecretPath(vp, secrets)),
      });
      record("write", vp, true, 0, { bytes: bytes.byteLength });
      return { ok: true, bytes: bytes.byteLength, tainted };
    }

    const r = resolveHostPath(vp, true);
    if (r.errno) {
      record("write", vp, false, r.errno);
      return { ok: false, errno: r.errno, error: `write failed (${r.errno})`, tainted };
    }
    try {
      fsMod.writeFileSync(r.hostPath, bytes);
      record("write", vp, true, 0, { bytes: bytes.byteLength });
      return { ok: true, bytes: bytes.byteLength, tainted };
    } catch {
      record("write", vp, false, ERRNO.EIO);
      return { ok: false, errno: ERRNO.EIO, error: "io error (-EIO)", tainted };
    }
  }

  function list(rawDir = "/") {
    const vp = normalizeVirtualPath(rawDir);
    const c = vp === "/" ? 0 : canonPath(vp);
    if (c !== 0) {
      record("list", rawDir, false, c);
      return { ok: false, errno: c, error: `invalid path (${c})`, tainted };
    }
    const entries = new Set();
    const prefix = vp === "/" ? "/" : vp + "/";
    for (const k of vfs.keys()) {
      if (k.startsWith(prefix)) {
        const rest = k.slice(prefix.length);
        entries.add(rest.split("/")[0]);
      }
    }
    if (fsMod) {
      const r = resolveHostPath(vp, false);
      if (r.errno) {
        if (entries.size === 0) {
          record("list", vp, false, r.errno);
          return { ok: false, errno: r.errno, error: `list failed (${r.errno})`, tainted };
        }
      } else {
        try {
          for (const d of fsMod.readdirSync(r.hostPath, { withFileTypes: true })) {
            if (d.name === ".git") continue;
            entries.add(d.isDirectory() ? d.name + "/" : d.name);
          }
        } catch {
          record("list", vp, false, ERRNO.EIO);
          return { ok: false, errno: ERRNO.EIO, error: "io error (-EIO)", tainted };
        }
      }
    }
    const sorted = [...entries].sort();
    record("list", vp, true, 0, { count: sorted.length });
    return { ok: true, entries: sorted, tainted };
  }

  function copy(srcPath, dstPath) {
    const r = read(srcPath);
    if (!r.ok) return r;
    return write(dstPath, r.data);
  }

  async function capFetch(urlStr, init = {}) {
    let u;
    try {
      u = new URL(urlStr);
    } catch {
      record("fetch", String(urlStr), false, ERRNO.EINVAL);
      return { ok: false, errno: ERRNO.EINVAL, error: "invalid URL (-EINVAL)", tainted };
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      record("fetch", urlStr, false, ERRNO.EACCES);
      return { ok: false, errno: ERRNO.EACCES, error: "only http/https allowed (-EACCES)", tainted };
    }
    const netPath = `/mnt/net/${u.hostname.toLowerCase()}`;
    if (tainted) {
      record("fetch", netPath, false, ERRNO.EPERM);
      return {
        ok: false,
        errno: ERRNO.EPERM,
        error: "EGRESS SEALED (-EPERM): isolate is tainted after reading a secret; network disabled for lifetime of instance",
        tainted,
      };
    }
    if (!allowedHosts.has(u.hostname.toLowerCase())) {
      record("fetch", netPath, false, ERRNO.EACCES);
      return {
        ok: false,
        errno: ERRNO.EACCES,
        error: `host ${u.hostname} not in allowNet (${allowedHosts.size ? [...allowedHosts].join(", ") : "none"}) (-EACCES)`,
        tainted,
      };
    }
    if (typeof fetchImpl !== "function") {
      record("fetch", netPath, false, ERRNO.EIO);
      return { ok: false, errno: ERRNO.EIO, error: "fetch unavailable (-EIO)", tainted };
    }
    try {
      const res = await fetchImpl(u.toString(), {
        method: init.method || "GET",
        headers: init.headers,
        body: init.body,
        redirect: "manual",
      });
      const text = await res.text();
      record("fetch", netPath, true, 0, { status: res.status, bytes: text.length });
      return { ok: true, status: res.status, text, tainted };
    } catch (e) {
      record("fetch", netPath, false, ERRNO.EIO);
      return { ok: false, errno: ERRNO.EIO, error: `fetch failed: ${e?.message || e}`, tainted };
    }
  }

  return Object.freeze({
    read,
    write,
    list,
    copy,
    fetch: capFetch,
    status: () => ({
      abi: "cap-os-v2",
      tainted,
      readOnly,
      kernelLoaded: Boolean(kernel),
      root: realRoot ? "(mounted)" : null,
      allowNet: [...allowedHosts],
      secrets: [...secrets],
      receiptsCount: receipts.length,
    }),
    receipts: () => receipts.map((r) => ({ ...r })),
  });
}
