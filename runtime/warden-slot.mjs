/**
 * cap-os hot-reloadable warden slot (zero dependencies; Node >= 20, Bun, Cloudflare Workers).
 *
 * Every evaluation passes two layers:
 *   1. The built-in destructive-command gate. It is not replaceable by a hot-loaded module.
 *   2. The active warden module, a JSON policy or a sandboxed Wasm module. A module can only add denials.
 *
 * A swap verifies and self-tests the candidate first, then publishes it with one reference assignment.
 * A rejected candidate changes nothing: the previous module and epoch stay active.
 *
 * This runs in the host layer, before exec. It is not inside the cap-os Wasm kernel.
 */
import { inspectCommand } from './destructive-gate.mjs';

export { inspectCommand };

export const POLICY_ABI = 'cap-os-warden-policy-v1';
export const WASM_ABI = 1;
export const MAX_TOKEN_TTL_SECONDS = 600;
const MAX_MODULE_BYTES = 1 << 20;
const MAX_RULES = 1024;
const TOKEN_DOMAIN = 'cap-os-wipe-token-v1\n';
const MODULE_DOMAIN = 'cap-os-warden-module-v1\n';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const subtle = globalThis.crypto.subtle;

const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
export const sha256Hex = async (bytes) => hex(await subtle.digest('SHA-256', typeof bytes === 'string' ? enc.encode(bytes) : bytes));

const importPublic = (k) => (k instanceof Uint8Array ? subtle.importKey('raw', k, 'Ed25519', false, ['verify']) : k);

class Reject extends Error {
  constructor(code, reason) { super(reason); this.code = code; }
}

/** Copy the request so later caller mutation cannot change what was checked. */
function snapshot(input) {
  const r = typeof input === 'string' ? { command: input } : input ?? {};
  const out = {};
  if (r.command !== undefined) out.command = r.command;
  if (r.argv !== undefined) out.argv = Array.isArray(r.argv) ? [...r.argv] : r.argv;
  if (r.cwd != null) out.cwd = r.cwd;
  if (r.env != null) out.env = Object.fromEntries(Object.entries(r.env).sort(([a], [b]) => (a < b ? -1 : 1)));
  return out;
}

/** Digest a capability token is bound to: the exact command or argv, cwd, and env. */
export const requestDigest = (input) => {
  const r = snapshot(input);
  return sha256Hex(JSON.stringify([r.command ?? null, r.argv ?? null, r.cwd ?? null, r.env ? Object.entries(r.env) : null]));
};

/** Operator-side helper. Keep the private key out of the agent process. */
export async function issueDestructiveToken(privateKey, { slotId, request, codes, ttlSeconds = 60, now = Date.now() }) {
  const iat = Math.floor(now / 1000);
  const body = b64u(enc.encode(JSON.stringify({
    v: 1, aud: slotId, req: await requestDigest(request), codes, iat, exp: iat + ttlSeconds, jti: crypto.randomUUID(),
  })));
  return `${body}.${b64u(await subtle.sign('Ed25519', privateKey, enc.encode(TOKEN_DOMAIN + body)))}`;
}

const manifestBytes = (m, slotId) => enc.encode(MODULE_DOMAIN + JSON.stringify([slotId, m.name, m.version, m.kind, m.sha256]));

/** Operator-side helper: build (and optionally sign) the manifest for a warden module. */
export async function createModuleManifest({ slotId, name, version, kind, bytes, privateKey }) {
  const m = { name, version, kind, sha256: await sha256Hex(bytes) };
  if (privateKey) m.signature = b64u(await subtle.sign('Ed25519', privateKey, manifestBytes(m, slotId)));
  return m;
}

// ---------------------------------------------------------------- module loaders
// A loaded module is { deny(request, gate) -> string | null }. Throwing means deny.

function loadPolicy(bytes) {
  let doc;
  try { doc = JSON.parse(dec.decode(bytes)); } catch { throw new Reject('MODULE_CORRUPT', 'Policy is not valid UTF-8 JSON.'); }
  const bad = (why) => { throw new Reject('MODULE_INVALID', why); };
  if (doc?.abi !== POLICY_ABI) bad(`Policy abi must be ${POLICY_ABI}.`);
  if (Object.keys(doc).some((k) => k !== 'abi' && k !== 'deny')) bad('Policy has an unknown field.');
  if (!Array.isArray(doc.deny) || doc.deny.length > MAX_RULES) bad(`deny must be an array of at most ${MAX_RULES} rules.`);
  const rules = doc.deny.map((r) => {
    if (!r || typeof r !== 'object' || !/^[A-Za-z0-9_.-]{1,64}$/.test(r.id ?? '')) bad('Every rule needs a simple id.');
    const keys = Object.keys(r).filter((k) => k !== 'id');
    if (!keys.length || keys.some((k) => k !== 'program' && k !== 'contains')) bad(`Rule ${r.id} must use only program and/or contains.`);
    if (keys.some((k) => typeof r[k] !== 'string' || !r[k])) bad(`Rule ${r.id} has an empty or non-string matcher.`);
    return { id: r.id, program: r.program?.toLowerCase(), contains: r.contains };
  });
  return {
    deny(req, gate) {
      const text = req.command ?? req.argv.join(' ');
      return rules.find((r) => (!r.program || gate.programs.includes(r.program)) && (!r.contains || text.includes(r.contains)))?.id ?? null;
    },
  };
}

/**
 * Wasm warden ABI v1. No imports. Exports: memory, warden_abi_version() -> 1, warden_alloc(len) -> ptr,
 * warden_eval(ptr, len) -> 0 allow | 1 deny. Input is the UTF-8 command (argv is NUL-joined).
 * Any other result, or a trap, is a denial. Each evaluation gets a fresh instance.
 */
async function loadWasm(bytes) {
  if (!WebAssembly.validate(bytes)) throw new Reject('MODULE_CORRUPT', 'Wasm module failed validation.');
  const mod = await WebAssembly.compile(bytes);
  if (WebAssembly.Module.imports(mod).length) throw new Reject('MODULE_INVALID', 'Warden modules may not import anything.');
  const kinds = new Map(WebAssembly.Module.exports(mod).map((e) => [e.name, e.kind]));
  for (const [n, k] of [['memory', 'memory'], ['warden_abi_version', 'function'], ['warden_alloc', 'function'], ['warden_eval', 'function']]) {
    if (kinds.get(n) !== k) throw new Reject('MODULE_INVALID', `Wasm module must export ${n}.`);
  }
  return {
    deny(req) {
      const x = new WebAssembly.Instance(mod).exports;
      if (x.warden_abi_version() !== WASM_ABI) throw new Error('wrong ABI version');
      const input = enc.encode(req.command ?? req.argv.join('\0'));
      const ptr = x.warden_alloc(input.length) >>> 0;
      if (ptr + input.length > x.memory.buffer.byteLength) throw new Error('input buffer is out of bounds');
      new Uint8Array(x.memory.buffer, ptr, input.length).set(input);
      const r = x.warden_eval(ptr, input.length);
      if (r !== 0 && r !== 1) throw new Error('invalid verdict');
      return r ? 'wasm' : null;
    },
  };
}

// ---------------------------------------------------------------- slot

/**
 * @param {object} opts
 * @param {string} opts.id                       Audience that tokens and signed modules are bound to.
 * @param {CryptoKey|Uint8Array} [opts.tokenKey]  Ed25519 public key for capability tokens. Without it, no token is accepted.
 * @param {CryptoKey|Uint8Array} [opts.moduleKey] Ed25519 public key. When set, every module must be signed.
 * @param {boolean} [opts.requireModule=false]    Deny everything until a module is loaded.
 * @param {'block'|'allow'} [opts.opaqueShell]    See inspectCommand.
 * @param {() => number} [opts.now]
 */
export function createWardenSlot({ id, tokenKey = null, moduleKey = null, requireModule = false, opaqueShell = 'block', now = Date.now } = {}) {
  if (typeof id !== 'string' || !id) throw new TypeError('createWardenSlot requires an id.');
  const base = { epoch: 0, name: null, version: 0, kind: null, sha256: null };
  let active = Object.freeze({ info: Object.freeze(base), module: null }); // the only mutable policy reference
  let queue = Promise.resolve();
  const used = new Map(); // jti -> exp

  async function stage(manifest, bytes) {
    const { name, version, kind, sha256, signature } = manifest;
    if (typeof name !== 'string' || !name || !Number.isSafeInteger(version) || version < 1) throw new Reject('MANIFEST_INVALID', 'Manifest needs a name and a positive integer version.');
    if (kind !== 'policy' && kind !== 'wasm') throw new Reject('MANIFEST_INVALID', 'Manifest kind must be policy or wasm.');
    if (!bytes.length || bytes.length > MAX_MODULE_BYTES) throw new Reject('MODULE_CORRUPT', 'Module is empty or larger than 1 MiB.');
    if (await sha256Hex(bytes) !== sha256) throw new Reject('DIGEST_MISMATCH', 'Module bytes do not match the manifest digest.');
    if (moduleKey) {
      let ok = false;
      try { ok = await subtle.verify('Ed25519', await importPublic(moduleKey), unb64u(signature), manifestBytes(manifest, id)); } catch { /* invalid */ }
      if (!ok) throw new Reject('SIGNATURE_INVALID', 'Module manifest is not signed by the trusted key.');
    }
    if (version <= active.info.version) throw new Reject('VERSION_ROLLBACK', `Version must be greater than ${active.info.version}.`);
    const module = kind === 'policy' ? loadPolicy(bytes) : await loadWasm(bytes);
    try { // the candidate must give a well-formed verdict before it goes live
      for (const command of ['ls -la', '', 'x'.repeat(65536)]) module.deny({ command }, { programs: [] });
    } catch (e) { throw new Reject('SELF_TEST_FAILED', `Module self-test failed: ${e?.message ?? e}`); }
    return module;
  }

  /** Verify, self-test, then atomically activate. Never throws; on failure the current module stays active. */
  function swap(manifest, moduleBytes, { expectedEpoch } = {}) {
    let m, bytes;
    try { m = { ...manifest }; bytes = new Uint8Array(moduleBytes); } catch { m = {}; bytes = new Uint8Array(); }
    const run = queue.then(async () => {
      try {
        if (expectedEpoch !== undefined && expectedEpoch !== active.info.epoch) throw new Reject('EPOCH_CONFLICT', `Active epoch is ${active.info.epoch}.`);
        const module = await stage(m, bytes);
        const info = Object.freeze({ epoch: active.info.epoch + 1, name: m.name, version: m.version, kind: m.kind, sha256: m.sha256 });
        active = Object.freeze({ info, module }); // epoch flip
        return { ok: true, ...info };
      } catch (e) {
        return { ok: false, code: e instanceof Reject ? e.code : 'MODULE_CORRUPT', reason: String(e?.message ?? e), epoch: active.info.epoch };
      }
    });
    queue = run;
    return run;
  }

  async function verifyToken(token, req, codes) {
    if (!tokenKey) return { error: 'TOKEN_NOT_ACCEPTED' };
    try {
      const [body, sig, extra] = String(token).split('.');
      if (!body || !sig || extra !== undefined) return { error: 'TOKEN_INVALID' };
      if (!await subtle.verify('Ed25519', await importPublic(tokenKey), unb64u(sig), enc.encode(TOKEN_DOMAIN + body))) return { error: 'TOKEN_INVALID' };
      const c = JSON.parse(dec.decode(unb64u(body)));
      const t = now() / 1000;
      if (c.v !== 1 || typeof c.jti !== 'string' || !c.jti || !Number.isFinite(c.iat) || !Number.isFinite(c.exp) || !Array.isArray(c.codes)) return { error: 'TOKEN_INVALID' };
      if (c.exp - c.iat > MAX_TOKEN_TTL_SECONDS || c.iat > t + 30) return { error: 'TOKEN_INVALID' };
      if (!(t < c.exp)) return { error: 'TOKEN_EXPIRED' };
      if (c.aud !== id) return { error: 'TOKEN_WRONG_AUDIENCE' };
      if (c.req !== await requestDigest(req)) return { error: 'TOKEN_WRONG_COMMAND' };
      if (!codes.every((x) => c.codes.includes(x))) return { error: 'TOKEN_SCOPE' };
      return { jti: c.jti, exp: c.exp };
    } catch { return { error: 'TOKEN_INVALID' }; }
  }

  function runModule(slot, req, gate) {
    if (!slot.module) return requireModule ? { code: 'NO_WARDEN_MODULE', reason: 'No warden module is loaded.' } : null;
    try {
      const rule = slot.module.deny(req, gate);
      return rule === null ? null : { code: 'WARDEN_DENY', reason: `Denied by ${slot.info.name}: ${rule}` };
    } catch { return { code: 'WARDEN_FAULT', reason: `Warden ${slot.info.name} failed while evaluating.` }; }
  }

  /**
   * Decide whether a command may run. Never throws.
   * @returns {Promise<{verdict:'ALLOW'|'BLOCK', blocked:boolean, codes:string[], findings:object[], epoch:number, tokenId?:string}>}
   */
  async function evaluate(input, { token } = {}) {
    let slot = active;
    const decide = (findings, extra = {}) => Object.freeze({
      verdict: findings.length ? 'BLOCK' : 'ALLOW', blocked: findings.length > 0, codes: findings.map((f) => f.code), findings, epoch: slot.info.epoch, ...extra,
    });
    try {
      const req = snapshot(input);
      const gate = inspectCommand(req, { opaqueShell });
      if (gate.codes.includes('INVALID_REQUEST')) return decide(gate.findings);
      let denied = runModule(slot, req, gate);
      if (denied || !gate.blocked) return decide([...gate.findings, ...(denied ? [denied] : [])]);
      if (token === undefined) return decide(gate.findings);

      const t = await verifyToken(token, req, gate.codes);
      if (slot !== active) { slot = active; denied = runModule(slot, req, gate); } // a swap landed while verifying
      if (denied) return decide([...gate.findings, denied]);
      if (t.error) return decide([...gate.findings, { code: t.error, reason: 'Capability token was not accepted.' }]);
      const nowS = now() / 1000; // from here to the return is synchronous, so a token is spent exactly once
      for (const [j, exp] of used) if (exp < nowS - MAX_TOKEN_TTL_SECONDS) used.delete(j);
      if (used.has(t.jti)) return decide([...gate.findings, { code: 'TOKEN_REPLAYED', reason: 'Capability token was already used.' }]);
      used.set(t.jti, t.exp);
      return decide([], { tokenId: t.jti, authorizedCodes: gate.codes });
    } catch {
      return decide([{ code: 'WARDEN_FAULT', reason: 'The warden failed while evaluating.' }]);
    }
  }

  return Object.freeze({ id, swap, evaluate, status: () => active.info });
}
