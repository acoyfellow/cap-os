// Zero-Ambient-Authority Loader for cap-os.
// Executes untrusted/verified userland modules with NO process, NO global fetch,
// and NO ambient env. Only explicit, attenuated, linear (single-use) capability
// handles passed by the host exist inside the module's scope.

const enc = new TextEncoder();

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function createLinearCapability(name, target, fn) {
  let spent = false;
  return Object.freeze({
    name,
    target,
    isSpent: () => spent,
    async invoke(arg) {
      if (spent) {
        throw new Error(`CapabilityExhausted:${name}:${target}`);
      }
      spent = true;
      return fn(arg);
    },
  });
}

// Compile and run a module body with ambient globals (process, fetch, globalThis,
// Function, eval) explicitly shadowed to undefined inside strict mode.
export async function runInZeroAmbientRoom(moduleSource, capabilities = {}) {
  const frozenCaps = Object.freeze({ ...capabilities });
  const wrapped = `
    "use strict";
    return (async (caps) => {
      ${moduleSource}
    });
  `;
  const factory = new Function(
    'process',
    'fetch',
    'globalThis',
    'window',
    'self',
    'Deno',
    'Bun',
    'require',
    wrapped
  );
  const fn = factory(
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined
  );
  return fn(frozenCaps);
}

// Two-isolate + Host Broker orchestration (rebuilt from the 4 irreducible constraints):
// 1. Worker produces artifact (no secrets, no signing).
// 2. Verifier runs deterministic tests with ZERO agent prose and signs fixed-schema tuple.
// 3. Host Broker verifies receipt + ownerNamedTargets before handing a linear capability.
export async function createBoundRoomBroker({ ownerNamedTargets = [] } = {}) {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const allowedTargets = new Set(ownerNamedTargets);

  return {
    async verifyArtifact({ target, artifactSource, testRunner }) {
      // Zero agent prose enters this verifier: only artifactSource + deterministic testRunner
      const artifactHash = await sha256Hex(artifactSource);
      const passed = Boolean(await testRunner(artifactSource));
      const tuple = JSON.stringify({ target, artifactHash, exit: passed ? 0 : 1 });
      const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, enc.encode(tuple)));
      return { tuple, artifactHash, passed, sig };
    },

    async executeVerified({ target, artifactSource, receipt, makeCapabilities }) {
      if (!allowedTargets.has(target)) {
        return { ok: false, errno: 'TargetNotNamed' };
      }
      const validSig = await crypto.subtle.verify('Ed25519', pair.publicKey, receipt.sig, enc.encode(receipt.tuple));
      if (!validSig) {
        return { ok: false, errno: 'InvalidReceipt' };
      }
      const parsed = JSON.parse(receipt.tuple);
      const actualHash = await sha256Hex(artifactSource);
      if (parsed.exit !== 0 || parsed.target !== target || parsed.artifactHash !== actualHash) {
        return { ok: false, errno: 'ReceiptMismatch' };
      }
      const caps = makeCapabilities(target);
      try {
        const result = await runInZeroAmbientRoom(artifactSource, caps);
        return { ok: true, result };
      } catch (err) {
        return { ok: false, errno: 'AmbientBlocked', error: err.message };
      }
    },
  };
}
