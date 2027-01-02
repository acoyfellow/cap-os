// Zero-Ambient-Authority Loader for cap-os.
// Supports two execution backends:
//   1. Real Cloudflare Worker Loader (env.LOADER) V8 isolate via ./cf-loader-room.mjs
//      (globalOutbound: null, zero process.env, narrow WorkerEntrypoint RPC stubs).
//   2. Pure Node/WebCrypto lexical fallback (runInZeroAmbientRoom) for fast offline unit tests.

import {
  buildCfRoomModule,
  createCapBrokerRegistry,
  createCfBoundRoomBroker,
  runInCfLoaderRoom,
} from './cf-loader-room.mjs';

export {
  buildCfRoomModule,
  createCapBrokerRegistry,
  createCfBoundRoomBroker,
  runInCfLoaderRoom,
};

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

// Offline Node/WebCrypto lexical fallback: shadows ambient globals to undefined
// inside strict mode. Not a true VM boundary — use runInCfLoaderRoom (env.LOADER
// with globalOutbound: null) for real V8 isolate enforcement in production.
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
// When `loader` (Cloudflare env.LOADER) is supplied, executes inside a real V8 isolate
// with `globalOutbound: null` and narrow RPC bindings; otherwise uses the offline fallback.
export async function createBoundRoomBroker({
  ownerNamedTargets = [],
  loader = null,
  capRegistry = null,
  makeCapBrokerStub = null,
  compatibilityDate = '2026-04-01',
} = {}) {
  if (loader && typeof loader.get === 'function') {
    return createCfBoundRoomBroker({
      ownerNamedTargets,
      loader,
      capRegistry,
      makeCapBrokerStub,
      compatibilityDate,
    });
  }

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
        return { ok: false, backend: 'node-lexical-fallback', errno: 'TargetNotNamed' };
      }
      const validSig = await crypto.subtle.verify('Ed25519', pair.publicKey, receipt.sig, enc.encode(receipt.tuple));
      if (!validSig) {
        return { ok: false, backend: 'node-lexical-fallback', errno: 'InvalidReceipt' };
      }
      const parsed = JSON.parse(receipt.tuple);
      const actualHash = await sha256Hex(artifactSource);
      if (parsed.exit !== 0 || parsed.target !== target || parsed.artifactHash !== actualHash) {
        return { ok: false, backend: 'node-lexical-fallback', errno: 'ReceiptMismatch' };
      }
      const caps = makeCapabilities(target);
      try {
        const result = await runInZeroAmbientRoom(artifactSource, caps);
        return { ok: true, backend: 'node-lexical-fallback', result };
      } catch (err) {
        return { ok: false, backend: 'node-lexical-fallback', errno: 'AmbientBlocked', error: err.message };
      }
    },
  };
}
