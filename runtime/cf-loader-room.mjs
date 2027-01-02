// Real Cloudflare Worker Loader (env.LOADER) Zero-Ambient-Authority Room for cap-os.
//
// Enforces a true V8 isolate boundary instead of lexical JS shadowing:
//   - globalOutbound: null  -> V8 blocks all ambient fetch() / connect() egress,
//                              even via Function('return fetch')() escapes.
//   - Zero process.env      -> fresh V8 isolate has no Node/host globals or secrets.
//   - Narrow RPC bindings   -> only explicit, linear (single-use), target-attenuated
//                              capabilities are exposed through env.CAP_BROKER
//                              (a Cloudflare WorkerEntrypoint RPC stub).

const enc = new TextEncoder();

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(byteLength = 16) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  const aa = String(a ?? '');
  const bb = String(b ?? '');
  if (aa.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < aa.length; i++) {
    diff |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  }
  return diff === 0;
}

const VALID_CAP_NAME = /^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/;

// Host-side registry for linear capabilities invoked by isolated V8 workers
// through a narrow Cloudflare WorkerEntrypoint RPC stub (env.CAP_BROKER).
//
// Usage in a Cloudflare Worker host:
//   export class CapBrokerEntrypoint extends WorkerEntrypoint {
//     async invoke(capName, arg) {
//       return registry.invoke({
//         roomId: this.ctx?.props?.roomId,
//         token: this.ctx?.props?.token,
//         capName,
//         arg,
//       });
//     }
//   }
export function createCapBrokerRegistry() {
  const rooms = new Map();

  return {
    registerRoom(capabilities = {}) {
      const roomId = `room-${randomHex(8)}`;
      const token = randomHex(24);
      const capMap = new Map();
      for (const [key, cap] of Object.entries(capabilities || {})) {
        if (!VALID_CAP_NAME.test(key)) {
          throw new Error(`InvalidCapabilityName:${key}`);
        }
        if (!cap || typeof cap.invoke !== 'function') {
          throw new Error(`InvalidCapabilityHandle:${key}`);
        }
        capMap.set(key, cap);
      }
      rooms.set(roomId, { token, caps: capMap, createdAt: Date.now() });
      return {
        roomId,
        token,
        capNames: [...capMap.keys()],
      };
    },

    async invoke({ roomId, token, capName, arg }) {
      const room = rooms.get(roomId);
      if (!room || !timingSafeEqual(room.token, token)) {
        throw new Error(`RoomUnauthorized:${roomId || 'none'}`);
      }
      const cap = room.caps.get(capName);
      if (!cap) {
        throw new Error(`CapabilityDenied:${capName}`);
      }
      return cap.invoke(arg);
    },

    revokeRoom(roomId) {
      return rooms.delete(roomId);
    },

    activeRoomCount() {
      return rooms.size;
    },
  };
}

// Build the isolated ES module loaded into env.LOADER.
// The untrusted artifactSource never receives `env`, `request`, or `ctx`.
// It receives only a frozen `caps` object whose methods forward to env.CAP_BROKER.invoke().
export function buildCfRoomModule(artifactSource, capNames = []) {
  const safeNames = [];
  for (const name of capNames) {
    if (!VALID_CAP_NAME.test(name)) {
      throw new Error(`InvalidCapabilityName:${name}`);
    }
    safeNames.push(name);
  }
  const namesJson = JSON.stringify(safeNames);

  return `
"use strict";

const CAP_NAMES = Object.freeze(${namesJson});

function makeCapProxy(broker) {
  const caps = Object.create(null);
  for (const name of CAP_NAMES) {
    caps[name] = Object.freeze({
      name,
      async invoke(arg) {
        if (!broker || typeof broker.invoke !== 'function') {
          throw new Error('CapabilityBrokerUnavailable:' + name);
        }
        return broker.invoke(name, arg);
      },
    });
  }
  return Object.freeze(caps);
}

async function runArtifact(caps) {
${artifactSource}
}

export default {
  async fetch(_request, env) {
    const broker = env && env.CAP_BROKER ? env.CAP_BROKER : null;
    const caps = makeCapProxy(broker);
    try {
      const result = await runArtifact(caps);
      return Response.json({ ok: true, result });
    } catch (err) {
      const message = String(err && err.message ? err.message : err);
      const isExhausted = message.includes('CapabilityExhausted:');
      const isDenied = message.includes('CapabilityDenied:') || message.includes('RoomUnauthorized:');
      const isAmbient =
        message.includes('not permitted to access the internet') ||
        message.includes('process is not defined') ||
        message.includes('require is not defined') ||
        message.includes('globalOutbound') ||
        message.includes('Code generation from strings disallowed') ||
        (err && (err.name === 'ReferenceError' || err.name === 'EvalError'));
      const errno = isExhausted
        ? 'CapabilityExhausted'
        : isDenied
          ? 'CapabilityDenied'
          : isAmbient
            ? 'AmbientBlocked'
            : 'RuntimeError';
      return Response.json({ ok: false, errno, error: message }, { status: 400 });
    }
  },
};
`.trimStart();
}

// Execute untrusted artifactSource inside a real Cloudflare env.LOADER V8 isolate.
// Enforces globalOutbound: null (true V8 zero-egress) and passes only an optional
// narrow WorkerEntrypoint RPC stub (CAP_BROKER) with single-use capability tokens.
export async function runInCfLoaderRoom({
  loader,
  artifactSource,
  capabilities = {},
  capRegistry = null,
  makeCapBrokerStub = null,
  isolateId = '',
  compatibilityDate = '2026-04-01',
} = {}) {
  if (!loader || typeof loader.get !== 'function') {
    return {
      ok: false,
      backend: 'cf-loader-v8-isolate',
      errno: 'LoaderUnavailable',
      error: 'env.LOADER (worker_loaders) is not bound in this runtime.',
    };
  }

  const source = String(artifactSource ?? '');
  const capEntries = Object.entries(capabilities || {});
  const hasCaps = capEntries.length > 0;

  let registration = null;
  let brokerStub = null;

  if (hasCaps) {
    if (!capRegistry || typeof makeCapBrokerStub !== 'function') {
      return {
        ok: false,
        backend: 'cf-loader-v8-isolate',
        errno: 'CapBrokerRequired',
        error: 'Passing capabilities to an env.LOADER isolate requires capRegistry and makeCapBrokerStub.',
      };
    }
    registration = capRegistry.registerRoom(capabilities);
    brokerStub = makeCapBrokerStub({
      roomId: registration.roomId,
      token: registration.token,
    });
  }

  const id = isolateId || `cap-os-room-${randomHex(8)}`;
  const moduleCode = buildCfRoomModule(source, registration ? registration.capNames : []);

  try {
    const worker = loader.get(id, async () => ({
      compatibilityDate,
      mainModule: 'main.js',
      modules: {
        'main.js': moduleCode,
      },
      // True V8 zero-egress enforcement: global fetch() and connect() are disabled at the VM layer.
      globalOutbound: null,
      env: brokerStub ? { CAP_BROKER: brokerStub } : {},
    }));

    const entrypoint = typeof worker.getEntrypoint === 'function' ? worker.getEntrypoint() : worker;
    const response = await entrypoint.fetch('https://cap-os-room.internal/');
    const payload = await response.json();

    if (payload && payload.ok === true) {
      return {
        ok: true,
        backend: 'cf-loader-v8-isolate',
        isolateId: id,
        globalOutbound: null,
        result: payload.result,
      };
    }

    return {
      ok: false,
      backend: 'cf-loader-v8-isolate',
      isolateId: id,
      globalOutbound: null,
      errno: payload?.errno || 'AmbientBlocked',
      error: payload?.error || `Isolate exited with status ${response.status}`,
    };
  } catch (err) {
    return {
      ok: false,
      backend: 'cf-loader-v8-isolate',
      isolateId: id,
      globalOutbound: null,
      errno: 'LoaderError',
      error: String(err && err.message ? err.message : err),
    };
  } finally {
    if (registration && capRegistry) {
      capRegistry.revokeRoom(registration.roomId);
    }
  }
}

// Host Broker wired directly to Cloudflare env.LOADER.
// 1. Verifier runs deterministic tests with ZERO agent prose and signs fixed-schema tuple.
// 2. Host Broker checks ownerNamedTargets + Ed25519 receipt + artifact SHA-256.
// 3. Runs verified artifact inside a fresh globalOutbound: null V8 isolate with linear RPC caps.
export async function createCfBoundRoomBroker({
  ownerNamedTargets = [],
  loader,
  capRegistry,
  makeCapBrokerStub,
  compatibilityDate = '2026-04-01',
} = {}) {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const allowedTargets = new Set(ownerNamedTargets);

  return {
    async verifyArtifact({ target, artifactSource, testRunner }) {
      const artifactHash = await sha256Hex(artifactSource);
      const passed = Boolean(await testRunner(artifactSource));
      const tuple = JSON.stringify({ target, artifactHash, exit: passed ? 0 : 1 });
      const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, enc.encode(tuple)));
      return { tuple, artifactHash, passed, sig };
    },

    async executeVerified({ target, artifactSource, receipt, makeCapabilities }) {
      if (!allowedTargets.has(target)) {
        return { ok: false, backend: 'cf-loader-v8-isolate', errno: 'TargetNotNamed' };
      }
      const validSig = await crypto.subtle.verify('Ed25519', pair.publicKey, receipt.sig, enc.encode(receipt.tuple));
      if (!validSig) {
        return { ok: false, backend: 'cf-loader-v8-isolate', errno: 'InvalidReceipt' };
      }
      const parsed = JSON.parse(receipt.tuple);
      const actualHash = await sha256Hex(artifactSource);
      if (parsed.exit !== 0 || parsed.target !== target || parsed.artifactHash !== actualHash) {
        return { ok: false, backend: 'cf-loader-v8-isolate', errno: 'ReceiptMismatch' };
      }
      const capabilities = makeCapabilities ? makeCapabilities(target) : {};
      return runInCfLoaderRoom({
        loader,
        artifactSource,
        capabilities,
        capRegistry,
        makeCapBrokerStub,
        compatibilityDate,
      });
    },
  };
}
