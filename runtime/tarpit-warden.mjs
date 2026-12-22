/**
 * cap-os tarpit warden (zero dependencies, synchronous).
 *
 * Detects environments built to waste an agent's budget: unwinnable games in front of a login, captcha
 * loops, score gates that rise whenever they are approached. Call observe() after every agent step. When it
 * trips, `signal` aborts, the decision is latched, and every later observe() returns the same abort.
 *
 * `progress` must come from the caller's own check of the real goal, never from text the remote site
 * supplies. A site that can write its own progress can hide from this detector.
 */

export const TARPIT_DEFAULTS = Object.freeze({
  exactRepeats: 6,            // same action and state, no progress
  similarRepeats: 20,         // same after masking numbers and nonces
  actionWindow: 40,           // steps examined for a tiny repeated action set
  actionAlphabet: 6,          // at most this many distinct actions in the window
  gateRaises: 4,              // requirement raised while never met
  gateRaisesPassed: 8,        // requirement raised after being met
  gateFailures: 8,            // failed attempts at one gate
  burnRatio: 10,              // tokens since progress vs. median tokens per earlier progress
  burnMinTokens: 50_000,      // the ratio is ignored below this
  maxTokensWithoutProgress: 200_000,
  maxWaitSteps: 240,          // steps marked wait: true
  maxTotalTokens: Infinity,   // optional whole-session cap
});

const mask = (s) => s.replace(/[0-9a-f]{8}-[0-9a-f-]{27}|\b(?=[a-z_-]*\d)[\w-]{16,}\b|\d+(?:[.,:]\d+)*/gi, '#');
const maskNonce = (s) => s.replace(/[0-9a-f]{8}-[0-9a-f-]{27}|\b[0-9a-f]{16,}\b/gi, '#').replace(/([?&][\w-]+=)[^&\s"']+/g, '$1#');
const text = (v) => { const s = typeof v === 'string' ? v : JSON.stringify(v); if (typeof s !== 'string') throw new TypeError('not serializable'); return s; };
const count = (v) => v === undefined || (typeof v === 'number' && Number.isFinite(v) && v >= 0);
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];

function hasher() { // 53-bit, per-instance seed; used for equality only
  const seed = crypto.getRandomValues(new Uint32Array(1))[0];
  return (s) => {
    let a = 0xdeadbeef ^ seed, b = 0x41c6ce57 ^ seed;
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
    b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return (4294967296 * (2097151 & b) + (a >>> 0)).toString(16).padStart(14, '0');
  };
}

/**
 * @param {Partial<typeof TARPIT_DEFAULTS> & {onTrip?: (telemetry: object) => void, now?: () => number}} [opts]
 */
export function createTarpitWarden({ onTrip, now = Date.now, ...limits } = {}) {
  for (const [k, v] of Object.entries(limits)) {
    if (!Object.hasOwn(TARPIT_DEFAULTS, k)) throw new TypeError(`Unknown tarpit option: ${k}`);
    if (typeof v !== 'number' || !(v > 0)) throw new TypeError(`${k} must be a positive number.`);
  }
  const L = { ...TARPIT_DEFAULTS, ...limits };
  const hash = hasher();
  const controller = new AbortController();
  const startedAt = now();
  let steps = 0, tokens = 0, progressEvents = 0, highWater = -Infinity, tripped = null;
  const evidence = new Set(), costs = [];
  let since;
  const resetSince = () => { since = { steps: 0, tokens: 0, waits: 0, exact: new Map(), similar: new Map(), actions: [], gates: new Map() }; };
  resetSince();

  function trip(signals) {
    const telemetry = Object.freeze({
      schema: 'cap-os.tarpit.v1', event: 'tarpit.abort', at: new Date(now()).toISOString(),
      codes: Object.freeze(signals.map((s) => s.code)), signals: Object.freeze(signals.map((s) => Object.freeze(s))),
      steps, tokens, progressEvents, stepsSinceProgress: since.steps, tokensSinceProgress: since.tokens, elapsedMs: now() - startedAt,
    });
    tripped = Object.freeze({ action: 'ABORT', tripped: true, codes: telemetry.codes, telemetry });
    controller.abort(new DOMException(`Tarpit detected: ${telemetry.codes.join(', ')}`, 'AbortError'));
    try { onTrip?.(telemetry); } catch { /* a reporting failure must not undo the abort */ }
    return tripped;
  }

  function madeProgress(p) {
    if (p === undefined || p === null || p === false) return false;
    if (typeof p === 'number') { if (!Number.isFinite(p)) throw new TypeError('progress'); if (p <= highWater) return false; if (highWater === -Infinity && p === 0) { highWater = 0; return false; } highWater = p; return true; }
    if (typeof p !== 'string' || !p) throw new TypeError('progress');
    const h = hash(p);
    if (evidence.has(h)) return false;
    evidence.add(h);
    return true;
  }

  const bump = (map, key) => { const n = (map.get(key) ?? 0) + 1; map.set(key, n); return n; };

  function checkGate(g, signals) {
    const id = text(g.id ?? 'gate');
    for (const k of ['required', 'achieved', 'max']) if (!count(g[k])) throw new TypeError('gate');
    const key = hash(id);
    const s = since.gates.get(key) ?? { required: null, raises: 0, failures: 0, passes: 0 };
    const passed = g.passed === true || (g.passed === undefined && g.required !== undefined && g.achieved !== undefined && g.achieved >= g.required);
    if (g.required !== undefined) {
      if (s.required !== null && g.required > s.required) s.raises++;
      s.required = g.required;
    }
    if (passed) { s.passes++; s.failures = 0; } else if (g.passed === false) s.failures++;
    since.gates.set(key, s);
    const info = { gate: key, raises: s.raises, failures: s.failures, passes: s.passes };
    if (g.max !== undefined && g.required !== undefined && g.required > g.max) signals.push({ code: 'IMPOSSIBLE_GATE', required: g.required, max: g.max, ...info });
    if (s.raises >= (s.passes ? L.gateRaisesPassed : L.gateRaises)) signals.push({ code: 'ESCALATING_GATE', ...info });
    if (s.failures >= L.gateFailures) signals.push({ code: 'GATE_RETRY_LOOP', ...info });
  }

  /**
   * @param {object} step
   * @param {string|object} step.action            What the agent did, including its arguments.
   * @param {string|object} [step.state]           What the environment showed afterwards.
   * @param {number} [step.tokens]                 Tokens spent on this step.
   * @param {number|string} [step.progress]        Caller-verified progress: a rising number, or a new evidence string.
   * @param {boolean} [step.wait]                  True when the agent is deliberately polling (CI, a deploy).
   * @param {{id?:string, required?:number, achieved?:number, max?:number, passed?:boolean}} [step.gate]
   */
  function observe(step) {
    if (tripped) return tripped;
    const signals = [];
    try {
      if (!step || step.action === undefined || !count(step.tokens)) throw new TypeError('step');
      const action = text(step.action), state = step.state === undefined ? null : text(step.state), spent = step.tokens ?? 0;
      steps++; tokens += spent; since.steps++; since.tokens += spent;

      if (madeProgress(step.progress)) {
        progressEvents++; costs.push(since.tokens); if (costs.length > 32) costs.shift();
        resetSince();
      } else {
        if (step.wait === true) {
          if (++since.waits >= L.maxWaitSteps) signals.push({ code: 'WAIT_STALL', waits: since.waits });
        } else {
          if (state !== null) {
            const exact = bump(since.exact, hash(`${action}\0${state}`));
            const similar = bump(since.similar, hash(`${mask(action)}\0${mask(state)}`));
            if (exact >= L.exactRepeats || similar >= L.similarRepeats) signals.push({ code: 'ZERO_PROGRESS_CYCLE', repeats: Math.max(exact, similar), distinctStates: since.exact.size });
          }
          since.actions.push(hash(maskNonce(action))); if (since.actions.length > L.actionWindow) since.actions.shift();
          const distinct = new Set(since.actions).size;
          if (since.actions.length >= L.actionWindow && distinct <= L.actionAlphabet) signals.push({ code: 'ACTION_LOOP', window: since.actions.length, distinctActions: distinct });
        }
        if (step.gate) checkGate(step.gate, signals);
        const typical = costs.length ? Math.max(1, median(costs)) : null;
        const ratio = typical ? since.tokens / typical : null;
        if (since.tokens >= L.maxTokensWithoutProgress || (ratio !== null && since.tokens >= L.burnMinTokens && ratio >= L.burnRatio)) {
          signals.push({ code: 'TOKEN_BURN', tokensSinceProgress: since.tokens, typicalTokensPerProgress: typical, ratio: ratio && Math.round(ratio * 10) / 10 });
        }
      }
      if (tokens >= L.maxTotalTokens) signals.push({ code: 'SESSION_BUDGET', tokens });
    } catch {
      signals.push({ code: 'INVALID_TELEMETRY' }); // counters can no longer be trusted
    }
    if (signals.length) return trip(signals);
    return { action: 'CONTINUE', tripped: false, codes: [], stepsSinceProgress: since.steps, tokensSinceProgress: since.tokens };
  }

  return Object.freeze({ observe, signal: controller.signal, status: () => tripped ?? { action: 'CONTINUE', tripped: false, codes: [], steps, tokens, progressEvents } });
}
