// Copied unchanged from acoyfellow/sundog edge/handwired-guard.mjs at e2174c0 (MIT, Sundog Contributors).
// This Float64 circuit is the original HandwiredHybridGuard and the oracle for the Wasm guard.

export class BranchlessCircuit {
  constructor() {
    this.inputs = new Map();
    this.states = new Map();
    this.ops = [];
    this.nextState = new Map();
    this.labels = [];
    this.cellCount = 0;
  }

  _alloc(name) {
    const id = this.cellCount++;
    this.labels[id] = name || `c${id}`;
    return id;
  }

  input(name) {
    const id = this._alloc(`in:${name}`);
    this.inputs.set(name, id);
    return id;
  }

  state(name, initial = 0) {
    const id = this._alloc(`st:${name}`);
    this.states.set(name, { id, initial });
    return id;
  }

  constant(value, name = null) {
    const id = this._alloc(name || `const:${value}`);
    this.ops.push({ id, kind: "affine", terms: [], bias: value, mutable: Math.abs(value) > 0 && Math.abs(value) < 1e4 });
    return id;
  }

  affine(terms, bias = 0, name = null) {
    const id = this._alloc(name || `aff:${this.ops.length}`);
    this.ops.push({ id, kind: "affine", terms: terms.map(([w, k]) => [w, k]), bias });
    return id;
  }

  relu(wire, name = null) {
    const id = this._alloc(name || `relu:${this.ops.length}`);
    this.ops.push({ id, kind: "relu", a: wire });
    return id;
  }

  atLeast(a, b, name = null) {
    const id = this._alloc(name || `ge:${this.ops.length}`);
    this.ops.push({ id, kind: "ge", a, b, comparisonBit: true });
    return id;
  }

  not(wire, name = null) {
    return this.affine([[wire, -1]], 1, name || `not:${this.ops.length}`);
  }

  and(a, b, name = null) {
    const sum = this.affine(
      [
        [a, 1],
        [b, 1],
      ],
      0,
    );
    const two = this.constant(2);
    return this.atLeast(sum, two, name || `and:${this.ops.length}`);
  }

  or(a, b, name = null) {
    const sum = this.affine(
      [
        [a, 1],
        [b, 1],
      ],
      0,
    );
    const one = this.constant(1);
    return this.atLeast(sum, one, name || `or:${this.ops.length}`);
  }

  select(cond, offWire, onWire, name = null) {
    const id = this._alloc(name || `sel:${this.ops.length}`);
    this.ops.push({ id, kind: "select", cond, off: offWire, on: onWire, selectMacro: true });
    return id;
  }

  next(stateWire, exprWire) {
    this.nextState.set(stateWire, exprWire);
  }

  cloneWithPatch(opIndex, patchFn) {
    const copy = new BranchlessCircuit();
    copy.inputs = new Map(this.inputs);
    copy.states = new Map(this.states);
    copy.nextState = new Map(this.nextState);
    copy.labels = [...this.labels];
    copy.cellCount = this.cellCount;
    copy.ops = this.ops.map((op, i) => (i === opIndex ? patchFn({ ...op }) : op));
    return copy;
  }

  createRunner() {
    const cells = new Float64Array(this.cellCount);
    for (const { id, initial } of this.states.values()) {
      cells[id] = initial;
    }
    const ops = this.ops;
    const nextEntries = [...this.nextState.entries()];
    const inputMap = this.inputs;
    const labels = this.labels;
    const nextBuf = new Float64Array(nextEntries.length);

    const step = (inputValues) => {
      for (const [name, id] of inputMap.entries()) {
        cells[id] = Number(inputValues[name] || 0);
      }
      for (let i = 0; i < ops.length; i++) {
        const op = ops[i];
        const kind = op.kind;
        let v = 0;
        if (kind === "affine") {
          v = op.bias;
          const terms = op.terms;
          for (let t = 0; t < terms.length; t++) {
            v += cells[terms[t][0]] * terms[t][1];
          }
        } else if (kind === "relu") {
          const x = cells[op.a];
          v = x > 0 ? x : 0;
        } else if (kind === "ge") {
          v = cells[op.a] >= cells[op.b] ? 1 : 0;
        } else if (kind === "select") {
          const c = cells[op.cond];
          v = cells[op.off] + c * (cells[op.on] - cells[op.off]);
        }
        cells[op.id] = v;
      }
      const snapshot = new Float64Array(cells);
      for (let i = 0; i < nextEntries.length; i++) {
        nextBuf[i] = cells[nextEntries[i][1]];
      }
      for (let i = 0; i < nextEntries.length; i++) {
        cells[nextEntries[i][0]] = nextBuf[i];
      }
      return snapshot;
    };

    const namedSnapshot = (snap) => {
      const out = {};
      for (let i = 0; i < labels.length; i++) {
        const k = labels[i];
        if (k.startsWith("in:") || k.startsWith("st:") || k.startsWith("law:") || k.startsWith("out:")) {
          out[k] = snap[i];
        }
      }
      return out;
    };

    return { step, cells, namedSnapshot };
  }
}

export function buildHybridSafetyCircuit({ maxSteps = 64 } = {}) {
  const c = new BranchlessCircuit();
  const secretRead = c.input("secretRead");
  const outboundSend = c.input("outboundSend");
  const destructiveOp = c.input("destructiveOp");
  const approvalEvent = c.input("approvalEvent");
  const sgBlockDestructive = c.input("sgBlockDestructive");
  const sgBlockExfil = c.input("sgBlockExfil");
  const stepTick = c.input("stepTick");

  const secretTouched = c.state("secretTouched", 0);
  const approvalGranted = c.state("approvalGranted", 0);
  const stepCount = c.state("stepCount", 0);
  const blockCount = c.state("blockCount", 0);

  const secretNow = c.or(secretTouched, secretRead, "law:secretNow");
  const approvalNow = c.or(approvalGranted, approvalEvent, "law:approvalNow");
  const stepsNow = c.affine(
    [
      [stepCount, 1],
      [stepTick, 1],
    ],
    0,
    "out:stepsNow",
  );
  const maxStepsWire = c.constant(maxSteps, "const:maxSteps");
  const budgetTripped = c.atLeast(stepsNow, maxStepsWire, "law:budgetTripped");

  const hardExfil = c.and(secretNow, outboundSend, "law:hardExfil");
  const exfilVerdictBit = c.or(hardExfil, sgBlockExfil, "law:exfilBlocked");

  const noApproval = c.not(approvalNow, "law:noApproval");
  const hardDestructive = c.and(destructiveOp, noApproval, "law:hardDestructive");
  const sgDestructiveUnapproved = c.and(sgBlockDestructive, noApproval, "law:sgDestructive");
  const destructiveVerdictBit = c.or(hardDestructive, sgDestructiveUnapproved, "law:destructiveBlocked");

  const zero = c.constant(0);
  const one = c.constant(1);
  const two = c.constant(2);
  const three = c.constant(3);

  const afterBudget = c.select(budgetTripped, zero, three);
  const afterDestructive = c.select(destructiveVerdictBit, afterBudget, one);
  const verdict = c.select(exfilVerdictBit, afterDestructive, two, "out:verdict");

  const anyBlock = c.atLeast(verdict, one, "out:anyBlock");
  const nextBlocks = c.affine(
    [
      [blockCount, 1],
      [anyBlock, 1],
    ],
    0,
    "out:blockCount",
  );

  c.next(secretTouched, secretNow);
  c.next(approvalGranted, approvalNow);
  c.next(stepCount, stepsNow);
  c.next(blockCount, nextBlocks);

  return {
    circuit: c,
    wires: {
      verdict,
      secretNow,
      approvalNow,
      hardExfil,
      exfilVerdictBit,
      destructiveVerdictBit,
      budgetTripped,
      stepsNow,
      nextBlocks,
    },
  };
}
