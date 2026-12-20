// Cold V8 compile time: each sample is the FIRST WebAssembly.compile in a fresh node process.
// Run: node harness/bench-compile.mjs [samples=15]
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const N = Number(process.argv[2] ?? 15);
const probe = `const b=require("fs").readFileSync(process.argv[1]);const t=performance.now();WebAssembly.compile(b).then(()=>process.stdout.write(String(performance.now()-t)))`;
const out = {};
for (const f of ["build/kernel-zig.wasm", "build/kernel-c.wasm"]) {
  const xs = Array.from({ length: N }, () => Number(execFileSync(process.execPath, ["-e", probe, ROOT + f]))).sort((a, b) => a - b);
  out[f] = { samples: N, coldCompileMsMedian: Number(xs[N >> 1].toFixed(3)), min: Number(xs[0].toFixed(3)), max: Number(xs[N - 1].toFixed(3)) };
}
console.log(JSON.stringify({ node: process.version, ...out }, null, 2));
