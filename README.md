# `cap-os` — Capability-Native Plan 9 Isolate Microkernel Lab

What if an Isolate runtime didn't emulate 300 legacy POSIX syscalls, and instead exposed **5 capability-native Plan 9 primitives** (`cap_open`, `cap_read`, `cap_write`, `cap_close`, `cap_is_tainted`) with zero `root` and zero ambient network?

| Language | Role | Artifact | Size (gzip-9) | V8 Compile | Conformance |
|---|---|---|---:|---:|---|
| **Zig 0.16.0** | `wasm32-freestanding` microkernel | `build/kernel-zig.wasm` | **`344 B`** | `0.446 ms` | **5/5 PASS** |
| **C / Zerolang-backend** | Minimal C → `wasm32` (`zig cc -Oz`) | `build/kernel-c.wasm` | **`345 B`** | **`0.048 ms`** | **5/5 PASS** |
| **Zero (`v0.12.0`)** | Verified policy-gate leaf | `zero/cap_gate.hex` | `3 B` | — | Spec wired |
| **Ultra (`ultralang`)** | Effect-typed (`io`) guest | `ultra/cap_guest.ultra` | — | — | Needs `wasm32` backend |
| *Reference: `core-tiny.wasm`* | *Full Linux 7.3.4+ Wasm* | *`acoyfellow/spore`* | *`1,784,360 B`* | *`5.86 ms`* | *Full ELF/musl* |

Run the 5-test conformance suite locally:

```bash
node harness/conformance.mjs
```
