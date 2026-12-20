# `cap-os` — Capability-Native Plan 9 Isolate Microkernel Lab

What if an Isolate runtime didn't emulate 300 legacy POSIX syscalls, and instead exposed **5 capability-native Plan 9 primitives** (`cap_open`, `cap_read`, `cap_write`, `cap_close`, `cap_is_tainted`) with zero `root` and zero ambient network?

| Language | Role | Artifact | Size (gzip-9) | V8 compile (cold / warm) | Conformance |
|---|---|---|---:|---:|---|
| **Zig 0.16.0** | `wasm32-freestanding` kernel (`-O ReleaseSmall`) | `build/kernel-zig.wasm` | **`707 B`** (1,133 raw) | `0.81 ms` / `0.038 ms` | **52/52 PASS** |
| **C / Zerolang-backend** | C → `wasm32` (`zig cc -Oz`) | `build/kernel-c.wasm` | **`699 B`** (1,189 raw) | `0.96 ms` / `0.049 ms` | **52/52 PASS** |
| **Host cap layer** | Authoritative JS reference policy | `harness/conformance.mjs` | — | — | **6/6 PASS** |
| **x86-64 gate leaf** | Fail-closed policy gate (hand-written asm, *not* Zero-compiler output) | `zero/cap_gate.hex` ← `zero/cap_gate.s` | `54 B` raw | — | **3/3 PASS** (262,282 emulated + 262,328 native x86-64) |
| **Ultra (`ultralang`)** | Effect-typed (`io`) guest | `ultra/cap_guest.ultra` | — | — | Spec only, not compiled |
| *Reference: `core-tiny.wasm`* | *Full Linux 7.3.4+ Wasm* | *`acoyfellow/spore`* | *`1,784,360 B`* | *`5.86 ms` (reported, not re-measured)* | *Full ELF/musl* |

**Total: 113/113 checks pass (`2,553×` smaller than `core-tiny.wasm` gzip-9).** Cold = first compile in a fresh node v26 process (median of 21, `harness/bench-compile.mjs`); warm = median of 51 in-process compiles.

## Security model (ABI `cap-os-v2`)

- **Sticky taint.** Opening a tainted file latches taint for the life of the instance. There is no guest-callable reset (`cap_reset()` was removed).
- **All network access sealed once tainted (read & write).** `/mnt/net` and `/mnt/net/*` are derived from the canonical path, never from a guest flag. Once tainted, both writes (`/mnt/net/egress`) and reads (`/mnt/net/probe`, closing GET/DNS covert channels) return `-EPERM` in both kernels AND in host `cap_open`, `cap_read`, and `cap_write` (including pre-opened network fds).
- **Host is authoritative.** The kernel's latch lives in exported, guest-writable linear memory, so it is only a fast-path hint. The host latch blocks both network writes and reads even if that byte is overwritten (verified by memory-scribble regression test).
- **Strict paths.** A path must be absolute and at most 256 bytes, with no empty, `.` or `..` segments and no ASCII control bytes (`<0x20`, `0x7f`) or `\`. Anything else returns `-EACCES` before any host call.
- **Bounds.** Zero length returns `-EINVAL`; more than 256 bytes returns `-ENAMETOOLONG`. Out-of-bounds pointers, `ptr+len` wraparound, or a path overlapping `io_buf` return `-EFAULT`. Oversized host read/write counts return `-EIO`. A host error from `cap_is_tainted` latches taint (fail closed).

All fixed audit findings (CAP-01 … CAP-11) are listed in `scorecard.json` → `securityAudit`.

```bash
./build.sh                          # rebuild both kernels; checks cap_gate.hex == cap_gate.s
node harness/conformance.mjs        # 113 functional + adversarial checks, exit 1 on failure
node harness/bench-compile.mjs 21   # cold compile timing
# optional: run the gate leaf natively on x86-64 / Rosetta 2
zig cc -target x86_64-macos -O2 harness/zero_native_check.c -o /tmp/zcheck && arch -x86_64 /tmp/zcheck zero/cap_gate.hex
```
