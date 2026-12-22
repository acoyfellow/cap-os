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

## Wardens

Two host-layer modules that an agent runtime calls around tool use. They run in JavaScript before exec, not inside the Wasm kernel, and nothing calls them automatically: `cap-os mcp` exposes no shell tool.

### Warden slot and destructive-command gate

```js
import { createWardenSlot, createModuleManifest, POLICY_ABI } from "cap-os/warden-slot";

const slot = createWardenSlot({ id: "prod-agent", tokenKey, moduleKey }); // Ed25519 public keys, both optional
const d = await slot.evaluate({ command, cwd, env });
if (d.blocked) throw new Error(d.codes.join(", "));

const bytes = new TextEncoder().encode(JSON.stringify({ abi: POLICY_ABI, deny: [{ id: "no-force", program: "git", contains: "--force" }] }));
await slot.swap(await createModuleManifest({ slotId: "prod-agent", name: "team", version: 1, kind: "policy", bytes, privateKey }), bytes);
```

- **Built-in gate.** Blocks raw-device writes, formatting and partitioning, and recursive deletes of system or home trees. It looks through quoting, variables, `sudo`, `ssh`, `sh -c`, `xargs`, `find -exec`, heredocs, base64 pipes and inline Python/Node/Perl/Ruby. If a destructive target cannot be resolved, it blocks. A pipe it cannot read into a shell (`curl … | sh`) is also blocked unless you set `opaqueShell: "allow"`.
- **Hot reload.** A JSON policy or an import-free Wasm module is checked (digest, optional signature, increasing version, self-test) and then activated by one reference assignment. A rejected module changes nothing. Modules can only add denials, and a module that traps denies that command.
- **Capability token.** `issueDestructiveToken` signs one exact command, cwd and env, for one slot, for at most 10 minutes. It works once. Used-token memory is per process, so give each process its own slot `id`.

**Limits.** Static analysis of shell is not a sandbox. The gate cannot see scripts already on disk, existing symlinks, variables you do not pass in `env`, or code assembled at run time in another language. A Wasm module that loops forever will hang the caller, so load only modules you trust. Keep OS-level confinement underneath.

### Tarpit warden

```js
import { createTarpitWarden } from "cap-os/tarpit-warden";

const tarpit = createTarpitWarden({ onTrip: (telemetry) => log(telemetry) });
const step = tarpit.observe({ action, state, tokens, progress, gate: { id: "captcha", passed: false } });
if (step.tripped) return; // tarpit.signal is aborted too
```

Trips on repeated states (including ones disguised with nonces), small action loops, score gates that keep rising, repeated captcha failures, and tokens spent without progress. The abort is latched. Telemetry contains hashes and counts, never text from the site. `progress` must come from your own check of the goal. A site that controls it can avoid detection, and work that never reports progress will eventually trip. Mark deliberate polling with `wait: true`.

### Measured

| Check | Blocked / caught | False positives |
|---|---:|---:|
| Independent corpus, first contact, round 1 | 234/248 (94.4%) | 5/238 (2.1%) |
| Independent corpus, first contact, round 2 | 124/130 (95.4%) | 2/158 (1.3%) |
| All command corpora after fixes (regression) | 683/683 | 0/605 |
| Tarpit simulations (13 traps, 10 benign flows, 20 seeds) | 260/260 | 0/200 |

The first two rows are the best estimate for commands the gate has not seen. Round 2 repeats 25 destructive and 22 benign commands from round 1; without them it is 99/105 (94.3%) and 2/136 (1.5%). The tarpit simulations were written alongside the detector, so they do not estimate real-world accuracy. A differential fuzz test also compares the gate with what real bash would run.

```bash
npm run test:wardens
```
