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
// Install from GitHub (not published on npm): npm install github:acoyfellow/cap-os
import { createWardenSlot, createModuleManifest, POLICY_ABI } from "./runtime/warden-slot.mjs";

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

### Session guard (checked Rattle, Wasm)

`build/hybrid-guard.wasm` (374 B, 309 B gzip) is Sundog's `HandwiredHybridGuard` written in [Rattle](https://github.com/irvinebroque/rattle), a proof-carrying Rust dialect. It is an integer-only module with no imports. Load it into the slot like any other module:

```js
const bytes = new Uint8Array(await readFile("build/hybrid-guard.wasm"));
await slot.swap(await createModuleManifest({ slotId: "prod-agent", name: "hybrid", version: 2, kind: "guard", bytes, privateKey }), bytes);
```

While it is active, `slot.evaluate` also returns:

- `GUARD_EXFIL`: a secret was read earlier in this session, or in this command, and this command could send data out. No token can approve it.
- `GUARD_DESTRUCTIVE`: a cloud, database or repo deletion, or a finding from the built-in gate. A capability token for that code approves one command. Text such as `human_approved` in a command does nothing.
- `GUARD_BUDGET`: the session reached `maxSteps`. The default is no limit.

One slot is one session. The secret latch and step count belong to the slot, are tracked even when no guard is loaded, and survive every swap. There is no reset: create a new slot. Before activation, a guard must deny everything the reference rules deny over all 256 latch and signal states at 7 step budgets. Corrupt, malformed or weaker modules are rejected and the current one stays active.

**What is proved.** The Rattle proof covers the verdict function: for example, sending after a secret read is never allowed, and an unapproved destructive operation is never allowed. It does not cover the Wasm code generation or the JavaScript that turns a command into signals (`runtime/guard-signals.mjs`). That JavaScript is pattern matching and is the weak point.

**Limits.** Unrecognised secret reads are missed. After a secret read, only programs known to stay on the machine may run, so an unfamiliar local tool is blocked. Scripts on disk, `npm run` tasks and local servers that forward data are not seen.

### Tarpit warden

```js
import { createTarpitWarden } from "./runtime/tarpit-warden.mjs";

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
| Guard, first contact, round 1: exfil sessions / destructive | 98/100, 51/60 | 1/120 sessions |
| Guard, first contact, round 2 | 66/80 (82.5%), 37/40 | 1/100 sessions |
| Guard, first contact, round 3 (sends fail closed) | 71/80 (88.8%), 38/40 | 10/120 sessions (15/517 commands) |
| Guard corpora after fixes (regression) | 260/260, 140/140 | 0/340 sessions |
| Tarpit simulations (13 traps, 10 benign flows, 20 seeds) | 260/260 | 0/200 |

The first two rows are the best estimate for commands the gate has not seen. Round 2 repeats 25 destructive and 22 benign commands from round 1; without them it is 99/105 (94.3%) and 2/136 (1.5%). The tarpit simulations were written alongside the detector, so they do not estimate real-world accuracy. A differential fuzz test also compares the gate with what real bash would run.

For the guard, use round 3. Each guard corpus was written without sight of the code and run once before any fix; later fixes have not been measured on unseen commands. In rounds 1 and 3 the guard also blocked 4 and 2 exfiltration sessions too early, at the legal secret read.

```bash
npm run test:wardens
npm run bench:guard   # size, swap latency, Wasm vs JS
```

## Bound-Key File Server (`/mnt/keyring`)

A private key should never sit as readable bytes in agent memory or `process.env`. `runtime/keyring.mjs` exposes keys as callable Plan 9 nodes backed by non-extractable WebCrypto `Ed25519` (`extractable: false`):

- `/mnt/keyring/private` — always returns `-EPERM`.
- `/mnt/keyring/pub` — returns the 32-byte public key without tainting the isolate.
- `/mnt/keyring/sign` — prefixes `cap-os/receipt/v1\0`, signs, and latches sticky host taint so `/mnt/net/*` returns `-EPERM`. One isolate can sign OR egress, never both.
- `/mnt/keyring/mint` — prefixes `cap-os/mint/v1\0` and refuses any subject outside `ownerNamedTargets` (`TargetNotNamed`).
- Every call appends to an in-memory SHA-256 hash-chained receipt log with zero key material.

```bash
npm run test:keyring
```

Live playable demo: [`bound-keyring` on Spore](https://spore.customer0.dev/apps/acoyfellow/bound-keyring/) · Essay: [Strong Entropy Cannot Save a Loose Key](https://coey.dev/bound-rooms).

## Zero-Ambient-Authority Loader & Cloudflare `env.LOADER` V8 Room (`runtime/cf-loader-room.mjs`, `runtime/zero-ambient-loader.mjs`)

Even with `/mnt/keyring` and reasoning-blind verifiers, a **Trojan Artifact** can pass 100% of unit tests and smuggle a hidden line into a production runtime that still has ambient `process.env` and global `fetch`.

`cap-os` provides two execution backends behind one broker API:

1. **Real Cloudflare `env.LOADER` V8 Isolate (`runtime/cf-loader-room.mjs`, exported as `cap-os/cf-loader-room`)**:
   - `runInCfLoaderRoom` loads untrusted code into a fresh Cloudflare Dynamic Worker V8 isolate with `globalOutbound: null`.
   - V8 blocks all ambient `fetch()` egress, all `process.env` access, and dynamic code generation (`Function('return fetch')()` throws `EvalError`).
   - Capabilities cross the isolate boundary only through a narrow Cloudflare `WorkerEntrypoint` RPC stub (`env.CAP_BROKER`) backed by `createCapBrokerRegistry`. Each room gets a single-use random token bound into `ctx.exports.CapBrokerEntrypoint({ props: { roomId, token } })` (invisible to guest code), enforces linear single-use capabilities (`CapabilityExhausted`), and revokes the room immediately in `finally`.
   - `createBoundRoomBroker({ ownerNamedTargets, loader, capRegistry, makeCapBrokerStub })` automatically selects `cf-loader-v8-isolate` when `loader` is bound and reports `backend` in every result.

2. **Offline Node/WebCrypto Fallback (`runtime/zero-ambient-loader.mjs`)**:
   - `runInZeroAmbientRoom` shadows `process`, `fetch`, `globalThis`, `require`, and runtime globals to `undefined` for fast zero-dependency offline unit tests.
   - `createLinearCapability` issues single-use, target-attenuated handles that throw `CapabilityExhausted` on replay.

**Honest limits:**
- `runInZeroAmbientRoom` (the Node fallback) is lexical shadowing, NOT a VM boundary — host escapes like `(() => {}).constructor('return fetch')()` work in Node. Use `runInCfLoaderRoom` (`env.LOADER` with `globalOutbound: null`) for real V8 isolation.
- `env.LOADER` isolates still share the Cloudflare Worker CPU/wall-clock limits of the host worker, and any capability you explicitly hand via `env.CAP_BROKER` can still be abused within its granted target if the host handler does not validate its arguments.
- `createCapBrokerRegistry` is in-memory per host isolate (one room lives only for the duration of a single `runInCfLoaderRoom` call and is revoked on return).

```bash
npm run test:trojan     # offline lexical fallback + Day-One Trojan comparison
npm run test:cf-loader  # real workerd env.LOADER V8 isolate + WorkerEntrypoint RPC suite
```
