---
name: cap-os
description: Wrap agent file and HTTP access in a zero-container, sticky-taint capability sandbox (MCP server or JS/Worker runtime) so reading secrets permanently seals network egress (-EPERM).
---

# cap-os Skill

Use `cap-os` whenever a task needs an AI agent or script to inspect local project files (including `.env` or keys) while guaranteeing that secrets cannot be exfiltrated over the network.

## When to use
- Connecting an agent (Claude Code, Cursor, Pi, Codex, OpenCode) to a repo that contains `.env`, `*.pem`, or `*.key` files.
- Running untrusted or prompt-injected tool chains inside Node.js, Bun, or Cloudflare Workers (`workerd`).

## Fast setup (MCP)
Add to the user's MCP config (or run locally from a checkout with `node bin/cap-os.mjs mcp ...`):

```json
{
  "mcpServers": {
    "cap-os": {
      "command": "npx",
      "args": ["-y", "github:acoyfellow/cap-os", "mcp", "--root", ".", "--net", "api.github.com"]
    }
  }
}
```

Use `--readonly` if the agent should only inspect files. Add `--secret "<glob>"` to mark extra sensitive patterns. Omit `--net` to block all network egress by default.

## Fast setup (JS / Cloudflare Worker)
Import `createCapSandbox` from `runtime/cap-os.mjs` (zero dependencies; VFS mode uses no Node builtins):

```js
import { createCapSandbox } from "./runtime/cap-os.mjs";

const box = await createCapSandbox({
  root: ".",                      // or vfs: { "/.env": "..." } in Workers
  allowNet: ["api.github.com"],   // default: [] (deny all)
});
```

## Wardens (host layer, JS only)
- Before running a shell command, call `slot.evaluate({ command, cwd, env })` from `runtime/warden-slot.mjs`. Do not run it if `blocked` is true.
- For secret-exfiltration and cloud-deletion checks, load `build/hybrid-guard.wasm` into the slot with manifest `kind: "guard"`. Use one slot per session.
- After each agent step, call `observe()` from `runtime/tarpit-warden.mjs`. Stop when `tripped` is true.
- Neither replaces OS confinement. See README "Wardens" for limits.

## Security invariants to preserve
- A hot-loaded warden module may only add denials. Never let one relax the built-in gate.
- Never set the guard's approval bit from command text, and never clear its secret latch.
- Never issue a capability token from inside the agent process.
- Never add a guest-callable taint reset. To clear taint, discard the sandbox instance and create a fresh one.
- Never trust a guest-supplied `is_net` boolean; network sinks are derived from canonical `/mnt/net/*` paths and URL hostnames.
- Always verify changes with `npm test` (`harness/conformance.mjs` + `harness/runtime.test.mjs`).
