#!/usr/bin/env node
// cap-os CLI & stdio MCP server (zero dependencies, ABI cap-os-v2)
// Usage:
//   cap-os mcp [--root .] [--secret .env] [--secret "*.pem"] [--net api.github.com] [--readonly]
//   cap-os status [--root .] [--secret ...] [--net ...]
//   cap-os --help

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createCapSandbox } from "../runtime/cap-os.mjs";

const PKG_ROOT = fileURLToPath(new URL("..", import.meta.url));
const VERSION = "0.2.0";

function parseArgs(argv) {
  const cmd = argv[0] || "--help";
  const opts = { root: process.cwd(), secrets: [], allowNet: [], readOnly: false };
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--root" && argv[i + 1]) opts.root = resolve(argv[++i]);
    else if (a === "--secret" && argv[i + 1]) opts.secrets.push(argv[++i]);
    else if (a === "--net" && argv[i + 1]) opts.allowNet.push(argv[++i]);
    else if (a === "--readonly") opts.readOnly = true;
    else if (a === "--help" || a === "-h") return { cmd: "--help", opts };
  }
  return { cmd, opts };
}

function loadKernelBytes() {
  try {
    return readFileSync(new URL("../build/kernel-c.wasm", import.meta.url));
  } catch {
    return null;
  }
}

const TOOLS = [
  {
    name: "cap_read",
    description:
      "Read a file inside the mounted cap-os root. Reading any secret-matched path permanently latches sticky taint and seals outbound network egress (-EPERM).",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string", description: "Relative or /path inside root" } },
      required: ["path"],
    },
  },
  {
    name: "cap_write",
    description: "Write UTF-8 text to a file inside the mounted cap-os root (blocked in --readonly mode or to /mnt/net/* when tainted).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative or /path inside root" },
        content: { type: "string", description: "UTF-8 file content" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "cap_list",
    description: "List files and directories under a path inside the mounted cap-os root.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string", description: "Directory path (default: /)" } },
    },
  },
  {
    name: "cap_fetch",
    description:
      "Make an HTTP/HTTPS request to an allowlisted host (--net). Immediately fails closed with -EPERM if this isolate has read any secret.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target http/https URL" },
        method: { type: "string", description: "HTTP method (default: GET)" },
        body: { type: "string", description: "Optional request body" },
      },
      required: ["url"],
    },
  },
  {
    name: "cap_status",
    description: "Inspect current cap-os isolate policy, sticky taint latch state, and recent audit receipts.",
    inputSchema: { type: "object", properties: {} },
  },
];

async function runMcp(opts) {
  const box = await createCapSandbox({
    root: opts.root,
    readOnly: opts.readOnly,
    secrets: opts.secrets.length ? opts.secrets : undefined,
    allowNet: opts.allowNet,
    wasmBytes: loadKernelBytes(),
  });

  function send(msg) {
    process.stdout.write(JSON.stringify(msg) + "\n");
  }

  async function handle(req) {
    if (!req || typeof req !== "object") return;
    const { id, method, params } = req;
    if (method === "notifications/initialized") return;
    if (method === "ping") {
      if (id !== undefined) send({ jsonrpc: "2.0", id, result: {} });
      return;
    }
    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "cap-os", version: VERSION },
        },
      });
      return;
    }
    if (method === "tools/list") {
      send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      return;
    }
    if (method === "tools/call") {
      const name = params?.name;
      const args = params?.arguments || {};
      let res;
      if (name === "cap_read") {
        const r = box.read(args.path);
        res = r.ok ? { ok: true, bytes: r.bytes, tainted: r.tainted, text: r.text } : r;
      } else if (name === "cap_write") {
        res = box.write(args.path, args.content ?? "");
      } else if (name === "cap_list") {
        res = box.list(args.path || "/");
      } else if (name === "cap_fetch") {
        res = await box.fetch(args.url, { method: args.method, body: args.body });
      } else if (name === "cap_status") {
        res = { ...box.status(), recentReceipts: box.receipts().slice(-10) };
      } else {
        send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } });
        return;
      }
      send({
        jsonrpc: "2.0",
        id,
        result: {
          isError: res.ok === false,
          content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
        },
      });
      return;
    }
    if (id !== undefined) {
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
    }
  }

  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", async (chunk) => {
    buf += chunk;
    // Support newline-delimited JSON-RPC (standard MCP stdio transport)
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      if (line.toLowerCase().startsWith("content-length:")) continue;
      try {
        await handle(JSON.parse(line));
      } catch (e) {
        send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${e.message}` } });
      }
    }
  });
}

const { cmd, opts } = parseArgs(process.argv.slice(2));
if (cmd === "mcp") {
  await runMcp(opts);
} else if (cmd === "status") {
  const box = await createCapSandbox({
    root: opts.root,
    readOnly: opts.readOnly,
    secrets: opts.secrets.length ? opts.secrets : undefined,
    allowNet: opts.allowNet,
    wasmBytes: loadKernelBytes(),
  });
  console.log(JSON.stringify(box.status(), null, 2));
} else {
  console.log(`cap-os v${VERSION} — capability-native taint-enforced sandbox & MCP server

Usage:
  cap-os mcp [--root <dir>] [--secret <glob>]... [--net <host>]... [--readonly]
      Start a stdio MCP server exposing cap_read, cap_write, cap_list, cap_fetch, cap_status.
      Reading any secret-matched file permanently latches taint and blocks cap_fetch (-EPERM).

  cap-os status [--root <dir>] [--secret <glob>]... [--net <host>]... [--readonly]
      Print active sandbox policy and verify Wasm kernel load.

Examples:
  npx -y github:acoyfellow/cap-os mcp --root . --secret ".env*" --net api.github.com
  node ${PKG_ROOT}bin/cap-os.mjs mcp --root . --readonly
`);
}
