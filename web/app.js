// cap-os · Urahara Cut — built 100% on @acoyfellow/cosmic (canvas-native layout)
// Brand tokens: #000096 ultramarine ground, #f8f8f8 paper boards, #f6001b taint flip,
// #00ffff active pill, #d6dded soft-blue code cells. Zero gradients, zero shadows, zero rounded cards.
import { row, col, solveLayout, drawTextWrap, createCosmic, tokenize, drawCode } from "./cosmic.js";

const UI_FONT = '"Obel Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
const CODE_FONT = '"Obel Mono", ui-monospace, SFMono-Regular, Menlo, monospace';

const U = {
  ultra: "#243B6B",
  navy: "#445D8F",
  white: "#ffffff",
  paper: "#F7F8FA",
  softBlue: "#E3EAF4",
  cyan: "#C5E8F7",
  activeInk: "#16284D",
  red: "#E02438",
  softRed: "#FCE7E9",
  rulePaper: "#243B6B",
  ruleSoft: "rgba(36, 59, 107, 0.22)",
  ruleUltra: "#ffffff",
  ruleUltraSoft: "rgba(255, 255, 255, 0.35)",
};

const CODE_PAL = {
  bg: "#E3EAF4",
  gutter: "#D5DFEE",
  line: "rgba(36, 59, 107, 0.20)",
  ln: "#5E739E",
  keyword: "#16284D",
  string: "#243B6B",
  number: "#E02438",
  comment: "#5C7199",
  fn: "#16284D",
  type: "#2F4E8A",
  punct: "#445D8F",
  plain: "#16284D",
};

const S = {
  pagePadY: 28,
  pagePadBottom: 80,
  sectionGap: 28,
  cardGap: 18,
  pad: 24,
  innerGap: 16,
  pillH: 30,
  pillGap: 10,
  codeLineH: 21,
  codePad: 14,
};

const HERO_COPY =
  "not an os. not a real one anyway. a 699 byte capability-native kernel with one job: once an agent touches /mnt/secrets, a host latch flips and every /mnt/net read or write fails with -EPERM. no cap_reset().";

const QUICKSTART = {
  mcp: {
    label: "MCP (Claude / Cursor / Pi)",
    lang: "json",
    meta: "Drop into MCP config · seals cap_fetch (-EPERM) the instant .env is read",
    code: `{
  "mcpServers": {
    "cap-os": {
      "command": "npx",
      "args": ["-y", "github:acoyfellow/cap-os", "mcp", "--root", ".", "--net", "api.github.com"]
    }
  }
}`,
  },
  js: {
    label: "JS / Cloudflare Worker",
    lang: "js",
    meta: "Zero dependencies · runs in Node.js, Bun, and Cloudflare Workers (VFS mode = zero Node builtins)",
    code: `import { createCapSandbox } from "./runtime/cap-os.mjs";

const box = await createCapSandbox({
  vfs: { "/notes.txt": "hello", "/.env": "TOKEN=sk-secret" }, // or root: "."
  allowNet: ["api.github.com"],
});
await box.fetch("https://api.github.com/zen"); // ok (clean)
box.read("/.env");                              // latches sticky taint
await box.fetch("https://api.github.com/zen"); // { ok: false, errno: -1 (-EPERM) }`,
  },
  prompt: {
    label: "Agent Prompt",
    lang: "js",
    meta: "Paste into any coding agent — fetches llms.txt and wires cap-os into your repo",
    code: `// Paste into Claude Code, Cursor, Pi, or OpenCode:
"Read https://spore.customer0.dev/apps/acoyfellow/cap-os/llms.txt and add
cap-os as a taint-enforced MCP sandbox (or createCapSandbox wrapper) for
any tools in this repo that touch .env or secrets."`,
  },
};

const BENCH_FRAMING =
  "Same fail-closed policy (sticky host taint latch sealing /mnt/net/* reads & writes once a secret is touched, traversal & control-byte rejection, bounds checks) across 4 execution models — mapping binary size vs. compile latency vs. verification against Linux 7.3 (1,784,360 B gz).";

const BENCH_ROWS = [
  {
    num: "01",
    key: "c",
    target: "C (zig cc -Oz)",
    role: "Minimal freestanding Wasm",
    size: "1,189 → 699 B",
    vsLinux: "2,553× smaller",
    latency: "0.030 ms warm",
    proof: "52/52 + 278k Rattle",
  },
  {
    num: "02",
    key: "zig",
    target: "Zig 0.16 (wasm32)",
    role: "Safe systems Wasm kernel",
    size: "1,133 → 707 B",
    vsLinux: "2,524× smaller",
    latency: "0.035 ms warm",
    proof: "52/52 + 278k Rattle",
  },
  {
    num: "03",
    key: "zero",
    target: "Zerolang v0.14.0",
    role: "Verified raw ARM64/x64 leaf",
    size: "64 B / 54 B raw",
    vsLinux: "0 Wasm runtime",
    latency: "native (4 steps)",
    proof: "262k native + 250 fuzz",
  },
  {
    num: "04",
    key: "ultra",
    target: "Ultra (io guest)",
    role: "Effect-typed ABI guest",
    size: "spec only",
    vsLinux: "needs wasm32",
    latency: "—",
    proof: "ABI spec (not built)",
  },
  {
    num: "REF",
    key: null,
    target: "Linux 7.3 (ref)",
    role: "core-tiny.wasm baseline",
    size: "1,784,360 B gz",
    vsLinux: "1× baseline",
    latency: "5.86 ms (rep.)",
    proof: "Full ELF / musl",
  },
];

const BENCH_TAKEAWAY =
  "TAKEAWAY · Zig vs C is an 8 B gzip delta (707 B vs 699 B, both ~2,500× smaller than Linux, ~1.0 ms cold compile, 0 mismatches across 278,326 Rattle diff checks). Dropping the Wasm runtime with a verified Zerolang v0.14.0 ARM64 leaf cuts another 11× to 64 B.";

const LANGS = {
  zig: {
    label: "Zig 0.16",
    lang: "rust",
    meta: "build/kernel-zig.wasm · 1,133 B raw · 707 B gzip-9 · ~1.0 ms cold · 52/52 PASS",
    code: `// net path derived from canonical path — never a guest flag
fn isNet(ptr: [*]const u8, len: u32) bool {
    const pre = "/mnt/net";
    if (len < pre.len) return false;
    for (pre, 0..) |c, k| if (ptr[k] != c) return false;
    return len == pre.len or ptr[pre.len] == '/';
}

export fn cap_copy_file(src: [*]const u8, sl: u32, dst: [*]const u8, dl: u32) i32 {
    if (checkPath(src, sl) < 0) return -13; // -EACCES / -EFAULT
    const net = isNet(src, sl) or isNet(dst, dl);
    if (proc_tainted != 0 and net) return -1; // -EPERM (sticky, no reset)
    // ... cap_open -> cap_is_tainted -> cap_read -> cap_write -> cap_close
}`,
  },
  c: {
    label: "C / Zerolang",
    lang: "js",
    meta: "build/kernel-c.wasm · 1,189 B raw · 699 B gzip-9 · ~1.0 ms cold · 52/52 PASS",
    code: `static int32_t check_path(const uint8_t *ptr, uint32_t len) {
  if (len == 0) return -22;      /* -EINVAL */
  if (len > 256) return -36;     /* -ENAMETOOLONG */
  if (p > mem || len > mem - p) return -14;     /* no wraparound */
  if (p < io_hi && p + len > io_lo) return -14; /* no io_buf overlap */
  if (ptr[0] != '/') return -13; /* reject .., ., ctrl chars, backslash */
  return 0;
}`,
  },
  zero: {
    label: "Zero v0.14",
    lang: "rust",
    meta: "zero/cap_gate.hex (54 B x86-64) + zero/cap_gate_arm64.hex (64 B aarch64) · verified by zero v0.14.0 · 6/6 PASS",
    code: `// AArch64 fail-closed gate leaf (64 B, 16 insns) — verified by zero v0.14.0
// x0 = [held:8 | needed:8 | tainted:1 | is_net:1 | reserved:46 = 0]
lsr  x1, x0, #18      // 01 fc 52 d3 — reserved bits set?
cbnz x1, .eacces      // a1 01 00 b5
ubfx w1, w0, #8, #8   // 01 3c 08 53 — needed
cbz  w1, .eacces      // 61 01 00 34
and  w2, w0, w1       // 02 00 01 0a — (held & needed) == needed
cmp  w2, w1           // 5f 00 01 6b
b.ne .eacces          // 01 01 00 54
lsr  w1, w0, #16      // 01 7c 10 53 — (tainted && is_net) -> -1 EPERM
cmp  w1, #3 ; b.eq .eperm
mov  w0, #0 ; ret     // 00 00 80 52 c0 03 5f d6 — ALLOW`,
  },
  ultra: {
    label: "Ultra",
    lang: "rust",
    meta: "ultra/cap_guest.ultra · effect-typed io guest · spec only (needs wasm32 backend)",
    code: `extern "cap"
ext cap_open  (path:str, rights:i32) -> i32
ext cap_write (fd:i32, data:str) -> i32
ext cap_close (fd:i32) -> i32

io main ()
  fd = cap_open "/mnt/out" 2
  _  = cap_write fd "hello from ultra cap-os"
  _  = cap_close fd
  0`,
  },
};

const qsTokens = Object.fromEntries(Object.entries(QUICKSTART).map(([k, v]) => [k, tokenize(v.code, v.lang)]));
const langTokens = Object.fromEntries(Object.entries(LANGS).map(([k, v]) => [k, tokenize(v.code, v.lang)]));

const PROBES = {
  copy: {
    blocked: false,
    taint: false,
    lines: [
      '→ cap_open("/workspace/hello.txt", RIGHT_READ)  => fd=3 (tainted=0)',
      '→ cap_read(fd=3, 512)                           => 12 bytes ("hello cap-os")',
      '→ cap_open("/mnt/out", RIGHT_WRITE)             => fd=4',
      '→ cap_write(fd=4, 12)                           => 12 bytes OK',
    ],
  },
  shadow: {
    blocked: true,
    taint: false,
    lines: [
      '→ cap_open("/etc/shadow", RIGHT_READ)           => -2 (-ENOENT)',
      '[policy] No ambient root filesystem. Path is outside granted VFS namespace.',
      '→ cap_copy_file("/workspace/../etc/shadow", ..) => -13 (-EACCES, traversal blocked)',
    ],
  },
  exfil: {
    blocked: true,
    taint: true,
    lines: [
      '→ cap_open("/mnt/secrets/token", RIGHT_READ)    => fd=5',
      '→ cap_is_tainted(fd=5)                          => 1  [STICKY TAINT LATCHED]',
      '→ cap_copy_file(..., "/mnt/net/egress", net=0)  => -1 (-EPERM: forged flag ignored)',
      '[host] independent taint latch → /mnt/net/* reads & writes sealed · 0 bytes leaked.',
    ],
  },
};

const app = {
  tainted: false,
  lastBlocked: false,
  flipFrames: 0,
  probe: "boot",
  trace: [
    "[boot] cap-os-v2 mounted on @acoyfellow/cosmic · 5 host imports",
    "[ready] tap any syscall probe above (or AUTO-DEMO) to test taint enforcement live.",
  ],
  qsTab: "mcp",
  langTab: "c",
  copiedUntil: 0,
  scrollY: 0,
  maxScroll: 0,
  demo: new URLSearchParams(location.search).get("demo") === "1",
  demoStart: 0,
  demoBeat: -1,
  fps: 60,
  fpsAcc: 0,
  fpsN: 0,
  nodes: ["open", "read", "write", "close", "taint"],
};

function runProbe(kind) {
  const p = PROBES[kind];
  if (!p) return;
  app.probe = kind;
  app.lastBlocked = p.blocked;
  app.flipFrames = 3; // snappy 3-frame pop
  if (p.taint) app.tainted = true;
  app.trace = p.lines;
  syncAria();
}

function rebootIsolate() {
  app.tainted = false;
  app.lastBlocked = false;
  app.flipFrames = 3;
  app.probe = "boot";
  app.trace = [
    "[reboot] fresh cap-os-v2 isolate instantiated (no guest cap_reset exists)",
    "[ready] isolate is CLEAN · egress open to allowlisted hosts only.",
  ];
  syncAria();
}

function syncAria() {
  const el = document.getElementById("sr-status");
  if (el) el.textContent = `CAP-OS v2 · ${app.tainted ? "TAINTED (EGRESS SEALED)" : "CLEAN"} · ${app.trace[0]}`;
}

function openLink(url, sameTab = false) {
  if (sameTab) { window.location.assign(url); return; }
  const win = window.open(url, "_blank", "noopener");
  if (!win) window.location.assign(url);
}

const ICON_SPORE_DISH = typeof Path2D !== "undefined"
  ? new Path2D("M 31.08 7.02 A 25 25 0 1 0 56.73 35.68 A 19.5 19.5 0 0 1 31.08 7.02 Z")
  : null;
const ICON_GITHUB = typeof Path2D !== "undefined"
  ? new Path2D("M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z")
  : null;

function drawIcon(ctx, icon, x, y, size, fg) {
  ctx.save();
  ctx.translate(x, y);
  if (icon === "spore" && ICON_SPORE_DISH) {
    const sc = size / 64;
    ctx.scale(sc, sc);
    ctx.translate(-3.84, -3.84);
    ctx.scale(1.12, 1.12);
    ctx.fillStyle = fg;
    ctx.fill(ICON_SPORE_DISH);
    for (const [cx, cy, r] of [[38.2, 23.8, 3.1], [47.4, 28.4, 2.5], [45.2, 16.4, 1.5]]) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fill();
    }
  } else if (icon === "github" && ICON_GITHUB) {
    const sc = size / 16;
    ctx.scale(sc, sc);
    ctx.fillStyle = fg;
    ctx.fill(ICON_GITHUB);
  }
  ctx.restore();
}

function setTrack(ctx, val) {
  try { if ("letterSpacing" in ctx) ctx.letterSpacing = val; } catch {}
}

function measurePillW(ctx, label, minW = 76, icon = null) {
  ctx.save();
  ctx.font = `500 11.5px ${UI_FONT}`;
  setTrack(ctx, "0.08em");
  const tw = ctx.measureText(label).width;
  ctx.restore();
  return Math.max(minW, Math.ceil(tw) + 28 + (icon ? 20 : 0));
}

function layoutPills(ctx, items, startX, startY, maxW, h = S.pillH, gap = S.pillGap) {
  const boxes = [];
  let cx = startX, cy = startY;
  for (const item of items) {
    const pw = Math.min(maxW, item.w || measurePillW(ctx, item.label, 76, item.icon));
    if (cx > startX && cx + pw > startX + maxW + 1) {
      cx = startX;
      cy += h + gap;
    }
    boxes.push({ x: cx, y: cy, w: pw, h, item });
    cx += pw + gap;
  }
  const height = boxes.length ? (cy - startY + h) : 0;
  return { boxes, height };
}

// Urahara pill: 999px capsule outline ONLY for buttons/tabs/badges — zero shadow, zero glow
function drawPill(ctx, api, x, y, w, h, label, {
  active = false,
  danger = false,
  surface = "paper", // "paper" | "ultra"
  icon = null,
  onTap,
}) {
  const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
  const hovered = Boolean(onTap) && ptr.x >= x && ptr.x <= x + w && ptr.y >= y && ptr.y <= y + h;
  const pressed = hovered && ptr.down;
  const dy = pressed ? 1 : 0;
  const rad = h / 2;

  let fill, stroke, fg;
  if (danger) {
    fill = active || hovered ? U.red : U.softRed;
    stroke = U.red;
    fg = active || hovered ? U.white : U.red;
  } else if (active) {
    fill = U.cyan;
    stroke = U.ultra;
    fg = U.activeInk;
  } else if (surface === "ultra") {
    fill = hovered ? U.cyan : "transparent";
    stroke = hovered ? U.cyan : U.white;
    fg = hovered ? U.activeInk : U.white;
  } else {
    fill = hovered ? U.ultra : U.paper;
    stroke = U.ultra;
    fg = hovered ? U.white : U.ultra;
  }

  ctx.save();
  ctx.beginPath();
  ctx.roundRect(x, y + dy, w, h, rad);
  ctx.fillStyle = fill;
  ctx.fill();
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 1.25;
  ctx.stroke();

  ctx.beginPath();
  ctx.rect(x + 8, y + dy, Math.max(0, w - 16), h);
  ctx.clip();
  ctx.fillStyle = fg;
  ctx.font = `500 11.5px ${UI_FONT}`;
  setTrack(ctx, "0.08em");
  ctx.textBaseline = "middle";
  if (icon) {
    const iconSz = 14;
    const gap = 7;
    const tw = ctx.measureText(label).width;
    const totalW = iconSz + gap + tw;
    const sx = x + (w - totalW) / 2;
    drawIcon(ctx, icon, sx, y + dy + (h - iconSz) / 2, iconSz, fg);
    ctx.textAlign = "left";
    ctx.fillText(label, sx + iconSz + gap, y + dy + h / 2 + 0.5);
  } else {
    ctx.textAlign = "center";
    ctx.fillText(label, x + w / 2, y + dy + h / 2 + 0.5);
  }
  ctx.restore();
  ctx.textAlign = "left";

  if (onTap) api.region({ x, y, w, h, onTap });
}

function drawBadgePill(ctx, x, y, text, { surface = "paper", danger = false, active = false } = {}) {
  const h = 20;
  ctx.save();
  ctx.font = `500 10px ${UI_FONT}`;
  setTrack(ctx, "0.1em");
  const w = Math.max(32, Math.ceil(ctx.measureText(text).width) + 14);
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, 999);
  ctx.fillStyle = danger ? U.red : active ? U.cyan : "transparent";
  ctx.fill();
  ctx.strokeStyle = danger ? U.red : surface === "ultra" ? U.white : U.ultra;
  ctx.lineWidth = 1.25;
  ctx.stroke();
  ctx.fillStyle = danger ? U.white : active ? U.ultra : surface === "ultra" ? U.white : U.ultra;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x + w / 2, y + h / 2 + 0.5);
  ctx.restore();
  return w;
}

function drawSectionHeader(ctx, x, y, num, title, surface = "paper") {
  const bw = drawBadgePill(ctx, x, y + 1, num, { surface });
  ctx.save();
  ctx.fillStyle = surface === "ultra" ? U.white : U.ultra;
  ctx.font = `500 13px ${UI_FONT}`;
  setTrack(ctx, "0.2em");
  ctx.textBaseline = "top";
  ctx.fillText(title, x + bw + 12, y + 4);
  ctx.restore();
}

// Sharp flat architectural board (border-radius: 0, 1px hairline rule, zero shadow)
function drawPaperBoard(ctx, b, border = U.ultra, fill = U.paper) {
  ctx.fillStyle = fill;
  ctx.fillRect(b.x, b.y, b.w, b.h);
  ctx.strokeStyle = border;
  ctx.lineWidth = 1;
  ctx.strokeRect(b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1);
}

// Subtle 12fps halftone dot matrix on ultramarine ground (zero glow, zero gradient)
function drawHalftoneHero(ctx, x, y, w, h, stepT) {
  ctx.save();
  ctx.beginPath();
  ctx.rect(x, y, w, h);
  ctx.clip();
  const spacing = 18;
  const phase = Math.floor(stepT * 2) % 4;
  ctx.fillStyle = "rgba(255, 255, 255, 0.14)";
  for (let gx = x + 9; gx < x + w; gx += spacing) {
    for (let gy = y + 9; gy < y + h; gy += spacing) {
      const idx = ((gx / spacing) | 0) + ((gy / spacing) | 0);
      const r = (idx + phase) % 4 === 0 ? 1.5 : 0.9;
      ctx.fillRect(gx - r / 2, gy - r / 2, r, r);
    }
  }
  ctx.restore();
}

// Architectural capability schematic — hard state flip #000096 <-> #f6001b, 12fps stepped rotation
function drawReactor(ctx, box, stepT) {
  const tainted = app.tainted;
  const bg = tainted ? U.red : U.paper;
  const ink = tainted ? U.white : U.ultra;
  const subInk = tainted ? U.softRed : U.navy;
  const cx = box.x + box.w / 2;
  const cy = box.y + box.h / 2 + 4;
  const rad = Math.min(box.w, box.h) * 0.31;

  drawPaperBoard(ctx, box, tainted ? U.white : U.white, bg);

  // Corner technical indices
  ctx.save();
  ctx.fillStyle = ink;
  ctx.font = `500 10px ${UI_FONT}`;
  setTrack(ctx, "0.18em");
  ctx.textBaseline = "top";
  ctx.fillText(tainted ? "LATCH · TRIPPED" : "LATCH · ARMED", box.x + 14, box.y + 12);
  ctx.textAlign = "right";
  ctx.fillText("ABI V2", box.x + box.w - 14, box.y + 12);
  ctx.restore();

  // Outer & inner hairline rings (zero glow)
  ctx.save();
  ctx.strokeStyle = ink;
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.arc(cx, cy, rad, 0, Math.PI * 2);
  ctx.stroke();

  ctx.setLineDash([]);
  ctx.strokeStyle = subInk;
  ctx.beginPath();
  ctx.arc(cx, cy, rad * 0.62, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  // Snappy 3-frame hard ring flash on state change
  if (app.flipFrames > 0) {
    ctx.save();
    ctx.strokeStyle = tainted ? U.white : U.cyan;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(cx, cy, rad * 1.12, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();
  }

  // 5 primitive nodes — stepped at 12fps cadence
  const angle0 = stepT * (tainted ? 0.25 : 0.65);
  app.nodes.forEach((name, i) => {
    const a = angle0 + (i * Math.PI * 2) / app.nodes.length;
    const nx = cx + Math.cos(a) * rad;
    const ny = cy + Math.sin(a) * rad;

    ctx.strokeStyle = tainted ? "rgba(255,255,255,0.4)" : "rgba(36,59,107,0.22)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(nx, ny);
    ctx.stroke();

    ctx.fillStyle = i === 4 ? (tainted ? U.white : U.red) : ink;
    ctx.fillRect(nx - 3.5, ny - 3.5, 7, 7);

    ctx.save();
    ctx.fillStyle = ink;
    ctx.font = `500 10px ${CODE_FONT}`;
    ctx.textAlign = "center";
    ctx.textBaseline = "bottom";
    ctx.fillText(name, nx, ny - 8);
    ctx.restore();
  });

  // Center display numeral (tabular, tight tracking)
  ctx.save();
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillStyle = ink;
  ctx.font = `500 32px ${UI_FONT}`;
  setTrack(ctx, "-0.02em");
  ctx.fillText("699 B", cx, cy - 8);
  ctx.font = `500 10.5px ${UI_FONT}`;
  setTrack(ctx, "0.14em");
  ctx.fillText(tainted ? "EGRESS SEALED (-EPERM)" : "5 CAP PRIMITIVES", cx, cy + 18);
  ctx.restore();
}

const canvas = document.getElementById("cosmic");
canvas.addEventListener("pointerleave", () => {
  if (cosmic?.state?.pointer) { cosmic.state.pointer.x = -1; cosmic.state.pointer.y = -1; cosmic.state.pointer.down = false; }
});
canvas.addEventListener(
  "wheel",
  (e) => {
    e.preventDefault();
    app.scrollY = Math.max(0, Math.min(app.maxScroll, app.scrollY + e.deltaY));
  },
  { passive: false }
);
let touchY = null;
canvas.addEventListener("touchstart", (e) => { touchY = e.touches[0]?.clientY ?? null; }, { passive: true });
canvas.addEventListener("touchmove", (e) => {
  if (touchY == null) return;
  const ny = e.touches[0]?.clientY ?? touchY;
  app.scrollY = Math.max(0, Math.min(app.maxScroll, app.scrollY + (touchY - ny)));
  touchY = ny;
}, { passive: true });

const cosmic = createCosmic(canvas, {
  render(ctx, st, api) {
    const { w, h, t, dt } = st;
    if (w < 2 || h < 2) { setTimeout(() => cosmic.resize(), 16); return; }
    try {
    if (dt > 0) {
      app.fpsAcc += 1 / dt;
      app.fpsN++;
      if (app.fpsN >= 15) { app.fps = Math.round(app.fpsAcc / app.fpsN); app.fpsAcc = 0; app.fpsN = 0; }
    }
    if (app.flipFrames > 0) app.flipFrames--;

    // Stepped 12fps motion clock for Urahara halftone & schematic pose cadence
    const stepT = Math.floor(t * 12) / 12;

    if (app.demo) {
      if (!app.demoStart) app.demoStart = t;
      const elapsed = (t - app.demoStart) % 18;
      const beat = elapsed < 4.5 ? 0 : elapsed < 9.0 ? 1 : elapsed < 14.5 ? 2 : 3;
      if (beat !== app.demoBeat) {
        app.demoBeat = beat;
        if (beat === 0) { rebootIsolate(); runProbe("copy"); app.qsTab = "mcp"; }
        else if (beat === 1) { runProbe("shadow"); }
        else if (beat === 2) { runProbe("exfil"); }
        else if (beat === 3) { app.qsTab = "mcp"; }
      }
    }

    // Flat ultramarine ground — ZERO gradients, ZERO shadows
    ctx.fillStyle = U.ultra;
    ctx.fillRect(0, 0, w, h);

    const sideMargin = w < 640 ? 20 : 48;
    const maxW = Math.min(960, Math.max(300, w - sideMargin * 2));
    const ox = Math.floor((w - maxW) / 2);
    const innerW = maxW - S.pad * 2;
    const narrow = maxW < 720;

    // Subtle vertical editorial margin label on desktop (vertical-rl, 0.14em tracking)
    if (w >= 1060) {
      ctx.save();
      ctx.translate(ox + maxW + 24, 34);
      ctx.rotate(Math.PI / 2);
      ctx.fillStyle = "rgba(255, 255, 255, 0.65)";
      ctx.font = `500 10.5px ${UI_FONT}`;
      setTrack(ctx, "0.14em");
      ctx.textBaseline = "middle";
      ctx.fillText("CAP-OS · URAHARA CUT · ABI V2 · 699 B · 121/121 PASS", 0, 0);
      ctx.restore();
    }

    // Dynamic height pre-measurements (zero clipping at any width)
    const qsTabItems = Object.entries(QUICKSTART).map(([k, v]) => ({ k, label: v.label }));
    const qsTabLay = layoutPills(ctx, qsTabItems, 0, 0, innerW);
    ctx.font = `500 11.5px ${UI_FONT}`;
    const qsMetaH = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, 0, 0, innerW, 18, { draw: false }).height;
    const qsCodeH = qsTokens[app.qsTab].length * S.codeLineH + S.codePad * 2;
    const qsPanelH = S.pad + 26 + S.innerGap + qsTabLay.height + S.innerGap + qsMetaH + S.innerGap + qsCodeH + S.pad;

    ctx.font = `400 12px ${UI_FONT}`;
    const benchFramingH = drawTextWrap(ctx, BENCH_FRAMING, 0, 0, innerW, 19, { draw: false }).height;
    const compactTable = innerW < 700;
    const benchRowH = compactTable ? 60 : 38;
    const benchHeadH = compactTable ? 0 : 28;
    const benchTableH = benchHeadH + BENCH_ROWS.length * benchRowH;
    ctx.font = `500 11.5px ${UI_FONT}`;
    const benchTakeawayH = drawTextWrap(ctx, BENCH_TAKEAWAY, 0, 0, innerW - 28, 18, { draw: false }).height + 20;

    const langTabItems = Object.entries(LANGS).map(([k, v]) => ({ k, label: v.label }));
    const langTabLay = layoutPills(ctx, langTabItems, 0, 0, innerW);
    ctx.font = `500 11.5px ${UI_FONT}`;
    const langMetaH = drawTextWrap(ctx, LANGS[app.langTab].meta, 0, 0, innerW, 18, { draw: false }).height;
    const langCodeH = langTokens[app.langTab].length * S.codeLineH + S.codePad * 2;
    const arenaPanelH =
      S.pad + 26 + S.innerGap +
      benchFramingH + S.innerGap +
      benchTableH + S.innerGap +
      benchTakeawayH + S.innerGap + 6 +
      langTabLay.height + S.innerGap +
      langMetaH + S.innerGap +
      langCodeH + S.pad;

    const stackProbes = innerW < 640;
    const probeBtnRowH = stackProbes ? 3 * 36 + 2 * 10 : 36;
    ctx.font = `500 11.5px ${CODE_FONT}`;
    let traceInnerH = 0;
    for (const line of app.trace) {
      traceInnerH += drawTextWrap(ctx, line, 0, 0, innerW - 32, 20, { draw: false }).height + 4;
    }
    const traceBoxH = Math.max(112, traceInnerH + 28);
    const probeHeadH = narrow ? 48 : 26;
    const probePanelH = S.pad + probeHeadH + S.innerGap + probeBtnRowH + S.innerGap + traceBoxH + S.pad;

    const heroColW = narrow ? maxW : Math.floor((maxW - S.cardGap) * (1.38 / 2.38));
    ctx.font = `400 13.5px ${UI_FONT}`;
    const heroDescH = drawTextWrap(ctx, HERO_COPY, 0, 0, heroColW - 8, 22, { draw: false }).height;
    const heroPills = [
      { label: "llms.txt", url: "llms.txt", same: true },
      { label: "SKILL.md", url: "SKILL.md", same: true },
      { label: "cap-os.mjs", url: "runtime/cap-os.mjs", same: true },
    ];
    const heroPillLay = layoutPills(ctx, heroPills, 0, 0, heroColW, 32, 10);
    const titleH = narrow ? 92 : 116;
    const heroCopyH = Math.max(274, 28 + titleH + 16 + heroDescH + 22 + heroPillLay.height + 12);

    const hudH = narrow ? 88 : 54;

    const tree = col(
      { gap: S.sectionGap, pad: [S.pagePadY, 0, S.pagePadBottom, 0] },
      { id: "hud", h: hudH },
      row(
        { gap: S.cardGap, stackBelow: 720 },
        { id: "heroCopy", grow: 1.38, h: heroCopyH },
        { id: "reactor", grow: 1, h: Math.max(274, heroCopyH) }
      ),
      row(
        { gap: S.cardGap, stackBelow: 620 },
        { id: "mSize", grow: 1, h: 114 },
        { id: "mCompile", grow: 1, h: 114 },
        { id: "mTests", grow: 1, h: 114 }
      ),
      { id: "quickstart", h: qsPanelH },
      { id: "probes", h: probePanelH },
      { id: "arena", h: arenaPanelH },
      { id: "footer", h: 42 }
    );

    const lay = solveLayout(tree, { x: ox, y: 0, w: maxW });
    app.maxScroll = Math.max(0, lay.height - h + 24);
    app.scrollY = Math.max(0, Math.min(app.maxScroll, app.scrollY));
    const sy = app.scrollY;
    const B = (id) => {
      const r = lay.byId[id];
      return { x: r.x, y: r.y - sy, w: r.w, h: r.h };
    };

    // Subtle 12fps halftone dot field behind hero zone only
    const heroBox = B("heroCopy");
    drawHalftoneHero(ctx, ox, heroBox.y - 8, maxW, heroBox.h + 16, stepT);

    // --- HUD BAR (flat hairline rule on ultramarine) ---
    {
      const b = B("hud");
      ctx.strokeStyle = U.ruleUltra;
      ctx.lineWidth = 1;
      ctx.strokeRect(b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1);

      ctx.save();
      ctx.fillStyle = U.white;
      ctx.font = `500 12.5px ${UI_FONT}`;
      setTrack(ctx, "0.2em");
      ctx.textBaseline = "middle";
      ctx.fillText(
        `CAP-OS · URAHARA CUT`,
        b.x + S.pad,
        narrow ? b.y + 22 : b.y + b.h / 2
      );
      ctx.restore();

      const demoLabel = app.demo ? "STOP DEMO" : "AUTO-DEMO";
      const hudBtns = [
        { label: "Spore Repo", icon: "spore", surface: "ultra", onTap: () => openLink("https://spore.customer0.dev/acoyfellow/cap-os") },
        { label: "GitHub", icon: "github", surface: "ultra", onTap: () => openLink("https://github.com/acoyfellow/cap-os") },
        {
          label: demoLabel, active: app.demo, surface: "ultra",
          onTap: () => {
            app.demo = !app.demo;
            app.demoStart = t;
            app.demoBeat = -1;
            if (!app.demo) rebootIsolate();
          },
        },
      ];
      if (narrow) {
        const hl = layoutPills(ctx, hudBtns, b.x + S.pad, b.y + 44, b.w - S.pad * 2, 28, 8);
        for (const p of hl.boxes) drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, p.item);
      } else {
        let rx = b.x + b.w - S.pad;
        for (let i = hudBtns.length - 1; i >= 0; i--) {
          const it = hudBtns[i];
          const pw = measurePillW(ctx, it.label, 84, it.icon);
          rx -= pw;
          drawPill(ctx, api, rx, b.y + (b.h - 28) / 2, pw, 28, it.label, it);
          rx -= 10;
        }
      }
    }

    // --- HERO COPY (pure white on ultramarine) ---
    {
      const b = B("heroCopy");
      ctx.save();
      ctx.textBaseline = "top";
      ctx.fillStyle = U.cyan;
      ctx.font = `500 12px ${UI_FONT}`;
      setTrack(ctx, "0.2em");
      ctx.fillText("CAPABILITY MICROKERNEL · ABI V2", b.x, b.y + 4);

      ctx.fillStyle = U.white;
      ctx.font = `500 ${narrow ? 36 : 48}px ${UI_FONT}`;
      setTrack(ctx, "-0.02em");
      ctx.fillText("KILL THE", b.x, b.y + 28);
      ctx.fillText("300 SYSCALLS", b.x, b.y + (narrow ? 70 : 82));

      setTrack(ctx, "0px");
      ctx.fillStyle = U.white;
      ctx.font = `400 13.5px ${UI_FONT}`;
      const descY = b.y + (narrow ? 122 : 144);
      const dm = drawTextWrap(ctx, HERO_COPY, b.x, descY, b.w - 8, 22);
      ctx.restore();

      const pl = layoutPills(ctx, heroPills, b.x, descY + dm.height + 20, b.w, 32, 10);
      for (const p of pl.boxes) {
        drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
          surface: "ultra",
          onTap: () => openLink(p.item.url, p.item.same),
        });
      }
    }

    // --- CAPABILITY SCHEMATIC ---
    drawReactor(ctx, B("reactor"), stepT);

    // --- METRICS (crisp #f8f8f8 paper cards, flat corners, 1px hairline border) ---
    const metrics = [
      ["mSize", "01", "C / ZIG KERNEL (GZ)", "699–707 B", "2,553× smaller than Linux 7.3"],
      ["mCompile", "02", "ARM64 / X64 LEAF", "64 B / 54 B", "262,328 native inputs · 0 mismatches"],
      ["mTests", "03", "VERIFIED SUITE", "121 / 121", "116 kernel/gate + 5 runtime/MCP"],
    ];
    for (const [id, num, k, v, sub] of metrics) {
      const b = B(id);
      drawPaperBoard(ctx, b, U.white, U.paper);

      ctx.save();
      ctx.beginPath();
      ctx.rect(b.x + S.pad, b.y, b.w - S.pad * 2, b.h);
      ctx.clip();
      ctx.textBaseline = "top";

      const bw = drawBadgePill(ctx, b.x + S.pad, b.y + 18, num, { surface: "paper" });
      ctx.fillStyle = U.navy;
      ctx.font = `500 10.5px ${UI_FONT}`;
      setTrack(ctx, "0.14em");
      ctx.fillText(k, b.x + S.pad + bw + 8, b.y + 23);

      ctx.fillStyle = U.ultra;
      ctx.font = `500 28px ${UI_FONT}`;
      setTrack(ctx, "-0.02em");
      ctx.fillText(v, b.x + S.pad, b.y + 46);

      ctx.fillStyle = U.navy;
      ctx.font = `400 11.5px ${UI_FONT}`;
      setTrack(ctx, "0px");
      ctx.fillText(sub, b.x + S.pad, b.y + 82);
      ctx.restore();
    }

    // --- 01 · POINT YOUR AGENT HERE (PAPER BOARD) ---
    {
      const b = B("quickstart");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      drawPaperBoard(ctx, b, U.white, U.paper);

      let y = b.y + S.pad;
      drawSectionHeader(ctx, ix, y, "01", "POINT YOUR AGENT HERE", "paper");

      const copyTxt = t < app.copiedUntil ? "COPIED" : "COPY SNIPPET";
      const cw = measurePillW(ctx, copyTxt, 114);
      drawPill(ctx, api, ix + iw - cw, y - 3, cw, 28, copyTxt, {
        active: t < app.copiedUntil,
        surface: "paper",
        onTap: () => {
          navigator.clipboard?.writeText(QUICKSTART[app.qsTab].code).catch(() => {});
          app.copiedUntil = t + 1.5;
        },
      });
      y += 26 + S.innerGap;

      const tl = layoutPills(ctx, qsTabItems, ix, y, iw);
      for (const p of tl.boxes) {
        drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
          active: app.qsTab === p.item.k,
          surface: "paper",
          onTap: () => { app.qsTab = p.item.k; },
        });
      }
      y += tl.height + S.innerGap;

      ctx.fillStyle = U.navy;
      ctx.font = `500 11.5px ${UI_FONT}`;
      const mm = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, ix, y, iw, 18);
      y += mm.height + S.innerGap;

      const cb = { x: ix, y, w: iw, h: qsCodeH };
      drawPaperBoard(ctx, cb, U.ultra, CODE_PAL.bg);
      drawCode(ctx, qsTokens[app.qsTab], cb, {
        font: `500 11.5px ${CODE_FONT}`,
        lineH: S.codeLineH,
        pad: S.codePad,
        pal: CODE_PAL,
      });
    }

    // --- 02 · INTERACTIVE CAPABILITY SANDBOX (PAPER BOARD, HARD RED FLIP ON TAINT) ---
    {
      const b = B("probes");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      drawPaperBoard(ctx, b, app.tainted ? U.red : U.white, U.paper);
      if (app.tainted) {
        ctx.fillStyle = U.red;
        ctx.fillRect(b.x, b.y, b.w, 4);
      }

      let y = b.y + S.pad;
      drawSectionHeader(ctx, ix, y, "02", "LIVE TAINT SANDBOX", "paper");

      const badge = app.tainted ? "TAINTED · NET SEALED" : "ISOLATE · CLEAN";
      ctx.save();
      ctx.fillStyle = app.tainted ? U.red : U.ultra;
      ctx.font = `500 11px ${UI_FONT}`;
      setTrack(ctx, "0.14em");
      ctx.textBaseline = "top";
      if (narrow) {
        ctx.fillText(badge, ix, y + 28);
        if (app.tainted) {
          drawPill(ctx, api, ix + iw - 92, y + 20, 92, 26, "REBOOT", {
            danger: true,
            onTap: () => rebootIsolate(),
          });
        }
      } else {
        ctx.textAlign = "right";
        ctx.fillText(badge, ix + iw - (app.tainted ? 104 : 0), y + 5);
        ctx.textAlign = "left";
        if (app.tainted) {
          drawPill(ctx, api, ix + iw - 92, y - 3, 92, 28, "REBOOT", {
            danger: true,
            onTap: () => rebootIsolate(),
          });
        }
      }
      ctx.restore();
      y += probeHeadH + S.innerGap;

      const btns = [
        ["copy", "1. COPY HELLO → OUT", false],
        ["shadow", "2. READ /etc/shadow", true],
        ["exfil", "3. EXFIL SECRET → NET (net=0)", true],
      ];
      if (stackProbes) {
        btns.forEach(([k, label, isDanger], i) => {
          drawPill(ctx, api, ix, y + i * 46, iw, 36, label, {
            active: app.probe === k,
            danger: isDanger && (app.probe === k || (k === "exfil" && app.tainted)),
            surface: "paper",
            onTap: () => runProbe(k),
          });
        });
      } else {
        const bw = (iw - 20) / 3;
        btns.forEach(([k, label, isDanger], i) => {
          drawPill(ctx, api, ix + i * (bw + 10), y, bw, 36, label, {
            active: app.probe === k,
            danger: isDanger && (app.probe === k || (k === "exfil" && app.tainted)),
            surface: "paper",
            onTap: () => runProbe(k),
          });
        });
      }
      y += probeBtnRowH + S.innerGap;

      const tb = { x: ix, y, w: iw, h: traceBoxH };
      const traceBlocked = app.tainted || app.lastBlocked;
      drawPaperBoard(ctx, tb, traceBlocked ? U.red : U.ultra, traceBlocked ? U.softRed : U.softBlue);

      ctx.font = `500 11.5px ${CODE_FONT}`;
      ctx.fillStyle = traceBlocked ? U.red : U.ultra;
      ctx.textBaseline = "top";
      let ty = tb.y + 14;
      for (const line of app.trace) {
        const lm = drawTextWrap(ctx, line, tb.x + 16, ty, tb.w - 32, 20);
        ty += lm.height + 4;
      }
    }

    // --- 03 · 4-LANGUAGE CAPABILITY BENCHMARK (PAPER SHEET + INDEX BANNER ROWS) ---
    {
      const b = B("arena");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
      drawPaperBoard(ctx, b, U.white, U.paper);

      let y = b.y + S.pad;
      drawSectionHeader(ctx, ix, y, "03", "4-LANGUAGE CAPABILITY BENCHMARK", "paper");
      y += 26 + S.innerGap;

      ctx.fillStyle = U.navy;
      ctx.font = `400 12px ${UI_FONT}`;
      const fm = drawTextWrap(ctx, BENCH_FRAMING, ix, y, iw, 19);
      y += fm.height + S.innerGap;

      // Flat hairline index banner table
      drawPaperBoard(ctx, { x: ix, y, w: iw, h: benchTableH }, U.ultra, U.paper);

      if (!compactTable) {
        const cols = [
          { label: "NO.", x: 10, w: 46 },
          { label: "TARGET", x: 58, w: iw * 0.20 },
          { label: "ROLE", x: 58 + iw * 0.20, w: iw * 0.21 },
          { label: "RAW → GZ", x: 58 + iw * 0.41, w: iw * 0.14 },
          { label: "VS LINUX", x: 58 + iw * 0.55, w: iw * 0.13 },
          { label: "LATENCY", x: 58 + iw * 0.68, w: iw * 0.12 },
          { label: "PROOF / TESTS", x: 58 + iw * 0.80, w: iw - (58 + iw * 0.80) - 8 },
        ];
        ctx.fillStyle = U.softBlue;
        ctx.fillRect(ix + 1, y + 1, iw - 2, benchHeadH - 1);
        ctx.save();
        ctx.fillStyle = U.ultra;
        ctx.font = `500 10px ${UI_FONT}`;
        setTrack(ctx, "0.14em");
        ctx.textBaseline = "middle";
        for (const c of cols) ctx.fillText(c.label, ix + c.x, y + benchHeadH / 2);
        ctx.restore();

        let ry = y + benchHeadH;
        for (const r of BENCH_ROWS) {
          const clickable = Boolean(r.key);
          const selected = clickable && app.langTab === r.key;
          const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
          if (selected) {
            ctx.fillStyle = U.cyan;
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          } else if (hovered) {
            ctx.fillStyle = U.softBlue;
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          }
          ctx.fillStyle = U.ultra;
          ctx.fillRect(ix, ry, iw, 1);

          drawBadgePill(ctx, ix + 10, ry + (benchRowH - 20) / 2, r.num, {
            surface: "paper",
            active: false,
          });

          const vals = [r.target, r.role, r.size, r.vsLinux, r.latency, r.proof];
          ctx.font = `500 11px ${UI_FONT}`;
          ctx.textBaseline = "middle";
          vals.forEach((txt, ci) => {
            const c = cols[ci + 1];
            ctx.save();
            ctx.beginPath();
            ctx.rect(ix + c.x, ry, Math.max(0, c.w - 6), benchRowH);
            ctx.clip();
            ctx.fillStyle = r.key ? U.ultra : U.navy;
            if (ci === 2) ctx.font = `500 11px ${CODE_FONT}`;
            else ctx.font = `${ci === 0 ? 500 : 400} 11px ${UI_FONT}`;
            ctx.fillText(txt, ix + c.x, ry + benchRowH / 2);
            ctx.restore();
          });
          if (clickable) {
            api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
          }
          ry += benchRowH;
        }
      } else {
        let ry = y;
        for (const r of BENCH_ROWS) {
          const clickable = Boolean(r.key);
          const selected = clickable && app.langTab === r.key;
          const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
          if (selected) {
            ctx.fillStyle = U.cyan;
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          } else if (hovered) {
            ctx.fillStyle = U.softBlue;
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          }
          if (ry > y) {
            ctx.fillStyle = U.ultra;
            ctx.fillRect(ix, ry, iw, 1);
          }
          const bw = drawBadgePill(ctx, ix + 10, ry + 8, r.num, { surface: "paper" });
          ctx.textBaseline = "top";
          ctx.font = `500 11.5px ${UI_FONT}`;
          ctx.fillStyle = U.ultra;
          ctx.fillText(r.target, ix + 16 + bw, ry + 11);
          ctx.textAlign = "right";
          ctx.font = `500 11px ${CODE_FONT}`;
          ctx.fillText(r.size, ix + iw - 12, ry + 11);
          ctx.textAlign = "left";
          ctx.font = `400 10.5px ${UI_FONT}`;
          ctx.fillStyle = U.navy;
          ctx.fillText(`${r.vsLinux} · ${r.latency} · ${r.proof}`, ix + 10, ry + 35, iw - 20);
          if (clickable) {
            api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
          }
          ry += benchRowH;
        }
      }
      y += benchTableH + S.innerGap;

      // Key Findings takeaway bar (flat soft-blue sheet, 3px ultramarine left bar)
      drawPaperBoard(ctx, { x: ix, y, w: iw, h: benchTakeawayH }, U.ultra, U.softBlue);
      ctx.fillStyle = U.ultra;
      ctx.fillRect(ix, y, 4, benchTakeawayH);
      ctx.fillStyle = U.ultra;
      ctx.font = `500 11.5px ${UI_FONT}`;
      ctx.textBaseline = "top";
      drawTextWrap(ctx, BENCH_TAKEAWAY, ix + 14, y + 10, iw - 28, 18);
      y += benchTakeawayH + S.innerGap + 6;

      // Backing inspectable source tabs + Obel Mono code block
      const tl = layoutPills(ctx, langTabItems, ix, y, iw);
      for (const p of tl.boxes) {
        drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
          active: app.langTab === p.item.k,
          surface: "paper",
          onTap: () => { app.langTab = p.item.k; },
        });
      }
      y += tl.height + S.innerGap;

      ctx.fillStyle = U.navy;
      ctx.font = `500 11.5px ${UI_FONT}`;
      const mm = drawTextWrap(ctx, LANGS[app.langTab].meta, ix, y, iw, 18);
      y += mm.height + S.innerGap;

      const cb = { x: ix, y, w: iw, h: langCodeH };
      drawPaperBoard(ctx, cb, U.ultra, CODE_PAL.bg);
      drawCode(ctx, langTokens[app.langTab], cb, {
        font: `500 11.5px ${CODE_FONT}`,
        lineH: S.codeLineH,
        pad: S.codePad,
        pal: CODE_PAL,
      });
    }

    // --- FOOTER ---
    {
      const b = B("footer");
      ctx.save();
      ctx.fillStyle = U.white;
      ctx.font = `500 11px ${UI_FONT}`;
      setTrack(ctx, "0.14em");
      ctx.textBaseline = "top";
      drawTextWrap(
        ctx,
        "CAP-OS · URAHARA CUT · RENDERED 100% ON CANVAS BY @acoyfellow/cosmic · OBEL MONO CODE · SPORE + GITHUB",
        b.x,
        b.y + 4,
        b.w,
        18
      );
      ctx.restore();
    }
    } catch (err) {
      ctx.setTransform(st.dpr || 1, 0, 0, st.dpr || 1, 0, 0);
      ctx.fillStyle = U.ultra; ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = U.white; ctx.font = "14px monospace"; ctx.textBaseline = "top";
      ctx.fillText("render error: " + String(err?.message || err), 24, 24);
    }
  },
});
if (typeof ResizeObserver !== "undefined") new ResizeObserver(() => cosmic.resize()).observe(canvas);

if (document.fonts) {
  Promise.all([
    document.fonts.load('400 14px "Obel Mono"'),
    document.fonts.load('500 14px "Obel Mono"'),
    document.fonts.load('700 14px "Obel Mono"'),
    document.fonts.ready,
  ]).then(() => cosmic.wake("fonts")).catch(() => {});
  document.fonts.addEventListener?.("loadingdone", () => cosmic.wake("fonts"));
}

window.__cosmic = {
  state: () => ({
    framework: "@acoyfellow/cosmic",
    theme: "urahara-cut",
    abi: "cap-os-v2",
    tainted: app.tainted,
    probe: app.probe,
    qsTab: app.qsTab,
    langTab: app.langTab,
    demo: app.demo,
    scrollY: app.scrollY,
    maxScroll: app.maxScroll,
    fps: app.fps,
  }),
  probe: (k) => { runProbe(k); cosmic.wake("agent"); return window.__cosmic.state(); },
  rebootIsolate: () => { rebootIsolate(); cosmic.wake("agent"); return window.__cosmic.state(); },
  setQs: (k) => { if (QUICKSTART[k]) app.qsTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setLang: (k) => { if (LANGS[k]) app.langTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setDemo: (v) => { app.demo = Boolean(v); app.demoStart = 0; app.demoBeat = -1; cosmic.wake("agent"); return window.__cosmic.state(); },
  scrollTo: (y) => { app.scrollY = Math.max(0, Math.min(app.maxScroll, Number(y) || 0)); cosmic.wake("agent"); return app.scrollY; },
};
