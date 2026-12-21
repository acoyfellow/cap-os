// cap-os: 699 B capability microkernel
import { row, col, solveLayout, drawTextWrap, createCosmic, tokenize, drawCode } from "./cosmic.js";

const FONT = '"Obel Mono", ui-monospace, SFMono-Regular, Menlo, monospace';

const C = {
  ground: "#243B6B",
  navy: "#445D8F",
  white: "#ffffff",
  paper: "#F7F8FA",
  softBlue: "#E3EAF4",
  activeBg: "#C5E8F7",
  activeInk: "#16284D",
  red: "#E02438",
  softRed: "#FCE7E9",
  ruleLight: "rgba(255, 255, 255, 0.28)",
  rulePaper: "rgba(36, 59, 107, 0.22)",
};

const CODE_PAL = {
  bg: "#E3EAF4",
  gutter: "#D5DFEE",
  line: "rgba(36, 59, 107, 0.18)",
  ln: "#60759E",
  keyword: "#7C2D8C",
  string: "#0E6B47",
  number: "#C92A2A",
  comment: "#607294",
  fn: "#1B4FD8",
  type: "#0B6B8A",
  punct: "#4F648C",
  plain: "#142342",
};

const S = {
  pagePadTop: 32,
  pagePadBottom: 88,
  sectionGap: 36,
  pad: 28,
  innerGap: 18,
  tabH: 30,
  tabGap: 8,
  codeLineH: 21,
  codePad: 14,
};

const HERO_COPY =
  "cap-os is a 699-byte capability microkernel for AI agents. Once a process reads /mnt/secrets, a host latch trips and every /mnt/net read or write returns -EPERM for the life of the isolate. There is no cap_reset().";

const QUICKSTART = {
  mcp: {
    label: "MCP server",
    lang: "json",
    meta: "Add to Claude, Cursor, or Pi MCP config. Seals cap_fetch (-EPERM) as soon as .env is read.",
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
    label: "JS / Worker",
    lang: "js",
    meta: "Zero dependencies. Runs in Node.js, Bun, and Cloudflare Workers.",
    code: `import { createCapSandbox } from "./runtime/cap-os.mjs";

const box = await createCapSandbox({
  vfs: { "/notes.txt": "hello", "/.env": "TOKEN=sk-secret" }, // or root: "."
  allowNet: ["api.github.com"],
});
await box.fetch("https://api.github.com/zen"); // ok (clean)
box.read("/.env");                              // trips sticky taint
await box.fetch("https://api.github.com/zen"); // { ok: false, errno: -1 (-EPERM) }`,
  },
  prompt: {
    label: "Agent prompt",
    lang: "js",
    meta: "Paste into a coding agent to wire cap-os from llms.txt.",
    code: `// Paste into Claude Code, Cursor, Pi, or OpenCode:
"Read https://spore.customer0.dev/apps/acoyfellow/cap-os/llms.txt and add
cap-os as a taint-enforced MCP sandbox (or createCapSandbox wrapper) for
any tools in this repo that touch .env or secrets."`,
  },
};

const BENCH_FRAMING =
  "We implemented the same fail-closed capability policy across four targets to measure binary size, compile latency, and formal verification against Linux 7.3 (1,784,360 B gz).";

const BENCH_ROWS = [
  {
    key: "c",
    target: "C (zig cc -Oz)",
    role: "Freestanding Wasm kernel",
    size: "1,189 -> 699 B",
    vsLinux: "2,553x smaller",
    latency: "0.030 ms warm",
    proof: "52/52 + 278k Rattle",
  },
  {
    key: "zig",
    target: "Zig 0.16 (wasm32)",
    role: "Safe systems Wasm kernel",
    size: "1,133 -> 707 B",
    vsLinux: "2,524x smaller",
    latency: "0.035 ms warm",
    proof: "52/52 + 278k Rattle",
  },
  {
    key: "zero",
    target: "Zerolang v0.14.0",
    role: "Verified raw ARM64/x64 leaf",
    size: "64 B / 54 B raw",
    vsLinux: "No Wasm runtime",
    latency: "4 instructions",
    proof: "262k native + 250 fuzz",
  },
  {
    key: "ultra",
    target: "Ultra (io guest)",
    role: "Effect-typed ABI guest",
    size: "Spec only",
    vsLinux: "Needs wasm32",
    latency: "Not built",
    proof: "ABI spec only",
  },
  {
    key: null,
    target: "Linux 7.3 (ref)",
    role: "core-tiny.wasm baseline",
    size: "1,784,360 B gz",
    vsLinux: "1x baseline",
    latency: "5.86 ms (rep.)",
    proof: "Full ELF / musl",
  },
];

const BENCH_FINDING =
  "Zig and C sit 8 bytes apart after gzip (707 B vs 699 B, both about 2,500x smaller than Linux, with 0 mismatches across 278,326 Rattle diff checks). Removing Wasm with a verified AArch64 leaf drops another 11x to 64 B.";

const LANGS = {
  c: {
    label: "C (699 B)",
    lang: "js",
    meta: "build/kernel-c.wasm | 1,189 B raw, 699 B gzip-9 | ~1.0 ms cold | 52/52 pass",
    code: `static int32_t check_path(const uint8_t *ptr, uint32_t len) {
  if (len == 0) return -22;      /* -EINVAL */
  if (len > 256) return -36;     /* -ENAMETOOLONG */
  if (p > mem || len > mem - p) return -14;     /* no wraparound */
  if (p < io_hi && p + len > io_lo) return -14; /* no io_buf overlap */
  if (ptr[0] != '/') return -13; /* reject .., ., ctrl chars, backslash */
  return 0;
}`,
  },
  zig: {
    label: "Zig (707 B)",
    lang: "rust",
    meta: "build/kernel-zig.wasm | 1,133 B raw, 707 B gzip-9 | ~1.0 ms cold | 52/52 pass",
    code: `// Net path is derived from the canonical path, never a guest flag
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
    // cap_open -> cap_is_tainted -> cap_read -> cap_write -> cap_close
}`,
  },
  zero: {
    label: "ARM64 leaf (64 B)",
    lang: "rust",
    meta: "zero/cap_gate_arm64.hex (64 B) + zero/cap_gate.hex (54 B x86-64) | verified by zero v0.14.0 | 6/6 pass",
    code: `// AArch64 fail-closed gate leaf (64 B, 16 insns) verified by zero v0.14.0
// x0 = [held:8 | needed:8 | tainted:1 | is_net:1 | reserved:46 = 0]
lsr  x1, x0, #18      // 01 fc 52 d3: reject reserved bits
cbnz x1, .eacces      // a1 01 00 b5
ubfx w1, w0, #8, #8   // 01 3c 08 53: needed
cbz  w1, .eacces      // 61 01 00 34
and  w2, w0, w1       // 02 00 01 0a: (held & needed) == needed
cmp  w2, w1           // 5f 00 01 6b
b.ne .eacces          // 01 01 00 54
lsr  w1, w0, #16      // 01 7c 10 53: (tainted && is_net) -> -1 EPERM
cmp  w1, #3 ; b.eq .eperm
mov  w0, #0 ; ret     // 00 00 80 52 c0 03 5f d6: ALLOW`,
  },
  ultra: {
    label: "Ultra (spec)",
    lang: "rust",
    meta: "ultra/cap_guest.ultra | effect-typed io guest | spec only (needs wasm32 backend)",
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
      'cap_open("/workspace/hello.txt", RIGHT_READ)  => fd=3 (tainted=0)',
      'cap_read(fd=3, 512)                           => 12 bytes ("hello cap-os")',
      'cap_open("/mnt/out", RIGHT_WRITE)             => fd=4',
      'cap_write(fd=4, 12)                           => 12 bytes written',
    ],
  },
  shadow: {
    blocked: true,
    taint: false,
    lines: [
      'cap_open("/etc/shadow", RIGHT_READ)           => -2 (-ENOENT)',
      'No ambient root filesystem. Path sits outside the granted VFS.',
      'cap_copy_file("/workspace/../etc/shadow", ..) => -13 (-EACCES, traversal rejected)',
    ],
  },
  exfil: {
    blocked: true,
    taint: true,
    lines: [
      'cap_open("/mnt/secrets/token", RIGHT_READ)    => fd=5',
      'cap_is_tainted(fd=5)                          => 1 (host taint latch tripped)',
      'cap_copy_file(..., "/mnt/net/egress", net=0)  => -1 (-EPERM, forged flag ignored)',
      'Host latch seals /mnt/net/* reads and writes. 0 bytes leaked.',
    ],
  },
};

const app = {
  tainted: false,
  lastBlocked: false,
  probe: "boot",
  trace: [
    "Isolate ready (cap-os-v2, 5 host imports).",
    "Run any probe above to test path checks and the sticky taint latch.",
  ],
  qsTab: "mcp",
  langTab: "c",
  copiedUntil: 0,
  scrollY: 0,
  maxScroll: 0,
  demo: new URLSearchParams(location.search).get("demo") === "1",
  demoStart: 0,
  demoBeat: -1,
  nodes: ["open", "read", "write", "close", "taint"],
};

function runProbe(kind) {
  const p = PROBES[kind];
  if (!p) return;
  app.probe = kind;
  app.lastBlocked = p.blocked;
  if (p.taint) app.tainted = true;
  app.trace = p.lines;
  syncAria();
}

function rebootIsolate() {
  app.tainted = false;
  app.lastBlocked = false;
  app.probe = "boot";
  app.trace = [
    "Fresh isolate instantiated (no guest cap_reset exists).",
    "Isolate is clean. Egress is open to allowlisted hosts only.",
  ];
  syncAria();
}

function syncAria() {
  const el = document.getElementById("sr-status");
  if (el) el.textContent = `cap-os-v2 | ${app.tainted ? "tainted (-EPERM)" : "clean"} | ${app.trace[0]}`;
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

function measureBtnW(ctx, label, minW = 76, icon = null) {
  ctx.font = `500 11.5px ${FONT}`;
  return Math.max(minW, Math.ceil(ctx.measureText(label).width) + 26 + (icon ? 20 : 0));
}

function layoutButtons(ctx, items, startX, startY, maxW, h = S.tabH, gap = S.tabGap) {
  const boxes = [];
  let cx = startX, cy = startY;
  for (const item of items) {
    const pw = Math.min(maxW, item.w || measureBtnW(ctx, item.label, 76, item.icon));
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

// Deliberate radii: capsule pill ONLY for primary CTAs, crisp 0px rectangle for tabs & secondary controls
function drawButton(ctx, api, x, y, w, h, label, {
  active = false,
  danger = false,
  pill = false,
  surface = "paper",
  icon = null,
  onTap,
}) {
  const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
  const hovered = Boolean(onTap) && ptr.x >= x && ptr.x <= x + w && ptr.y >= y && ptr.y <= y + h;
  const pressed = hovered && ptr.down;
  const dy = pressed ? 1 : 0;
  const rad = pill ? h / 2 : 0;

  let fill, stroke, fg;
  if (danger) {
    fill = active || hovered ? C.red : C.softRed;
    stroke = C.red;
    fg = active || hovered ? C.white : C.red;
  } else if (active) {
    fill = C.activeBg;
    stroke = C.ground;
    fg = C.activeInk;
  } else if (surface === "ground") {
    fill = hovered ? C.activeBg : "transparent";
    stroke = hovered ? C.activeBg : C.white;
    fg = hovered ? C.activeInk : C.white;
  } else {
    fill = hovered ? C.ground : C.paper;
    stroke = C.ground;
    fg = hovered ? C.white : C.ground;
  }

  ctx.save();
  ctx.beginPath();
  if (rad > 0) ctx.roundRect(x, y + dy, w, h, rad);
  else ctx.rect(x + 0.5, y + dy + 0.5, w - 1, h - 1);
  ctx.fillStyle = fill;
  ctx.fill();
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 1;
  ctx.stroke();

  ctx.beginPath();
  ctx.rect(x + 8, y + dy, Math.max(0, w - 16), h);
  ctx.clip();
  ctx.fillStyle = fg;
  ctx.font = `500 11.5px ${FONT}`;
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

function drawPaper(ctx, b, border = C.white, fill = C.paper) {
  ctx.fillStyle = fill;
  ctx.fillRect(b.x, b.y, b.w, b.h);
  ctx.strokeStyle = border;
  ctx.lineWidth = 1;
  ctx.strokeRect(b.x + 0.5, b.y + 0.5, b.w - 1, b.h - 1);
}

// Calm static capability schematic (no endless spin loop; flips state only on real taint)
function drawSchematic(ctx, box) {
  const tainted = app.tainted;
  const bg = tainted ? C.red : C.paper;
  const ink = tainted ? C.white : C.ground;
  const subInk = tainted ? C.softRed : C.navy;
  const cx = box.x + box.w / 2;
  const cy = box.y + box.h / 2 + 6;
  const rad = Math.min(box.w, box.h) * 0.31;

  drawPaper(ctx, box, C.white, bg);

  ctx.save();
  ctx.fillStyle = ink;
  ctx.font = `500 10.5px ${FONT}`;
  ctx.textBaseline = "top";
  ctx.fillText(tainted ? "LATCH: TRIPPED" : "LATCH: ARMED", box.x + 16, box.y + 14);
  ctx.textAlign = "right";
  ctx.fillText("cap-os-v2", box.x + box.w - 16, box.y + 14);
  ctx.restore();

  ctx.save();
  ctx.strokeStyle = tainted ? "rgba(255,255,255,0.55)" : C.rulePaper;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.arc(cx, cy, rad, 0, Math.PI * 2);
  ctx.stroke();

  ctx.strokeStyle = subInk;
  ctx.beginPath();
  ctx.arc(cx, cy, rad * 0.58, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  // Fixed, readable positions for the 5 capability primitives
  const startAngle = -Math.PI / 2;
  app.nodes.forEach((name, i) => {
    const a = startAngle + (i * Math.PI * 2) / app.nodes.length;
    const nx = cx + Math.cos(a) * rad;
    const ny = cy + Math.sin(a) * rad;

    ctx.strokeStyle = tainted ? "rgba(255,255,255,0.32)" : "rgba(36,59,107,0.18)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(nx, ny);
    ctx.stroke();

    ctx.fillStyle = i === 4 ? (tainted ? C.white : C.red) : ink;
    ctx.fillRect(nx - 3.5, ny - 3.5, 7, 7);

    ctx.save();
    ctx.fillStyle = ink;
    ctx.font = `500 10.5px ${FONT}`;
    ctx.textAlign = "center";
    ctx.textBaseline = ny < cy ? "bottom" : "top";
    ctx.fillText(name, nx, ny < cy ? ny - 8 : ny + 8);
    ctx.restore();
  });

  ctx.save();
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillStyle = ink;
  ctx.font = `700 28px ${FONT}`;
  ctx.fillText("699 B", cx, cy - 8);
  ctx.font = `500 10px ${FONT}`;
  ctx.fillText(tainted ? "egress sealed (-EPERM)" : "5 syscalls, gzip-9", cx, cy + 16);
  ctx.restore();
}

const canvas = document.getElementById("cosmic");
canvas.addEventListener("pointerleave", () => {
  if (cosmic?.state?.pointer) { cosmic.state.pointer.x = -1; cosmic.state.pointer.y = -1; cosmic.state.pointer.down = false; }
});
const spacer = document.getElementById("spacer");
const textLayer = document.getElementById("text-layer");
const selEls = {};
let lastSpacerH = 0;

function syncText(id, x, docY, w, h, text, opts = {}) {
  if (!textLayer) return;
  const { tag = "div", size = 11.5, weight = 400, lineH = 19, pre = false, ground = false, danger = false, onClick = null } = opts;
  let el = selEls[id];
  if (!el) {
    el = document.createElement(tag);
    el.dataset.block = id;
    el.addEventListener("click", () => {
      const sel = window.getSelection();
      if (el._onClick && (!sel || sel.isCollapsed)) el._onClick();
    });
    textLayer.appendChild(el);
    selEls[id] = el;
  }
  el._onClick = onClick;
  const cls = "sel" + (pre ? " pre" : "") + (ground ? " on-ground" : "") + (danger ? " danger" : "") + (onClick ? " row" : "");
  if (el.className !== cls) el.className = cls;
  const key = `${Math.round(x)},${Math.round(docY)},${Math.round(w)},${Math.round(h)},${size},${weight},${lineH}`;
  if (el.dataset.rect !== key) {
    el.dataset.rect = key;
    el.style.left = Math.round(x) + "px";
    el.style.top = Math.round(docY) + "px";
    el.style.width = Math.max(0, Math.round(w)) + "px";
    el.style.height = Math.max(0, Math.round(h)) + "px";
    el.style.fontSize = size + "px";
    el.style.fontWeight = String(weight);
    el.style.lineHeight = lineH + "px";
  }
  if (el.textContent !== text) el.textContent = text;
}

const cosmic = createCosmic(canvas, {
  render(ctx, st, api) {
    const { w, h, t } = st;
    if (w < 2 || h < 2) { setTimeout(() => cosmic.resize(), 16); return; }
    try {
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

      // Clean flat ground (no gradients, no decorative dot grid)
      ctx.fillStyle = C.ground;
      ctx.fillRect(0, 0, w, h);

      const sideMargin = w < 640 ? 20 : 48;
      const maxW = Math.min(960, Math.max(300, w - sideMargin * 2));
      const ox = Math.floor((w - maxW) / 2);
      const innerW = maxW - S.pad * 2;
      const narrow = maxW < 720;

      // Dynamic height calculations
      const qsTabItems = Object.entries(QUICKSTART).map(([k, v]) => ({ k, label: v.label }));
      const qsTabLay = layoutButtons(ctx, qsTabItems, 0, 0, innerW);
      ctx.font = `400 11.5px ${FONT}`;
      const qsMetaH = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, 0, 0, innerW, 18, { draw: false }).height;
      const qsCodeH = qsTokens[app.qsTab].length * S.codeLineH + S.codePad * 2;
      const qsPanelH = S.pad + 26 + S.innerGap + qsTabLay.height + S.innerGap + qsMetaH + S.innerGap + qsCodeH + S.pad;

      ctx.font = `400 12px ${FONT}`;
      const benchFramingH = drawTextWrap(ctx, BENCH_FRAMING, 0, 0, innerW, 19, { draw: false }).height;
      const compactTable = innerW < 700;
      const benchRowH = compactTable ? 58 : 38;
      const benchHeadH = compactTable ? 0 : 28;
      const benchTableH = benchHeadH + BENCH_ROWS.length * benchRowH;
      ctx.font = `400 11.5px ${FONT}`;
      const benchFindingH = drawTextWrap(ctx, BENCH_FINDING, 0, 0, innerW, 19, { draw: false }).height;

      const langTabItems = Object.entries(LANGS).map(([k, v]) => ({ k, label: v.label }));
      const langTabLay = layoutButtons(ctx, langTabItems, 0, 0, innerW);
      ctx.font = `400 11.5px ${FONT}`;
      const langMetaH = drawTextWrap(ctx, LANGS[app.langTab].meta, 0, 0, innerW, 18, { draw: false }).height;
      const langCodeH = langTokens[app.langTab].length * S.codeLineH + S.codePad * 2;
      const arenaPanelH =
        S.pad + 26 + S.innerGap +
        benchFramingH + S.innerGap +
        benchTableH + S.innerGap +
        benchFindingH + S.innerGap + 8 +
        langTabLay.height + S.innerGap +
        langMetaH + S.innerGap +
        langCodeH + S.pad;

      const stackProbes = innerW < 640;
      const probeBtnRowH = stackProbes ? 3 * 36 + 2 * 10 : 36;
      ctx.font = `500 11.5px ${FONT}`;
      let traceInnerH = 0;
      for (const line of app.trace) {
        traceInnerH += drawTextWrap(ctx, line, 0, 0, innerW - 32, 20, { draw: false }).height + 4;
      }
      const traceBoxH = Math.max(108, traceInnerH + 28);
      const probeHeadH = narrow ? 48 : 26;
      const probePanelH = S.pad + probeHeadH + S.innerGap + probeBtnRowH + S.innerGap + traceBoxH + S.pad;

      const heroColW = narrow ? maxW : Math.floor((maxW - 24) * (1.38 / 2.38));
      ctx.font = `400 13px ${FONT}`;
      const heroDescH = drawTextWrap(ctx, HERO_COPY, 0, 0, heroColW - 8, 22, { draw: false }).height;
      const heroLinks = [
        { label: "llms.txt", url: "llms.txt", same: true },
        { label: "SKILL.md", url: "SKILL.md", same: true },
        { label: "cap-os.mjs", url: "runtime/cap-os.mjs", same: true },
      ];
      const heroLinkLay = layoutButtons(ctx, heroLinks, 0, 0, heroColW, 32, 10);
      const titleH = narrow ? 84 : 104;
      const heroCopyH = Math.max(256, titleH + 18 + heroDescH + 24 + heroLinkLay.height + 8);

      const hudH = narrow ? 84 : 52;
      const factsH = narrow ? 184 : 76;

      const tree = col(
        { gap: S.sectionGap, pad: [S.pagePadTop, 0, S.pagePadBottom, 0] },
        { id: "hud", h: hudH },
        row(
          { gap: 24, stackBelow: 720 },
          { id: "heroCopy", grow: 1.38, h: heroCopyH },
          { id: "schematic", grow: 1, h: Math.max(256, heroCopyH) }
        ),
        { id: "facts", h: factsH },
        { id: "probes", h: probePanelH },
        { id: "arena", h: arenaPanelH },
        { id: "quickstart", h: qsPanelH },
        { id: "footer", h: 36 }
      );

      const lay = solveLayout(tree, { x: ox, y: 0, w: maxW });
      const totalH = Math.ceil(lay.height);
      if (spacer && totalH !== lastSpacerH) {
        lastSpacerH = totalH;
        spacer.style.height = totalH + "px";
      }
      app.maxScroll = Math.max(0, totalH - h);
      const sy = window.scrollY || 0;
      app.scrollY = sy;
      const B = (id) => {
        const r = lay.byId[id];
        return { x: r.x, y: r.y - sy, w: r.w, h: r.h };
      };

      // --- TOP NAV BAR (open hairline bottom rule, no boxed chrome) ---
      {
        const b = B("hud");
        ctx.fillStyle = C.ruleLight;
        ctx.fillRect(b.x, b.y + b.h - 1, b.w, 1);

        ctx.fillStyle = C.white;
        ctx.font = `700 14px ${FONT}`;
        ctx.textBaseline = "middle";
        ctx.fillText("cap-os", b.x, narrow ? b.y + 18 : b.y + b.h / 2 - 2);

        const hudBtns = [
          { label: "Spore", icon: "spore", pill: true, surface: "ground", onTap: () => openLink("https://spore.customer0.dev/acoyfellow/cap-os") },
          { label: "GitHub", icon: "github", pill: true, surface: "ground", onTap: () => openLink("https://github.com/acoyfellow/cap-os") },
          {
            label: app.demo ? "Stop demo" : "Run demo",
            active: app.demo,
            pill: true,
            surface: "ground",
            onTap: () => {
              app.demo = !app.demo;
              app.demoStart = t;
              app.demoBeat = -1;
              if (!app.demo) rebootIsolate();
            },
          },
        ];
        if (narrow) {
          const hl = layoutButtons(ctx, hudBtns, b.x, b.y + 40, b.w, 28, 8);
          for (const p of hl.boxes) drawButton(ctx, api, p.x, p.y, p.w, p.h, p.item.label, p.item);
        } else {
          let rx = b.x + b.w;
          for (let i = hudBtns.length - 1; i >= 0; i--) {
            const it = hudBtns[i];
            const pw = measureBtnW(ctx, it.label, 84, it.icon);
            rx -= pw;
            drawButton(ctx, api, rx, b.y + (b.h - 30) / 2 - 2, pw, 30, it.label, it);
            rx -= 10;
          }
        }
      }

      // --- HERO (clear above H1, no redundant eyebrow) ---
      {
        const b = B("heroCopy");
        ctx.textBaseline = "top";
        ctx.fillStyle = C.white;
        ctx.font = `700 ${narrow ? 32 : 42}px ${FONT}`;
        ctx.fillText("5 syscalls.", b.x, b.y + 4);
        ctx.fillStyle = C.activeBg;
        ctx.fillText("699 bytes.", b.x, b.y + (narrow ? 44 : 54));

        ctx.fillStyle = C.white;
        ctx.font = `400 13px ${FONT}`;
        const descY = b.y + titleH + 16;
        const dm = drawTextWrap(ctx, HERO_COPY, b.x, descY, b.w - 8, 22);
        syncText("hero-title", b.x, b.y + sy + 4, b.w, titleH, "5 syscalls.\n699 bytes.", {
          tag: "h1", size: narrow ? 32 : 42, weight: 700, lineH: narrow ? 40 : 50, ground: true,
        });
        syncText("hero-copy", b.x, descY + sy, b.w - 8, dm.height + 4, HERO_COPY, {
          tag: "p", size: 13, weight: 400, lineH: 22, ground: true,
        });

        const pl = layoutButtons(ctx, heroLinks, b.x, descY + dm.height + 24, b.w, 32, 10);
        for (const p of pl.boxes) {
          drawButton(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
            pill: true,
            surface: "ground",
            onTap: () => openLink(p.item.url, p.item.same),
          });
        }
      }

      // --- SCHEMATIC ---
      drawSchematic(ctx, B("schematic"));

      // --- FACTS STRIP (open hairline rules on ground, not 3 copy-paste boxes) ---
      {
        const b = B("facts");
        ctx.fillStyle = C.ruleLight;
        ctx.fillRect(b.x, b.y, b.w, 1);
        ctx.fillRect(b.x, b.y + b.h - 1, b.w, 1);

        const items = [
          ["699 B / 707 B", "C and Zig Wasm kernels (2,553x smaller than Linux 7.3)"],
          ["64 B / 54 B", "ARM64 and x86-64 gate leaves (262,328 native inputs)"],
          ["121 / 121 pass", "116 kernel and gate tests + 5 runtime and MCP tests"],
        ];
        if (narrow) {
          items.forEach(([val, desc], i) => {
            const ry = b.y + 12 + i * 56;
            if (i > 0) {
              ctx.fillStyle = C.ruleLight;
              ctx.fillRect(b.x, ry - 6, b.w, 1);
            }
            ctx.textBaseline = "top";
            ctx.fillStyle = C.activeBg;
            ctx.font = `700 16px ${FONT}`;
            ctx.fillText(val, b.x, ry);
            ctx.fillStyle = "rgba(255,255,255,0.85)";
            ctx.font = `400 11px ${FONT}`;
            ctx.fillText(desc, b.x, ry + 24, b.w);
            syncText("fact-" + i, b.x, ry + sy, b.w, 44, val + "\n" + desc, { size: 12, weight: 500, lineH: 20, ground: true });
          });
        } else {
          const cw = b.w / 3;
          items.forEach(([val, desc], i) => {
            const cx = b.x + i * cw;
            if (i > 0) {
              ctx.fillStyle = C.ruleLight;
              ctx.fillRect(cx, b.y + 14, 1, b.h - 28);
            }
            const px = cx + (i === 0 ? 0 : 20);
            ctx.textBaseline = "top";
            ctx.fillStyle = C.activeBg;
            ctx.font = `700 18px ${FONT}`;
            ctx.fillText(val, px, b.y + 16);
            ctx.fillStyle = "rgba(255,255,255,0.85)";
            ctx.font = `400 10.5px ${FONT}`;
            ctx.fillText(desc, px, b.y + 44, cw - 28);
            syncText("fact-" + i, px, b.y + sy + 14, cw - 28, b.h - 24, val + "\n" + desc, { size: 12, weight: 500, lineH: 24, ground: true });
          });
        }
      }

      // --- SECTION 1: TEST THE TAINT LATCH (lead with the live product) ---
      {
        const b = B("probes");
        const ix = b.x + S.pad;
        const iw = b.w - S.pad * 2;
        drawPaper(ctx, b, app.tainted ? C.red : C.white, C.paper);

        let y = b.y + S.pad;
        ctx.textBaseline = "top";
        ctx.fillStyle = C.ground;
        ctx.font = `700 14px ${FONT}`;
        ctx.fillText("Test the taint latch", ix, y + 2);
        syncText("probes-title", ix, y + sy + 2, 240, 22, "Test the taint latch", { tag: "h2", size: 14, weight: 700, lineH: 20 });

        const statusTxt = app.tainted ? "State: tainted (-EPERM)" : "State: clean";
        ctx.fillStyle = app.tainted ? C.red : C.navy;
        ctx.font = `500 11.5px ${FONT}`;
        if (narrow) {
          ctx.fillText(statusTxt, ix, y + 26);
          if (app.tainted) {
            drawButton(ctx, api, ix + iw - 104, y + 18, 104, 28, "New isolate", {
              danger: true,
              pill: true,
              onTap: () => rebootIsolate(),
            });
          }
        } else {
          ctx.textAlign = "right";
          ctx.fillText(statusTxt, ix + iw - (app.tainted ? 118 : 0), y + 4);
          ctx.textAlign = "left";
          if (app.tainted) {
            drawButton(ctx, api, ix + iw - 106, y - 4, 106, 28, "New isolate", {
              danger: true,
              pill: true,
              onTap: () => rebootIsolate(),
            });
          }
        }
        y += probeHeadH + S.innerGap;

        const btns = [
          ["copy", "Copy hello.txt to /mnt/out", false],
          ["shadow", "Read /etc/shadow", true],
          ["exfil", "Read secret, write /mnt/net", true],
        ];
        if (stackProbes) {
          btns.forEach(([k, label, isDanger], i) => {
            drawButton(ctx, api, ix, y + i * 46, iw, 36, label, {
              active: app.probe === k,
              danger: isDanger && (app.probe === k || (k === "exfil" && app.tainted)),
              surface: "paper",
              onTap: () => runProbe(k),
            });
          });
        } else {
          const bw = (iw - 20) / 3;
          btns.forEach(([k, label, isDanger], i) => {
            drawButton(ctx, api, ix + i * (bw + 10), y, bw, 36, label, {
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
        ctx.fillStyle = traceBlocked ? C.softRed : C.softBlue;
        ctx.fillRect(tb.x, tb.y, tb.w, tb.h);

        ctx.font = `500 11.5px ${FONT}`;
        ctx.fillStyle = traceBlocked ? C.red : C.activeInk;
        ctx.textBaseline = "top";
        let ty = tb.y + 14;
        for (const line of app.trace) {
          const lm = drawTextWrap(ctx, line, tb.x + 16, ty, tb.w - 32, 20);
          ty += lm.height + 4;
        }
        syncText("trace", tb.x + 16, tb.y + sy + 14, tb.w - 32, tb.h - 24, app.trace.join("\n"), {
          tag: "pre", size: 11.5, weight: 500, lineH: 20, danger: traceBlocked,
        });
      }

      // --- SECTION 2: FOUR TARGETS, SAME POLICY (BENCHMARK) ---
      {
        const b = B("arena");
        const ix = b.x + S.pad;
        const iw = b.w - S.pad * 2;
        const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
        drawPaper(ctx, b, C.white, C.paper);

        let y = b.y + S.pad;
        ctx.textBaseline = "top";
        ctx.fillStyle = C.ground;
        ctx.font = `700 14px ${FONT}`;
        ctx.fillText("Four targets, same policy", ix, y + 2);
        syncText("arena-title", ix, y + sy + 2, iw, 22, "Four targets, same policy", { tag: "h2", size: 14, weight: 700, lineH: 20 });
        y += 26 + S.innerGap;

        ctx.fillStyle = C.navy;
        ctx.font = `400 12px ${FONT}`;
        const fm = drawTextWrap(ctx, BENCH_FRAMING, ix, y, iw, 19);
        syncText("arena-framing", ix, y + sy, iw, fm.height + 4, BENCH_FRAMING, { tag: "p", size: 12, weight: 400, lineH: 19 });
        y += fm.height + S.innerGap;

        // Flat horizontal-rule table (no nested box frame)
        if (!compactTable) {
          const cols = [
            { label: "Target", x: 8, w: iw * 0.21 },
            { label: "Role", x: iw * 0.22, w: iw * 0.22 },
            { label: "Size", x: iw * 0.45, w: iw * 0.15 },
            { label: "vs Linux", x: iw * 0.61, w: iw * 0.13 },
            { label: "Latency", x: iw * 0.75, w: iw * 0.11 },
            { label: "Checks", x: iw * 0.86, w: iw * 0.14 },
          ];
          ctx.fillStyle = C.softBlue;
          ctx.fillRect(ix, y, iw, benchHeadH);
          ctx.fillStyle = C.ground;
          ctx.font = `700 10.5px ${FONT}`;
          ctx.textBaseline = "middle";
          for (const c of cols) ctx.fillText(c.label, ix + c.x, y + benchHeadH / 2);

          let ry = y + benchHeadH;
          for (const r of BENCH_ROWS) {
            const clickable = Boolean(r.key);
            const selected = clickable && app.langTab === r.key;
            const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
            if (selected) {
              ctx.fillStyle = C.activeBg;
              ctx.fillRect(ix, ry, iw, benchRowH);
            } else if (hovered) {
              ctx.fillStyle = C.softBlue;
              ctx.fillRect(ix, ry, iw, benchRowH);
            }
            ctx.fillStyle = C.rulePaper;
            ctx.fillRect(ix, ry, iw, 1);

            const vals = [r.target, r.role, r.size, r.vsLinux, r.latency, r.proof];
            ctx.textBaseline = "middle";
            vals.forEach((txt, ci) => {
              const c = cols[ci];
              ctx.save();
              ctx.beginPath();
              ctx.rect(ix + c.x, ry, Math.max(0, c.w - 6), benchRowH);
              ctx.clip();
              ctx.fillStyle = r.key ? C.activeInk : C.navy;
              ctx.font = `${ci === 0 || ci === 2 ? 700 : 400} 10.5px ${FONT}`;
              ctx.fillText(txt, ix + c.x, ry + benchRowH / 2);
              ctx.restore();
            });
            syncText(
              "bench-" + (r.key || "ref"),
              ix + 8, ry + sy + 8, iw - 16, benchRowH - 12,
              `${r.target}  |  ${r.role}  |  ${r.size}  |  ${r.vsLinux}  |  ${r.latency}  |  ${r.proof}`,
              { size: 10.5, weight: 400, lineH: 20, onClick: clickable ? () => { app.langTab = r.key; cosmic.wake("tap"); } : null }
            );
            syncText(
              "bench-" + (r.key || "ref"),
              ix + 8, ry + sy + 8, iw - 16, benchRowH - 12,
              `${r.target} (${r.size})\n${r.vsLinux} | ${r.latency} | ${r.proof}`,
              { size: 10.5, weight: 400, lineH: 20, onClick: clickable ? () => { app.langTab = r.key; cosmic.wake("tap"); } : null }
            );
            if (clickable) {
              api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
            }
            ry += benchRowH;
          }
          ctx.fillStyle = C.rulePaper;
          ctx.fillRect(ix, ry, iw, 1);
        } else {
          let ry = y;
          for (const r of BENCH_ROWS) {
            const clickable = Boolean(r.key);
            const selected = clickable && app.langTab === r.key;
            const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
            if (selected) {
              ctx.fillStyle = C.activeBg;
              ctx.fillRect(ix, ry, iw, benchRowH);
            } else if (hovered) {
              ctx.fillStyle = C.softBlue;
              ctx.fillRect(ix, ry, iw, benchRowH);
            }
            ctx.fillStyle = C.rulePaper;
            ctx.fillRect(ix, ry, iw, 1);
            ctx.textBaseline = "top";
            ctx.font = `700 11px ${FONT}`;
            ctx.fillStyle = r.key ? C.activeInk : C.navy;
            ctx.fillText(r.target, ix + 8, ry + 10);
            ctx.textAlign = "right";
            ctx.fillText(r.size, ix + iw - 8, ry + 10);
            ctx.textAlign = "left";
            ctx.font = `400 10px ${FONT}`;
            ctx.fillStyle = C.navy;
            ctx.fillText(`${r.vsLinux} | ${r.latency} | ${r.proof}`, ix + 8, ry + 32, iw - 16);
            if (clickable) {
              api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
            }
            ry += benchRowH;
          }
          ctx.fillStyle = C.rulePaper;
          ctx.fillRect(ix, ry, iw, 1);
        }
        y += benchTableH + S.innerGap;

        // Plain prose finding (no nested box, no decorative left stripe)
        ctx.fillStyle = C.activeInk;
        ctx.font = `400 11.5px ${FONT}`;
        ctx.textBaseline = "top";
        drawTextWrap(ctx, BENCH_FINDING, ix, y, iw, 19);
        syncText("arena-finding", ix, y + sy, iw, benchFindingH + 4, BENCH_FINDING, { tag: "p", size: 11.5, weight: 400, lineH: 19 });
        y += benchFindingH + S.innerGap + 8;

        const tl = layoutButtons(ctx, langTabItems, ix, y, iw);
        for (const p of tl.boxes) {
          drawButton(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
            active: app.langTab === p.item.k,
            surface: "paper",
            onTap: () => { app.langTab = p.item.k; },
          });
        }
        y += tl.height + S.innerGap;

        ctx.fillStyle = C.navy;
        ctx.font = `400 11.5px ${FONT}`;
        const mm = drawTextWrap(ctx, LANGS[app.langTab].meta, ix, y, iw, 18);
        syncText("arena-meta", ix, y + sy, iw, mm.height + 4, LANGS[app.langTab].meta, { size: 11.5, weight: 400, lineH: 18 });
        y += mm.height + S.innerGap;

        const cb = { x: ix, y, w: iw, h: langCodeH };
        ctx.fillStyle = CODE_PAL.bg;
        ctx.fillRect(cb.x, cb.y, cb.w, cb.h);
        const langRes = drawCode(ctx, langTokens[app.langTab], cb, {
          font: `500 11.5px ${FONT}`,
          lineH: S.codeLineH,
          pad: S.codePad,
          pal: CODE_PAL,
        });
        syncText(
          "arena-code",
          cb.x + langRes.gutterW + S.codePad,
          cb.y + sy,
          cb.w - langRes.gutterW - S.codePad,
          cb.h,
          LANGS[app.langTab].code,
          { tag: "pre", size: 11.5, weight: 500, lineH: S.codeLineH, pre: true }
        );
      }

      // --- SECTION 3: ADD TO YOUR AGENT ---
      {
        const b = B("quickstart");
        const ix = b.x + S.pad;
        const iw = b.w - S.pad * 2;
        drawPaper(ctx, b, C.white, C.paper);

        let y = b.y + S.pad;
        ctx.textBaseline = "top";
        ctx.fillStyle = C.ground;
        ctx.font = `700 14px ${FONT}`;
        ctx.fillText("Add to your agent", ix, y + 2);
        syncText("qs-title", ix, y + sy + 2, 220, 22, "Add to your agent", { tag: "h2", size: 14, weight: 700, lineH: 20 });

        const copyTxt = t < app.copiedUntil ? "Copied" : "Copy snippet";
        const cw = measureBtnW(ctx, copyTxt, 112);
        drawButton(ctx, api, ix + iw - cw, y - 4, cw, 28, copyTxt, {
          active: t < app.copiedUntil,
          pill: true,
          surface: "paper",
          onTap: () => {
            navigator.clipboard?.writeText(QUICKSTART[app.qsTab].code).catch(() => {});
            app.copiedUntil = t + 1.5;
          },
        });
        y += 26 + S.innerGap;

        const tl = layoutButtons(ctx, qsTabItems, ix, y, iw);
        for (const p of tl.boxes) {
          drawButton(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
            active: app.qsTab === p.item.k,
            surface: "paper",
            onTap: () => { app.qsTab = p.item.k; },
          });
        }
        y += tl.height + S.innerGap;

        ctx.fillStyle = C.navy;
        ctx.font = `400 11.5px ${FONT}`;
        const mm = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, ix, y, iw, 18);
        syncText("qs-meta", ix, y + sy, iw, mm.height + 4, QUICKSTART[app.qsTab].meta, { size: 11.5, weight: 400, lineH: 18 });
        y += mm.height + S.innerGap;

        const cb = { x: ix, y, w: iw, h: qsCodeH };
        ctx.fillStyle = CODE_PAL.bg;
        ctx.fillRect(cb.x, cb.y, cb.w, cb.h);
        const qsRes = drawCode(ctx, qsTokens[app.qsTab], cb, {
          font: `500 11.5px ${FONT}`,
          lineH: S.codeLineH,
          pad: S.codePad,
          pal: CODE_PAL,
        });
        syncText(
          "quickstart-code",
          cb.x + qsRes.gutterW + S.codePad,
          cb.y + sy,
          cb.w - qsRes.gutterW - S.codePad,
          cb.h,
          QUICKSTART[app.qsTab].code,
          { tag: "pre", size: 11.5, weight: 500, lineH: S.codeLineH, pre: true }
        );
      }

      // --- FOOTER ---
      {
        const b = B("footer");
        ctx.fillStyle = "rgba(255, 255, 255, 0.78)";
        ctx.font = `400 11px ${FONT}`;
        ctx.textBaseline = "top";
        drawTextWrap(ctx, "cap-os | Obel Mono (SIL OFL 1.1) | Spore + GitHub", b.x, b.y + 4, b.w, 18);
        syncText("footer", b.x, b.y + sy + 4, b.w, 22, "cap-os | Obel Mono (SIL OFL 1.1) | Spore + GitHub", { size: 11, weight: 400, lineH: 18, ground: true });
      }
    } catch (err) {
      ctx.setTransform(st.dpr || 1, 0, 0, st.dpr || 1, 0, 0);
      ctx.fillStyle = C.ground; ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = C.white; ctx.font = "14px monospace"; ctx.textBaseline = "top";
      ctx.fillText("render error: " + String(err?.message || err), 24, 24);
    }
  },
});

if (typeof ResizeObserver !== "undefined") new ResizeObserver(() => cosmic.resize()).observe(canvas);
window.addEventListener("scroll", () => cosmic.wake("scroll"), { passive: true });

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
    abi: "cap-os-v2",
    tainted: app.tainted,
    probe: app.probe,
    qsTab: app.qsTab,
    langTab: app.langTab,
    demo: app.demo,
    scrollY: app.scrollY,
    maxScroll: app.maxScroll,
  }),
  probe: (k) => { runProbe(k); cosmic.wake("agent"); return window.__cosmic.state(); },
  rebootIsolate: () => { rebootIsolate(); cosmic.wake("agent"); return window.__cosmic.state(); },
  setQs: (k) => { if (QUICKSTART[k]) app.qsTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setLang: (k) => { if (LANGS[k]) app.langTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setDemo: (v) => { app.demo = Boolean(v); app.demoStart = 0; app.demoBeat = -1; cosmic.wake("agent"); return window.__cosmic.state(); },
  scrollTo: (y) => { const top = Math.max(0, Math.min(app.maxScroll, Number(y) || 0)); window.scrollTo({ top, behavior: "smooth" }); cosmic.wake("agent"); return top; },
};
