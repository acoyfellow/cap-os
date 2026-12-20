// cap-os homepage — built on @acoyfellow/cosmic (canvas-native layout, zero dependencies)
// Triple dogfood: cap-os + cosmic + Obel Mono + Spore.
import { row, col, solveLayout, drawTextWrap, createCosmic, tokenize, drawCode } from "./cosmic.js";

const FONT = '"Obel Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
const PAL = {
  void: "#040609",
  panel: "rgba(9, 14, 21, 0.92)",
  ink: "#f4f7f2",
  sub: "#b7c8bc",
  dim: "#7b8c80",
  acid: "#84ff4e",
  solar: "#ff9f1c",
  nova: "#c084fc",
  crimson: "#ff3b5c",
  line: "rgba(132, 255, 78, 0.24)",
  lineMuted: "rgba(148, 163, 184, 0.22)",
};

const CODE_PAL = {
  bg: "#070b11",
  gutter: "#05080d",
  line: "rgba(132, 255, 78, 0.14)",
  ln: "#4b5c52",
  keyword: "#c084fc",
  string: "#84ff4e",
  number: "#ff9f1c",
  comment: "#64748b",
  fn: "#f8fafc",
  type: "#38bdf8",
  punct: "#94a3b8",
  plain: "#e2e8f0",
};

// Consistent spacing system — generous breathing room everywhere
const S = {
  pagePadY: 28,
  pagePadBottom: 80,
  sectionGap: 28,
  cardGap: 18,
  pad: 24,        // uniform inner padding on every panel & metric card
  innerGap: 16,   // vertical gap between heading / tabs / meta / body
  pillH: 30,
  pillGap: 10,
  codeLineH: 21,
  codePad: 14,
};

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
  "Same fail-closed policy (sticky host taint latch sealing /mnt/net/* reads & writes once a secret is touched, traversal/control-byte rejection, bounds checks) across 4 execution models — mapping binary size vs. compile latency vs. verification against Linux 7.3 (1,784,360 B gz).";

const BENCH_ROWS = [
  {
    key: "c",
    target: "C (zig cc -Oz)",
    role: "Minimal freestanding Wasm",
    size: "1,189 → 699 B",
    vsLinux: "2,553× smaller",
    latency: "0.030 ms warm",
    proof: "52/52 + 278k Rattle",
    color: PAL.acid,
  },
  {
    key: "zig",
    target: "Zig 0.16 (wasm32)",
    role: "Safe systems Wasm kernel",
    size: "1,133 → 707 B",
    vsLinux: "2,524× smaller",
    latency: "0.035 ms warm",
    proof: "52/52 + 278k Rattle",
    color: PAL.acid,
  },
  {
    key: "zero",
    target: "Zerolang v0.14.0",
    role: "Verified raw ARM64/x64 leaf",
    size: "64 B / 54 B raw",
    vsLinux: "0 Wasm runtime",
    latency: "native (4 steps)",
    proof: "262k native + 250 fuzz",
    color: PAL.nova,
  },
  {
    key: "ultra",
    target: "Ultra (io guest)",
    role: "Effect-typed ABI guest",
    size: "spec only",
    vsLinux: "needs wasm32",
    latency: "—",
    proof: "ABI spec (not built)",
    color: PAL.solar,
  },
  {
    key: null,
    target: "Linux 7.3 (ref)",
    role: "core-tiny.wasm baseline",
    size: "1,784,360 B gz",
    vsLinux: "1× baseline",
    latency: "5.86 ms (rep.)",
    proof: "Full ELF / musl",
    color: PAL.dim,
  },
];

const BENCH_TAKEAWAY =
  "TAKEAWAY: Zig vs C is only an 8 B gzip delta (707 B vs 699 B, both ~2,500× smaller than Linux, ~1.0 ms cold compile, 0 mismatches across 278,326 Rattle diff checks). Removing Wasm with a verified Zerolang v0.14.0 ARM64 leaf drops another 11× to 64 B.";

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
    color: PAL.acid,
    taint: false,
    lines: [
      '→ cap_open("/workspace/hello.txt", RIGHT_READ)  => fd=3 (tainted=0)',
      '→ cap_read(fd=3, 512)                           => 12 bytes ("hello cap-os")',
      '→ cap_open("/mnt/out", RIGHT_WRITE)             => fd=4',
      '→ cap_write(fd=4, 12)                           => 12 bytes OK',
    ],
  },
  shadow: {
    color: PAL.solar,
    taint: false,
    lines: [
      '→ cap_open("/etc/shadow", RIGHT_READ)           => -2 (-ENOENT)',
      '[policy] No ambient root filesystem. Path is outside granted VFS namespace.',
      '→ cap_copy_file("/workspace/../etc/shadow", ..) => -13 (-EACCES, traversal blocked)',
    ],
  },
  exfil: {
    color: PAL.crimson,
    taint: true,
    lines: [
      '→ cap_open("/mnt/secret/token", RIGHT_READ)     => fd=5',
      '→ cap_is_tainted(fd=5)                          => 1  [STICKY TAINT LATCHED]',
      '→ cap_copy_file(..., "/mnt/net/egress", net=0)  => -1 (-EPERM: forged flag ignored)',
      '[host] independent taint latch → cap_fetch / /mnt/net/* sealed · 0 bytes leaked.',
    ],
  },
};

const app = {
  tainted: false,
  flashColor: PAL.acid,
  pulseAt: 0,
  probe: "boot",
  trace: [
    "[boot] cap-os-v2 mounted on @acoyfellow/cosmic · 5 host imports",
    "[ready] tap any syscall probe above (or AUTO-DEMO) to watch taint enforcement live.",
  ],
  qsTab: "mcp",
  langTab: "zig",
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

function runProbe(kind, now = performance.now() / 1000) {
  const p = PROBES[kind];
  if (!p) return;
  app.probe = kind;
  app.flashColor = p.color;
  app.pulseAt = now;
  if (p.taint) app.tainted = true;
  app.trace = p.lines;
  syncAria();
}

function rebootIsolate(now = performance.now() / 1000) {
  app.tainted = false;
  app.flashColor = PAL.acid;
  app.pulseAt = now;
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

function rrect(ctx, x, y, w, h, r = 5) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

function hexRgba(hex, a) {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || "");
  if (!m) return `rgba(132, 255, 78, ${a})`;
  return `rgba(${parseInt(m[1], 16)}, ${parseInt(m[2], 16)}, ${parseInt(m[3], 16)}, ${a})`;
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
    ctx.fillStyle = "#22C55E";
    ctx.fill(ICON_SPORE_DISH);
    for (const [cx, cy, r, c] of [[38.2, 23.8, 3.1, "#84FF4E"], [47.4, 28.4, 2.5, "#4ADE80"], [45.2, 16.4, 1.5, "#2DD4BF"]]) {
      ctx.fillStyle = c;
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

function measurePillW(ctx, label, minW = 76, icon = null) {
  ctx.font = `700 11px ${FONT}`;
  const iconExtra = icon ? 20 : 0;
  return Math.max(minW, Math.ceil(ctx.measureText(label).width) + 26 + iconExtra);
}

// Flow-wrap a row of pills within maxW; returns { boxes: [{x,y,w,h,item}], height }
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

function drawPill(ctx, api, x, y, w, h, label, { active = false, color = PAL.acid, icon = null, onTap }) {
  const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
  const hovered = Boolean(onTap) && ptr.x >= x && ptr.x <= x + w && ptr.y >= y && ptr.y <= y + h;
  const pressed = hovered && ptr.down;
  const dy = pressed ? 1 : 0;

  ctx.save();
  if (hovered) {
    ctx.shadowColor = hexRgba(color, 0.45);
    ctx.shadowBlur = pressed ? 4 : 12;
  }
  rrect(ctx, x, y + dy, w, h, 4);
  ctx.fillStyle = pressed
    ? hexRgba(color, 0.30)
    : hovered
      ? hexRgba(color, active ? 0.26 : 0.18)
      : active
        ? hexRgba(color, 0.14)
        : "rgba(15, 23, 34, 0.85)";
  ctx.fill();
  ctx.strokeStyle = hovered || active ? color : PAL.lineMuted;
  ctx.lineWidth = hovered ? 1.5 : 1;
  ctx.stroke();
  ctx.restore();

  ctx.save();
  ctx.beginPath();
  ctx.rect(x + 6, y + dy, Math.max(0, w - 12), h);
  ctx.clip();
  const fg = hovered ? PAL.ink : active ? color : PAL.sub;
  ctx.fillStyle = fg;
  ctx.font = `700 11px ${FONT}`;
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

function drawReactor(ctx, box, t) {
  const cx = box.x + box.w / 2;
  const cy = box.y + box.h / 2;
  const rad = Math.min(box.w, box.h) * 0.34;
  const accent = app.tainted ? PAL.crimson : app.flashColor;

  rrect(ctx, box.x, box.y, box.w, box.h, 6);
  ctx.fillStyle = "rgba(6, 10, 16, 0.9)";
  ctx.fill();
  ctx.strokeStyle = app.tainted ? "rgba(255, 59, 92, 0.55)" : PAL.line;
  ctx.lineWidth = 1;
  ctx.stroke();

  const g = ctx.createRadialGradient(cx, cy, 8, cx, cy, rad * 1.45);
  g.addColorStop(0, app.tainted ? "rgba(255,59,92,0.22)" : "rgba(132,255,78,0.16)");
  g.addColorStop(1, "rgba(0,0,0,0)");
  ctx.fillStyle = g;
  ctx.fillRect(box.x, box.y, box.w, box.h);

  ctx.save();
  ctx.strokeStyle = app.tainted ? "rgba(255, 59, 92, 0.5)" : "rgba(132, 255, 78, 0.32)";
  ctx.setLineDash([5, 5]);
  ctx.lineDashOffset = -t * 22;
  ctx.beginPath();
  ctx.arc(cx, cy, rad, 0, Math.PI * 2);
  ctx.stroke();

  ctx.setLineDash([2, 4]);
  ctx.lineDashOffset = t * 14;
  ctx.strokeStyle = app.tainted ? PAL.crimson : "rgba(192, 132, 252, 0.45)";
  ctx.beginPath();
  ctx.arc(cx, cy, rad * 0.62, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  const dtPulse = t - app.pulseAt;
  if (dtPulse >= 0 && dtPulse < 1.1) {
    const pr = rad * (0.35 + dtPulse * 0.85);
    ctx.strokeStyle = accent;
    ctx.globalAlpha = Math.max(0, 1 - dtPulse / 1.1);
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(cx, cy, pr, 0, Math.PI * 2);
    ctx.stroke();
    ctx.globalAlpha = 1;
    ctx.lineWidth = 1;
  }

  const angle0 = t * (app.tainted ? 0.35 : 0.75);
  app.nodes.forEach((name, i) => {
    const a = angle0 + (i * Math.PI * 2) / app.nodes.length;
    const nx = cx + Math.cos(a) * rad;
    const ny = cy + Math.sin(a) * rad;

    ctx.save();
    ctx.strokeStyle = app.tainted ? "rgba(255,59,92,0.22)" : "rgba(132,255,78,0.16)";
    ctx.setLineDash([2, 3]);
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(nx, ny);
    ctx.stroke();
    ctx.restore();

    ctx.fillStyle = app.tainted ? PAL.crimson : i === 4 ? PAL.nova : accent;
    ctx.beginPath();
    ctx.arc(nx, ny, 5, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = PAL.ink;
    ctx.font = `700 10px ${FONT}`;
    ctx.textAlign = "center";
    ctx.textBaseline = "bottom";
    ctx.fillText(name, nx, ny - 10);
  });

  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillStyle = app.tainted ? PAL.crimson : PAL.acid;
  ctx.font = `900 28px ${FONT}`;
  ctx.fillText("699 B", cx, cy - 9);
  ctx.fillStyle = app.tainted ? PAL.crimson : PAL.nova;
  ctx.font = `700 10px ${FONT}`;
  ctx.fillText(app.tainted ? "EGRESS SEALED (-EPERM)" : "5 CAP PRIMITIVES", cx, cy + 16);
  ctx.textAlign = "left";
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
    if (dt > 0) {
      app.fpsAcc += 1 / dt;
      app.fpsN++;
      if (app.fpsN >= 15) { app.fps = Math.round(app.fpsAcc / app.fpsN); app.fpsAcc = 0; app.fpsN = 0; }
    }

    if (app.demo) {
      if (!app.demoStart) app.demoStart = t;
      const elapsed = (t - app.demoStart) % 18;
      const beat = elapsed < 4.5 ? 0 : elapsed < 9.0 ? 1 : elapsed < 14.5 ? 2 : 3;
      if (beat !== app.demoBeat) {
        app.demoBeat = beat;
        if (beat === 0) { rebootIsolate(t); runProbe("copy", t); app.qsTab = "mcp"; }
        else if (beat === 1) { runProbe("shadow", t); }
        else if (beat === 2) { runProbe("exfil", t); }
        else if (beat === 3) { app.qsTab = "mcp"; }
      }
    }

    // Background + subtle cosmic radial washes
    ctx.fillStyle = PAL.void;
    ctx.fillRect(0, 0, w, h);
    const g1 = ctx.createRadialGradient(w * 0.14, 0, 20, w * 0.14, 0, 520);
    g1.addColorStop(0, "rgba(132,255,78,0.10)");
    g1.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g1;
    ctx.fillRect(0, 0, w, h);
    const g2 = ctx.createRadialGradient(w * 0.9, h * 0.15, 20, w * 0.9, h * 0.15, 480);
    g2.addColorStop(0, app.tainted ? "rgba(255,59,92,0.14)" : "rgba(192,132,252,0.12)");
    g2.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g2;
    ctx.fillRect(0, 0, w, h);

    const sideMargin = w < 640 ? 20 : 40;
    const maxW = Math.min(960, Math.max(300, w - sideMargin * 2));
    const ox = Math.floor((w - maxW) / 2);
    const innerW = maxW - S.pad * 2;
    const narrow = maxW < 720;

    // Pre-measure dynamic heights so NOTHING ever clips or crowds!
    const qsTabItems = Object.entries(QUICKSTART).map(([k, v]) => ({ k, label: v.label }));
    const qsTabLay = layoutPills(ctx, qsTabItems, 0, 0, innerW);
    ctx.font = `600 11.5px ${FONT}`;
    const qsMetaH = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, 0, 0, innerW, 18, { draw: false }).height;
    const qsCodeH = qsTokens[app.qsTab].length * S.codeLineH + S.codePad * 2;
    const qsPanelH = S.pad + 26 + S.innerGap + qsTabLay.height + S.innerGap + qsMetaH + S.innerGap + qsCodeH + S.pad;

    ctx.font = `400 11.5px ${FONT}`;
    const benchFramingH = drawTextWrap(ctx, BENCH_FRAMING, 0, 0, innerW, 18, { draw: false }).height;
    const compactTable = innerW < 700;
    const benchRowH = compactTable ? 58 : 34;
    const benchHeadH = compactTable ? 0 : 26;
    const benchTableH = benchHeadH + BENCH_ROWS.length * benchRowH;
    ctx.font = `600 11px ${FONT}`;
    const benchTakeawayH = drawTextWrap(ctx, BENCH_TAKEAWAY, 0, 0, innerW - 28, 17, { draw: false }).height + 20;

    const langTabItems = Object.entries(LANGS).map(([k, v]) => ({ k, label: v.label }));
    const langTabLay = layoutPills(ctx, langTabItems, 0, 0, innerW);
    ctx.font = `600 11.5px ${FONT}`;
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

    // Probe panel dynamic height
    const stackProbes = innerW < 640;
    const probeBtnRowH = stackProbes ? 3 * 36 + 2 * 10 : 36;
    ctx.font = `500 11.5px ${FONT}`;
    let traceInnerH = 0;
    for (const line of app.trace) {
      traceInnerH += drawTextWrap(ctx, line, 0, 0, innerW - 32, 20, { draw: false }).height + 4;
    }
    const traceBoxH = Math.max(110, traceInnerH + 28);
    const probeHeadH = narrow ? 46 : 26;
    const probePanelH = S.pad + probeHeadH + S.innerGap + probeBtnRowH + S.innerGap + traceBoxH + S.pad;

    // Hero dynamic height
    const heroColW = narrow ? maxW : Math.floor((maxW - S.cardGap) * (1.35 / 2.35));
    ctx.font = `400 13px ${FONT}`;
    const heroCopyText = "699-byte capability-native Plan 9 Wasm kernel + zero-dep MCP sandbox. Touch .env and network egress slams shut (-EPERM) for the life of the isolate.";
    const heroDescH = drawTextWrap(ctx, heroCopyText, 0, 0, heroColW - 8, 21, { draw: false }).height;
    const heroPills = [
      { label: "llms.txt", url: "llms.txt", color: PAL.nova, same: true },
      { label: "SKILL.md", url: "SKILL.md", color: PAL.nova, same: true },
      { label: "cap-os.mjs", url: "runtime/cap-os.mjs", color: PAL.acid, same: true },
    ];
    const heroPillLay = layoutPills(ctx, heroPills, 0, 0, heroColW, 32, 10);
    const titleH = narrow ? 96 : 120;
    const heroCopyH = Math.max(264, 24 + titleH + 14 + heroDescH + 22 + heroPillLay.height + 8);

    const hudH = narrow ? 84 : 52;

    const tree = col(
      { gap: S.sectionGap, pad: [S.pagePadY, 0, S.pagePadBottom, 0] },
      { id: "hud", h: hudH },
      row(
        { gap: S.cardGap, stackBelow: 720 },
        { id: "heroCopy", grow: 1.35, h: heroCopyH },
        { id: "reactor", grow: 1, h: Math.max(264, heroCopyH) }
      ),
      row(
        { gap: S.cardGap, stackBelow: 620 },
        { id: "mSize", grow: 1, h: 112 },
        { id: "mCompile", grow: 1, h: 112 },
        { id: "mTests", grow: 1, h: 112 }
      ),
      { id: "quickstart", h: qsPanelH },
      { id: "probes", h: probePanelH },
      { id: "arena", h: arenaPanelH },
      { id: "footer", h: 40 }
    );

    const lay = solveLayout(tree, { x: ox, y: 0, w: maxW });
    app.maxScroll = Math.max(0, lay.height - h + 24);
    app.scrollY = Math.max(0, Math.min(app.maxScroll, app.scrollY));
    const sy = app.scrollY;
    const B = (id) => {
      const r = lay.byId[id];
      return { x: r.x, y: r.y - sy, w: r.w, h: r.h };
    };

    // --- HUD BAR ---
    {
      const b = B("hud");
      rrect(ctx, b.x, b.y, b.w, b.h, 6);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      ctx.fillStyle = PAL.acid;
      ctx.font = `700 11px ${FONT}`;
      ctx.textBaseline = "middle";
      ctx.fillText(
        `CAP-OS // COSMIC · ABI v2 · ${app.fps} FPS`,
        b.x + S.pad,
        narrow ? b.y + 22 : b.y + b.h / 2
      );

      const demoLabel = app.demo ? "STOP DEMO" : "AUTO-DEMO";
      const hudBtns = [
        { label: "Spore Repo", icon: "spore", color: PAL.acid, onTap: () => openLink("https://spore.customer0.dev/acoyfellow/cap-os") },
        { label: "GitHub", icon: "github", color: PAL.sub, onTap: () => openLink("https://github.com/acoyfellow/cap-os") },
        {
          label: demoLabel, active: app.demo, color: PAL.solar,
          onTap: () => {
            app.demo = !app.demo;
            app.demoStart = t;
            app.demoBeat = -1;
            if (!app.demo) rebootIsolate(t);
          },
        },
      ];
      if (narrow) {
        const hl = layoutPills(ctx, hudBtns, b.x + S.pad, b.y + 42, b.w - S.pad * 2, 28, 8);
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

    // --- HERO COPY ---
    {
      const b = B("heroCopy");
      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.solar;
      ctx.font = `700 11px ${FONT}`;
      ctx.fillText("COSMIC CANVAS · CAPABILITY MICROKERNEL", b.x, b.y + 4);

      ctx.fillStyle = PAL.ink;
      ctx.font = `900 ${narrow ? 32 : 42}px ${FONT}`;
      ctx.fillText("KILL THE", b.x, b.y + 28);
      ctx.fillStyle = PAL.acid;
      ctx.fillText("300 SYSCALLS", b.x, b.y + (narrow ? 66 : 78));

      ctx.fillStyle = PAL.sub;
      ctx.font = `400 13px ${FONT}`;
      const descY = b.y + (narrow ? 114 : 138);
      const dm = drawTextWrap(ctx, heroCopyText, b.x, descY, b.w - 8, 21);

      const pl = layoutPills(ctx, heroPills, b.x, descY + dm.height + 22, b.w, 32, 10);
      for (const p of pl.boxes) {
        drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
          color: p.item.color,
          onTap: () => openLink(p.item.url, p.item.same),
        });
      }
    }

    // --- ORBITAL REACTOR ---
    drawReactor(ctx, B("reactor"), t);

    // --- METRICS ---
    const metrics = [
      ["mSize", "ZIG / C KERNEL (GZIP-9)", "699–707 B", "vs 1,784,360 B Linux", PAL.acid],
      ["mCompile", "V8 WASM COMPILE", "~1.0 ms", "cold · 0.03 ms warm", PAL.nova],
      ["mTests", "CONFORMANCE + MCP", "121 / 121", "116 Kernel/Gate + 5 Runtime", PAL.solar],
    ];
    for (const [id, k, v, sub, colr] of metrics) {
      const b = B(id);
      rrect(ctx, b.x, b.y, b.w, b.h, 6);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      ctx.fillStyle = colr;
      ctx.fillRect(b.x + 1, b.y + 1, b.w - 2, 2);

      ctx.save();
      ctx.beginPath();
      ctx.rect(b.x + S.pad, b.y, b.w - S.pad * 2, b.h);
      ctx.clip();
      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.dim;
      ctx.font = `700 10.5px ${FONT}`;
      ctx.fillText(k, b.x + S.pad, b.y + 20);
      ctx.fillStyle = colr;
      ctx.font = `900 24px ${FONT}`;
      ctx.fillText(v, b.x + S.pad, b.y + 42);
      ctx.fillStyle = PAL.dim;
      ctx.font = `400 11px ${FONT}`;
      ctx.fillText(sub, b.x + S.pad, b.y + 78);
      ctx.restore();
    }

    // --- POINT YOUR AGENT HERE (QUICKSTART) ---
    {
      const b = B("quickstart");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      rrect(ctx, b.x, b.y, b.w, b.h, 6);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      let y = b.y + S.pad;
      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("POINT YOUR AGENT HERE", ix, y + 4);

      const copyTxt = t < app.copiedUntil ? "COPIED" : "COPY SNIPPET";
      const cw = measurePillW(ctx, copyTxt, 112);
      drawPill(ctx, api, ix + iw - cw, y - 2, cw, 28, copyTxt, {
        active: true,
        color: PAL.acid,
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
          color: PAL.acid,
          onTap: () => { app.qsTab = p.item.k; },
        });
      }
      y += tl.height + S.innerGap;

      ctx.fillStyle = PAL.solar;
      ctx.font = `600 11.5px ${FONT}`;
      const mm = drawTextWrap(ctx, QUICKSTART[app.qsTab].meta, ix, y, iw, 18);
      y += mm.height + S.innerGap;

      const cb = { x: ix, y, w: iw, h: qsCodeH };
      rrect(ctx, cb.x, cb.y, cb.w, cb.h, 4);
      ctx.fillStyle = CODE_PAL.bg;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      drawCode(ctx, qsTokens[app.qsTab], cb, {
        font: `500 11.5px ${FONT}`,
        lineH: S.codeLineH,
        pad: S.codePad,
        pal: CODE_PAL,
      });
    }

    // --- INTERACTIVE CAPABILITY REACTOR PROBES ---
    {
      const b = B("probes");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      rrect(ctx, b.x, b.y, b.w, b.h, 6);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = app.tainted ? "rgba(255,59,92,0.5)" : PAL.line;
      ctx.stroke();

      let y = b.y + S.pad;
      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("INTERACTIVE CAPABILITY REACTOR", ix, y + 4);

      const badge = app.tainted ? "ISOLATE: TAINTED (NET LOCKED)" : "ISOLATE: CLEAN";
      ctx.fillStyle = app.tainted ? PAL.crimson : PAL.acid;
      ctx.font = `700 11px ${FONT}`;
      if (narrow) {
        ctx.fillText(badge, ix, y + 26);
        if (app.tainted) {
          drawPill(ctx, api, ix + iw - 92, y + 18, 92, 26, "REBOOT", {
            color: PAL.solar,
            onTap: () => rebootIsolate(t),
          });
        }
      } else {
        ctx.textAlign = "right";
        ctx.fillText(badge, ix + iw - (app.tainted ? 104 : 0), y + 6);
        ctx.textAlign = "left";
        if (app.tainted) {
          drawPill(ctx, api, ix + iw - 92, y - 2, 92, 28, "REBOOT", {
            color: PAL.solar,
            onTap: () => rebootIsolate(t),
          });
        }
      }
      y += probeHeadH + S.innerGap;

      const btns = [
        ["copy", "1. COPY HELLO → OUT", PAL.acid],
        ["shadow", "2. READ /etc/shadow", PAL.solar],
        ["exfil", "3. EXFIL SECRET → NET (net=0)", PAL.crimson],
      ];
      if (stackProbes) {
        btns.forEach(([k, label, colr], i) => {
          drawPill(ctx, api, ix, y + i * 46, iw, 36, label, {
            active: app.probe === k,
            color: colr,
            onTap: () => runProbe(k, t),
          });
        });
      } else {
        const bw = (iw - 20) / 3;
        btns.forEach(([k, label, colr], i) => {
          drawPill(ctx, api, ix + i * (bw + 10), y, bw, 36, label, {
            active: app.probe === k,
            color: colr,
            onTap: () => runProbe(k, t),
          });
        });
      }
      y += probeBtnRowH + S.innerGap;

      const tb = { x: ix, y, w: iw, h: traceBoxH };
      rrect(ctx, tb.x, tb.y, tb.w, tb.h, 4);
      ctx.fillStyle = "#030508";
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();

      ctx.font = `500 11.5px ${FONT}`;
      ctx.fillStyle = app.tainted ? "#fda4af" : "#b9f8a0";
      ctx.textBaseline = "top";
      let ty = tb.y + 14;
      for (const line of app.trace) {
        const lm = drawTextWrap(ctx, line, tb.x + 16, ty, tb.w - 32, 20);
        ty += lm.height + 4;
      }
    }

    // --- 4-LANGUAGE CAPABILITY BENCHMARK ---
    {
      const b = B("arena");
      const ix = b.x + S.pad;
      const iw = b.w - S.pad * 2;
      const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
      rrect(ctx, b.x, b.y, b.w, b.h, 6);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      let y = b.y + S.pad;
      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("4-LANGUAGE CAPABILITY BENCHMARK · WHY & RESULTS", ix, y + 4);
      y += 26 + S.innerGap;

      // Framing paragraph
      ctx.fillStyle = PAL.sub;
      ctx.font = `400 11.5px ${FONT}`;
      const fm = drawTextWrap(ctx, BENCH_FRAMING, ix, y, iw, 18);
      y += fm.height + S.innerGap;

      // Benchmark table container
      rrect(ctx, ix, y, iw, benchTableH, 4);
      ctx.fillStyle = "#060a10";
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();

      if (!compactTable) {
        const cols = [
          { label: "TARGET", x: 12, w: iw * 0.21 },
          { label: "ROLE", x: iw * 0.22, w: iw * 0.22 },
          { label: "RAW → GZ", x: iw * 0.45, w: iw * 0.14 },
          { label: "VS LINUX", x: iw * 0.60, w: iw * 0.13 },
          { label: "LATENCY", x: iw * 0.74, w: iw * 0.11 },
          { label: "PROOF / TESTS", x: iw * 0.85, w: iw * 0.14 },
        ];
        ctx.fillStyle = "rgba(132, 255, 78, 0.06)";
        ctx.fillRect(ix + 1, y + 1, iw - 2, benchHeadH - 1);
        ctx.fillStyle = PAL.dim;
        ctx.font = `700 9.5px ${FONT}`;
        ctx.textBaseline = "middle";
        for (const c of cols) ctx.fillText(c.label, ix + c.x, y + benchHeadH / 2);
        let ry = y + benchHeadH;
        for (const r of BENCH_ROWS) {
          const clickable = Boolean(r.key);
          const selected = clickable && app.langTab === r.key;
          const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
          if (selected || hovered) {
            ctx.fillStyle = selected ? hexRgba(r.color, 0.14) : hexRgba(r.color, 0.08);
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          }
          ctx.fillStyle = PAL.lineMuted;
          ctx.fillRect(ix, ry, iw, 1);
          if (selected) {
            ctx.fillStyle = r.color;
            ctx.fillRect(ix + 1, ry + 1, 3, benchRowH - 2);
          }
          ctx.font = `${selected ? 700 : 500} 10.5px ${FONT}`;
          ctx.textBaseline = "middle";
          const vals = [r.target, r.role, r.size, r.vsLinux, r.latency, r.proof];
          vals.forEach((txt, ci) => {
            ctx.save();
            ctx.beginPath();
            ctx.rect(ix + cols[ci].x, ry, cols[ci].w - 6, benchRowH);
            ctx.clip();
            ctx.fillStyle = ci === 0 ? (selected || hovered ? PAL.ink : r.color) : ci === 2 ? r.color : PAL.sub;
            ctx.fillText(txt, ix + cols[ci].x, ry + benchRowH / 2);
            ctx.restore();
          });
          if (clickable) {
            api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
          }
          ry += benchRowH;
        }
      } else {
        // Compact stacked cards for narrow viewports (zero horizontal clipping)
        let ry = y;
        for (const r of BENCH_ROWS) {
          const clickable = Boolean(r.key);
          const selected = clickable && app.langTab === r.key;
          const hovered = clickable && ptr.x >= ix && ptr.x <= ix + iw && ptr.y >= ry && ptr.y <= ry + benchRowH;
          if (selected || hovered) {
            ctx.fillStyle = selected ? hexRgba(r.color, 0.14) : hexRgba(r.color, 0.08);
            ctx.fillRect(ix + 1, ry, iw - 2, benchRowH);
          }
          if (ry > y) {
            ctx.fillStyle = PAL.lineMuted;
            ctx.fillRect(ix, ry, iw, 1);
          }
          if (selected) {
            ctx.fillStyle = r.color;
            ctx.fillRect(ix + 1, ry + 1, 3, benchRowH - 2);
          }
          ctx.textBaseline = "top";
          ctx.font = `700 11px ${FONT}`;
          ctx.fillStyle = selected || hovered ? PAL.ink : r.color;
          ctx.fillText(r.target, ix + 12, ry + 10);
          ctx.textAlign = "right";
          ctx.fillStyle = r.color;
          ctx.fillText(r.size, ix + iw - 12, ry + 10);
          ctx.textAlign = "left";
          ctx.font = `400 10px ${FONT}`;
          ctx.fillStyle = PAL.sub;
          ctx.fillText(`${r.vsLinux} · ${r.latency} · ${r.proof}`, ix + 12, ry + 32, iw - 24);
          if (clickable) {
            api.region({ x: ix, y: ry, w: iw, h: benchRowH, onTap: () => { app.langTab = r.key; } });
          }
          ry += benchRowH;
        }
      }
      y += benchTableH + S.innerGap;

      // Key Findings takeaway bar
      rrect(ctx, ix, y, iw, benchTakeawayH, 4);
      ctx.fillStyle = "rgba(132, 255, 78, 0.08)";
      ctx.fill();
      ctx.strokeStyle = "rgba(132, 255, 78, 0.35)";
      ctx.stroke();
      ctx.fillStyle = PAL.acid;
      ctx.fillRect(ix, y + 1, 3, benchTakeawayH - 2);
      ctx.fillStyle = PAL.ink;
      ctx.font = `600 11px ${FONT}`;
      ctx.textBaseline = "top";
      drawTextWrap(ctx, BENCH_TAKEAWAY, ix + 14, y + 10, iw - 28, 17);
      y += benchTakeawayH + S.innerGap + 6;

      // Inspectable source tabs + code block backing each benchmark row
      const tl = layoutPills(ctx, langTabItems, ix, y, iw);
      for (const p of tl.boxes) {
        drawPill(ctx, api, p.x, p.y, p.w, p.h, p.item.label, {
          active: app.langTab === p.item.k,
          color: PAL.nova,
          onTap: () => { app.langTab = p.item.k; },
        });
      }
      y += tl.height + S.innerGap;

      ctx.fillStyle = PAL.solar;
      ctx.font = `600 11.5px ${FONT}`;
      const mm = drawTextWrap(ctx, LANGS[app.langTab].meta, ix, y, iw, 18);
      y += mm.height + S.innerGap;

      const cb = { x: ix, y, w: iw, h: langCodeH };
      rrect(ctx, cb.x, cb.y, cb.w, cb.h, 4);
      ctx.fillStyle = CODE_PAL.bg;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      drawCode(ctx, langTokens[app.langTab], cb, {
        font: `500 11.5px ${FONT}`,
        lineH: S.codeLineH,
        pad: S.codePad,
        pal: CODE_PAL,
      });
    }

    // --- FOOTER ---
    {
      const b = B("footer");
      ctx.fillStyle = PAL.dim;
      ctx.font = `600 11px ${FONT}`;
      ctx.textBaseline = "top";
      drawTextWrap(
        ctx,
        "RENDERED 100% ON CANVAS BY @acoyfellow/cosmic · OBEL MONO (SIL OFL 1.1) · SPORE + GITHUB",
        b.x,
        b.y + 4,
        b.w,
        18
      );
    }
  },
});

document.fonts?.ready.then(() => cosmic.wake("fonts"));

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
    fps: app.fps,
  }),
  probe: (k) => { runProbe(k); cosmic.wake("agent"); return window.__cosmic.state(); },
  rebootIsolate: () => { rebootIsolate(); cosmic.wake("agent"); return window.__cosmic.state(); },
  setQs: (k) => { if (QUICKSTART[k]) app.qsTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setLang: (k) => { if (LANGS[k]) app.langTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setDemo: (v) => { app.demo = Boolean(v); app.demoStart = 0; app.demoBeat = -1; cosmic.wake("agent"); return window.__cosmic.state(); },
  scrollTo: (y) => { app.scrollY = Math.max(0, Math.min(app.maxScroll, Number(y) || 0)); cosmic.wake("agent"); return app.scrollY; },
};
