// cap-os homepage — built on @acoyfellow/cosmic (canvas-native layout, zero dependencies)
// Triple dogfood: cap-os + cosmic + Obel Mono + Spore.
import { row, col, solveLayout, drawTextWrap, createCosmic, tokenize, drawCode } from "./cosmic.js";

const FONT = '"Obel Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
const PAL = {
  void: "#040609",
  panel: "rgba(9, 14, 21, 0.92)",
  panelHi: "rgba(14, 22, 32, 0.96)",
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
    label: "Zero v0.12",
    lang: "rust",
    meta: "zero/cap_gate.hex · 54 B x86-64 · hand-written asm (zero/cap_gate.s) · 262,282 inputs · 3/3 PASS",
    code: `// fail-closed gate leaf — rdi = [held:8 | needed:8 | tainted:1 | is_net:1 | rsv:46=0]
// 48 89 f8 48 c1 e8 12 75 27  -> shr rax, 18 ; jnz .eacces  (reserved bits)
// 89 f8 c1 e8 08 0f b6 c8     -> ecx = needed ; test ecx, ecx ; jz .eacces
// 89 fa 21 ca 39 ca 75 13     -> (held & needed) == needed
// 89 f8 c1 e8 10 83 f8 03     -> (tainted && is_net) ? -1 (EPERM) : 0 (ALLOW)
// 31 c0 c3 | b8 ff ff ff ff c3 | b8 f3 ff ff ff c3`,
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
    "[ready] tap any syscall probe below (or AUTO-DEMO) to watch taint enforcement live.",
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

function rrect(ctx, x, y, w, h, r = 4) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

function hexRgba(hex, a) {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex || "");
  if (!m) return `rgba(132, 255, 78, ${a})`;
  return `rgba(${parseInt(m[1], 16)}, ${parseInt(m[2], 16)}, ${parseInt(m[3], 16)}, ${a})`;
}

function drawPill(ctx, api, x, y, w, h, label, { active = false, color = PAL.acid, onTap }) {
  const ptr = api.state?.pointer || { x: -1, y: -1, down: false };
  const hovered = Boolean(onTap) && ptr.x >= x && ptr.x <= x + w && ptr.y >= y && ptr.y <= y + h;
  const pressed = hovered && ptr.down;
  const dy = pressed ? 1 : 0;

  ctx.save();
  if (hovered) {
    ctx.shadowColor = hexRgba(color, 0.45);
    ctx.shadowBlur = pressed ? 4 : 12;
  }
  rrect(ctx, x, y + dy, w, h, 3);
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

  ctx.fillStyle = hovered ? PAL.ink : active ? color : PAL.sub;
  ctx.font = `700 11px ${FONT}`;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(label, x + w / 2, y + dy + h / 2 + 0.5);
  ctx.textAlign = "left";
  if (onTap) api.region({ x, y, w, h, onTap });
}

function drawReactor(ctx, box, t) {
  const cx = box.x + box.w / 2;
  const cy = box.y + box.h / 2;
  const rad = Math.min(box.w, box.h) * 0.36;
  const accent = app.tainted ? PAL.crimson : app.flashColor;

  // Panel backdrop
  rrect(ctx, box.x, box.y, box.w, box.h, 4);
  ctx.fillStyle = "rgba(6, 10, 16, 0.9)";
  ctx.fill();
  ctx.strokeStyle = app.tainted ? "rgba(255, 59, 92, 0.55)" : PAL.line;
  ctx.lineWidth = 1;
  ctx.stroke();

  // Ambient glow
  const g = ctx.createRadialGradient(cx, cy, 8, cx, cy, rad * 1.45);
  g.addColorStop(0, app.tainted ? "rgba(255,59,92,0.22)" : "rgba(132,255,78,0.16)");
  g.addColorStop(1, "rgba(0,0,0,0)");
  ctx.fillStyle = g;
  ctx.fillRect(box.x, box.y, box.w, box.h);

  // Outer dashed Sentinel-style orbit
  ctx.save();
  ctx.strokeStyle = app.tainted ? "rgba(255, 59, 92, 0.5)" : "rgba(132, 255, 78, 0.32)";
  ctx.setLineDash([5, 5]);
  ctx.lineDashOffset = -t * 22;
  ctx.beginPath();
  ctx.arc(cx, cy, rad, 0, Math.PI * 2);
  ctx.stroke();

  // Inner shield ring
  ctx.setLineDash([2, 4]);
  ctx.lineDashOffset = t * 14;
  ctx.strokeStyle = app.tainted ? PAL.crimson : "rgba(192, 132, 252, 0.45)";
  ctx.beginPath();
  ctx.arc(cx, cy, rad * 0.62, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  // Pulse wave on probe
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

  // 5 orbiting capability nodes + trajectory rays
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
    ctx.fillText(name, nx, ny - 9);
  });

  // Core readout
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillStyle = app.tainted ? PAL.crimson : PAL.acid;
  ctx.font = `900 28px ${FONT}`;
  ctx.fillText("699 B", cx, cy - 8);
  ctx.fillStyle = app.tainted ? PAL.crimson : PAL.nova;
  ctx.font = `700 10px ${FONT}`;
  ctx.fillText(app.tainted ? "EGRESS SEALED (-EPERM)" : "5 CAP PRIMITIVES", cx, cy + 16);
  ctx.textAlign = "left";
}

const canvas = document.getElementById("cosmic");
canvas.addEventListener("pointerleave", () => {
  if (cosmic?.state?.pointer) { cosmic.state.pointer.x = -1; cosmic.state.pointer.y = -1; cosmic.state.pointer.down = false; }
});

// Smooth wheel + touch scrolling inside the canvas-native page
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

    // Choreographed AUTO-DEMO loop (18s cycle for live video recording)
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

    // Background + cosmic radial washes
    ctx.fillStyle = PAL.void;
    ctx.fillRect(0, 0, w, h);
    const g1 = ctx.createRadialGradient(w * 0.14, 0, 20, w * 0.14, 0, 520);
    g1.addColorStop(0, "rgba(132,255,78,0.12)");
    g1.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g1;
    ctx.fillRect(0, 0, w, h);
    const g2 = ctx.createRadialGradient(w * 0.9, h * 0.15, 20, w * 0.9, h * 0.15, 480);
    g2.addColorStop(0, app.tainted ? "rgba(255,59,92,0.16)" : "rgba(192,132,252,0.14)");
    g2.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g2;
    ctx.fillRect(0, 0, w, h);

    const maxW = Math.min(980, w - 32);
    const ox = Math.floor((w - maxW) / 2);
    const narrow = maxW < 700;

    // Layout tree solved by @acoyfellow/cosmic
    const tree = col(
      { gap: 14, pad: [16, 0, 48, 0] },
      { id: "hud", h: narrow ? 56 : 40 },
      row(
        { gap: 16, stackBelow: 720 },
        { id: "heroCopy", grow: 1.35, h: narrow ? 220 : 250 },
        { id: "reactor", grow: 1, h: 250 }
      ),
      row(
        { gap: 12, stackBelow: 600 },
        { id: "mSize", grow: 1, h: 88 },
        { id: "mCompile", grow: 1, h: 88 },
        { id: "mTests", grow: 1, h: 88 }
      ),
      { id: "quickstart", h: 255 },
      { id: "probes", h: narrow ? 295 : 230 },
      { id: "arena", h: 285 },
      { id: "footer", h: 36 }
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
      rrect(ctx, b.x, b.y, b.w, b.h, 4);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      ctx.fillStyle = PAL.acid;
      ctx.font = `700 11px ${FONT}`;
      ctx.textBaseline = "middle";
      ctx.fillText(`CAP-OS // COSMIC · ABI v2 · ${app.fps} FPS`, b.x + 12, b.y + (narrow ? 16 : b.h / 2));

      const demoLabel = app.demo ? "STOP DEMO" : "AUTO-DEMO";
      const rx = b.x + b.w - 10;
      const py = b.y + (narrow ? 28 : 8);
      drawPill(ctx, api, rx - 94, py, 94, 24, demoLabel, {
        active: app.demo,
        color: PAL.solar,
        onTap: () => {
          app.demo = !app.demo;
          app.demoStart = t;
          app.demoBeat = -1;
          if (!app.demo) rebootIsolate(t);
        },
      });
      drawPill(ctx, api, rx - 186, py, 84, 24, "GitHub", {
        onTap: () => openLink("https://github.com/acoyfellow/cap-os"),
      });
      drawPill(ctx, api, rx - 294, py, 100, 24, "Spore Repo", {
        color: PAL.acid,
        onTap: () => openLink("https://spore.customer0.dev/acoyfellow/cap-os"),
      });
    }

    // --- HERO COPY ---
    {
      const b = B("heroCopy");
      ctx.fillStyle = PAL.solar;
      ctx.font = `700 11px ${FONT}`;
      ctx.textBaseline = "top";
      ctx.fillText("COSMIC CANVAS · CAPABILITY MICROKERNEL", b.x, b.y + 8);

      ctx.fillStyle = PAL.ink;
      ctx.font = `900 ${narrow ? 30 : 42}px ${FONT}`;
      ctx.fillText("KILL THE", b.x, b.y + 28);
      ctx.fillStyle = PAL.acid;
      ctx.fillText("300 SYSCALLS", b.x, b.y + (narrow ? 62 : 76));

      ctx.fillStyle = PAL.sub;
      ctx.font = `400 13px ${FONT}`;
      drawTextWrap(
        ctx,
        "699-byte capability-native Plan 9 Wasm kernel + zero-dep MCP sandbox. Touch .env and network egress slams shut (-EPERM) for the life of the isolate.",
        b.x,
        b.y + (narrow ? 104 : 132),
        b.w - 8,
        19
      );

      const ly = b.y + b.h - 32;
      drawPill(ctx, api, b.x, ly, 92, 28, "llms.txt", {
        color: PAL.nova,
        onTap: () => openLink("llms.txt", true),
      });
      drawPill(ctx, api, b.x + 100, ly, 92, 28, "SKILL.md", {
        color: PAL.nova,
        onTap: () => openLink("SKILL.md", true),
      });
      drawPill(ctx, api, b.x + 200, ly, 128, 28, "cap-os.mjs", {
        color: PAL.acid,
        onTap: () => openLink("runtime/cap-os.mjs", true),
      });
    }

    // --- ORBITAL REACTOR ---
    drawReactor(ctx, B("reactor"), t);

    // --- METRICS ---
    const metrics = [
      ["mSize", "ZIG / C KERNEL (GZIP-9)", "699–707 B", "vs 1,784,360 B Linux", PAL.acid],
      ["mCompile", "V8 WASM COMPILE", "~1.0 ms", "cold · 0.03 ms warm · node v26", PAL.nova],
      ["mTests", "CONFORMANCE + MCP", "118 / 118", "113 Kernel/Gate + 5 Runtime/MCP", PAL.solar],
    ];
    for (const [id, k, v, sub, colr] of metrics) {
      const b = B(id);
      rrect(ctx, b.x, b.y, b.w, b.h, 4);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      ctx.fillStyle = colr;
      ctx.fillRect(b.x, b.y, b.w, 2);

      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.dim;
      ctx.font = `700 10px ${FONT}`;
      ctx.fillText(k, b.x + 12, b.y + 12);
      ctx.fillStyle = colr;
      ctx.font = `900 22px ${FONT}`;
      ctx.fillText(v, b.x + 12, b.y + 30);
      ctx.fillStyle = PAL.dim;
      ctx.font = `400 11px ${FONT}`;
      ctx.fillText(sub, b.x + 12, b.y + 62);
    }

    // --- POINT YOUR AGENT HERE (QUICKSTART) ---
    {
      const b = B("quickstart");
      rrect(ctx, b.x, b.y, b.w, b.h, 4);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("POINT YOUR AGENT HERE", b.x + 14, b.y + 14);

      const copyTxt = t < app.copiedUntil ? "COPIED" : "COPY SNIPPET";
      drawPill(ctx, api, b.x + b.w - 122, b.y + 10, 108, 24, copyTxt, {
        active: true,
        color: PAL.acid,
        onTap: () => {
          navigator.clipboard?.writeText(QUICKSTART[app.qsTab].code).catch(() => {});
          app.copiedUntil = t + 1.5;
        },
      });

      let tx = b.x + 14;
      for (const [k, v] of Object.entries(QUICKSTART)) {
        const tw = Math.max(88, v.label.length * 7.4 + 18);
        drawPill(ctx, api, tx, b.y + 42, tw, 24, v.label, {
          active: app.qsTab === k,
          color: PAL.acid,
          onTap: () => { app.qsTab = k; },
        });
        tx += tw + 8;
      }

      ctx.fillStyle = PAL.solar;
      ctx.font = `700 11px ${FONT}`;
      ctx.fillText(QUICKSTART[app.qsTab].meta, b.x + 14, b.y + 74);

      const cb = { x: b.x + 14, y: b.y + 96, w: b.w - 28, h: b.h - 110 };
      rrect(ctx, cb.x, cb.y, cb.w, cb.h, 3);
      ctx.fillStyle = CODE_PAL.bg;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      drawCode(ctx, qsTokens[app.qsTab], cb, { font: `500 11.5px ${FONT}`, lineH: 18, pad: 8, pal: CODE_PAL });
    }

    // --- INTERACTIVE CAPABILITY REACTOR PROBES ---
    {
      const b = B("probes");
      rrect(ctx, b.x, b.y, b.w, b.h, 4);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = app.tainted ? "rgba(255,59,92,0.5)" : PAL.line;
      ctx.stroke();

      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("INTERACTIVE CAPABILITY REACTOR", b.x + 14, b.y + 14);

      const badge = app.tainted ? "ISOLATE: TAINTED (NET LOCKED)" : "ISOLATE: CLEAN";
      ctx.fillStyle = app.tainted ? PAL.crimson : PAL.acid;
      ctx.font = `700 11px ${FONT}`;
      ctx.textAlign = "right";
      ctx.fillText(badge, b.x + b.w - (app.tainted ? 116 : 14), b.y + 16);
      ctx.textAlign = "left";

      if (app.tainted) {
        drawPill(ctx, api, b.x + b.w - 106, b.y + 10, 92, 24, "REBOOT", {
          color: PAL.solar,
          onTap: () => rebootIsolate(t),
        });
      }

      const btns = [
        ["copy", "1. COPY HELLO → OUT", PAL.acid],
        ["shadow", "2. READ /etc/shadow", PAL.solar],
        ["exfil", "3. EXFIL SECRET → NET (net=0)", PAL.crimson],
      ];
      const bw = narrow ? b.w - 28 : (b.w - 44) / 3;
      btns.forEach(([k, label, colr], i) => {
        const bx = narrow ? b.x + 14 : b.x + 14 + i * (bw + 8);
        const by = narrow ? b.y + 44 + i * 34 : b.y + 44;
        drawPill(ctx, api, bx, by, bw, 28, label, {
          active: app.probe === k,
          color: colr,
          onTap: () => runProbe(k, t),
        });
      });

      const ty = narrow ? b.y + 150 : b.y + 84;
      const tb = { x: b.x + 14, y: ty, w: b.w - 28, h: b.y + b.h - ty - 12 };
      rrect(ctx, tb.x, tb.y, tb.w, tb.h, 3);
      ctx.fillStyle = "#030508";
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();

      ctx.font = `500 11.5px ${FONT}`;
      ctx.fillStyle = app.tainted ? "#fda4af" : "#b9f8a0";
      ctx.textBaseline = "top";
      app.trace.forEach((line, i) => {
        ctx.fillText(line, tb.x + 10, tb.y + 10 + i * 20, tb.w - 20);
      });
    }

    // --- 4-LANGUAGE KERNEL ARENA ---
    {
      const b = B("arena");
      rrect(ctx, b.x, b.y, b.w, b.h, 4);
      ctx.fillStyle = PAL.panel;
      ctx.fill();
      ctx.strokeStyle = PAL.line;
      ctx.stroke();

      ctx.textBaseline = "top";
      ctx.fillStyle = PAL.ink;
      ctx.font = `800 13px ${FONT}`;
      ctx.fillText("4-LANGUAGE KERNEL ARENA · SAME 5-SYSCALL ABI", b.x + 14, b.y + 14);

      let tx = b.x + 14;
      for (const [k, v] of Object.entries(LANGS)) {
        const tw = Math.max(76, v.label.length * 7.4 + 18);
        drawPill(ctx, api, tx, b.y + 42, tw, 24, v.label, {
          active: app.langTab === k,
          color: PAL.nova,
          onTap: () => { app.langTab = k; },
        });
        tx += tw + 8;
      }

      ctx.fillStyle = PAL.solar;
      ctx.font = `700 11px ${FONT}`;
      ctx.fillText(LANGS[app.langTab].meta, b.x + 14, b.y + 74);

      const cb = { x: b.x + 14, y: b.y + 96, w: b.w - 28, h: b.h - 110 };
      rrect(ctx, cb.x, cb.y, cb.w, cb.h, 3);
      ctx.fillStyle = CODE_PAL.bg;
      ctx.fill();
      ctx.strokeStyle = PAL.lineMuted;
      ctx.stroke();
      drawCode(ctx, langTokens[app.langTab], cb, { font: `500 11.5px ${FONT}`, lineH: 18, pad: 8, pal: CODE_PAL });
    }

    // --- FOOTER ---
    {
      const b = B("footer");
      ctx.fillStyle = PAL.dim;
      ctx.font = `600 11px ${FONT}`;
      ctx.textBaseline = "middle";
      ctx.fillText("RENDERED 100% ON CANVAS BY @acoyfellow/cosmic · OBEL MONO (SIL OFL 1.1) · SPORE + GITHUB", b.x, b.y + b.h / 2);
    }
  },
});

document.fonts?.ready.then(() => cosmic.wake("fonts"));

// Agent-steerable surface (same pattern as cosmic.customer0.dev)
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
    fps: app.fps,
  }),
  probe: (k) => { runProbe(k); cosmic.wake("agent"); return window.__cosmic.state(); },
  rebootIsolate: () => { rebootIsolate(); cosmic.wake("agent"); return window.__cosmic.state(); },
  setQs: (k) => { if (QUICKSTART[k]) app.qsTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setLang: (k) => { if (LANGS[k]) app.langTab = k; cosmic.wake("agent"); return window.__cosmic.state(); },
  setDemo: (v) => { app.demo = Boolean(v); app.demoStart = 0; app.demoBeat = -1; cosmic.wake("agent"); return window.__cosmic.state(); },
  scrollTo: (y) => { app.scrollY = Math.max(0, Math.min(app.maxScroll, Number(y) || 0)); cosmic.wake("agent"); return app.scrollY; },
};
