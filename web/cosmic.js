// cosmic — a tiny zero-dependency canvas layout + rendering kit.
// Every export is self-contained so the Worker can ship it verbatim to the browser
// via Function.prototype.toString().

// Zero-dep syntax highlighter (tokenize → drawCode with a line-number gutter).
export { tokenize, drawCode, syntaxTheme } from './syntax.js';

/** Horizontal container. row(props?, ...children). Auto-stacks to a column below props.stackBelow px. */
export function row(props, ...children) {
  if (props && (props.type === 'row' || props.type === 'col' || props.type === 'box' || Array.isArray(props))) {
    children.unshift(props);
    props = {};
  }
  return { type: 'row', props: props || {}, children: children.flat().filter(Boolean) };
}

/** Vertical container. col(props?, ...children). Leaves are plain objects: { id, w?, h?, grow?, draw? }. */
export function col(props, ...children) {
  if (props && (props.type === 'row' || props.type === 'col' || props.type === 'box' || Array.isArray(props))) {
    children.unshift(props);
    props = {};
  }
  return { type: 'col', props: props || {}, children: children.flat().filter(Boolean) };
}

/**
 * Solve a row/col tree into absolute rects.
 * Returns { rects: [{ id, x, y, w, h, node, dir }], width, height }.
 * Sizes: fixed w/h, `grow` share of remaining space, function h(w) for content-measured leaves.
 * Rows with `stackBelow` become columns when the available width is below that value.
 */
export function solveLayout(root, box) {
  const rects = [];
  const num = (v, d) => (typeof v === 'number' && isFinite(v) ? v : d);
  function pad(p) {
    const v = p.pad;
    if (Array.isArray(v)) return { t: num(v[0], 0), r: num(v[1], 0), b: num(v[2], v[0] || 0), l: num(v[3], v[1] || 0) };
    const n = num(v, 0);
    return { t: n, r: n, b: n, l: n };
  }
  function measureH(node, w) {
    const p = node.props || node;
    if (typeof p.h === 'function') return num(p.h(w), 0);
    if (node.type === 'row' || node.type === 'col') {
      const dir = resolveDir(node, w);
      const pd = pad(p);
      const iw = Math.max(0, w - pd.l - pd.r);
      const gap = num(p.gap, 0);
      const kids = node.children || [];
      if (typeof p.h === 'number') return p.h;
      if (dir === 'col') {
        let s = 0;
        kids.forEach((k, i) => { s += measureH(k, crossW(k, iw)) + (i ? gap : 0); });
        return s + pd.t + pd.b;
      }
      const widths = mainSizes(kids, iw, gap, 'w');
      let m = 0;
      kids.forEach((k, i) => { m = Math.max(m, measureH(k, widths[i])); });
      return m + pd.t + pd.b;
    }
    return num(p.h, num(p.minH, 0));
  }
  function crossW(k, iw) {
    const p = k.props || k;
    return typeof p.w === 'number' ? Math.min(p.w, iw) : iw;
  }
  function resolveDir(node, w) {
    const p = node.props || {};
    if (node.type === 'row' && typeof p.stackBelow === 'number' && w < p.stackBelow) return 'col';
    return node.type === 'row' ? 'row' : 'col';
  }
  function mainSizes(kids, avail, gap, key) {
    const sizes = new Array(kids.length).fill(0);
    let fixed = 0;
    let grow = 0;
    kids.forEach((k, i) => {
      const p = k.props || k;
      if (typeof p[key] === 'number') { sizes[i] = p[key]; fixed += p[key]; }
      else grow += num(p.grow, 1);
    });
    const rest = Math.max(0, avail - fixed - gap * Math.max(0, kids.length - 1));
    kids.forEach((k, i) => {
      const p = k.props || k;
      if (typeof p[key] !== 'number') sizes[i] = grow ? (rest * num(p.grow, 1)) / grow : 0;
    });
    return sizes;
  }
  function place(node, x, y, w, h) {
    const p = node.props || node;
    const isBox = node.type !== 'row' && node.type !== 'col';
    const dir = isBox ? 'box' : resolveDir(node, w);
    rects.push({ id: p.id || null, x, y, w, h, node, dir });
    if (isBox) return;
    const pd = pad(p);
    const ix = x + pd.l;
    const iy = y + pd.t;
    const iw = Math.max(0, w - pd.l - pd.r);
    const ih = Math.max(0, h - pd.t - pd.b);
    const gap = num(p.gap, 0);
    const kids = node.children || [];
    if (dir === 'row') {
      const ws = mainSizes(kids, iw, gap, 'w');
      let cx = ix;
      kids.forEach((k, i) => {
        const kp = k.props || k;
        const kh = typeof kp.h === 'number' ? kp.h : (p.align === 'start' ? measureH(k, ws[i]) : ih);
        place(k, cx, iy, ws[i], kh);
        cx += ws[i] + gap;
      });
    } else {
      const hs = kids.map((k) => measureH(k, crossW(k, iw)));
      const g = kids.reduce((a, k) => a + num((k.props || k).grow, 0), 0);
      const extra = ih - hs.reduce((a, b) => a + b, 0) - gap * Math.max(0, kids.length - 1);
      if (g > 0 && extra > 0 && isFinite(extra)) {
        kids.forEach((k, i) => { const kp = k.props || k; if (typeof kp.h !== 'number') hs[i] += (extra * num(kp.grow, 0)) / g; });
      }
      let cy = iy;
      kids.forEach((k, i) => {
        const kw = crossW(k, iw);
        const off = p.align === 'center' ? (iw - kw) / 2 : 0;
        place(k, ix + off, cy, kw, hs[i]);
        cy += hs[i] + gap;
      });
    }
  }
  const w = num(box && box.w, 0);
  const h = box && typeof box.h === 'number' ? box.h : measureH(root, w);
  place(root, num(box && box.x, 0), num(box && box.y, 0), w, h);
  const height = rects.reduce((m, r) => Math.max(m, r.y + r.h), 0);
  return { rects, width: w, height, byId: Object.fromEntries(rects.filter((r) => r.id).map((r) => [r.id, r])) };
}

/**
 * Word-wrap text onto a 2D context (or anything with measureText). Pass draw:false to only measure.
 * Returns { lines: string[], height, width }.
 */
export function drawTextWrap(ctx, text, x, y, maxW, lineH, opts) {
  const o = opts || {};
  const out = [];
  const paras = String(text == null ? '' : text).split('\n');
  for (const para of paras) {
    const words = para.split(/\s+/).filter(Boolean);
    if (!words.length) { out.push(''); continue; }
    let line = '';
    for (const word of words) {
      const test = line ? line + ' ' + word : word;
      if (line && ctx.measureText(test).width > maxW) { out.push(line); line = word; }
      else line = test;
    }
    if (line) out.push(line);
  }
  const lines = o.maxLines && out.length > o.maxLines ? out.slice(0, o.maxLines) : out;
  let width = 0;
  lines.forEach((ln, i) => {
    width = Math.max(width, ctx.measureText(ln).width);
    if (o.draw !== false && ctx.fillText) ctx.fillText(ln, x, y + i * lineH);
  });
  return { lines, height: lines.length * lineH, width };
}

/** Parse a tiny inline-markdown subset into spans: **bold** → { s, b: true }, `code` → { s, code: true }, else { s }. */
export function parseInline(src) {
  const s = String(src == null ? '' : src);
  const out = [];
  let i = 0, buf = '';
  const flush = () => { if (buf) { out.push({ s: buf }); buf = ''; } };
  while (i < s.length) {
    if (s[i] === '`') {
      const j = s.indexOf('`', i + 1);
      if (j > i + 1) { flush(); out.push({ s: s.slice(i + 1, j), code: true }); i = j + 1; continue; }
    }
    if (s[i] === '*' && s[i + 1] === '*') {
      const j = s.indexOf('**', i + 2);
      if (j > i + 2) { flush(); out.push({ s: s.slice(i + 2, j), b: true }); i = j + 2; continue; }
    }
    buf += s[i++];
  }
  flush();
  return out;
}

/**
 * Word-wrap mixed inline spans ([{ s, b?, code? }]) into lines no wider than maxW.
 * Breaks at whitespace; any unbroken run wider than the box (SHA-256 hashes, long URLs) is
 * hard-broken by character via binary search, so nothing ever overflows the clip rect.
 * opts: { fonts: { plain, bold, code }, lineH, codePad, cache (Map of measured widths) }.
 * Returns { lines: [{ runs: [{ s, st, x, w, font }], w }], height, width, lineH }.
 */
export function layoutRich(ctx, spans, maxW, opts) {
  const o = opts || {};
  const fonts = o.fonts || {};
  const fPlain = fonts.plain || ctx.font, fBold = fonts.bold || fPlain, fCode = fonts.code || fPlain;
  const lh = o.lineH || 20, pad = o.codePad == null ? 4 : o.codePad, cache = o.cache;
  const W = Math.max(1, maxW);
  let curFont = null;
  const meas = (f, str, keep) => {
    const key = keep && cache ? f + '\u0001' + str : null;
    if (key) { const v = cache.get(key); if (v !== undefined) return v; }
    if (curFont !== f) { ctx.font = f; curFont = f; }
    const w = ctx.measureText(str).width;
    if (key) { if (cache.size > 4000) cache.clear(); cache.set(key, w); }
    return w;
  };
  const lines = [];
  let line = { runs: [], w: 0 }, x = 0, gap = 0;
  const brk = () => { line.w = x; lines.push(line); line = { runs: [], w: 0 }; x = 0; gap = 0; };
  const place = (str, st, f, w, ex) => {
    const rx = line.runs.length ? x + gap : 0;
    line.runs.push({ s: str, st, x: rx, w: w + ex, font: f });
    x = rx + w + ex; gap = 0;
  };
  const list = spans || [];
  for (let si = 0; si < list.length; si++) {
    const sp = list[si];
    const st = sp.code ? 'code' : sp.b ? 'bold' : 'plain';
    const f = st === 'code' ? fCode : st === 'bold' ? fBold : fPlain;
    const ex = st === 'code' ? pad * 2 : 0;
    const parts = String(sp.s == null ? '' : sp.s).split(/(\s+)/);
    for (let pi = 0; pi < parts.length; pi++) {
      const part = parts[pi];
      if (!part) continue;
      if (!part.trim()) {
        if (part.indexOf('\n') !== -1) brk();
        else if (line.runs.length) gap = meas(f, ' ', true);
        continue;
      }
      const w = meas(f, part, true);
      const g = line.runs.length ? gap : 0;
      if (x + g + w + ex <= W) { place(part, st, f, w, ex); continue; }
      if (w + ex <= W) { brk(); place(part, st, f, w, ex); continue; }
      // unbroken run wider than the box (SHA-256, long URL): hard-break by character
      let rest = part;
      while (rest) {
        const g2 = line.runs.length ? gap : 0;
        const avail = W - x - g2 - ex;
        let lo = 0, hi = rest.length;
        while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (meas(f, rest.slice(0, mid), false) <= avail) lo = mid; else hi = mid - 1; }
        if (line.runs.length && lo < Math.min(6, rest.length)) { brk(); continue; }
        if (lo === 0) lo = 1;
        const piece = rest.slice(0, lo);
        place(piece, st, f, meas(f, piece, false), ex);
        rest = rest.slice(lo);
        if (rest) brk();
      }
    }
  }
  if (line.runs.length || !lines.length) brk();
  let width = 0;
  for (let i = 0; i < lines.length; i++) if (lines[i].w > width) width = lines[i].w;
  return { lines, height: lines.length * lh, width, lineH: lh };
}

/**
 * Paint a layoutRich() result at (x, y). Adjacent code runs share one rounded pill.
 * opts: { colors: { plain, bold, code, codeBg }, codePad, codeH }. Returns the painted height.
 */
export function drawRich(ctx, lay, x, y, opts) {
  const o = opts || {};
  const c = o.colors || {};
  const lh = lay.lineH || 20, pad = o.codePad == null ? 4 : o.codePad;
  const ph = Math.min(lh - 2, o.codeH || lh - 4);
  ctx.textBaseline = 'middle';
  for (let i = 0; i < lay.lines.length; i++) {
    const runs = lay.lines[i].runs, cy = y + i * lh + lh / 2;
    if (c.codeBg) {
      ctx.beginPath();
      for (let j = 0; j < runs.length; j++) {
        if (runs[j].st !== 'code') continue;
        let k = j;
        while (k + 1 < runs.length && runs[k + 1].st === 'code') k++;
        const x0 = x + runs[j].x, x1 = x + runs[k].x + runs[k].w;
        if (ctx.roundRect) ctx.roundRect(x0, cy - ph / 2, x1 - x0, ph, 4); else ctx.rect(x0, cy - ph / 2, x1 - x0, ph);
        j = k;
      }
      ctx.fillStyle = c.codeBg; ctx.fill();
    }
    for (let j = 0; j < runs.length; j++) {
      const r = runs[j];
      ctx.font = r.font; ctx.fillStyle = c[r.st] || c.plain || ctx.fillStyle;
      ctx.fillText(r.s, x + r.x + (r.st === 'code' ? pad : 0), cy);
    }
  }
  return lay.height;
}

/**
 * Mount a DPR-aware, resize-aware render loop on a canvas.
 * render(ctx, { w, h, t, dt, pointer, sleeping }) is called every frame; returns an api with hit-testing regions.
 * Damage-tracked idle sleep: pass idle(state) → true when nothing on screen can change by itself.
 * After settleFrames (default 3) idle frames the loop paints one last frame with state.sleeping = true
 * and stops scheduling requestAnimationFrame (0% CPU/GPU). Any pointer, wheel, key, touch, scroll,
 * resize or focus event — or api.wake() — restarts it on the next frame.
 */
export function createCosmic(canvas, options) {
  const o = options || {};
  const ctx = canvas.getContext('2d');
  const state = {
    w: 0, h: 0, dpr: 1, t: 0, dt: 0, pointer: { x: -1, y: -1, down: false }, regions: [], running: true,
    sleeping: false, autoSleep: typeof o.idle === 'function' && o.autoSleep !== false, idleFrames: 0, frames: 0, wakes: 0, sleeps: 0, wakeReason: 'boot',
  };
  const settle = Math.max(1, o.settleFrames || 3);
  let last = 0, raf = 0;
  const schedule = () => { if (!raf && state.running) raf = requestAnimationFrame(frame); };
  function wake(reason) {
    state.idleFrames = 0;
    if (state.sleeping) { state.sleeping = false; state.wakes++; state.wakeReason = String(reason || 'wake'); last = 0; }
    schedule();
    return true;
  }
  function resize() {
    const dpr = Math.min(3, (typeof devicePixelRatio === 'number' && devicePixelRatio) || 1);
    const r = canvas.getBoundingClientRect();
    state.w = r.width; state.h = r.height; state.dpr = dpr;
    canvas.width = Math.round(r.width * dpr);
    canvas.height = Math.round(r.height * dpr);
    if (o.onResize) o.onResize(state);
    wake('resize');
  }
  function hit(x, y) {
    for (let i = state.regions.length - 1; i >= 0; i--) {
      const g = state.regions[i];
      if (x >= g.x && x <= g.x + g.w && y >= g.y && y <= g.y + g.h) return g;
    }
    return null;
  }
  function frame(ts) {
    raf = 0;
    if (!state.running) return;
    state.dt = last ? Math.min(0.1, (ts - last) / 1000) : 0;
    last = ts; state.t = ts / 1000;
    if (state.autoSleep && !state.pointer.down && o.idle(state)) state.idleFrames++; else state.idleFrames = 0;
    if (state.idleFrames >= settle) { state.sleeping = true; state.sleeps++; }
    state.regions.length = 0;
    ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);
    o.render(ctx, state, api);
    state.frames++;
    canvas.style.cursor = hit(state.pointer.x, state.pointer.y) ? 'pointer' : 'default';
    if (!state.sleeping) schedule();
  }
  const pos = (e) => { const r = canvas.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  canvas.addEventListener('pointermove', (e) => { Object.assign(state.pointer, pos(e)); });
  canvas.addEventListener('pointerdown', (e) => { Object.assign(state.pointer, pos(e), { down: true }); wake('pointer'); });
  canvas.addEventListener('pointerup', (e) => {
    const p = pos(e); state.pointer.down = false;
    const g = hit(p.x, p.y);
    if (g && g.onTap) g.onTap(p, e);
    wake('tap');
  });
  canvas.addEventListener('pointercancel', () => { state.pointer.down = false; });
  const wakers = ['pointerdown', 'pointermove', 'wheel', 'keydown', 'touchstart', 'touchmove', 'scroll', 'focusin', 'input'];
  wakers.forEach((ev) => addEventListener(ev, () => wake(ev), { passive: true, capture: true }));
  if (typeof document !== 'undefined') document.addEventListener('visibilitychange', () => { if (!document.hidden) wake('visible'); });
  const api = {
    ctx, state, resize, hit, wake,
    region(r) { state.regions.push(r); return r; },
    setAutoSleep(on) { state.autoSleep = !!on && typeof o.idle === 'function'; wake('mode'); return state.autoSleep; },
    stop() { state.running = false; },
  };
  addEventListener('resize', resize);
  resize();
  schedule();
  return api;
}

/**
 * Single-source scene compiler. One declarative spec
 *   { id, role, label, value?, render?, actions: { name: { label?, description?, params?, read?, tap?, tool?, domId?, run? } } }
 * compiles into (a) canvas layout leaves + hit-test regions (node(), tag(), regions()),
 * (b) an sr-only ARIA mirror descriptor (aria → ariaHTML() / ariaMount()), and
 * (c) WebMCP / window.__cosmic tool definitions (tools) — so UI, ARIA and agent tools cannot drift.
 * params use JSON-schema fields (type, enum, minimum, maximum, maxLength) plus UI hints
 * (label, optional, multiline, domId, autocomplete, default) that are stripped from inputSchema.
 */
export function defineModule(spec) {
  const s = spec || {};
  if (typeof s.id !== 'string' || !/^[a-z][a-z0-9-]*$/.test(s.id)) throw new Error('defineModule: id must be kebab-case, got ' + s.id);
  if (typeof s.role !== 'string' || !s.role) throw new Error('defineModule(' + s.id + '): role is required');
  if (typeof s.label !== 'string' || !s.label) throw new Error('defineModule(' + s.id + '): label is required');
  const SCHEMA = ['type', 'enum', 'minimum', 'maximum', 'maxLength', 'description'];
  const acts = s.actions || {};
  const actions = Object.keys(acts).map((name) => {
    if (!/^[a-z][a-z0-9_]*$/.test(name)) throw new Error('defineModule(' + s.id + '): bad action name ' + name);
    const a = acts[name] || {};
    const params = a.params || {};
    const properties = {};
    const required = [];
    for (const k of Object.keys(params)) {
      const p = params[k] || {};
      const clean = {};
      for (const f of SCHEMA) if (p[f] !== undefined) clean[f] = p[f];
      if (!clean.type) clean.type = Array.isArray(p.enum) ? 'string' : 'string';
      properties[k] = clean;
      if (!p.optional) required.push(k);
    }
    return {
      name, module: s.id, key: s.id + '.' + name, tool: a.tool || 'cosmic_' + name,
      label: a.label || name.replace(/_/g, ' '), description: a.description || s.label + ': ' + name.replace(/_/g, ' '),
      params, properties, required, read: !!a.read, tap: !!a.tap, domId: a.domId || null,
      run: typeof a.run === 'function' ? a.run : null, current: typeof a.current === 'function' ? a.current : null,
    };
  });
  const tools = actions.map((a) => ({ name: a.tool, description: a.description, inputSchema: { type: 'object', properties: a.properties, required: a.required }, module: s.id, action: a.name }));
  // ---- ARIA descriptor: one control per action, keyed data-module-action="<id>.<action>" ----
  const control = (a) => {
    const base = { 'data-module-action': a.key };
    const keys = Object.keys(a.params);
    if (a.read) return { tag: 'p', attrs: { ...base, 'data-read': 'true', 'data-tool': a.tool }, text: a.label + ' — agent tool ' + a.tool + ': ' + a.description };
    if (!keys.length) return { tag: 'button', attrs: { ...base, type: 'button', id: a.domId, 'data-tool': a.tool }, text: a.label };
    if (keys.length === 1 && Array.isArray(a.params[keys[0]].enum)) {
      const k = keys[0], p = a.params[k];
      return {
        tag: 'div', attrs: { role: 'group', 'aria-label': a.label, id: a.domId, 'data-tool': a.tool },
        children: p.enum.map((v) => ({ tag: 'button', attrs: { ...base, type: 'button', 'data-param': k, 'data-arg': String(v), ...(s.role === 'navigation' ? { 'aria-current': p.default === v ? 'true' : null } : { 'aria-pressed': String(p.default === v) }) }, text: String(v).toUpperCase() })),
      };
    }
    if (keys.length === 1 && a.params[keys[0]].type === 'number') {
      const k = keys[0], p = a.params[k], id = a.domId || 'm-' + s.id + '-' + k;
      const lo = p.minimum == null ? 0 : p.minimum, hi = p.maximum == null ? 100 : p.maximum;
      const v = p.default == null ? lo : p.default;
      return {
        tag: 'div', attrs: { 'data-tool': a.tool },
        children: [
          { tag: 'label', attrs: { for: id }, text: a.label },
          { tag: 'input', attrs: { ...base, id, type: 'range', min: String(lo), max: String(hi), step: '1', value: String(v), 'data-param': k } },
          { tag: 'output', attrs: { id: id + '-out', for: id }, text: String(v) },
        ],
      };
    }
    const kids = [];
    for (const k of keys) {
      const p = a.params[k], id = p.domId || 'm-' + s.id + '-' + k;
      kids.push({ tag: 'label', attrs: { for: id }, text: p.label || k });
      const at = { id, name: k, maxlength: p.maxLength == null ? null : String(p.maxLength), autocomplete: p.autocomplete || null, required: p.optional ? null : '' };
      kids.push(p.multiline ? { tag: 'textarea', attrs: { ...at, rows: '3' }, text: '' } : { tag: 'input', attrs: { ...at, type: 'text' } });
    }
    kids.push({ tag: 'button', attrs: { type: 'submit' }, text: a.label });
    return { tag: 'form', attrs: { ...base, id: a.domId, 'aria-label': a.label, 'data-tool': a.tool }, children: kids };
  };
  const nav = s.role === 'navigation';
  const aria = {
    tag: nav ? 'nav' : 'div',
    attrs: { 'data-module': s.id, role: nav ? null : s.role, 'aria-label': s.label },
    children: actions.map(control),
  };
  // ---- canvas metadata: tag a layout subtree / build a leaf, derive hit regions ----
  const tapAction = actions.find((a) => a.tap && a.run);
  const meta = { module: s.id, role: s.role, label: s.label };
  function tag(node) {
    const walk = (n) => {
      if (!n || typeof n !== 'object') return;
      const p = n.props || n;
      if (p.module == null) { p.module = s.id; p.moduleRole = s.role; p.moduleLabel = s.label; }
      (n.children || []).forEach(walk);
    };
    walk(node);
    const p = node.props || node;
    p.module = s.id; p.moduleRole = s.role; p.moduleLabel = s.label;
    return node;
  }
  function node(props) {
    const p = props || {};
    const leaf = { id: p.id || s.id, ...p, module: s.id, moduleRole: s.role, moduleLabel: s.label };
    if (!leaf.draw && typeof s.render === 'function') leaf.draw = s.render;
    if (!leaf.onTap && tapAction) leaf.onTap = (pt, e) => tapAction.run({ x: pt.x, y: pt.y }, e);
    return leaf;
  }
  function regions(r) {
    const extra = typeof s.hit === 'function' ? s.hit(r) || [] : [];
    const out = [{ ...meta, id: s.id, x: r.x, y: r.y, w: r.w, h: r.h, onTap: tapAction ? (pt, e) => tapAction.run({ x: pt.x, y: pt.y }, e) : null }];
    for (const g of extra) out.push({ ...meta, ...g });
    return out;
  }
  function run(name, args) {
    const a = actions.find((x) => x.name === name || x.tool === name);
    if (!a) throw new Error('module ' + s.id + ' has no action ' + name);
    if (!a.run) throw new Error('module ' + s.id + ': action ' + name + ' is not bound');
    return a.run(args || {});
  }
  return {
    id: s.id, role: s.role, label: s.label, render: typeof s.render === 'function' ? s.render : null,
    value() { return typeof s.value === 'function' ? s.value() : s.value; },
    actions, tools, aria, node, tag, regions, run,
  };
}

/**
 * Join defineModule() outputs into one scene: unique module ids + tool names (throws on drift),
 * a flat tools list for WebMCP, and act(name, args) accepting a tool name or "<module>.<action>".
 */
export function compileScene(modules) {
  const mods = (modules || []).slice();
  const byId = {}, byTool = {}, byKey = {};
  for (const m of mods) {
    if (byId[m.id]) throw new Error('compileScene: duplicate module ' + m.id);
    byId[m.id] = m;
    for (const a of m.actions) {
      if (byTool[a.tool]) throw new Error('compileScene: duplicate tool ' + a.tool + ' (' + byTool[a.tool].key + ', ' + a.key + ')');
      byTool[a.tool] = a; byKey[a.key] = a;
    }
  }
  const tools = [];
  for (const m of mods) for (const t of m.tools) tools.push(t);
  function find(name) { return byTool[name] || byKey[name] || null; }
  function act(name, args) {
    const a = find(name);
    if (!a) throw new Error('unknown action ' + name);
    if (!a.run) throw new Error('action ' + a.key + ' is not bound');
    return a.run(args || {});
  }
  return { modules: mods, byId, byTool, byKey, tools, find, act };
}

/** Serialize an ARIA descriptor (from defineModule().aria) to HTML. Null attributes are omitted. */
export function ariaHTML(desc) {
  const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const VOID = { input: 1, br: 1, img: 1, meta: 1 };
  const out = (d) => {
    if (d == null) return '';
    if (typeof d === 'string') return esc(d);
    const at = d.attrs || {};
    let s = '<' + d.tag;
    for (const k of Object.keys(at)) { const v = at[k]; if (v == null || v === false) continue; s += ' ' + k + (v === '' || v === true ? '' : '="' + esc(v) + '"'); }
    s += '>';
    if (VOID[d.tag]) return s;
    if (d.text != null) s += esc(d.text);
    for (const c of d.children || []) s += out(c);
    return s + '</' + d.tag + '>';
  };
  return out(desc);
}

/** Build live DOM from an ARIA descriptor (client mirror). */
export function ariaMount(desc, doc) {
  const D = doc || document;
  const make = (d) => {
    if (typeof d === 'string') return D.createTextNode(d);
    const el = D.createElement(d.tag);
    const at = d.attrs || {};
    for (const k of Object.keys(at)) { const v = at[k]; if (v == null || v === false) continue; el.setAttribute(k, v === true ? '' : String(v)); }
    if (d.text != null) el.textContent = d.text;
    for (const c of d.children || []) el.appendChild(make(c));
    return el;
  };
  return make(desc);
}

/**
 * Sync live module state into its mounted ARIA nodes: enum buttons get aria-pressed (aria-current in
 * navigation modules) from action.current(), range inputs get value + aria-valuetext.
 */
export function ariaSync(mod, root) {
  if (!root) return;
  for (const a of mod.actions) {
    if (!a.current) continue;
    const cur = a.current();
    const nodes = root.querySelectorAll('[data-module-action="' + a.key + '"]');
    nodes.forEach((el) => {
      if (el.dataset && el.dataset.arg != null) {
        const on = String(cur) === el.dataset.arg;
        if (mod.role === 'navigation') { if (on) el.setAttribute('aria-current', 'true'); else el.removeAttribute('aria-current'); }
        else el.setAttribute('aria-pressed', String(on));
      } else if (el.type === 'range') {
        if (String(el.value) !== String(cur)) el.value = cur;
      }
    });
  }
}

/**
 * Offscreen bitmap tile cache for static / heavy cards. A tile is keyed by
 * (moduleId, round(w), round(h), theme, contentVersion); a miss paints once into an
 * OffscreenCanvas (or <canvas>) and every later frame composites with one drawImage() —
 * zero fillText() calls. fillText calls are counted per tile so stats report what was saved.
 * opts: { max = 40, maxPixels = 4e6, create(w, h) → canvas }.
 */
export function createTileCache(opts) {
  const o = opts || {};
  const max = o.max || 40, maxPixels = o.maxPixels || 4e6;
  const make = o.create || ((w, h) => {
    if (typeof OffscreenCanvas === 'function') return new OffscreenCanvas(w, h);
    const c = document.createElement('canvas'); c.width = w; c.height = h; return c;
  });
  const tiles = new Map();
  const stats = { hits: 0, misses: 0, bypass: 0, evictions: 0, painted: 0, saved: 0, frame: { hits: 0, misses: 0, saved: 0, painted: 0 } };
  const key = (id, w, h, theme, version) => id + '|' + Math.round(w) + '|' + Math.round(h) + '|' + theme + '|' + (version == null ? 0 : version);
  function counted(c, paint) {
    let n = 0;
    const own = Object.prototype.hasOwnProperty.call(c, 'fillText');
    const ft = c.fillText;
    c.fillText = function () { n++; return ft.apply(c, arguments); };
    try { paint(c); } finally { if (own) c.fillText = ft; else delete c.fillText; }
    return n;
  }
  function get(k, w, h, dpr, pad, paint) {
    let t = tiles.get(k);
    if (t) {
      tiles.delete(k); tiles.set(k, t);
      stats.hits++; stats.frame.hits++; stats.saved += t.fillText; stats.frame.saved += t.fillText;
      return t;
    }
    const d = dpr || 1, p = pad || 0;
    const pw = Math.max(1, Math.ceil((w + p * 2) * d)), ph = Math.max(1, Math.ceil((h + p * 2) * d));
    if (pw * ph > maxPixels) return null;
    const canvas = make(pw, ph);
    const c = canvas.getContext('2d');
    if (c.setTransform) c.setTransform(d, 0, 0, d, p * d, p * d);
    const n = counted(c, paint);
    t = { key: k, canvas, w, h, pad: p, fillText: n };
    tiles.set(k, t);
    while (tiles.size > max) { const first = tiles.keys().next().value; tiles.delete(first); stats.evictions++; }
    stats.misses++; stats.frame.misses++; stats.painted += n; stats.frame.painted += n;
    return t;
  }
  /**
   * Composite a cached card at rect r. paint(tileCtx, origin) must draw the card with its top-left at
   * origin {x, y} (tile-local, already offset by pad). Falls back to painting live when the tile is too big.
   */
  function draw(ctx, id, r, theme, version, dpr, paint, pad) {
    const p = pad == null ? 4 : pad;
    const t = get(key(id, r.w, r.h, theme, version), r.w, r.h, dpr, p, (c) => paint(c));
    if (!t) { stats.bypass++; const n = counted(ctx, (c) => { c.save(); c.translate(r.x, r.y); paint(c); c.restore(); }); stats.frame.painted += n; return false; }
    ctx.drawImage(t.canvas, r.x - t.pad, r.y - t.pad, r.w + t.pad * 2, r.h + t.pad * 2);
    return true;
  }
  function frame() { const f = stats.frame; f.hits = 0; f.misses = 0; f.saved = 0; f.painted = 0; }
  function hitRate() { const n = stats.hits + stats.misses; return n ? stats.hits / n : 0; }
  return {
    key, get, draw, frame, hitRate, stats, tiles,
    get size() { return tiles.size; },
    invalidate(prefix) { let n = 0; for (const k of Array.from(tiles.keys())) if (!prefix || k.startsWith(prefix)) { tiles.delete(k); n++; } return n; },
  };
}

/** Project a page-space rect to a fixed-position translate3d() for a DOM overlay. */
export function projectRect(r, scrollY, scale) {
  const s = scale || 1;
  return 'translate3d(' + (+r.x).toFixed(2) + 'px,' + (r.y - (scrollY || 0)).toFixed(2) + 'px,0)' + (s !== 1 ? ' scale(' + s.toFixed(4) + ')' : '');
}

/**
 * Instant DOM promotion for canvas-drawn form fields. While idle/morphing the field is pure canvas;
 * promote(key, rect, scrollY) moves a real native <input>/<textarea> over the field's projected rect
 * (translate3d) and focuses it — native dictation, selection, autofill, IME and keyboard. place()
 * keeps it glued to the rect each frame; demote(reason) writes the value back and hides it.
 * opts: { elements: { key: el }, read(key) → value, write(key, value), onPromote?, onDemote? }.
 */
export function createPromoter(opts) {
  const o = opts || {};
  const st = { active: null, transform: '', size: '', promotions: 0, demotions: 0, last: null };
  const el = (k) => (o.elements || {})[k] || null;
  function place(r, scrollY) {
    const e = el(st.active);
    if (!e || !r) return false;
    // same math as projectRect(); inlined so the function serializes standalone (bundlers may rename siblings)
    const tf = 'translate3d(' + (+r.x).toFixed(2) + 'px,' + (r.y - (scrollY || 0)).toFixed(2) + 'px,0)';
    if (tf !== st.transform) { e.style.transform = tf; st.transform = tf; }
    const size = Math.round(r.w) + 'x' + Math.round(r.h);
    if (size !== st.size) { e.style.width = Math.round(r.w) + 'px'; e.style.height = Math.round(r.h) + 'px'; st.size = size; }
    return true;
  }
  function promote(key, r, scrollY) {
    const e = el(key);
    if (!e || !r) return null;
    if (st.active === key) { place(r, scrollY); return e; }
    if (st.active) demote('switch');
    const v = o.read ? o.read(key) : '';
    e.value = v == null ? '' : String(v);
    st.active = key; st.transform = ''; st.size = ''; st.promotions++;
    place(r, scrollY);
    if (e.classList) e.classList.add('on');
    e.style.visibility = 'visible';
    if (o.onPromote) o.onPromote(key, e);
    if (e.focus) { try { e.focus({ preventScroll: true }); } catch (err) { e.focus(); } }
    return e;
  }
  function sync() {
    const e = el(st.active);
    if (!e) return null;
    if (o.write) o.write(st.active, e.value);
    return e.value;
  }
  function demote(reason) {
    if (!st.active) return null;
    const key = st.active, e = el(key);
    sync();
    st.active = null; st.demotions++; st.transform = ''; st.size = '';
    st.last = { key, value: e ? e.value : '', reason: String(reason || 'demote') };
    if (e) {
      if (e.classList) e.classList.remove('on');
      e.style.visibility = 'hidden';
      e.style.transform = 'translate3d(-9999px,0,0)';
      if (typeof document !== 'undefined' && document.activeElement === e && e.blur) e.blur();
    }
    if (o.onDemote) o.onDemote(key, st.last.reason);
    return st.last;
  }
  return { state: st, promote, demote, place, sync, get active() { return st.active; } };
}
