// cosmic syntax — a zero-dependency, single-pass code tokenizer + canvas code renderer.
// Languages: JavaScript, TypeScript, JSON and Rust. Token kinds: keyword, string, number,
// comment, fn, type, punct, plain. Each export is self-contained (no cross references)
// so the Worker can inline it into the page via Function.prototype.toString().

/**
 * Tokenize source code in one pass. Returns an array of lines; each line is an array of
 * { k, s } tokens whose text concatenates back to the original line (tabs become 2 spaces).
 * lang: 'js' | 'ts' | 'json' | 'rust' (aliases: javascript, typescript, tsx, jsonc, rs).
 */
export function tokenize(src, lang) {
  const L = String(lang || 'js').toLowerCase();
  const rust = L === 'rust' || L === 'rs';
  const json = L === 'json' || L === 'jsonc';
  const ts = L === 'ts' || L === 'typescript' || L === 'tsx';
  const KW = rust
    ? ' as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while '
    : json ? ' true false null '
    : ' async await break case catch class const continue debugger default delete do else export extends false finally for from function get if import in instanceof let new null of return set static super switch this throw true try typeof undefined var void while with yield ' +
      (ts ? 'abstract as asserts declare enum implements infer interface is keyof namespace override private protected public readonly satisfies type unique ' : '');
  const TY = rust
    ? ' i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize f32 f64 bool char str '
    : ts ? ' string number boolean bigint symbol object any unknown never ' : '';
  const s = String(src == null ? '' : src).replace(/\r\n?/g, '\n').replace(/\t/g, '  ');
  const n = s.length;
  const lines = [[]];
  let cur = lines[0];
  // append s[a, b) as kind k, splitting at newlines and merging adjacent plain/punct runs
  function push(k, a, b) {
    let j = a;
    while (a < b) {
      while (j < b && s.charCodeAt(j) !== 10) j++;
      if (j > a) {
        const last = cur.length ? cur[cur.length - 1] : null;
        if (last && last.k === k && (k === 'plain' || k === 'punct')) last.s += s.slice(a, j);
        else cur.push({ k, s: s.slice(a, j) });
      }
      if (j < b) { cur = []; lines.push(cur); }
      a = ++j;
    }
  }
  const isId0 = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c > 127;
  const isId = (c) => isId0(c) || (c >= 48 && c <= 57);
  let i = 0, prev = '';
  while (i < n) {
    const c = s.charCodeAt(i), d = i + 1 < n ? s.charCodeAt(i + 1) : 0;
    let j = i + 1, k = 'punct';
    if (c === 32 || c === 10) {
      while (j < n && (s.charCodeAt(j) === 32 || s.charCodeAt(j) === 10)) j++;
      k = 'plain';
    } else if (c === 47 && d === 47) {
      j = s.indexOf('\n', i); if (j === -1) j = n; k = 'comment';
    } else if (c === 47 && d === 42) {
      j = s.indexOf('*/', i + 2); j = j === -1 ? n : j + 2; k = 'comment';
    } else if (c === 34 || (c === 39 && !rust) || (c === 96 && !rust && !json)) {
      while (j < n) {
        const e = s.charCodeAt(j);
        if (e === 92) { j += 2; continue; }
        if (e === 10 && c !== 96) break;
        j++;
        if (e === c) break;
      }
      if (j > n) j = n;
      k = 'string';
      if (json && c === 34) { let q = j; while (q < n && s.charCodeAt(q) === 32) q++; if (s.charCodeAt(q) === 58) k = 'fn'; }
    } else if (c === 39 && rust) {
      if (d === 92) { j = s.indexOf("'", i + 3); j = j === -1 ? n : j + 1; k = 'string'; }
      else if (i + 2 < n && s.charCodeAt(i + 2) === 39) { j = i + 3; k = 'string'; }
      else { while (j < n && isId(s.charCodeAt(j))) j++; k = 'type'; } // lifetime 'a
    } else if ((c >= 48 && c <= 57) || (c === 46 && d >= 48 && d <= 57 && s.charCodeAt(i - 1) !== 46)) {
      const hex = c === 48 && (d === 120 || d === 88);
      while (j < n) {
        const e = s.charCodeAt(j);
        if (isId(e) || (e === 46 && s.charCodeAt(j + 1) !== 46 && !isId0(s.charCodeAt(j + 1)))) { j++; continue; }
        if ((e === 43 || e === 45) && !hex && (s.charCodeAt(j - 1) | 32) === 101) { j++; continue; }
        break;
      }
      k = 'number';
    } else if (isId0(c)) {
      while (j < n && isId(s.charCodeAt(j))) j++;
      const w = s.slice(i, j);
      let q = j; while (q < n && s.charCodeAt(q) === 32) q++;
      const nx = s.charCodeAt(q);
      if (KW.indexOf(' ' + w + ' ') !== -1) k = 'keyword';
      else if (TY.indexOf(' ' + w + ' ') !== -1) k = 'type';
      else if (prev === 'fn' || prev === 'function') k = 'fn';
      else if (nx === 40 || (rust && nx === 33 && s.charCodeAt(q + 1) !== 61)) k = 'fn';
      else if (prev === 'class' || prev === 'struct' || prev === 'enum' || prev === 'interface' || prev === 'trait' || prev === 'type' || (c >= 65 && c <= 90)) k = 'type';
      else k = 'plain';
      prev = w;
      push(k, i, j); i = j; continue;
    }
    if (k !== 'plain') prev = '';
    push(k, i, j); i = j;
  }
  return lines;
}

/** Customer0 warm syntax palette for 'dark' (obsidian) or 'light' (paper) surfaces. */
export function syntaxTheme(theme) {
  return theme === 'light'
    ? { keyword: '#c25a07', string: '#8f5f0a', number: '#b5481f', comment: '#5f7050', fn: '#6b3a12', type: '#7d5a3a', punct: '#7a746e', plain: '#2b2825', gutter: '#f3f0ec', num: '#a8a29b', line: '#e6e1db' }
    : { keyword: '#f38020', string: '#e8b04b', number: '#f59e6b', comment: '#8a9a78', fn: '#f3d9b1', type: '#c9a37b', punct: '#8f8a84', plain: '#e7e2dc', gutter: '#171615', num: '#5e5a55', line: '#2c2a27' };
}

/**
 * Paint tokenized lines into box { x, y, w, h } with a line-number gutter, clipped to the box.
 * opts: { font (monospace), lineH, pal (syntaxTheme), scrollY, scrollX, pad }.
 * Only visible lines are drawn. Returns { contentH, contentW, gutterW, first, last }.
 */
export function drawCode(ctx, lines, box, opts) {
  const o = opts || {};
  const pal = o.pal || {};
  const lh = o.lineH || 20, pad = o.pad == null ? 10 : o.pad;
  const sy = Math.max(0, o.scrollY || 0), sx = Math.max(0, o.scrollX || 0);
  if (o.font) ctx.font = o.font;
  const cw = ctx.measureText('0').width;
  const gw = Math.ceil(cw * Math.max(2, String(lines.length).length) + pad * 2);
  let maxC = 0;
  for (let i = 0; i < lines.length; i++) { let c = 0; const t = lines[i]; for (let j = 0; j < t.length; j++) c += t[j].s.length; if (c > maxC) maxC = c; }
  ctx.save();
  ctx.beginPath(); ctx.rect(box.x, box.y, box.w, box.h); ctx.clip();
  if (pal.gutter) { ctx.fillStyle = pal.gutter; ctx.fillRect(box.x, box.y, gw, box.h); }
  if (pal.line) { ctx.fillStyle = pal.line; ctx.fillRect(box.x + gw, box.y, 1, box.h); }
  ctx.textBaseline = 'middle';
  const first = Math.max(0, Math.floor(sy / lh)), last = Math.min(lines.length, Math.ceil((sy + box.h) / lh));
  const x0 = box.x + gw + pad - sx, right = box.x + box.w;
  ctx.textAlign = 'left';
  ctx.save(); ctx.beginPath(); ctx.rect(box.x + gw + 1, box.y, box.w - gw - 1, box.h); ctx.clip();
  for (let i = first; i < last; i++) {
    const y = box.y + i * lh - sy + lh / 2;
    const t = lines[i];
    let x = x0;
    for (let j = 0; j < t.length && x < right; j++) {
      const tk = t[j], w = tk.s.length * cw;
      if (x + w > box.x + gw && (tk.k !== 'plain' || tk.s.trim())) { ctx.fillStyle = pal[tk.k] || pal.plain || '#ccc'; ctx.fillText(tk.s, x, y); }
      x += w;
    }
  }
  ctx.restore();
  ctx.textAlign = 'right'; ctx.fillStyle = pal.num || '#888';
  for (let i = first; i < last; i++) ctx.fillText(String(i + 1), box.x + gw - pad, box.y + i * lh - sy + lh / 2);
  ctx.textAlign = 'left';
  ctx.restore();
  return { contentH: lines.length * lh, contentW: gw + pad * 2 + maxC * cw, gutterW: gw, first, last };
}
