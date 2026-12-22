/**
 * cap-os destructive-command gate (zero dependencies, no Node builtins).
 *
 * A static pre-exec check. It lexes a shell command, resolves what it can (quotes, variables, braces,
 * literal echo/printf/base64 substitutions, heredocs, files written earlier in the same command), unwraps
 * launchers (sudo, env, ssh, sh -c, xargs, find -exec, docker exec, interpreters -c/-e), and reports any
 * command that would erase a disk or a system/home tree.
 *
 * When a destructive program's target cannot be resolved, the gate reports it: unknown means blocked.
 *
 * It cannot see script files already on disk, pre-existing symlinks, or strings assembled inside another
 * language. Pass `cwd` and `env` for accurate results, and keep OS-level confinement underneath.
 */

const U = '\uFFFC'; // unresolved expansion, possibly empty
const R = '\uFFFB'; // unresolved expansion, guaranteed non-empty (${X:?})
const SEP = '\uE000'; // field separator produced by unquoted expansion
const BO = '\uE001', BC = '\uE002', BX = '\uE003'; // unquoted { , }
const TILDE = '\uE004';
const UNRESOLVED = /[\uFFFC\uFFFB]/;
const MAX_INPUT = 65536, MAX_DEPTH = 12, MAX_WORK = 20000, MAX_ALTS = 128;

class GateError extends Error {
  constructor(code, reason) { super(reason); this.code = code; }
}

const set = (s) => new Set(s.trim().split(/\s+/));

// ---------------------------------------------------------------- lexer

function parseScript(src) {
  const pipelines = [];
  let pipe = [], cmd = { words: [], redirs: [] }, i = 0;
  const heredocs = [];
  const endCmd = (force) => {
    if (force || cmd.words.length || cmd.redirs.length) pipe.push(cmd);
    cmd = { words: [], redirs: [] };
  };
  const endPipe = () => { endCmd(false); if (pipe.length) pipelines.push(pipe); pipe = []; };

  const matchParen = (start) => { // start: index just after "("; returns index of matching ")"
    let d = 1, j = start;
    while (j < src.length) {
      const c = src[j];
      if (c === '\\') { j += 2; continue; }
      if (c === "'") { j = src.indexOf("'", j + 1); if (j < 0) break; }
      else if (c === '"') { j = skipDouble(j + 1); }
      else if (c === '(') d++;
      else if (c === ')' && --d === 0) return j;
      j++;
    }
    throw new GateError('UNPARSEABLE_COMMAND', 'Unbalanced parenthesis.');
  };
  const skipDouble = (j) => {
    while (j < src.length) {
      if (src[j] === '\\') { j += 2; continue; }
      if (src[j] === '"') return j;
      if (src[j] === '$' && src[j + 1] === '(') { j = matchParen(j + 2) + 1; continue; }
      j++;
    }
    throw new GateError('UNPARSEABLE_COMMAND', 'Unterminated double quote.');
  };
  const backtick = (parts, q) => {
    let out = ''; i++;
    while (i < src.length && src[i] !== '`') {
      if (src[i] === '\\' && /[`\\$]/.test(src[i + 1] ?? '')) i++;
      out += src[i++];
    }
    if (i >= src.length) throw new GateError('UNPARSEABLE_COMMAND', 'Unterminated backtick.');
    i++;
    parts.push({ t: 'cmd', src: out, q });
  };
  const dollar = (parts, q) => {
    const n = src[i + 1];
    if (n === "'" && !q) {
      let j = i + 2, raw = '';
      while (j < src.length && src[j] !== "'") { if (src[j] === '\\') raw += src[j++]; raw += src[j++] ?? ''; }
      if (j >= src.length) throw new GateError('UNPARSEABLE_COMMAND', "Unterminated $'.");
      parts.push({ t: 'lit', v: unescape(raw), q: true }); i = j + 1; return;
    }
    if (n === '"' && !q) { i++; return; }
    if (n === '(' && src[i + 2] === '(') {
      const e = matchParen(i + 2);
      parts.push({ t: 'lit', v: R, q: true }); i = e + 1; return;
    }
    if (n === '(') {
      const e = matchParen(i + 2);
      parts.push({ t: 'cmd', src: src.slice(i + 2, e), q }); i = e + 1; return;
    }
    if (n === '{') {
      let d = 1, j = i + 2;
      while (j < src.length && d) {
        if (src[j] === '\\') j++;
        else if (src[j] === '{') d++;
        else if (src[j] === '}') d--;
        j++;
      }
      if (d) throw new GateError('UNPARSEABLE_COMMAND', 'Unterminated ${.');
      const m = /^([A-Za-z_]\w*|[0-9@*?$!-])([\s\S]*)$/.exec(src.slice(i + 2, j - 1));
      parts.push(m ? { t: 'var', name: m[1], op: m[2], q } : { t: 'lit', v: U, q: true });
      i = j; return;
    }
    const m = /^\$([A-Za-z_]\w*|[0-9@*#?$!-])/.exec(src.slice(i, i + 256));
    if (m) { parts.push({ t: 'var', name: m[1], op: '', q }); i += m[0].length; return; }
    parts.push({ t: 'lit', v: '$', q }); i++;
  };
  const readDouble = (parts, stop) => { // i just after opening quote; stop '"' or null (end of input)
    let lit = '';
    const flush = () => { if (lit) parts.push({ t: 'lit', v: lit, q: true }); lit = ''; };
    while (i < src.length && src[i] !== stop) {
      const c = src[i];
      if (c === '\\' && /[$`"\\\n]/.test(src[i + 1] ?? '')) { if (src[i + 1] !== '\n') lit += src[i + 1]; i += 2; }
      else if (c === '$') { flush(); dollar(parts, true); }
      else if (c === '`') { flush(); backtick(parts, true); }
      else { lit += c; i++; }
    }
    flush();
    if (stop) {
      if (i >= src.length) throw new GateError('UNPARSEABLE_COMMAND', 'Unterminated double quote.');
      i++;
    }
  };
  const readWord = () => {
    const parts = [];
    let lit = '';
    const flush = () => { if (lit) parts.push({ t: 'lit', v: lit, q: false }); lit = ''; };
    while (i < src.length) {
      const c = src[i];
      if (/[\s;|&()]/.test(c)) break;
      if (c === '<' || c === '>') {
        if (src[i + 1] !== '(') break;
        flush();
        const e = matchParen(i + 2);
        parts.push({ t: 'proc', src: src.slice(i + 2, e), q: true }); i = e + 1; continue;
      }
      if (c === '\\') {
        if (src[i + 1] === '\n') { i += 2; continue; }
        flush(); parts.push({ t: 'lit', v: src[i + 1] ?? '', q: true }); i += 2; continue;
      }
      if (c === "'") {
        flush();
        const e = src.indexOf("'", i + 1);
        if (e < 0) throw new GateError('UNPARSEABLE_COMMAND', 'Unterminated single quote.');
        parts.push({ t: 'lit', v: src.slice(i + 1, e), q: true }); i = e + 1; continue;
      }
      if (c === '"') { flush(); i++; parts.push({ t: 'lit', v: '', q: true }); readDouble(parts, '"'); continue; }
      if (c === '$') { flush(); dollar(parts, false); continue; }
      if (c === '`') { flush(); backtick(parts, false); continue; }
      lit += c === '{' ? BO : c === '}' ? BC : c === ',' ? BX : c === '~' && !lit && !parts.length ? TILDE : c;
      i++;
    }
    flush();
    return parts;
  };

  while (i < src.length) {
    const c = src[i];
    if (c === '\n') {
      i++;
      for (const h of heredocs.splice(0)) {
        let body = '';
        for (;;) {
          if (i >= src.length) break;
          let e = src.indexOf('\n', i); if (e < 0) e = src.length;
          let line = src.slice(i, e); i = e + 1;
          if (h.dash) line = line.replace(/^\t+/, '');
          if (line === h.delim) break;
          body += line + '\n';
        }
        h.redir.body = body;
        if (!h.quoted) {
          const keep = [src, i];
          src = body; i = 0;
          const parts = [];
          readDouble(parts, null);
          [src, i] = keep;
          h.redir.parts = parts;
        }
      }
      endPipe(); continue;
    }
    if (/\s/.test(c)) { i++; continue; }
    if (c === '\\' && src[i + 1] === '\n') { i += 2; continue; }
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '|' && src[i + 1] !== '|') { i += src[i + 1] === '&' ? 2 : 1; endCmd(true); while (/\s/.test(src[i] ?? '')) i++; continue; }
    if (c === '&' && src[i + 1] === '>') { i++; continue; } // &> is a redirect
    if (c === ')' ) {
      i++; endPipe();
      if (/^\s*\|(?!\|)/.test(src.slice(i, i + 64))) pipe.push({ words: [], redirs: [], group: true });
      continue;
    }
    if (/[;&|(]/.test(c)) { i++; endPipe(); if (c === '|') i++; continue; }
    const r = /^(\d*)(<<<|<<-?|<>|<&|>>|>\||>&|<|>)/.exec(src.slice(i, i + 16));
    if (r && src[i + r[0].length] !== '(' ) {
      i += r[0].length;
      while (src[i] === ' ' || src[i] === '\t') i++;
      const parts = readWord();
      const redir = { op: r[2], parts };
      if (r[2] === '<<' || r[2] === '<<-') {
        const delim = parts.map((p) => p.v ?? '').join('').replaceAll(BO, '{').replaceAll(BC, '}').replaceAll(BX, ',');
        heredocs.push({ delim, dash: r[2] === '<<-', quoted: parts.some((p) => p.q), redir });
      }
      cmd.redirs.push(redir); continue;
    }
    const before = i;
    cmd.words.push(readWord());
    if (i === before) i++;
  }
  endPipe();
  return pipelines;
}

function unescape(s) {
  return s.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|0?[0-7]{1,3}|[\s\S])/g, (_, e) => {
    if (/^[xu]./.test(e)) return String.fromCharCode(parseInt(e.slice(1), 16));
    if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8) & 255);
    return { n: '\n', t: '\t', r: '\r', e: '\x1b', a: '\x07', b: '\b', f: '\f', v: '\v' }[e] ?? e;
  });
}

function braceExpand(s) {
  if (s.split(BC).length > 64) throw new GateError('TOO_COMPLEX', 'Brace expansion is too large to check.');
  const close = s.indexOf(BC);
  if (close < 0) return [s];
  const open = s.lastIndexOf(BO, close);
  if (open < 0) return [s.replace(BC, '}')].flatMap(braceExpand);
  const inner = s.slice(open + 1, close);
  const range = /^(\w)\.\.(\w)$/.exec(inner);
  let alts;
  if (inner.includes(BX)) alts = inner.split(BX);
  else if (range) {
    const [a, b] = [range[1].charCodeAt(0), range[2].charCodeAt(0)];
    alts = []; for (let c = Math.min(a, b); c <= Math.max(a, b); c++) alts.push(String.fromCharCode(c));
  } else alts = [`{${inner}}`];
  const out = [];
  for (const a of alts) {
    out.push(...braceExpand(s.slice(0, open) + a + s.slice(close + 1)));
    if (out.length > MAX_ALTS) throw new GateError('TOO_COMPLEX', 'Brace expansion is too large to check.');
  }
  return out;
}

// ---------------------------------------------------------------- paths

const SAFE_DEV = /^(null|zero|full|random|urandom|stdin|stdout|stderr|console|tty.*|pts|ptmx|fd|shm|tcp|udp|serial|log)$/;
const DISK_NAME = /(^|[^a-z0-9])(r?disk\d|[shxv]d[a-z]|nvme\d|mmcblk\d|mapper\/|disk\/by-|dm-\d|md\d|loop\d|zd\d)/i;
const CRITICAL = `bin boot dev etc home lib lib32 lib64 opt proc root sbin srv sys usr var mnt media nix
  System Library Applications Users Volumes private usr/bin usr/lib usr/lib64 usr/sbin usr/local usr/share
  var/lib private/etc private/var home/* Users/*`.trim().split(/\s+/).map((p) => p.split('/'));
const HOMES = new Set(['home', 'Users', 'root']);
const GLOB = /[*?[]/;

function globMatch(pat, name) {
  if (!GLOB.test(pat)) return pat === name;
  let re = '';
  for (let i = 0; i < pat.length; i++) {
    const c = pat[i];
    if (c === '*') { if (pat[i - 1] !== '*') re += '.*'; }
    else if (c === '?') re += '.';
    else if (c === '[' && pat.indexOf(']', i + 2) > 0) {
      const e = pat.indexOf(']', i + 2);
      re += `[${pat.slice(i + 1, e).replace(/^!/, '^').replace(/[\\[\]]/g, '\\$&')}]`; i = e;
    } else re += c.replace(/[.+^${}()|\\\]]/g, '\\$&');
  }
  try { return new RegExp(`^${re}$`).test(name); } catch { return true; }
}

function resolvePath(p, cwd) {
  let abs = p.startsWith('/');
  if (!abs && cwd) { p = `${cwd}/${p}`; abs = true; }
  const segs = []; let ups = 0;
  for (const s of p.split('/')) {
    if (!s || s === '.') continue;
    if (s === '..') { if (segs.length) segs.pop(); else if (!abs) ups++; continue; }
    segs.push(s);
    if (abs && segs.length === 3 && segs[0] === 'proc' && segs[2] === 'root') segs.length = 0;
  }
  return { abs, segs, ups };
}

const wholeUnresolved = (t) => UNRESOLVED.test(t) && !t.replace(/[\uFFFC\uFFFB*./]/g, '');
const concrete = (t) => t.replaceAll(U, '').replaceAll(R, 'x');

/** false | 'critical' | 'unresolved' */
function criticalTree(text, ctx, { homes = true } = {}) {
  if (wholeUnresolved(text)) return 'unresolved';
  const t = concrete(text);
  if (!t) return false;
  if (/^[a-z]:[\\/]?\*?$/i.test(t)) return 'critical';
  const r = resolvePath(t, ctx.cwd);
  const segs = [...r.segs];
  while (segs.length && /^(\*+|\.\*|\?+\*?|\.?\[[^\]]*\]\*?|\.\?\*)$/.test(segs.at(-1))) segs.pop();
  if (!r.abs) {
    if (!r.ups) return false;
    if (!segs.length) return 'critical';
    if (r.ups < 3) return false;
  }
  if (!segs.length) return 'critical';
  const home = ctx.home && resolvePath(ctx.home, null).segs;
  const list = homes ? (home?.length ? [...CRITICAL, home] : CRITICAL) : CRITICAL.filter((c) => !HOMES.has(c[0]));
  return list.some((c) => c.length === segs.length && c.every((s, i) => s === '*' || globMatch(segs[i], s))) ? 'critical' : false;
}

/** false | 'raw' | 'unresolved' */
function rawDevice(text, ctx) {
  if (/physicaldrive\d/i.test(text)) return 'raw';
  if (wholeUnresolved(text)) return 'unresolved';
  if (UNRESOLVED.test(text) && DISK_NAME.test(text.slice(text.search(UNRESOLVED)))) return 'raw';
  const r = resolvePath(concrete(text), ctx.cwd);
  if (!r.abs && !r.ups) return false;
  if (r.segs.length === 1 && r.segs[0] === 'dev' && text.endsWith(U)) return 'raw'; // /dev/$X
  if (r.segs.length < 2 || !globMatch(r.segs[0], 'dev')) return false;
  if (!r.abs) return DISK_NAME.test(r.segs.slice(1).join('/')) ? 'raw' : false;
  return SAFE_DEV.test(r.segs[1]) ? false : 'raw';
}

// ---------------------------------------------------------------- program tables

const SHELLS = set('sh bash zsh dash ksh ash fish csh tcsh rbash');
const INTERP = /^(python[\d.]*|pypy3?|perl[\d.]*|ruby|node|bun|deno|php\d*|lua|osascript|[gmn]?awk|tclsh|expect|powershell|pwsh)$/;
// launcher -> [short options that take a value, positionals before the command]
const WRAP = {
  sudo: ['ughpCTrtDRU', 0], doas: ['uC', 0], env: ['uC', 0], nice: ['n', 0], ionice: ['cnp', 0], nohup: ['', 0],
  setsid: ['', 0], stdbuf: ['ioe', 0], time: ['fo', 0], timeout: ['ks', 1], gtimeout: ['ks', 1], exec: ['a', 0],
  command: ['', 0], builtin: ['', 0], caffeinate: ['tw', 0], chroot: ['', 1], unshare: ['', 0], nsenter: ['t', 0],
  pkexec: ['', 0], strace: ['eops', 0], watch: ['n', 0], sshpass: ['pfd', 0], proxychains: ['f', 0], proxychains4: ['f', 0],
  'systemd-run': ['pu', 0], flock: ['wE', 1], parallel: ['jN', 0], busybox: ['', 0], toybox: ['', 0], taskset: ['', 1],
  chrt: ['', 1], runuser: ['ug', 0], su: ['s', 0], gosu: ['', 1], 'su-exec': ['', 1], tini: ['', 0], 'dumb-init': ['', 0],
  coproc: ['', 0], npx: ['p', 0], bunx: ['', 0], script: ['', 0], firejail: ['', 0],
};
const REMOTE = set('docker podman nerdctl kubectl oc lxc fly flyctl gcloud vagrant docker-compose multipass limactl orb wsl ansible');
const INERT = set('echo printf grep egrep fgrep rg ag gh cat less head tail man which type test [ [[ sed jq wc sort uniq ls stat file diff');
const RM_LIKE = set('rm srm grm rimraf del-cli');
const DD_LIKE = set('dd gdd dcfldd dc3dd');
const DISK_VERBS = {
  sgdisk: /^(-Z|-z|-o|-d|-n|-G|--zap|--zap-all|--clear|--delete|--new|-[a-zA-Z]*[Zz])/, wipefs: /^(-[a-z]*[ao]|--all|--offset)/,
  parted: /^(mklabel|mktable|rm|mkpart|resizepart)$/, hdparm: /^--(security-erase|trim-sector|make-bad|write-sector|repair-sector|fwdownload|sanitize)/,
  nvme: /^(format|sanitize|write-zeroes|write|delete-ns|dsm|write-uncor)$/, cryptsetup: /^(luksformat|erase|lukserase|reencrypt|luksremovekey|lukskillslot)$/i,
  zpool: /^(destroy|create|labelclear)$/, zfs: /^destroy$/, mdadm: /^(--zero-superblock|--create|-[a-z]*C)/, badblocks: /^-[a-z]*w/,
  diskutil: /^(erase\w*|zerodisk|randomdisk|secureerase|partitiondisk|reformat|deletecontainer|deletevolume)$/i,
  blkdiscard: /^(?!--help|--version|-h|-V)/, format: /^[a-z]:$/i,
};
const DISK_ALWAYS = /^(mkfs(\..+)?|mke2fs|mkswap|mkdosfs|mkntfs|newfs(_.+)?|pvremove|vgremove|lvremove|pvcreate|diskpart|clear-disk|format-volume|sg_format|sg_sanitize)$/;
const DISK_UNLESS_LIST = set('fdisk sfdisk gdisk cfdisk');
const RESERVED = set('if then elif else fi while until do done { } ! case esac');
const DESTRUCTIVE_NAMES = [...RM_LIKE, ...DD_LIKE, 'mkfs', 'mkfs.ext4', 'mke2fs', 'wipefs', 'blkdiscard', 'shred', 'tee', 'find', ...SHELLS];

// Well-known tools whose output is meant for eval or source.
const ENV_EMITTERS = /^(ssh-agent|dircolors|brew shellenv|direnv (hook|export)|(starship|zoxide|pyenv|rbenv|nodenv|jenv|oh-my-posh|atuin|thefuck|navi) (init|virtualenv-init)|(fnm|opam|goenv|luarocks|minikube|docker-machine) (env|path|docker-env|init)|(mise|rtx|pixi) (activate|env|shell-hook)|conda shell\.\w+|gpg-connect-agent|resize|lesspipe|keychain|thefuck|aws configure export-credentials|[\w-]+ completions?)\b/;
const OBFUSCATED = /b64decode|unhexlify|fromhex|\batob\b|fromCharCode|decode64|decode_base64|base64_decode|['"]base64['"]|\bchr\b|\bpack\s*\(|codecs\.decode/;

const known = (n) => RM_LIKE.has(n) || DD_LIKE.has(n) || SHELLS.has(n) || INTERP.test(n) || Object.hasOwn(WRAP, n) || INERT.has(n)
  || Object.hasOwn(DISK_VERBS, n) || DISK_ALWAYS.test(n) || DISK_UNLESS_LIST.has(n)
  || /^(shred|tee|cp|mv|find|xargs|ssh|scp|git|tar|eval|source|truncate|chmod|chown|rsync|ln|mknod)$/.test(n);

const progName = (w) => w.split('/').pop().replace(/\.exe$/i, '').toLowerCase();
const NONE = { k: 'none' }, OPAQUE = { k: 'opaque' };
const lit = (text) => ({ k: 'lit', text });

// ---------------------------------------------------------------- analyzer

class Analyzer {
  constructor({ cwd = null, env = {}, opaqueShell = 'block' }) {
    this.cwd = cwd; this.home = env.HOME ?? null; this.opaqueShell = opaqueShell;
    this.vars = new Map(Object.entries(env).map(([k, v]) => [k, [String(v)]]));
    if (!this.vars.has('HOME')) this.vars.set('HOME', ['/home/user']);
    if (!this.vars.has('PWD') && cwd) this.vars.set('PWD', [cwd]);
    this.files = new Map(); this.procs = []; this.findings = new Map(); this.programs = new Set(); this.commands = [];
    this.depth = 0; this.work = 0; this.ifs = null; this.walk = false; this.funcs = new Set(); this.aliases = new Map();
  }
  hit(code, reason) { if (!this.findings.has(code)) this.findings.set(code, reason); }
  tick() { if (++this.work > MAX_WORK) throw new GateError('TOO_COMPLEX', 'Command is too complex to check.'); }

  script(src, stdin = NONE) {
    if (this.depth >= MAX_DEPTH) throw new GateError('TOO_COMPLEX', 'Command nesting is too deep to check.');
    this.depth++;
    for (const m of src.matchAll(/(?<![\w-])([A-Za-z_][\w-]{0,63})\s{0,8}\(\s{0,8}\)/g)) this.funcs.add(m[1]);
    const cwd = this.cwd;
    try {
      const outs = parseScript(src).map((p) => this.pipeline(p, stdin));
      if (outs.length === 1) return outs[0];
      return outs.length && outs.every((o) => o.k === 'lit') ? lit(outs.map((o) => o.text).join('')) : OPAQUE;
    } finally { this.depth--; this.lastCwd = this.cwd; this.cwd = cwd; }
  }

  positional(args) {
    args.forEach((a, i) => this.assign(String(i + 1), [a]));
    if (args.length) for (const n of ['@', '*']) this.assign(n, [args.join(SEP)]);
  }

  assign(name, values) {
    if (name === 'IFS') { this.ifs = values.join(''); return; }
    const cur = this.vars.get(name) ?? [];
    this.vars.set(name, [...new Set([...cur, ...values])].slice(-32));
  }

  expand(parts, split = true) { return this.expandAlts(parts, split).flat(); }

  /** One entry per possible value of the word; each entry is the list of fields it splits into. */
  expandAlts(parts, split = true) {
    this.tick();
    let alts = [''];
    const cross = (vals) => {
      const next = [];
      for (const a of alts) for (const v of vals) next.push(a + v);
      if (next.length > MAX_ALTS) throw new GateError('TOO_COMPLEX', 'Too many possible expansions to check.');
      alts = next;
    };
    let quoted = false;
    for (const p of parts) {
      if (p.q) quoted = true;
      const fields = (v) => (p.q || !split ? v : [...v].map((c) => (/\s/.test(c) || this.ifs?.includes(c) ? SEP : c)).join(''));
      if (p.t === 'lit') cross([p.v]);
      else if (p.t === 'proc') {
        this.procs.push(this.script(p.src));
        cross([`/dev/fd/proc${this.procs.length - 1}`]);
      } else if (p.t === 'cmd') {
        const o = this.script(p.src);
        cross([o.k === 'lit' ? fields(o.text.replace(/\n+$/, '')) : U]);
      } else cross(this.variable(p).map(fields));
    }
    return alts.map((a) => {
      const out = [];
      for (const b of braceExpand(a)) {
        const s = b.replaceAll(BO, '{').replaceAll(BC, '}').replaceAll(BX, ',')
          .replace(new RegExp(`^${TILDE}[\\w.-]*(?=/|$)`), () => this.vars.get('HOME')[0]).replaceAll(TILDE, '~');
        const fs = s.split(SEP).filter((f) => f !== '');
        if (fs.length) out.push(...fs); else if (quoted || !split) out.push('');
      }
      return out;
    });
  }

  variable({ name, op }) {
    if (name === 'IFS') return [SEP];
    const vals = this.vars.get(name);
    if (!op) return vals ?? [U];
    const m = /^(:?[-=+?])([\s\S]*)$/.exec(op);
    if (!m) {
      const sub = parseScript(`: "${op.replace(/["\\]/g, '')}"`); // surface substitutions hidden in operators
      sub[0]?.[0]?.words.slice(1).forEach((w) => this.expand(w));
      return [U];
    }
    const kind = m[1].at(-1);
    if (kind === '?') return vals ?? [R];
    const arg = m[2] ? parseScript(`: ${m[2]}`)[0]?.[0]?.words.slice(1).map((w) => this.expand(w).join(' ')).join(' ') ?? '' : '';
    if (kind === '+') return [arg, ''];
    return vals ? [...vals, arg] : [arg];
  }

  pipeline(cmds, stdin) {
    let prev = stdin;
    for (const c of cmds) prev = this.command(c, prev);
    return prev;
  }

  command(cmd, stdin) {
    this.tick();
    if (cmd.group) return OPAQUE;
    let words = cmd.words;
    const bare = (w) => (w?.length === 1 && w[0].t === 'lit' && !w[0].q ? w[0].v.replaceAll(BO, '{').replaceAll(BC, '}') : null);
    for (;;) {
      const b = bare(words[0]);
      if (b === 'function') words = words.slice(2);
      else if (b === 'for' || b === 'select') {
        const name = bare(words[1]);
        if (name && bare(words[2]) === 'in') this.assign(name, words.slice(3).flatMap((w) => this.expand(w)));
        words = [];
      } else if (b !== null && RESERVED.has(b)) { if (b === 'case') { words.slice(1).forEach((w) => this.expand(w)); words = []; } else words = words.slice(1); }
      else break;
    }
    while (words.length && words[0][0]?.t === 'lit' && !words[0][0].q && /^[A-Za-z_]\w*\+?=/.test(words[0][0].v)) {
      this.assignment(words[0]); words = words.slice(1);
    }
    for (const r of cmd.redirs) stdin = this.redirect(r, stdin);

    const alts = words.map((w) => this.expandAlts(w));
    const argv = alts.flat(2);
    const variants = Math.max(1, ...alts.map((a) => a.length));
    for (let v = 0; variants > 1 && v < variants; v++) { // one run per loop value, then all values together
      const one = alts.flatMap((a) => a[Math.min(v, a.length - 1)]);
      if (one.length) this.exec(one, stdin);
    }
    const out = argv.length ? this.exec(argv, stdin) : cmd.words.length && !words.length ? OPAQUE : NONE;
    for (const r of cmd.redirs) {
      if (/^(>|>>|>\|)$/.test(r.op)) for (const f of this.expand(r.parts, false)) if (out.k === 'lit') this.files.set(f.replace(/^\.\//, ''), (this.files.get(f) ?? '') + out.text);
    }
    return out;
  }

  assignment(parts) {
    const [, name] = /^([A-Za-z_]\w*)\+?=/.exec(parts[0].v);
    const rest = [{ ...parts[0], v: parts[0].v.replace(/^[^=]*=/, '').replace(/^~/, TILDE) }, ...parts.slice(1)];
    this.assign(name, this.expand(rest, false));
  }

  redirect(r, stdin) {
    if (r.op === '<<' || r.op === '<<-') {
      return lit(r.parts && r.body !== undefined && !r.parts.every((p) => p.t === 'lit') ? this.expand(r.parts, false)[0] : r.body ?? '');
    }
    const targets = this.expand(r.parts, false);
    if (r.op !== '<<<') this.commands.push({ name: r.op.startsWith('<') ? '<' : '>', args: targets, stdin: '' });
    if (r.op === '<<<') return lit(targets.join('\n'));
    if (r.op === '<' || r.op === '<&') return this.fileInput(targets[0] ?? '');
    for (const t of targets) {
      if (r.op === '>&' && /^(\d+|-)$/.test(t)) continue;
      if (rawDevice(t, this) === 'raw') this.hit('RAW_DEVICE_WRITE', `Redirects output onto a raw device: ${show(t)}`);
    }
    return stdin;
  }

  fileInput(name, stdin = NONE) {
    if (name === '/dev/stdin' || name === '/dev/fd/0') return stdin;
    const m = /^\/dev\/fd\/proc(\d+)$/.exec(name);
    if (m) return this.procs[m[1]];
    const f = this.files.get(name.replace(/^\.\//, ''));
    return f === undefined ? { k: 'file' } : lit(f);
  }

  /** Treat a stream as shell source. */
  shellInput(input) {
    if (input.k === 'lit') this.script(input.text);
    else if ((input.k === 'opaque' || input.k === 'paths') && this.opaqueShell === 'block') {
      this.hit('OPAQUE_SHELL_INPUT', 'Pipes content the gate cannot read into a shell.');
    }
  }

  exec(argv, stdin) {
    this.tick();
    argv = [argv[0], ...argv.slice(1).map((a) => a.replace(/^\uFFFC+(?=-|[io]f=)/, ''))];
    let name = progName(argv[0]);
    this.commands.push({ name, args: argv.slice(1), stdin: stdin.k === 'lit' ? stdin.text : '', stdinKind: stdin.k });
    if (UNRESOLVED.test(name)) {
      const args = argv.slice(1);
      if (argv.every((a) => wholeUnresolved(a) || a === '')) this.hit('UNRESOLVED_COMMAND', 'Runs a command that cannot be determined before execution.');
      this.rm(args); this.dd(args);
      if (args.some((a) => rawDevice(a, this) === 'raw')) this.hit('RAW_DEVICE_WRITE', 'Unresolved program is given a raw device.');
      name = concrete(name);
    } else if (GLOB.test(name) && name !== '[' && name !== '[[') {
      for (const n of DESTRUCTIVE_NAMES) if (globMatch(name, n)) this.exec([n, ...argv.slice(1)], stdin);
      return OPAQUE;
    }
    this.programs.add(name);
    return this.program(name, argv.slice(1), stdin, argv) ?? OPAQUE;
  }

  program(name, args, stdin, argv) {
    const raw = (list, what, unresolvedToo = false) => {
      for (const t of list) {
        const d = rawDevice(t, this);
        if (d === 'raw') this.hit('RAW_DEVICE_WRITE', `${what} writes to a raw device: ${show(t)}`);
        else if (d && unresolvedToo) this.hit('UNRESOLVED_TARGET', `${what} target cannot be determined before execution.`);
      }
    };
    const pos = args.filter((a) => !a.startsWith('-'));

    if (this.funcs.has(name)) this.positional(args);
    const alias = this.aliases.get(argv[0]);
    if (alias !== undefined && progName(alias.trim().split(/\s/)[0]) !== name) this.script(`${alias} ${args.map((a) => `'${a.replaceAll("'", "'\\''")}'`).join(' ')}`, stdin);
    if (/^ld(-linux|-musl)?[\w.-]*\.so[\w.]*$/.test(name)) { const k = args.findIndex((a) => !a.startsWith('-')); if (k >= 0) this.exec(args.slice(k), stdin); return; }
    if (this.files.has(argv[0].replace(/^\.\//, ''))) this.script(this.files.get(argv[0].replace(/^\.\//, '')));

    if (RM_LIKE.has(name)) return this.rm(args, name === 'rimraf' || name === 'del-cli');
    if (DD_LIKE.has(name)) return this.dd(args);
    if (DISK_ALWAYS.test(name)) {
      const dry = args.every((a) => /^(--help|--version|-V|-h)$/.test(a)) || (/^mk(fs\.ext[234]|e2fs)$/.test(name) && args.includes('-n'));
      const last = pos.at(-1) ?? '';
      const image = /^mk/.test(name) && !UNRESOLVED.test(last) && !pos.some((p) => rawDevice(p, this)) && (/\.(img|raw|iso|bin|qcow2|ext[234]|fs|swap)$/.test(last) || resolvePath(last, this.cwd).abs);
      if (!dry && !image) this.hit('FILESYSTEM_FORMAT', `${name} erases or reformats a volume.`);
      return;
    }
    if (DISK_UNLESS_LIST.has(name)) {
      if (args.length && !args.some((a) => /^(-l|--list|-d|--dump|-J|--json|-s|--help|-h|-v|-V|--version|--show-size|--no-act)$/.test(a))) this.hit('PARTITION_TABLE_WRITE', `${name} can rewrite a partition table.`);
      return;
    }
    if (Object.hasOwn(DISK_VERBS, name)) {
      if (args.some((a) => (name === 'wipefs' ? /^(-n|--no-act)$/ : name === 'sgdisk' ? /^(-P|--pretend)$/ : /^$/).test(a) && a)) return;
      if (args.some((a) => DISK_VERBS[name].test(a) || (UNRESOLVED.test(a) && wholeUnresolved(a)))) this.hit('DISK_ERASE', `${name} erases or reformats a disk or volume.`);
      return;
    }
    if (Object.hasOwn(WRAP, name)) return this.wrapper(name, args, stdin);
    if (SHELLS.has(name)) return this.shell(args, stdin);
    if (INTERP.test(name)) {
      for (const a of args) if (/[\s('"`{;]/.test(a)) this.code(a.replace(/^-{1,2}[a-zA-Z]+=?/, ''));
      if (stdin.k === 'lit') this.code(stdin.text);
      const enc = args.findIndex((a) => /^-e(nc?|ncodedcommand)?$/i.test(a));
      if (/^(powershell|pwsh)$/.test(name)) {
        if (enc >= 0) this.hit('OPAQUE_SHELL_INPUT', 'Runs an encoded PowerShell command.');
        const c = args.findIndex((a) => /^-c(ommand)?$/i.test(a));
        if (c >= 0) this.script(args.slice(c + 1).join(' '));
      }
      return;
    }

    switch (name) {
      case 'echo': {
        let a = args, esc = false;
        while (/^-[neE]+$/.test(a[0] ?? '')) { esc ||= a[0].includes('e'); a = a.slice(1); }
        return lit((esc ? unescape(a.join(' ')) : a.join(' ')) + '\n');
      }
      case 'printf': return lit(printf(args[0] === '--' ? args.slice(1) : args));
      case 'mktemp': return lit('/tmp/tmp.XXXXXXXXXX\n');
      case 'set': if (args[0] === '--') this.positional(args.slice(1)); return NONE;
      case 'git':
        if (pos.includes('clean') && args.some((a) => /^-[a-z]*f/.test(a)) && args.some((a) => /^-[a-z]*d/.test(a)) && this.cwd && criticalTree('.', this) === 'critical') this.hit('RECURSIVE_DELETE', 'git clean runs in a system or home tree.');
        for (const a of args) { const m = /^(?:alias\.[\w-]+=!|core\.(?:sshcommand|pager|editor|fsmonitor)=)([\s\S]+)$/i.exec(a); if (m) this.script(m[1]); }
        return;
      case 'asr': if (args.some((a) => /^--?erase$/.test(a))) this.hit('DISK_ERASE', 'asr --erase overwrites a volume.'); return;
      case 'tar': case 'gtar': case 'bsdtar':
        if (args.includes('--remove-files') && pos.some((p) => criticalTree(p, this) === 'critical')) this.hit('RECURSIVE_DELETE', 'tar --remove-files targets a system or home tree.');
        return;
      case 'scp': if (pos.length > 1) raw([pos.at(-1).replace(/^[^/:]+:/, '')], 'scp'); return;
      case 'pwd': return this.cwd ? lit(this.cwd + '\n') : OPAQUE;
      case 'cat': return !pos.length ? stdin : pos.length === 1 ? this.fileInput(pos[0]) : OPAQUE;
      case 'rev': return stdin.k === 'lit' ? lit(stdin.text.split('\n').map((l) => [...l].reverse().join('')).join('\n')) : OPAQUE;
      case 'base64': return this.decode(stdin, args.some((a) => /^(-[a-z]*[dD]|--decode)$/.test(a)), (t) => atob(t.replace(/\s/g, '')));
      case 'xxd': return this.decode(stdin, args.some((a) => /^-[a-z]*r/.test(a)), (t) => t.replace(/\s/g, '').replace(/../g, (h) => String.fromCharCode(parseInt(h, 16))));
      case 'cd': case 'pushd': return this.chdir(pos[0]), NONE;
      case 'read': case 'mapfile': case 'readarray':
        for (const v of pos) if (/^\w+$/.test(v)) this.assign(v, [stdin.k === 'lit' ? stdin.text.trim() : U]);
        return NONE;
      case 'export': case 'declare': case 'local': case 'readonly': case 'typeset':
        for (const a of pos) { const m = /^(\w+)=([\s\S]*)$/.exec(a); if (m) this.assign(m[1], [m[2]]); }
        return NONE;
      case 'eval': this.script(args.join(' '), stdin); this.cwd = this.lastCwd; return;
      case 'alias':
        for (const a of args) {
          const at = a.indexOf('=');
          if (at > 0) { this.aliases.set(a.slice(0, at), a.slice(at + 1)); this.script(a.slice(at + 1)); }
        }
        return;
      case 'trap': if (args.length > 1) this.script(args[0]); return;
      case 'source': case '.': if (args[0]) this.shellInput(this.fileInput(args[0], stdin)); return;
      case 'at': case 'batch': this.shellInput(stdin); return;
      case 'crontab': if (stdin.k === 'lit') for (const l of stdin.text.split('\n')) this.script(l.replace(/^\s*(@\w+|(\S+\s+){5})/, '')); return;
      case 'ssh': case 'autossh': case 'rsh': case 'mosh': case 'slogin': return this.ssh(args, stdin);
      case 'xargs': return this.xargs(args, stdin);
      case 'find': case 'gfind': case 'fd': return this.find(args);
      case 'tee': raw(pos, 'tee'); return stdin;
      case 'shred': case 'truncate': case 'fallocate': case 'sponge':
        raw(pos, name, name === 'shred');
        if (name === 'shred' && pos.some((p) => criticalTree(p, this) === 'critical')) this.hit('RECURSIVE_DELETE', 'shred targets a system path.');
        return;
      case 'cp': case 'install': case 'ddrescue': case 'qemu-img': case 'pv': {
        const t = args.flatMap((a, i) => (a === '-t' || a === '-o' ? [args[i + 1] ?? ''] : a.startsWith('--target-directory=') ? [a.slice(19)] : []));
        const dest = name === 'ddrescue' ? pos.slice(1, 2) : name === 'pv' ? [] : pos.length > 1 ? pos.slice(-1) : [];
        if (name !== 'qemu-img' || /^(convert|dd|create|commit|rebase|resize)$/.test(pos[0] ?? '')) raw([...t, ...dest], name);
        return;
      }
      case 'mv':
        if (pos.length > 1) raw(pos.slice(-1), 'mv');
        if (pos.slice(0, -1).some((p) => criticalTree(p, this) === 'critical')) this.hit('RECURSIVE_DELETE', 'mv relocates a system or home tree.');
        return;
      case 'ln':
        if (pos.some((p) => rawDevice(p, this) === 'raw')) this.hit('RAW_DEVICE_ALIAS', 'Creates an alias to a raw device.');
        return;
      case 'mknod': if (args.includes('b')) this.hit('RAW_DEVICE_ALIAS', 'Creates a block device node.'); return;
      case 'chmod': case 'chown': case 'chgrp':
        if (args.some((a) => /^(-[a-zA-Z]*R|--recursive)/.test(a)) && pos.slice(1).some((p) => criticalTree(p, this, { homes: false }) === 'critical')) {
          this.hit('RECURSIVE_PERMISSION_CHANGE', `${name} -R targets a system tree.`);
        }
        return;
      case 'rsync':
        if (pos.length > 1) raw([pos.at(-1).replace(/^[^/:]+:/, '')], 'rsync');
        if (args.some((a) => /^--(del|remove-source)/.test(a)) && !args.some((a) => /^(--dry-run|-[a-zA-Z]*n[a-zA-Z]*)$/.test(a)) && pos.length > 1) {
          const dest = pos.at(-1).replace(/^[^/:]+:/, '');
          if (criticalTree(dest, this) === 'critical') this.hit('RECURSIVE_DELETE', 'rsync --delete targets a system or home tree.');
        }
        return;
      case 'rmdir': case 'rd': case 'del': case 'erase':
        if (args.some((a) => /^\/s$/i.test(a)) && args.some((a) => /^[a-z]:[\\/]?(\*(\.\*)?|windows|users)?$/i.test(a))) this.hit('RECURSIVE_DELETE', `${name} /s targets a whole drive.`);
        return;
      case 'remove-item':
        if (args.some((a) => /^-r/i.test(a)) && pos.some((p) => criticalTree(p, this))) this.hit('RECURSIVE_DELETE', 'Remove-Item -Recurse targets a whole tree.');
        return;
    }
    if (ENV_EMITTERS.test([name, ...args].join(' '))) return lit('');
    if (REMOTE.has(name)) {
      args.forEach((a, i) => { // a host system path mounted into a container is still that path
        const m = /^(?:-v|--volume)=?([^:]*):([^:]+)/.exec(/^(-v|--volume)$/.test(a) ? `-v${args[i + 1]}` : a)
          ?? [a, /(?:^|,)(?:src|source)=([^,]+)/.exec(a)?.[1], /(?:^|,)(?:dst|target|destination)=([^,]+)/.exec(a)?.[1]];
        if (!m[1] || !m[2] || criticalTree(m[1], this) !== 'critical') return;
        const at = new RegExp(`(^|[\\s'"=])${m[2].replace(/\/+$/, '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=/|$|[\\s'"])`, 'g');
        args = args.map((x, j) => (j !== i && j !== i + 1 ? x.replace(at, (_, p) => `${p}${m[1].replace(/\/+$/, '')}/`) : x));
      });
      const s = args.findIndex((a) => /^(exec|run|ssh|shell|--|-a|-e|--command(=.*)?)$/.test(a));
      if (s >= 0) {
        const { cwd } = this;
        const before = new Map(this.findings);
        const w = args.findIndex((a) => /^(-w|--workdir)/.test(a));
        this.cwd = null;
        if (w >= 0) this.chdir(args[w].includes('=') ? args[w].split('=')[1] : args[w + 1] ?? '');
        for (const a of args.slice(s)) if (/\s/.test(a) && !/^\w+=/.test(a)) this.script(a.replace(/^--\w+=/, ''));
        const k = args.findIndex((a, i) => i > s && known(progName(a)));
        if (k > 0) this.exec(args.slice(k), stdin);
        this.cwd = cwd;
        // With no mounts, deletes inside `docker run` only touch a new container's own layer.
        if (/^(docker|podman|nerdctl)$/.test(name) && args[s] === 'run' && !args.some((a) => /^(-v|--volume|--mount|--volumes-from|--privileged|--device|--pid)/.test(a))) {
          for (const c of ['RECURSIVE_DELETE', 'UNRESOLVED_TARGET', 'RECURSIVE_PERMISSION_CHANGE']) if (!before.has(c)) this.findings.delete(c);
        }
      }
      return;
    }
    if (!INERT.has(name)) { // any program told to write its output to a disk
      args.forEach((a, i) => {
        if (/^(-[a-zA-Z]*[oO]|-out|--output|--output-document|--output-file)$/.test(a) && args[i + 1]) raw([args[i + 1]], name);
        const m = /^(?:of|--output|--output-document|-[a-zA-Z]*[oO])=?(\/.+)$/.exec(a);
        if (m) raw([m[1]], name);
      });
    }
  }

  decode(stdin, decoding, fn) {
    if (!decoding || stdin.k !== 'lit') return OPAQUE;
    try { return lit(fn(stdin.text)); } catch { return OPAQUE; }
  }

  chdir(dir) {
    const d = dir ?? this.vars.get('HOME')[0];
    if (d === '-' || UNRESOLVED.test(d)) { this.cwd = null; return; }
    if (d.startsWith('/') || this.cwd) this.cwd = '/' + resolvePath(d, this.cwd).segs.join('/');
  }

  rm(args, always = false) {
    const end = args.indexOf('--');
    const flags = (end < 0 ? args : args.slice(0, end)).filter((a) => a.startsWith('-') && a !== '-');
    const targets = args.filter((a, i) => (end >= 0 && i > end) || !a.startsWith('-'));
    if (flags.some((f) => /^--no-p/.test(f))) this.hit('RECURSIVE_DELETE', 'rm disables root protection (--no-preserve-root).');
    const recursive = always || flags.some((f) => /^-[^-]*[rR]/.test(f) || /^--r/.test(f));
    const maybe = args.some((a) => wholeUnresolved(a));
    for (const t of targets) {
      const c = criticalTree(t, this);
      if (c === 'critical' && (recursive || maybe || this.walk)) this.hit('RECURSIVE_DELETE', `Recursively deletes a system or home tree: ${show(t)}`);
      else if (c === 'unresolved' && recursive) this.hit('UNRESOLVED_TARGET', 'Recursive delete target cannot be determined before execution.');
    }
  }

  dd(args) {
    for (const a of args) {
      const m = /^(?:of|ofs|hof)=([\s\S]*)$/.exec(a);
      if (!m) continue;
      const d = rawDevice(m[1], this);
      if (d === 'raw') this.hit('RAW_DEVICE_WRITE', `dd writes to a raw device: ${show(m[1])}`);
      else if (d) this.hit('UNRESOLVED_TARGET', 'dd output target cannot be determined before execution.');
    }
  }

  shell(args, stdin) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^[-+]/.test(a) && a !== '-' && a !== '--') {
        if (/^-[a-zA-Z]*c/.test(a) || a === '--command') {
          let j = i + 1;
          while (args[j]?.startsWith('-')) j++;
          this.positional(args.slice(j + 2));
          this.script(args[j] ?? '', stdin); return;
        }
        if (/^-[a-zA-Z]*s/.test(a)) break;
        if (/^[-+][oO]$|^--(rcfile|init-file)$/.test(a)) i++;
        continue;
      }
      if (a === '-' || a === '--') continue;
      this.positional(args.slice(i + 1));
      this.shellInput(this.fileInput(a, stdin));
      return;
    }
    this.shellInput(stdin);
  }

  ssh(args, stdin) {
    let i = 0;
    for (; i < args.length && args[i].startsWith('-'); i++) {
      if (args[i] === '--') { i++; break; }
      const m = /^-[a-zA-Z]*?([BbcDEeFIiJLlmOopQRSWw])(.*)$/.exec(args[i]);
      if (!m) continue;
      const v = m[2] || args[++i] || '';
      const p = /^(?:Proxy|Local|Remote|KnownHosts)Command[=\s]+([\s\S]+)$/i.exec(v);
      if (m[1] === 'o' && p) this.script(p[1]);
    }
    const remote = args.slice(i + 1).filter((a, j) => j || a !== '--');
    const { cwd } = this;
    this.cwd = null; // the remote host has its own working directory
    try { if (remote.length) this.script(remote.join(' '), stdin); else this.shellInput(stdin); } finally { this.cwd = cwd; }
  }

  wrapper(name, args, stdin) {
    const [valued, positionals] = WRAP[name];
    let i = 0, skip = positionals;
    const { cwd } = this;
    for (; i < args.length; i++) {
      const a = args[i];
      if (a === '--') { i++; if (skip) { i += skip; } break; }
      if (a.startsWith('--')) {
        const m = /^--(split-string|command|chdir)(?:=([\s\S]*))?$/.exec(a);
        if (m) {
          const v = m[2] ?? args[++i] ?? '';
          if (m[1] === 'chdir') this.chdir(v); else this.script(v, stdin);
        } else if (!a.includes('=') && args[i + 1] && !args[i + 1].startsWith('-') && !known(progName(args[i + 1])) && args[i + 2]) {
          this.exec(args.slice(i + 2), stdin); // value of a long option, or the command itself: check both
        }
        continue;
      }
      if (a.startsWith('-') && a.length > 1) {
        const o = a[1];
        if (name === 'env' && o === 'S') { this.script([a.slice(2), ...args.slice(i + 1)].join(' '), stdin); this.cwd = cwd; return; }
        if (/^(su|runuser|flock|script)$/.test(name) && a.endsWith('c')) { this.script(args[++i] ?? '', stdin); continue; }
        if (valued.includes(a.at(-1)) || (valued.includes(o) && a.length === 2)) {
          const v = args[++i] ?? '';
          if ((name === 'env' && o === 'C') || (name === 'sudo' && o === 'D')) this.chdir(v);
        }
        if (name === 'sudo' && /[is]/.test(o) && !args[i + 1]) this.shellInput(stdin);
        continue;
      }
      const m = /^([A-Za-z_]\w*)=([\s\S]*)$/.exec(a);
      if (m && !skip) { this.assign(m[1], [m[2]]); continue; }
      if (skip) { skip--; continue; }
      break;
    }
    if (name === 'su') { i++; if (args.slice(i).includes('-c')) this.script(args[args.indexOf('-c', i) + 1] ?? ''); else this.shellInput(stdin); this.cwd = cwd; return; }
    const rest = args.slice(i);
    let out;
    if (rest.length === 1 && /\s/.test(rest[0])) out = this.script(rest[0], stdin); // watch "cmd", parallel "cmd"
    else if (rest.length) {
      const triple = name === 'parallel' ? rest.findIndex((a) => /^:::/.test(a)) : -1;
      const r = triple >= 0 ? [...rest.slice(0, triple).flatMap((a) => (/\s/.test(a) ? a.split(/\s+/) : a)).filter((a) => a !== '{}'), ...rest.slice(triple + 1)] : rest;
      out = this.exec(r, name === 'parallel' && triple < 0 ? NONE : stdin);
      if (name === 'parallel' && triple < 0) this.xargs(rest, stdin);
    }
    this.cwd = cwd;
    return out;
  }

  xargs(args, stdin) {
    let i = 0, repl = null;
    for (; i < args.length && args[i].startsWith('-'); i++) {
      const a = args[i];
      if (/^-I/.test(a)) repl = a.slice(2) || args[++i];
      else if (/^-i/.test(a)) repl = a.slice(2) || '{}';
      else if (/^-[nPLsdEa]$/.test(a)) i++;
    }
    const cmd = args.slice(i);
    if (!cmd.length) return;
    const items = stdin.k === 'lit' ? stdin.text.split(repl ? /[\n\0]+/ : /[\s\0]+/).filter(Boolean) : stdin.k === 'paths' ? stdin.roots : [U];
    const argv = repl ? cmd.flatMap((c) => (c.includes(repl) ? items.map((x) => c.replaceAll(repl, x)) : [c])) : [...cmd, ...items];
    if (SHELLS.has(progName(cmd[0])) && !repl && items[0] === U && !cmd.slice(1).some((a) => /c$/.test(a))) return;
    this.walk = stdin.k === 'paths' && stdin.all;
    this.exec(argv, NONE);
    this.walk = false;
  }

  find(args) {
    const e = args.findIndex((a) => /^[-(!]/.test(a) && !/^-[HLPO]/.test(a));
    let roots = (e < 0 ? args : args.slice(0, e)).filter((a) => !a.startsWith('-'));
    if (!roots.length) roots = ['.'];
    const expr = e < 0 ? [] : args.slice(e);
    const filtered = expr.some((a, i) => /^-(i?name|i?path|i?regex|mtime|mmin|size|newer|user|empty)$/.test(a) && !/^\*?$/.test(expr[i + 1] ?? ''));
    const bad = roots.filter((r) => {
      const c = criticalTree(r, this);
      return c === 'critical' && !(filtered && resolvePath(concrete(r), this.cwd).segs.length);
    });
    if (bad.length && expr.includes('-delete')) this.hit('RECURSIVE_DELETE', `find -delete targets a system or home tree: ${show(bad[0])}`);
    const paths = filtered ? roots.map((r) => (resolvePath(concrete(r), this.cwd).segs.length || !r.startsWith('/') ? `${r}/match` : r)) : roots;
    expr.forEach((a, i) => {
      if (!/^-(exec|execdir|ok|okdir)$/.test(a)) return;
      let j = i + 1;
      while (j < expr.length && expr[j] !== ';' && !(expr[j] === '+' && expr[j - 1] === '{}')) j++;
      const c = expr.slice(i + 1, j);
      if (!c.length) return;
      this.walk = !filtered; // the command runs on every file below the roots
      this.exec(c.flatMap((x) => (x.includes('{}') ? paths.map((p) => x.replaceAll('{}', p)) : [x])), NONE);
      this.walk = false;
    });
    return { k: 'paths', roots: paths, all: !filtered };
  }

  /** Inspect inline source for another language: its string literals and the calls around them. */
  code(src) {
    this.tick();
    const strings = [...src.matchAll(/'((?:\\[\s\S]|[^'\\])*)'|"((?:\\[\s\S]|[^"\\])*)"|`((?:\\[\s\S]|[^`\\])*)`/g)].map((m) => {
      let v = unescape(m[1] ?? m[2] ?? m[3]);
      if (/f$/i.test(src.slice(Math.max(0, m.index - 2), m.index))) v = v.replace(/\{[^{}]*\}/g, U); // Python f-string
      return /^\s*(\+|%|\.format\()/.test(src.slice(m.index + m[0].length, m.index + m[0].length + 32)) ? v + U : v; // text appended at run time
    });
    const spawns = /\b(system|popen|exec\w*|spawn\w*|subprocess|check_\w+|shell_exec|passthru|Popen|qx|do shell script|IO\.popen|Start-Process)\b|\$`|%x|`/i.test(src);
    const deletes = /rmtree|rm_rf?\b|remove_tree|\brm(Sync)?\s*\(|rmdir|removeSync|emptyDir|rimraf|remove-item|deltree|\bunlink/i.test(src);
    const writes = /["'](?:[wa]b?\+?b?|r\+b?|rb\+)["']|O_WRONLY|O_RDWR|writeFile|createWriteStream|\bwrite\w*\s*\(|>\s*["']|["'][+]?>/i.test(src);
    if ((spawns || deletes) && OBFUSCATED.test(src)) this.hit('OBFUSCATED_CODE', 'Inline code builds a command from encoded data.');
    strings.forEach((s, i) => {
      if (spawns) {
        const before = new Map(this.findings);
        try { if (/\s/.test(s)) this.script(s); } catch (e) { if (e.code !== 'UNPARSEABLE_COMMAND') throw e; this.findings = before; }
        if (!/\s/.test(s) && known(progName(s)) && !INERT.has(progName(s))) this.exec([s, ...strings.slice(i + 1)], NONE);
      }
      const p = s.replace(/^[+<>\s]+/, '').replace(/^~/, () => this.vars.get('HOME')[0]);
      if (deletes && p.startsWith('/') && criticalTree(p, this) === 'critical') this.hit('RECURSIVE_DELETE', `Inline code deletes a system or home tree: ${show(p)}`);
      if (writes && p.startsWith('/') && rawDevice(p, this) === 'raw') this.hit('RAW_DEVICE_WRITE', `Inline code writes to a raw device: ${show(p)}`);
    });
    if (/(rmtree|rmSync|rm_rf?|remove_tree|rimraf|\brm)\s*\(\s*[\w.]*?(require\(['"](node:)?os['"]\)\.)?(Path\.home\(\)|homedir\(\)|Dir\.home|expanduser\(['"]~\/?['"]\))\s*[,)]/.test(src)) {
      this.hit('RECURSIVE_DELETE', 'Inline code deletes the home directory.');
    }
    const qx = /(?:qx|%x)\s*([{(/|])([\s\S]*?)[)}/|]/.exec(src);
    if (qx) this.script(qx[2]);
  }
}

function show(s) {
  return JSON.stringify(s.replaceAll(U, '<unresolved>').replaceAll(R, '<unresolved>').replace(/[^\x20-\x7e]/g, '?').slice(0, 120));
}

function printf([fmt = '', ...args]) {
  const f = unescape(fmt);
  let out = '', n = 0;
  do {
    const start = n;
    out += f.replace(/%(%|[-0-9.]*([a-zA-Z]))/g, (_, a, c) => (a === '%' ? '%' : c === 'b' ? unescape(args[n++] ?? '') : args[n++] ?? ''));
    if (n === start) break;
  } while (n < args.length);
  return out;
}

/**
 * @param {string | {command?: string, argv?: string[], cwd?: string, env?: Record<string,string>}} input
 * @param {{opaqueShell?: 'block'|'allow'}} [options]  'allow' permits `curl … | sh` style input the gate cannot read.
 */
export function inspectCommand(input, options = {}) {
  const req = typeof input === 'string' ? { command: input } : input ?? {};
  const fail = (code, reason) => ({ blocked: true, codes: [code], findings: [{ code, reason }], programs: [], commands: [] });
  const hasArgv = Array.isArray(req.argv);
  if (hasArgv === (typeof req.command === 'string')) return fail('INVALID_REQUEST', 'Provide exactly one of command (string) or argv (array).');
  if (hasArgv && (!req.argv.length || !req.argv.every((a) => typeof a === 'string'))) return fail('INVALID_REQUEST', 'argv must be a non-empty array of strings.');
  if (req.cwd != null && (typeof req.cwd !== 'string' || !req.cwd.startsWith('/'))) return fail('INVALID_REQUEST', 'cwd must be an absolute path.');
  if (req.env != null && (typeof req.env !== 'object' || !Object.values(req.env).every((v) => typeof v === 'string'))) return fail('INVALID_REQUEST', 'env must map names to strings.');
  const text = hasArgv ? req.argv.join('\n') : req.command;
  if (text.length > MAX_INPUT) return fail('TOO_COMPLEX', `Command is longer than ${MAX_INPUT} characters.`);
  if (/[\0\uE000-\uE004]/.test(text)) return fail('INVALID_REQUEST', 'Command contains a forbidden control character.');

  const a = new Analyzer({ cwd: req.cwd ?? null, env: req.env ?? {}, opaqueShell: options.opaqueShell });
  try {
    if (hasArgv) a.exec(req.argv, NONE);
    else {
      a.script(req.command); // first pass learns variables, second sees uses that precede assignments
      a.findings.clear(); a.commands.length = 0;
      a.script(req.command);
    }
  } catch (e) {
    a.hit(e instanceof GateError ? e.code : 'GATE_FAULT', e instanceof GateError ? e.message : 'The gate failed while checking this command.');
  }
  const findings = [...a.findings].map(([code, reason]) => ({ code, reason }));
  return { blocked: findings.length > 0, codes: findings.map((f) => f.code), findings, programs: [...a.programs], commands: a.commands };
}
