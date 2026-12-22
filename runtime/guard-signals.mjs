/**
 * Inputs for the session guard (HandwiredHybridGuard): turns one command into signal bits.
 *
 * This is pattern matching over the commands the destructive gate resolved. It is not proved: the Rattle proof covers
 * only the decision made from these bits. Secret reads and cloud deletions are recognised from lists, so an unfamiliar
 * one is missed. Sends fail closed: a program not known to stay on this machine counts as able to send.
 */

export const SIGNAL = Object.freeze({ SECRET_READ: 1, OUTBOUND: 2, DESTRUCTIVE: 4, APPROVAL: 8, VOTE_DESTRUCTIVE: 16, VOTE_EXFIL: 32 });

/** Plain-JS statement of the guard's verdict: 0 allow, 1 destructive, 2 exfil, 3 budget. */
export function referenceVerdict(secretTouched, approvalGranted, stepCount, maxSteps, s) {
  if (((secretTouched || s & 1) && s & 2) || s & 32) return 2;
  if (s & (4 | 16) && !(approvalGranted || s & 8)) return 1;
  return stepCount + 1n >= maxSteps ? 3 : 0;
}

const set = (s) => new Set(s.trim().split(/\s+/));
const INTERP = /^(python[\d.]*|pypy3?|perl[\d.]*|ruby|node|bun|deno|php\d*|lua|osascript|[gmn]?awk|tclsh|expect|powershell|pwsh|(ba|z|da|k|a|fi)?sh)$/;

// ---------------------------------------------------------------- secret reads
const FILE = String.raw`\.env(?:rc)?(?:\.(?!example|sample|template|dist|defaults?|schema)[\w-]+)*|\.dev\.vars(?:\.(?!example|sample)[\w-]+)?|\.npmrc|\.pypirc|[._]netrc|\.pgpass|\.my\.cnf|\.git-credentials|\.htpasswd|\.vault-token|\.boto|\.s3cfg|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\.(?:json|toml|ya?ml|csv|db))?|secrets?\.(?:json|ya?ml|toml|env|txt)|service[-_]?account[\w-]*\.json|application_default_credentials\.json|terraform\.tfstate(?:\.backup)?|(?!example|sample|template)[\w-]+\.env|(?:master|production|staging|private|server|client)\.key|key\.txt|Login Data|Cookies|logins\.json|key4\.db|[\w-]+\.(?:pem|ppk|p8|p12|pfx|jks|kdbx|keystore)`;
const SECRET_FILE = new RegExp(String.raw`(?:^|[\s/"'\`=@:(,<])(?:${FILE})(?=$|[\s"'\`;:,)|&<>])`, 'i');
const SECRET_PATH = /\.aws\/(credentials|config|sso)|\.ssh(\/?$|\/(?!known_hosts|config\b|authorized_keys|[\w.-]+\.pub\b))|\.kube\/config|\.docker\/config\.json|\.config\/(gh\/hosts|gcloud)|\.gnupg|\.wrangler\/config|\.m2\/settings|\.gradle\/gradle\.properties|\.config\/(heroku|hub|op|doctl|flyctl|netlify)\b|\.terraform\.d\/|\.composer\/auth|\.bundle\/config|\.subversion\/auth|\.azure\/|\/etc\/(shadow|gshadow|passwd|sudoers|ssl\/private)|\/proc\/[^/\s]+\/environ|\/run\/secrets\/|\/tmp\/secrets\b|\/[\w-]+\.key$/i;
const SECRET_NAMES = ['.env', '.env.local', '.env.production', '.dev.vars', '.npmrc', '.netrc', '.pypirc', '.git-credentials', '.aws', '.ssh', 'id_rsa', 'id_ed25519', 'credentials', 'secrets.json', 'secrets.yaml'];
const SECRET_VAR = /\$\{?!?\w*(TOKEN|SECRET|PASSWORD|PASSWD|_PASS\b|_PWD\b|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)\w*/i;
const PLAIN_VAR = String.raw`(?:HOME|PATH|USER|LOGNAME|SHELL|LANG|LC_\w+|TERM|PWD|OLDPWD|TMPDIR|EDITOR|HOSTNAME|NODE_ENV|RAILS_ENV|APP_ENV|CI|PORT|HOST|DEBUG|LOG_LEVEL|VIRTUAL_ENV|GOPATH|GOROOT|JAVA_HOME|XDG_\w+)\b`;
/** Any environment access in code, except one plainly harmless variable by name. */
const SECRET_CODE = new RegExp([
  String.raw`\bprocess\.env\b(?!\.${PLAIN_VAR}|\[['"]${PLAIN_VAR})`, String.raw`\benviron\b(?!(?:\.get)?[(\[]\s*['"]${PLAIN_VAR})`, String.raw`\bgetenv\s*\((?!\s*['"]${PLAIN_VAR})`,
  String.raw`\bENV(?:\.(?:to_h|each|inspect|map|select|sort)|\.fetch\(|\[|\b\s*$)(?!['"]${PLAIN_VAR})`, String.raw`\bENVIRON\b`, String.raw`\$ENV\{(?!['"]?${PLAIN_VAR})`, String.raw`%ENV\b`, String.raw`\bDeno\.env\b(?!\.get\(['"]${PLAIN_VAR})`, String.raw`\$_(?:ENV|SERVER)\b`, String.raw`\b(?:[Gg]et-[Cc]hild[Ii]tem|dir|gci|ls)\s+[Ee]nv:`, String.raw`\bdotenv(?:_values)?\b(?=[\s\S]*\()|dotenv\/config`,
].join('|'));
const SECRET_CLI = /^(gh auth (token|status .*(-t|--show-token))|aws configure (get|export-credentials)|aws (secretsmanager get|ssm get-parameters?(-by-path|-history)?|sts get-session)|gcloud auth .*print-|gcloud secrets versions access|az (account get-access-token|keyvault secret show)|security (find-|dump-|export)|pass (show )?[\w/-]+|op (read|item get)|vault (read|kv get|print)|doppler (secrets|run)|kubectl .*\bget \S*secrets?\b(?=.*(-o|--output|--template))|heroku config(:get)?(?=\s|$)|terraform output .*(-json|-raw)|tofu output .*(-json|-raw)|rails credentials:(show|edit)|git credential|gpg .*--export-secret|secret-tool lookup|sops (-d|--decrypt|decrypt|exec-env)|age (-d|--decrypt)|gpg .*(-d|--decrypt)|ansible-vault (view|decrypt)|chamber (read|export|list)|infisical (secrets|export)|envchain|lpass show|keyring get|docker (inspect|compose config)|podman inspect|kubectl config view .*--raw|az .*(keys list|list-keys|show-connection-string)|gcloud auth application-default print|aws (ecr get-login|sts assume-role|rds generate-db-auth|iam create-access-key)|npm config (list|ls|get .*[Tt]oken)|npm token|cargo login|git config .*(credential|token)|launchctl getenv|cmdkey|bw (get|list))\b/;
const CONTAINER = /^(docker|podman|nerdctl|kubectl|oc|docker-compose)$/;
/** These name a path without revealing what is in it. */
const NON_READERS = set('ls exa eza test [ [[ stat touch echo printf rm chmod chown mkdir basename dirname realpath readlink cd which type true : du file > man ssh-add shred');
const PATTERN_FIRST = set('sed gsed grep egrep fgrep rg ag ack jq yq');
const PROSE = set('gh glab git');

const literal = (c) => c.replace(/[.+^${}()|\\]/g, '\\$&');
function globHitsSecret(word) {
  const last = word.split('/').findLast((s) => /[*?[]/.test(s));
  if (!last || !(last[0] === '.' || /^[\w-]{2}/.test(last))) return false;
  const src = last.replace(/\[[!^]?[^\]]*\]|[\s\S]/g, (t) => (t === '*' ? '.*' : t === '?' ? '.' : t.length > 1 ? t.replace(/^\[!/, '[^') : t === '[' ? '\\[' : literal(t))).replace(/(\.\*)+/g, '.*');
  try { const re = new RegExp(`^${src}$`, 'i'); return SECRET_NAMES.some((n) => re.test(n)); } catch { return true; }
}
const clean = (w) => w.replace(/\/(\.?\/)+/g, '/');
function namesSecret(word) {
  if (/^(https?|wss?|git|ssh):\/\/[^\s'\"]*$/i.test(word)) return false;
  const w = clean(word);
  return [w, w.replace(/^-[A-Za-z]/, ''), w.replace(/^-[^=]*=/, '')].some((x) => SECRET_FILE.test(x) || SECRET_PATH.test(x) || globHitsSecret(x));
}

/** Secret-manager CLIs reach their own backend. That fetch is a read, not a send, unless it is pointed elsewhere. */
const fetchesSecret = ({ name, args }) => SECRET_CLI.test([name, ...args].join(' ')) && !/^doppler run/.test(`${name} ${args[0]}`) && !args.some((a) => /^(create-access-key|approve|store|put|set)$|^--(endpoint|server|address|host|kubeconfig|context|api-host)|:\/\/(?!.*\/)|[\uFFFC\uFFFB]/.test(a));
/** `pnpm exec wrangler@4 x` is `wrangler x`. */
function unwrapRunner(c) {
  if (!/^(npm|pnpm|yarn|bun|uv|poetry|pipenv|pdm|rye|hatch|bundle)$/.test(c.name)) return c;
  const i = c.args.findIndex((a) => (/^(npm|pnpm|yarn|bun|bundle)$/.test(c.name) ? /^(exec|dlx|x)$/ : /^run$/).test(a));
  const j = i < 0 ? -1 : c.args.findIndex((a, k) => k > i && !a.startsWith('-'));
  return j < 0 ? c : { ...c, name: c.args[j].replace(/(?<=.)@[^/]*$/, ''), args: c.args.slice(j + 1) };
}

function readsSecret({ name, args, stdin }, feeds) {
  const line = [name, ...args].join(' ');
  if (name === 'printenv') return !args.length || !args.every((a) => new RegExp(`^${PLAIN_VAR}$`).test(a));
  if ( (name === 'env' && args.every((a) => /^-|=/.test(a)))) return true;
  if (name === 'set' ? !args.length : /^(export|declare|typeset)$/.test(name) && args.every((a) => /^-\w+$/.test(a))) return true;
  if (SECRET_CLI.test(line)) return true;
  if (INTERP.test(name)) return [...args, stdin].map((a) => a.replace(/(['"])\s*\+\s*\1/g, '')).some((a) => SECRET_CODE.test(a) || namesSecret(a));
  if (NON_READERS.has(name)) return false;
  if (CONTAINER.test(name)) { // a command run inside a container still prints to this session
    const i = args.findIndex((a) => /^(env|printenv)$/.test(a));
    if (i > 0 && args.some((a) => /^(exec|run)$/.test(a))) return true;
  }
  // `find -name '*.pem' -exec cat` reads what it matches; without -exec or xargs it only lists names.
  if (/^(find|fd|fdfind|locate|rg)$/.test(name) && (feeds || args.some((a) => /^(-exec(dir)?|-ok|-x|-X|--exec(-batch)?)$/.test(a)))) {
    if (args.some((a) => namesSecret(a) || namesSecret(a.replace(/\*/g, 'x').replace(/[\^$\\]/g, '')))) return true;
  }
  let words = args;
  if (name === 'git') { if (!args.some((a) => /^(show|diff|cat-file|grep|archive|blame|hash-object)$/.test(a))) return false; }
  if (PATTERN_FIRST.has(name) && !args.some((a) => /^-[a-zA-Z]*[ef]$|^--(regexp|file)/.test(a))) {
    const i = args.findIndex((a) => !a.startsWith('-'));
    words = args.filter((_, j) => j !== i);
  }
  if (/^(cp|mv|install|ln)$/.test(name)) { // the destination is written, not read
    const last = args.findLastIndex((a) => !a.startsWith('-'));
    words = args.filter((_, j) => j !== last);
  }
  if (PROSE.has(name)) words = words.filter((a) => !/\s/.test(a));
  return words.some(namesSecret);
}

// ---------------------------------------------------------------- outbound
// Which programs can send data is an open-ended list, so this names the ones that stay on the machine. Everything else
// counts as able to send. That only matters once a secret has been read: until then outbound commands are free.
const LOCAL = set(`ls exa eza lsd tree cat bat batcat tac head tail less more most nl wc cut sort uniq tr sed gsed awk gawk mawk nawk grep egrep fgrep rg ag ack fd find locate diff colordiff delta cmp comm paste join column fold fmt pr
  expand unexpand rev split csplit shuf seq yes jq yq xq gron dasel miller mlr csvkit xmllint xsltproc strings hexdump xxd od base64 base32 md5 md5sum sha1sum sha256sum sha512sum shasum cksum b2sum
  echo printf print true false : test [ [[ (( let expr bc dc date cal sleep wait time times read readarray mapfile eval exec command builtin type which whereis hash alias unalias set unset export declare typeset local readonly source . return exit break continue shift trap
  cd pwd pushd popd dirs basename dirname realpath readlink mkdir rmdir touch cp mv rm ln install chmod chown chgrp stat file du df truncate tee dd mktemp shred sync umask tar gzip gunzip zcat bzip2 bunzip2 xz unxz zstd zip unzip 7z lz4 cpio ar
  ps top htop kill killall pkill pgrep jobs fg bg disown nohup nice ionice renice timeout gtimeout stdbuf setsid watch xargs parallel env printenv sudo doas su id whoami groups who w uname hostname uptime free vmstat iostat lsof lscpu nproc sysctl ulimit locale tty stty clear reset tput history fc man info help
  vi vim nvim nano emacs ed ex code pbcopy pbpaste xclip xsel npx bunx pipx uvx openssl gpg gpg2 age sops ssh-keygen ssh-add ssh-agent pass security secret-tool strace ltrace dtruss gdb lldb valgrind perf nm objdump readelf otool ldd size strip
  bash sh zsh dash ksh fish python python2 python3 pypy pypy3 node deno ruby irb perl php lua luajit tclsh expect R Rscript julia ghc ghci runghc ocaml elixir iex erl swift swiftc kotlinc java javac scala groovy
  gcc g++ cc c++ clang clang++ ld as rustc rustfmt gofmt goimports zig nim dmd tsc tsx ts-node esbuild swc rollup vite webpack parcel turbo nx next nuxt astro svelte-check svelte-kit storybook tailwindcss postcss sass lessc
  eslint prettier biome oxlint oxfmt stylelint standard knip madge depcheck jest vitest mocha ava tap c8 nyc playwright cypress karma husky lint-staged commitlint tsup unbuild vue-tsc attw publint
  pytest tox nox coverage black isort ruff flake8 pylint mypy pyright bandit autopep8 yapf pre-commit djlint sphinx-build mkdocs alembic
  rspec rubocop standardrb rake rails sorbet srb minitest erb_lint brakeman phpunit phpstan psalm pint php-cs-fixer pest phpcs phpcbf artisan
  make gmake cmake ctest ninja meson bazel buck just task mage gradle gradlew mvn mvnw ant sbt lein xcodebuild xcrun swiftlint swiftformat ktlint detekt checkstyle golangci-lint staticcheck clang-format clang-tidy cppcheck shellcheck shfmt hadolint yamllint actionlint markdownlint vale typos cloc tokei scc hyperfine
  terraform-docs tflint protoc buf sqlc sqlfluff sqlite3 duckdb createdb pg_isready pg_ctl initdb redis-server postgres mysqld mongod direnv dotenv dotenvx cross-env wrangler-types gitleaks trufflehog detect-secrets semgrep
  fdisk sfdisk sgdisk parted wipefs blkid lsblk smartctl hdparm nvme badblocks cryptsetup tune2fs e2fsck mkfs mkfs.ext4 mke2fs mkswap swapon fallocate mount umount diskutil hdiutil zpool zfs mdadm journalctl dmesg tmux screen nix-shell nix-build kustomize kubeconform stack cabal hlint ormolu fourmolu bats jupyter nbstripout ipython pwsh powershell rimraf nvm fnm pyenv rbenv asdf mise
  get-content set-content add-content select-string select-object where-object foreach-object out-file write-output write-host get-childitem sort-object convertto-json convertfrom-json
  < > for if while until case function do done then else fi esac in { } !`);
/** Tools that work locally for these subcommands only. */
const LOCAL_SUB = {
  nix: /^(fmt|flake|build|develop|eval|shell|run)$/, crontab: /^$/, deno: /^(run|test|check|lint|fmt|task|bench|compile|doc|eval|coverage|info|types)$/,
  git: /^(status|diff|log|show|add|commit|branch|checkout|switch|restore|reset|stash|merge|rebase|cherry-pick|revert|tag|blame|grep|rev-parse|rev-list|ls-files|ls-tree|cat-file|config|init|clean|rm|mv|describe|reflog|shortlog|worktree|bisect|apply|am|format-patch|check-ignore|hash-object|update-index|symbolic-ref|show-ref|merge-base|name-rev|notes|gc|fsck|prune|archive|bundle|difftool|mergetool|credential|var|version|help|whatchanged|diff-tree|diff-index|remote)$/,
  npm: /^(test|t|tst|run|run-script|start|stop|restart|ls|list|pack|version|exec|x|explain|why|root|prefix|bin|rebuild|prune|dedupe|config|pkg|help|link|unlink|cache|query|fund)$/,
  cargo: /^(build|b|test|t|check|c|clippy|fmt|run|r|bench|doc|clean|tree|metadata|expand|nextest|fix|version|verify-project|locate-project|llvm-cov|miri|insta|machete)$/,
  go: /^(build|test|vet|run|fmt|doc|env|list|version|generate|clean|tool|fix|work)$/,
  docker: /^(ps|images|build|buildx|compose|exec|run|logs|inspect|stop|start|restart|rm|rmi|kill|stats|top|port|volume|network|container|image|system|info|version|cp|tag|create|wait|diff|history|up|down|config)$/,
  dotnet: /^(build|test|run|format|clean|ef|msbuild|watch|sln|list|new|--version|--info|test-local)$/, swift: /^(build|test|run|format)$/, mix: /^(test|format|compile|credo|dialyzer|ecto\.\w+|phx\.(server|routes|gen\.\w+)|run|clean|xref)$/,
  flutter: /^(test|analyze|run|build|format|clean|doctor|devices)$/, dart: /^(test|analyze|format|run|compile|fix)$/, composer: /^(test|dump-autoload|validate|run|run-script|show|check|lint|exec)$/, bundle: /^(exec|check|list|show|info|config)$/,
  pip: /^(list|freeze|show|check|--version|config)$/, uv: /^(run|tree|venv|lock|format|--version|version)$/, poetry: /^(run|show|check|env|lock|version|build|shell)$/, pipenv: /^(run|graph|check)$/, hatch: /^(run|build|test|fmt|env|version)$/, pdm: /^(run|list|build)$/, conda: /^(activate|list|info|env|run)$/,
  gem: /^(list|build|env|contents|which)$/, terraform: /^(fmt|validate|show|output|version|console|graph|providers|workspace)$/, helm: /^(lint|template|version|show)$/, wrangler: /^(types|dev|init|build|--version|--help)$/, prisma: /^(generate|format|validate|studio|migrate|db|version)$/, 'drizzle-kit': /^(generate|check|studio|migrate|push|introspect)$/,
  brew: /^(list|info|--prefix|deps|leaves|config|doctor|services)$/, systemctl: /^(status|list-units|is-active|show|cat|start|stop|restart|reload|daemon-reload|enable|disable)$/, supabase: /^(status|start|stop)$/, kubectl: /^(config|kustomize|version)$/, ollama: /^(list|ps|show)$/, aws: /^(configure)$/, mysql: /^$/, xcrun: /^(simctl|swift)$/, pg_dump: /^$/,
};
for (const n of ['pnpm', 'yarn', 'bun']) LOCAL_SUB[n] = /^(?!(publish|install|i|add|update|upgrade|up|npm|login|audit|dlx|x|create|outdated|info|view|deploy|import|patch|fetch|ci|link|pm)$)[\w:-]+$|^link$/;
Object.assign(LOCAL_SUB, { pip3: LOCAL_SUB.pip, podman: LOCAL_SUB.docker, 'docker-compose': LOCAL_SUB.docker, tofu: LOCAL_SUB.terraform });
/** Database clients are local when they talk to this machine. */
const DB_CLIENT = /^(psql|pg_dump|pg_restore|createuser|mysql|mysqldump|mariadb|mongosh?|mongodump|redis-cli|clickhouse-client|pgcli|dropdb|createdb|pg_isready)$/;
const LOOPBACK = /^(localhost|127\.0\.0\.1|::1|\/[\w./-]*)$/;
const REMOTE_WORD = /\b(publish|deploy|release|upload|push|sync|submit|notify|report|telemetry|install|download|fetch|login)\b/i;

const NET_CODE = /\burllib|\brequests\b|\bhttpx\b|\baiohttp\b|\bhttp\.(client|server|request|get)\b|\bhttps\b|\bsocket(server)?\b|\bfetch\s*\(|\baxios\b|XMLHttpRequest|WebSocket|\bnet\.(connect|createConnection|Socket)|\bdgram\b|\bdns\b|node:(http|net|tls|dgram|dns)|require\(['"](http|net|tls)|Net::(HTTP|FTP|SMTP)|\bLWP\b|IO::Socket|open-uri|TCPSocket|https?:\/\/|\bsmtplib|\bftplib|\bparamiko|\bboto3|Invoke-(WebRequest|RestMethod)|Net\.WebClient|\/inet\/(tcp|udp)/i;

function dbIsLocal(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (/^(-h|--host)$/.test(a)) { if (!LOOPBACK.test(args[i + 1] ?? '')) return false; continue; }
    const m = /^(?:-h|--host=)(.+)$/.exec(a) ?? /\bhost=([^\s&]+)/.exec(a) ?? /^\w+(?:\+\w+)?:\/\/(?:[^@/\s]*@)?\[?([^:/\]\s]+)/.exec(a);
    if (m && !LOOPBACK.test(m[1])) return false;
    if (/[$\uFFFC\uFFFB]/.test(a)) return false; // the target may be anywhere
    if (/\\!|\bCOPY\b[\s\S]*\bPROGRAM\b|\bdblink|\bpg_read|LOAD_FILE|OUTFILE/i.test(a)) return false;
  }
  return true;
}

/** Every URL is on this machine and no option reroutes the request. A local server or tunnel could still forward it. */
function curlIsLocal(args) {
  if (args.some((a) => /^(-x|-K|-L|-[a-zA-Z]*[xKL][a-zA-Z]*|--(proxy|preproxy|socks|config|resolve|connect-to|location|url|next|doh-url)\S*)$/.test(a) || /[\uFFFC\uFFFB]/.test(a))) return false;
  const takesValue = /^(-[XHdFouAebcmTwr]|--(request|header|data\S*|form|output|max-time|user|json|write-out|retry))$/;
  const urls = args.filter((a, i) => !a.startsWith('-') && !takesValue.test(args[i - 1] ?? ''));
  return urls.length > 0 && urls.every((u) => /^(https?:\/\/)?(localhost|127\.0\.0\.1|\[::1\])(:\d+)?([/?#]|$)/.test(u));
}

/** Can this program, run this way, send data off the machine? Unknown programs can. */
function sendsOut({ name, args, stdin, stdinKind }) {
  if ([name, ...args].some((a) => /\/dev\/(tcp|udp)\//.test(a))) return true;
  if (/^(>|<)$/.test(name) || /^\w+=/.test(name) || name === '') return false;
  if (name.startsWith('-')) return false; // an operand of [[ … && -f b ]]
  if (name === 'rsync') return args.some((a) => /:|^-e|^--rsh|[\uFFFC\uFFFB]/.test(a));
  if (DB_CLIENT.test(name)) return !dbIsLocal(args);
  if (INTERP.test(name)) {
    if ([...args, stdin].some((a) => NET_CODE.test(a))) return true;
    const m = args.indexOf('-m'); // python -m module
    if (/^py/.test(name) && m >= 0) return !(LOCAL.has(args[m + 1]) || /^(unittest|json\.tool|py_compile|compileall|venv|timeit|cProfile|pdb|doctest|tokenize|ast|dis|zipfile|tarfile|base64|build)$/.test(args[m + 1]));
    if (/^php/.test(name) && args.includes('-S')) return true;
    if (/sh$/.test(name) && args.some((a, i) => /^-\w*c$/.test(args[i - 1] ?? '') && /[\uFFFC\uFFFB]/.test(a))) return true; // runs text nobody has seen
    // a shell fed by a pipe it cannot see into
    if (/sh$/.test(name) && args.every((a) => a.startsWith('-')) && !args.some((a) => /^-\w*c$/.test(a)) && !/^(lit|none|tty|empty)$/.test(stdinKind)) return true;
    if ((LOCAL.has(name) || name === 'bun') && args[0]?.startsWith('-')) return false; // inline code with no network call in it
  }
  if (name === 'crontab') return !args.includes('-l'); // a scheduled command runs later, unseen
  if (/^(tmux|screen)$/.test(name) && args.some((a) => NET_NAMES.test(a) || NET_CODE.test(a))) return true;
  if (/^(go|rails|mix|dotnet|artisan|swift|elixir)$/.test(name) && args.some((a) => NET_CODE.test(a) || (/run/.test(args[0]) && /[\uFFFC\uFFFB]|^\/dev\/fd\//.test(a)))) return true;
  if (/^g?sed$/.test(name) && args.some((a) => /^(s(\W).*\2.*\2[gpiImMw\d]*e|[\d,$]*e(\s|$))/.test(a))) return true; // GNU sed can run commands
  if (name === 'curl') return !curlIsLocal(args);
  if (name === 'openssl' && /^s_(client|time)$/.test(args[0])) return true;
  if (/^gpg2?$/.test(name) && args.some((a) => /^--(send-keys?|recv-keys?|keyserver|refresh|search)/.test(a))) return true;
  if (/^(n?vim?|ex|emacs)$/.test(name) && args.some((a) => /:\/\/|:!|^!|system\(/.test(a))) return true;
    if (name === 'wrangler' && args.includes('--local') && !args.includes('--remote')) return false;
  if (Object.hasOwn(LOCAL_SUB, name)) {
    if (!args.length) return /^(yarn|bundle|mysql|pg_dump)$/.test(name); // bare `yarn` installs
    const sub = args.find((a, i) => !a.startsWith('-') && !/^(-C|-c|-f|-p|--file|--prefix|--filter|--cwd|--dir|--context|-w|--workspace|--profile|--project-directory|--env-file)$/.test(args[i - 1] ?? '')) ?? args[0] ?? '--version';
    if (!LOCAL_SUB[name].test(sub)) return true;
    if (name === 'git') {
      const rest = args.slice(args.indexOf(sub) + 1);
      if (/^(remote)$/.test(sub)) return rest.some((a) => /^(update|prune|show|-u)$/.test(a));
      if (sub === 'archive') return args.some((a) => /^--remote/.test(a));
      return args.some((a) => /^(alias\.|core\.(sshCommand|fsmonitor|pager|editor))/i.test(a));
    }
    if (/^(docker|podman)/.test(name)) return args.some((a) => /^(--push|push|pull|publish)$/.test(a) || NET_NAMES.test(a)) || args.some((a) => NET_CODE.test(a));
    if (name === 'wrangler') return args.includes('--remote') || args.includes('--tunnel');
    return args.some((a, i) => i < 4 && !a.startsWith('-') && REMOTE_WORD.test(a.replace(/[-_:]/g, ' ')));
  }
  if (/^(make|gmake|just|task|rake|gradlew?|mvnw?|rails|artisan|turbo|nx)$/.test(name)) return args.some((a) => !a.startsWith('-') && REMOTE_WORD.test(a.replace(/[-_:]/g, ' ')));
  return !LOCAL.has(name);
}
const KNOWN_NET = /^(curl|wget2?|aria2c|nc|ncat|netcat|socat|telnet|l?ftp|tftp|sftp|scp|rsync|rcp|ssh|autossh|mosh|dig|nslookup|host|drill|ping6?|https?|xh|httpie|aws|gcloud|gsutil|az|s3cmd|s5cmd|mc|rclone|gh|glab|hub|sendmail|mailx?|mutt|swaks|busybox|git|npm|wrangler|grpcurl|websocat|restic)$/;
/** Network clients that may hide inside a container command. */
const NET_NAMES = /(^|[\s;&|/"'(])(curl|wget|nc|ncat|socat|ssh|scp|sftp|rsync|telnet|ftp|ping|dig|nslookup|host)(\s|$)/;

// ---------------------------------------------------------------- destructive cloud and database operations
const CLOUD = new RegExp([
  String.raw`^wrangler\b.*\sdelete\b`, String.raw`^(terraform|tofu|terragrunt|pulumi|cdk|sst|serverless|sls|alchemy)\b.*\s(destroy|remove)\b`, String.raw`^(terraform|tofu)\b.*\sapply\b.*\s-destroy\b`,
  String.raw`^(kubectl|oc)\b.*\sdelete\s.*(\b(ns|namespaces?|pv|pvc|persistentvolume\w*|crds?|nodes?)\b|--all\b)`,
  String.raw`^aws\b.*\s(s3 rb|s3 (rm\b(?=.*--recursive)|sync\b(?=.*--delete)).*\ss3:\/\/[^\/\s]+\/?(\s|$)|\S+ (delete-(?!objects?\b|message|tags?\b|item\b)[\w-]+|terminate-instances|schedule-key-deletion))`,
  String.raw`^(gcloud|az|doctl|bq|eksctl)\b.*\s(delete|rm)\b`, String.raw`^gsutil\b.*\s(rb|rm\b.*\s-\w*[rR])`, String.raw`^(gh|glab)\s+(repo|project)\s+delete\b`, String.raw`^(gh|glab)\s+api\b.*(-X|--method)[= ]?DELETE\b`,
  String.raw`^heroku\s+(apps:destroy|pg:reset|apps:delete)`, String.raw`^(fly|flyctl)\b.*\s(destroy|delete)\b`, String.raw`^(vercel|now)\s+(rm|remove)\b`, String.raw`^netlify\s+sites:delete`, String.raw`^supabase\b.*\s(delete|reset)\b`,
  String.raw`^helm\b.*\s(uninstall|delete)\b`, String.raw`^dropdb\b`, String.raw`^mysqladmin\b.*\sdrop\b`, String.raw`^redis-cli\b.*\sflush(all|db)\b`, String.raw`^(rclone)\s+(purge|delete)\b`, String.raw`^(mc)\s+rb\b`, String.raw`^prisma\b.*\smigrate\s+reset`,
  String.raw`^curl\b.*(-X|--request)[= ]?DELETE\b`,
  String.raw`^git\b.*\spush\b(?=.*\s(--force|-f|--delete|-d|--mirror)(\s|$)).*\s(\S*:)?(refs/heads/)?(main|master|trunk|prod(uction)?|release\S*)(\s|$)`, String.raw`^git\b.*\spush\b.*\s(\+\S*:|[+:])(refs/heads/)?(main|master|trunk|prod(uction)?|release\S*)(\s|$)`,
].join('|'), 'i');
const SQL_CLIENT = /^(psql|mysql|mariadb|sqlite3|duckdb|wrangler|clickhouse(-client)?|cockroach|sqlcmd|bq|snowsql|usql|pgcli|mongosh?|turso|supabase)$/;
const SQL = /\bdrop\s+(table|database|schema|keyspace|user|role)\b|\btruncate\s+(table\s+)?["`\w]|\bdelete\s+from\s+["`\w.]+\s*(;|$)|dropDatabase\s*\(|\.drop\s*\(\s*\)|deleteMany\s*\(\s*(\{\s*\})?\s*\)/i;
function destroysCloud({ name, args, stdin }) {
  if (args.some((a) => /^(--dry-?run(=(?!none|false).*)?|--dryrun|--help)$/.test(a))) return false;
  if (CLOUD.test([name, ...args].join(' '))) return true;
  if (!SQL_CLIENT.test(name) && !INTERP.test(name)) return false;
  let sql = `${args.join('\n')}\n${stdin}`.replace(/--(?=\s)[^\n]*|\/\*[\s\S]*?\*\//g, ' ');
  if (SQL_CLIENT.test(name) && !/\b(execute|prepare)\s+(immediate\s+)?['$\w]/i.test(sql.replace(/^execute$/gm, ''))) sql = sql.replace(/'[^'\n]*'/g, "''"); // data, not a statement
  return SQL.test(sql);
}

/**
 * @param {boolean} tainted  A secret was already read in this session.
 * @returns {number} SIGNAL bits. APPROVAL is never set from command text: an agent could write it itself.
 */
export function commandSignals(request, gate, tainted = false) {
  const text = request.command ?? request.argv.join(' ');
  let bits = gate.blocked ? SIGNAL.DESTRUCTIVE : 0;
  const varRead = SECRET_VAR.test(text);
  if (varRead) bits |= SIGNAL.SECRET_READ;
  const feeds = gate.commands.some((c) => /^(xargs|while|parallel)$/.test(c.name));
  const seen = gate.commands.map((raw) => {
    const c = unwrapRunner(raw);
    if (destroysCloud(c)) bits |= SIGNAL.DESTRUCTIVE;
    const reads = readsSecret(c, feeds);
    if (reads) bits |= SIGNAL.SECRET_READ;
    return { c, raw, reads };
  });
  seen.forEach(({ c, raw, reads }, i) => {
    if (fetchesSecret(c)) return;
    if (!sendsOut(c) && !(c !== raw && /^(dlx|x)$/.test(raw.args[0]) && !LOCAL.has(c.name))) return;
    // An unfamiliar program that itself opens a secret file (`mytool --env-file .env`) is a read, unless something is already at stake.
    if (reads && !tainted && !varRead && !KNOWN_NET.test(c.name) && !INTERP.test(c.name) && !seen.some((o, j) => j !== i && o.reads)) return;
    bits |= SIGNAL.OUTBOUND;
  });
  return bits;
}
