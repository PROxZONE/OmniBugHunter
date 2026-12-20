import fs from 'node:fs';
import path from 'node:path';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

export function severityRank(severity) {
  const i = SEVERITIES.indexOf(severity);
  return i === -1 ? 0 : i;
}

export const IGNORE_MARKER = 'polyrun-ignore';

export const DEFAULT_IGNORED_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'out', 'coverage',
  '.cache', '.next', '.nuxt', '.tox', 'target', 'vendor', '__pycache__',
  '.venv', 'venv', '.pytest_cache', '.mypy_cache',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.pyw', '.php', '.rb',
  '.go', '.java', '.kt', '.kts', '.swift', '.c', '.cpp', '.cc', '.cxx', '.h',
  '.hpp', '.cs', '.rs', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.pl', '.pm',
  '.lua', '.r', '.sql', '.env', '.yaml', '.yml', '.json', '.toml', '.ini',
  '.cfg', '.conf', '.html', '.htm', '.vue', '.svelte', '.properties', '.groovy', '.dart',
]);

const ENV_FILE = /^\.env(\.[\w.-]+)?$/;

function isScannable(rel) {
  return ENV_FILE.test(path.basename(rel)) || SCANNABLE_EXTENSIONS.has(path.extname(rel).toLowerCase());
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;

const SQL_K = '(?:SELECT\\b|INSERT\\s+INTO\\b|UPDATE\\b|DELETE\\s+FROM\\b)';
const QUOTE = '["\'\\x60]';
const NOT_QUOTE = '[^"\'\\x60\\n]';

const ADMIN_ROUTE = /\b(?:app|router|server|api)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(\s*["'`][^"'`]*\badmin\b[^"'`]*["'`]/i;
const ADMIN_DECORATOR = /@(?:app|bp|blueprint)\.route\s*\(\s*["'`][^"'`]*\badmin\b/i;
const ADMIN_MAPPING = /@(?:Get|Post|Put|Delete|Request)Mapping\s*\(\s*["'][^"']*admin/i;
const AUTH_WORDS = /(auth|session|passport|jwt|token|login|middleware|authoriz|permission|guard|role|admin\.site|is_?admin|require_?admin|require_?auth|verify_?token|check_?admin|ensure_?admin|getUser|currentUser|req\.user)/i;

const FILE_SINK = /\b(?:readFile(?:Sync)?|writeFile(?:Sync)?|appendFile(?:Sync)?|createReadStream|createWriteStream|unlink(?:Sync)?|copyFile(?:Sync)?|sendFile|res\.download|open)\s*\(/;
const USER_INPUT = /\b(?:req(?:uest)?\.(?:params|query|body|files|cookies|headers)|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|sys\.argv|request\.args|process\.argv|flask\.request|self\.request)/;

const WEAK_RANDOM = /\bMath\.random\s*\(|\brandom\.(?:random|randint|randrange|choice|uniform)\s*\(|\brand\s*\(\s*\)/;
const SENSITIVE_NAME = /(?:token|secret|pass(?:word)?|pwd|session|otp|nonce|salt|api[_-]?key|csrf|\bid\b)/i;

export const RULES = [
  {
    id: 'SQLI-CONCAT',
    severity: 'critical',
    title: 'SQL statement concatenated with a variable',
    why: 'Values joined into a SQL string with "+" let any input change the meaning of the query (classic SQL injection).',
    fix: 'Use a parameterized query: cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)).',
    patterns: [new RegExp(SQL_K + '[^;\\n]*' + QUOTE + '\\s*\\+\\s*[\\w$.]', 'i')],
  },
  {
    id: 'SQLI-INTERP',
    severity: 'critical',
    title: 'SQL statement built with interpolated or formatted values',
    why: 'f-strings, template literals, .format() and % formatting put user input straight into the SQL text; an attacker can break out of the string.',
    fix: 'Use placeholders/prepared statements ("WHERE id = ?", (id,)) or the driver\'s named-parameter API instead of building SQL text.',
    patterns: [
      new RegExp(SQL_K + '[^\\n]*\\$\\{', 'i'),
      new RegExp('[fF]' + QUOTE + SQL_K + NOT_QUOTE + '*\\{', 'i'),
      new RegExp(SQL_K + NOT_QUOTE + '*' + QUOTE + '\\s*\\.\\s*format\\s*\\(', 'i'),
      new RegExp(SQL_K + NOT_QUOTE + '*' + QUOTE + '\\s*%\\s*[\\w(\\[]', 'i'),
    ],
  },
  {
    id: 'SQLI-PHP',
    severity: 'critical',
    title: 'PHP query with a variable interpolated into double-quoted SQL',
    why: 'PHP double-quoted strings expand $variables, so a query built that way executes whatever the variable contains.',
    fix: 'Use prepared statements: $stmt = $conn->prepare("... WHERE id = ?"); $stmt->bind_param("i", $id);',
    patterns: [/\b(?:mysqli_query|mysql_query|pg_query)\s*\(\s*\$\w+\s*,\s*"[^"\n]*\$[A-Za-z_]/],
  },
  {
    id: 'CMD-INJECT',
    severity: 'high',
    title: 'Shell command built from interpolated or concatenated values',
    why: 'Shell commands built from composed strings let input become part of the command; input like "; rm -rf /" runs as a second command.',
    fix: 'Pass arguments as an array (subprocess.run(["ping", host], shell=False)) or spawn with execFile/argv lists instead of shell strings.',
    patterns: [
      /\bexec\s*\(\s*["'`\x60][^"'`\x60\n]*\$\{/,
      /\bexec\s*\(\s*["'`\x60][^"'`\x60\n]*["'`\x60]\s*\+\s*[\w$.]/,
      /\bos\.(?:system|popen)\s*\(\s*f?["'][^"'\n]*\{/,
      /\bos\.(?:system|popen)\s*\(\s*["'][^"'\n]*["']\s*\+\s*[\w$.]/,
      /\bsubprocess\.\w+\s*\([^)\n]*shell\s*=\s*True/,
      /\bsubprocess\.\w+\s*\(\s*f?["'][^"'\n]*\{/,
    ],
  },
  {
    id: 'DYNAMIC-EVAL',
    severity: 'high',
    title: 'Dynamic code execution (eval / exec / new Function)',
    why: 'eval-style calls compile and run arbitrary strings, so any user-controlled value becomes code.',
    fix: 'Replace eval with data structures (JSON.parse, dict lookups) or a parser for the specific input you expect.',
    patterns: [/(?:^|[^\w.])eval\s*\(/, /new\s+Function\s*\(/, /(?:^|[^\w.])exec\s*\(/],
  },
  {
    id: 'UNSAFE-DESERIALIZE',
    severity: 'high',
    title: 'Deserializing untrusted data with a code-executing parser',
    why: 'pickle.loads, yaml.load without Loader, PHP unserialize and Java ObjectInputStream can construct arbitrary objects and run code.',
    fix: 'Use data-only formats (JSON) or yaml.safe_load; never deserialize data from users or the network with pickle/object streams.',
    patterns: [
      /\bpickle\.loads?\s*\(/,
      /\byaml\.load\s*\((?![^)\n]*Loader\s*=)/,
      /\bunserialize\s*\(\s*\$/,
      /\bnew\s+ObjectInputStream\s*\(/,
    ],
  },
  {
    id: 'SECRET-HARDCODED',
    severity: 'high',
    title: 'Hardcoded credential or API token in source',
    why: 'Secrets in source end up in git history, package artifacts and logs; anyone with the repo gets the credential.',
    fix: 'Load secrets from the environment or a vault (process.env.API_KEY) and rotate anything that was ever committed.',
    patterns: [
      /\b(?:password|passwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*["'][^"'\s${<]{6,}["']/i,
      /\b(?:password|secret|api[_-]?key|auth[_-]?token|access[_-]?token)\b\s*:\s*[A-Za-z0-9+/_=-]{12,}\s*$/i,
      /\bAKIA[0-9A-Z]{16}\b/,
      /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/,
      /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
      /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    ],
  },
  {
    id: 'AUTH-ADMIN',
    severity: 'high',
    title: 'Admin route with no visible authorization check',
    why: 'An /admin route whose handler chain shows no auth middleware is reachable by anyone who can reach the app.',
    fix: 'Wire your auth middleware into the route, e.g. app.get("/admin", requireAuth, requireAdmin, handler), and test it returns 401/403 without a session.',
    test(line) {
      if (AUTH_WORDS.test(line)) return false;
      return ADMIN_ROUTE.test(line) || ADMIN_DECORATOR.test(line) || ADMIN_MAPPING.test(line);
    },
  },
  {
    id: 'TLS-OFF',
    severity: 'high',
    title: 'TLS certificate verification disabled',
    why: 'Disabling certificate verification (Python requests, Node https, Go tls.Config) makes connections silently accept machine-in-the-middle attacker certificates.',
    fix: 'Keep verification on; if a self-signed test host is unavoidable, add its CA to the trust store instead of disabling the check.',
    patterns: [
      /verify\s*=\s*False/,
      /rejectUnauthorized\s*:\s*false/,
      /InsecureSkipVerify\s*:\s*true/,
      /CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b/,
    ],
  },
  {
    id: 'CRYPTO-WEAK',
    severity: 'medium',
    title: 'Weak hash (MD5/SHA-1), often for passwords',
    why: 'MD5 and SHA-1 are fast and broken; password hashes from them fall to cheap brute force.',
    fix: 'Hash passwords with bcrypt/scrypt/argon2; use SHA-256 or better elsewhere.',
    patterns: [
      /\bhashlib\.(?:md5|sha1)\s*\(/,
      /\b(?:md5|sha1)\s*\(\s*\$?\w*(?:pass|pwd|token|secret|cred)/i,
      /\bDigestUtils\.(?:md5|sha)\b/i,
      /createHash\s*\(\s*["'](?:md5|sha1)["']/,
    ],
  },
  {
    id: 'RANDOM-WEAK',
    severity: 'medium',
    title: 'Security value generated from a predictable random source',
    why: 'Non-cryptographic random generators are predictable; tokens, ids and codes built from them are guessable.',
    fix: 'Use crypto.randomUUID()/crypto.getRandomValues (JS) or the secrets module (Python) for tokens, session ids and codes.',
    test(line) {
      return WEAK_RANDOM.test(line) && SENSITIVE_NAME.test(line);
    },
  },
  {
    id: 'TRAVERSAL-USER-PATH',
    severity: 'medium',
    title: 'File opened using request-supplied input',
    why: 'A path built from request data can contain "../" and read or overwrite files outside the intended directory.',
    fix: 'Resolve the path, then verify the resolved result is still inside the allowed base directory before opening it.',
    test(line) {
      return FILE_SINK.test(line) && USER_INPUT.test(line);
    },
  },
  {
    id: 'DEBUG-EXPOSED',
    severity: 'low',
    title: 'Debug mode enabled in shipped code',
    why: 'Debug modes in shipped code (Django settings, Flask run options) leak stack traces, settings and interactive consoles.',
    fix: 'Drive debug mode from an environment variable and keep it off in production deployments.',
    patterns: [/^\s*DEBUG\s*=\s*True\b/, /app\.run\s*\([^)\n]*debug\s*=\s*True/],
  },
  {
    id: 'CORS-WILD',
    severity: 'low',
    title: 'Wildcard CORS policy',
    why: 'Access-Control-Allow-Origin: * lets any site read responses authenticated by cookies or by browsers that relax defaults.',
    fix: 'Echo an explicit allow-list of origins instead of "*".',
    patterns: [/Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*/i, /origin\s*:\s*["']\*["']/i],
  },
  {
    id: 'SHELL-EVAL',
    severity: 'medium',
    title: 'eval in a shell script',
    why: 'eval re-parses a string as shell code, so unexpanded input becomes commands and word-splits unexpectedly.',
    fix: 'Use arrays and quoted expansion ("$@") instead of eval; store code in functions, not strings.',
    extensions: ['.sh', '.bash', '.zsh'],
    patterns: [/^\s*eval\s+\S/],
  },
  {
    id: 'ENV-FILE',
    severity: 'info',
    title: 'Environment file scanned (may contain secrets)',
    why: '.env files hold credentials; if one is committed, every value in it is compromised.',
    fix: 'Keep .env out of version control (.gitignore), commit a .env.example instead, and rotate any secret that was ever committed.',
    testPath(relPath) {
      return ENV_FILE.test(path.basename(relPath));
    },
  },
];

function makeFinding(rule, relPath, line, column, snippet) {
  return {
    ruleId: rule.id,
    severity: rule.severity,
    title: rule.title,
    why: rule.why,
    fix: rule.fix,
    path: relPath.split(path.sep).join('/'),
    line,
    column,
    snippet: snippet.trim().slice(0, 200),
  };
}

export function scanText(relPath, content, rules = RULES) {
  const findings = [];
  const ext = path.extname(relPath).toLowerCase();
  const lines = content.split(/\r?\n/);
  for (const rule of rules) {
    if (rule.extensions && !rule.extensions.includes(ext)) continue;
    if (typeof rule.testPath === 'function' && rule.testPath(relPath)) {
      findings.push(makeFinding(rule, relPath, 1, 1, relPath));
      continue;
    }
    if (!rule.patterns && !rule.test) continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line || line.includes(IGNORE_MARKER)) continue;
      let hit = null;
      if (typeof rule.test === 'function' && rule.test(line, relPath)) hit = { index: 0 };
      if (!hit && Array.isArray(rule.patterns)) {
        for (const re of rule.patterns) {
          const m = re.exec(line);
          if (m) {
            hit = m;
            break;
          }
        }
      }
      if (hit) findings.push(makeFinding(rule, relPath, i + 1, hit.index + 1, line));
    }
  }
  return findings;
}

export function collectFiles(targets, { cwd = process.cwd() } = {}) {
  const out = [];
  const push = (abs, explicit) => {
    out.push({ abs, rel: path.relative(cwd, abs), explicit });
  };
  const walk = (dir) => {
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!DEFAULT_IGNORED_DIRS.has(entry.name)) walk(abs);
      } else if (entry.isFile()) {
        push(abs, false);
      }
    }
  };
  for (const target of targets) {
    const abs = path.resolve(cwd, target);
    let stat = null;
    try {
      stat = fs.statSync(abs);
    } catch {
      continue;
    }
    if (stat.isFile()) push(abs, true);
    else if (stat.isDirectory()) walk(abs);
  }
  return out;
}

export function scan(targets, { cwd = process.cwd(), rules = RULES } = {}) {
  const candidates = collectFiles(targets, { cwd });
  const findings = [];
  let scanned = 0;
  for (const { abs, rel, explicit } of candidates) {
    if (!explicit && !isScannable(rel)) continue;
    let buf = null;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      continue;
    }
    if (buf.length > MAX_FILE_BYTES || buf.includes(0)) continue;
    scanned += 1;
    findings.push(...scanText(rel.split(path.sep).join('/'), buf.toString('utf8'), rules));
  }
  return { files: scanned, findings };
}
