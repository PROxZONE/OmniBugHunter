import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { RULES, SEVERITIES, IGNORE_MARKER, scan, scanText, severityRank } from '../src/audit.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, '..', 'bin', 'polyrun.js');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'polyrun-audit-test-'));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

let counter = 0;
function makeDir(files) {
  const dir = path.join(tmp, `case-${++counter}`);
  fs.mkdirSync(dir, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

function runAudit(args, opts = {}) {
  return spawnSync(process.execPath, [bin, 'audit', ...args], {
    encoding: 'utf8',
    timeout: 30000,
    ...opts,
  });
}

test('severity ranking matches the documented order', () => {
  assert.deepEqual(SEVERITIES, ['info', 'low', 'medium', 'high', 'critical']);
  assert.ok(severityRank('critical') > severityRank('high'));
  assert.ok(severityRank('high') > severityRank('medium'));
  assert.ok(severityRank('medium') > severityRank('low'));
  assert.ok(severityRank('low') > severityRank('info'));
  assert.equal(severityRank('bogus'), 0);
});

test('SQL injection rules fire on concatenated, interpolated and formatted queries', () => {
  const lines = [
    `cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")`,
    'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
    'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)',
    'cursor.execute("SELECT * FROM users WHERE id = {}".format(uid))',
    'cursor.execute("SELECT * FROM users WHERE id = %s" % uid)',
  ];
  for (const line of lines) {
    const found = scanText('a.py', line).filter((f) => f.ruleId.startsWith('SQLI'));
    assert.ok(found.length > 0, `expected a SQLI finding for: ${line}`);
    assert.equal(found[0].severity, 'critical');
  }
  const php = scanText('a.php', 'mysqli_query($conn, "SELECT * FROM users WHERE id = $id");');
  assert.ok(php.some((f) => f.ruleId === 'SQLI-PHP'));
});

test('parameterized and plain SQL do not trigger SQL rules', () => {
  const clean = [
    'cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))',
    "db.query('SELECT * FROM users');",
    'db.query("SELECT * FROM users WHERE id = $1", [uid]);',
    'const q = "SELECT id FROM t";',
  ];
  for (const line of clean) {
    const found = scanText('a.js', line).filter((f) => f.ruleId.startsWith('SQLI'));
    assert.equal(found.length, 0, `unexpected SQLI finding for: ${line}`);
  }
});

test('hardcoded secrets are flagged, environment lookups are not', () => {
  const flagged = [
    'password = "hunter2secret"',
    'apiKey: "sk-live-abcdef123456"',
    'client_secret = "abc123xyz789"',
    'password: hunter2secret',
  ];
  for (const line of flagged) {
    assert.ok(
      scanText('config.py', line).some((f) => f.ruleId === 'SECRET-HARDCODED'),
      `expected SECRET finding for: ${line}`,
    );
  }
  const clean = [
    'password = process.env.PASSWORD',
    'password: "",',
    'const apiKey = config.apiKey;',
    'password: string;',
    'API_KEY: ${{ secrets.API_KEY }}',
  ];
  for (const line of clean) {
    assert.equal(
      scanText('config.js', line).some((f) => f.ruleId === 'SECRET-HARDCODED'),
      false,
      `unexpected SECRET finding for: ${line}`,
    );
  }
});

test('admin routes without an authorization check are flagged', () => {
  const flagged = [
    `app.get('/admin/panel', (req, res) => { res.render('admin'); });`,
    'router.post("/admin/users", createUser);',
    '@app.route("/admin/stats")',
    '@GetMapping("/admin/report")',
  ];
  for (const line of flagged) {
    assert.ok(
      scanText('srv.js', line).some((f) => f.ruleId === 'AUTH-ADMIN'),
      `expected AUTH-ADMIN for: ${line}`,
    );
  }
  const clean = [
    `app.get('/admin/panel', requireAuth, (req, res) => {});`,
    `app.get('/admin/panel', authMiddleware, handler);`,
    `router.post('/admin/users', requireAdmin, createUser);`,
    "path('admin/', admin.site.urls),",
    `app.get('/admin/panel', (req, res) => {}); // polyrun-ignore`,
  ];
  for (const line of clean) {
    assert.equal(
      scanText('srv.js', line).some((f) => f.ruleId === 'AUTH-ADMIN'),
      false,
      `unexpected AUTH-ADMIN for: ${line}`,
    );
  }
});

test('command injection, eval, unsafe deserialization, TLS and debug rules', () => {
  const cases = [
    ['a.py', 'os.system("ping " + host)', 'CMD-INJECT'],
    ['a.py', 'subprocess.run(f"ping {host}", shell=True)', 'CMD-INJECT'],
    ['a.js', 'exec(`ls ${dir}`)', 'CMD-INJECT'],
    ['a.js', 'eval(userInput)', 'DYNAMIC-EVAL'],
    ['a.py', 'exec(code)', 'DYNAMIC-EVAL'],
    ['a.py', 'pickle.loads(blob)', 'UNSAFE-DESERIALIZE'],
    ['a.py', 'yaml.load(data)', 'UNSAFE-DESERIALIZE'],
    ['a.php', 'unserialize($_COOKIE["x"])', 'UNSAFE-DESERIALIZE'],
    ['a.py', 'requests.get(url, verify=False)', 'TLS-OFF'],
    ['a.js', 'https.request(opts, { rejectUnauthorized: false })', 'TLS-OFF'],
    ['srv.py', 'DEBUG = True', 'DEBUG-EXPOSED'],
    ['run.sh', 'eval "$cmd"', 'SHELL-EVAL'],
  ];
  for (const [file, line, ruleId] of cases) {
    assert.ok(scanText(file, line).some((f) => f.ruleId === ruleId), `expected ${ruleId} for: ${line}`);
  }
  assert.equal(scanText('a.py', 'yaml.safe_load(data)').some((f) => f.ruleId === 'UNSAFE-DESERIALIZE'), false);
  assert.equal(scanText('a.py', 'subprocess.run(["ping", host])').some((f) => f.ruleId === 'CMD-INJECT'), false);
});

test('weak hash and weak random are flagged only for security contexts', () => {
  assert.ok(scanText('a.py', 'hashlib.md5(password.encode())').some((f) => f.ruleId === 'CRYPTO-WEAK'));
  assert.ok(scanText('auth.js', 'createHash("md5")').some((f) => f.ruleId === 'CRYPTO-WEAK'));
  assert.equal(scanText('a.py', 'hashlib.sha256(data)').some((f) => f.ruleId === 'CRYPTO-WEAK'), false);
  assert.ok(scanText('a.js', 'const token = Math.random().toString(36)').some((f) => f.ruleId === 'RANDOM-WEAK'));
  assert.ok(scanText('a.py', 'session_id = random.randint(1, 999999)').some((f) => f.ruleId === 'RANDOM-WEAK'));
  assert.equal(scanText('a.js', 'const width = Math.random() * 100').some((f) => f.ruleId === 'RANDOM-WEAK'), false);
});

test('path traversal needs a file sink and request input on the same line', () => {
  assert.ok(
    scanText('a.js', 'fs.readFile(req.params.file, cb)').some((f) => f.ruleId === 'TRAVERSAL-USER-PATH'),
  );
  assert.ok(
    scanText('a.py', 'open(request.args["path"])').some((f) => f.ruleId === 'TRAVERSAL-USER-PATH'),
  );
  assert.equal(
    scanText('a.js', 'fs.readFile("config.json", cb)').some((f) => f.ruleId === 'TRAVERSAL-USER-PATH'),
    false,
  );
});

test('polyrun-ignore suppresses a line', () => {
  assert.equal(IGNORE_MARKER, 'polyrun-ignore');
  assert.equal(scanText('a.js', 'eval(x) // polyrun-ignore').length, 0);
  assert.equal(scanText('a.py', 'DEBUG = True  # polyrun-ignore').length, 0);
});

test('.env files are reported as an info finding', () => {
  const found = scanText('.env', 'DB_PASSWORD=whatever');
  assert.ok(found.some((f) => f.ruleId === 'ENV-FILE' && f.severity === 'info'));
  const nested = scanText('config/.env.production', 'A=1');
  assert.ok(nested.some((f) => f.ruleId === 'ENV-FILE'));
});

test('scan() walks directories, skips ignored dirs and binary files, and honors explicit files', () => {
  const dir = makeDir({
    'src/bad.py': 'def f(x):\n    eval(x)\n',
    'src/good.py': 'print("ok")\n',
    'node_modules/lib/evil.js': 'eval(x)\n',
    '.git/hooks/x.py': 'eval(x)\n',
    'assets/blob.py': 'eval(x)\u0000',
    'notes.txt': 'eval(x)\n',
  });
  const res = scan([dir]);
  assert.equal(res.files, 2);
  for (const f of res.findings) {
    assert.ok(!f.path.includes('node_modules'), 'node_modules must be ignored');
    assert.ok(!f.path.includes('.git'), '.git must be ignored');
    assert.ok(!f.path.endsWith('notes.txt'), 'non-code extension ignored in directory walk');
    assert.ok(!f.path.endsWith('blob.py'), 'binary files skipped');
  }
  const dynamic = res.findings.filter((f) => f.ruleId === 'DYNAMIC-EVAL');
  assert.equal(dynamic.length, 1);
  assert.match(dynamic[0].path, /src\/bad\.py$/);
  assert.equal(dynamic[0].line, 2);

  const explicit = scan([path.join(dir, 'notes.txt')]);
  assert.equal(explicit.files, 1);
  assert.ok(explicit.findings.some((f) => f.ruleId === 'DYNAMIC-EVAL'));
});

test('every rule has complete metadata and a unique id', () => {
  const ids = new Set();
  for (const rule of RULES) {
    assert.ok(!ids.has(rule.id), `duplicate rule id ${rule.id}`);
    ids.add(rule.id);
    assert.ok(SEVERITIES.includes(rule.severity), `bad severity on ${rule.id}`);
    assert.ok(rule.title && rule.why && rule.fix, `missing metadata on ${rule.id}`);
    assert.ok(rule.patterns || rule.test || rule.testPath, `rule ${rule.id} has no detector`);
  }
  assert.ok(RULES.length >= 12);
});

test('audit CLI reports findings in human and JSON form', () => {
  const dir = makeDir({
    'app.py': 'password = "hunter2secret"\nDEBUG = True\n',
    'srv.js': `app.get('/admin/panel', (req, res) => {});\n`,
    'clean.py': 'print("hello")\n',
    'node_modules/noise.js': 'eval(x)\n',
  });

  const human = runAudit([dir]);
  assert.equal(human.status, 1);
  assert.match(human.stdout, /polyrun audit: scanned \d+ file\(s\)/);
  assert.match(human.stdout, /SECRET-HARDCODED/);
  assert.match(human.stdout, /AUTH-ADMIN/);
  assert.match(human.stdout, /FAIL: \d+ finding\(s\) at or above medium/);
  assert.ok(!human.stdout.includes('node_modules'));

  const json = runAudit(['--json', dir]);
  assert.equal(json.status, 1);
  const data = JSON.parse(json.stdout);
  assert.equal(data.ok, false);
  assert.equal(data.scannedFiles, 3);
  assert.equal(data.summary.total, data.findings.length);
  assert.equal(
    data.summary.high + data.summary.low + data.summary.medium + data.summary.critical + data.summary.info,
    data.findings.length,
  );
  for (const f of data.findings) {
    assert.ok(f.ruleId && f.path && f.line >= 1 && f.severity && f.fix && f.why);
  }
  const ids = new Set(data.findings.map((f) => f.ruleId));
  for (const expected of ['SECRET-HARDCODED', 'DEBUG-EXPOSED', 'AUTH-ADMIN']) {
    assert.ok(ids.has(expected), `missing ${expected}`);
  }
  assert.ok(
    severityRank(data.findings[0].severity) >= severityRank(data.findings[data.findings.length - 1].severity),
  );
});

test('audit --min filters findings and --fail-on sets the exit threshold', () => {
  const weakDir = makeDir({ 'settings.py': 'DEBUG = True\n' });

  const defaults = runAudit(['--json', weakDir]);
  assert.equal(defaults.status, 0);
  const all = JSON.parse(defaults.stdout);
  assert.equal(all.ok, true);
  assert.equal(all.findings.length, 1);
  assert.equal(all.findings[0].ruleId, 'DEBUG-EXPOSED');

  const strict = runAudit(['--json', '--fail-on', 'low', weakDir]);
  assert.equal(strict.status, 1);
  assert.equal(JSON.parse(strict.stdout).ok, false);

  const none = runAudit(['--json', '--fail-on', 'none', weakDir]);
  assert.equal(none.status, 0);

  const filtered = runAudit(['--json', '--min', 'high', weakDir]);
  assert.equal(filtered.status, 0);
  assert.equal(JSON.parse(filtered.stdout).findings.length, 0);
  assert.equal(JSON.parse(filtered.stdout).summary.total, 0);

  const humanStrict = runAudit(['--min', 'high', weakDir]);
  assert.equal(humanStrict.status, 0);
  assert.match(humanStrict.stdout, /no findings/);
});

test('audit exits 0 on a clean project', () => {
  const dir = makeDir({ 'main.py': 'print("nothing to see")\n' });
  const res = runAudit([dir]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /no findings/);
  assert.match(res.stdout, /PASS/);
  const json = JSON.parse(runAudit(['--json', dir]).stdout);
  assert.equal(json.ok, true);
  assert.equal(json.findings.length, 0);
});

test('audit lists the rule catalog', () => {
  const human = runAudit(['--list-rules']);
  assert.equal(human.status, 0);
  assert.match(human.stdout, /SQLI-CONCAT/);
  assert.match(human.stdout, /AUTH-ADMIN/);
  const json = runAudit(['--list-rules', '--json']);
  const catalog = JSON.parse(json.stdout);
  assert.equal(catalog.length, RULES.length);
  assert.ok(catalog.some((r) => r.id === 'SQLI-INTERP'));
});

test('audit default target is the current directory and explicit file targets work', () => {
  const dir = makeDir({ 'bad.py': 'eval(x)\n', 'sub/other.py': 'eval(y)\n' });
  const cwdRun = runAudit(['--json'], { cwd: dir });
  assert.equal(cwdRun.status, 1);
  const cwdData = JSON.parse(cwdRun.stdout);
  assert.deepEqual(cwdData.targets, ['.']);
  assert.equal(cwdData.scannedFiles, 2);

  const oneFile = runAudit(['--json', path.join(dir, 'bad.py')]);
  const oneData = JSON.parse(oneFile.stdout);
  assert.equal(oneData.scannedFiles, 1);
  assert.equal(oneData.findings.length, 1);
  assert.match(oneData.findings[0].path, /bad\.py$/);
});

test('audit rejects bad options and missing paths with exit 2', () => {
  const badMin = runAudit(['--min', 'urgent', '.']);
  assert.equal(badMin.status, 2);
  assert.match(badMin.stderr, /invalid --min/);

  const badFail = runAudit(['--fail-on', 'sometimes', '.']);
  assert.equal(badFail.status, 2);
  assert.match(badFail.stderr, /invalid --fail-on/);

  const missing = runAudit(['no-such-file-xyz']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /path not found/);

  const badJson = runAudit(['--json', '--min', 'urgent', '.']);
  assert.equal(badJson.status, 2);
  const err = JSON.parse(badJson.stdout);
  assert.equal(err.ok, false);
  assert.equal(err.exitCode, 2);
  assert.match(err.error, /invalid --min/);
});

test('.env files inside a scanned directory are found without naming them explicitly', () => {
  const dir = makeDir({ 'app.js': 'console.log(1);\n', '.env': 'DB_PASSWORD=whatever\n' });
  const res = scan([dir]);
  assert.ok(res.files >= 2);
  assert.ok(res.findings.some((f) => f.ruleId === 'ENV-FILE' && f.severity === 'info'));

  const cli = runAudit(['--json', dir]);
  assert.equal(cli.status, 0);
  const data = JSON.parse(cli.stdout);
  assert.equal(data.scannedFiles, 2);
  assert.ok(data.findings.some((f) => f.ruleId === 'ENV-FILE'));
});
