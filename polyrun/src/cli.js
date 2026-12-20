import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command } from 'commander';
import { PolyError } from './errors.js';
import { detectLanguage } from './detect.js';
import { LANGUAGES, findLanguage, installHint, resolveRunner } from './languages.js';
import { buildPlan, execute, exitCodeFor } from './runner.js';
import { RULES, SEVERITIES, scan, severityRank } from './audit.js';

const pkg = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'));
const isWindows = process.platform === 'win32';

const KNOWN_COMMANDS = new Set(['run', 'langs', 'detect', 'audit', 'help']);

function useColor(stream) {
  if ('NO_COLOR' in process.env && process.env.NO_COLOR !== '') return false;
  if (process.env.TERM === 'dumb') return false;
  return Boolean(stream.isTTY);
}

function paint(text, code, stream = process.stdout) {
  return useColor(stream) ? `\u001b[${code}m${text}\u001b[0m` : text;
}

function shellQuote(arg) {
  if (arg === '') return "''";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(arg)) return arg;
  if (isWindows) return `"${arg.replace(/"/g, '\\"')}"`;
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

function formatSteps(steps) {
  return steps.map((step) => step.map(shellQuote).join(' ')).join(' && ');
}

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

function pad(text, width) {
  return text + ' '.repeat(Math.max(0, width - text.length));
}

const VALUE_OPTIONS = new Set(['-l', '--lang', '-e', '--code', '--timeout', '--cwd']);

function jsonRequested(args) {
  let i = 2;
  if (KNOWN_COMMANDS.has(args[i])) i++;
  for (; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--' || !arg.startsWith('-') || arg === '-') return false;
    if (arg === '--json') return true;
    if (VALUE_OPTIONS.has(arg)) i++;
  }
  return false;
}

function cmdLangs(opts, state) {
  const rows = LANGUAGES.map((lang) => {
    const res = resolveRunner(lang);
    return {
      lang,
      available: Boolean(res.path),
      runner: res.name,
      path: res.path,
      expected: res.tried,
    };
  });

  if (opts.json) {
    const payload = rows.map((row) => ({
      id: row.lang.id,
      aliases: row.lang.aliases,
      extensions: row.lang.extensions,
      kind: row.lang.compilers ? 'compiled' : 'interpreted',
      available: row.available,
      runner: row.runner,
      path: row.path,
      expectedRunners: row.expected,
      install: row.lang.install,
    }));
    console.log(JSON.stringify(payload, null, 2));
    return;
  }

  const headers = ['LANGUAGE', 'EXTENSIONS', 'RUNNER', 'STATUS'];
  const table = rows.map((row) => [
    row.lang.id,
    row.lang.extensions.join(' '),
    row.available ? row.runner : row.expected.join(', '),
    row.available ? 'available' : 'missing',
  ]);
  const widths = headers.map((h, i) => Math.max(h.length, ...table.map((r) => r[i].length)));
  const line = (cells) => cells.map((c, i) => pad(c, widths[i])).join('  ').trimEnd();
  console.log(line(headers));
  rows.forEach((row, i) => {
    const cells = table[i].map((c) => c);
    cells[3] = row.available ? paint(cells[3], 32) : paint(cells[3], 31);
    console.log(line(cells));
  });

  const missing = rows.filter((row) => !row.available);
  if (missing.length > 0) {
    console.log('');
    console.log(`Missing interpreters (${missing.length} of ${rows.length}):`);
    for (const row of missing) {
      console.log(`  ${row.lang.id.padEnd(12)} needs ${row.expected.join(' or ')}: ${installHint(row.lang)}`);
    }
  }
}

function cmdDetect(file, opts, state) {
  if (!fs.existsSync(file)) throw new PolyError(`file not found: ${file}`, 2);
  const found = detectLanguage(file);
  if (!found) {
    throw new PolyError(
      `could not detect language for "${file}"`,
      2,
      'pass --lang <name> to "polyrun run", or use a known extension or #! line (see "polyrun langs")',
    );
  }
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, file, language: found.language.id, source: found.source }, null, 2));
  } else {
    console.log(found.language.id);
  }
}

async function cmdRun(target, scriptArgs, opts, state) {
  let timeoutMs = 0;
  if (opts.timeout !== undefined) {
    const seconds = Number(opts.timeout);
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new PolyError(`invalid --timeout "${opts.timeout}": expected a positive number of seconds`, 2);
    }
    timeoutMs = Math.max(1, Math.round(seconds * 1000));
  }

  let cwd = process.cwd();
  if (opts.cwd !== undefined) {
    cwd = path.resolve(opts.cwd);
    let stat = null;
    try {
      stat = fs.statSync(cwd);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isDirectory()) {
      throw new PolyError(`--cwd: directory not found: ${opts.cwd}`, 2);
    }
  }

  let lang = null;
  if (opts.lang !== undefined) {
    lang = findLanguage(opts.lang);
    if (!lang) {
      throw new PolyError(`unknown language "${opts.lang}"`, 2, 'run "polyrun langs" to see supported languages');
    }
  }

  const args = scriptArgs ?? [];
  if (args[0] === '--') args.shift();
  let code;
  let file;
  let inline = false;

  if (opts.code !== undefined) {
    if (target !== undefined) {
      throw new PolyError('give either a script file or --code, not both', 2);
    }
    code = opts.code;
    inline = true;
  } else if (target === '-') {
    code = readStdin();
    inline = true;
    if (code.trim() === '') {
      throw new PolyError('stdin was empty: pipe the script code into "polyrun --lang <name> -"', 2);
    }
  } else if (target !== undefined) {
    file = path.resolve(target);
    if (!fs.existsSync(file)) throw new PolyError(`file not found: ${target}`, 2);
    if (!fs.statSync(file).isFile()) throw new PolyError(`not a file: ${target}`, 2);
    if (!lang) {
      const found = detectLanguage(file);
      if (!found) {
        throw new PolyError(
          `could not detect language for "${target}"`,
          2,
          'pass --lang <name> (see "polyrun langs"), or use a known extension or #! line',
        );
      }
      lang = found.language;
    }
  } else if (!process.stdin.isTTY) {
    code = readStdin();
    inline = true;
    if (code.trim() === '') {
      throw new PolyError(
        'no script given: pass a file, use --code, or pipe code on stdin',
        2,
        'example: polyrun hello.py',
      );
    }
  } else {
    throw new PolyError(
      'no script given: pass a file, use --code, or pipe code on stdin',
      2,
      'example: polyrun hello.py',
    );
  }

  if (inline && !lang) {
    throw new PolyError('--lang <name> is required when running inline code or stdin', 2, 'example: polyrun --lang python -e "print(1)"');
  }

  const dryRun = Boolean(opts.dryRun);
  const binName = 'script' + (isWindows ? '.exe' : '');

  if (dryRun) {
    const placeholder = path.join(os.tmpdir(), 'polyrun-dry-run', binName);
    const plan = buildPlan({ lang, file, code, args, inline, tmpDir: path.dirname(placeholder) });
    if (opts.json) {
      console.log(
        JSON.stringify(
          {
            ok: true,
            dryRun: true,
            language: lang.id,
            runner: plan.runner,
            command: plan.steps[plan.steps.length - 1],
            compileCommand: plan.compiled ? plan.steps[0] : null,
            steps: plan.steps,
            exitCode: 0,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(formatSteps(plan.steps));
    }
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'polyrun-'));
  try {
    const plan = buildPlan({ lang, file, code, args, inline, tmpDir });
    const json = Boolean(opts.json);
    const result = await execute(plan, { cwd, env: process.env, capture: json, timeoutMs, quiet: json });
    const exitCode = exitCodeFor(result);
    if (json) {
      console.log(
        JSON.stringify(
          {
            ok: exitCode === 0,
            dryRun: false,
            language: lang.id,
            runner: plan.runner,
            command: plan.steps[plan.steps.length - 1],
            exitCode,
            signal: result.signal ?? null,
            timedOut: result.timedOut,
            durationMs: result.durationMs,
            stdout: result.stdout,
            stderr: result.stderr,
          },
          null,
          2,
        ),
      );
    }
    state.exitCode = exitCode;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const SEV_COLOR = { critical: '1;31', high: '31', medium: '33', low: '36', info: '90' };

function cmdAudit(targets, opts, state) {
  if (opts.listRules) {
    if (opts.json) {
      const catalog = RULES.map(({ id, severity, title, why, fix }) => ({ id, severity, title, why, fix }));
      console.log(JSON.stringify(catalog, null, 2));
    } else {
      const rows = RULES.map((r) => [r.id, r.severity, r.title]);
      const headers = ['RULE', 'SEVERITY', 'DETECTS'];
      const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
      const line = (cells) => cells.map((c, i) => pad(c, widths[i])).join('  ').trimEnd();
      console.log(line(headers));
      for (const row of rows) console.log(line(row));
    }
    return;
  }

  const min = opts.min ?? 'info';
  const failOn = opts.failOn ?? 'medium';
  if (!SEVERITIES.includes(min)) {
    throw new PolyError(`invalid --min "${min}": expected one of ${SEVERITIES.join(', ')}`, 2);
  }
  if (failOn !== 'none' && !SEVERITIES.includes(failOn)) {
    throw new PolyError(`invalid --fail-on "${failOn}": expected one of ${SEVERITIES.join(', ')} or none`, 2);
  }

  const targetList = targets.length > 0 ? targets : ['.'];
  for (const target of targetList) {
    if (!fs.existsSync(target)) throw new PolyError(`path not found: ${target}`, 2);
  }

  const { files, findings } = scan(targetList, { cwd: process.cwd() });
  const reported = findings
    .filter((f) => severityRank(f.severity) >= severityRank(min))
    .sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        a.path.localeCompare(b.path) ||
        a.line - b.line ||
        a.ruleId.localeCompare(b.ruleId),
    );
  const summary = {};
  for (const sev of SEVERITIES) summary[sev] = 0;
  for (const f of reported) summary[f.severity] += 1;
  const failing =
    failOn === 'none' ? 0 : reported.filter((f) => severityRank(f.severity) >= severityRank(failOn)).length;
  state.exitCode = failing > 0 ? 1 : 0;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: failing === 0,
          targets: targetList,
          scannedFiles: files,
          min,
          failOn,
          summary: { ...summary, total: reported.length },
          findings: reported,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(`polyrun audit: scanned ${files} file(s)`);
  for (const f of reported) {
    const color = SEV_COLOR[f.severity] ?? '0';
    console.log(
      `${paint(f.severity.toUpperCase().padEnd(8), color)} ${f.path}:${f.line}  ${paint(f.ruleId, color)}  ${f.title}`,
    );
    console.log(`  > ${f.snippet}`);
    console.log(`  fix: ${f.fix}`);
  }
  if (reported.length === 0) console.log(paint('no findings', 32));
  const counts = SEVERITIES.slice()
    .reverse()
    .filter((s) => summary[s] > 0)
    .map((s) => `${summary[s]} ${s}`)
    .join(', ');
  console.log('');
  console.log(`${reported.length} finding(s)${counts ? `: ${counts}` : ''}`);
  if (failing > 0) {
    console.log(paint(`FAIL: ${failing} finding(s) at or above ${failOn} (exit 1)`, 31));
  } else {
    console.log(paint(`PASS: nothing at or above ${failOn} (exit 0)`, 32));
  }
}

export async function main(argv) {
  const args = argv.slice();
  if (args.length === 2) {
    args.push('--help');
  } else {
    const first = args[2];
    const isHelpOrVersion = ['-h', '--help', '-V', '--version'].includes(first);
    if (!KNOWN_COMMANDS.has(first) && !isHelpOrVersion) {
      args.splice(2, 0, 'run');
    }
  }

  const wantsJson = jsonRequested(args);
  const program = new Command();
  const state = { exitCode: 0, json: false };

  program
    .name('polyrun')
    .description(
      'Run scripts in Python, PowerShell, Shell and a dozen more languages with one command, and statically hunt security bugs in source code.',
    )
    .version(pkg.version, '-V, --version', 'print the polyrun version')
    .enablePositionalOptions()
    .showHelpAfterError('(run "polyrun --help" for usage)')
    .exitOverride();

  program
    .command('run')
    .description('Run a script file (or inline code) in its detected language')
    .argument('[target]', 'script file, or "-" to read code from stdin')
    .argument('[args...]', 'arguments passed through to the script')
    .option('-l, --lang <name>', 'force a language instead of detecting it (see "polyrun langs")')
    .option('-e, --code <code>', 'run inline code (requires --lang; cannot be combined with a target)')
    .option('-n, --dry-run', 'print the command that would run, without executing it')
    .option('--json', 'print a single JSON result object on stdout')
    .option('--timeout <seconds>', 'stop the script after this many seconds (exit code 124)')
    .option('--cwd <dir>', 'working directory for the script')
    .passThroughOptions()
    .addHelpText(
      'after',
      `
Examples:
  $ polyrun hello.py                 # detect from .py and run with python3
  $ polyrun script.ps1 -Name world   # args after the file go to the script
  $ polyrun deploy.sh --dry-run-flag # polyrun options go before the file
  $ polyrun --lang python -e "print(1 + 1)"
  $ echo 'console.log("hi")' | polyrun --lang javascript -
  $ polyrun --json --timeout 5 slow.py
  $ polyrun --dry-run hello.c arg1

Exit codes:
  0    script succeeded
  1+   the script's own exit code is passed through
  2    usage error (bad flag, missing file, unknown language)
  124  --timeout was reached
  127  interpreter or compiler not found
`,
    )
    .action(async (target, scriptArgs, opts) => {
      state.json = Boolean(opts.json);
      await cmdRun(target, scriptArgs, opts, state);
    });

  program
    .command('langs')
    .description('List supported languages, extensions and which interpreters are installed')
    .option('--json', 'print the language list as JSON')
    .addHelpText(
      'after',
      `
Examples:
  $ polyrun langs
  $ polyrun langs --json | jq '.[] | select(.available | not) | .id'
`,
    )
    .action((opts) => {
      cmdLangs(opts, state);
    });

  program
    .command('detect')
    .description('Print the language polyrun would use for a file')
    .argument('<file>', 'script file to inspect')
    .option('--json', 'print the result as JSON')
    .addHelpText(
      'after',
      `
Examples:
  $ polyrun detect tool.py
  $ polyrun detect run           # detects from the #! line
  $ polyrun detect --json tool.py
`,
    )
    .action((file, opts) => {
      state.json = Boolean(opts.json);
      cmdDetect(file, opts, state);
    });

  program
    .command('audit')
    .description(
      'Bug hunt: statically scan source for security bugs (SQL injection, command injection, hardcoded secrets, missing admin auth and more)',
    )
    .argument('[paths...]', 'files or directories to scan (default: the current directory)')
    .option('--json', 'print the audit result as a single JSON object')
    .option('--min <severity>', 'only report findings at or above this severity (info|low|medium|high|critical)', 'info')
    .option('--fail-on <severity>', 'exit 1 when findings reach this severity; "none" never fails', 'medium')
    .option('--list-rules', 'print the rule catalog and exit')
    .addHelpText(
      'after',
      `
Examples:
  $ polyrun audit                     # scan the current project
  $ polyrun audit src/ scripts/run.py
  $ polyrun audit --min high          # only high and critical findings
  $ polyrun audit --json              # machine-readable findings
  $ polyrun audit --fail-on high      # CI gate: exit 1 on high+ findings
  $ polyrun audit --list-rules

Exit codes:
  0    no findings at or above --fail-on
  1    findings at or above --fail-on (the scan ran; the code has bugs)
  2    usage error (bad --min/--fail-on value, path not found)

Append "# polyrun-ignore" or "// polyrun-ignore" to a line to skip it.
`,
    )
    .action((targets, opts) => {
      state.json = Boolean(opts.json);
      cmdAudit(targets, opts, state);
    });

  try {
    await program.parseAsync(args);
    return state.exitCode;
  } catch (err) {
    if (err && typeof err.code === 'string' && err.code.startsWith('commander.')) {
      if (['commander.helpDisplayed', 'commander.version', 'commander.help'].includes(err.code)) return 0;
      if (state.json || wantsJson) {
        const message = String(err.message ?? '').replace(/^error:\s*/, '');
        console.log(JSON.stringify({ ok: false, error: message, hint: null, exitCode: 2 }, null, 2));
      }
      return 2;
    }
    const poly = err instanceof PolyError ? err : null;
    const code = poly ? poly.exitCode : 1;
    const message = poly ? err.message : `unexpected error: ${err?.message ?? String(err)}`;
    const hint = poly?.hint ?? null;
    if (state.json) {
      console.log(JSON.stringify({ ok: false, error: message, hint, exitCode: code }, null, 2));
      process.stderr.write(`polyrun: ${message}\n`);
    } else {
      process.stderr.write(`polyrun: ${message}\n`);
      if (hint) process.stderr.write(`hint: ${hint}\n`);
    }
    return code;
  }
}
