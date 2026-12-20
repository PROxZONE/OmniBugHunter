import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { which, findLanguage, findLanguageByExtension, findLanguageByShebang, isCompiled } from '../src/languages.js';
import { detectLanguage } from '../src/detect.js';
import { buildPlan, exitCodeFor } from '../src/runner.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = path.join(root, 'bin', 'polyrun.js');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'polyrun-test-'));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

let counter = 0;
function write(name, content) {
  const dir = path.join(tmp, `case-${++counter}`);
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  fs.writeFileSync(file, content, 'utf8');
  return file;
}

function run(args, { env = process.env, input, cwd = tmp } = {}) {
  const res = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    env,
    input,
    encoding: 'utf8',
    timeout: 30000,
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function parseJson(res) {
  return JSON.parse(res.stdout);
}

function emptyPathEnv() {
  const dir = path.join(tmp, 'empty-path');
  fs.mkdirSync(dir, { recursive: true });
  return { ...process.env, PATH: dir };
}

test('help and version', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: polyrun/);
  assert.match(help.stdout, /run \[options\]/);
  assert.match(help.stdout, /langs/);
  assert.match(help.stdout, /detect/);

  for (const cmd of ['run', 'langs', 'detect']) {
    const sub = run([cmd, '--help']);
    assert.equal(sub.status, 0, `${cmd} --help should exit 0`);
    assert.match(sub.stdout, /Examples:/, `${cmd} --help should show examples`);
  }

  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), pkg.version);

  const noArgs = run([]);
  assert.equal(noArgs.status, 0);
  assert.match(noArgs.stdout, /Usage: polyrun/);
});

test('usage errors exit 2 with a message', () => {
  const unknownOpt = run(['--definitely-not-a-flag']);
  assert.equal(unknownOpt.status, 2);
  assert.match(unknownOpt.stderr, /unknown option/);

  const missingFile = run(['does-not-exist.py']);
  assert.equal(missingFile.status, 2);
  assert.match(missingFile.stderr, /file not found/);

  const unknownLang = run(['--lang', 'cobol', '-e', 'x']);
  assert.equal(unknownLang.status, 2);
  assert.match(unknownLang.stderr, /unknown language "cobol"/);
  assert.match(unknownLang.stderr, /hint:/);

  const badTimeout = run(['--timeout', 'abc', 'x.py']);
  assert.equal(badTimeout.status, 2);
  assert.match(badTimeout.stderr, /invalid --timeout/);

  const noLangInline = run(['-e', 'print(1)']);
  assert.equal(noLangInline.status, 2);
  assert.match(noLangInline.stderr, /--lang <name> is required/);

  const undetected = run([write('script.qqq', 'hello')]);
  assert.equal(undetected.status, 2);
  assert.match(undetected.stderr, /could not detect language/);
});

test('detect uses extension and shebang', () => {
  const py = write('hello.py', 'print(1)\n');
  const ext = run(['detect', py]);
  assert.equal(ext.status, 0);
  assert.equal(ext.stdout.trim(), 'python');

  const extJson = parseJson(run(['detect', '--json', py]));
  assert.deepEqual(
    { language: extJson.language, source: extJson.source },
    { language: 'python', source: 'extension' },
  );

  const ps = write('deploy.ps1', 'Write-Output 1\n');
  assert.equal(run(['detect', ps]).stdout.trim(), 'powershell');

  const shebang = write('tool', '#!/usr/bin/env python3\nprint(1)\n');
  assert.equal(run(['detect', shebang]).stdout.trim(), 'python');
  const shebangJson = parseJson(run(['detect', '--json', shebang]));
  assert.equal(shebangJson.source, 'shebang');

  const sh = write('run.sh', '#!/bin/bash\necho hi\n');
  assert.equal(run(['detect', sh]).stdout.trim(), 'shell');
});

test('runs python with arguments passed through after the file', () => {
  const file = write('args.py', 'import sys\nprint(sys.argv[1:])\n');
  const res = run([file, 'one', '--flag', '-x']);
  assert.equal(res.status, 0);
  assert.equal(res.stdout.trim(), "['one', '--flag', '-x']");

  const dashed = run([file, '--', '--flag']);
  assert.equal(dashed.status, 0);
  assert.equal(dashed.stdout.trim(), "['--flag']");

  const detectedFromShebang = run([write('noext', '#!/usr/bin/env python3\nprint("shebang ran")\n')]);
  assert.equal(detectedFromShebang.status, 0);
  assert.equal(detectedFromShebang.stdout.trim(), 'shebang ran');
});

test('forced language overrides extension', () => {
  const file = write('script.xyz', 'print("forced")\n');
  const res = run(['--lang', 'python', file]);
  assert.equal(res.status, 0);
  assert.equal(res.stdout.trim(), 'forced');
});

test('inline code, stdin target and piped stdin', () => {
  const inline = run(['--lang', 'python', '-e', 'print(2 + 2)']);
  assert.equal(inline.status, 0);
  assert.equal(inline.stdout.trim(), '4');

  const dash = run(['--lang', 'javascript', '-'], { input: 'console.log("from stdin")' });
  assert.equal(dash.status, 0);
  assert.equal(dash.stdout.trim(), 'from stdin');

  const piped = run(['--lang', 'python'], { input: 'print("piped")' });
  assert.equal(piped.status, 0);
  assert.equal(piped.stdout.trim(), 'piped');
});

test('shell and javascript scripts run', (t) => {
  if (!which('bash') && !which('sh')) {
    t.skip('no shell available');
    return;
  }
  const sh = write('hello.sh', 'echo "sh-$1"\n');
  const shRes = run([sh, 'arg']);
  assert.equal(shRes.status, 0);
  assert.equal(shRes.stdout.trim(), 'sh-arg');

  if (!which('node')) {
    t.skip('node not available');
    return;
  }
  const js = write('hello.js', 'console.log(JSON.stringify(process.argv.slice(2)))\n');
  const jsRes = run([js, 'a', 'b']);
  assert.equal(jsRes.status, 0);
  assert.equal(jsRes.stdout.trim(), '["a","b"]');
});

test('script exit code is passed through', () => {
  const file = write('fail.py', 'import sys\nprint("out")\nsys.exit(7)\n');
  const res = run([file]);
  assert.equal(res.status, 7);
  assert.equal(res.stdout.trim(), 'out');

  const jsonRes = run(['--json', file]);
  assert.equal(jsonRes.status, 7);
  const data = parseJson(jsonRes);
  assert.equal(data.ok, false);
  assert.equal(data.exitCode, 7);
  assert.equal(data.stdout.trim(), 'out');
});

test('--json emits one parseable result object', () => {
  const file = write('json.py', 'print("hi")\n');
  const res = run(['--json', file, 'a']);
  assert.equal(res.status, 0);
  const data = parseJson(res);
  assert.equal(data.ok, true);
  assert.equal(data.dryRun, false);
  assert.equal(data.language, 'python');
  assert.equal(data.runner, 'python3');
  assert.equal(data.exitCode, 0);
  assert.equal(data.timedOut, false);
  assert.equal(data.stdout, 'hi\n');
  assert.equal(data.stderr, '');
  assert.equal(typeof data.durationMs, 'number');
  assert.ok(Array.isArray(data.command));
  assert.ok(data.command.includes('a'));
});

test('--json reports errors as JSON on stdout and exits 2', () => {
  const res = run(['--json', write('bad.qqq', 'x')]);
  assert.equal(res.status, 2);
  const data = parseJson(res);
  assert.equal(data.ok, false);
  assert.equal(data.exitCode, 2);
  assert.match(data.error, /could not detect language/);
  assert.match(data.hint, /--lang/);
});

test('--json reports CLI usage errors as JSON on stdout and exits 2', () => {
  const unknownOpt = run(['--json', '--definitely-not-a-flag', 'x.py']);
  assert.equal(unknownOpt.status, 2);
  const badFlag = parseJson(unknownOpt);
  assert.equal(badFlag.ok, false);
  assert.equal(badFlag.exitCode, 2);
  assert.match(badFlag.error, /unknown option/);

  const missingArg = run(['--json', '--timeout']);
  assert.equal(missingArg.status, 2);
  const missing = parseJson(missingArg);
  assert.equal(missing.ok, false);
  assert.equal(missing.exitCode, 2);
  assert.match(missing.error, /argument missing/);

  const subcommand = run(['run', '--json', '--bogus']);
  assert.equal(subcommand.status, 2);
  assert.equal(parseJson(subcommand).exitCode, 2);
});

test('--dry-run prints the command and never executes the script', () => {
  const dir = path.join(tmp, `dry-${++counter}`);
  fs.mkdirSync(dir, { recursive: true });
  const marker = path.join(dir, 'side-effect.txt');
  const file = path.join(dir, 'writer.py');
  fs.writeFileSync(file, `open(${JSON.stringify(marker)}, "w").write("x")\n`);

  const human = run(['--dry-run', file, 'one']);
  assert.equal(human.status, 0);
  assert.match(human.stdout, /python/);
  assert.ok(human.stdout.includes(file));
  assert.ok(human.stdout.includes('one'));
  assert.equal(fs.existsSync(marker), false, 'dry-run must not run the script');

  const jsonRes = run(['--json', '--dry-run', file]);
  const data = parseJson(jsonRes);
  assert.equal(data.ok, true);
  assert.equal(data.dryRun, true);
  assert.equal(data.exitCode, 0);
  assert.equal(data.language, 'python');
  assert.ok(Array.isArray(data.steps) && data.steps.length === 1);
  assert.equal(fs.existsSync(marker), false, 'dry-run --json must not run the script');
});

test('--dry-run for a compiled language shows compile and run steps', (t) => {
  if (!which('gcc') && !which('clang') && !which('cc')) {
    t.skip('no C compiler available');
    return;
  }
  const file = write('hello.c', '#include <stdio.h>\nint main(void){ puts("hi"); return 0; }\n');
  const res = run(['--json', '--dry-run', file, 'a']);
  assert.equal(res.status, 0);
  const data = parseJson(res);
  assert.equal(data.language, 'c');
  assert.equal(data.steps.length, 2);
  assert.ok(data.compileCommand.includes('-o'));
  assert.ok(data.command.includes('a'));
  assert.ok(!data.command.some((part) => part.includes('hello.c')), 'run step uses the compiled binary');
});

test('timeout kills the script with exit code 124', () => {
  const file = write('slow.py', 'import time\ntime.sleep(10)\nprint("never")\n');
  const human = run(['--timeout', '0.3', file]);
  assert.equal(human.status, 124);
  assert.match(human.stderr, /timeout/);

  const jsonRes = run(['--json', '--timeout', '0.3', file]);
  assert.equal(jsonRes.status, 124);
  const data = parseJson(jsonRes);
  assert.equal(data.ok, false);
  assert.equal(data.exitCode, 124);
  assert.equal(data.timedOut, true);
  assert.equal(data.stdout, '');
});

test('positive --timeout below one millisecond still enforces a limit', () => {
  const file = write('slow-tiny.py', 'import time\ntime.sleep(5)\nprint("never")\n');
  const res = run(['--json', '--timeout', '0.0001', file]);
  assert.equal(res.status, 124);
  const data = parseJson(res);
  assert.equal(data.ok, false);
  assert.equal(data.exitCode, 124);
  assert.equal(data.timedOut, true);
  assert.equal(data.stdout, '');
});

test('missing interpreter exits 127 and prints an install hint', () => {
  const file = write('hello.py', 'print(1)\n');
  const res = run([file], { env: emptyPathEnv() });
  assert.equal(res.status, 127);
  assert.match(res.stderr, /no interpreter found/);
  assert.match(res.stderr, /hint: install one with:/);

  const jsonRes = run(['--json', file], { env: emptyPathEnv() });
  assert.equal(jsonRes.status, 127);
  const data = parseJson(jsonRes);
  assert.equal(data.ok, false);
  assert.match(data.error, /no interpreter found/);
  assert.match(data.hint, /install one with:/);
});

test('compiled language without a compiler exits 127', () => {
  const file = write('hello.c', 'int main(void){ return 0; }\n');
  const res = run([file], { env: emptyPathEnv() });
  assert.equal(res.status, 127);
  assert.match(res.stderr, /no compiler found/);
  const jsonRes = run(['--json', file], { env: emptyPathEnv() });
  assert.equal(jsonRes.status, 127);
  const data = parseJson(jsonRes);
  assert.equal(data.ok, false);
  assert.match(data.error, /no compiler found/);
  assert.match(data.hint, /install one with:/);
});

test('compiler failure stops before running and propagates its exit code', () => {
  const fakeBin = path.join(tmp, 'fake-cc-bin');
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.writeFileSync(path.join(fakeBin, 'gcc'), '#!/bin/sh\necho "fake compile error" >&2\nexit 3\n', { mode: 0o755 });
  const env = { ...process.env, PATH: `${fakeBin}${path.delimiter}${process.env.PATH}` };
  const file = write('broken.c', 'int main(void){ return 0; }\n');
  const res = run(['--json', file], { env });
  assert.equal(res.status, 3);
  const data = parseJson(res);
  assert.equal(data.ok, false);
  assert.equal(data.exitCode, 3);
  assert.match(data.stderr, /fake compile error/);
});

test('powershell command line uses -NoProfile -NonInteractive', () => {
  const fakeBin = path.join(tmp, 'fake-pwsh-bin');
  fs.mkdirSync(fakeBin, { recursive: true });
  const fake = path.join(fakeBin, 'pwsh');
  fs.writeFileSync(fake, '#!/bin/sh\nprintf "%s\\n" "$@"\n', { mode: 0o755 });

  const env = { ...process.env, PATH: `${fakeBin}${path.delimiter}${process.env.PATH}` };
  const file = write('deploy.ps1', 'Write-Output "hi"\n');
  const res = run([file, '-Name', 'world'], { env });
  assert.equal(res.status, 0);
  const lines = res.stdout.trim().split('\n');
  assert.deepEqual(lines.slice(0, 4), ['-NoProfile', '-NonInteractive', '-File', file]);
  assert.deepEqual(lines.slice(4), ['-Name', 'world']);

  const inline = run(['--lang', 'powershell', '-e', 'Write-Output 1'], { env });
  assert.equal(inline.status, 0);
  assert.deepEqual(inline.stdout.trim().split('\n').slice(0, 4), [
    '-NoProfile',
    '-NonInteractive',
    '-Command',
    'Write-Output 1',
  ]);
});

test('compiled languages build and run when toolchains exist', (t) => {
  const cases = [
    {
      name: 'c',
      tools: ['gcc', 'clang', 'cc'],
      file: 'main.c',
      source: '#include <stdio.h>\nint main(int c, char **v){ printf("c %s\\n", c > 1 ? v[1] : ""); return 0; }\n',
      expect: 'c arg',
    },
    {
      name: 'cpp',
      tools: ['g++', 'clang++', 'c++'],
      file: 'main.cpp',
      source: '#include <iostream>\nint main(int c, char **v){ std::cout << "cpp " << (c > 1 ? v[1] : "") << "\\n"; }\n',
      expect: 'cpp arg',
    },
    {
      name: 'rust',
      tools: ['rustc'],
      file: 'main.rs',
      source: 'fn main(){ println!("rust ok"); }\n',
      expect: 'rust ok',
    },
    {
      name: 'go',
      tools: ['go'],
      file: 'main.go',
      source: 'package main\nimport "fmt"\nfunc main(){ fmt.Println("go ok") }\n',
      expect: 'go ok',
    },
    {
      name: 'java',
      tools: ['java'],
      file: 'Hello.java',
      source: 'public class Hello { public static void main(String[] a){ System.out.println("java ok"); } }\n',
      expect: 'java ok',
    },
    {
      name: 'typescript',
      tools: ['tsx', 'bun', 'deno', 'node'],
      file: 'main.ts',
      source: 'const x: number = 41;\nconsole.log("ts " + (x + 1));\n',
      expect: 'ts 42',
    },
  ];
  for (const c of cases) {
    if (!c.tools.some((tool) => which(tool))) {
      t.diagnostic(`skipping ${c.name}: none of ${c.tools.join(', ')} installed`);
      continue;
    }
    const file = write(c.file, c.source);
    const res = run([file, 'arg']);
    assert.equal(res.status, 0, `${c.name} failed: ${res.stderr}`);
    assert.equal(res.stdout.trim(), c.expect, c.name);
  }
});

test('--cwd changes the working directory', () => {
  const dir = path.join(tmp, `cwd-${++counter}`);
  fs.mkdirSync(dir, { recursive: true });
  const file = write('where.py', 'import os\nprint(os.path.basename(os.getcwd()))\n');
  const res = run(['--cwd', dir, file]);
  assert.equal(res.status, 0);
  assert.equal(res.stdout.trim(), path.basename(dir));

  const missing = run(['--cwd', path.join(tmp, 'nope'), file]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /--cwd: directory not found/);
});

test('langs lists many languages with availability and install hints', () => {
  const res = run(['langs', '--json']);
  assert.equal(res.status, 0);
  const list = parseJson(res);
  assert.ok(list.length >= 10, `expected 10+ languages, got ${list.length}`);
  const ids = list.map((l) => l.id);
  for (const id of ['python', 'powershell', 'shell', 'javascript', 'typescript', 'go', 'java', 'c', 'cpp', 'rust', 'perl', 'ruby', 'php', 'lua', 'r']) {
    assert.ok(ids.includes(id), `missing ${id}`);
  }
  for (const entry of list) {
    assert.equal(typeof entry.available, 'boolean');
    assert.ok(entry.install.apt && entry.install.brew && entry.install.winget, `${entry.id} needs install hints`);
  }
  assert.equal(list.find((l) => l.id === 'python').available, true);

  const human = run(['langs']);
  assert.equal(human.status, 0);
  assert.match(human.stdout, /LANGUAGE/);
  assert.match(human.stdout, /powershell/);
  assert.ok(!/\u001b\[/.test(human.stdout), 'no ANSI escapes when stdout is not a TTY');

  const noColor = run(['langs'], { env: { ...process.env, NO_COLOR: '1' } });
  assert.ok(!/\u001b\[/.test(noColor.stdout));
});

test('default command shortcut accepts polyrun options before the file', () => {
  const file = write('shortcut.py', 'print("shortcut")\n');
  const res = run(['--json', file]);
  assert.equal(res.status, 0);
  assert.equal(parseJson(res).stdout, 'shortcut\n');

  const explicit = run(['run', file]);
  assert.equal(explicit.status, 0);
  assert.equal(explicit.stdout.trim(), 'shortcut');
});

test('language lookup is case-insensitive and resolves aliases', () => {
  assert.equal(findLanguage('PY').id, 'python');
  assert.equal(findLanguage('node').id, 'javascript');
  assert.equal(findLanguage('c++').id, 'cpp');
  assert.equal(findLanguage('nope'), null);
  assert.equal(findLanguage(''), null);
  assert.equal(findLanguageByExtension('.Py').id, 'python');
  assert.equal(findLanguageByExtension('.unknown'), null);
  assert.equal(isCompiled(findLanguage('c')), true);
  assert.equal(isCompiled(findLanguage('python')), false);
});

test('shebang parsing handles env options, version suffixes and blanks', () => {
  assert.equal(findLanguageByShebang('#!/usr/bin/env python3').id, 'python');
  assert.equal(findLanguageByShebang('#!/usr/bin/env -S python3 -u').id, 'python');
  assert.equal(findLanguageByShebang('#!/usr/bin/python3.11').id, 'python');
  assert.equal(findLanguageByShebang('#!/bin/sh').id, 'shell');
  assert.equal(findLanguageByShebang('#!/usr/bin/env'), null);
  assert.equal(findLanguageByShebang('print("no shebang")'), null);
});

test('detectLanguage prefers extension, falls back to shebang, returns null when undetectable', () => {
  const upper = write('UPPER.PY', 'print(1)\n');
  assert.deepEqual(detectLanguage(upper), { language: findLanguage('python'), source: 'extension' });

  const script = write('runme', '#!/usr/bin/env node\nconsole.log(1)\n');
  assert.deepEqual(detectLanguage(script), { language: findLanguage('javascript'), source: 'shebang' });

  const plain = write('notes.txt', 'just text\n');
  assert.equal(detectLanguage(plain), null);

  const missing = path.join(tmp, `case-missing-${counter}`);
  assert.equal(detectLanguage(missing), null);
});

test('buildPlan rejects inline code for compiled languages', () => {
  assert.throws(
    () => buildPlan({ lang: findLanguage('c'), code: 'int main(){}', args: [], inline: true, tmpDir: tmp }),
    /inline code is not supported for c/,
  );
});

test('exitCodeFor maps normal exit, timeout and signal', () => {
  assert.equal(exitCodeFor({ code: 0, signal: null, timedOut: false }), 0);
  assert.equal(exitCodeFor({ code: 5, signal: null, timedOut: false }), 5);
  assert.equal(exitCodeFor({ code: null, signal: null, timedOut: true }), 124);
  assert.equal(exitCodeFor({ code: null, signal: 'SIGTERM', timedOut: false }), 143);
  assert.equal(exitCodeFor({ code: null, signal: null, timedOut: false }), 1);
});
