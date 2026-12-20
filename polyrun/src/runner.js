import { spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { PolyError } from './errors.js';
import { isCompiled, installHint, resolveRunner } from './languages.js';

const isWindows = process.platform === 'win32';

function killTree(child, signal = 'SIGKILL') {
  if (!child.pid) return;
  try {
    process.kill(isWindows ? child.pid : -child.pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // already gone
    }
  }
}

export function buildPlan({ lang, file, code, args, inline, tmpDir }) {
  if (isCompiled(lang)) {
    if (inline) {
      throw new PolyError(
        `inline code is not supported for ${lang.id}; save it to a file and run that instead`,
        2,
      );
    }
    const { name, path: runnerPath, tried } = resolveRunner(lang);
    if (!runnerPath) {
      throw new PolyError(
        `${lang.id}: no compiler found (tried: ${tried.join(', ')})`,
        127,
        `install one with: ${installHint(lang)}`,
      );
    }
    const binary = path.join(tmpDir, 'script' + (isWindows ? '.exe' : ''));
    const compileStep = lang.buildCompile(runnerPath, file, binary);
    const runStep = [binary, ...args];
    return { runner: name, steps: [compileStep, runStep], compiled: true };
  }

  const { name, path: runnerPath, tried } = resolveRunner(lang, { inline });
  if (!runnerPath) {
    const what = inline && lang.inlineRunners ? `inline ${lang.id}` : lang.id;
    throw new PolyError(
      `${what}: no interpreter found (tried: ${tried.join(', ')})`,
      127,
      `install one with: ${installHint(lang)}`,
    );
  }
  const argv = inline ? lang.buildInline(runnerPath, code, args) : lang.buildFile(runnerPath, file, args);
  return { runner: name, steps: [argv], compiled: false };
}

function spawnStep(step, { cwd, env, capture, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const [cmd, ...args] = step;
    const child = spawn(cmd, args, {
      cwd,
      env,
      stdio: capture ? ['inherit', 'pipe', 'pipe'] : 'inherit',
      detached: !isWindows,
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let timer = null;
    if (capture) {
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk) => (stdout += chunk));
      child.stderr.on('data', (chunk) => (stderr += chunk));
    }
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        killTree(child, 'SIGKILL');
      }, timeoutMs);
    }
    const forward = (signal) => killTree(child, signal);
    process.on('SIGINT', forward);
    process.on('SIGTERM', forward);
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      process.off('SIGINT', forward);
      process.off('SIGTERM', forward);
    };
    child.on('error', (err) => {
      cleanup();
      if (err.code === 'ENOENT') reject(new PolyError(`could not start "${cmd}": not found`, 127));
      else reject(err);
    });
    child.on('close', (code, signal) => {
      cleanup();
      resolve({ code, signal, stdout, stderr, timedOut });
    });
  });
}

export function exitCodeFor(result) {
  if (result.timedOut) return 124;
  if (result.code !== null && result.code !== undefined) return result.code;
  if (result.signal) {
    const num = os.constants.signals[result.signal] ?? 1;
    return 128 + num;
  }
  return 1;
}

export async function execute(plan, { cwd, env, capture, timeoutMs, quiet }) {
  const started = Date.now();
  const steps = plan.steps;
  let prefixOut = '';
  let prefixErr = '';

  if (steps.length > 1) {
    const compile = await spawnStep(steps[0], { cwd, env, capture: true, timeoutMs });
    prefixOut += compile.stdout;
    prefixErr += compile.stderr;
    if (!capture) {
      if (compile.stdout) process.stdout.write(compile.stdout);
      if (compile.stderr) process.stderr.write(compile.stderr);
    }
    if (compile.timedOut || compile.code !== 0) {
      return { ...compile, stdout: prefixOut, stderr: prefixErr, durationMs: Date.now() - started };
    }
  }

  const final = await spawnStep(steps[steps.length - 1], { cwd, env, capture, timeoutMs });
  if (final.timedOut && !capture && !quiet) {
    process.stderr.write(`polyrun: stopped after ${timeoutMs / 1000}s timeout\n`);
  }
  return {
    ...final,
    stdout: prefixOut + final.stdout,
    stderr: prefixErr + final.stderr,
    durationMs: Date.now() - started,
  };
}
