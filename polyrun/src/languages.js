import fs from 'node:fs';
import path from 'node:path';

const install = (apt, brew, winget) => ({ apt, brew, winget });

export const LANGUAGES = [
  {
    id: 'python',
    aliases: ['py', 'python3'],
    extensions: ['.py', '.pyw', '.pyi'],
    runners: ['python3', 'python'],
    shebangs: ['python', 'python3', 'python2'],
    install: install('sudo apt-get install -y python3', 'brew install python', 'winget install Python.Python.3.12'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-c', code, ...args],
  },
  {
    id: 'powershell',
    aliases: ['pwsh', 'ps1'],
    extensions: ['.ps1', '.psm1', '.psd1'],
    runners: ['pwsh', 'powershell'],
    shebangs: ['pwsh', 'powershell'],
    install: install(
      'snap install powershell --classic (or download from https://github.com/PowerShell/PowerShell/releases)',
      'brew install --cask powershell',
      'winget install Microsoft.PowerShell',
    ),
    buildFile: (cmd, file, args) =>
      cmd === 'powershell'
        ? [cmd, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file, ...args]
        : [cmd, '-NoProfile', '-NonInteractive', '-File', file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-NoProfile', '-NonInteractive', '-Command', code, ...args],
  },
  {
    id: 'shell',
    aliases: ['sh', 'bash'],
    extensions: ['.sh', '.bash'],
    runners: ['bash', 'sh'],
    shebangs: ['bash', 'sh', 'dash', 'ash'],
    install: install('sudo apt-get install -y bash', 'brew install bash', 'built in on Windows (Git Bash / WSL)'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-c', code, ...args],
  },
  {
    id: 'zsh',
    aliases: [],
    extensions: ['.zsh'],
    runners: ['zsh'],
    shebangs: ['zsh'],
    install: install('sudo apt-get install -y zsh', 'brew install zsh', 'winget install Zsh (or WSL)'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-c', code, ...args],
  },
  {
    id: 'javascript',
    aliases: ['js', 'node'],
    extensions: ['.js', '.mjs', '.cjs'],
    runners: ['node', 'bun', 'deno'],
    shebangs: ['node', 'nodejs', 'bun', 'deno'],
    install: install('sudo apt-get install -y nodejs', 'brew install node', 'winget install OpenJS.NodeJS.LTS'),
    buildFile: (cmd, file, args) =>
      cmd === 'deno' ? [cmd, 'run', '-A', file, ...args] : [cmd, file, ...args],
    buildInline: (cmd, code, args) =>
      cmd === 'deno' ? [cmd, 'eval', code, ...args] : [cmd, '-e', code, ...args],
  },
  {
    id: 'typescript',
    aliases: ['ts'],
    extensions: ['.ts', '.mts', '.cts'],
    runners: ['tsx', 'bun', 'deno', 'node'],
    inlineRunners: ['bun', 'deno'],
    shebangs: ['tsx'],
    install: install('npm install -g tsx (or install bun)', 'brew install bun', 'winget install Oven-sh.Bun'),
    buildFile: (cmd, file, args) =>
      cmd === 'deno' ? [cmd, 'run', '-A', file, ...args] : [cmd, file, ...args],
    buildInline: (cmd, code, args) =>
      cmd === 'deno' ? [cmd, 'eval', code, ...args] : [cmd, '-e', code, ...args],
  },
  {
    id: 'go',
    aliases: ['golang'],
    extensions: ['.go'],
    runners: ['go'],
    shebangs: [],
    install: install('sudo apt-get install -y golang-go', 'brew install go', 'winget install GoLang.Go'),
    buildFile: (cmd, file, args) => [cmd, 'run', file, ...args],
  },
  {
    id: 'java',
    aliases: [],
    extensions: ['.java'],
    runners: ['java'],
    shebangs: [],
    install: install('sudo apt-get install -y default-jdk', 'brew install openjdk', 'winget install EclipseAdoptium.Temurin.21.JDK'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
  },
  {
    id: 'c',
    aliases: [],
    extensions: ['.c', '.h'],
    compilers: ['gcc', 'clang', 'cc'],
    shebangs: [],
    install: install('sudo apt-get install -y gcc', 'brew install gcc (or xcode-select --install)', 'winget install LLVM.LLVM'),
    buildCompile: (cmd, file, binary) => [cmd, '-O2', '-o', binary, file],
  },
  {
    id: 'cpp',
    aliases: ['c++'],
    extensions: ['.cpp', '.cc', '.cxx', '.hpp', '.hh'],
    compilers: ['g++', 'clang++', 'c++'],
    shebangs: [],
    install: install('sudo apt-get install -y g++', 'brew install gcc (or xcode-select --install)', 'winget install LLVM.LLVM'),
    buildCompile: (cmd, file, binary) => [cmd, '-O2', '-std=c++17', '-o', binary, file],
  },
  {
    id: 'rust',
    aliases: ['rs'],
    extensions: ['.rs'],
    compilers: ['rustc'],
    shebangs: [],
    install: install('curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh', 'brew install rust', 'winget install Rustlang.Rustup'),
    buildCompile: (cmd, file, binary) => [cmd, '-O', '-o', binary, file],
  },
  {
    id: 'perl',
    aliases: ['pl'],
    extensions: ['.pl', '.pm', '.t'],
    runners: ['perl'],
    shebangs: ['perl'],
    install: install('sudo apt-get install -y perl', 'built in on macOS', 'winget install StrawberryPerl.StrawberryPerl'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-e', code, ...args],
  },
  {
    id: 'ruby',
    aliases: ['rb'],
    extensions: ['.rb', '.gemspec'],
    runners: ['ruby'],
    shebangs: ['ruby'],
    install: install('sudo apt-get install -y ruby', 'built in on macOS', 'winget install RubyInstallerTeam.Ruby.3.3'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-e', code, ...args],
  },
  {
    id: 'php',
    aliases: [],
    extensions: ['.php'],
    runners: ['php'],
    shebangs: ['php'],
    install: install('sudo apt-get install -y php-cli', 'brew install php', 'winget install PHP.PHP'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-r', code, ...args],
  },
  {
    id: 'lua',
    aliases: [],
    extensions: ['.lua'],
    runners: ['lua', 'lua5.4', 'lua5.3', 'luajit'],
    shebangs: ['lua', 'luajit'],
    install: install('sudo apt-get install -y lua5.4', 'brew install lua', 'winget install Lua.Lua'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-e', code, ...args],
  },
  {
    id: 'r',
    aliases: ['rscript'],
    extensions: ['.r'],
    runners: ['Rscript'],
    shebangs: ['Rscript'],
    install: install('sudo apt-get install -y r-base-core', 'brew install r', 'winget install RProject.R'),
    buildFile: (cmd, file, args) => [cmd, file, ...args],
    buildInline: (cmd, code, args) => [cmd, '-e', code, ...args],
  },
];

export function isCompiled(lang) {
  return Array.isArray(lang.compilers);
}

export function findLanguage(name) {
  if (!name) return null;
  const key = name.toLowerCase();
  return LANGUAGES.find((lang) => lang.id === key || lang.aliases.includes(key)) ?? null;
}

export function findLanguageByExtension(ext) {
  const key = ext.toLowerCase();
  return LANGUAGES.find((lang) => lang.extensions.includes(key)) ?? null;
}

export function findLanguageByShebang(line) {
  if (!line.startsWith('#!')) return null;
  const tokens = line.slice(2).trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return null;
  let cmd = path.basename(tokens[0]);
  if (cmd === 'env' || cmd === 'env.exe') {
    const rest = tokens.slice(1).filter((t) => !t.startsWith('-') && !t.includes('='));
    if (rest.length === 0) return null;
    cmd = path.basename(rest[0]);
  }
  const normalized = cmd.toLowerCase().replace(/[\d.]+$/, '').replace(/\.exe$/, '');
  const raw = cmd.toLowerCase().replace(/\.exe$/, '');
  return (
    LANGUAGES.find((lang) => lang.shebangs.some((s) => s.toLowerCase() === raw || s.toLowerCase() === normalized)) ?? null
  );
}

export function which(command, envPath = process.env.PATH ?? '') {
  const dirs = envPath.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === 'win32'
      ? (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
      : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, command + ext);
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        if (fs.statSync(candidate).isFile()) return candidate;
      } catch {
        // keep looking
      }
    }
  }
  return null;
}

export function resolveRunner(lang, { inline = false, envPath } = {}) {
  const names = inline && lang.inlineRunners ? lang.inlineRunners : isCompiled(lang) ? lang.compilers : lang.runners;
  for (const name of names) {
    const resolved = which(name, envPath);
    if (resolved) return { name, path: resolved };
  }
  return { name: null, path: null, tried: names };
}

export function installHint(lang, platform = process.platform) {
  const hint = lang.install;
  if (!hint) return null;
  if (platform === 'win32') return hint.winget;
  if (platform === 'darwin') return hint.brew;
  return hint.apt;
}
