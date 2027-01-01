import { spawn, spawnSync } from 'node:child_process';
import { chmod, mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { existsSync, realpathSync } from 'node:fs';
import { homedir, platform, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { dirname as pathDirname } from 'node:path';

export interface SandboxPolicy {
  cwd?: string;
  allowRead?: string[];
  allowWrite?: string[];
  denyPaths?: string[];
  allowNetwork?: boolean;
  allowLocalBinding?: boolean;
  passEnv?: Record<string, string>;
  timeoutMs?: number;
  protectGitHooks?: boolean;
  requireKernelIsolation?: boolean;
  protectDotenv?: boolean;
}

export interface SandboxResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  backendUsed: string;
}

const STRIP_PREFIXES = [
  'AWS_',
  'OPENAI_',
  'ANTHROPIC_',
  'GEMINI_',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'NPM_TOKEN',
  'PYPI_',
  'SSH_AUTH_SOCK',
  'SSH_AGENT_PID',
];

const HIJACK_KEYS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'GIT_SSH_COMMAND',
]);

export function scrubEnvironment(
  baseEnv: NodeJS.ProcessEnv,
  ephemeralHome: string,
  passEnv?: Record<string, string>,
): Record<string, string> {
  const safeKeys = new Set(['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TZ']);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    if (HIJACK_KEYS.has(k)) continue;
    if (STRIP_PREFIXES.some((p) => k.startsWith(p))) continue;
    if (safeKeys.has(k)) out[k] = v;
  }
  out.PATH ??= '/usr/local/bin:/usr/bin:/bin';
  out.HOME = ephemeralHome;
  out.TMPDIR = join(ephemeralHome, 'tmp');
  out.XDG_CONFIG_HOME = join(ephemeralHome, '.config');
  out.XDG_CACHE_HOME = join(ephemeralHome, '.cache');
  out.GIT_CONFIG_NOSYSTEM = '1';

  if (passEnv) {
    for (const [k, v] of Object.entries(passEnv)) {
      if (HIJACK_KEYS.has(k)) {
        throw new Error(`Refusing to pass execution-hijack env var '${k}' into procbox.`);
      }
      out[k] = v;
    }
  }
  return out;
}

function sbplQuote(p: string): string {
  return `"${p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function canonicalPath(p: string): string {
  const abs = resolve(p);
  try {
    return realpathSync(abs);
  } catch {
    const segments: string[] = [];
    let cur = abs;
    while (true) {
      const parent = pathDirname(cur);
      if (parent === cur) return abs;
      segments.unshift(cur.slice(parent.length + (parent.endsWith('/') ? 0 : 1)));
      cur = parent;
      try {
        return join(realpathSync(cur), ...segments);
      } catch {
        // continue walking up
      }
    }
  }
}

export function buildMacosSeatbeltProfile(policy: SandboxPolicy, ephemeralHome: string): string {
  const cwdAbs = canonicalPath(policy.cwd ?? '.');
  const homeAbs = canonicalPath(ephemeralHome);
  const realHome = canonicalPath(homedir());
  const lines = [
    '(version 1)',
    '(deny default)',
    '(allow process-fork)',
    '(allow process-exec)',
    '(allow signal (target self))',
    '(allow sysctl-read)',
    '(allow mach-lookup)',
    '(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.pasteboard.1") (global-name "com.apple.coreservices.appleevents"))',
    '(allow file-read* (subpath "/System") (subpath "/usr/lib") (subpath "/usr/bin") (subpath "/bin") (subpath "/sbin") (subpath "/Library/Frameworks") (subpath "/opt/homebrew") (subpath "/usr/local") (subpath "/private/etc/ssl") (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/zero"))',
    `(allow file-read* file-write* (subpath ${sbplQuote(homeAbs)}))`,
    `(allow file-read* (subpath ${sbplQuote(cwdAbs)}))`,
  ];

  for (const r of policy.allowRead ?? []) {
    lines.push(`(allow file-read* (subpath ${sbplQuote(canonicalPath(r))}))`);
  }
  for (const w of policy.allowWrite ?? []) {
    lines.push(`(allow file-read* file-write* (subpath ${sbplQuote(canonicalPath(w))}))`);
  }
  for (const rel of ['.ssh', '.aws', '.gnupg', '.config/gh', '.npmrc', 'Library/Keychains']) {
    lines.push(`(deny file-read* file-write* (subpath ${sbplQuote(join(realHome, rel))}))`);
  }
  if (policy.protectGitHooks ?? true) {
    lines.push(`(deny file-write* (subpath ${sbplQuote(join(cwdAbs, '.git', 'hooks'))}))`);
  }
  if (policy.protectDotenv ?? true) {
    const escapedCwd = cwdAbs.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/"/g, '\\"');
    lines.push(`(deny file-read* file-write* (regex #"^${escapedCwd}(/.*)?/\\.env(\\..+)?$"))`);
  }
  for (const d of policy.denyPaths ?? []) {
    lines.push(`(deny file-read* file-write* (subpath ${sbplQuote(canonicalPath(d))}))`);
  }
  if (policy.allowNetwork) {
    lines.push('(allow network*)');
  } else if (policy.allowLocalBinding) {
    lines.push('(allow network-outbound (remote ip "localhost:*"))');
    lines.push('(allow network-inbound (local ip "localhost:*"))');
    lines.push('(allow network-bind (local ip "localhost:*"))');
  }
  return lines.join('\n') + '\n';
}

export async function buildBwrapArgs(
  bwrapBin: string,
  policy: SandboxPolicy,
  ephemeralHome: string,
  argv: readonly string[],
): Promise<string[]> {
  const cwdAbs = resolve(policy.cwd ?? '.');
  const args = [
    bwrapBin,
    '--die-with-parent',
    '--new-session',
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
    '--proc',
    '/proc',
    '--dev',
    '/dev',
    '--bind',
    ephemeralHome,
    ephemeralHome,
  ];
  if (!policy.allowNetwork && !policy.allowLocalBinding) {
    args.push('--unshare-net');
  }
  for (const sysDir of ['/usr', '/bin', '/sbin', '/lib', '/lib64', '/etc/alternatives', '/etc/ssl', '/etc/resolv.conf']) {
    if (existsSync(sysDir)) {
      args.push('--ro-bind', sysDir, sysDir);
    }
  }
  const writableCwd = (policy.allowWrite ?? []).some((w) => resolve(w) === cwdAbs);
  args.push(writableCwd ? '--bind' : '--ro-bind', cwdAbs, cwdAbs);

  for (const r of policy.allowRead ?? []) {
    const rp = resolve(r);
    if (existsSync(rp)) args.push('--ro-bind', rp, rp);
  }
  for (const w of policy.allowWrite ?? []) {
    const wp = resolve(w);
    if (wp !== cwdAbs && existsSync(wp)) args.push('--bind', wp, wp);
  }

  if (policy.protectDotenv ?? true) {
    const entries = await readdir(cwdAbs).catch(() => []);
    for (const entry of entries) {
      if (entry === '.env' || entry.startsWith('.env.')) {
        const full = join(cwdAbs, entry);
        const st = await stat(full).catch(() => null);
        if (st?.isFile()) args.push('--ro-bind', '/dev/null', full);
      }
    }
  }
  const hooksDir = join(cwdAbs, '.git', 'hooks');
  if ((policy.protectGitHooks ?? true) && existsSync(hooksDir)) {
    args.push('--ro-bind', hooksDir, hooksDir);
  }
  for (const d of policy.denyPaths ?? []) {
    const dp = canonicalPath(d);
    const st = await stat(dp).catch(() => null);
    if (st?.isDirectory()) {
      args.push('--tmpfs', dp);
    } else if (st?.isFile()) {
      args.push('--ro-bind', '/dev/null', dp);
    }
  }
  args.push('--chdir', cwdAbs, '--', ...argv);
  return args;
}

let cachedSeatbeltUsable: boolean | null = null;
function isSeatbeltUsable(): boolean {
  if (cachedSeatbeltUsable !== null) return cachedSeatbeltUsable;
  if (platform() !== 'darwin' || !existsSync('/usr/bin/sandbox-exec')) {
    cachedSeatbeltUsable = false;
    return false;
  }
  const r = spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'], { stdio: 'ignore', timeout: 2000 });
  cachedSeatbeltUsable = r.status === 0;
  return cachedSeatbeltUsable;
}

let cachedBwrapPath: string | false | null = null;
function findUsableBwrap(): string | null {
  if (cachedBwrapPath !== null) return cachedBwrapPath || null;
  if (platform() !== 'linux') {
    cachedBwrapPath = false;
    return null;
  }
  for (const cand of ['/usr/bin/bwrap', '/bin/bwrap']) {
    if (existsSync(cand)) {
      const r = spawnSync(cand, ['--ro-bind', '/', '/', '--', '/bin/true'], { stdio: 'ignore', timeout: 2000 });
      if (r.status === 0) {
        cachedBwrapPath = cand;
        return cand;
      }
    }
  }
  cachedBwrapPath = false;
  return null;
}

export async function runSandboxed(argv: readonly string[], policy: SandboxPolicy = {}): Promise<SandboxResult> {
  if (argv.length === 0) throw new Error('argv must contain at least one command');
  const timeoutMs = policy.timeoutMs ?? 30_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError(`timeoutMs must be a positive finite number, got ${timeoutMs}`);
  }
  const cwdAbs = resolve(policy.cwd ?? '.');
  const ephemeralHome = await mkdtemp(join(tmpdir(), 'procbox-ts-'));
  await chmod(ephemeralHome, 0o700);
  const { mkdir } = await import('node:fs/promises');
  await mkdir(join(ephemeralHome, 'tmp'), { recursive: true, mode: 0o700 });
  await mkdir(join(ephemeralHome, '.config'), { recursive: true, mode: 0o700 });
  await mkdir(join(ephemeralHome, '.cache'), { recursive: true, mode: 0o700 });

  try {
    const env = scrubEnvironment(process.env, ephemeralHome, policy.passEnv);
    let cmd = argv[0]!;
    let args = argv.slice(1);
    let backend = 'posix-isolated-home';

    if (isSeatbeltUsable()) {
      const profile = buildMacosSeatbeltProfile(policy, ephemeralHome);
      cmd = '/usr/bin/sandbox-exec';
      args = ['-p', profile, ...argv];
      backend = 'macos-seatbelt';
    } else if (platform() === 'linux') {
      const bwrapPath = findUsableBwrap();
      if (bwrapPath) {
        const bwrapFull = await buildBwrapArgs(bwrapPath, policy, ephemeralHome, argv);
        cmd = bwrapFull[0]!;
        args = bwrapFull.slice(1);
        backend = 'linux-bwrap';
      }
    }
    if (policy.requireKernelIsolation && backend === 'posix-isolated-home') {
      throw new Error('Kernel sandbox unavailable in current host environment (nested sandbox or unprivileged container)');
    }

    return await new Promise<SandboxResult>((resolvePromise, rejectPromise) => {
      const child = spawn(cmd, args, {
        cwd: cwdAbs,
        env,
        detached: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      const outChunks: Buffer[] = [];
      const errChunks: Buffer[] = [];
      let timedOut = false;

      child.stdout.on('data', (c: Buffer) => outChunks.push(c));
      child.stderr.on('data', (c: Buffer) => errChunks.push(c));

      const timer = setTimeout(() => {
        timedOut = true;
        if (child.pid) {
          try {
            process.kill(-child.pid, 'SIGKILL');
          } catch {
            child.kill('SIGKILL');
          }
        }
      }, timeoutMs);

      child.on('error', (err) => {
        clearTimeout(timer);
        rejectPromise(err);
      });

      child.on('close', (code) => {
        clearTimeout(timer);
        resolvePromise({
          exitCode: timedOut ? 137 : (code ?? 1),
          stdout: Buffer.concat(outChunks).toString('utf8'),
          stderr: Buffer.concat(errChunks).toString('utf8'),
          timedOut,
          backendUsed: backend,
        });
      });
    });
  } finally {
    await rm(ephemeralHome, { recursive: true, force: true });
  }
}

export interface SandboxCapabilities {
  platform: string;
  recommendedBackend: 'seatbelt' | 'bwrap' | 'fallback';
  sandboxExecPath: string | null;
  bwrapPath: string | null;
}

export function detectCapabilities(): SandboxCapabilities {
  const plat = platform();
  const sandboxExecPath = plat === 'darwin' && existsSync('/usr/bin/sandbox-exec') ? '/usr/bin/sandbox-exec' : null;
  let bwrapPath: string | null = null;
  if (plat === 'linux') {
    const res = spawnSync('which', ['bwrap'], { encoding: 'utf8' });
    if (res.status === 0 && res.stdout.trim()) bwrapPath = res.stdout.trim();
  }
  const recommendedBackend = sandboxExecPath ? 'seatbelt' : bwrapPath ? 'bwrap' : 'fallback';
  return { platform: plat, recommendedBackend, sandboxExecPath, bwrapPath };
}
