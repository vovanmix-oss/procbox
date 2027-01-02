#!/usr/bin/env node
import { buildMacosSeatbeltProfile, detectCapabilities, runSandboxed, type SandboxPolicy } from './index.js';

function printHelp(): void {
  process.stdout.write(
    [
      'procbox — Zero-Docker OS-native subprocess confinement CLI',
      '',
      'Usage:',
      '  procbox [options] -- <command> [args...]',
      '  procbox --capabilities [--json]',
      '  procbox --print-profile [options]',
      '',
      'Options:',
      '  --cwd <dir>            Working directory (default: current directory)',
      '  --allow-read <path>    Additional readable path (repeatable)',
      '  --allow-write <path>   Additional writable path (repeatable)',
      '  --deny <path>          Explicitly denied path (repeatable)',
      '  --allow-network        Allow outbound network access',
      '  --allow-local          Allow localhost bind/connect only',
      '  --timeout <ms>         Timeout in milliseconds (default: 30000)',
      '  --require-kernel       Fail instead of falling back if OS confinement is unavailable',
      '  --no-protect-dotenv    Disable .env* read/write protection',
      '  --no-protect-hooks     Disable .git/hooks write protection',
      '  --json                 Emit structured JSON result on stdout',
      '  --capabilities         Print detected OS sandbox capabilities and exit',
      '  --print-profile        Print compiled macOS Seatbelt SBPL profile and exit',
      '',
      'Exit codes: command exit code (0 on success), 124 on timeout, 2 on usage/policy error.',
    ].join('\n') + '\n',
  );
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes('-h') || argv.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  let jsonMode = false;
  let showCapabilities = false;
  let printProfile = false;
  const allowRead: string[] = [];
  const allowWrite: string[] = [];
  const denyPaths: string[] = [];
  const policy: SandboxPolicy = {};

  const sepIdx = argv.indexOf('--');
  const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  let cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagArgs.length; i += 1) {
    const a = flagArgs[i]!;
    const next = (): string => {
      if (i + 1 >= flagArgs.length) {
        process.stderr.write(`Missing value for ${a}\n`);
        process.exit(2);
      }
      i += 1;
      return flagArgs[i]!;
    };

    if (a === '--json') jsonMode = true;
    else if (a === '--capabilities') showCapabilities = true;
    else if (a === '--print-profile') printProfile = true;
    else if (a === '--cwd') policy.cwd = next();
    else if (a === '--allow-read') allowRead.push(next());
    else if (a === '--allow-write') allowWrite.push(next());
    else if (a === '--deny') denyPaths.push(next());
    else if (a === '--allow-network') policy.allowNetwork = true;
    else if (a === '--allow-local') policy.allowLocalBinding = true;
    else if (a === '--require-kernel') policy.requireKernelIsolation = true;
    else if (a === '--no-protect-dotenv') policy.protectDotenv = false;
    else if (a === '--no-protect-hooks') policy.protectGitHooks = false;
    else if (a === '--timeout') {
      const ms = Number(next());
      if (!Number.isFinite(ms) || ms <= 0) {
        process.stderr.write('Invalid --timeout value\n');
        process.exit(2);
      }
      policy.timeoutMs = ms;
    } else if (!a.startsWith('-')) {
      cmdArgs = flagArgs.slice(i);
      break;
    } else {
      process.stderr.write(`Unknown option: ${a}\n`);
      process.exit(2);
    }
  }

  if (allowRead.length > 0) policy.allowRead = allowRead;
  if (allowWrite.length > 0) policy.allowWrite = allowWrite;
  if (denyPaths.length > 0) policy.denyPaths = denyPaths;

  if (showCapabilities) {
    const caps = detectCapabilities();
    if (jsonMode) {
      process.stdout.write(JSON.stringify(caps, null, 2) + '\n');
    } else {
      process.stdout.write(`platform=${caps.platform} backend=${caps.recommendedBackend} sandboxExec=${caps.sandboxExecPath ?? 'none'} bwrap=${caps.bwrapPath ?? 'none'}\n`);
    }
    process.exit(0);
  }

  if (printProfile) {
    const profile = buildMacosSeatbeltProfile(policy, '/tmp/procbox-ephemeral-home');
    process.stdout.write(profile);
    process.exit(0);
  }

  if (cmdArgs.length === 0) {
    process.stderr.write('Usage: procbox [options] -- <command> [args...]\n');
    process.exit(2);
  }

  const res = await runSandboxed(cmdArgs, policy);
  if (jsonMode) {
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  } else {
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
  }
  process.exit(res.timedOut ? 124 : res.exitCode);
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify({ error: message, exitCode: 2 }, null, 2) + '\n');
  } else {
    process.stderr.write(`procbox error: ${message}\n`);
  }
  process.exit(2);
});
