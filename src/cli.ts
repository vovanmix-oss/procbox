#!/usr/bin/env node
import { runSandboxed } from './index.js';

export async function runCli(argv: readonly string[]): Promise<number> {
  const sep = argv.indexOf('--');
  const cmd = sep >= 0 ? argv.slice(sep + 1) : argv;
  if (cmd.length === 0 || cmd[0] === '-h' || cmd[0] === '--help') {
    process.stdout.write('Usage: procbox -- <command> [args...]\n');
    return 0;
  }
  const res = await runSandboxed(cmd);
  process.stdout.write(res.stdout);
  process.stderr.write(res.stderr);
  return res.exitCode;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
