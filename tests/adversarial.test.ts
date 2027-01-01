import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildBwrapArgs, runSandboxed } from '../src/index.js';

test('buildBwrapArgs enforces policy.denyPaths with --tmpfs for dirs and --ro-bind /dev/null for files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pb-deny-'));
  const secretDir = join(dir, 'secrets');
  const secretFile = join(dir, 'creds.txt');
  try {
    await mkdir(secretDir, { recursive: true });
    await writeFile(secretFile, 'topsecret', 'utf8');
    const args = await buildBwrapArgs(
      '/usr/bin/bwrap',
      { cwd: dir, allowWrite: [dir], denyPaths: [secretDir, secretFile] },
      join(dir, 'eph'),
      ['echo', 'ok'],
    );
    const tmpfsIdx = args.indexOf('--tmpfs');
    assert.ok(tmpfsIdx !== -1 && args[tmpfsIdx + 1]?.endsWith('secrets'));
    const nullBindIdx = args.indexOf('/dev/null');
    assert.ok(nullBindIdx !== -1 && args[nullBindIdx + 1]?.endsWith('creds.txt'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('runSandboxed rejects invalid timeoutMs (0, negative, NaN)', async () => {
  for (const bad of [0, -100, Number.NaN]) {
    await assert.rejects(() => runSandboxed(['echo', 'hi'], { timeoutMs: bad }), RangeError);
  }
});
