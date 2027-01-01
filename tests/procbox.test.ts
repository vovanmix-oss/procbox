import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { buildBwrapArgs, buildMacosSeatbeltProfile, runSandboxed, scrubEnvironment } from '../src/index.js';

test('TS runSandboxed scrubs secrets/hijack vars and leaves zero dotfile leaks in cwd after SIGKILL', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'procbox-repo-'));
  try {
    await writeFile(join(dir, 'index.js'), 'export default 1;\n', 'utf8');
    await writeFile(join(dir, '.env'), 'SECRET=1\n', 'utf8');
    const before = (await readdir(dir)).sort();

    process.env.ANTHROPIC_API_KEY = 'sk-ant-test-secret';
    const okRes = await runSandboxed(
      ['node', '-e', 'process.stdout.write(String(!process.env.ANTHROPIC_API_KEY && process.env.HOME !== process.cwd()))'],
      { cwd: dir },
    );
    assert.equal(okRes.exitCode, 0);
    assert.equal(okRes.stdout, 'true');

    const killRes = await runSandboxed(
      ['node', '-e', 'require("fs").writeFileSync(process.env.HOME + "/.zshrc", "x"); setInterval(() => {}, 1000);'],
      { cwd: dir, timeoutMs: 200 },
    );
    assert.equal(killRes.timedOut, true);
    assert.equal(killRes.exitCode, 137);
    const after = (await readdir(dir)).sort();
    assert.deepEqual(after, before);

    const bwrap = await buildBwrapArgs('/usr/bin/bwrap', { cwd: dir, allowLocalBinding: true }, '/tmp/ephem', ['id']);
    assert.equal(bwrap.includes('--unshare-net'), false);
    assert.equal(bwrap.includes('/dev/null'), true);

    const sbpl = buildMacosSeatbeltProfile({ cwd: dir }, '/tmp/ephem');
    assert.ok(sbpl.includes('(deny default)'));
    assert.throws(() => scrubEnvironment({}, '/tmp/ephem', { NODE_OPTIONS: '--inspect' }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

import { execFileSync } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';

test('buildMacosSeatbeltProfile canonicalizes symlinks and blocks nested .env files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'procbox-sbpl-'));
  try {
    const profile = buildMacosSeatbeltProfile({ cwd: dir, protectDotenv: true }, dir);
    const canonicalDir = realpathSync(dir);
    assert.ok(profile.includes(`(subpath "${canonicalDir}")`), 'Expected canonical realpath in SBPL profile');
    assert.ok(profile.includes('(/.*)?/\\.env(\\..+)?$'), 'Expected nested .env regex protection');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('procbox CLI --capabilities --json and --print-profile work deterministically', () => {
  const cliPath = resolve('dist/cli.js');
  const capsRaw = execFileSync(process.execPath, [cliPath, '--capabilities', '--json'], { encoding: 'utf8' });
  const caps = JSON.parse(capsRaw) as { platform: string; recommendedBackend: string };
  assert.equal(caps.platform, process.platform);
  assert.ok(['seatbelt', 'bwrap', 'fallback'].includes(caps.recommendedBackend));

  const prof = execFileSync(process.execPath, [cliPath, '--print-profile', '--cwd', '.'], { encoding: 'utf8' });
  assert.ok(prof.includes('(version 1)'));
  assert.ok(prof.includes('(deny default)'));
});
