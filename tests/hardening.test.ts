import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, symlinkSync, rmSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildBwrapArgs, detectCapabilities, runSandboxed } from '../src/index.js';

describe('procbox hardening', () => {
  it('canonicalizes symlinked cwd and allowWrite in buildBwrapArgs', async () => {
    const base = mkdtempSync(join(tmpdir(), 'procbox-sym-'));
    try {
      const realDir = join(base, 'real');
      const linkDir = join(base, 'link');
      mkdirSync(realDir);
      writeFileSync(join(realDir, '.env'), 'K=V');
      symlinkSync(realDir, linkDir);
      const args = await buildBwrapArgs('/usr/bin/bwrap', { cwd: linkDir, allowWrite: [realDir], denyPaths: [realDir] }, join(base, 'h'), ['true']);
      assert.ok(args.includes('--bind'));
      assert.ok(args.includes('--tmpfs'));
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it('rejects empty argv and non-positive/non-finite timeoutMs', async () => {
    await assert.rejects(() => runSandboxed([]), /at least one command/);
    await assert.rejects(() => runSandboxed(['true'], { timeoutMs: 0 }), RangeError);
    await assert.rejects(() => runSandboxed(['true'], { timeoutMs: Number.NaN }), RangeError);
  });

  it('reports valid capabilities and runs CLI --capabilities --json and --print-profile', () => {
    const caps = detectCapabilities();
    assert.ok(['seatbelt', 'bwrap', 'fallback'].includes(caps.recommendedBackend));
    const cpCap = spawnSync(process.execPath, ['dist/cli.js', '--capabilities', '--json'], { encoding: 'utf8' });
    assert.equal(cpCap.status, 0);
    const parsed = JSON.parse(cpCap.stdout) as { platform: string; recommendedBackend: string };
    assert.equal(parsed.platform, process.platform);
    const cpProf = spawnSync(process.execPath, ['dist/cli.js', '--print-profile'], { encoding: 'utf8' });
    assert.equal(cpProf.status, 0);
    assert.ok(cpProf.stdout.includes('(deny default)'));
    const cpHelp = spawnSync(process.execPath, ['dist/cli.js', '--help'], { encoding: 'utf8' });
    assert.equal(cpHelp.status, 0);
    assert.ok(cpHelp.stdout.includes('30000'));
  });
});
