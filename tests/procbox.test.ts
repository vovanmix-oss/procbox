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
