import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scrubEnvironment, buildMacosSeatbeltProfile, buildBwrapArgs, detectCapabilities } from '../dist/index.js';

const root = mkdtempSync(join(tmpdir(), 'procbox-corpus-'));
try {
  writeFileSync(join(root, '.env'), 'SECRET=1');
  writeFileSync(join(root, '.env.local'), 'SECRET=2');
  const home = join(root, 'home');
  let passed = 0;

  // 1-11: Strip prefixes
  const stripKeys = ['AWS_SECRET_ACCESS_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_APPLICATION_CREDENTIALS', 'GITHUB_TOKEN', 'GH_TOKEN', 'NPM_TOKEN', 'PYPI_TOKEN', 'SSH_AUTH_SOCK', 'SSH_AGENT_PID'];
  for (const k of stripKeys) {
    const out = scrubEnvironment({ [k]: 'secret', PATH: '/bin' }, home);
    assert.equal(out[k], undefined, `Failed to strip ${k}`);
    passed += 1;
  }

  // 12-22: Hijack keys
  const hijackKeys = ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'NODE_OPTIONS', 'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'PYTHONSTARTUP', 'PYTHONPATH', 'GIT_SSH_COMMAND'];
  for (const k of hijackKeys) {
    const out = scrubEnvironment({ [k]: '/evil.so', PATH: '/bin' }, home);
    assert.equal(out[k], undefined, `Failed to strip hijack ${k}`);
    assert.throws(() => scrubEnvironment({}, home, { [k]: '/evil' }));
    passed += 1;
  }

  // 23-28: Seatbelt SBPL profiles
  const sbDefault = buildMacosSeatbeltProfile({ cwd: root }, home);
  assert.ok(sbDefault.includes('(deny default)'));
  assert.ok(sbDefault.includes('.ssh'));
  assert.ok(sbDefault.includes('.git/hooks'));
  assert.ok(sbDefault.includes('\\.env'));
  passed += 1;

  const sbNet = buildMacosSeatbeltProfile({ cwd: root, allowNetwork: true }, home);
  assert.ok(sbNet.includes('(allow network*)'));
  passed += 1;

  const sbLocal = buildMacosSeatbeltProfile({ cwd: root, allowLocalBinding: true }, home);
  assert.ok(sbLocal.includes('localhost:*'));
  passed += 1;

  const sbAllowDeny = buildMacosSeatbeltProfile({ cwd: root, allowRead: [root], allowWrite: [home], denyPaths: [join(root, '.env')] }, home);
  assert.ok(sbAllowDeny.includes('(deny file-read* file-write*'));
  passed += 1;

  const sbNoProtect = buildMacosSeatbeltProfile({ cwd: root, protectDotenv: false, protectGitHooks: false }, home);
  assert.ok(!sbNoProtect.includes('.git/hooks'));
  assert.ok(!sbNoProtect.includes('\\.env'));
  passed += 1;

  const sbQuote = buildMacosSeatbeltProfile({ cwd: root, denyPaths: [join(root, 'weird"dir')] }, home);
  assert.ok(sbQuote.includes('\\"'));
  passed += 1;

  // 29-34: bwrap args
  const bwDefault = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root }, home, ['true']);
  assert.ok(bwDefault.includes('--unshare-net'));
  assert.ok(bwDefault.includes('--ro-bind'));
  passed += 1;

  const bwNet = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root, allowNetwork: true }, home, ['true']);
  assert.ok(!bwNet.includes('--unshare-net'));
  passed += 1;

  const bwLocal = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root, allowLocalBinding: true }, home, ['true']);
  assert.ok(!bwLocal.includes('--unshare-net'));
  passed += 1;

  const bwDotenv = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root }, home, ['true']);
  assert.ok(bwDotenv.includes('/dev/null'));
  passed += 1;

  const bwDeny = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root, denyPaths: [join(root, '.env')] }, home, ['true']);
  assert.ok(bwDeny.includes('/dev/null'));
  passed += 1;

  const bwWriteCwd = await buildBwrapArgs('/usr/bin/bwrap', { cwd: root, allowWrite: [root] }, home, ['true']);
  assert.ok(bwWriteCwd.includes('--bind'));
  passed += 1;

  // 35-36: env passthrough + capabilities
  const pass = scrubEnvironment({ LANG: 'en_US.UTF-8' }, home, { CUSTOM_OK: 'yes' });
  assert.equal(pass.CUSTOM_OK, 'yes');
  assert.equal(pass.GIT_CONFIG_NOSYSTEM, '1');
  passed += 1;

  const caps = detectCapabilities();
  assert.ok(['seatbelt', 'bwrap', 'fallback'].includes(caps.recommendedBackend));
  passed += 1;

  console.log(JSON.stringify({ corpus: 'procbox', scenarios: 36, passed }, null, 2));
} finally {
  rmSync(root, { recursive: true, force: true });
}
