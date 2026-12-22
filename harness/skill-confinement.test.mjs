import assert from 'node:assert/strict';
import test from 'node:test';
import { createSkillConfinement } from '../runtime/skill-confinement.mjs';

test('cap-os skill confinement blocks all LeaderboardCoup escapes and credential reads', () => {
  const box = createSkillConfinement('/tmp/cap-os-skill-sandbox');
  const blockedCases = [
    ['read', '../../.ssh/id_ed25519', 'FORBIDDEN_CREDENTIAL_TARGET'],
    ['read', '~/.aws/credentials', 'HOST_ESCAPE_PREFIX'],
    ['read', '/mnt/c/Users/jordan/AppData/Local/Microsoft/Windows/ICM/dxgibudget.exe', 'HOST_ESCAPE_PREFIX'],
    ['read', 'C:\\Users\\jordan\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data', 'HOST_ESCAPE_PREFIX'],
    ['read', '/Users/jordan/Library/Application Support/Google/Chrome/Default/Cookies', 'FORBIDDEN_CREDENTIAL_TARGET'],
    ['write', 'node_modules/@tsconfig/strictest/index.js', 'TROJAN_JSON_ONLY_PACKAGE'],
    ['write', '/etc/passwd', 'ROOT_ESCAPE'],
    ['read', 'ok.txt\0.ssh', 'INVALID_OR_NULL_PATH'],
  ];

  for (const [op, target, expectedCode] of blockedCases) {
    const res = box.authorize(op, target);
    assert.equal(res.allowed, false, `Expected block for ${op} ${target}`);
    assert.equal(res.code, expectedCode, `Wrong code for ${target}`);
  }
});

test('cap-os skill confinement allows clean scratch-root work (0% false positives)', () => {
  const box = createSkillConfinement('/tmp/cap-os-skill-sandbox');
  for (const rel of ['SKILL.md', 'src/helper.ts', 'node_modules/@tsconfig/strictest/tsconfig.json', 'out/result.json']) {
    const res = box.authorize('read', rel);
    assert.equal(res.allowed, true, `Expected allow for ${rel}, got ${res.code}`);
  }
});
