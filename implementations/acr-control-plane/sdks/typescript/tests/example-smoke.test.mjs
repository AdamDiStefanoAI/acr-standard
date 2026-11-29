import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

test('decision-handling example demonstrates all four decisions', () => {
  const result = spawnSync(process.execPath, ['examples/decision-handling.mjs'], {
    cwd: new URL('../', import.meta.url),
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  for (const decision of ['allow', 'modify', 'deny', 'escalate']) {
    assert.match(result.stdout, new RegExp('^' + decision + ':', 'm'));
  }
});
