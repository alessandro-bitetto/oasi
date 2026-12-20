import test from 'node:test';
import assert from 'node:assert/strict';
import { checkAuthority } from '../src/index.js';
import { startNativeNotes } from '../examples/notes/native.js';

test('the conformance check passes against a service that speaks OASI itself', async (t) => {
  const native = await startNativeNotes({ approve: async () => ({ approve: true }) });
  t.after(() => native.close());
  const report = await checkAuthority(`${native.origin}/oasi`, { exchange: { service: native.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }] }, timeout: 10 });
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  assert.ok(report.checks.length >= 20);
  assert.equal(native.keys.size, 0);
});

test('the conformance check names what an Authority gets wrong', async (t) => {
  const native = await startNativeNotes({ approve: async () => ({ approve: false, reason: 'no' }) });
  t.after(() => native.close());
  const report = await checkAuthority(`${native.origin}/oasi`, { exchange: { service: native.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }] }, timeout: 10 });
  assert.equal(report.ok, false);
  assert.deepEqual(report.checks.filter((check) => !check.ok).map((check) => check.name), ['the request was granted']);
});
