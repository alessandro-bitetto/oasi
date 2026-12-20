// The judge of the suite decides from what was delivered, not from what the agent says.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { judge } from '../trials/suite/verify.js';

const read = async (name) => JSON.parse(await readFile(new URL(`../examples/notes/${name}`, import.meta.url), 'utf8'));

test('a delivered pair is green only when it holds together and says where it comes from', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'oasi-suite-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const description = await read('notes.json');
  const rehearsal = await read('notes.rehearsal.json');
  const put = (name, value) => writeFile(join(folder, name), typeof value === 'string' ? value : JSON.stringify(value));

  // Nothing delivered.
  let verdict = await judge(folder);
  assert.equal(verdict.green, false);
  assert.match(verdict.failures.join('\n'), /description\.json was not delivered/);

  // The example names no page it was written from: coherent, and still not green.
  await put('description.json', description);
  await put('rehearsal.json', rehearsal);
  await put('report.json', { service: 'Notes', result: 'rehearsed', verdict: 'expressible', easy: 5, specification_unclear: ['10.1: something'] });
  verdict = await judge(folder);
  assert.deepEqual(verdict.failures, ['provenance.documents names no page: the description does not say what it was written from']);

  await put('description.json', { ...description, provenance: { documents: ['https://notes.example/docs/api'] } });
  verdict = await judge(folder);
  assert.equal(verdict.green, true, verdict.failures.join('\n'));
  assert.equal(verdict.facts.automation, 'automatic');
  assert.equal(verdict.facts.credential, 'http');
  assert.equal(verdict.facts.rehearsed_observation, 'service');
  assert.deepEqual(verdict.facts.report.specification_unclear, ['10.1: something']);

  // The agent's word does not make it green.
  await put('rehearsal.json', { ...rehearsal, scenarios: rehearsal.scenarios.slice(0, 1) });
  verdict = await judge(folder);
  assert.equal(verdict.green, false);
  assert.match(verdict.failures.join('\n'), /never asked: notes\.write/);

  await put('rehearsal.json', '{ not json');
  assert.match((await judge(folder)).failures.join('\n'), /rehearsal\.json is not JSON/);
});

test('a falsy JSON value cannot stand in for a delivered document', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'oasi-suite-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  for (const name of ['description.json', 'rehearsal.json']) await writeFile(join(folder, name), 'null');
  const result = await judge(folder);
  assert.equal(result.green, false);
  assert.equal(result.failures.length, 2);
  assert.match(result.failures[1], /rehearsal.json must be a JSON object/);
});

test('the panel counts only complete triples and refuses duplicate attempts or folders', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const root = await mkdtemp(join(tmpdir(), 'oasi-panel-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const description = { ...await read('notes.json'), provenance: { documents: ['https://notes.example/api'] } };
  const manifest = join(root, 'tests.json');
  const out = join(root, 'results.json');
  const run = async (rows) => {
    await writeFile(manifest, JSON.stringify(rows));
    return spawnSync(process.execPath, [fileURLToPath(new URL('../trials/suite/verify.js', import.meta.url)), manifest, '--out', out], { encoding: 'utf8' });
  };
  const entries = [];
  for (const attempt of [1, 2, 3]) {
    const folder = await mkdtemp(join(root, 'attempt-'));
    await writeFile(join(folder, 'description.json'), JSON.stringify(description));
    await writeFile(join(folder, 'rehearsal.json'), JSON.stringify(await read('notes.rehearsal.json')));
    entries.push({ test: `notes#${attempt}`, service: 'notes', attempt, folder });
  }
  assert.equal((await run(entries.slice(0, 2))).status, 0);
  assert.equal(JSON.parse(await readFile(out)).summary.services_all_green, 0);
  assert.equal((await run(entries)).status, 0);
  assert.equal(JSON.parse(await readFile(out)).summary.services_agreeing, 1);
  assert.equal((await run([entries[0], { ...entries[1], folder: entries[0].folder }])).status, 2);
  assert.equal((await run([entries[0], { ...entries[1], attempt: 1 }])).status, 2);
  assert.equal((await run([])).status, 2);
});
