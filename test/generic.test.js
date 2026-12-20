import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, withCredential } from '../src/index.js';
import { freePort, listen } from '../src/node/index.js';
import { GenericAuthority } from '../src/node/generic.js';
import { ownerConsole } from '../src/node/console.js';
import { startNotes } from '../examples/notes/service.js';

const description = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(read, timeout = 5000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const value = await read();
    if (value) return value;
    if (Date.now() > deadline) throw new Error('timed out');
    await sleep(20);
  }
}

async function start(t, { directory, url } = {}) {
  const dir = directory ?? (await mkdtemp(join(tmpdir(), 'oasi-test-')));
  const address = url ?? `http://127.0.0.1:${await freePort()}`;
  const generic = await GenericAuthority.open({ directory: dir, url: address });
  const server = await listen(generic.authority, { sweepEvery: 0, fallback: ownerConsole(generic) });
  t.after(async () => {
    await server.close();
    if (!directory) await rm(dir, { recursive: true, force: true });
  });
  return { generic, url: address, directory: dir, close: server.close };
}

test('the owner approves with a matching code, and a standing approval answers the next request', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const { generic, url } = await start(t);
  const connected = await generic.connect(description, { origin: notes.origin, admin_token: notes.adminToken }, { test: { parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } } });
  assert.equal(connected.connected, true);
  assert.equal(connected.report.level, 'service');

  const handle = await (await Client.create({ name: 'Test host' })).authority(url);
  const ask = () => handle.request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read the operations notes', ttl: 300, subject: 'reader' });
  const first = await ask();
  assert.equal(first.status, 'pending');
  assert.equal(first.decision.approval.url, `${url}/owner#${first.id}`);
  const waiting = await until(async () => (await generic.waiting()).approvals[0]);
  assert.equal(waiting.code, await first.code());
  assert.equal(waiting.code, first.decision.approval.code);
  assert.equal(waiting.permissions[0].description, 'Read every note of one notebook.');
  assert.equal(waiting.client, 'Test host');

  await generic.approve(first.id, { always: true });
  await first.wait({ timeout: 5, interval: 0.05 });
  assert.equal(first.status, 'granted');
  const call = withCredential(await first.credential());
  assert.equal((await call(`${notes.origin}/notebooks/ops/notes`)).status, 200);

  const second = await ask();
  await second.wait({ timeout: 5, interval: 0.05 });
  assert.equal(second.status, 'granted', 'the standing approval should answer');
  assert.equal((await generic.waiting()).approvals.length, 0);

  // A wider request still waits for the owner.
  const wider = await handle.request({ service: notes.origin, permissions: [{ id: 'notes.write', parameters: { notebook: 'ops' } }], purpose: 'Write', ttl: 300, subject: 'reader' });
  await until(async () => (await generic.waiting()).approvals.length === 1);
  generic.deny(wider.id, 'not now');
  await wider.wait({ timeout: 5, interval: 0.05 });
  assert.equal(wider.status, 'denied');
  assert.equal(wider.decision.reason, 'not now');

  await generic.revoke(first.id);
  assert.equal((await first.poll()).status, 'revoked');
  assert.equal((await call(`${notes.origin}/notebooks/ops/notes`)).status, 401);
  await second.revoke();
});

test('state survives a restart: services, grants and requests that were waiting', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const directory = await mkdtemp(join(tmpdir(), 'oasi-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const first = await start(t, { directory });
  await first.generic.connect(description, { origin: notes.origin, admin_token: notes.adminToken });
  const client = await Client.create();
  const exchange = await (await client.authority(first.url)).request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read', ttl: 300, subject: 'reader' });
  await until(async () => (await first.generic.waiting()).approvals.length === 1);
  const saved = exchange.toJSON();
  await first.close();

  const second = await start(t, { directory, url: first.url });
  assert.equal(second.generic.services().length, 1);
  const waiting = await until(async () => (await second.generic.waiting()).approvals[0]);
  assert.equal(waiting.id, exchange.id);
  await second.generic.approve(exchange.id);
  const resumed = (await new Client({ key: client.key }).authority(first.url)).resume(saved);
  await resumed.wait({ timeout: 5, interval: 0.05 });
  assert.equal(resumed.status, 'granted');
  await resumed.revoke();
  assert.equal(notes.keys.size, 0);
});

test('an agent proposes a service, is told what is wrong, corrects it and the owner connects it', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const { generic, url } = await start(t);
  const handle = await (await Client.create({ name: 'Proposing agent' })).authority(url);
  assert.equal(handle.metadata.proposals, true);
  await assert.rejects(handle.request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read', ttl: 60, subject: 's' }), (error) => error.code === 'unknown_service' && /can be proposed/.test(error.message));

  // First attempt: not even well formed.
  const malformed = structuredClone(description);
  delete malformed.procedures.revoke;
  const refused = await handle.propose(malformed);
  const refusedNow = await until(async () => ((await handle.proposalStatus(refused.proposal)).status !== 'pending' ? handle.proposalStatus(refused.proposal) : undefined));
  assert.equal(refusedNow.status, 'rejected');
  assert.match(refusedNow.checks[0].detail, /procedures\.revoke must have at least one step/);

  // Second attempt: well formed, but the grant asks the service for too much.
  const wrong = structuredClone(description);
  wrong.procedures.grant[0].http.json.scopes = "=[permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook), 'notes:write:finance']";
  const test = { parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } };
  const second = await handle.propose(wrong, { test, note: 'Written from the Notes API reference.' });
  assert.equal(second.status, 'pending');
  const shown = await until(async () => (await generic.waiting()).proposals[0]);
  assert.equal(shown.requires, description.connection.requires);
  assert.deepEqual(shown.origins, ['{connection.origin}']);
  assert.deepEqual(shown.inputs.map((input) => [input.name, input.secret]), [['origin', false], ['admin_token', true]]);
  const report = await generic.tryProposal(second.proposal, { connection: { origin: notes.origin, admin_token: notes.adminToken }, retries: 3 });
  assert.equal(report.ok, false);
  const rejected = await handle.proposalStatus(second.proposal, 5);
  assert.equal(rejected.status, 'rejected');
  const failed = rejected.checks.filter((check) => !check.ok);
  assert.ok(failed.some((check) => /gave more than was asked: notes:write:finance/.test(check.detail)), JSON.stringify(failed));
  assert.doesNotMatch(JSON.stringify(rejected), new RegExp(notes.adminToken));
  assert.equal(notes.keys.size, 0);

  // Third attempt: corrected. The owner's values are reused, the test runs by itself.
  const third = await handle.propose(description, { test });
  const passed = await until(async () => (await generic.waiting()).proposals.find((proposal) => proposal.id === third.proposal && proposal.report));
  assert.equal(passed.report.ok, true);
  assert.equal((await handle.proposalStatus(third.proposal)).status, 'pending', 'only the owner connects a service');
  await generic.acceptProposal(third.proposal);
  const accepted = await until(async () => ((await handle.proposalStatus(third.proposal)).status === 'accepted' ? handle.proposalStatus(third.proposal) : undefined));
  assert.equal(accepted.service, notes.origin);
  assert.equal(accepted.observation, 'service');

  // The service can now be asked, by any client of this Authority.
  const fresh = await (await Client.create()).authority(url);
  assert.deepEqual(fresh.services.map((service) => service.service), [notes.origin]);
  const exchange = await fresh.request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read', ttl: 60, subject: 's' });
  await until(async () => (await generic.waiting()).approvals.length === 1);
  await generic.approve(exchange.id);
  await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(exchange.status, 'granted');
  await exchange.revoke();
});

test('the owner console needs the owner token and can approve', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const { generic, url } = await start(t);
  await generic.connect(description, { origin: notes.origin, admin_token: notes.adminToken });
  const page = await fetch(`${url}/owner`);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /OASI Authority/);
  assert.equal((await fetch(`${url}/owner/api/state`)).status, 401);
  assert.equal((await fetch(`${url}/owner/api/state`, { headers: { authorization: 'Bearer wrong' } })).status, 401);
  const owner = (path, body) => fetch(`${url}/owner/api/${path}`, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${generic.ownerToken}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((response) => response.json());

  const exchange = await (await (await Client.create()).authority(url)).request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read', ttl: 60, subject: 's' });
  const state = await until(async () => { const current = await owner('state'); return current.waiting.approvals.length ? current : undefined; });
  assert.equal(state.waiting.approvals[0].code, await exchange.code());
  assert.doesNotMatch(JSON.stringify(state), new RegExp(notes.adminToken));
  await owner('approve', { id: exchange.id });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(exchange.status, 'granted');
  const after = await owner('state');
  assert.equal(after.grants[0].status, 'granted');
  assert.equal(JSON.stringify(after).includes('credential'), false);
  await owner('revoke', { id: exchange.id });
  assert.equal((await exchange.poll()).status, 'revoked');
});
