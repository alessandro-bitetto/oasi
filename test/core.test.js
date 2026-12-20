import test from 'node:test';
import assert from 'node:assert/strict';
import { Authority, Client, generateKey, open, seal, sign, verify, withCredential } from '../src/index.js';
import { freePort, listen } from '../src/node/index.js';

const description = {
  oasi: '0.0.1-draft',
  type: 'service',
  service: 'https://notes.example',
  name: 'Notes',
  permissions: [
    { id: 'notes.read', description: 'Read the notes of one notebook', parameters: { notebook: { description: 'Notebook id', pattern: '[a-z0-9-]{1,40}' } } },
    { id: 'notes.write', description: 'Add notes to one notebook', parameters: { notebook: { description: 'Notebook id', pattern: '[a-z0-9-]{1,40}' } } },
  ],
  limits: { max_ttl: 3600 },
};

function nativeService(log = []) {
  return {
    description,
    async grant({ id, request, expires }) {
      log.push(['grant', id]);
      return {
        credential: { type: 'http', origins: ['https://notes.example'], headers: { authorization: `Bearer key-${id}` } },
        expires,
        evidence: { observation: 'service', expiry: 'service' },
        state: { key: `key-${id}` },
      };
    },
    async revoke({ id }) {
      log.push(['revoke', id]);
    },
  };
}

async function setup({ approve = async () => ({ approve: true }), now } = {}) {
  const port = await freePort();
  const log = [];
  const authority = new Authority({ url: `http://127.0.0.1:${port}`, key: await generateKey('sig'), approve, now });
  authority.addService(nativeService(log));
  const { close } = await listen(authority, { sweepEvery: 0 });
  const client = await Client.create({ name: 'test host' });
  return { authority, client, log, close, url: authority.url };
}

test('signatures and seals round trip, and tampering is caught', async () => {
  const key = await generateKey('sig');
  const signed = await sign({ hello: 'world' }, key);
  const { payload, thumbprint } = await verify(signed);
  assert.deepEqual(payload, { hello: 'world' });
  assert.match(thumbprint, /^[A-Za-z0-9_-]{43}$/);
  const [head, , sig] = signed.split('.');
  const forged = `${head}.${Buffer.from('{"hello":"mallory"}').toString('base64url')}.${sig}`;
  await assert.rejects(verify(forged), /does not verify/);

  const box = await generateKey('enc');
  const sealed = await seal({ secret: 's3' }, box.public);
  assert.deepEqual(await open(sealed, box), { secret: 's3' });
  await assert.rejects(open(sealed, await generateKey('enc')), /does not open/);
});

test('a request is granted and only the subject can open the credential', async (t) => {
  const { client, close, url, log } = await setup();
  t.after(close);
  const authority = await client.authority(url);
  assert.equal(authority.services[0].service, 'https://notes.example');
  assert.equal((await authority.describe('https://notes.example')).permissions.length, 2);

  const exchange = await authority.request({
    service: 'https://notes.example',
    permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }],
    purpose: 'Count failed imports every hour',
    ttl: 600,
    subject: 'failed-imports-report',
  });
  const decision = await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(decision.status, 'granted');
  assert.deepEqual(decision.grant.permissions, [{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  assert.equal(decision.grant.evidence.observation, 'service');
  const credential = await exchange.credential();
  assert.equal(credential.headers.authorization, `Bearer key-${exchange.id}`);
  assert.throws(() => withCredential(credential)('https://evil.example/x'), /this credential is for/);

  const revoked = await exchange.revoke();
  assert.equal(revoked.status, 'revoked');
  assert.equal(revoked.grant.credential, undefined);
  assert.deepEqual(log.map(([kind]) => kind), ['grant', 'revoke']);
});

test('the owner can refuse, and nothing is installed', async (t) => {
  const { client, close, url, log } = await setup({ approve: async () => ({ approve: false, reason: 'not this week' }) });
  t.after(close);
  const authority = await client.authority(url);
  const exchange = await authority.request({ service: 'https://notes.example', permissions: [{ id: 'notes.write', parameters: { notebook: 'ops' } }], purpose: 'Import notes', ttl: 60, subject: 'importer' });
  const decision = await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(decision.status, 'denied');
  assert.equal(decision.reason, 'not this week');
  assert.equal(log.length, 0);
});

test('requests outside the description are refused before the owner is asked', async (t) => {
  let asked = 0;
  const { client, close, url } = await setup({ approve: async () => (asked++, { approve: true }) });
  t.after(close);
  const authority = await client.authority(url);
  const base = { service: 'https://notes.example', purpose: 'x', ttl: 60, subject: 's' };
  await assert.rejects(authority.request({ ...base, permissions: [{ id: 'notes.admin' }] }), /no permission "notes.admin"/);
  await assert.rejects(authority.request({ ...base, permissions: [{ id: 'notes.read' }] }), /needs parameter "notebook"/);
  await assert.rejects(authority.request({ ...base, permissions: [{ id: 'notes.read', parameters: { notebook: '../etc' } }] }), /must match/);
  await assert.rejects(authority.request({ ...base, ttl: 7200, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }] }), /at most 3600/);
  await assert.rejects(authority.request({ ...base, service: 'https://other.example', permissions: [{ id: 'x' }] }), /no service/);
  assert.equal(asked, 0);
});

test('a grant ends at its deadline and the service is told to remove it', async (t) => {
  let clock = Math.floor(Date.now() / 1000);
  const { client, close, url, log, authority: server } = await setup({ now: () => clock });
  t.after(close);
  const authority = await client.authority(url);
  const exchange = await authority.request({ service: 'https://notes.example', permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'p', ttl: 60, subject: 's' });
  assert.equal((await exchange.wait({ timeout: 5, interval: 0.05 })).status, 'granted');
  clock += 61;
  await server.sweep();
  const after = await exchange.poll();
  assert.equal(after.status, 'expired');
  assert.equal(after.grant.credential, undefined);
  assert.deepEqual(log.map(([kind]) => kind), ['grant', 'revoke']);
});

test('one requester cannot read or revoke the request of another', async (t) => {
  const { client, close, url } = await setup();
  t.after(close);
  const authority = await client.authority(url);
  const exchange = await authority.request({ service: 'https://notes.example', permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'p', ttl: 60, subject: 's' });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  const stranger = await (await Client.create()).authority(url);
  await assert.rejects(stranger.send('status', { request: exchange.id }), /no such request/);
  await assert.rejects(stranger.send('revoke', { request: exchange.id }), /no such request/);
  assert.equal((await exchange.poll()).status, 'granted');
});

test('a repeated request returns the same decision and a changed one is a conflict', async (t) => {
  const { client, close, url, log } = await setup();
  t.after(close);
  const authority = await client.authority(url);
  const exchange = await authority.request({ service: 'https://notes.example', permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'p', ttl: 60, subject: 's' });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  const again = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/jose' }, body: exchange.request });
  assert.equal(again.status, 200);
  assert.equal((await exchange.accept(await again.text())).status, 'granted');
  assert.equal(log.filter(([kind]) => kind === 'grant').length, 1);
});

// ---- what holds the exchange together ------------------------------------------------------------

const ops = { service: 'https://notes.example', permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read the notes', ttl: 600, subject: 'ops-digest' };
const post = (url, compact) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/jose' }, body: compact }).then(async (response) => ({ status: response.status, text: await response.text() }));
const bare = ({ kty, crv, x, y }) => ({ kty, crv, x, y });

test('the verification code is the Authority\'s choice and reaches the owner and the client alike', async (t) => {
  const seen = [];
  let release;
  const held = new Promise((resolve) => (release = resolve));
  const { client, close, url } = await setup({ approve: async ({ code }) => (seen.push(code), await held, { approve: true }) });
  t.after(close);
  const authority = await client.authority(url);
  const first = await authority.request(ops);
  const second = await authority.request(ops);
  assert.match(first.code(), /^[0-9]{6}$/);
  assert.deepEqual(seen, [first.code(), second.code()]);
  await first.poll();
  assert.equal(first.code(), seen[0], 'the code of a request does not change while it waits');
  release();
  await first.wait({ timeout: 5, interval: 0.05 });
  assert.equal(first.code(), undefined, 'a decided request has no code');
});

test('an answer is tied to the message it answers: an older one is refused', async (t) => {
  let release;
  const held = new Promise((resolve) => (release = resolve));
  const { client, close, url } = await setup({ approve: async () => (await held, { approve: true }) });
  t.after(close);
  const authority = await client.authority(url);
  const exchange = await authority.request(ops);
  const { id: sent, answer: pending } = await authority.send('status', { request: exchange.id });
  assert.equal((await exchange.accept(pending, sent)).status, 'pending');
  release();
  await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(exchange.status, 'granted');
  // Somebody plays the earlier pending answer back as if it answered a new question.
  const { id: later } = await authority.send('status', { request: exchange.id });
  await assert.rejects(exchange.accept(pending, later), /not the answer to the message that was sent/);
  assert.equal(exchange.status, 'granted');
});

test('an answer must name a listed key: one that carries its own key, or names an unknown one, is refused', async (t) => {
  const { authority, client, close, url } = await setup();
  t.after(close);
  const handle = await client.authority(url);
  const exchange = await handle.request(ops);
  await exchange.wait({ timeout: 5, interval: 0.05 });
  const forger = await generateKey('sig');
  const copy = { ...exchange.decision, status: 'denied' };
  await assert.rejects(exchange.accept(await sign(copy, forger)), /must name its key with kid/);
  await assert.rejects(exchange.accept(await sign(copy, forger, { kid: true })), /does not list/);
  assert.equal(exchange.status, 'granted');
  assert.match((await authority.metadata()).keys[0].kid, /^[A-Za-z0-9_-]{43}$/);
});

test('when the Authority changes its key, the client learns the new one from the Authority\'s own URL', async () => {
  const { MemoryStore } = await import('../src/index.js');
  const store = new MemoryStore();
  const url = 'https://authority.example';
  const make = async () => new Authority({ url, key: await generateKey('sig'), approve: async () => ({ approve: true }), store }).addService(nativeService());
  let current = await make();
  let reads = 0;
  const transport = { get: async () => (reads++, current.metadata()), post: async (_, compact) => current.receive(compact) };
  const handle = await (await Client.create({ transport })).authority(url);
  const exchange = await handle.request(ops);
  await exchange.wait({ timeout: 5, interval: 0.05 });
  current = await make(); // same records, new signing key
  assert.equal(reads, 1);
  assert.equal((await exchange.poll()).status, 'granted');
  assert.equal(reads, 2, 'the metadata was read again, once');
});

test('a subject key that is not on the curve, or carries a private part, is refused at once', async (t) => {
  const { client, close, url, log } = await setup();
  t.after(close);
  const key = client.key;
  const good = bare((await generateKey('enc')).public);
  const message = (subjectKey) => ({ oasi: '0.0.1-draft', type: 'request', id: `subject-key-test-${Math.random().toString(36).slice(2, 10)}`, time: Math.floor(Date.now() / 1000), authority: url, service: ops.service, subject: { name: 'x', key: subjectKey }, permissions: ops.permissions, purpose: 'x', ttl: 60 });
  for (const wrong of [{ ...good, y: good.x }, { ...good, d: good.x }]) {
    const answer = await post(url, await sign(message(wrong), key));
    assert.equal(answer.status, 400);
    assert.equal(JSON.parse(answer.text).error, 'invalid_message');
  }
  assert.deepEqual(log, [], 'nothing was created at the service');
});

test('a message is taken within five minutes of its time, but a retry is recognised however old', async (t) => {
  let clock = Math.floor(Date.now() / 1000);
  const { client, close, url } = await setup({ now: () => clock });
  t.after(close);
  const envelope = (type, extra) => ({ oasi: '0.0.1-draft', type, id: `time-test-${Math.random().toString(36).slice(2, 14)}`, time: clock, authority: url, ...extra });
  const request = envelope('request', { service: ops.service, subject: { name: 'x', key: bare((await generateKey('enc')).public) }, permissions: ops.permissions, purpose: 'x', ttl: 3600 });
  const compact = await sign(request, client.key);
  assert.equal((await post(url, compact)).status, 200);
  const status = await sign(envelope('status', { request: request.id }), client.key);
  assert.equal((await post(url, status)).status, 200);
  clock += 900;
  const late = await post(url, status);
  assert.equal(JSON.parse(late.text).error, 'invalid_message', 'a captured status message stops working');
  assert.equal((await post(url, compact)).status, 200, 'the request itself can be retried');
  assert.equal((await post(url, await sign(request, client.key))).status, 200, 'and signing it again makes the same message');
  const old = await post(url, await sign(envelope('request', { ...request, id: 'another-request-id-0001', time: clock - 900 }), client.key));
  assert.equal(JSON.parse(old.text).error, 'invalid_message');
  const slash = await post(url, await sign(envelope('status', { request: request.id, authority: `${url}/` }), client.key));
  assert.equal(JSON.parse(slash.text).error, 'wrong_authority');
});

test('a client can list what it has open, and only that', async (t) => {
  const { client, close, url } = await setup();
  t.after(close);
  const mine = await client.authority(url);
  const other = await (await Client.create()).authority(url);
  const first = await mine.request(ops);
  const second = await mine.request({ ...ops, subject: 'second' });
  await other.request(ops);
  await first.wait({ timeout: 5, interval: 0.05 });
  await second.wait({ timeout: 5, interval: 0.05 });
  await second.revoke();
  const listed = await mine.list();
  assert.deepEqual(listed.map((entry) => entry.request), [first.id]);
  assert.deepEqual({ ...listed[0], expires: 0 }, { request: first.id, request_hash: first.hash, service: ops.service, status: 'granted', subject: 'ops-digest', expires: 0 });
  // The id is enough to pick the request up again with the same client key.
  const found = mine.resume({ id: listed[0].request, hash: listed[0].request_hash, request: first.request });
  assert.equal((await found.revoke()).status, 'revoked');
  assert.deepEqual(await mine.list(), []);
});
