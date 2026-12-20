// One way to write each thing: what a careful second implementation found that the first let pass.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Client, OasiError, generateKey, sign, thumbprint, verify } from '../src/index.js';
import { httpTransport } from '../src/client.js';
import { checkRequest } from '../src/messages.js';
import { unb64u } from '../src/jose.js';

const vectors = JSON.parse(await readFile(new URL('../spec/vectors/0.0.1-draft.json', import.meta.url), 'utf8'));

test('base64url has one form: spare bits that are not zero are refused, also under a valid signature', async () => {
  assert.throws(() => unb64u('QUJDRB'), /one form/);
  assert.deepEqual([...unb64u('QUJDRA')], [65, 66, 67, 68]);
  const keys = [{ ...vectors.keys.authority.public, kid: vectors.thumbprints.authority }];
  const cases = vectors.refuse.filter((entry) => entry.reason === 'encoding');
  assert.equal(cases.length, 2);
  for (const entry of cases) await assert.rejects(verify(entry.compact, { keys }), /one form/, entry.name);
});

test('white space is what Unicode says it is, and only four characters may surround a compact text', async () => {
  const request = (change) => ({ ...vectors.request.payload, ...change });
  const named = (name) => request({ subject: { ...vectors.request.payload.subject, name } });
  assert.throws(() => checkRequest(named('\u0085')), /subject.name/);
  assert.throws(() => checkRequest(named(' \u2029\u3000')), /subject.name/);
  checkRequest(named('\uFEFF'));
  assert.throws(() => checkRequest(request({ purpose: '\u0085\u2029' })), /purpose/);
  await verify(`\r\n ${vectors.request.compact}\t\n`);
  await assert.rejects(verify(`\u00a0${vectors.request.compact}`));
});

const answering = (routes) => async (url, init = {}) => {
  const { status = 200, type = 'application/json', body } = routes[`${init.method ?? 'GET'} ${url}`] ?? { status: 404, body: '{}' };
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: { 'content-type': type } });
};

test('a signed answer is a 200 with application/jose, and a document with a member written twice is not read', async () => {
  const transport = httpTransport(answering({
    'POST https://a.example': { type: 'text/plain', body: vectors.pending.compact },
    'POST https://b.example': { status: 202, type: 'application/jose', body: vectors.pending.compact },
    'POST https://c.example': { type: 'Application/JOSE; charset=utf-8', body: vectors.pending.compact },
    'GET https://a.example': { body: '{"oasi":"0.0.1-draft","type":"authority","type":"service"}' },
  }));
  await assert.rejects(transport.post('https://a.example', 'x'), (error) => error instanceof OasiError && error.code === 'invalid_message');
  await assert.rejects(transport.post('https://b.example', 'x'), (error) => error.code === 'invalid_message');
  assert.equal(await transport.post('https://c.example', 'x'), vectors.pending.compact);
  await assert.rejects(transport.get('https://a.example'), /appears twice/);
});

test('a well-known document is used only for the service that was asked about', async () => {
  const document = (service, extra = {}) => ({ body: { oasi: '0.0.1-draft', type: 'service', service, name: 'Svc', permissions: [], ...extra } });
  const client = (routes) => new Client({ key: vectors.keys.client, transport: httpTransport(answering(routes)) });
  const own = client({ 'GET https://svc.example/.well-known/oasi': document('https://svc.example', { authority: 'https://authority.example' }) });
  assert.equal((await own.discover('https://svc.example/')).authority, 'https://authority.example');
  const other = client({ 'GET https://svc.example/.well-known/oasi': document('https://elsewhere.example', { authority: 'https://authority.example' }) });
  await assert.rejects(other.discover('https://svc.example'), /describes another service/);
  // A product each owner runs at their own address names its service by a template over the connection.
  const product = client({ 'GET https://svc.example/.well-known/oasi': document('{connection.origin}', { connection: {}, procedures: {} }) });
  assert.equal((await product.discover('https://svc.example')).service, '{connection.origin}');
  const claimed = client({ 'GET https://svc.example/.well-known/oasi': document('{connection.origin}', { authority: 'https://authority.example' }) });
  await assert.rejects(claimed.discover('https://svc.example'), /describes another service/);
  // The document is read at the origin, whatever path the service URI has.
  const hosted = client({ 'GET https://api.example/.well-known/oasi': document('https://api.example/accounts/7', { authority: 'https://authority.example' }) });
  assert.equal((await hosted.discover('https://api.example/accounts/7')).service, 'https://api.example/accounts/7');
});

test('a listing is checked entry by entry', async () => {
  const authority = await generateKey('sig');
  const url = 'https://authority.example';
  const metadata = { oasi: '0.0.1-draft', type: 'authority', authority: url, name: 'A', keys: [{ ...authority.public, kid: await thumbprint(authority.public) }], services: [] };
  const listing = (requests) => ({
    get: async () => metadata,
    post: async (_url, compact) => {
      const { payload } = await verify(compact);
      return sign({ oasi: '0.0.1-draft', type: 'listing', id: 'Lq3xT0b8vJ4nR7yLk2sWeA', time: payload.time, authority: url, reply_to: payload.id, requests }, authority, { kid: true });
    },
  });
  const entry = { request: 'pZ0s1mE8rT7uQx3vB4nKdw', request_hash: vectors.request.hash, service: 'https://notes.example', status: 'granted', subject: 'ops-digest', expires: 1797771642 };
  const list = async (requests) => (await new Client({ key: vectors.keys.client, transport: listing(requests) }).authority(url)).list();
  assert.deepEqual(await list([entry]), [entry]);
  const { expires: _dropped, ...endless } = entry;
  await assert.rejects(list([endless]), /says when it expires/);
  await assert.rejects(list([{ ...entry, status: 'revoked' }]), /pending or granted/);
  assert.deepEqual(await list([{ ...endless, status: 'pending' }]), [{ ...endless, status: 'pending' }]);
});

test('a set of credentials that is not well formed is refused whole', async () => {
  const { checkCredential, withCredential } = await import('../src/index.js');
  const http = (origin) => ({ type: 'http', origins: [origin], headers: { authorization: 'Bearer x' } });
  const set = (...credentials) => ({ type: 'set', credentials });
  assert.throws(() => checkCredential(set(http('https://a.example'))), /two to eight/);
  assert.throws(() => checkCredential(set(http('https://a.example'), 'text')), /is a credential/);
  assert.throws(() => checkCredential(set(http('https://a.example'), http('https://A.example:443'))), /appears in two members/);
  assert.throws(() => withCredential(set(http('https://a.example'), http('https://a.example'))), /appears in two members/);
  // A set inside a set and an end date on a member are ignored. A type nobody knows stays, for the application.
  const checked = checkCredential(set({ ...http('https://a.example'), expires: 5 }, set(http('https://b.example'), http('https://c.example')), { type: 'later', anything: 1 }));
  assert.deepEqual(checked.credentials, [http('https://a.example'), { type: 'later', anything: 1 }]);
});
