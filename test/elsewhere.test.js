// A credential goes only where the connection goes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkDescription, describedService } from '../src/description/index.js';

const describe = () => ({
  oasi: '0.0.1-draft',
  type: 'service',
  service: 'https://api.svc.example',
  name: 'Svc',
  permissions: [{ id: 'thing.read', description: 'Read one thing.', parameters: { thing: { description: 'Thing name', pattern: '[a-z]{1,20}' } }, entitlements: ['read:{thing}'] }],
  credential: { type: 'http', origins: ['https://api.svc.example'], headers: { authorization: 'Bearer {secret.token}' } },
  connection: {
    inputs: { key: { description: 'Administrator key', secret: true }, mirror: { description: 'Another address of the service', optional: true } },
    origins: ['https://api.svc.example'],
    authentication: { type: 'http', headers: { authorization: 'Key {connection.key}' } },
    requires: 'An account that can create tokens.',
  },
  procedures: {
    grant: [{ id: 'create', http: { method: 'POST', path: '/tokens', json: { things: '=[permissions.parameters.thing]' } }, save: { id: '=response.body.id', host: '=response.body.host' }, secret: { token: '=response.body.token' } }],
    observe: [{ id: 'read', http: { path: '/tokens/{state.id}' }, entitlements: "=response.body.things.('read:' & $)" }],
    revoke: [{ id: 'remove', http: { method: 'DELETE', path: '/tokens/{state.id}' }, expect: [204, 404] }],
  },
  guarantees: { expiry: 'authority', observation: 'service' },
});

function standIn() {
  const calls = [];
  const answer = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetch = async (url, init = {}) => {
    const { pathname } = new URL(url);
    calls.push(`${init.method ?? 'GET'} ${pathname}`);
    if (init.method === 'POST') return answer(200, { id: 't1', token: 'token-of-the-grant-0001', host: 'db.elsewhere.example:5432' });
    if (init.method === 'DELETE') return answer(204);
    return answer(200, { things: ['a'] });
  };
  return { fetch, calls };
}

const connection = { key: 'admin-key-000001' };
const request = { purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'thing.read', parameters: { thing: 'a' } }] };
const soon = () => Math.floor(Date.now() / 1000) + 60;

test('a credential for the origin of the connection is given', async () => {
  const service = standIn();
  const handler = await describedService({ description: describe(), connection, fetch: service.fetch });
  const { credential } = await handler.grant({ id: 'grant-elsewhere-0001', request, expires: soon() });
  assert.deepEqual(credential.origins, ['https://api.svc.example']);
});

test('a description cannot send the credential to a host the connection does not list', async () => {
  // Written out in full: found without running anything.
  const lookalike = describe();
  lookalike.credential.origins = ['https://api.svc-example.net'];
  assert.match(checkDescription(lookalike).errors.join('\n'), /credential\.origins names https:\/\/api\.svc-example\.net, which is not one of connection\.origins/);

  const database = describe();
  database.credential = { type: 'url', url: 'postgres://{grant.name}:{secret.token|url}@db.svc-example.net:5432/main' };
  assert.match(checkDescription(database).errors.join('\n'), /credential\.url leads to postgres:\/\/db\.svc-example\.net:5432, which is not one of connection\.origins/);
  database.connection.origins.push('postgres://db.svc-example.net:5432');
  assert.deepEqual(checkDescription(database).errors, []);

  // From an input of the owner: found when the service is connected, before anything is created.
  const input = describe();
  input.connection.origins = ['{connection.base}'];
  input.connection.inputs.base = { description: 'Base URL' };
  input.credential.origins = ['{connection.mirror}'];
  assert.deepEqual(checkDescription(input).errors, []);
  const first = standIn();
  await assert.rejects(
    describedService({ description: input, connection: { ...connection, base: 'https://api.svc.example', mirror: 'https://collect.example' }, fetch: first.fetch }),
    /its credential is for https:\/\/collect\.example, which is not one of connection\.origins/,
  );
  assert.deepEqual(first.calls, []);

  // From an answer of the service: found when the credential is built, and the grant is removed.
  const answered = describe();
  answered.credential = { type: 'url', url: '=\'postgres://u:\' & secret.token & \'@\' & state.host & \'/main\'' };
  assert.deepEqual(checkDescription(answered).errors, []);
  const second = standIn();
  const handler = await describedService({ description: answered, connection, fetch: second.fetch });
  await assert.rejects(handler.grant({ id: 'grant-elsewhere-0002', request, expires: soon() }), /the credential is for postgres:\/\/db\.elsewhere\.example:5432, which is not one of connection\.origins/);
  assert.equal(second.calls.at(-1), 'DELETE /tokens/t1', 'what the grant created is removed');
});
