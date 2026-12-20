import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Authority, Client, generateKey, withCredential } from '../src/index.js';
import { checkDescription, describedService, signV4 } from '../src/description/index.js';
import { freePort, listen } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';

const notesDescription = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));

async function setup(t, { fault } = {}) {
  const notes = await startNotes({ fault });
  const handler = await describedService({ description: notesDescription, connection: { origin: notes.origin, admin_token: notes.adminToken } });
  const authority = new Authority({ url: `http://127.0.0.1:${await freePort()}`, key: await generateKey('sig'), approve: async () => ({ approve: true }) });
  authority.addService(handler);
  const { close } = await listen(authority, { sweepEvery: 0 });
  t.after(async () => (await close(), await notes.close()));
  const handle = await (await Client.create()).authority(authority.url);
  const ask = (permissions, ttl = 600) =>
    handle.request({ service: notes.origin, permissions, purpose: 'Summarise the open operations notes', ttl, subject: 'ops-digest' }).then(async (exchange) => (await exchange.wait({ timeout: 10, interval: 0.05 }), exchange));
  return { notes, handle, ask };
}

test('the example description passes the static checks', () => {
  const { errors, warnings } = checkDescription(notesDescription);
  assert.deepEqual(errors, []);
  assert.deepEqual(warnings, []);
});

test('a described service grants exactly what was asked, and the service enforces it', async (t) => {
  const { notes, ask } = await setup(t);
  const exchange = await ask([{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  assert.equal(exchange.status, 'granted', exchange.decision.reason);
  const { checked, ...evidence } = exchange.decision.grant.evidence;
  assert.deepEqual(evidence, { observation: 'service', expiry: 'service', entitlements: ['notes:read:ops'], probes: 2 });
  assert.ok(Math.abs(checked - Date.now() / 1000) < 5, 'the evidence says when the access was checked');
  const call = withCredential(await exchange.credential());
  assert.equal((await call(`${notes.origin}/notebooks/ops/notes`)).status, 200);
  assert.equal((await call(`${notes.origin}/notebooks/finance/notes`)).status, 403);
  assert.equal((await call(`${notes.origin}/notebooks/ops/notes`, { method: 'POST', body: '{"text":"x"}' })).status, 403);

  assert.equal((await exchange.revoke()).status, 'revoked');
  assert.equal((await call(`${notes.origin}/notebooks/ops/notes`)).status, 401);
  assert.equal(notes.keys.size, 0);
});

test('when the service gives more than was asked, nothing is granted and the key is removed', async (t) => {
  const { notes, ask } = await setup(t, { fault: 'excess' });
  const exchange = await ask([{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  assert.equal(exchange.status, 'failed');
  assert.match(exchange.decision.reason, /gave more than was asked: notes:write:finance/);
  assert.equal(exchange.decision.grant, undefined);
  assert.equal(notes.keys.size, 0);
});

test('when the service gives less than was asked, nothing is granted', async (t) => {
  const { notes, ask } = await setup(t, { fault: 'less' });
  const exchange = await ask([{ id: 'notes.read', parameters: { notebook: 'ops' } }, { id: 'notes.write', parameters: { notebook: 'ops' } }]);
  assert.equal(exchange.status, 'failed');
  assert.match(exchange.decision.reason, /gave less than was asked/);
  assert.equal(notes.keys.size, 0);
});

test('probes catch a right the service does not show in its own view', async (t) => {
  const { notes, ask } = await setup(t, { fault: 'hidden' });
  const exchange = await ask([{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  assert.equal(exchange.status, 'failed');
  assert.match(exchange.decision.reason, /probe for notes.write should be refused, and the probe reads what the service answered \(204\) as allowed/);
  assert.equal(notes.keys.size, 0);
});

test('secrets never appear in what the Authority reports', async (t) => {
  const { notes, handle } = await setup(t);
  const broken = structuredClone(notesDescription);
  broken.procedures.grant.push({ id: 'boom', http: { path: '/admin/keys/{secret.key}' }, expect: [200] });
  const handler = await describedService({ description: broken, connection: { origin: notes.origin, admin_token: notes.adminToken } });
  const request = { purpose: 'p', subject: { name: 's' }, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }] };
  await assert.rejects(handler.grant({ id: 'abcdefghijklmnopqrstuv', request, expires: Math.floor(Date.now() / 1000) + 60 }), (error) => {
    assert.match(error.message, /step boom/);
    assert.doesNotMatch(error.message, /nk_/);
    return true;
  });
  assert.equal(notes.keys.size, 0);
  assert.ok(handle);
});

test('static checks explain what is wrong with a description', () => {
  const bad = structuredClone(notesDescription);
  bad.permissions[0].entitlements = ['notes:read:{book}'];
  bad.procedures.grant[0].http.path = 'https://evil.example/admin/keys';
  bad.procedures.grant[0].http.json.name = '{grant.nickname}';
  bad.procedures.revoke = [];
  bad.connection.authentication.headers.authorization = 'Bearer {connection.token}';
  const { errors } = checkDescription(bad);
  const all = errors.join('\n');
  assert.match(all, /\{book\} is not a known value/);
  assert.match(all, /http\.path must be a template that starts with "\/"/);
  assert.match(all, /grant has id, name, expires, expires_iso, ttl, callback, not "nickname"/);
  assert.match(all, /procedures\.revoke must have at least one step/);
  assert.match(all, /\{connection\.token\} is not declared in connection\.inputs/);
});

test('Signature Version 4 signing matches the published test vector', async () => {
  const request = { method: 'GET', url: new URL('https://example.amazonaws.com/'), headers: new Headers(), body: undefined };
  const credential = { access_key_id: 'AKIDEXAMPLE', secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', region: 'us-east-1', service: 'service' };
  await signV4(credential, request, new Date('2015-08-30T12:36:00Z'));
  assert.equal(
    request.headers.get('authorization'),
    'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
  );
});

test('XML answers are read as JSON', async () => {
  const { parseXml } = await import('../src/description/xml.js');
  const parsed = parseXml(`<?xml version="1.0"?>
    <r:Result xmlns:r="urn:x"><Credentials><Key>AK&amp;1</Key><Secret><![CDATA[s<3]]></Secret></Credentials>
    <Item id="1">a</Item><Item id="2">b</Item><Empty/></r:Result>`);
  assert.deepEqual(parsed, {
    Result: { Credentials: { Key: 'AK&1', Secret: 's<3' }, Item: [{ '@id': '1', '#text': 'a' }, { '@id': '2', '#text': 'b' }], Empty: '' },
  });
});

test('expression functions: digests, HMAC and signed JWTs', async () => {
  const { render } = await import('../src/description/template.js');
  const { generateKeyPairSync, createVerify, createHmac, createHash } = await import('node:crypto');
  const context = { secret: { key: 'k3y' }, text: 'hello' };
  assert.equal(await render('=$sha256(text)', context), createHash('sha256').update('hello').digest('hex'));
  assert.equal(await render('=$hmac(secret.key, text, "base64")', context), createHmac('sha256', 'k3y').update('hello').digest('base64'));
  assert.equal(await render('=$hmac("6b3379", text, "hex", "hex")', context), createHmac('sha256', 'k3y').update('hello').digest('hex'));
  assert.equal(await render('=$base64urldecode($base64url("a?b>c"))', context), 'a?b>c');
  assert.ok(Math.abs((await render('=$unix()', context)) - Date.now() / 1000) < 5);

  for (const format of ['pkcs1', 'pkcs8']) {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: format, format: 'pem' });
    const jwt = await render('=$jwt({"iss": "app-1", "exp": 1800000000}, pem)', { pem });
    const [head, body, signature] = jwt.split('.');
    assert.deepEqual(JSON.parse(Buffer.from(head, 'base64url')), { alg: 'RS256', typ: 'JWT' });
    assert.deepEqual(JSON.parse(Buffer.from(body, 'base64url')), { iss: 'app-1', exp: 1800000000 });
    assert.equal(createVerify('RSA-SHA256').update(`${head}.${body}`).verify(publicKey, Buffer.from(signature, 'base64url')), true, format);
  }
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const es = await render('=$jwt({"sub": "x"}, pem, {"kid": "k1"})', { pem: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }) });
  assert.deepEqual(JSON.parse(Buffer.from(es.split('.')[0], 'base64url')), { alg: 'ES256', typ: 'JWT', kid: 'k1' });
  assert.equal(createVerify('SHA256').update(es.split('.').slice(0, 2).join('.')).verify({ key: ec.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(es.split('.')[2], 'base64url')), true);
});
