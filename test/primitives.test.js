// Parts of the format that trials on real services asked for: several credentials in one grant, a
// certificate authority of the service's own, changes that take a while, going back to an earlier
// step, and what the static check refuses before anything is sent.

import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { Authority, OasiError, checkPublicKey, generateKey, sign, verify, withCredential } from '../src/index.js';
import { checkDescription, describedService, testDescription } from '../src/description/index.js';
import { evaluate, render } from '../src/description/template.js';
import { trusting } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';

const asked = (permissions) => ({ purpose: 'test', subject: { name: 'test' }, ttl: 600, permissions });
const soon = () => Math.floor(Date.now() / 1000) + 600;
const thing = [{ id: 'thing.read', parameters: { thing: 'a' } }];
const connection = { origin: 'https://svc.example', user: 'u', password: 'a-password-of-the-owner' };

const minimal = (extra = {}) => ({
  oasi: '0.0.1-draft',
  type: 'service',
  service: 'https://svc.example',
  name: 'Svc',
  permissions: [{ id: 'thing.read', description: 'Read one thing by its name.', parameters: { thing: { description: 'Name of the thing', pattern: '[a-z.]{1,20}' } } }],
  credential: { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
  connection: {
    inputs: { origin: { description: 'Base URL' }, user: { description: 'User' }, password: { description: 'Password', secret: true } },
    origins: ['{connection.origin}'],
    authentication: { type: 'basic', username: '{connection.user}', password: '{connection.password}' },
    requires: 'An account that can create tokens.',
  },
  procedures: {
    grant: [{ id: 'create', http: { method: 'POST', path: '/tokens/{permissions[0].parameters.thing}' }, secret: { token: '=response.body.token' } }],
    revoke: [{ id: 'remove', http: { method: 'DELETE', path: '/tokens/{permissions[0].parameters.thing}' }, expect: [204, 404] }],
  },
  ...extra,
});

// A stand-in for a service: `answer(call, calls)` decides, every call is remembered.
function standIn(answer) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    const { pathname, origin } = new URL(url);
    const call = { method: init.method ?? 'GET', path: pathname, origin, headers: Object.fromEntries(new Headers(init.headers)), body: init.body };
    calls.push(call);
    const { status = 200, body = {} } = answer(call, calls) ?? { status: 404 };
    return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  };
  return { calls, fetch };
}
const tokens = (call) => {
  if (call.method === 'POST' && call.path === '/tokens/a') return { body: { token: 'token-of-the-grant-1' } };
  if (call.method === 'DELETE') return { status: 204 };
  return undefined;
};

test('one grant can hand out several credentials, and each call takes the one for its origin', async () => {
  const description = minimal();
  description.credential = {
    type: 'set',
    summary: 'The API of {connection.origin} and its message stream.',
    credentials: [
      { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
      { type: 'url', url: 'amqp://{grant.name}:{secret.token|url}@broker.example:5672', summary: 'The stream, for a broker client.' },
    ],
  };
  description.permissions[0].probe = { http: { path: '/things/{thing}' } };
  // The broker is a place of the connection too: a credential goes only where the connection goes.
  description.connection.origins = ['{connection.origin}', 'amqp://broker.example:5672'];
  assert.deepEqual(checkDescription(description).errors, []);
  const service = standIn((call) => (call.method === 'GET' && call.path === '/things/a' ? { status: call.headers.authorization === 'Bearer token-of-the-grant-1' ? 200 : 401 } : tokens(call)));
  const handler = await describedService({ description, connection, fetch: service.fetch });
  assert.deepEqual(handler.description.credential, {
    type: 'set',
    summary: 'The API of https://svc.example and its message stream.',
    credentials: [{ type: 'http', origins: ['https://svc.example'] }, { type: 'url', summary: 'The stream, for a broker client.' }],
  });
  const { credential, evidence } = await handler.grant({ id: 'set-1', request: asked(thing), expires: soon() });
  assert.equal(evidence.probes, 1, 'the probe ran with the member that can sign an HTTP call');
  assert.equal(credential.credentials[1].url.startsWith('amqp://oasi-'), true);

  // The holder: the HTTP member goes to its origin, and to no other.
  const seen = standIn(() => ({ body: {} }));
  const call = withCredential(credential, seen.fetch);
  await call('https://svc.example/things/a');
  assert.equal(seen.calls[0].headers.authorization, 'Bearer token-of-the-grant-1');
  assert.throws(() => call('https://elsewhere.example/'), (error) => error instanceof OasiError && error.code === 'wrong_origin');

  // A probe needs a credential that can make its call.
  const unprobed = minimal();
  unprobed.credential = { type: 'values', values: { token: '{secret.token}' } };
  unprobed.permissions[0].probe = { http: { path: '/things/{thing}' } };
  assert.match(checkDescription(unprobed).errors.join('\n'), /probe is an HTTP call, and a credential of type values cannot authenticate one/);
});

test('a service with a certificate authority of its own is reached once the owner supplies it', async (t) => {
  const [key, cert] = await Promise.all(['tls-key.pem', 'tls-cert.pem'].map((name) => readFile(new URL(`./fixtures/${name}`, import.meta.url), 'utf8')));
  const server = https.createServer({ key, cert }, (request, response) => {
    const ok = request.method === 'POST' && request.url === '/tokens/a';
    response.writeHead(ok ? 200 : request.method === 'DELETE' ? 204 : request.headers.authorization === 'Bearer token-of-the-grant-1' ? 200 : 401, { 'content-type': 'application/json' });
    response.end(ok ? JSON.stringify({ token: 'token-of-the-grant-1' }) : request.method === 'DELETE' ? undefined : '{}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const origin = `https://127.0.0.1:${server.address().port}`;

  const description = minimal();
  description.connection.inputs.ca = { description: 'Certificate authority of the service, as PEM text, when it is not a public one', optional: true };
  description.connection.ca = '=connection.ca';
  description.credential.ca = '=connection.ca';
  assert.deepEqual(checkDescription(description).errors, []);

  await assert.rejects(fetch(`${origin}/tokens/a`, { method: 'POST' }), 'the certificate is not one everybody trusts');
  await assert.rejects(describedService({ description, connection: { ...connection, origin, ca: cert } }), /cannot add one/);
  const handler = await describedService({ description, connection: { ...connection, origin, ca: cert }, trusting });
  const { credential, state } = await handler.grant({ id: 'ca-1', request: asked(thing), expires: soon() });
  assert.equal(credential.ca, cert, 'the holder is told which authority to trust for these origins');
  assert.throws(() => withCredential(credential)(`${origin}/things/a`), (error) => error.code === 'unsupported');
  assert.equal((await withCredential(credential, fetch, { trusting })(`${origin}/things/a`)).status, 200);
  await handler.revoke({ request: asked(thing), state });

  // Without the input the member is left out, and the service is one that everybody trusts already.
  const plain = await describedService({ description, connection, fetch: standIn(tokens).fetch });
  assert.equal('ca' in (await plain.grant({ id: 'ca-2', request: asked(thing), expires: soon() })).credential, false);
});

test('a change that takes a while to be in force is waited for, and too much access never is', async () => {
  const description = minimal({ limits: { settle: 5 } });
  description.permissions[0].entitlements = ['read:{thing}'];
  description.procedures.observe = [{ id: 'look', http: { path: '/tokens/{permissions[0].parameters.thing}/access' }, entitlements: '=response.body.entitlements' }];
  assert.deepEqual(checkDescription(description).errors, []);
  const late = (given) => standIn((call, calls) => {
    if (call.method !== 'GET') return tokens(call);
    return { body: { entitlements: calls.filter((entry) => entry.method === 'GET').length < 2 ? [] : given } };
  });
  const slow = late(['read:a']);
  const { evidence } = await (await describedService({ description, connection, fetch: slow.fetch })).grant({ id: 's-1', request: asked(thing), expires: soon() });
  assert.deepEqual(evidence.entitlements, ['read:a']);
  assert.equal(slow.calls.filter((call) => call.method === 'GET').length, 2, 'looked again after the first look found nothing yet');

  const hasty = clone(description);
  delete hasty.limits;
  await assert.rejects((await describedService({ description: hasty, connection, fetch: late(['read:a']).fetch })).grant({ id: 's-2', request: asked(thing), expires: soon() }), /gave less than was asked/);

  const wide = standIn((call) => (call.method === 'GET' ? { body: { entitlements: ['read:a', 'write:a'] } } : tokens(call)));
  await assert.rejects((await describedService({ description, connection, fetch: wide.fetch })).grant({ id: 's-3', request: asked(thing), expires: soon() }), /gave more than was asked: write:a/);
  assert.equal(wide.calls.filter((call) => call.method === 'GET').length, 1, 'more than was approved is refused at once');
});
const clone = (value) => structuredClone(value);

test('a step can send the procedure back to an earlier one, for a change that lost a race', async () => {
  const description = minimal();
  description.procedures.grant.push(
    { id: 'read', http: { path: '/policy' }, save: { version: '=response.body.version' } },
    { id: 'write', http: { method: 'PUT', path: '/policy', headers: { 'if-match': '{state.version}' }, json: { add: '{grant.name}' } }, retry: { attempts: 3, seconds: 0, from: 'read' } },
  );
  assert.deepEqual(checkDescription(description).errors, []);
  let version = 1;
  const service = standIn((call) => {
    if (call.path !== '/policy') return tokens(call);
    if (call.method === 'GET') return { body: { version: String(version) } };
    // Somebody else wrote between the first read and the first write.
    if (version === 1) return (version = 2), { status: 412 };
    return { status: call.headers['if-match'] === String(version) ? 200 : 412 };
  });
  await (await describedService({ description, connection, fetch: service.fetch })).grant({ id: 'r-1', request: asked(thing), expires: soon() });
  assert.deepEqual(service.calls.filter((call) => call.path === '/policy').map((call) => call.method), ['GET', 'PUT', 'GET', 'PUT']);

  const forward = clone(description);
  forward.procedures.grant[2].retry.from = 'later';
  assert.match(checkDescription(forward).errors.join('\n'), /retry\.from must name this step or an earlier step/);
});

test('inside a path a value of the place is read as a variable of its name', async () => {
  const context = { state: { wanted: 'b' }, item: 'a', response: { body: { items: [{ name: 'a', id: 1 }, { name: 'b', id: 2 }] } }, type: 'kept as a function' };
  assert.equal(await evaluate('=response.body.items[name = $item].id', context), 1);
  assert.equal(await evaluate('=response.body.items[name = $state.wanted].id', context), 2);
  assert.equal(await evaluate('=$type(response.body.items)', context), 'array', 'a function keeps its name');
  assert.deepEqual(await evaluate('=$jwtClaims("e30.eyJyb2xlcyI6WyJhIl19.c2ln").roles', context), ['a']);

  const description = minimal();
  description.procedures.grant.push({ id: 'pick', save: { id: '=steps.create.body.items[name = grant.name].id', other: '=steps.create.body.items[name = $grant.name].id' } });
  const { errors, warnings } = checkDescription(description);
  assert.deepEqual(errors, []);
  assert.equal(warnings.filter((warning) => warning.includes('Write $grant.name')).length, 1, warnings.join('\n'));
});

test('the static check refuses what would fail, leak or mean nothing once the description runs', () => {
  const cases = {
    'nothing before it saves "tokn"': (d) => { d.credential.headers.authorization = 'Bearer {secret.tokn}'; },
    'no earlier step of this procedure is called "creat"': (d) => { d.procedures.grant.push({ id: 'next', save: { id: '=steps.creat.body.id' } }); },
    'no earlier step of this procedure is called "create"': (d) => { d.procedures.revoke[0].if = '=$exists(steps.create.body.id)'; },
    'the credential needs secret.token, which no step has saved by then': (d) => { d.procedures.grant.unshift({ id: 'early', http: { path: '/me', auth: 'credential' } }); },
    'save.copy: the expression reads secret.token': (d) => { d.procedures.grant.push({ id: 'leak', save: { copy: '=secret.token' } }); },
    'entitlements[0]: {secret.token} is a secret of the grant': (d) => { d.procedures.observe = [{ id: 'look', entitlements: ['token:{secret.token}'] }]; d.permissions[0].entitlements = ['x']; },
    '$strng is not a function': (d) => { d.procedures.grant.push({ id: 'typo', save: { text: '=$strng(1)' } }); },
    '$eval is not available': (d) => { d.procedures.grant.push({ id: 'run', save: { text: '=$eval(steps.create.text)' } }); },
    'wait must be {"seconds": n}': (d) => { d.procedures.grant.push({ id: 'pause', wait: 61 }); },
    'retry must be {"attempts": 1 to 20': (d) => { d.procedures.grant[0].retry = { attempts: 500, seconds: 300 }; },
    'a step has at most one action': (d) => { d.procedures.grant[0].wait = { seconds: 1 }; },
    'probe.http.path: {grant.name} is not a known value. Known roots: thing, connection, permission': (d) => { d.permissions[0].probe = { http: { path: '/things/{grant.name}' } }; },
    'rules[0].require: "grant.name" in the expression is not a known value. Known roots: permissions, request': (d) => { d.rules = [{ require: '=grant.name != ""', message: 'Ask for something else.' }]; },
    'credential.headers.authorization: "steps.create" in the expression is not a known value': (d) => { d.credential.headers.authorization = '="Bearer " & steps.create.body.token'; },
    'has another pattern or other values than the parameter of the same name': (d) => { d.permissions.push({ id: 'thing.write', description: 'Change one thing by its name.', parameters: { thing: { description: 'Name', pattern: '[0-9]+' } } }); },
    'redirect.url must carry callback.state': (d) => { d.procedures.grant.push({ id: 'consent', redirect: { url: '={connection.origin} & "/consent"' } }); },
    'say so with guarantees.removal "owner"': (d) => { d.procedures.revoke.unshift({ id: 'by_hand', manual: { title: 'Delete the key', instructions: ['Delete the key in the dashboard.'] } }); },
    'guarantees.removal is "owner", and procedures.revoke asks the owner nothing': (d) => { d.guarantees = { removal: 'owner', expiry: 'authority' }; },
    'guarantees.backstop is for a service that ends the access late': (d) => { d.guarantees = { expiry: 'service', backstop: 3600 }; },
    'limits.settle must be 1 to 900': (d) => { d.limits = { settle: 901 }; },
    'a credential of type "set" holds 2 to 8 credentials': (d) => { d.credential = { type: 'set', credentials: [d.credential] }; },
  };
  for (const [fragment, change] of Object.entries(cases)) {
    const description = minimal();
    change(description);
    const { errors } = checkDescription(description);
    assert.ok(errors.some((error) => error.includes(fragment)), `expected "${fragment}", got:\n${errors.join('\n') || 'no error'}`);
  }

  // What is honest passes: removal by the owner said as such, a late end stated, a credential that is renewed.
  const byHand = minimal({ guarantees: { removal: 'owner', expiry: 'owner', backstop: 86400 } });
  byHand.procedures.revoke.unshift({ id: 'by_hand', manual: { title: 'Delete the key', instructions: ['Delete the key in the dashboard.'] } });
  assert.deepEqual(checkDescription(byHand).errors, []);
  const unrenewed = minimal();
  unrenewed.credential.expires = '=$unix() + 60';
  assert.match(checkDescription(unrenewed).warnings.join('\n'), /no procedures\.renew to replace it/);
  const optional = minimal();
  optional.permissions[0].parameters.prefix = { description: 'Only names that start with this', pattern: '[a-z]{1,8}', optional: true };
  optional.permissions[0].probe = { http: { path: '/things/{thing}/{prefix}' } };
  assert.match(checkDescription(optional).warnings.join('\n'), /\{prefix\} is an optional parameter/);
});

test('a removal that is slow or fails leaves the request ended, says unconfirmed, and is tried until it is done', async () => {
  let clock = Math.floor(Date.now() / 1000);
  const service = {
    description: { oasi: '0.0.1-draft', type: 'service', service: 'https://svc.example', permissions: [{ id: 'thing.read', description: 'Read one thing by its name.' }] },
    attempts: 0,
    revoke: async () => {},
    grant: async ({ expires }) => ({ credential: { type: 'values', values: { key: 'k' } }, expires, evidence: { observation: 'none', expiry: 'owner' }, state: {} }),
  };
  const authority = new Authority({ url: 'https://authority.example', key: await generateKey('sig'), approve: async () => ({ approve: true }), now: () => clock, removalWait: 0.05 });
  authority.addService(service);
  const granted = async (id) => {
    const record = (await authority.records()).find((entry) => entry.id === id);
    assert.equal(record.status, 'granted', record.reason);
    return record;
  };
  const submit = async (expected = 'granted') => {
    const client = await generateKey('sig');
    const subject = await generateKey('enc');
    const { use, ...bare } = subject.public;
    const message = { oasi: '0.0.1-draft', type: 'request', id: `request-${Math.random().toString(36).slice(2)}-0000`, time: clock, authority: authority.url, service: 'https://svc.example', subject: { name: 's', key: bare }, permissions: [{ id: 'thing.read' }], purpose: 'test', ttl: 60 };
    await authority.receive(await sign(message, client));
    for (let tries = 0; tries < 50 && (await authority.records()).find((entry) => entry.id === message.id)?.status === 'pending'; tries++) await new Promise((resolve) => setTimeout(resolve, 10));
    if (expected === 'granted') await granted(message.id);
    return message.id;
  };
  const record = async (id) => (await authority.records()).find((entry) => entry.id === id);

  // Slow: the owner removes the key by hand, some time after the request has ended.
  let done;
  service.revoke = () => new Promise((resolve) => { done = resolve; });
  const slow = await submit();
  const ended = await authority.revoke(slow);
  assert.equal(ended.status, 'revoked');
  assert.equal(ended.grant.evidence.removed, 'unconfirmed');
  assert.match(ended.reason, /not confirmed yet/);
  done({ removed: 'service' });
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal((await record(slow)).grant.evidence.removed, 'service');
  assert.doesNotMatch((await record(slow)).reason, /confirmed/);

  // Failing: the service is unreachable at the deadline, and reachable a while later.
  service.revoke = async () => {
    service.attempts += 1;
    if (service.attempts === 1) throw new Error('the service did not answer');
  };
  const failing = await submit();
  clock += 61;
  await authority.sweep();
  assert.equal((await record(failing)).status, 'expired');
  assert.equal((await record(failing)).grant.evidence.removed, 'unconfirmed');
  await authority.sweep();
  assert.equal(service.attempts, 1, 'not before its next try is due');
  clock += 61;
  await authority.sweep();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(service.attempts, 2);
  assert.equal((await record(failing)).grant.evidence.removed, 'service');

  // A grant that fails and cannot undo itself: what it left at the service is not forgotten.
  const asked = [];
  service.grant = async () => {
    throw Object.assign(new Error('the service gave more than was asked. Cleanup also failed: the service did not answer'), { leftover: { state: { key: 'k-7' } } });
  };
  service.revoke = async ({ state }) => {
    asked.push(state);
    if (asked.length === 1) throw new Error('the service did not answer');
  };
  const left = await submit('failed');
  assert.equal((await record(left)).status, 'failed');
  assert.match((await record(left)).reason, /Cleanup also failed/);
  assert.equal((await record(left)).grant, undefined, 'a failed request has no grant');
  await authority.sweep();
  assert.equal(asked.length, 0, 'not before its next try is due');
  clock += 61;
  await authority.sweep();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.deepEqual(asked, [{ state: { key: 'k-7' } }], 'the removal is tried with what the attempt had saved');
  assert.match((await record(left)).reason, /Cleanup also failed/, 'still owed');
  clock += 3601;
  await authority.sweep();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(asked.length, 2);
  assert.equal((await record(left)).status, 'failed');
  assert.doesNotMatch((await record(left)).reason, /Cleanup also failed/);
  assert.equal((await record(left)).state, undefined, 'nothing of it is kept once it is gone');
  clock += 7200;
  await authority.sweep();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(asked.length, 2, 'and it is not tried again');

  // A native handler can report an unusable result after installing the access. The Authority
  // removes that access too, and an explicit "unconfirmed" on retry is still owed.
  service.grant = async () => ({ state: { key: 'k-8' } });
  const removals = [];
  service.revoke = async ({ state }) => {
    removals.push(state);
    if (removals.length === 1) throw new Error('unreachable');
    return { removed: removals.length === 2 ? 'unconfirmed' : 'service' };
  };
  const broken = await submit('failed');
  assert.match((await record(broken)).reason, /no usable credential.*unconfirmed/);
  assert.equal((await record(broken)).grant, undefined);
  for (const attempt of [2, 3]) {
    clock += 3601;
    await authority.sweep();
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(removals.length, attempt);
    assert.deepEqual(removals.at(-1), { key: 'k-8' });
    assert.equal((await record(broken)).leftover, attempt === 2 ? true : undefined);
  }
  assert.equal((await record(broken)).state, undefined);
  assert.doesNotMatch((await record(broken)).reason, /unconfirmed/);

  // A value not representable in JSON cannot be delivered. A successful cleanup leaves no state.
  service.grant = async () => ({ credential: { type: 'values', values: { value: 1n } }, evidence: { observation: 'none', expiry: 'owner' }, state: { key: 'k-9' } });
  const unusable = await submit('failed');
  assert.match((await record(unusable)).reason, /could not be sealed/);
  assert.equal((await record(unusable)).state, undefined);
  assert.deepEqual(removals.at(-1), { key: 'k-9' });
});

test('a key has one name: coordinates of another length, and members written twice, are refused', async () => {
  const key = await generateKey('sig');
  const longer = { ...key.public, x: Buffer.concat([Buffer.alloc(1), Buffer.from(key.public.x, 'base64url')]).toString('base64url') };
  await assert.rejects(checkPublicKey(longer), /32 bytes each/);
  const compact = await sign({ oasi: '0.0.1-draft', type: 'status', id: 'a-message-id-0001', time: 1, authority: 'https://a.example', request: 'x' }, key);
  // Signed properly, so that only the repeated member is wrong with it.
  const [head] = compact.split('.');
  const twice = Buffer.from('{"oasi":"0.0.1-draft","ttl":60,"ttl":61}').toString('base64url');
  const signer = await crypto.subtle.importKey('jwk', key.private, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer, Buffer.from(`${head}.${twice}`))).toString('base64url');
  await assert.rejects(verify(`${head}.${twice}.${signature}`), /member "ttl" appears twice/);
});

test('the acceptance test tries renew when the description has one', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const description = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
  description.guarantees.expiry = 'service';
  description.procedures.grant[0].http.json.secret_ttl = 60;
  description.procedures.grant[0].save.secret_expires = '=response.body.secret_expires';
  description.credential.expires = '=state.secret_expires';
  description.procedures.renew = [{ id: 'rotate', http: { method: 'POST', path: '/admin/keys/{state.key_id}/rotate', json: { secret_ttl: 60 } }, save: { secret_expires: '=response.body.secret_expires' }, secret: { key: '=response.body.secret' } }];
  const report = await testDescription({ description, connection: { origin: notes.origin, admin_token: notes.adminToken }, parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } });
  const renew = report.checks.find((check) => check.name === 'renew');
  assert.equal(renew?.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  assert.match(renew.detail, /a new credential was issued/);
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
});

test('a text body says how each value is written, and an observation has to come from an answer', async () => {
  const notes = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
  const withBody = (body, change) => {
    const description = structuredClone(notes);
    description.procedures.grant[0].http = { method: 'POST', path: '/admin/keys', body };
    change?.(description);
    return checkDescription(description);
  };
  assert.match(withBody('GRANT read ON {permissions[0].parameters.notebook} TO {grant.name|ident}').errors.join('\n'), /\{permissions\[0\]\.parameters\.notebook\} needs a filter/);
  assert.deepEqual(withBody('GRANT read ON {permissions[0].parameters.notebook|ident} TO {grant.name|ident}').errors, []);
  assert.deepEqual(withBody('<key><name>{grant.name|xml}</name><for>{request.subject|xml}</for></key>').errors, []);
  assert.deepEqual(withBody('name={permissions[0].parameters.notebook|raw}').errors, [], 'the parameter has a pattern');
  assert.match(withBody('name={permissions[0].parameters.notebook|raw}', (description) => {
    for (const permission of description.permissions) delete permission.parameters.notebook.pattern;
  }).errors.join('\n'), /nothing limits what the parameter can hold/);
  assert.match(withBody("='GRANT read ON ' & permissions[0].parameters.notebook").errors.join('\n'), /worked out from permissions by an expression/);
  assert.deepEqual(withBody("='fixed text ' & grant.name").errors, []);

  assert.equal(await render('<n>{x|xml}</n>', { x: `a<b & "c" 'd'` }), '<n>a&lt;b &amp; &quot;c&quot; &apos;d&apos;</n>');
  await assert.rejects(render('SELECT 1 FROM {x|ident}', { x: 'a\\"b' }, 'sql'), /backslash/);

  const echo = structuredClone(notes);
  echo.procedures.observe = [{ id: 'echo', entitlements: "=[permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook)]" }];
  assert.match(checkDescription(echo).errors.join('\n'), /reports nothing that the service answered/);
  echo.guarantees = { ...echo.guarantees, observation: 'probes' };
  assert.deepEqual(checkDescription(echo).errors, [], 'said as what it is, it is accepted');
  const kept = structuredClone(notes);
  kept.procedures.grant[0].save.scopes = '=response.body.scopes';
  kept.procedures.observe = [{ id: 'issued', entitlements: '=state.scopes' }];
  assert.deepEqual(checkDescription(kept).errors, [], 'what the issuing answer said is the service speaking');
});

test('entitlements are a set of texts: lists inside the list count as their elements', async () => {
  const notes = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
  // One list per notebook, as an expression over several resources easily gives.
  notes.procedures.observe[0].entitlements = "=$each($merge(response.body.scopes.{ $substringAfter($substringAfter($, ':'), ':'): [$, $] }), function($v, $k) { $distinct($v) })";
  const service = await startNotes({});
  try {
    const handler = await describedService({ description: notes, connection: { origin: service.origin, admin_token: service.adminToken } });
    const request = { purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }, { id: 'notes.read', parameters: { notebook: 'finance' } }] };
    const result = await handler.grant({ id: 'grant-nested-000001', request, expires: Math.floor(Date.now() / 1000) + 60 });
    assert.deepEqual(result.evidence.entitlements, ['notes:read:finance', 'notes:read:ops']);
    await handler.revoke({ request, state: result.state });
  } finally {
    await service.close();
  }
});

test('a result over several pages is read to its end, or not at all', async () => {
  const paged = () => ({
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'https://svc.example',
    name: 'Svc',
    permissions: [{ id: 'team.read', description: 'Read what one team can read.', parameters: { team: { description: 'Team name', pattern: '[a-z]{1,20}' } }, entitlements: ['member:{team}'] }],
    credential: { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
    connection: {
      inputs: { origin: { description: 'Base URL' }, key: { description: 'Administrator key', secret: true } },
      origins: ['{connection.origin}'],
      authentication: { type: 'http', headers: { authorization: 'Key {connection.key}' } },
      requires: 'An account that can create tokens.',
    },
    procedures: {
      grant: [{ id: 'create', http: { method: 'POST', path: '/tokens', json: { teams: '=[permissions.parameters.team]' } }, save: { id: '=response.body.id' }, secret: { token: '=response.body.token' } }],
      observe: [{
        id: 'memberships',
        http: { path: '/tokens/{state.id}/teams', query: "={ 'limit': '2', 'cursor': page.next }" },
        pages: { next: '=response.body.next', max: 3 },
        entitlements: "=response.body.teams.('member:' & $)",
      }],
      revoke: [{ id: 'remove', http: { method: 'DELETE', path: '/tokens/{state.id}' }, expect: [204, 404] }],
    },
    guarantees: { expiry: 'authority', observation: 'service' },
  });
  assert.deepEqual(checkDescription(paged()), { errors: [], warnings: [] });

  const calls = [];
  const serving = (pages) => async (url, init = {}) => {
    const { pathname, searchParams } = new URL(url);
    calls.push(`${init.method ?? 'GET'} ${pathname}${[...searchParams].length ? `?${searchParams}` : ''}`);
    const answer = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (init.method === 'POST') return answer(200, { id: 't1', token: 'token-1' });
    if (init.method === 'DELETE') return answer(204);
    return answer(200, pages(searchParams.get('cursor')));
  };
  const connection = { origin: 'https://svc.example', key: 'admin-key-1' };
  const request = { purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'team.read', parameters: { team: 'alpha' } }] };
  const soon = () => Math.floor(Date.now() / 1000) + 60;

  // The team is on the second page: read only the first, and the grant would look like less than was asked.
  const two = await describedService({ description: paged(), connection, fetch: serving((cursor) => (cursor === 'c2' ? { teams: ['alpha'] } : { teams: [], next: 'c2' })) });
  const result = await two.grant({ id: 'grant-pages-0000001', request, expires: soon() });
  assert.deepEqual(result.evidence.entitlements, ['member:alpha']);
  assert.deepEqual(calls, ['POST /tokens', 'GET /tokens/t1/teams?limit=2', 'GET /tokens/t1/teams?limit=2&cursor=c2']);

  // More pages than the description allows: nothing is read from a result that is cut short.
  calls.length = 0;
  const endless = await describedService({ description: paged(), connection, fetch: serving(() => ({ teams: ['alpha'], next: 'more' })) });
  await assert.rejects(endless.grant({ id: 'grant-pages-0000002', request, expires: soon() }), /more pages than "pages.max" allows \(3\)/);
  assert.equal(calls.filter((call) => call.startsWith('GET')).length, 3);
  assert.equal(calls.at(-1), 'DELETE /tokens/t1', 'what the grant created is removed');

  const wrong = (change) => {
    const description = paged();
    change(description.procedures.observe[0], description);
    return checkDescription(description).errors.join('\n');
  };
  assert.match(wrong((step) => { step.each = '=[1, 2]'; }), /"each" and "pages"/);
  assert.match(wrong((step) => { step.pages.max = 0; }), /pages.max must be a whole number from 1 to 100/);
  assert.match(wrong((step) => { step.pages.next = 'response.body.next'; }), /pages.next must be an expression/);
  assert.match(wrong((step) => { delete step.pages; }), /reads "page", which exists only in a step with "pages"/);
  assert.match(wrong((step, description) => { description.permissions[0].parameters.page = { description: 'A page name', pattern: '[a-z]+' }; }), /"page" is reserved/);
});

test('a following page at an address the service sent is read there, and only inside the place the step calls', async () => {
  const linked = (pages = { address: '=$link(response.headers.link)', max: 3 }, http = { path: '/tokens/{state.id}/teams', query: { limit: '2' } }) => ({
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'https://svc.example',
    name: 'Svc',
    permissions: [{ id: 'team.read', description: 'Read what one team can read.', parameters: { team: { description: 'Team name', pattern: '[a-z]{1,20}' } }, entitlements: ['member:{team}'] }],
    credential: { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
    connection: {
      inputs: { origin: { description: 'Base URL' }, key: { description: 'Administrator key', secret: true } },
      origins: ['{connection.origin}'],
      authentication: { type: 'http', headers: { authorization: 'Key {connection.key}' } },
      requires: 'An account that can create tokens.',
    },
    procedures: {
      grant: [{ id: 'create', http: { method: 'POST', path: '/tokens', json: { teams: '=[permissions.parameters.team]' } }, save: { id: '=response.body.id' }, secret: { token: '=response.body.token' } }],
      observe: [{ id: 'memberships', http, pages, entitlements: "=response.body.teams.('member:' & $)" }],
      revoke: [{ id: 'remove', http: { method: 'DELETE', path: '/tokens/{state.id}' }, expect: [204, 404] }],
    },
    guarantees: { expiry: 'authority', observation: 'service' },
  });
  assert.deepEqual(checkDescription(linked()), { errors: [], warnings: [] });

  const calls = [];
  // The service lives under /api. The first answer of a listing says where the second page is.
  const serving = (second, how = 'header') => async (url, init = {}) => {
    const { host, pathname, search, searchParams } = new URL(url);
    const headers = new Headers(init.headers);
    calls.push(`${init.method ?? 'GET'} ${host}${pathname}${search}${init.body ? ' with a body' : ''}${headers.get('authorization') === 'Key admin-key-1' ? '' : ' unauthenticated'}`);
    const answer = (status, body, extra = {}) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...extra } });
    if (pathname === '/api/tokens' && init.method === 'POST') return answer(200, { id: 't1', token: 'token-1' });
    if (init.method === 'DELETE') return answer(204);
    if (searchParams.get('page') === '2') return answer(200, { teams: ['alpha'] }, { link: '<https://svc.example/api/tokens/t1/teams?limit=2>; rel="prev"' });
    if (how === 'header') return answer(200, { teams: [] }, { link: `<https://svc.example/api/tokens/t1/teams?limit=2>; rel="first", <${second}>; rel="next"` });
    return answer(200, { teams: [], nextUri: second });
  };
  const connection = { origin: 'https://svc.example/api', key: 'admin-key-1' };
  const request = { purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'team.read', parameters: { team: 'alpha' } }] };
  const soon = () => Math.floor(Date.now() / 1000) + 60;

  // A whole address in a Link header.
  const whole = await describedService({ description: linked(), connection, fetch: serving('https://svc.example/api/tokens/t1/teams?limit=2&page=2') });
  const result = await whole.grant({ id: 'grant-linked-000001', request, expires: soon() });
  assert.deepEqual(result.evidence.entitlements, ['member:alpha']);
  assert.deepEqual(calls, ['POST svc.example/api/tokens with a body', 'GET svc.example/api/tokens/t1/teams?limit=2', 'GET svc.example/api/tokens/t1/teams?limit=2&page=2']);

  // A path in the body of an answer to a call that was a POST: the following page is read, with the same authentication and nothing in its body.
  calls.length = 0;
  const posted = linked({ address: '=response.body.nextUri', max: 3 }, { method: 'POST', path: '/tokens/{state.id}/search', json: { limit: 2 } });
  assert.deepEqual(checkDescription(posted), { errors: [], warnings: [] });
  const relative = await describedService({ description: posted, connection, fetch: serving('/api/tokens/t1/teams?page=2', 'body') });
  assert.deepEqual((await relative.grant({ id: 'grant-linked-000002', request, expires: soon() })).evidence.entitlements, ['member:alpha']);
  assert.deepEqual(calls, ['POST svc.example/api/tokens with a body', 'POST svc.example/api/tokens/t1/search with a body', 'GET svc.example/api/tokens/t1/teams?page=2']);

  // Anywhere else is not followed: another host, another part of the same host, a host hidden behind a name and password.
  for (const elsewhere of ['https://other.example/api/tokens/t1/teams?page=2', 'http://svc.example/api/tokens/t1/teams?page=2', 'https://svc.example/admin/teams?page=2', 'https://svc.example/apiary?page=2',
    '//other.example/api/tokens?page=2', '/api/../admin/teams?page=2', 'https://svc.example:8443/api/teams?page=2', 'https://user:pw@svc.example/api/teams?page=2']) {
    calls.length = 0;
    const outside = await describedService({ description: linked(), connection, fetch: serving(elsewhere) });
    await assert.rejects(outside.grant({ id: 'grant-linked-000003', request, expires: soon() }), /an address outside https:\/\/svc\.example\/api: it is not followed/, elsewhere);
    assert.deepEqual(calls, ['POST svc.example/api/tokens with a body', 'GET svc.example/api/tokens/t1/teams?limit=2', 'DELETE svc.example/api/tokens/t1'], elsewhere);
  }

  // A header with several relations, with and without quotes.
  const { render } = await import('../src/description/template.js');
  const header = '<https://svc.example/a?x=1,2>; rel="first", <https://svc.example/b>; title="next"; rel="last next", </c>; rel=prev';
  assert.equal(await render('=$link(header)', { header }), 'https://svc.example/b');
  assert.equal(await render('=$link(header, "prev")', { header }), '/c');
  assert.equal(await render('=$link(header, "first")', { header }), 'https://svc.example/a?x=1,2');
  assert.equal(await render('=$exists($link(header, "up"))', { header }), false);
  assert.equal(await render('=$exists($link(missing))', {}), false);

  const wrong = (change) => {
    const description = linked();
    change(description.procedures.observe[0]);
    return checkDescription(description).errors.join('\n');
  };
  assert.match(wrong((step) => { step.pages.next = '=response.body.next'; }), /"next" and "address"/);
  assert.match(wrong((step) => { step.pages.address = 'response.body.next'; }), /pages.address must be an expression/);
  assert.match(wrong((step) => { step.pages.address = "='/tokens/' & permissions[0].parameters.team"; }), /pages\.address/);
  assert.match(wrong((step) => { step.pages.address = '=state.id'; }), /pages\.address/);
});

test('a driver for a server with quotes of its own moves the names and leaves the text alone', async () => {
  const { backQuoted } = await import('../src/node/sql.js');
  assert.equal(backQuoted(`GRANT SELECT ON "shop".* TO "oasi-1"@'%'`), "GRANT SELECT ON `shop`.* TO `oasi-1`@'%'");
  assert.equal(backQuoted(`SELECT 'it''s "here"' AS "a""b", \`c\` FROM "t\`x"`), "SELECT 'it''s \"here\"' AS `a\"b`, `c` FROM `t``x`");
  assert.equal(backQuoted(`CREATE USER "u" IDENTIFIED BY 'p"q'`), "CREATE USER `u` IDENTIFIED BY 'p\"q'");
  assert.equal(backQuoted('SELECT "unclosed'), 'SELECT "unclosed');
  assert.equal(backQuoted('SELECT 1'), 'SELECT 1');
});
