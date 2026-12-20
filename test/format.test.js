// What the description format can say, feature by feature.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { Authority, Client, generateKey } from '../src/index.js';
import { checkDescription, describedService, testDescription } from '../src/description/index.js';
import { render } from '../src/description/template.js';
import { freePort, listen } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';

const notes = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
const clone = (value) => structuredClone(value);
const subject = { name: 'test' };
const asked = (permissions) => ({ purpose: 'test', subject, ttl: 600, permissions });
const soon = () => Math.floor(Date.now() / 1000) + 600;

// Notes with a third permission that includes the other two, written with the newer parts of the format.
function editing() {
  const description = clone(notes);
  const [read, write] = description.permissions;
  read.native = { actions: ['read'] };
  write.native = { actions: ['write'] };
  description.permissions.push({
    id: 'notes.edit',
    description: 'Read and add notes in one notebook. Includes notes.read and notes.write.',
    parameters: clone(read.parameters),
    entitlements: ['notes:read:{notebook}', 'notes:write:{notebook}'],
    native: { actions: ['read', 'write'] },
    // No probe of its own: the probes of the two permissions it includes are the ones that must work.
  });
  description.expressions = { scope: '=function($action, $notebook) { "notes:" & $action & ":" & $notebook }' };
  description.procedures.grant[0].http.json.scopes = {
    '=': ['$distinct([', '  permissions.(', '    $p := $;', '    native.actions.($scope($, $p.parameters.notebook))', '  )', '])'],
  };
  description.rules = [{ require: '=$count($distinct(permissions.parameters.notebook)) = 1', message: 'One request can name one notebook only: ask once for each notebook.' }];
  return description;
}

async function live(t, description, options = {}) {
  const service = await startNotes(options);
  t.after(() => service.close());
  const connection = { origin: service.origin, admin_token: service.adminToken };
  return { service, connection, handler: await describedService({ description, connection, baseline: options.baseline }) };
}

// A stand-in for a service: answers from a table and remembers every call.
function recorded(routes) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    const { pathname, search } = new URL(url);
    const call = { method: init.method ?? 'GET', path: pathname + search, headers: Object.fromEntries(new Headers(init.headers)), body: init.body };
    calls.push(call);
    const answer = routes[`${call.method} ${pathname}`] ?? { status: 404, body: { error: 'not found' } };
    return new Response(answer.status === 204 ? null : JSON.stringify(answer.body ?? {}), { status: answer.status ?? 200, headers: { 'content-type': 'application/json' } });
  };
  return { calls, fetch };
}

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

test('a permission that another one includes is expected to work, and is not reported as excess', async (t) => {
  const description = editing();
  assert.deepEqual(checkDescription(description), { errors: [], warnings: [] });
  const { connection, handler } = await live(t, description);
  const edit = { id: 'notes.edit', parameters: { notebook: 'ops' } };
  const result = await handler.grant({ id: 'grant-edit-0000001', request: asked([edit]), expires: soon() });
  assert.equal(result.evidence.probes, 2, 'the probes of the two included permissions ran, and had to be allowed');
  assert.deepEqual(result.evidence.entitlements, ['notes:read:ops', 'notes:write:ops']);
  assert.equal(await handler.includes(edit, { id: 'notes.read', parameters: { notebook: 'ops' } }), true);
  assert.equal(await handler.includes({ id: 'notes.read', parameters: { notebook: 'ops' } }, edit), false);
  assert.equal(await handler.includes(edit, { id: 'notes.read', parameters: { notebook: 'finance' } }), false, 'inclusion is about the same resource');
  await handler.revoke({ request: asked([edit]), state: result.state });

  const report = await testDescription({ description, connection, parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } });
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  const names = (filter) => report.checks.filter(filter).map((check) => check.name);
  assert.deepEqual(names((check) => check.skipped), [
    // The rule of this description refuses two notebooks in one request, so that is not tried.
    'grant notes.read on two resources together',
    'grant notes.write on two resources together',
    'grant notes.edit on two resources together',
    'notices notes.read given on top of notes.edit',
    'notices notes.write given on top of notes.edit',
  ]);
  assert.equal(names((check) => check.name.startsWith('notices') && !check.skipped).length, 4, 'every other ordered pair was tried');
});

test('rules refuse a request the service cannot keep apart, before the owner is asked', async (t) => {
  const { service, handler } = await live(t, editing());
  let approvals = 0;
  const authority = new Authority({ url: `http://127.0.0.1:${await freePort()}`, key: await generateKey('sig'), approve: async () => (approvals++, { approve: true }) });
  authority.addService(handler);
  const { close } = await listen(authority, { sweepEvery: 0 });
  t.after(close);
  const handle = await (await Client.create()).authority(authority.url);
  const two = [{ id: 'notes.read', parameters: { notebook: 'ops' } }, { id: 'notes.write', parameters: { notebook: 'finance' } }];
  await assert.rejects(handle.request({ service: service.origin, permissions: two, purpose: 'two notebooks', ttl: 60, subject: 'x' }), (error) => error.code === 'invalid_request' && /one notebook only/.test(error.message));
  assert.equal(approvals, 0);
  assert.equal(service.keys.size, 0);
  const shown = await handle.describe(service.origin);
  assert.deepEqual(shown.rules, [{ message: 'One request can name one notebook only: ask once for each notebook.' }]);
});

test('clients are served the vocabulary of a description, not how the service is operated', async (t) => {
  const { service, handler } = await live(t, editing());
  const shown = handler.description;
  assert.deepEqual(Object.keys(shown), ['oasi', 'type', 'service', 'name', 'summary', 'permissions', 'rules', 'limits', 'guarantees', 'credential']);
  assert.deepEqual(shown.credential, { type: 'http', origins: [service.origin] });
  assert.deepEqual(Object.keys(shown.permissions[0]), ['id', 'description', 'parameters']);
  assert.equal(JSON.stringify(shown).includes('admin'), false);
});

test('a step with only "expect" checks, and its message is the reason the requester reads', async (t) => {
  const description = clone(notes);
  description.procedures.grant.unshift({ id: 'no_archive', expect: '=permissions[0].parameters.notebook != "archive"', message: 'The notebook {permissions[0].parameters.notebook} is closed and cannot be granted.' });
  assert.deepEqual(checkDescription(description).errors, []);
  const { service, handler } = await live(t, description);
  await assert.rejects(handler.grant({ id: 'grant-archive-0001', request: asked([{ id: 'notes.read', parameters: { notebook: 'archive' } }]), expires: soon() }), /step no_archive: The notebook archive is closed and cannot be granted\./);
  assert.equal(service.keys.size, 0);
});

test('grant and revoke may use the credential, built from what the grant saved', async (t) => {
  const description = clone(notes);
  description.procedures.grant.push({ id: 'key_works', http: { path: '/notebooks/{permissions[0].parameters.notebook}/notes', auth: 'credential' }, expect: [200, 403] });
  description.procedures.revoke.push({ id: 'key_is_dead', if: '=$exists(secret.key)', http: { path: '/notebooks/ops/notes', auth: 'credential' }, expect: [401] });
  assert.deepEqual(checkDescription(description).errors, []);
  const { handler } = await live(t, description);
  const request = asked([{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  const result = await handler.grant({ id: 'grant-revoke-00001', request, expires: soon() });
  assert.deepEqual(await handler.revoke({ request, state: result.state }), { removed: 'service' });
});

test('the owner can state what every identity has in this installation', async (t) => {
  const request = asked([{ id: 'notes.read', parameters: { notebook: 'ops' } }]);
  const strict = await live(t, clone(notes), { fault: 'excess' });
  await assert.rejects(strict.handler.grant({ id: 'grant-baseline-001', request, expires: soon() }), /gave more than was asked: notes:write:finance/);
  const relaxed = await live(t, clone(notes), { fault: 'excess', baseline: ['notes:write:finance'] });
  const result = await relaxed.handler.grant({ id: 'grant-baseline-002', request, expires: soon() });
  assert.deepEqual(result.evidence.entitlements, ['notes:read:ops', 'notes:write:finance'], 'the evidence still shows it');
});

test('test values that do not fit the description never reach the service', async (t) => {
  const { service, connection } = await live(t, clone(notes));
  const report = await testDescription({ description: clone(notes), connection, parameters: { notebook: 'OPS/../finance' } });
  assert.equal(report.ok, false);
  assert.match(report.checks.at(-1).detail, /must match/);
  assert.equal(service.keys.size, 0);
  await assert.rejects(
    (await describedService({ description: clone(notes), connection })).grant({ id: 'grant-pattern-0001', request: asked([{ id: 'notes.read', parameters: { notebook: 'NOT ALLOWED' } }]), expires: soon() }),
    (error) => error.code === 'invalid_request',
  );
});

test('basic authentication, a base path, and dot segments that would leave it', async () => {
  const { calls, fetch } = recorded({ 'POST /gitea/tokens/alpha': { body: { token: 'secret-token-1' } }, 'DELETE /gitea/tokens/alpha': { status: 204 } });
  const handler = await describedService({ description: minimal(), connection: { origin: 'https://svc.example/gitea/', user: 'admin', password: 'pä:ss' }, fetch });
  assert.deepEqual(handler.origins, ['https://svc.example']);
  const result = await handler.grant({ id: 'grant-basic-000001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  assert.equal(calls[0].path, '/gitea/tokens/alpha', 'step paths continue the path the service lives under');
  assert.equal(calls[0].headers.authorization, `Basic ${Buffer.from('admin:pä:ss').toString('base64')}`);
  assert.deepEqual(result.credential.origins, ['https://svc.example'], 'a credential names origins, never paths');
  await assert.rejects(handler.grant({ id: 'grant-basic-000002', request: asked([{ id: 'thing.read', parameters: { thing: '..' } }]), expires: soon() }), /cannot be used as a path segment/);
  assert.equal(calls.filter((call) => call.method === 'POST').length, 1, 'nothing was sent for the second grant');
});

test('a session the description opens is closed when the operation ends', async () => {
  const description = minimal();
  description.connection.authentication = { type: 'http', headers: { authorization: 'Bearer {session.token}' } };
  description.connection.session = [{ id: 'sign_in', http: { method: 'POST', path: '/login', auth: 'none', json: { user: '{connection.user}', password: '{connection.password}' } }, secret: { token: '=response.body.token' }, save: { id: '=response.body.id' } }];
  description.connection.session_end = [{ id: 'sign_out', http: { method: 'DELETE', path: '/sessions/{session.id}' }, expect: [204] }];
  assert.deepEqual(checkDescription(description).errors, []);
  const { calls, fetch } = recorded({ 'POST /login': { body: { token: 'session-token-9', id: 's9' } }, 'POST /tokens/alpha': { body: { token: 'secret-token-1' } }, 'DELETE /sessions/s9': { status: 204 } });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch });
  await handler.grant({ id: 'grant-session-0001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  assert.deepEqual(calls.map((call) => `${call.method} ${call.path}`), ['POST /login', 'POST /tokens/alpha', 'DELETE /sessions/s9']);
  assert.equal(calls[1].headers.authorization, 'Bearer session-token-9');
});

test('a session the service ends before the operation does is opened again, and the call is sent once more', async () => {
  const description = minimal();
  description.connection.authentication = { type: 'http', headers: { authorization: 'Bearer {session.token}' } };
  description.connection.session = [{ id: 'sign_in', http: { method: 'POST', path: '/login', auth: 'none', json: { user: '{connection.user}', password: '{connection.password}' } }, secret: { token: '=response.body.token' } }];
  assert.deepEqual(checkDescription(description).errors, []);
  // The service ends the first session before anything is asked with it, and keeps the second.
  let made = 0;
  const calls = [];
  const fetch = async (url, options = {}) => {
    const { pathname } = new URL(url);
    const call = `${options.method ?? 'GET'} ${pathname}`;
    const sent = new Headers(options.headers).get('authorization');
    calls.push(`${call}${sent ? ` with ${sent.slice(7)}` : ''}`);
    const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (call === 'POST /login') return answer(200, { token: `session-token-${++made}0000` });
    if (sent !== 'Bearer session-token-20000') return answer(401, { error: 'not signed in' });
    return answer(200, { token: 'secret-token-1' });
  };
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch });
  await handler.grant({ id: 'grant-session-0003', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  assert.deepEqual(calls, ['POST /login', 'POST /tokens/alpha with session-token-10000', 'POST /login', 'POST /tokens/alpha with session-token-20000']);

  // A service that never lets the connection in again ends the operation: three times and no more.
  made = 0;
  calls.length = 0;
  const closed = async (url, options = {}) => {
    const { pathname } = new URL(url);
    calls.push(`${options.method ?? 'GET'} ${pathname}`);
    const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    return pathname === '/login' ? answer(200, { token: `session-token-${++made}0000` }) : answer(401, { error: 'not signed in' });
  };
  const refused = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch: closed });
  await assert.rejects(refused.grant({ id: 'grant-session-0004', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() }), /answered 401/);
  assert.ok(calls.filter((call) => call === 'POST /login').length <= 4, 'the first sign in and three more at most');
  assert.ok(calls.filter((call) => call === 'POST /login').length >= 2, 'it signed in again at least once');
});

test('a grant that fails and cannot undo itself hands back what it had saved, so that the removal can be tried again', async () => {
  const description = minimal();
  description.procedures.grant[0].save = { made: '=response.body.id' };
  description.procedures.grant.push({ id: 'limit', http: { method: 'PUT', path: '/tokens/{state.made}/scope' } });
  description.procedures.revoke = [{ id: 'remove', if: '=$exists(state.made)', http: { method: 'DELETE', path: '/tokens/{state.made}' }, expect: [204, 404] }];
  assert.deepEqual(checkDescription(description).errors, []);
  const routes = { 'POST /tokens/alpha': { body: { token: 'secret-token-1', id: 't-41' } }, 'PUT /tokens/t-41/scope': { status: 500, body: { error: 'try later' } }, 'DELETE /tokens/t-41': { status: 500, body: { error: 'try later' } } };
  const { calls, fetch } = recorded(routes);
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch });
  const request = asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]);
  const failure = await handler.grant({ id: 'grant-leftover-001', request, expires: soon() }).then(() => undefined, (error) => error);
  assert.match(failure.message, /step limit: PUT \/tokens\/t-41\/scope answered 500.* Cleanup also failed: step remove: DELETE \/tokens\/t-41 answered 500/);
  assert.equal(failure.leftover.state.made, 't-41');
  assert.doesNotMatch(failure.message, /secret-token-1/);
  // Later the service answers again, and what was handed back is enough to remove it.
  routes['DELETE /tokens/t-41'] = { status: 204 };
  await handler.revoke({ request, state: failure.leftover });
  assert.equal(calls.at(-1).method + ' ' + calls.at(-1).path, 'DELETE /tokens/t-41');
  // A grant that fails and does clean up hands back nothing.
  const clean = await handler.grant({ id: 'grant-leftover-002', request, expires: soon() }).then(() => undefined, (error) => error);
  assert.equal(clean.leftover, undefined);
  assert.doesNotMatch(clean.message, /Cleanup also failed/);
});

test('a key pair: the service receives the public half, the Subject the private half', async (t) => {
  const description = minimal({ credential: { type: 'values', summary: 'An SSH key for git.', values: { private_key: '{secret.deploy.private_ssh}' } } });
  description.procedures.grant = [
    { id: 'make_key', generate: { deploy: { keypair: { algorithm: 'ed25519', comment: '{grant.name}' } } } },
    { id: 'register', http: { method: 'POST', path: '/keys', json: { key: '{state.deploy.public_ssh}', read_only: true } } },
  ];
  description.procedures.revoke = [{ id: 'remove', http: { method: 'DELETE', path: '/keys' }, expect: [204, 404] }];
  assert.deepEqual(checkDescription(description).errors, []);
  const { calls, fetch } = recorded({ 'POST /keys': { status: 201 } });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'a', password: 'password-1' }, fetch });
  const result = await handler.grant({ id: 'grant-keypair-0001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  const sent = JSON.parse(calls[0].body).key;
  assert.match(sent, /^ssh-ed25519 AAAA[A-Za-z0-9+/=]+ oasi-[0-9a-f]{12}$/);
  assert.match(result.credential.values.private_key, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
  assert.equal(JSON.stringify(calls).includes('PRIVATE KEY'), false, 'the private half never goes to the service');

  // ssh-keygen derives the same public key from the private half, where it is installed.
  const directory = await mkdtemp(join(tmpdir(), 'oasi-key-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(join(directory, 'key'), result.credential.values.private_key, { mode: 0o600 });
  const derived = await promisify(execFile)('ssh-keygen', ['-y', '-f', join(directory, 'key')]).then((output) => output.stdout.trim(), () => undefined);
  if (derived === undefined) return t.diagnostic('ssh-keygen is not installed: the OpenSSH form was not cross-checked');
  assert.equal(derived.split(' ').slice(0, 2).join(' '), sent.split(' ').slice(0, 2).join(' '));
  return undefined;
});

test('SQL: probes are rolled back, refusals are told from other errors, and sessions stay on declared hosts', async () => {
  const description = {
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'postgres://{connection.host}/app',
    name: 'Db',
    permissions: [{
      id: 'table.read',
      description: 'Read every row of one table.',
      parameters: { table: { description: 'Table name', pattern: '[a-z_]{1,30}' } },
      native: { privilege: 'SELECT' },
      probe: { sql: { statements: ['SELECT 1 FROM {table|ident} LIMIT 0'] }, refused: ['42501'] },
    }],
    credential: { type: 'url', url: 'postgres://{state.role}:{secret.password}@{connection.host}/app' },
    connection: {
      inputs: { host: { description: 'Host and port' }, admin: { description: 'Administrator URL', secret: true } },
      origins: ['postgres://{connection.host}'],
      authentication: { type: 'url', url: '{connection.admin}' },
      requires: 'A role that can create roles.',
    },
    procedures: {
      grant: [
        { id: 'password', generate: { password: { bytes: 24 } } },
        { id: 'role', sql: { transaction: true, statements: ['CREATE ROLE {grant.name|ident} LOGIN PASSWORD {secret.password|literal}', 'GRANT {permissions[0].native.privilege|keyword} ON {permissions[0].parameters.table|ident} TO {grant.name|ident}'] }, save: { role: '{grant.name}' } },
      ],
      revoke: [{ id: 'drop', sql: { statements: ['DROP ROLE IF EXISTS {grant.name|ident}'] } }],
    },
  };
  assert.deepEqual(checkDescription(description).errors, []);
  const sessions = [];
  const sql = async (url) => {
    const session = { url, statements: [] };
    sessions.push(session);
    return {
      async query(text) {
        session.statements.push(text);
        if (/FROM "orders"/.test(text) && url.includes('oasi-')) return { rows: [] };
        if (/FROM "missing"/.test(text)) throw Object.assign(new Error('relation "missing" does not exist'), { code: '42P01' });
        if (/^SELECT 1 FROM/.test(text)) throw Object.assign(new Error('permission denied'), { code: '42501' });
        return { rows: [] };
      },
      async end() {},
    };
  };
  const handler = await describedService({ description, connection: { host: 'db.example:5432', admin: 'postgres://admin:pw@db.example:5432/app' }, sql });
  const request = asked([{ id: 'table.read', parameters: { table: 'orders' } }]);
  const result = await handler.grant({ id: 'grant-sql-00000001', request, expires: soon() });
  assert.match(sessions[0].statements.join('\n'), /^BEGIN\nCREATE ROLE "oasi-[0-9a-f]{12}" LOGIN PASSWORD '[A-Za-z0-9_-]+'\nGRANT SELECT ON "orders" TO "oasi-[0-9a-f]{12}"\nCOMMIT$/);
  assert.deepEqual(sessions.at(-1).statements, ['BEGIN', 'SELECT 1 FROM "orders" LIMIT 0', 'ROLLBACK'], 'a probe leaves nothing behind');
  // On a table that does not exist the answer is an error, but not a refusal.
  const elsewhere = await handler.probe({ request: asked([{ id: 'table.read', parameters: { table: 'missing' } }]), state: result.state, credential: result.credential, permissions: [] });
  assert.deepEqual(elsewhere.map(({ status, ok }) => ({ status, ok })), [{ status: '42P01', ok: false }]);

  const elsewhereHost = await describedService({ description, connection: { host: 'db.example:5432', admin: 'postgres://admin:pw@other.example:5432/app' }, sql });
  await assert.rejects(elsewhereHost.grant({ id: 'grant-sql-00000002', request, expires: soon() }), /not one of connection\.origins/);
});

test('SQL text is built only from quoted names, quoted values and keywords', async () => {
  const sql = (template, context) => render(template, context, 'sql');
  assert.equal(await sql('GRANT {p|keyword} ON {t|ident} TO {r|ident} -- {c|literal}', { p: 'ALL PRIVILEGES', t: 'we"ird', r: 'oasi-1', c: "it's" }), `GRANT ALL PRIVILEGES ON "we""ird" TO "oasi-1" -- 'it''s'`);
  await assert.rejects(sql('GRANT {p|keyword} ON t', { p: 'SELECT; DROP TABLE t' }), /not an SQL keyword/);
  await assert.rejects(sql('SELECT {v|literal}', { v: 'a\\' }), /backslash/);
  await assert.rejects(sql('DO $body$ BEGIN PERFORM {v|literal}; END $body$', { v: 'x $body$ y' }), /dollar-quoted/);
  await assert.rejects(sql('SELECT {v}', { v: 'x' }), /needs \|ident, \|literal, \|number or \|keyword/);
  // An expression would put a value into the text with no quoting at all, so statements and paths are templates only.
  const built = minimal();
  built.procedures.grant = [{ id: 'role', sql: { statements: ["='DROP ROLE ' & grant.name"] } }, { id: 'call', http: { path: "='/tokens/' & grant.name" } }];
  const { errors } = checkDescription(built);
  assert.ok(errors.some((error) => error.includes('sql.statements must be templates')), errors.join('\n'));
  assert.ok(errors.some((error) => error.includes('http.path must be a template')), errors.join('\n'));
});

test('the static check knows every member of the format', () => {
  const wrong = minimal();
  wrong.permissions[0].includes = ['other'];
  wrong.credential.note = 'x';
  wrong.procedures.grant[0].http.follow = true;
  wrong.connection.inputs.origin.label = 'Origin';
  wrong.rules = [{ require: 'not an expression', message: 'short' }];
  wrong.expressions = { sha256: '=1', fine: 'not an expression' };
  wrong.permissions[0].probe = { sql: { statements: ['DELETE FROM things'] } };
  const { errors } = checkDescription(wrong);
  for (const fragment of ['permissions[0]: unknown member "includes"', 'credential: unknown member "note"', 'http: unknown member "follow"', 'inputs.origin: unknown member "label"', 'rules[0].require', 'rules[0].message', '"sha256" is the name of a built-in function', 'expressions.fine must be an expression', 'not SELECT, EXPLAIN']) {
    assert.ok(errors.some((error) => error.includes(fragment)), `missing: ${fragment}\n${errors.join('\n')}`);
  }
});

test('an expression without end stops its procedure, not the Authority', async () => {
  const { evaluate } = await import('../src/description/template.js');
  assert.equal(await evaluate('=$sum([1..1000].($ * 2))', {}), 1001000);
  const started = Date.now();
  await assert.rejects(evaluate('=($f := function($n) { $f($n + 1) }; $f(0))', {}), /did not finish within its budget|nests too deeply/);
  assert.ok(Date.now() - started < 8000);
  await assert.rejects(evaluate('=($oasi_budget := {"steps": 0}; $f := function($n) { $f($n + 1) }; $f(0))', {}), /reserved/);
});

test('one step can be signed differently from the others, and a step can work things out without calling', async () => {
  const description = minimal();
  description.connection.inputs.key = { description: 'Signing key', secret: true };
  description.expressions = { tokenAuth: '={ "type": "http", "headers": { "x-token-service": "tokens " & connection.key } }' };
  description.procedures.grant = [
    { id: 'create', http: { method: 'POST', path: '/tokens/{permissions[0].parameters.thing}', auth: { type: 'http', headers: { 'x-signed-for': 'issuing', authorization: 'Key {connection.key}' } } }, secret: { token: '=response.body.token' }, save: { claims: '=response.body.claims' } },
    { id: 'label', save: { label: '={ "thing": permissions[0].parameters.thing, "by": state.claims.sub }' } },
    { id: 'lookup', http: { path: '/tokens/{state.label.thing}', auth: '=$tokenAuth' } },
  ];
  description.procedures.observe = [{ id: 'from_token', entitlements: '=state.claims.scopes.("scope:" & $)' }];
  description.permissions[0].entitlements = ['scope:read:{thing}'];
  assert.deepEqual(checkDescription(description).errors, []);
  const { calls, fetch } = recorded({ 'POST /tokens/alpha': { body: { token: 'secret-token-1', claims: { sub: 'svc', scopes: ['read:alpha'] } } }, 'GET /tokens/alpha': { body: {} }, 'DELETE /tokens/alpha': { status: 204 } });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1', key: 'signing-key-1' }, fetch });
  const result = await handler.grant({ id: 'grant-stepauth-001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  assert.equal(calls[0].headers.authorization, 'Key signing-key-1');
  assert.equal(calls[0].headers['x-signed-for'], 'issuing');
  assert.equal(calls[1].headers['x-token-service'], 'tokens signing-key-1');
  assert.equal(calls[1].headers.authorization, undefined);
  assert.deepEqual(result.state.state.label, { thing: 'alpha', by: 'svc' });
  assert.deepEqual(result.evidence.entitlements, ['scope:read:alpha']);
  assert.equal(calls.length, 2, 'the steps without an action called nothing');

  const wrong = minimal();
  wrong.procedures.grant[0].http.auth = { type: 'sigv4', service: 'sts', profile: 'x' };
  wrong.procedures.revoke[0].http.auth = 'admin';
  const { errors } = checkDescription(wrong);
  assert.ok(errors.some((error) => error.includes('http.auth: unknown member "profile"')), errors.join('\n'));
  assert.ok(errors.some((error) => error.includes('http.auth must be "connection", "credential", "none", or an authentication of its own')), errors.join('\n'));
});

test('a probe can tell allowed from refused by what the answer says, not only by its status', async () => {
  const description = minimal();
  description.permissions[0].probe = {
    http: { method: 'PUT', path: '/things/{thing}', headers: { 'content-md5': 'AAAAAAAAAAAAAAAAAAAAAA==' } },
    safe: true,
    note: 'The checksum cannot match, so the service stores nothing.',
    allowed: '=response.status = 400 and response.body.code = "BadDigest"',
    refused: '=response.status = 403 or (response.status = 400 and response.body.code = "AccessDenied")',
  };
  assert.deepEqual(checkDescription(description).errors, []);
  const answer = { status: 400, body: { code: 'BadDigest' } };
  const { fetch } = recorded({ 'POST /tokens/alpha': { body: { token: 'secret-token-1' } }, 'DELETE /tokens/alpha': { status: 204 }, 'PUT /things/alpha': answer });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'a', password: 'password-1' }, fetch });
  const request = asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]);
  assert.deepEqual((await handler.grant({ id: 'grant-probeexpr-01', request, expires: soon() })).evidence, { observation: 'probes', expiry: 'authority', probes: 1, checked: Math.floor(Date.now() / 1000) });
  answer.body.code = 'InternalError'; // neither allowed nor refused: the grant must not pass
  await assert.rejects(handler.grant({ id: 'grant-probeexpr-02', request, expires: soon() }), /probe for thing\.read answered 400, which the probe reads neither as allowed nor as refused: it should be allowed/);
});

test('what a session saves can be used by every step of the operation', async () => {
  const description = minimal();
  description.connection.authentication = { type: 'http', headers: { authorization: 'Bearer {session.token}' } };
  description.connection.session = [{ id: 'sign_in', http: { method: 'POST', path: '/login', json: { user: '{connection.user}' } }, secret: { token: '=response.body.token' }, save: { account: '=response.body.account' } }];
  description.procedures.grant[0].http.path = '/accounts/{session.account}/tokens';
  description.procedures.revoke[0].http.path = '/accounts/{session.account}/tokens';
  assert.deepEqual(checkDescription(description).errors, []);
  const { calls, fetch } = recorded({ 'POST /login': { body: { token: 'session-token-9', account: 'acme' } }, 'POST /accounts/acme/tokens': { body: { token: 'secret-token-1' } } });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch });
  await handler.grant({ id: 'grant-session-0002', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  assert.deepEqual(calls.map((call) => `${call.method} ${call.path}`), ['POST /login', 'POST /accounts/acme/tokens']);
  assert.equal(calls[0].headers.authorization, undefined, 'the sign in itself is sent without authentication');
  // Inside the session steps there is no session yet, and nothing of the grant.
  description.connection.session[0].http.path = '/login/{grant.name}';
  assert.ok(checkDescription(description).errors.some((error) => error.includes('{grant.name} is not a known value')));
});

test('an access the service cannot end early is said so, to the owner beforehand and in the answer', async () => {
  const description = minimal({ guarantees: { expiry: 'service', removal: 'expiry' } });
  description.procedures.revoke = [];
  assert.ok(checkDescription(description).errors.some((error) => error.includes('state limits.max_ttl')));
  description.limits = { max_ttl: 900 };
  assert.deepEqual(checkDescription(description).errors, []);
  description.guarantees.expiry = 'authority';
  assert.ok(checkDescription(description).errors.some((error) => error.includes('the service must end it by itself')));
  description.guarantees.expiry = 'service';

  const { fetch } = recorded({ 'POST /tokens/alpha': { body: { token: 'secret-token-1' } } });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'a', password: 'password-1' }, fetch });
  assert.deepEqual(handler.description.guarantees, { expiry: 'service', removal: 'expiry' });
  const request = asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]);
  const result = await handler.grant({ id: 'grant-noremoval-01', request, expires: soon() });
  assert.deepEqual(await handler.revoke({ request, state: result.state }), { removed: 'expiry' });
  result.state.grant.expires = Math.floor(Date.now() / 1000) - 1;
  assert.deepEqual(await handler.revoke({ request, state: result.state }), { removed: 'service' }, 'after the deadline it is gone');

  // Through an Authority: the decision is "revoked", and the evidence says the credential may live on until it ends.
  const authority = new Authority({ url: `http://127.0.0.1:${await freePort()}`, key: await generateKey('sig'), approve: async () => ({ approve: true }) });
  authority.addService(handler);
  const transport = { get: async () => authority.metadata(), post: async (_, compact) => authority.receive(compact) };
  const exchange = await (await (await Client.create({ transport })).authority(authority.url)).request({ service: 'https://svc.example', permissions: request.permissions, purpose: 'x', ttl: 600, subject: 'x' });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  const ended = await exchange.revoke();
  assert.equal(ended.status, 'revoked');
  assert.equal(ended.grant.evidence.removed, 'expiry');
  assert.equal(ended.grant.credential, undefined);

  // The acceptance test does not take the claim on trust: without trying the deadline it cannot pass.
  const report = await testDescription({ description, connection: { origin: 'https://svc.example', user: 'a', password: 'password-1' }, parameters: { thing: 'alpha' }, runtime: { fetch } });
  assert.equal(report.ok, false);
  assert.ok(report.checks.some((check) => check.name === 'access ends by itself' && !check.ok));
  assert.ok(report.checks.some((check) => check.name === 'revoke thing.read' && check.skipped));
});

test('a value that an expression reads must exist where the expression runs', () => {
  const description = minimal();
  description.connection.inputs.region = { description: 'Region', default: 'eu' };
  description.procedures.grant[0].save = {
    kept: '="k"',
    fine: '=response.body.items[name = grant.name].id & connection.region & $$.state.kept & permissions.parameters.thing',
    typo: '=$exists(stat.started) ? "a" : "b"',
    field: '=grant.nmae',
    input: '=connection.regoin',
    inner: '=response.body.items.(sttate & $.other)',
  };
  const { errors } = checkDescription(description);
  const about = (text) => errors.filter((error) => error.includes(text));
  assert.equal(about('save.fine').length, 0, errors.join('\n'));
  assert.equal(about('save.inner').length, 0, 'names inside a path belong to its items');
  assert.match(about('save.typo')[0], /"stat\.started" in the expression is not a known value\. Known roots: connection, session, grant/);
  assert.match(about('save.field')[0], /grant has .*, not "nmae"/);
  assert.match(about('save.input')[0], /"connection\.regoin" in the expression is not declared in connection\.inputs/);
  assert.equal(errors.length, 3, errors.join('\n'));
});

test('the owner\'s secrets go into what is sent to the service and nowhere else', async () => {
  const fine = minimal();
  fine.connection.inputs.signing_key = { description: 'Key that signs tokens', secret: true };
  fine.expressions = { basic: '="Basic " & $base64encode(connection.user & ":" & connection.password)' };
  fine.procedures.grant[0].http.headers = { 'x-auth': '=$basic', 'x-confirm': '{connection.password}' };
  fine.procedures.grant[0].if = '=$exists(connection.password)';
  // Signing with a secret is one way: the token can be kept and handed out, the key cannot be read from it.
  fine.procedures.grant.push({ id: 'mint', secret: { token: '=$jwt({ "sub": grant.name }, connection.signing_key, { "alg": "HS256" })', bytes: '=$jwt({ "sub": grant.name }, { "kty": "oct", "k": connection.signing_key }, { "alg": "HS256" })', proof: '=$hmac(connection.signing_key, grant.name)' } });
  assert.deepEqual(checkDescription(fine).errors, []);

  const cases = {
    'credential.headers.authorization': (d) => { d.credential.headers.authorization = 'Bearer {connection.password}'; },
    'procedures.grant[0].save.kept': (d) => { d.procedures.grant[0].save = { kept: '=connection.password' }; },
    'procedures.grant[0].secret.kept': (d) => { d.procedures.grant[0].secret = { kept: '=$base64encode(connection.password)' }; },
    'procedures.grant[0].save.all': (d) => { d.procedures.grant[0].save = { all: '=$string($$)' }; },
    'procedures.grant[0].save.looked': (d) => { d.procedures.grant[0].save = { looked: '=$lookup(connection, "pass" & "word")' }; },
    'procedures.grant[0].save.named': (d) => { d.expressions = { pw: '=connection.password' }; d.procedures.grant[0].save = { named: '=$pw' }; },
    'procedures.grant[0].save.claims': (d) => { d.procedures.grant[0].save = { claims: '=$jwt({ "p": connection.password }, connection.password, { "alg": "HS256" })' }; },
    'procedures.grant[0].message': (d) => { d.procedures.grant[0].message = 'failed for {connection.password}'; },
    'procedures.observe[0].entitlements': (d) => { d.procedures.observe = [{ id: 'o', entitlements: '=[connection.password]' }]; },
    'procedures.grant[0].save.sess': (d) => {
      d.connection.session = [{ id: 'in', http: { method: 'POST', path: '/login', json: { p: '{connection.password}' } }, secret: { token: '=response.body.token' } }];
      d.procedures.grant[0].save = { sess: '=session.token' };
    },
  };
  for (const [where, change] of Object.entries(cases)) {
    const description = minimal();
    change(description);
    const { errors } = checkDescription(description);
    assert.ok(errors.some((error) => error.startsWith(`${where}:`) && error.includes('They cannot be saved, reported, shown or handed out')), `${where}: ${errors.join(' | ')}`);
  }

  // A service that hands the secret back is caught when the grant is made: nothing of it is kept or given.
  const echo = minimal();
  echo.procedures.grant[0].http.headers = { 'x-confirm': '{connection.password}' };
  echo.procedures.grant[0].secret = { token: '=response.body.token' };
  const { fetch } = recorded({ 'POST /tokens/alpha': { body: { token: 'a-long-admin-password-1' } }, 'DELETE /tokens/alpha': { status: 204 } });
  const handler = await describedService({ description: echo, connection: { origin: 'https://svc.example', user: 'admin', password: 'a-long-admin-password-1' }, fetch });
  await assert.rejects(
    handler.grant({ id: 'grant-leak-000001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() }),
    (error) => /put a secret of the owner \(connection\.[a-z_]+\) into what a grant keeps or hands out/.test(error.message) && !error.message.includes('a-long-admin-password-1'),
  );
});

test('text from a service is data: JSON is parsed, nothing is run', async () => {
  assert.deepEqual([...(await render('=$parseJson(response.text).rules.path', { response: { text: '{"rules":[{"path":"a"},{"path":"b"}]}' } }))], ['a', 'b']);
  await assert.rejects(render('=$parseJson("not json")', {}), /not JSON/);
  await assert.rejects(render('=$eval("1 + 1")', {}), /\$eval is not available/);
  assert.deepEqual([...(await render('=$flatten([1, [2, [3, [4]]], []])', {}))], [1, 2, 3, 4]);

  // A shared secret signs HS256, only when asked by name, and the header cannot claim another algorithm.
  const token = await render('=$jwt({ "sub": "a" }, "shared-secret-value", { "alg": "HS256", "kid": "k1" })', {});
  const [head, body, signature] = token.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(head, 'base64url').toString()), { typ: 'JWT', kid: 'k1', alg: 'HS256' });
  const { createHmac } = await import('node:crypto');
  assert.equal(signature, createHmac('sha256', 'shared-secret-value').update(`${head}.${body}`).digest('base64url'));
  await assert.rejects(render('=$jwt({ "sub": "a" }, "shared-secret-value")', {}), /private key/);
  // Digests and keyed signatures by name, for services that sign with something other than SHA-256.
  const { createHash } = await import('node:crypto');
  for (const algorithm of ['md5', 'sha1', 'sha256', 'sha384', 'sha512']) {
    for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
      const text = 'a\u00e9z'.repeat(400).slice(0, length);
      assert.equal(await render('=$hash(algorithm, text)', { algorithm, text }), createHash(algorithm).update(text).digest('hex'), `${algorithm} of ${length} characters`);
    }
  }
  assert.equal(await render('=$hash("SHA-512", "abc", "base64")', {}), createHash('sha512').update('abc').digest('base64'));
  assert.equal(await render('=$hash("md5", "00ff10", "hex", "hex")', {}), createHash('md5').update(Buffer.from('00ff10', 'hex')).digest('hex'));
  await assert.rejects(render('=$hash("crc32", "abc")', {}), /unknown digest/);
  for (const algorithm of ['sha1', 'sha384', 'sha512']) {
    assert.equal(await render('=$hmac("key-1", "text", "base64", "utf8", algorithm)', { algorithm }), createHmac(algorithm, 'key-1').update('text').digest('base64'));
  }
  // A signature over bytes that are not text: a path followed by a digest, with a key given in base64.
  const key64 = Buffer.from('00112233445566778899aabbccddeeff', 'hex').toString('base64');
  const signedBytes = Buffer.concat([Buffer.from('/0/private/Balance'), createHash('sha256').update('1616492376594nonce=1616492376594').digest()]);
  assert.equal(
    await render('=$hmac(key, $hex(path) & $sha256(nonce & body), "base64", "base64", "sha512", "hex")', { key: key64, path: '/0/private/Balance', nonce: '1616492376594', body: 'nonce=1616492376594' }),
    createHmac('sha512', Buffer.from(key64, 'base64')).update(signedBytes).digest('base64'),
  );
  assert.equal(await render('=$hmac("key-1", "text")', {}), createHmac('sha256', 'key-1').update('text').digest('hex'), 'SHA-256 when nothing is named');
  await assert.rejects(render('=$hmac("key-1", "text", "hex", "utf8", "md5")', {}), /cannot sign with "md5"/);
  // A shared secret that is bytes is given in base64, in either alphabet, with or without padding.
  const bytes = Buffer.from('fbff00010203fafbfcfdfeff10203040', 'hex');
  for (const k of [bytes.toString('base64'), bytes.toString('base64url')]) {
    const signed = await render('=$jwt({ "sub": "a" }, { "kty": "oct", "k": key }, { "alg": "HS256" })', { key: k });
    const [h, b, s] = signed.split('.');
    assert.equal(s, createHmac('sha256', bytes).update(`${h}.${b}`).digest('base64url'));
  }
  await assert.rejects(render('=$jwt({ "sub": "a" }, { "kty": "oct", "k": "not base64 !" }, { "alg": "HS256" })', {}), /base64 text/);
  await assert.rejects(render('=$jwt({ "sub": "a" }, "shared-secret-value", { "alg": "none" })', {}), /RS256, ES256 or HS256/);
});

test('the acceptance test: rules that forbid a pair, and removal after the access ended by itself', async (t) => {
  // One permission for each request: the pair check gives the other permission in place of the approved one.
  const single = clone(notes);
  single.rules = [{ require: '=$count(permissions) = 1', message: 'Ask for one permission at a time.' }];
  const service = await startNotes({});
  t.after(() => service.close());
  const connection = { origin: service.origin, admin_token: service.adminToken };
  const report = await testDescription({ description: single, connection, parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } });
  const inPlace = report.checks.filter((check) => check.name.includes('given in place of'));
  assert.equal(inPlace.length, 2, JSON.stringify(report.checks.map((check) => check.name)));
  assert.ok(inPlace.every((check) => check.ok && !check.skipped), JSON.stringify(inPlace));
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));

  // Expiry outside the limits is refused before anything is granted, and a revoke that cannot run after the end fails the test.
  const limited = clone(notes);
  limited.limits = { min_ttl: 30, max_ttl: 3600 };
  const outside = await testDescription({ description: limited, connection, parameters: { notebook: 'ops' }, expiry: 5 });
  assert.ok(outside.checks.some((check) => !check.ok && /5 seconds is outside the limits/.test(check.detail ?? '')), JSON.stringify(outside.checks.slice(-3)));

  const brittle = clone(notes);
  brittle.limits = { min_ttl: 1, max_ttl: 3600 };
  brittle.procedures.revoke.at(-1).expect = [404]; // a revoke that does not accept the answer it gets
  const ended = await testDescription({ description: brittle, connection, parameters: { notebook: 'ops' }, expiry: 1 });
  const after = ended.checks.find((check) => check.name === 'revoke after the access ended by itself');
  assert.ok(after && !after.ok && /revoke must also work when the credential is already gone/.test(after.detail), JSON.stringify(ended.checks.slice(-3)));
  const sound = clone(notes);
  sound.limits = { min_ttl: 1, max_ttl: 3600 };
  const fine = await testDescription({ description: sound, connection, parameters: { notebook: 'ops' }, expiry: 1 });
  assert.ok(fine.checks.find((check) => check.name === 'revoke after the access ended by itself')?.ok, JSON.stringify(fine.checks.slice(-3)));
});

test('closing a session never signs in again and earlier session secrets stay private', async () => {
  const description = minimal();
  description.connection.authentication = { type: 'http', headers: { authorization: 'Bearer {session.token}' } };
  description.connection.session = [{ id: 'login', http: { path: '/login', auth: 'none' }, secret: { token: '=response.body.token' } }];
  description.connection.session_end = [{ id: 'logout', http: { path: '/logout', auth: 'connection' } }];
  let signedIn = 0;
  let closed = 0;
  const fetch = async (url) => {
    const { pathname } = new URL(url);
    if (pathname === '/login') return Response.json({ token: `session-secret-${++signedIn}` });
    if (pathname === '/logout') {
      closed += 1;
      return new Response(null, { status: 401 });
    }
    if (signedIn === 1) return new Response(null, { status: 401 });
    return Response.json({ token: 'session-secret-1' });
  };
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch });
  const request = asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]);
  await assert.rejects(handler.grant({ id: 'grant-relogin-0001', request, expires: soon() }), /a secret of the session/);
  assert.equal(closed, 1);
  assert.equal(signedIn, 2);
});

test('a verbose observation redacts secrets before shortening the answer', async () => {
  const description = minimal();
  description.permissions[0].entitlements = ['thing:read'];
  description.procedures.observe = [{ id: 'read', http: { path: '/read' }, entitlements: '=response.body.rights' }];
  const token = 'secret-token-0123456789-do-not-log';
  const events = [];
  const { fetch } = recorded({
    'POST /tokens/alpha': { body: { token } },
    'GET /read': { body: { pad: 'x'.repeat(1465), token, rights: ['thing:read'] } },
  });
  const handler = await describedService({ description, connection: { origin: 'https://svc.example', user: 'admin', password: 'password-1' }, fetch, log: (event) => events.push(event) });
  await handler.grant({ id: 'grant-log-0001', request: asked([{ id: 'thing.read', parameters: { thing: 'alpha' } }]), expires: soon() });
  const { answer } = events.find((event) => event.step === 'read');
  assert.match(answer, /"token":"\*\*\*"/);
  assert.doesNotMatch(answer, /secret-token/);
});
