import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Client, withCredential } from '../src/index.js';
import { checkDescription } from '../src/description/index.js';
import { freePort, listen, GenericAuthority, ownerConsole } from '../src/node/index.js';

// A service where access is given by the account owner on the service's own consent page:
// the authorization code flow with a registered client and PKCE.
function startConsentService({ clientId, clientSecret, widen = false }) {
  const codes = new Map();
  const tokens = new Map();
  const json = (response, status, body) => (response.writeHead(status, { 'content-type': 'application/json' }), response.end(JSON.stringify(body)));
  const form = async (request) => {
    let raw = '';
    for await (const chunk of request) raw += chunk;
    return Object.fromEntries(new URLSearchParams(raw));
  };
  const server = http.createServer(async (request, response) => {
    const url = new URL(request.url, 'http://local');
    if (url.pathname === '/authorize') {
      if (url.searchParams.get('client_id') !== clientId) return json(response, 400, { error: 'unknown client' });
      // The owner would see a consent page here. This one says yes at once.
      const code = randomBytes(12).toString('hex');
      const scope = url.searchParams.get('scope') + (widen ? ' files.delete' : '');
      codes.set(code, { scope, challenge: url.searchParams.get('code_challenge'), redirect: url.searchParams.get('redirect_uri') });
      const back = new URL(url.searchParams.get('redirect_uri'));
      back.searchParams.set('code', code);
      back.searchParams.set('state', url.searchParams.get('state'));
      response.writeHead(302, { location: back.toString() });
      return response.end();
    }
    if (url.pathname === '/token' && request.method === 'POST') {
      const body = await form(request);
      const code = codes.get(body.code);
      const { createHash } = await import('node:crypto');
      if (!code || body.client_id !== clientId || body.client_secret !== clientSecret) return json(response, 400, { error: 'invalid_grant' });
      if (createHash('sha256').update(body.code_verifier ?? '').digest('base64url') !== code.challenge) return json(response, 400, { error: 'bad verifier' });
      codes.delete(body.code);
      const token = `at_${randomBytes(16).toString('hex')}`;
      tokens.set(token, code.scope);
      return json(response, 200, { access_token: token, token_type: 'Bearer', scope: code.scope, expires_in: 3600 });
    }
    if (url.pathname === '/revoke' && request.method === 'POST') {
      tokens.delete((await form(request)).token);
      return json(response, 200, {});
    }
    const scope = tokens.get(/^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1]);
    if (url.pathname === '/tokeninfo') return scope ? json(response, 200, { scope }) : json(response, 401, {});
    if (url.pathname === '/files') {
      if (!scope) return json(response, 401, {});
      return scope.split(' ').includes('files.read') ? json(response, 200, [{ name: 'report.pdf' }]) : json(response, 403, {});
    }
    return json(response, 404, {});
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ origin: `http://127.0.0.1:${server.address().port}`, tokens, close: () => new Promise((done) => (server.closeAllConnections(), server.close(done))) })));
}

const description = {
  oasi: '0.0.1-draft',
  type: 'service',
  service: '{connection.origin}',
  name: 'Files',
  permissions: [
    { id: 'files.read', description: 'List and read the files of the account.', native: { scope: 'files.read' }, entitlements: ['files.read'], probe: { http: { path: '/files' }, allowed: [200], refused: [403] } },
    { id: 'files.delete', description: 'Delete files of the account.', native: { scope: 'files.delete' }, entitlements: ['files.delete'] },
  ],
  limits: { max_ttl: 3600 },
  guarantees: { expiry: 'service', observation: 'service' },
  credential: { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
  connection: {
    inputs: {
      origin: { description: 'Base URL of the service' },
      client_id: { description: 'Client id of the application registered for this Authority' },
      client_secret: { description: 'Its client secret', secret: true },
    },
    origins: ['{connection.origin}'],
    authentication: { type: 'none' },
    requires: 'An application registered at the service with this Authority\'s callback address.',
  },
  procedures: {
    grant: [
      { id: 'prepare', generate: { verifier: { bytes: 32 } }, save: { scope: "=$join(permissions.native.scope, ' ')", challenge: "=$sha256(secret.verifier, 'base64url')" } },
      {
        id: 'consent',
        redirect: {
          title: 'Allow this access at Files',
          url: '{connection.origin}/authorize?response_type=code&client_id={connection.client_id|url}&redirect_uri={grant.callback|url}&state={callback.state|url}&scope={state.scope|url}&code_challenge_method=S256&code_challenge={state.challenge}',
        },
        expect: '=$exists(response.query.code)',
        secret: { code: '=response.query.code' },
      },
      {
        id: 'token',
        http: { method: 'POST', path: '/token', auth: 'none', form: { grant_type: 'authorization_code', code: '{secret.code}', code_verifier: '{secret.verifier}', client_id: '{connection.client_id}', client_secret: '{connection.client_secret}', redirect_uri: '{grant.callback}' } },
        secret: { token: '=response.body.access_token' },
      },
    ],
    observe: [{ id: 'tokeninfo', http: { path: '/tokeninfo', auth: 'credential' }, entitlements: "=$split(response.body.scope, ' ')" }],
    revoke: [{ id: 'revoke', if: '=$exists(secret.token)', http: { method: 'POST', path: '/revoke', auth: 'none', form: { token: '{secret.token}' } } }],
  },
};

async function setup(t, options = {}) {
  const service = await startConsentService({ clientId: 'authority-app', clientSecret: 's3cr3t-value', ...options });
  const directory = await mkdtemp(join(tmpdir(), 'oasi-redirect-'));
  const url = `http://127.0.0.1:${await freePort()}`;
  const generic = await GenericAuthority.open({ directory, url });
  const server = await listen(generic.authority, { sweepEvery: 0, fallback: ownerConsole(generic) });
  t.after(async () => (await server.close(), await service.close(), await rm(directory, { recursive: true, force: true })));
  await generic.connect(description, { origin: service.origin, client_id: 'authority-app', client_secret: 's3cr3t-value' });
  const handle = await (await Client.create()).authority(url);
  const exchange = await handle.request({ service: service.origin, permissions: [{ id: 'files.read' }], purpose: 'Read the report', ttl: 600, subject: 'reader' });
  const until = async (read) => { for (let i = 0; i < 200; i++) { const value = await read(); if (value) return value; await new Promise((resolve) => setTimeout(resolve, 20)); } throw new Error('timed out'); };
  const waiting = await until(async () => (await generic.waiting()).approvals[0]);
  await generic.approve(waiting.id);
  // The owner's browser: open the link the console shows, let the service send it back.
  const task = await until(async () => (await generic.waiting()).tasks[0]);
  assert.equal(task.browser, true);
  assert.equal(new URL(task.url).origin, service.origin);
  const consent = await fetch(task.url, { redirect: 'manual' });
  assert.equal(consent.status, 302);
  const back = await fetch(consent.headers.get('location'));
  assert.equal(back.status, 200);
  assert.match(await back.text(), /You can close this page/);
  await exchange.wait({ timeout: 5, interval: 0.05 });
  return { service, exchange, generic, url, back: consent.headers.get('location') };
}

test('a grant that needs the owner in a browser at the service', async (t) => {
  assert.deepEqual(checkDescription(description).errors, []);
  const { service, exchange, back } = await setup(t);
  assert.equal(exchange.status, 'granted', exchange.decision.reason);
  assert.deepEqual(exchange.decision.grant.evidence.entitlements, ['files.read']);
  const call = withCredential(await exchange.credential());
  assert.equal((await call(`${service.origin}/files`)).status, 200);
  assert.equal((await fetch(back)).status, 404, 'an answer is accepted once');
  await exchange.revoke();
  assert.equal((await call(`${service.origin}/files`)).status, 401);
  assert.equal(service.tokens.size, 0);
});

test('consent that comes back wider than what was approved is not handed over', async (t) => {
  const { service, exchange } = await setup(t, { widen: true });
  assert.equal(exchange.status, 'failed');
  assert.match(exchange.decision.reason, /gave more than was asked: files\.delete/);
  assert.equal(service.tokens.size, 0, 'the token was revoked at the service');
});
