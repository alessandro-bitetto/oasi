// Notes: a small HTTP service with its own API keys and scopes. It knows nothing about OASI.
// It stands in for "any service with an administration API" in the examples and tests.
//
//   POST   /admin/keys            { name, scopes, expires_at, secret_ttl? }  ->  201 { id, secret, scopes, expires_at, secret_expires? }
//   GET    /admin/keys            list of keys, without secrets
//   GET    /admin/keys/:id        one key
//   POST   /admin/keys/:id/rotate { secret_ttl }  ->  200 with a new secret; the old one stops working
//   DELETE /admin/keys/:id        204
//   GET    /notebooks/:id/notes   needs scope notes:read:<id>
//   POST   /notebooks/:id/notes   needs scope notes:write:<id>   (?dry_run=1 checks the right and stores nothing)
//
// `extra` lets another module add routes to the same server: see native.js.

import http from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';

/**
 * @param {object} [options]
 * @param {string} [options.adminToken]
 * @param {number} [options.port]
 * @param {'excess'|'less'|'hidden'} [options.fault] Misbehave on purpose, to show what verification catches:
 *   "excess" adds a scope nobody asked for, "less" drops one, "hidden" lets every key write without listing it.
 */
export function startNotes({ adminToken = randomBytes(18).toString('base64url'), port = 0, fault, extra } = {}) {
  const keys = new Map();
  const notebooks = new Map([
    ['ops', [{ id: 1, text: 'Rotate the staging certificates' }]],
    ['finance', [{ id: 1, text: 'Q4 forecast draft' }]],
  ]);

  const json = (response, status, body) => {
    const payload = body === undefined ? '' : JSON.stringify(body);
    response.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) });
    response.end(payload);
  };
  const bearer = (request) => /^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1];
  const read = async (request) => {
    let raw = '';
    for await (const chunk of request) raw += chunk;
    return raw ? JSON.parse(raw) : {};
  };
  const publicKey = ({ secret, hidden, ...rest }) => rest;
  const keyOf = (request) => {
    const secret = bearer(request);
    const key = [...keys.values()].find((candidate) => candidate.secret === secret);
    if (!key) return undefined;
    if (key.expires_at && Date.parse(key.expires_at) <= Date.now()) return undefined;
    if (key.secret_expires && key.secret_expires <= Date.now() / 1000) return undefined;
    return key;
  };

  const createKey = ({ name, scopes, expires_at: expiresAt }) => {
    const key = { id: randomUUID(), name: String(name ?? ''), scopes: [...new Set(scopes)], expires_at: expiresAt ?? null, secret: `nk_${randomBytes(24).toString('base64url')}`, hidden: false };
    keys.set(key.id, key);
    return key;
  };

  const server = http.createServer(async (request, response) => {
    try {
      if (extra && (await extra(request, response))) return undefined;
      const url = new URL(request.url, 'http://local');
      const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
      if (parts[0] === 'admin') {
        if (bearer(request) !== adminToken) return json(response, 401, { error: 'admin token required' });
        if (parts[1] !== 'keys') return json(response, 404, { error: 'not found' });
        if (request.method === 'POST' && parts.length === 2) {
          const body = await read(request);
          if (!Array.isArray(body.scopes) || body.scopes.some((scope) => !/^notes:(read|write):[a-z0-9-]+$/.test(scope))) {
            return json(response, 422, { error: 'scopes must look like notes:read:<notebook>' });
          }
          let scopes = [...new Set(body.scopes)];
          if (fault === 'excess') scopes.push('notes:write:finance');
          if (fault === 'less') scopes = scopes.slice(1);
          const key = { id: randomUUID(), name: String(body.name ?? ''), scopes, expires_at: body.expires_at ?? null, secret: `nk_${randomBytes(24).toString('base64url')}`, hidden: fault === 'hidden' };
          if (Number.isInteger(body.secret_ttl)) key.secret_expires = Math.floor(Date.now() / 1000) + body.secret_ttl;
          keys.set(key.id, key);
          return json(response, 201, { ...publicKey(key), secret: key.secret });
        }
        if (request.method === 'GET' && parts.length === 2) return json(response, 200, [...keys.values()].map(publicKey));
        const key = keys.get(parts[2]);
        if (!key) return json(response, 404, { error: 'no such key' });
        if (request.method === 'GET') return json(response, 200, publicKey(key));
        if (request.method === 'POST' && parts[3] === 'rotate') {
          const body = await read(request);
          key.secret = `nk_${randomBytes(24).toString('base64url')}`;
          if (Number.isInteger(body.secret_ttl)) key.secret_expires = Math.floor(Date.now() / 1000) + body.secret_ttl;
          return json(response, 200, { ...publicKey(key), secret: key.secret });
        }
        if (request.method === 'DELETE') {
          keys.delete(key.id);
          return json(response, 204);
        }
        return json(response, 405, { error: 'method not allowed' });
      }
      if (parts[0] === 'notebooks' && parts[2] === 'notes' && parts.length === 3) {
        const key = keyOf(request);
        if (!key) return json(response, 401, { error: 'a valid key is required' });
        const notes = notebooks.get(parts[1]);
        const can = (action) => key.scopes.includes(`notes:${action}:${parts[1]}`) || (action === 'write' && key.hidden);
        if (request.method === 'GET') {
          if (!can('read')) return json(response, 403, { error: 'this key cannot read that notebook' });
          return notes ? json(response, 200, notes) : json(response, 404, { error: 'no such notebook' });
        }
        if (request.method === 'POST') {
          if (!can('write')) return json(response, 403, { error: 'this key cannot write to that notebook' });
          if (!notes) return json(response, 404, { error: 'no such notebook' });
          if (url.searchParams.get('dry_run') === '1') return json(response, 204);
          const note = { id: notes.length + 1, text: String((await read(request)).text ?? '') };
          notes.push(note);
          return json(response, 201, note);
        }
      }
      return json(response, 404, { error: 'not found' });
    } catch (error) {
      return json(response, 400, { error: error.message });
    }
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      resolve({
        origin: `http://127.0.0.1:${server.address().port}`,
        adminToken,
        keys,
        createKey,
        close: () => new Promise((done) => (server.closeAllConnections?.(), server.close(() => done()))),
      });
    });
  });
}
