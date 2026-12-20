// HTTP transport for an Authority, on Node's built-in server.
//
//   GET  {authority}                      metadata (JSON)
//   GET  {authority}/services/{service}   one service description (JSON)
//   POST {authority}                      one signed message in, one signed message out (application/jose)
//   GET  /.well-known/oasi                the description of the service at this origin, when given

import http from 'node:http';
import net from 'node:net';
import { OasiError } from '../messages.js';

const LIMIT = 256 * 1024;

function send(response, status, body, type) {
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  response.writeHead(status, {
    'content-type': type,
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
  });
  response.end(payload);
}

function problem(response, error) {
  const known = error instanceof OasiError;
  send(response, known ? error.status : 500, { error: known ? error.code : 'internal', message: known ? error.message : 'internal error' }, 'application/json');
}

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > LIMIT) throw new OasiError('invalid_message', 'message too large', 413);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Build the request handler for an Authority. Use it with any Node HTTP server or framework.
 * @param {import('../authority.js').Authority} authority
 * @param {object} [options]
 * @param {() => object} [options.wellKnown] Returns the description served at /.well-known/oasi.
 * @param {(request: http.IncomingMessage, response: http.ServerResponse) => boolean | Promise<boolean>} [options.fallback]
 *   Called for every other path. Return true when it answered.
 */
export function handler(authority, { wellKnown, fallback } = {}) {
  return async (request, response) => {
    try {
      const url = new URL(request.url, 'http://local');
      const base = new URL(authority.url).pathname.replace(/\/+$/, '');
      const path = url.pathname.replace(/\/+$/, '');
      if (request.method === 'OPTIONS') {
        response.writeHead(204, {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET, POST',
          'access-control-allow-headers': 'content-type, accept',
          'access-control-max-age': '600',
        });
        return response.end();
      }
      if (request.method === 'GET' && wellKnown && path === '/.well-known/oasi') {
        return send(response, 200, wellKnown(), 'application/json');
      }
      if (request.method === 'GET' && path === base) return send(response, 200, await authority.metadata(), 'application/json');
      if (request.method === 'GET' && path.startsWith(`${base}/services/`)) {
        const service = decodeURIComponent(path.slice(`${base}/services/`.length));
        const description = authority.description(service);
        if (!description) throw new OasiError('unknown_service', `no service ${service} at this Authority`, 404);
        return send(response, 200, description, 'application/json');
      }
      if (request.method === 'POST' && path === base) {
        const type = String(request.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
        if (type !== 'application/jose') throw new OasiError('invalid_message', 'send one signed message with content-type application/jose', 415);
        const answer = await authority.receive(await readBody(request));
        return send(response, 200, answer, 'application/jose');
      }
      if (fallback && (await fallback(request, response))) return undefined;
      throw new OasiError('not_found', 'nothing here', 404);
    } catch (error) {
      if (!response.headersSent) problem(response, error);
      else response.end();
      return undefined;
    }
  };
}

/** A free TCP port on the loopback interface. */
export function freePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, host, () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

/**
 * Serve an Authority. Resolves once the server listens.
 * @returns {Promise<{server: http.Server, close: () => Promise<void>}>}
 */
export function listen(authority, { port, host = '127.0.0.1', sweepEvery = 15, auditEvery = 600, ...options } = {}) {
  const server = http.createServer(handler(authority, options));
  const timer = sweepEvery > 0 ? setInterval(() => authority.sweep().catch(() => {}), sweepEvery * 1000) : undefined;
  timer?.unref();
  const auditor = sweepEvery > 0 && auditEvery > 0 ? setInterval(() => authority.audit().catch(() => {}), auditEvery * 1000) : undefined;
  auditor?.unref();
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port ?? Number(new URL(authority.url).port), host, () => {
      resolve({
        server,
        close: () =>
          new Promise((done) => {
            clearInterval(timer);
            clearInterval(auditor);
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}
