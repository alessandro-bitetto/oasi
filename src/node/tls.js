// Calls to a service whose certificates are signed by an authority of its own. The owner supplies that
// authority once, as PEM text, and it is trusted for this service next to the public ones.

import https from 'node:https';
import tls from 'node:tls';

const LIMIT = 16 * 1024 * 1024;

/**
 * A fetch that also trusts the certificate authorities in `pem`. It covers what procedures and
 * credential holders need: one request, one answer read whole, no redirect followed.
 * @param {string} pem One or more PEM certificates.
 * @returns {typeof fetch}
 */
export function trusting(pem) {
  if (typeof pem !== 'string' || !pem.includes('-----BEGIN CERTIFICATE-----')) throw new TypeError('a certificate authority is given as PEM text');
  const ca = [...tls.rootCertificates, pem];
  return (input, init = {}) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.protocol !== 'https:') return fetch(url, init);
    return new Promise((resolve, reject) => {
      const headers = Object.fromEntries(new Headers(init.headers ?? {}));
      headers['accept-encoding'] = 'identity';
      const body = init.body === undefined || init.body === null ? undefined : Buffer.from(typeof init.body === 'string' ? init.body : String(init.body));
      if (body) headers['content-length'] = String(body.length);
      const method = String(init.method ?? 'GET').toUpperCase();
      const request = https.request(url, { method, headers, ca, signal: init.signal }, (response) => {
        const chunks = [];
        let size = 0;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size > LIMIT) request.destroy(new Error('the answer is too large'));
          else chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => {
          const answered = new Headers();
          for (const [name, value] of Object.entries(response.headers)) for (const one of [].concat(value ?? [])) answered.append(name, one);
          const status = response.statusCode ?? 502;
          const empty = method === 'HEAD' || [204, 205, 304].includes(status) || status < 200;
          resolve(new Response(empty ? null : Buffer.concat(chunks), { status: status < 200 ? 502 : status, headers: answered }));
        });
      });
      request.on('error', (error) => reject(new TypeError('fetch failed', { cause: error })));
      request.end(body);
    });
  };
}

/** The fetch for one credential: the usual one, or one that trusts the authority the credential names. */
export const fetchFor = (credential, fetchImpl = globalThis.fetch) => (typeof credential?.ca === 'string' && credential.ca ? trusting(credential.ca) : fetchImpl);
