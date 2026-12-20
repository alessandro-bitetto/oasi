// Signature Version 4 request signing (the scheme of S3 compatible and many cloud APIs). Web Crypto only.

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();

const hex = (buffer) => [...new Uint8Array(buffer)].map((byte) => byte.toString(16).padStart(2, '0')).join('');

async function hmac(key, data) {
  const raw = typeof key === 'string' ? utf8.encode(key) : key;
  const imported = await subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', imported, utf8.encode(data)));
}

const sha256hex = async (data) => hex(await subtle.digest('SHA-256', utf8.encode(data)));

// RFC 3986 unreserved characters stay, everything else is percent encoded.
const strict = (value) => encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/**
 * Sign a request in place.
 * @param {{access_key_id: string, secret_access_key: string, session_token?: string, region: string, service: string}} credential
 * @param {{method: string, url: URL, headers: Headers, body?: string}} request
 * @param {Date} [now]
 */
export async function signV4(credential, request, now = new Date()) {
  const { access_key_id: accessKey, secret_access_key: secret, session_token: token, region, service } = credential;
  if (!accessKey || !secret || !region || !service) throw new Error('a "sigv4" credential needs access_key_id, secret_access_key, region and service');
  const stamp = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const date = stamp.slice(0, 8);
  const payloadHash = await sha256hex(request.body ?? '');
  request.headers.set('host', request.url.host);
  request.headers.set('x-amz-date', stamp);
  if (token) request.headers.set('x-amz-security-token', token);
  if (service === 's3') request.headers.set('x-amz-content-sha256', payloadHash);

  const signed = [...request.headers.keys()]
    .map((name) => name.toLowerCase())
    .filter((name) => name === 'host' || name === 'content-type' || name.startsWith('x-amz-'))
    .sort();
  const canonicalHeaders = signed.map((name) => `${name}:${request.headers.get(name).trim().replace(/\s+/g, ' ')}\n`).join('');
  // S3 signs the path as sent. Every other service signs it encoded once more.
  const path = request.url.pathname
    .split('/')
    .map((segment) => (service === 's3' ? segment : strict(segment)))
    .join('/');
  const query = [...request.url.searchParams.entries()]
    .map(([name, value]) => [strict(name), strict(value)])
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
    .map(([name, value]) => `${name}=${value}`)
    .join('&');
  const canonical = [request.method, path || '/', query, canonicalHeaders, signed.join(';'), payloadHash].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', stamp, scope, await sha256hex(canonical)].join('\n');
  let key = await hmac(`AWS4${secret}`, date);
  for (const part of [region, service, 'aws4_request']) key = await hmac(key, part);
  const signature = hex(await hmac(key, toSign));
  request.headers.set('authorization', `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signed.join(';')}, Signature=${signature}`);
  // fetch sets Host itself and refuses to have it set by hand.
  request.headers.delete('host');
  return request;
}
