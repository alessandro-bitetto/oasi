// Functions available in description expressions, on top of JSONata's own.
// All of them are pure: text in, text out. None can reach the network, the clock aside ($now, $millis are JSONata's).
//
//   $sha256(text [, encoding [, textEncoding]])     digest
//   $hash(algorithm, text [, encoding [, textEncoding]])   digest by name: sha256, sha384, sha512, sha1, md5
//   $hmac(key, text [, encoding [, keyEncoding [, algorithm [, textEncoding]]]])   HMAC, with SHA-256 unless another is named
//   $pbkdf2(password, salt, iterations, bytes [, encoding [, saltEncoding]])   PBKDF2 with HMAC-SHA-256
//   $base64url(text)   $base64urldecode(text)
//   $link(header [, relation])              the address a Link header gives for a relation, "next" unless named
//   $hex(text)                              UTF-8 bytes as hexadecimal
//   $jwt(claims, key [, header])            a signed JWT: RS256 with an RSA private key (PEM), ES256 with a P-256 one (PEM or JWK)
//   $unix()                                 seconds since 1970
//
// encoding is "hex" (default), "base64" or "base64url". textEncoding, keyEncoding and saltEncoding say how
// that argument is to be read: "utf8" (default), "hex" or "base64". They let one result feed the next.

import { b64u, unb64u } from '../jose.js';

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();

const toHex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')), (c) => c.charCodeAt(0));
const fromHex = (value) => Uint8Array.from(value.match(/../g) ?? [], (pair) => parseInt(pair, 16));

function encode(bytes, encoding = 'hex') {
  if (encoding === 'hex') return toHex(bytes);
  if (encoding === 'base64') return toBase64(bytes);
  if (encoding === 'base64url') return b64u(bytes);
  throw new Error(`unknown encoding "${encoding}": use hex, base64 or base64url`);
}

// A shared secret that is bytes and not text, as a JWK gives it: base64url, and plain base64 is read too.
function sharedBytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/_-]+=*$/.test(value.replace(/\s+/g, ''))) throw new Error('$jwt needs the bytes of a shared secret as base64 text in "k"');
  return fromBase64(value.replace(/=+$/, ''));
}

// The digests a service may ask for. The older two are here because services still sign with them.
const DIGESTS = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
const digestName = (algorithm) => String(algorithm).toLowerCase().replace(/[-_]/g, '');

// MD5, which Web Crypto does not have, for the services that still want the digest of a body.
const MD5_SHIFTS = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const MD5_SINES = Uint32Array.from({ length: 64 }, (unused, index) => Math.floor(Math.abs(Math.sin(index + 1)) * 2 ** 32));
function md5(bytes) {
  const padded = new Uint8Array((((bytes.length + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (bytes.length * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(bytes.length / 0x20000000), true);
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let offset = 0; offset < padded.length; offset += 64) {
    let [a, b, c, d] = state;
    for (let round = 0; round < 64; round++) {
      let mixed;
      let word;
      if (round < 16) [mixed, word] = [(b & c) | (~b & d), round];
      else if (round < 32) [mixed, word] = [(d & b) | (~d & c), (5 * round + 1) % 16];
      else if (round < 48) [mixed, word] = [b ^ c ^ d, (3 * round + 5) % 16];
      else [mixed, word] = [c ^ (b | ~d), (7 * round) % 16];
      const sum = (a + mixed + MD5_SINES[round] + view.getUint32(offset + 4 * word, true)) >>> 0;
      const shift = MD5_SHIFTS[(round >> 4) * 4 + (round % 4)];
      [a, d, c, b] = [d, c, b, (b + ((sum << shift) | (sum >>> (32 - shift)))) >>> 0];
    }
    [a, b, c, d].forEach((value, index) => {
      state[index] = (state[index] + value) >>> 0;
    });
  }
  const out = new Uint8Array(16);
  state.forEach((value, index) => new DataView(out.buffer).setUint32(index * 4, value, true));
  return out;
}

async function digest(algorithm, bytes) {
  const name = digestName(algorithm);
  if (name === 'md5') return md5(bytes);
  if (!DIGESTS[name]) throw new Error(`unknown digest "${algorithm}": use sha256, sha384, sha512, sha1 or md5`);
  return new Uint8Array(await subtle.digest(DIGESTS[name], bytes));
}

function decodeKey(key, encoding = 'utf8') {
  if (encoding === 'utf8') return utf8.encode(key);
  if (encoding === 'hex') return fromHex(key);
  if (encoding === 'base64' || encoding === 'base64url') return fromBase64(key);
  throw new Error(`unknown key encoding "${encoding}": use utf8, hex or base64`);
}

// DER helpers, enough to wrap a PKCS#1 RSA key into PKCS#8, which is what Web Crypto imports.
function derLength(length) {
  if (length < 128) return [length];
  const bytes = [];
  for (let rest = length; rest > 0; rest >>= 8) bytes.unshift(rest & 255);
  return [128 | bytes.length, ...bytes];
}
const der = (tag, content) => Uint8Array.from([tag, ...derLength(content.length), ...content]);
const RSA_ALGORITHM = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

async function signingKey(key) {
  if (key !== null && typeof key === 'object') {
    if (key.kty === 'EC') return { alg: 'ES256', key: await subtle.importKey('jwk', key, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
    if (key.kty === 'RSA') return { alg: 'RS256', key: await subtle.importKey('jwk', key, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']) };
    throw new Error('$jwt needs an RSA or P-256 private key');
  }
  const pem = /-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/.exec(String(key).replace(/\\n/g, '\n'));
  if (!pem) throw new Error('$jwt needs a private key in PEM form or as a JWK, or a shared secret with the header {"alg": "HS256"}');
  let bytes = fromBase64(pem[2]);
  if (pem[1] === 'RSA PRIVATE KEY') bytes = der(0x30, [0x02, 0x01, 0x00, ...RSA_ALGORITHM, ...der(0x04, bytes)]);
  else if (pem[1] !== 'PRIVATE KEY') throw new Error(`$jwt cannot read a "${pem[1]}" key: use PKCS#8 ("PRIVATE KEY") or "RSA PRIVATE KEY"`);
  try {
    return { alg: 'RS256', key: await subtle.importKey('pkcs8', bytes, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']) };
  } catch {
    try {
      return { alg: 'ES256', key: await subtle.importKey('pkcs8', bytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
    } catch {
      throw new Error('$jwt could not read the private key: the PEM text does not hold a real RSA or P-256 key. A made up text between the BEGIN and END lines is not a key: also where nothing is sent anywhere, as in a rehearsal, the key must be a real one, made for the purpose');
    }
  }
}

export const FUNCTIONS = {
  sha256: {
    signature: '<s-s?s?:s>',
    run: async (value, encoding, textEncoding) => encode(new Uint8Array(await subtle.digest('SHA-256', decodeKey(value, textEncoding))), encoding),
  },
  pbkdf2: {
    signature: '<ssnns?s?:s>',
    run: async (password, salt, iterations, bytes, encoding, saltEncoding) => {
      if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1_000_000) throw new Error('$pbkdf2 takes 1 to 1000000 iterations');
      if (!Number.isInteger(bytes) || bytes < 1 || bytes > 64) throw new Error('$pbkdf2 gives 1 to 64 bytes');
      const key = await subtle.importKey('raw', utf8.encode(password), 'PBKDF2', false, ['deriveBits']);
      const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: decodeKey(salt, saltEncoding), iterations }, key, bytes * 8);
      return encode(new Uint8Array(bits), encoding);
    },
  },
  hash: {
    signature: '<ss-s?s?:s>',
    run: async (algorithm, value, encoding, textEncoding) => encode(await digest(algorithm, decodeKey(value, textEncoding)), encoding),
  },
  hmac: {
    signature: '<ss-s?s?s?s?:s>',
    run: async (key, value, encoding, keyEncoding, algorithm, textEncoding) => {
      const hash = DIGESTS[digestName(algorithm ?? 'sha256')];
      if (!hash) throw new Error(`$hmac cannot sign with "${algorithm}": use sha256, sha384, sha512 or sha1`);
      const imported = await subtle.importKey('raw', decodeKey(key, keyEncoding), { name: 'HMAC', hash }, false, ['sign']);
      return encode(new Uint8Array(await subtle.sign('HMAC', imported, decodeKey(value, textEncoding))), encoding);
    },
  },
  // The target of one relation in a Link header (RFC 8288): where the following page is, for a service that says it there.
  link: {
    signature: '<s?s?:s>',
    run: (header, relation = 'next') => {
      for (const [, target, parameters] of String(header ?? '').matchAll(/<([^>]*)>((?:\s*;\s*[^;,=\s]+(?:\s*=\s*(?:"[^"]*"|[^;,]*))?)*)/g)) {
        for (const [, name, quoted, plain] of parameters.matchAll(/;\s*([^;,=\s]+)\s*(?:=\s*(?:"([^"]*)"|([^;,]*)))?/g)) {
          if (name.toLowerCase() === 'rel' && (quoted ?? plain ?? '').trim().toLowerCase().split(/\s+/).includes(String(relation).toLowerCase())) return target.trim();
        }
      }
      return undefined;
    },
  },
  base64url: { signature: '<s-:s>', run: (value) => b64u(utf8.encode(value)) },
  base64urldecode: { signature: '<s-:s>', run: (value) => new TextDecoder().decode(unb64u(value)) },
  hex: { signature: '<s-:s>', run: (value) => toHex(utf8.encode(value)) },
  unix: { signature: '<:n>', run: () => Math.floor(Date.now() / 1000) },
  // JSON text to a value. Text from a service is data: there is no way to run it.
  parseJson: {
    signature: '<s-:x>',
    run: (text) => {
      try {
        return JSON.parse(text);
      } catch {
        throw new Error('$parseJson was given text that is not JSON');
      }
    },
  },
  // What a signed token says, without the signature that makes it a credential: its claims can be
  // reported and compared, and the token cannot be put together again from them.
  jwtClaims: {
    signature: '<s-:o>',
    run: (token) => {
      const parts = String(token).split('.');
      try {
        if (parts.length !== 3) throw new Error('parts');
        const claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(unb64u(parts[1])));
        if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) throw new Error('claims');
        return claims;
      } catch {
        throw new Error('$jwtClaims was given text that is not a signed token with JSON claims');
      }
    },
  },
  // Lists inside lists, to any depth, as one flat list.
  flatten: { signature: '<x-:a>', run: (value) => (Array.isArray(value) ? value.flat(Infinity) : value === undefined ? [] : [value]) },
  jwt: {
    signature: '<o(so)o?:s>',
    run: async (claims, key, header) => {
      const { alg: wanted, ...rest } = header ?? {};
      // A shared secret signs with HMAC, and only when the header asks for it by name.
      const shared = wanted === 'HS256' && (typeof key === 'string' || key?.kty === 'oct');
      if (wanted !== undefined && wanted !== 'HS256' && wanted !== 'RS256' && wanted !== 'ES256') throw new Error(`$jwt signs with RS256, ES256 or HS256, not "${wanted}"`);
      const signer = shared
        ? { alg: 'HS256', key: await subtle.importKey('raw', typeof key === 'string' ? utf8.encode(key) : sharedBytes(key.k), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']) }
        : await signingKey(key);
      if (wanted !== undefined && wanted !== signer.alg) throw new Error(`$jwt was asked for ${wanted} with a key that signs ${signer.alg}`);
      // The algorithm written in the header is always the one that signed.
      const head = b64u(utf8.encode(JSON.stringify({ typ: 'JWT', ...rest, alg: signer.alg })));
      const input = `${head}.${b64u(utf8.encode(JSON.stringify(claims)))}`;
      const algorithm = { ES256: { name: 'ECDSA', hash: 'SHA-256' }, RS256: { name: 'RSASSA-PKCS1-v1_5' }, HS256: { name: 'HMAC' } }[signer.alg];
      return `${input}.${b64u(new Uint8Array(await subtle.sign(algorithm, signer.key, utf8.encode(input))))}`;
    },
  },
  // Text from a service is never run as an expression.
  eval: {
    signature: '<x*:x>',
    run: () => {
      throw new Error('$eval is not available: use $parseJson to read JSON text');
    },
  },
};
