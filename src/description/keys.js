// Key pairs for "generate" steps: the service receives the public half, the Subject the private half.
// Formats are the ones services ask for: PEM (PKCS#8 and SPKI), JWK, and OpenSSH.

import { unb64u } from '../jose.js';

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();

const ALGORITHMS = {
  ed25519: { generate: { name: 'Ed25519' }, usages: ['sign', 'verify'] },
  p256: { generate: { name: 'ECDSA', namedCurve: 'P-256' }, usages: ['sign', 'verify'] },
  'rsa-2048': { generate: { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, usages: ['sign', 'verify'] },
  'rsa-3072': { generate: { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, usages: ['sign', 'verify'] },
  'rsa-4096': { generate: { name: 'RSASSA-PKCS1-v1_5', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, usages: ['sign', 'verify'] },
};
export const KEY_ALGORITHMS = Object.keys(ALGORITHMS);

const base64 = (bytes) => {
  let text = '';
  for (let index = 0; index < bytes.length; index += 0x8000) text += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  return btoa(text);
};
const pem = (label, bytes, width = 64) => `-----BEGIN ${label}-----\n${base64(bytes).match(new RegExp(`.{1,${width}}`, 'g')).join('\n')}\n-----END ${label}-----\n`;

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
const uint32 = (value) => new Uint8Array([value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255]);
// The wire types of the SSH protocol (RFC 4251): a length-prefixed string and a positive big integer.
const string = (value) => {
  const bytes = typeof value === 'string' ? utf8.encode(value) : value;
  return concat(uint32(bytes.length), bytes);
};
const mpint = (bytes) => {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const trimmed = bytes.subarray(start);
  return string(trimmed[0] & 0x80 ? concat(new Uint8Array([0]), trimmed) : trimmed);
};

function sshParts(algorithm, jwk) {
  if (algorithm === 'ed25519') {
    const publicKey = unb64u(jwk.x);
    return {
      type: 'ssh-ed25519',
      publicBlob: concat(string('ssh-ed25519'), string(publicKey)),
      privateFields: concat(string('ssh-ed25519'), string(publicKey), string(concat(unb64u(jwk.d), publicKey))),
    };
  }
  if (algorithm === 'p256') {
    const point = concat(new Uint8Array([4]), unb64u(jwk.x), unb64u(jwk.y));
    const head = concat(string('ecdsa-sha2-nistp256'), string('nistp256'), string(point));
    return { type: 'ecdsa-sha2-nistp256', publicBlob: head, privateFields: concat(head, mpint(unb64u(jwk.d))) };
  }
  const [n, e, d, p, q, qi] = ['n', 'e', 'd', 'p', 'q', 'qi'].map((name) => unb64u(jwk[name]));
  return {
    type: 'ssh-rsa',
    publicBlob: concat(string('ssh-rsa'), mpint(e), mpint(n)),
    privateFields: concat(string('ssh-rsa'), mpint(n), mpint(e), mpint(d), mpint(qi), mpint(p), mpint(q)),
  };
}

// The "openssh-key-v1" container, without a passphrase.
function sshPrivate({ publicBlob, privateFields }, comment) {
  const check = globalThis.crypto.getRandomValues(new Uint8Array(4));
  let body = concat(check, check, privateFields, string(comment));
  const padding = (8 - (body.length % 8)) % 8;
  body = concat(body, Uint8Array.from({ length: padding }, (_, index) => index + 1));
  const container = concat(utf8.encode('openssh-key-v1\0'), string('none'), string('none'), string(''), uint32(1), string(publicBlob), string(body));
  return pem('OPENSSH PRIVATE KEY', container, 70);
}

/**
 * Make a key pair. Returns what must stay secret and what may be shown, apart.
 * @param {string|{algorithm?: string, comment?: string}} spec
 */
export async function generateKeyPair(spec) {
  const algorithm = (typeof spec === 'string' ? spec : spec?.algorithm) ?? 'ed25519';
  const comment = (typeof spec === 'object' && spec?.comment) || 'oasi';
  const chosen = ALGORITHMS[algorithm];
  if (!chosen) throw new Error(`generate cannot make a "${algorithm}" key pair: use ${KEY_ALGORITHMS.join(', ')}`);
  if (/[\r\n]/.test(comment)) throw new Error('a key comment is one line');
  const pair = await subtle.generateKey(chosen.generate, true, chosen.usages);
  const jwk = await subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await subtle.exportKey('jwk', pair.publicKey);
  for (const extra of ['key_ops', 'ext', 'alg']) delete publicJwk[extra];
  const parts = sshParts(algorithm, jwk);
  return {
    secret: {
      private: pem('PRIVATE KEY', new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey))),
      private_ssh: sshPrivate(parts, comment),
    },
    shown: {
      public: pem('PUBLIC KEY', new Uint8Array(await subtle.exportKey('spki', pair.publicKey))),
      public_ssh: `${parts.type} ${base64(parts.publicBlob)} ${comment}`,
      public_jwk: publicJwk,
    },
  };
}
