// The JOSE profile used by OASI: ES256 signatures (JWS) and ECDH-ES + A256GCM sealing (JWE).
// Only Web Crypto is used, so this file runs unchanged in Node, browsers, Deno, Bun and workers.

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();
const text = new TextDecoder('utf-8', { fatal: true });

const EC = { name: 'ECDSA', namedCurve: 'P-256' };
const DH = { name: 'ECDH', namedCurve: 'P-256' };

export class JoseError extends Error {}

export function b64u(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64u(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw new JoseError('not base64url');
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  // The same bytes written with other spare bits would give a message another hash.
  if (b64u(bytes) !== value) throw new JoseError('not base64url in its one form: the spare bits must be zero');
  return bytes;
}

export function randomId(bytes = 16) {
  // Ids are typed on command lines and pasted into URLs: never start one with a dash.
  for (;;) {
    const id = b64u(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
    if (id[0] !== '-') return id;
  }
}

export async function sha256(value) {
  const bytes = typeof value === 'string' ? utf8.encode(value) : value;
  return b64u(await subtle.digest('SHA-256', bytes));
}

// A coordinate is exactly 32 bytes in the one base64url form that has no padding and no spare bits.
// Anything else would give the same key a second name.
const coordinate = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) && b64u(unb64u(value)) === value;

function publicPart(jwk) {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new JoseError('key must be an EC P-256 public JWK');
  }
  if (!coordinate(jwk.x) || !coordinate(jwk.y)) throw new JoseError('the x and y of a key are 32 bytes each, as 43 characters of base64url');
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/**
 * Check a public key somebody else sent: a point of P-256, and nothing private with it.
 * Returns the bare public JWK.
 */
export async function checkPublicKey(jwk) {
  const bare = publicPart(jwk);
  if (jwk.d !== undefined) throw new JoseError('a private key was sent where a public key belongs');
  try {
    await subtle.importKey('jwk', bare, DH, false, []);
  } catch {
    throw new JoseError('key is not a point of P-256');
  }
  return bare;
}

/** RFC 7638 thumbprint of a P-256 public key, base64url. This is how OASI names a key. */
export async function thumbprint(jwk) {
  const { crv, kty, x, y } = publicPart(jwk);
  return sha256(JSON.stringify({ crv, kty, x, y }));
}

/**
 * A key pair as OASI stores it: `{ public, private }`, both JWK objects.
 * `use` is "sig" for signing messages and "enc" for receiving sealed credentials.
 */
export async function generateKey(use = 'sig') {
  const algorithm = use === 'enc' ? DH : EC;
  const usages = use === 'enc' ? ['deriveBits'] : ['sign', 'verify'];
  const pair = await subtle.generateKey(algorithm, true, usages);
  const priv = await subtle.exportKey('jwk', pair.privateKey);
  return {
    public: { ...publicPart(priv), use },
    private: { ...publicPart(priv), d: priv.d, use },
  };
}

function compactParts(compact, count) {
  if (typeof compact !== 'string') throw new JoseError('expected a compact JOSE string');
  // Around the text only space, tab, carriage return and line feed are ignored.
  const parts = compact.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '').split('.');
  if (parts.length !== count) throw new JoseError(`expected ${count} parts`);
  return parts;
}

// The name of a member that an object holds twice, if any. The text is known to be JSON.
function repeatedMember(source) {
  let at = 0;
  const space = () => {
    while (at < source.length && ' \t\n\r'.includes(source[at])) at++;
  };
  const string = () => {
    const start = at++;
    while (source[at] !== '"') at += source[at] === '\\' ? 2 : 1;
    return JSON.parse(source.slice(start, ++at));
  };
  const value = () => {
    space();
    if (source[at] === '{') {
      const seen = new Set();
      at++;
      space();
      if (source[at] === '}') return void at++;
      for (;;) {
        space();
        const name = string();
        if (seen.has(name)) throw new JoseError(`member "${name.slice(0, 40)}" appears twice`);
        seen.add(name);
        space();
        at++; // the colon
        value();
        space();
        if (source[at++] === '}') return undefined;
      }
    }
    if (source[at] === '[') {
      at++;
      space();
      if (source[at] === ']') return void at++;
      for (;;) {
        value();
        space();
        if (source[at++] === ']') return undefined;
      }
    }
    if (source[at] === '"') return void string();
    while (at < source.length && !',]} \t\n\r'.includes(source[at])) at++;
    return undefined;
  };
  value();
}

/** Read a JSON text of the protocol that is not inside a signed message: metadata, a description. */
export function readJson(source, what = 'the document') {
  let value;
  try {
    value = JSON.parse(source);
  } catch {
    throw new JoseError(`${what} is not JSON`);
  }
  if (value !== null && typeof value === 'object') repeatedMember(source);
  return value;
}

function parseJson(bytes, what) {
  let source;
  try {
    source = text.decode(bytes);
  } catch {
    throw new JoseError(`${what} is not valid UTF-8`);
  }
  let value;
  try {
    value = JSON.parse(source);
  } catch {
    throw new JoseError(`${what} is not JSON`);
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new JoseError(`${what} is not a JSON object`);
  // Two members of one name read differently in different parsers: what was approved must be what is done.
  repeatedMember(source);
  return value;
}

/**
 * Sign a JSON object. A client's message carries its public key in the header (`jwk`): the key is the
 * client's identity. An Authority's message carries only the key's thumbprint (`kid`), so that a
 * receiver has to find the key among those the Authority publishes.
 * @param {object} payload
 * @param {{public: object, private: object}|object} key
 * @param {{kid?: boolean}} [options] `kid: true` names the key instead of embedding it.
 */
export async function sign(payload, key, { kid = false } = {}) {
  const privateJwk = key.private ?? key;
  const bare = publicPart(privateJwk);
  const header = kid ? { alg: 'ES256', typ: 'oasi+jws', kid: await thumbprint(bare) } : { alg: 'ES256', typ: 'oasi+jws', jwk: bare };
  const signingKey = await subtle.importKey('jwk', { ...bare, d: privateJwk.d }, EC, false, ['sign']);
  const input = `${b64u(utf8.encode(JSON.stringify(header)))}.${b64u(utf8.encode(JSON.stringify(payload)))}`;
  const signature = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, utf8.encode(input));
  return `${input}.${b64u(signature)}`;
}

/** The hash of a signed message: SHA-256 of its signing input, the first two parts with the dot between them. */
export function messageHash(compact) {
  const [head, body] = compactParts(compact, 3);
  return sha256(`${head}.${body}`);
}

/**
 * Verify a signed message. Returns the payload, the signer's public key, its thumbprint and the message hash.
 *
 * Without `keys`, the message must carry its key (`jwk`): the caller learns who signed and decides what
 * that key may do. With `keys`, the message must name one of them by thumbprint (`kid`): anything else,
 * a key embedded in the message included, is refused.
 * @param {string} compact
 * @param {{keys?: object[]}} [options]
 */
export async function verify(compact, { keys } = {}) {
  const [head, body, sig] = compactParts(compact, 3);
  const header = parseJson(unb64u(head), 'header');
  if (header.alg !== 'ES256') throw new JoseError('alg must be ES256');
  if (header.typ !== 'oasi+jws') throw new JoseError('typ must be oasi+jws');
  if (header.crit !== undefined) throw new JoseError('crit is not supported');
  let jwk;
  if (keys) {
    if (header.jwk !== undefined || typeof header.kid !== 'string') throw new JoseError('the message must name its key with kid');
    for (const candidate of keys) {
      if ((await thumbprint(candidate)) === header.kid) jwk = publicPart(candidate);
    }
    if (!jwk) throw Object.assign(new JoseError('signed by a key that is not listed'), { unknownKey: header.kid });
  } else {
    if (header.kid !== undefined || header.jwk === undefined) throw new JoseError('the message must carry its key as jwk');
    jwk = await checkPublicKey(header.jwk);
  }
  const key = await subtle.importKey('jwk', jwk, EC, false, ['verify']);
  const signature = unb64u(sig);
  if (signature.length !== 64) throw new JoseError('bad signature length');
  const ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, utf8.encode(`${head}.${body}`));
  if (!ok) throw new JoseError('signature does not verify');
  return { payload: parseJson(unb64u(body), 'payload'), key: jwk, thumbprint: await thumbprint(jwk), hash: await sha256(`${head}.${body}`) };
}

function uint32(value) {
  return new Uint8Array([(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255]);
}

function concat(...chunks) {
  const out = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

// RFC 7518 section 4.6.2, direct key agreement: one SHA-256 round yields the 256-bit content key.
//   key = SHA-256( 00000001 || Z || 00000007 "A256GCM" || 00000000 || 00000000 || 00000100 )
// Z is the 32 byte x coordinate of the shared point. apu and apv are empty.
export async function contentKeyBytes(sharedSecret) {
  const alg = utf8.encode('A256GCM');
  const info = concat(uint32(alg.length), alg, uint32(0), uint32(0), uint32(256));
  return new Uint8Array(await subtle.digest('SHA-256', concat(uint32(1), new Uint8Array(sharedSecret), info)));
}

async function contentKey(sharedSecret, usage) {
  return subtle.importKey('raw', await contentKeyBytes(sharedSecret), 'AES-GCM', false, [usage]);
}

/**
 * Seal a JSON object so that only the holder of the recipient's private key can read it.
 * `fixed` replaces the random parts and exists to make test vectors: `{ ephemeral: key pair, iv: bytes }`.
 */
export async function seal(payload, recipient, fixed) {
  const recipientKey = await subtle.importKey('jwk', await checkPublicKey(recipient), DH, false, []);
  let ephemeralPrivate;
  let epk;
  if (fixed?.ephemeral) {
    epk = publicPart(fixed.ephemeral.private);
    ephemeralPrivate = await subtle.importKey('jwk', { ...epk, d: fixed.ephemeral.private.d }, DH, false, ['deriveBits']);
  } else {
    const ephemeral = await subtle.generateKey(DH, true, ['deriveBits']);
    epk = publicPart(await subtle.exportKey('jwk', ephemeral.publicKey));
    ephemeralPrivate = ephemeral.privateKey;
  }
  const shared = await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, ephemeralPrivate, 256);
  const head = b64u(utf8.encode(JSON.stringify({ alg: 'ECDH-ES', enc: 'A256GCM', typ: 'oasi+jwe', epk })));
  const iv = fixed?.iv ?? globalThis.crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8.encode(head), tagLength: 128 },
      await contentKey(shared, 'encrypt'),
      utf8.encode(JSON.stringify(payload)),
    ),
  );
  const cut = sealed.length - 16;
  return `${head}..${b64u(iv)}.${b64u(sealed.subarray(0, cut))}.${b64u(sealed.subarray(cut))}`;
}

/** Open a sealed object with the recipient's key pair. */
export async function open(compact, key) {
  const [head, encryptedKey, iv, ciphertext, tag] = compactParts(compact, 5);
  const header = parseJson(unb64u(head), 'header');
  if (header.alg !== 'ECDH-ES' || header.enc !== 'A256GCM' || encryptedKey !== '') {
    throw new JoseError('sealed data must use ECDH-ES with A256GCM');
  }
  if (header.typ !== 'oasi+jwe') throw new JoseError('typ must be oasi+jwe');
  if (header.apu !== undefined || header.apv !== undefined || header.zip !== undefined || header.crit !== undefined) {
    throw new JoseError('sealed data must not carry apu, apv, zip or crit');
  }
  const privateJwk = key.private ?? key;
  const privateKey = await subtle.importKey('jwk', { ...publicPart(privateJwk), d: privateJwk.d }, DH, false, ['deriveBits']);
  // Importing the ephemeral key checks that it is a point of the curve.
  const epk = await subtle.importKey('jwk', await checkPublicKey(header.epk), DH, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: epk }, privateKey, 256);
  try {
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: unb64u(iv), additionalData: utf8.encode(head), tagLength: 128 },
      await contentKey(shared, 'decrypt'),
      concat(unb64u(ciphertext), unb64u(tag)),
    );
    return parseJson(new Uint8Array(plain), 'sealed payload');
  } catch (error) {
    if (error instanceof JoseError) throw error;
    throw new JoseError('sealed data does not open with this key');
  }
}

/**
 * A verification code: six decimal digits, chosen at random by the Authority when a request arrives.
 * The owner compares the code on the approval screen with the one the requester shows.
 */
export function randomCode() {
  const pick = new Uint32Array(1);
  // 4294000000 is the largest multiple of one million below 2^32: no value is more likely than another.
  do globalThis.crypto.getRandomValues(pick);
  while (pick[0] >= 4294000000);
  return String(pick[0] % 1000000).padStart(6, '0');
}
