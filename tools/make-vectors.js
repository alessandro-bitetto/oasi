#!/usr/bin/env node
// Writes versioned test vectors in spec/vectors/: fixed keys and messages another implementation can check itself against.
// Signatures are randomised, so a signed vector is checked by verifying it, not by comparing bytes.
// The sealed credential is made with a fixed ephemeral key and nonce, so every step of sealing can be compared.

import { VERSION } from '../src/messages.js';
import { writeFile } from 'node:fs/promises';
import { b64u, contentKeyBytes, generateKey, messageHash, seal, sign, thumbprint } from '../src/jose.js';

const subtle = globalThis.crypto.subtle;
const DH = { name: 'ECDH', namedCurve: 'P-256' };
const bare = ({ kty, crv, x, y }) => ({ kty, crv, x, y });

const client = await generateKey('sig');
const authority = await generateKey('sig');
const subject = await generateKey('enc');
const stranger = await generateKey('sig');
const ephemeral = await generateKey('enc');
const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
const url = 'https://authority.example';

const request = {
  oasi: VERSION,
  type: 'request',
  id: 'pZ0s1mE8rT7uQx3vB4nKdw',
  time: 1797768000,
  authority: url,
  service: 'https://notes.example',
  subject: { name: 'ops-digest', key: bare(subject.public) },
  permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }],
  purpose: 'Summarise the open operations notes for the Monday report',
  ttl: 3600,
  client: { name: 'Example Agent Host' },
};
const requestCompact = await sign(request, client);
const requestHash = await messageHash(requestCompact);

// The same kind of message with text outside ASCII: the payload is UTF-8, the hash covers the bytes sent.
const accented = { ...request, id: 'Hq2nV7cX4bM9kL1sD6fGjw', purpose: 'Riassumere le note aperte: priorità, città, 東京 ✓' };
const accentedCompact = await sign(accented, client);

const answer = (id, time, replyTo, extra) => ({ oasi: VERSION, type: 'decision', id, time, authority: url, reply_to: replyTo, request: request.id, request_hash: requestHash, ...extra });
const pending = answer('Qm3xT0b8vJ4nR7yLk2sWeA', request.time + 1, request.id, { status: 'pending', approval: { code: '402917', url: `${url}/owner#${request.id}` } });

const credential = { type: 'http', origins: ['https://notes.example'], headers: { authorization: 'Bearer nk_example_not_a_real_key' } };
const sealed = await seal(credential, subject.public, { ephemeral, iv });
const z = new Uint8Array(await subtle.deriveBits(
  { name: 'ECDH', public: await subtle.importKey('jwk', bare(subject.public), DH, false, []) },
  await subtle.importKey('jwk', { ...bare(ephemeral.private), d: ephemeral.private.d }, DH, false, ['deriveBits']),
  256,
));
const status = { oasi: VERSION, type: 'status', id: 'Tn5wK8yB2cF6hJ9mP3qRsA', time: request.time + 42, authority: url, request: request.id, wait: 20 };
const granted = answer('c1kq0V3yW2hT9aLmN8sRfA', request.time + 42, status.id, {
  status: 'granted',
  grant: {
    permissions: request.permissions,
    expires: 1797771642,
    credential: sealed,
    evidence: { observation: 'service', expiry: 'service', entitlements: ['notes:read:ops'], probes: 2, checked: 1797768042 },
  },
});
const revoke = { oasi: VERSION, type: 'revoke', id: 'Xb7dG1jL4nQ8sV2yC5fHkw', time: request.time + 900, authority: url, request: request.id };
const revoked = answer('h7Vd2pXc9uK1mZ5aB8qNfw', request.time + 900, revoke.id, {
  status: 'revoked',
  reason: 'revoked by the requester',
  grant: { permissions: request.permissions, expires: 1797771642, evidence: { ...granted.grant.evidence, removed: 'service' } },
});

const grantedCompact = await sign(granted, authority, { kid: true });
const [head, body, signature] = grantedCompact.split('.');
const flipped = signature.slice(0, -2) + (signature.endsWith('AA') ? 'BB' : 'AA');

// The same bytes written another way: the spare bits of the last character are not zero. A decoder
// that lets it pass reads the same message under another hash.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const loose = (text) => text.slice(0, -1) + ALPHABET[ALPHABET.indexOf(text.at(-1)) + 1];
const signText = async (input, key) => b64u(new Uint8Array(await subtle.sign(
  { name: 'ECDSA', hash: 'SHA-256' },
  await subtle.importKey('jwk', { ...bare(key.private), d: key.private.d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']),
  new TextEncoder().encode(input),
)));
let spaced = JSON.stringify(granted);
while (new TextEncoder().encode(spaced).length % 3 === 0) spaced += ' ';
const looseBody = loose(b64u(new TextEncoder().encode(spaced)));
const looseSigned = `${head}.${looseBody}.${await signText(`${head}.${looseBody}`, authority)}`;

const vectors = {
  note: 'Test keys. Never use them for anything real.',
  oasi: VERSION,
  keys: { client, authority, subject },
  thumbprints: { client: await thumbprint(client.public), authority: await thumbprint(authority.public), subject: await thumbprint(subject.public) },
  request: { payload: request, compact: requestCompact, hash: requestHash },
  request_not_ascii: { payload: accented, compact: accentedCompact, hash: await messageHash(accentedCompact) },
  status: { payload: status, compact: await sign(status, client) },
  revoke: { payload: revoke, compact: await sign(revoke, client) },
  pending: { payload: pending, compact: await sign(pending, authority, { kid: true }) },
  decision: { payload: granted, compact: grantedCompact },
  revoked: { payload: revoked, compact: await sign(revoked, authority, { kid: true }) },
  credential,
  sealing: {
    note: 'The credential above, sealed to the subject key with this ephemeral key and nonce. Sealing it again with the same values gives exactly decision.payload.grant.credential.',
    ephemeral,
    iv: b64u(iv),
    z: b64u(z),
    content_key: b64u(await contentKeyBytes(z)),
    protected_header: sealed.split('.')[0],
    plaintext: JSON.stringify(credential),
    sealed,
  },
  error: { status: 409, body: { error: 'conflict', message: 'this id was already used for a different message' } },
  refuse: [
    { name: 'the signature was changed', reason: 'signature', as: 'decision', compact: `${head}.${body}.${flipped}` },
    { name: 'the payload was changed after signing', reason: 'signature', as: 'decision', compact: `${head}.${b64u(new TextEncoder().encode(JSON.stringify({ ...granted, status: 'denied' })))}.${signature}` },
    { name: 'signed by a key the Authority does not list', reason: 'unknown_key', as: 'decision', compact: await sign(granted, stranger, { kid: true }) },
    { name: 'an answer that carries its own key instead of naming a listed one', reason: 'key_carried', as: 'decision', compact: await sign(granted, authority) },
    { name: 'a client message that names its key instead of carrying it', reason: 'key_named', as: 'request', compact: await sign(request, client, { kid: true }) },
    { name: 'a signature whose base64url has spare bits that are not zero', reason: 'encoding', as: 'decision', compact: `${head}.${body}.${loose(signature)}` },
    { name: 'a payload whose base64url has spare bits that are not zero, under a signature that is valid for that text', reason: 'encoding', as: 'decision', compact: looseSigned },
  ],
};
await writeFile(new URL(`../spec/vectors/${VERSION}.json`, import.meta.url), `${JSON.stringify(vectors, null, 2)}\n`);
console.log('written');
