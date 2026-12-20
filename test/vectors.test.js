import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { messageHash, open, seal, sha256, thumbprint, verify } from '../src/index.js';
import { sign, contentKeyBytes, unb64u, b64u } from '../src/jose.js';
import { checkEnvelope, checkRequest, checkAgainstDescription } from '../src/messages.js';
import { checkDescription } from '../src/description/index.js';

const vectors = JSON.parse(await readFile(new URL('../spec/vectors/0.0.1-draft.json', import.meta.url), 'utf8'));
const authorityKeys = [vectors.keys.authority.public];

test('signed messages of the vectors verify, and their hashes are those of the signing input', async () => {
  for (const name of ['client', 'authority', 'subject']) assert.equal(await thumbprint(vectors.keys[name].public), vectors.thumbprints[name]);

  const request = await verify(vectors.request.compact);
  assert.deepEqual(request.payload, vectors.request.payload);
  assert.equal(request.thumbprint, vectors.thumbprints.client);
  assert.equal(request.hash, vectors.request.hash);
  assert.equal(await messageHash(vectors.request.compact), vectors.request.hash);
  const [head, body] = vectors.request.compact.split('.');
  assert.equal(await sha256(`${head}.${body}`), vectors.request.hash, 'the hash covers header and payload, not the signature');

  const accented = await verify(vectors.request_not_ascii.compact);
  assert.equal(accented.payload.purpose, vectors.request_not_ascii.payload.purpose);
  assert.equal(accented.hash, vectors.request_not_ascii.hash);

  for (const name of ['pending', 'decision', 'revoked']) {
    const answer = await verify(vectors[name].compact, { keys: authorityKeys });
    assert.deepEqual(answer.payload, vectors[name].payload);
    assert.equal(answer.thumbprint, vectors.thumbprints.authority);
    assert.equal(answer.payload.request_hash, vectors.request.hash);
  }
  assert.equal(vectors.pending.payload.reply_to, vectors.request.payload.id);
  assert.equal(vectors.decision.payload.reply_to, vectors.status.payload.id);
  assert.equal(vectors.revoked.payload.reply_to, vectors.revoke.payload.id);
  assert.match(vectors.pending.payload.approval.code, /^[0-9]{6}$/);
});

test('every step of sealing is reproducible from the vectors', async () => {
  const { sealing } = vectors;
  assert.deepEqual(await open(vectors.decision.payload.grant.credential, vectors.keys.subject), vectors.credential);
  assert.equal(b64u(await contentKeyBytes(unb64u(sealing.z))), sealing.content_key);
  assert.equal(await seal(vectors.credential, vectors.keys.subject.public, { ephemeral: sealing.ephemeral, iv: unb64u(sealing.iv) }), sealing.sealed);
  assert.equal(sealing.sealed, vectors.decision.payload.grant.credential);
  const header = JSON.parse(new TextDecoder().decode(unb64u(sealing.protected_header)));
  assert.deepEqual(Object.keys(header), ['alg', 'enc', 'typ', 'epk']);
  assert.deepEqual(Object.keys(header.epk), ['kty', 'crv', 'x', 'y']);
  await assert.rejects(open(sealing.sealed, vectors.keys.client), /does not open/);
});

test('what the vectors say must be refused is refused', async () => {
  for (const entry of vectors.refuse) {
    const options = entry.as === 'decision' ? { keys: authorityKeys } : {};
    await assert.rejects(verify(entry.compact, options), undefined, entry.name);
  }
});

test('the example messages are real: they pass the same checks as live messages', async () => {
  const read = async (name) => JSON.parse(await readFile(new URL(`../spec/examples/${name}.json`, import.meta.url), 'utf8'));
  assert.deepEqual((await readdir(new URL('../spec/examples/', import.meta.url))).sort(),
    ['authority.json', 'credential.json', 'error.json', 'granted.json', 'pending.json', 'proposal.json', 'receipt.json', 'request.json', 'revoke.json', 'revoked.json', 'service.json', 'status.json']);
  const request = checkRequest(await read('request'));
  const service = await read('service');
  assert.deepEqual(checkDescription(service).errors, []);
  checkAgainstDescription(request, service);
  for (const name of ['pending', 'granted', 'revoked']) {
    const decision = checkEnvelope(await read(name), ['decision']);
    assert.equal(decision.request, request.id);
    assert.equal(decision.request_hash, vectors.request.hash);
    assert.equal(decision.status, name);
    assert.equal(typeof decision.reply_to, 'string');
  }
  checkEnvelope(await read('status'), ['status']);
  checkEnvelope(await read('revoke'), ['revoke']);
  const proposal = checkEnvelope(await read('proposal'), ['proposal']);
  assert.deepEqual(checkDescription(proposal.description).errors, []);
  const receipt = checkEnvelope(await read('receipt'), ['receipt']);
  assert.equal(receipt.proposal, proposal.id);
  assert.equal(receipt.proposal_hash, await messageHash(await sign(proposal, vectors.keys.client)));
});
