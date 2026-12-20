#!/usr/bin/env node
// Writes spec/examples/*.json: the payload of each message type, taken from the published vectors
// so that the examples and the vectors tell one story. Deterministic: run it again after changing the vectors.

import { messageHash, sign } from '../src/jose.js';
import { VERSION } from '../src/messages.js';
import { mkdir, readFile, writeFile } from 'node:fs/promises';

const here = (path) => new URL(path, import.meta.url);
const vectors = JSON.parse(await readFile(here(`../spec/vectors/${VERSION}.json`), 'utf8'));
const notes = JSON.parse(await readFile(here('../examples/notes/notes.json'), 'utf8'));
const { payload: request } = vectors.request;
const authority = request.authority;

const examples = {
  service: {
    oasi: VERSION,
    type: 'service',
    service: 'https://notes.example',
    name: 'Notes',
    summary: 'Notebooks, notes and scoped API keys.',
    authority: 'https://notes.example/oasi',
    documentation: 'https://notes.example/docs/api',
    permissions: notes.permissions.map(({ id, description, parameters }) => ({ id, description, parameters })),
    limits: notes.limits,
    guarantees: notes.guarantees,
    credential: { type: 'http', origins: ['https://notes.example'], summary: notes.credential.summary },
  },
  authority: {
    oasi: VERSION,
    type: 'authority',
    authority,
    name: 'Example Authority',
    keys: [{ ...vectors.keys.authority.public, kid: vectors.thumbprints.authority }],
    services: [{ service: request.service, name: 'Notes', description: `${authority}/services/${encodeURIComponent(request.service)}` }],
    proposals: true,
  },
  request,
  status: vectors.status.payload,
  pending: vectors.pending.payload,
  granted: vectors.decision.payload,
  revoke: vectors.revoke.payload,
  revoked: vectors.revoked.payload,
  credential: vectors.credential,
  error: vectors.error.body,
  proposal: {
    oasi: VERSION,
    type: 'proposal',
    id: 'Wn4rC6tY1uE9oP3sD7fGhQ',
    time: request.time,
    authority,
    description: notes,
    test: { parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } },
    note: 'Written from the Notes API reference.',
  },
  receipt: {
    oasi: VERSION,
    type: 'receipt',
    id: 'Jk8mL2nB5vC1xZ9aS6dFgw',
    time: request.time + 300,
    authority,
    reply_to: 'Wn4rC6tY1uE9oP3sD7fGhQ',
    proposal: 'Wn4rC6tY1uE9oP3sD7fGhQ',
    status: 'accepted',
    service: 'https://notes.example',
    observation: 'service',
    checks: [
      { name: 'static checks', ok: true },
      { name: 'connection', ok: true },
      { name: 'grant notes.read', ok: true, detail: 'observed by service' },
      { name: 'revoke notes.read', ok: true },
      { name: 'grant notes.write', ok: true, detail: 'observed by service' },
      { name: 'revoke notes.write', ok: true },
      { name: 'scope of notes.read', ok: true, detail: 'on notebook=finance the credential answered 403' },
      { name: 'scope of notes.write', ok: true, detail: 'on notebook=finance the credential answered 403' },
      { name: 'notices notes.write given on top of notes.read', ok: true },
      { name: 'notices notes.read given on top of notes.write', ok: true },
      { name: 'grant every permission together', ok: true },
    ],
  },
};
// The message hash covers the signing input, so it remains stable when the signature changes.
examples.receipt.proposal_hash = await messageHash(await sign(examples.proposal, vectors.keys.client));
await mkdir(here('../spec/examples/'), { recursive: true });
for (const [name, value] of Object.entries(examples)) await writeFile(here(`../spec/examples/${name}.json`), `${JSON.stringify(value, null, 2)}\n`);
console.log(Object.keys(examples).join(', '));
