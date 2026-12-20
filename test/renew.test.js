import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Authority, Client, generateKey, withCredential } from '../src/index.js';
import { checkDescription, describedService } from '../src/description/index.js';
import { freePort, listen } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';

const base = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The same service, used in a way where the key's secret lives two seconds and must be rotated.
function shortLived() {
  const description = structuredClone(base);
  description.guarantees.expiry = 'service';
  description.procedures.grant[0].http.json.secret_ttl = 2;
  description.procedures.grant[0].save.secret_expires = '=response.body.secret_expires';
  description.credential.expires = '=state.secret_expires';
  description.procedures.renew = [
    {
      id: 'rotate',
      http: { method: 'POST', path: '/admin/keys/{state.key_id}/rotate', json: { secret_ttl: 2 } },
      save: { secret_expires: '=response.body.secret_expires' },
      secret: { key: '=response.body.secret' },
    },
  ];
  return description;
}

async function setup(t, description) {
  const notes = await startNotes();
  const authority = new Authority({ url: `http://127.0.0.1:${await freePort()}`, key: await generateKey('sig'), approve: async () => ({ approve: true }) });
  authority.addService(await describedService({ description, connection: { origin: notes.origin, admin_token: notes.adminToken } }));
  const { close } = await listen(authority, { sweepEvery: 0 });
  t.after(async () => (await close(), await notes.close()));
  const handle = await (await Client.create()).authority(authority.url);
  const exchange = await handle.request({ service: notes.origin, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read', ttl: 600, subject: 'reader' });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(exchange.status, 'granted', exchange.decision.reason);
  return { notes, authority, exchange };
}

test('a credential shorter than its grant is replaced when the client asks, without the owner', async (t) => {
  const description = shortLived();
  assert.deepEqual(checkDescription(description).errors, []);
  const { notes, exchange } = await setup(t, description);
  const first = await exchange.credential();
  assert.equal(exchange.decision.grant.credential_expires, first.expires);
  assert.ok(first.expires < exchange.decision.grant.expires);
  assert.equal((await withCredential(first)(`${notes.origin}/notebooks/ops/notes`)).status, 200);

  await sleep(2300);
  assert.equal((await withCredential(first)(`${notes.origin}/notebooks/ops/notes`)).status, 401, 'the first secret has ended');
  const second = await exchange.credential();
  assert.notEqual(second.headers.authorization, first.headers.authorization);
  assert.ok(second.expires > first.expires);
  assert.equal((await withCredential(second)(`${notes.origin}/notebooks/ops/notes`)).status, 200);
  assert.equal(exchange.status, 'granted');
  assert.equal(notes.keys.size, 1, 'still one identity at the service');
  await exchange.revoke();
  assert.equal(notes.keys.size, 0);
});

test('a grant the service widened behind the Authority is found and ended', async (t) => {
  const { notes, authority, exchange } = await setup(t, base);
  assert.deepEqual((await authority.audit()).map((finding) => finding.status), ['granted']);
  assert.ok((await exchange.poll()).grant.evidence.checked > 0);

  // Somebody edits the key at the service.
  [...notes.keys.values()][0].scopes.push('notes:write:finance');
  const [finding] = await authority.audit();
  assert.equal(finding.status, 'revoked');
  assert.deepEqual(finding.excess, ['notes:write:finance']);
  const decision = await exchange.poll();
  assert.equal(decision.status, 'revoked');
  assert.match(decision.reason, /no longer keeps what was approved: it now gives more \(notes:write:finance\)/);
  assert.equal(notes.keys.size, 0);
});
