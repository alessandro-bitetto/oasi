import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Authority, Client, generateKey, withCredential } from '../src/index.js';
import { describedService } from '../src/description/index.js';
import { freePort, listen } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';
import { startNativeNotes } from '../examples/notes/native.js';

const description = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));
const approve = async () => ({ approve: true });

// One client routine. It does not know which of the two worlds it is in.
async function readOpsNotes(client, service, ownAuthority) {
  let authority = ownAuthority;
  try {
    const published = await client.discover(service);
    if (published.authority) authority = published.authority;
  } catch {
    // the service does not speak OASI: use the owner's Authority
  }
  const handle = await client.authority(authority);
  const exchange = await handle.request({ service, permissions: [{ id: 'notes.read', parameters: { notebook: 'ops' } }], purpose: 'Read the operations notes', ttl: 120, subject: 'reader' });
  await exchange.wait({ timeout: 5, interval: 0.05 });
  assert.equal(exchange.status, 'granted', exchange.decision.reason);
  const call = withCredential(await exchange.credential());
  const allowed = await call(`${service}/notebooks/ops/notes`);
  const refused = await call(`${service}/notebooks/finance/notes`);
  const evidence = exchange.decision.grant.evidence;
  await exchange.revoke();
  const after = await call(`${service}/notebooks/ops/notes`);
  return { authority: handle.url, allowed: allowed.status, refused: refused.status, after: after.status, observation: evidence.observation, entitlements: evidence.entitlements };
}

test('one client, two worlds: a service behind a generic Authority and a service that speaks OASI itself', async (t) => {
  // World one: Notes knows nothing about OASI. The owner's generic Authority operates it from a description.
  const plain = await startNotes();
  const authority = new Authority({ url: `http://127.0.0.1:${await freePort()}`, key: await generateKey('sig'), approve });
  authority.addService(await describedService({ description, connection: { origin: plain.origin, admin_token: plain.adminToken } }));
  const served = await listen(authority, { sweepEvery: 0 });
  // World two: Notes speaks OASI itself.
  const native = await startNativeNotes({ approve });
  t.after(async () => (await served.close(), await plain.close(), await native.close()));

  const client = await Client.create({ name: 'One client' });
  const viaGeneric = await readOpsNotes(client, plain.origin, authority.url);
  const viaNative = await readOpsNotes(client, native.origin, authority.url);

  assert.equal(viaGeneric.authority, authority.url);
  assert.equal(viaNative.authority, `${native.origin}/oasi`);
  const same = ({ allowed, refused, after, observation, entitlements }) => ({ allowed, refused, after, observation, entitlements });
  assert.deepEqual(same(viaGeneric), { allowed: 200, refused: 403, after: 401, observation: 'service', entitlements: ['notes:read:ops'] });
  assert.deepEqual(same(viaNative), same(viaGeneric));
  assert.equal(plain.keys.size + native.keys.size, 0);
});
