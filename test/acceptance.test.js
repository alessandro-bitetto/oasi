import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { testDescription } from '../src/description/acceptance.js';
import { startNotes } from '../examples/notes/service.js';

const description = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));

async function run(t, { fault, change } = {}) {
  const notes = await startNotes({ fault });
  t.after(() => notes.close());
  const subject = structuredClone(description);
  change?.(subject);
  const report = await testDescription({
    description: subject,
    connection: { origin: notes.origin, admin_token: notes.adminToken },
    parameters: { notebook: 'ops' },
    outside: { notebook: 'finance' },
  });
  return { report, notes };
}

test('a correct description passes the live acceptance test and leaves nothing behind', async (t) => {
  const { report, notes } = await run(t);
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  assert.equal(report.level, 'service');
  assert.equal(notes.keys.size, 0);
  const names = report.checks.map((check) => check.name);
  assert.ok(names.includes('notices notes.write given on top of notes.read'));
  assert.ok(names.includes('scope of notes.read'));
  assert.ok(names.includes('revoke notes.read again'), 'a removal is run twice');
  assert.ok(names.includes('grant notes.write on two resources together'), 'one permission is asked on two notebooks');
});

test('a removal that fails when run again, and a grant that serves only the first resource, are found', async (t) => {
  const { report } = await run(t, {
    change(subject) {
      subject.procedures.revoke[0].expect = [204];
      subject.procedures.grant[0].http.json.scopes = "=['notes:' & $substringAfter(permissions[0].id, '.') & ':' & permissions[0].parameters.notebook]";
    },
  });
  assert.equal(report.ok, false);
  const failed = report.checks.filter((check) => !check.ok).map((check) => check.name);
  assert.ok(failed.includes('revoke notes.read again'), failed.join(', '));
  assert.ok(failed.includes('grant notes.read on two resources together'), failed.join(', '));
});

test('a description that cannot see excess fails the acceptance test', async (t) => {
  const { report } = await run(t, {
    change(subject) {
      // Observation reports nothing useful and the probes are gone: extra rights would pass unseen.
      delete subject.procedures.observe;
      for (const permission of subject.permissions) {
        delete permission.probe;
      }
      subject.guarantees.observation = 'none';
    },
  });
  assert.equal(report.ok, false);
  assert.ok(report.checks.some((check) => !check.ok && /went unnoticed/.test(check.detail ?? '')));
});

test('a description whose grant asks the service for the wrong thing fails', async (t) => {
  const { report, notes } = await run(t, {
    change(subject) {
      subject.procedures.grant[0].http.json.scopes = ['notes:write:finance'];
    },
  });
  assert.equal(report.ok, false);
  assert.ok(report.checks.some((check) => check.name === 'grant notes.read' && !check.ok));
  assert.equal(notes.keys.size, 0);
});

test('a description whose revoke leaves the key alive fails', async (t) => {
  const { report } = await run(t, {
    change(subject) {
      subject.procedures.revoke = [{ id: 'noop', http: { path: '/admin/keys' } }];
    },
  });
  assert.equal(report.ok, false);
  assert.ok(report.checks.some((check) => check.name === 'revoke notes.read' && !check.ok));
});

test('an observation that repeats the request instead of asking the service is found out', async (t) => {
  // The call is made, so the observation fails once the key is gone, and what it reports is the request.
  const { report } = await run(t, {
    change(subject) {
      subject.procedures.observe = [{ id: 'read_key', http: { path: '/admin/keys/{state.key_id}' }, entitlements: "=[permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook)]" }];
    },
  });
  assert.equal(report.ok, false);
  const failed = report.checks.filter((check) => !check.ok && !check.skipped);
  assert.deepEqual(failed.map((check) => check.name), ['notices notes.write given on top of notes.read', 'notices notes.read given on top of notes.write']);
  assert.match(failed[0].detail, /only a probe noticed it/);
});

test('a description that says it checks with probes only is held to that, and its grants say so', async (t) => {
  const { report } = await run(t, {
    change(subject) {
      subject.procedures.observe = [{ id: 'read_key', http: { path: '/admin/keys/{state.key_id}' }, entitlements: "=[permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook)]" }];
      subject.guarantees = { ...subject.guarantees, observation: 'probes' };
    },
  });
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  assert.equal(report.level, 'probes');
});

test('failure to clean up a rejected grant names the identity without reporting rejected state', async () => {
  const subject = structuredClone(description);
  subject.permissions = subject.permissions.slice(0, 1);
  const admin_token = 'example-admin-secret-kept-private';
  const fetch = async (url, init) => {
    if (init.method === 'POST') return Response.json({ id: admin_token, secret: 'example-issued-token' }, { status: 201 });
    if (init.method === 'DELETE') return new Response(null, { status: 500 });
    return Response.json({});
  };
  const report = await testDescription({
    description: subject,
    connection: { origin: 'https://notes.example', admin_token },
    parameters: { notebook: 'ops' },
    runtime: { fetch },
  });
  const stuck = report.checks.find((check) => check.name === 'left at the service');
  assert.equal(stuck?.ok, false);
  assert.match(stuck.detail, /Remove the identity named oasi-/);
  assert.ok(!JSON.stringify(report).includes(admin_token));
});

test('the expiry test removes its grant even when a probe throws', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  const subject = structuredClone(description);
  subject.permissions = subject.permissions.slice(0, 1);
  let expiry = false;
  let probes = 0;
  const report = await testDescription({
    description: subject,
    connection: { origin: notes.origin, admin_token: notes.adminToken },
    parameters: { notebook: 'ops' },
    expiry: 1,
    runtime: {
      log: (event) => { if (event.note?.startsWith('access ends by itself')) expiry = true; },
      fetch: async (url, init) => {
        if (expiry && new URL(url).pathname.startsWith('/notebooks/') && ++probes === 2) throw new Error('test interrupted');
        return fetch(url, init);
      },
    },
  });
  assert.match(report.checks.find((check) => !check.ok)?.detail ?? '', /test interrupted/);
  assert.equal(notes.keys.size, 0);
});

test('the expiry check tries a command session opened before the deadline as well as a fresh one', async () => {
  const subject = {
    oasi: '0.0.1-draft', type: 'service', service: 'store://store.example',
    permissions: [{ id: 'list', description: 'List entries.', probe: { command: { run: ['LIST'] }, safe: true, note: 'Lists entries without changing them.' } }],
    connection: {
      origins: ['store://store.example'], authentication: { type: 'url', url: 'store://owner@store.example' },
      requires: 'Manage accounts.',
    },
    credential: { type: 'url', url: 'store://{grant.name}:{secret.password}@store.example', ca: 'test CA' },
    procedures: {
      grant: [{ id: 'password', generate: { password: { bytes: 24 } } }, { id: 'create', command: { run: ['ADD', '{grant.name}', '{secret.password}'] } }],
      revoke: [{ id: 'drop', command: { run: ['DROP', '{grant.name}'] } }],
    },
    guarantees: { observation: 'probes', expiry: 'service' },
  };
  let active = false;
  let listedTwice = false;
  const command = async (url, options) => {
    const owner = new URL(url).username === 'owner';
    if (!owner && (!active || options.ca !== 'test CA')) throw new Error('not admitted');
    let listed = 0;
    return {
      async run([word]) {
        if (word === 'ADD') active = true;
        if (word === 'DROP') active = false;
        if (word === 'LIST' && ++listed === 2) {
          // A session opened earlier still works, while new sessions will be refused.
          listedTwice = true;
          active = false;
        }
        return [];
      },
      end: async () => {},
    };
  };
  const report = await testDescription({ description: subject, expiry: 1, runtime: { command } });
  assert.equal(listedTwice, true, JSON.stringify(report.checks));
  assert.match(report.checks.find((check) => !check.ok)?.detail ?? '', /a session opened before the deadline still works/);
});

test('losing the network after removal is inconclusive', async (t) => {
  const notes = await startNotes();
  t.after(() => notes.close());
  let removed = false;
  const report = await testDescription({
    description,
    connection: { origin: notes.origin, admin_token: notes.adminToken },
    parameters: { notebook: 'ops' },
    runtime: {
      fetch: async (url, init) => {
        if (removed && new URL(url).pathname.startsWith('/notebooks/')) throw new Error('test outage');
        const response = await fetch(url, init);
        removed = init.method === 'DELETE';
        return response;
      },
    },
  });
  assert.equal(report.ok, false);
  assert.match(JSON.stringify(report.checks), /cannot confirm removal: .*test outage/);
});
