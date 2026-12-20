// What an owner is shown before connecting a description comes from the description alone.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { review, reviewText } from '../src/description/index.js';

const notes = JSON.parse(await readFile(new URL('../examples/notes/notes.json', import.meta.url), 'utf8'));

test('the review names the rights needed, where values go, how a grant is checked and ended', () => {
  const facts = review(notes);
  assert.deepEqual(facts.errors, []);
  assert.equal(facts.requires, notes.connection.requires);
  assert.deepEqual(facts.origins, notes.connection.origins);
  assert.deepEqual(facts.permissions.map((permission) => permission.id), notes.permissions.map((permission) => permission.id));
  assert.equal(facts.observation, 'service');
  assert.equal(facts.removal, 'immediate', 'what a description does not say is shown as the default it gets');
  assert.deepEqual(facts.inputs.find((input) => input.name === 'admin_token'), { name: 'admin_token', description: notes.connection.inputs.admin_token.description, secret: true, optional: false });
  const text = reviewText(notes);
  assert.match(text, /Your values are sent only to: \{connection\.origin\}/);
  assert.match(text, /The description is valid/);
});

test('steps that need the owner, probes that are not plain reads and unprotected inputs are pointed out', () => {
  const description = structuredClone(notes);
  description.connection.inputs.admin_token.secret = false;
  description.procedures.revoke.unshift({ id: 'by_hand', manual: { title: 'Delete the key', instructions: ['Delete it in the settings.'] } });
  description.guarantees = { ...description.guarantees, expiry: 'owner', removal: 'owner' };
  description.permissions[1].probe = { ...description.permissions[1].probe, http: { ...description.permissions[1].probe.http, method: 'POST' }, safe: true, note: 'The body is refused after the permission check.' };
  const facts = review(description);
  assert.deepEqual(facts.byHand, [{ procedure: 'revoke', step: 'by_hand', kind: 'manual', title: 'Delete the key' }]);
  assert.deepEqual(facts.safeProbes, [{ permission: description.permissions[1].id, note: 'The body is refused after the permission check.' }]);
  const text = reviewText(description);
  assert.match(text, /admin_token.*not marked secret/);
  assert.match(text, /Ending an access takes you, by hand/);
  assert.match(text, /At the deadline you are asked to remove it by hand/);
});

test('the review says which permissions are tried with the credential and which are not', () => {
  const all = review(notes);
  assert.deepEqual(all.unprobed, [], 'every permission of the example has a probe');
  assert.doesNotMatch(reviewText(notes), /Not tried|No permission is tried/);

  const some = structuredClone(notes);
  delete some.permissions[1].probe;
  assert.deepEqual(review(some).unprobed, [some.permissions[1].id]);
  assert.match(reviewText(some), new RegExp(`Not tried, for want of a probe: ${some.permissions[1].id.replace('.', '\\.')}\\.`));

  const none = structuredClone(notes);
  for (const permission of none.permissions) delete permission.probe;
  assert.match(reviewText(none), /No permission is tried with the credential itself: the check rests on what the service reports/);
});

test('a description that is not valid says so, and the review does not throw on a broken document', () => {
  const facts = review({ oasi: '0.0.1-draft', type: 'service', permissions: 'none' });
  assert.ok(facts.errors.length > 0);
  assert.match(reviewText({}), /not valid/);
});
