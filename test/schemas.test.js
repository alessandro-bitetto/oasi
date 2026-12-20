// The published JSON Schemas are generated, are current, and accept the documents and messages this
// repository itself ships.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { schemas } from '../tools/make-schemas.js';

const here = (path) => new URL(path, import.meta.url);
const json = async (path) => JSON.parse(await readFile(here(path), 'utf8'));

// The part of JSON Schema the generator uses, and no more.
function violations(schema, value, root = schema, at = '$') {
  const out = [];
  const fail = (text) => out.push(`${at} ${text}`);
  if (schema.$ref) return violations(schema.$ref.slice(2).split('/').reduce((node, name) => node[name], root), value, root, at);
  if (schema.const !== undefined && value !== schema.const) fail(`must be ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) fail(`must be one of ${schema.enum.join(', ')}`);
  if (schema.anyOf && !schema.anyOf.some((one) => violations(one, value, root, at).length === 0)) fail('fits none of the allowed forms');
  if (schema.oneOf && schema.oneOf.filter((one) => violations(one, value, root, at).length === 0).length !== 1) fail('must fit exactly one form');
  if (schema.not && violations(schema.not, value, root, at).length === 0) fail('is not allowed');
  const kind = Array.isArray(value) ? 'array' : value === null ? 'null' : Number.isInteger(value) ? 'integer' : typeof value;
  if (schema.type && !(schema.type === kind || (schema.type === 'number' && kind === 'integer'))) return [...out, `${at} must be ${schema.type}`];
  if (typeof value === 'string') {
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) fail(`must match ${schema.pattern}`);
    if (schema.minLength !== undefined && value.length < schema.minLength) fail('is too short');
    if (schema.maxLength !== undefined && value.length > schema.maxLength) fail('is too long');
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) fail(`must be at least ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) fail(`must be at most ${schema.maximum}`);
  }
  if (kind === 'array') {
    if (schema.minItems !== undefined && value.length < schema.minItems) fail('has too few items');
    if (schema.items) value.forEach((item, index) => out.push(...violations(schema.items, item, root, `${at}[${index}]`)));
  }
  if (kind === 'object') {
    for (const name of schema.required ?? []) if (value[name] === undefined) fail(`needs ${name}`);
    for (const [name, member] of Object.entries(value)) {
      if (schema.properties?.[name]) out.push(...violations(schema.properties[name], member, root, `${at}.${name}`));
      else if (schema.additionalProperties === false) fail(`has an unknown member ${name}`);
      else if (schema.additionalProperties) out.push(...violations(schema.additionalProperties, member, root, `${at}.${name}`));
    }
  }
  return out;
}

test('the schemas on disk are the ones the generator writes', async () => {
  for (const [name, schema] of Object.entries(schemas)) {
    assert.deepEqual(await json(`../spec/schemas/${name}.json`), JSON.parse(JSON.stringify(schema)), `spec/schemas/${name}.json is stale: run node tools/make-schemas.js`);
  }
});

test('the description schema accepts every description in this repository, and refuses a misspelt member', async () => {
  const files = ['../examples/notes/notes.json'];
  const catalogue = await readdir(here('../catalogue/')).catch(() => []);
  for (const name of catalogue) if (name.endsWith('.json') && name !== 'index.json') files.push(`../catalogue/${name}`);
  for (const file of files) assert.deepEqual(violations(schemas.description, await json(file)), [], file);

  const notes = await json('../examples/notes/notes.json');
  assert.match(violations(schemas.description, { ...notes, garantees: {} }).join('\n'), /unknown member garantees/);
  assert.match(violations(schemas.description, { ...notes, guarantees: { expiry: 'never' } }).join('\n'), /guarantees\.expiry must be one of/);
  const broken = structuredClone(notes);
  broken.procedures.grant[0].htpp = {};
  assert.match(violations(schemas.description, broken).join('\n'), /procedures\.grant\[0\] has an unknown member htpp/);
});

test('the message schema accepts every example message, and the catalogue schema the catalogue', async () => {
  for (const name of ['request', 'status', 'revoke', 'pending', 'granted', 'revoked', 'proposal', 'receipt']) {
    assert.deepEqual(violations(schemas.messages, await json(`../spec/examples/${name}.json`)), [], name);
  }
  const request = await json('../spec/examples/request.json');
  assert.notDeepEqual(violations(schemas.messages, { ...request, ttl: 'long' }), []);
  assert.notDeepEqual(violations(schemas.messages, { ...request, subject: { ...request.subject, key: { ...request.subject.key, d: 'AAAA' } } }), [], 'a private key is never sent');
  const index = await json('../catalogue/index.json').catch(() => undefined);
  if (index) assert.deepEqual(violations(schemas.catalogue, index), []);
});
