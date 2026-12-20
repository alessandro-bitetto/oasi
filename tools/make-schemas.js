#!/usr/bin/env node
// Writes spec/schemas/*.json: JSON Schemas of the documents and messages of OASI, for editors and for
// implementations in other languages. They say structure only. The member lists come from the static
// check itself, so the two cannot drift: run this again after changing them.

import { mkdir, writeFile } from 'node:fs/promises';
import { MEMBERS } from '../src/description/check.js';
import { STATUSES, OBSERVATIONS, VERSION } from '../src/messages.js';

const here = (path) => new URL(path, import.meta.url);
const ID = `https://oasi.dev/schemas/${VERSION}`;

const text = { type: 'string' };
const whole = { type: 'integer' };
const flag = { type: 'boolean' };
const any = {};
const listOf = (items, more = {}) => ({ type: 'array', items, ...more });
const mapOf = (additionalProperties) => ({ type: 'object', additionalProperties });
const ref = (name) => ({ $ref: `#/$defs/${name}` });
const either = (...anyOf) => ({ anyOf });
const lines = { type: 'object', additionalProperties: false, required: ['='], properties: { '=': { type: 'array', items: { type: 'string' }, minItems: 1 } } };
const template = { anyOf: [{ type: 'string' }, lines], description: 'A template, or an expression: text that starts with "=", or its lines as { "=": [...] }.' };
const expression = { anyOf: [{ type: 'string', pattern: '^=' }, lines], description: 'An expression: "=" followed by JSONata, or its lines as { "=": [...] }.' };
const steps = listOf(ref('step'));
const statuses = either(listOf(either(whole, text)), expression);
const credential = { type: 'object', required: ['type'], properties: { type: { enum: ['http', 'sigv4', 'url', 'values', 'set'] } } };
const authentication = either({ type: 'object', required: ['type'], properties: { type: { enum: ['http', 'basic', 'sigv4', 'url', 'none'] } } }, expression);

// The type of every member the static check allows, by the kind of object it belongs to.
const TYPES = {
  description: {
    oasi: { const: VERSION }, type: { const: 'service' }, service: template, name: text, summary: text, documentation: text, authority: text,
    permissions: listOf(ref('permission'), { minItems: 1 }), rules: listOf(ref('rule')), baseline: listOf(ref('baseline')), limits: ref('limits'),
    credential, guarantees: ref('guarantees'), caveats: listOf(text), connection: ref('connection'),
    procedures: { type: 'object', additionalProperties: false, properties: { grant: steps, observe: steps, revoke: steps, renew: steps } },
    expressions: mapOf(any), provenance: { type: 'object' },
  },
  permission: { id: { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$' }, description: text, parameters: mapOf(ref('parameter')), entitlements: either(listOf(template), expression), probe: ref('probe'), native: any },
  parameter: { description: text, pattern: text, values: listOf(text), optional: flag, max_length: whole, example: text },
  probe: { http: ref('http'), sql: ref('sql'), command: ref('command'), allowed: statuses, refused: statuses, safe: flag, note: text },
  rule: { require: expression, message: text },
  baseline: { entitlement: template, description: text },
  limits: { min_ttl: whole, max_ttl: whole, settle: whole },
  guarantees: { expiry: { enum: ['service', 'authority', 'owner'] }, observation: { enum: OBSERVATIONS }, removal: { enum: ['immediate', 'expiry', 'owner'] }, backstop: whole },
  connection: { inputs: mapOf(ref('input')), origins: listOf(template, { minItems: 1 }), ca: template, authentication, session: steps, session_end: steps, requires: text, check: steps },
  input: { description: text, secret: flag, optional: flag, default: text, example: text },
  step: {
    id: text, if: expression, each: expression, pages: ref('pages'), http: ref('http'), sql: ref('sql'), command: ref('command'), generate: mapOf({ type: 'object' }), manual: ref('manual'), redirect: ref('redirect'), wait: ref('wait'),
    expect: statuses, message: template, retry: ref('retry'), save: mapOf(any), secret: mapOf(any), entitlements: either(listOf(template), expression), note: text,
  },
  http: {
    method: { enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'] }, origin: template, path: { type: 'string', pattern: '^/' },
    query: either({ type: 'object' }, expression), headers: either({ type: 'object' }, expression), json: any, form: either({ type: 'object' }, expression), multipart: either({ type: 'object' }, expression), body: template,
    auth: either({ enum: ['connection', 'credential', 'none'] }, authentication), timeout: { type: 'number' },
  },
  sql: { statements: listOf(text, { minItems: 1 }), auth: either({ enum: ['connection', 'credential'] }, authentication), transaction: flag },
  command: { run: any, target: template, auth: either({ enum: ['connection', 'credential'] }, authentication) },
  manual: { title: text, url: template, instructions: listOf(text), inputs: mapOf({ type: 'object' }) },
  redirect: { title: text, url: template, instructions: listOf(text) },
  wait: { seconds: { type: 'number', minimum: 0, maximum: 60 } },
  retry: { attempts: { type: 'integer', minimum: 1, maximum: 20 }, seconds: { type: 'number', minimum: 0, maximum: 30 }, from: text },
  pages: { next: expression, address: expression, max: { type: 'integer', minimum: 1, maximum: 100 } },
};
const REQUIRED = {
  description: ['oasi', 'type', 'service', 'permissions'], permission: ['id', 'description'], parameter: ['description'], rule: ['require', 'message'],
  baseline: ['entitlement'], connection: ['origins', 'requires'], input: ['description'], step: ['id'], wait: ['seconds'],
};

for (const [kind, members] of Object.entries(MEMBERS)) {
  const typed = Object.keys(TYPES[kind] ?? {});
  const missing = members.filter((name) => !typed.includes(name));
  const extra = typed.filter((name) => !members.includes(name));
  if (missing.length || extra.length) throw new Error(`${kind}: the schema and the static check disagree (missing ${missing.join(', ') || 'nothing'}, extra ${extra.join(', ') || 'nothing'})`);
}

const closed = (kind) => ({ type: 'object', additionalProperties: false, ...(REQUIRED[kind] ? { required: REQUIRED[kind] } : {}), properties: TYPES[kind] });
const { description: top, ...rest } = MEMBERS;
const description = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: `${ID}/description.json`,
  title: 'OASI service description',
  description: 'Structure of a service description (spec/descriptions.md). The static check of an implementation decides what is valid: it also reads the templates and expressions, which a schema cannot.',
  ...closed('description'),
  $defs: Object.fromEntries(Object.keys(rest).map((kind) => [kind, closed(kind)])),
};
void top;

const tried = { type: 'object', additionalProperties: false, required: ['against', 'on', 'result'], properties: { against: text, on: text, result: text, observation: { enum: OBSERVATIONS } } };
const catalogue = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: `${ID}/catalogue.json`,
  title: 'OASI catalogue of service descriptions',
  type: 'object',
  required: ['oasi', 'type', 'descriptions'],
  properties: {
    oasi: { const: VERSION }, type: { const: 'catalogue' }, name: text,
    descriptions: listOf({ type: 'object', required: ['name', 'url'], properties: { name: text, url: text, summary: text, documentation: text, service: text, tried } }),
  },
};

const id = { type: 'string', pattern: '^[A-Za-z0-9_-]{16,128}$' };
const hash = { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' };
const time = { type: 'integer', minimum: 0 };
const coordinate = { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' };
const key = { type: 'object', required: ['kty', 'crv', 'x', 'y'], properties: { kty: { const: 'EC' }, crv: { const: 'P-256' }, x: coordinate, y: coordinate }, not: { required: ['d'] } };
const permission = { type: 'object', additionalProperties: false, required: ['id'], properties: { id: text, parameters: mapOf(text) } };
const common = (type, more = {}) => ({ oasi: { const: VERSION }, type: { const: type }, id, time, authority: text, ...more });
const message = (type, required, properties) => ({ type: 'object', required: ['oasi', 'type', 'id', 'time', 'authority', ...required], properties: common(type, properties) });
const evidence = {
  type: 'object',
  required: ['observation', 'expiry'],
  properties: {
    observation: { enum: OBSERVATIONS }, expiry: { enum: ['service', 'authority', 'owner'] }, entitlements: listOf(text), probes: whole, checked: time,
    removed: { enum: ['service', 'unconfirmed', 'expiry'] },
  },
};
const messages = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: `${ID}/messages.json`,
  title: 'OASI messages',
  description: 'The payload of each signed message (spec/oasi.md). Receivers ignore members they do not know, except inside the entries of "permissions".',
  oneOf: ['request', 'status', 'revoke', 'list', 'proposal', 'decision', 'listing', 'receipt'].map((name) => ref(name)),
  $defs: {
    key,
    permission,
    evidence,
    request: message('request', ['service', 'permissions', 'ttl', 'purpose', 'subject'], {
      service: text, permissions: listOf(permission, { minItems: 1 }), ttl: { type: 'integer', minimum: 1 }, purpose: { type: 'string', minLength: 1, maxLength: 2000 },
      subject: { type: 'object', required: ['name', 'key'], properties: { name: { type: 'string', minLength: 1, maxLength: 200 }, key } },
      client: { type: 'object', properties: { name: { type: 'string', maxLength: 200 } } },
    }),
    status: message('status', [], { request: id, proposal: id, wait: { type: 'integer', minimum: 0 } }),
    revoke: message('revoke', ['request'], { request: id }),
    list: message('list', [], {}),
    proposal: message('proposal', ['description'], {
      description: { type: 'object' }, source: { type: 'string', maxLength: 2048 }, note: { type: 'string', maxLength: 2000 },
      test: { type: 'object', properties: { parameters: mapOf(text), outside: mapOf(text) } },
    }),
    decision: message('decision', ['reply_to', 'request', 'request_hash', 'status'], {
      reply_to: id, request: id, request_hash: hash, status: { enum: STATUSES }, reason: text,
      approval: { type: 'object', required: ['code'], properties: { code: { type: 'string', pattern: '^[0-9]{6}$' }, url: text } },
      grant: { type: 'object', required: ['permissions', 'expires', 'evidence'], properties: { permissions: listOf(permission), expires: time, credential: text, credential_expires: time, evidence } },
    }),
    listing: message('listing', ['reply_to', 'requests'], {
      reply_to: id,
      requests: listOf({ type: 'object', required: ['request', 'request_hash', 'service', 'status', 'subject'], properties: { request: id, request_hash: hash, service: text, status: { enum: ['pending', 'granted'] }, subject: text, expires: time } }),
    }),
    receipt: message('receipt', ['reply_to', 'proposal', 'proposal_hash', 'status'], {
      reply_to: id, proposal: id, proposal_hash: hash, status: { enum: ['pending', 'accepted', 'rejected'] }, service: text, observation: { enum: OBSERVATIONS }, reason: text,
      checks: listOf({ type: 'object', required: ['name', 'ok'], properties: { name: text, ok: flag, detail: text, skipped: flag } }),
    }),
  },
};

export const schemas = { description, catalogue, messages };

if (process.argv[1] === new URL(import.meta.url).pathname) {
  await mkdir(here('../spec/schemas/'), { recursive: true });
  for (const [name, schema] of Object.entries(schemas)) await writeFile(here(`../spec/schemas/${name}.json`), `${JSON.stringify(schema, null, 2)}\n`);
  console.log(Object.keys(schemas).join(', '));
}
