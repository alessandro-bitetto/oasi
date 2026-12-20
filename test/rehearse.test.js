// A rehearsal runs a description against the answers a document gives for its service.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { checkDescription, checkRehearsal, rehearseDescription } from '../src/description/index.js';

const read = async (name) => JSON.parse(await readFile(new URL(`../examples/notes/${name}`, import.meta.url), 'utf8'));
const notes = await read('notes.json');
const example = await read('notes.rehearsal.json');
const failed = (report) => report.checks.filter((check) => !check.ok).map((check) => `${check.name}: ${check.detail}`).join('\n');

test('the example description is coherent with its rehearsal, from the first call to a second removal', async () => {
  const report = await rehearseDescription({ description: notes, rehearsal: example });
  assert.equal(report.ok, true, failed(report));
  assert.equal(report.level, 'service');
  assert.equal(report.scenarios, 2);
  assert.deepEqual(report.asked, ['notes.read', 'notes.write']);
  const names = report.checks.map((check) => check.name);
  for (const name of ['read one notebook: grant', 'read one notebook: the credential can be used', 'read one notebook: revoke', 'read one notebook: revoke again', 'read and write one notebook: notices notes.write when it was not approved']) {
    assert.ok(names.includes(name), `the report has "${name}"`);
  }
});

test('a description that reads its answers wrongly does not pass', async () => {
  // It saves the key under a name the answer does not have.
  const wrongName = structuredClone(notes);
  wrongName.procedures.grant[0].save.key_id = '=response.body.key_id';
  let report = await rehearseDescription({ description: wrongName, rehearsal: example });
  assert.equal(report.ok, false);
  assert.match(failed(report), /read one notebook: grant: .*create_key/);

  // It asks the service for other scopes than the rehearsal says the service is sent.
  const otherScopes = structuredClone(notes);
  otherScopes.procedures.grant[0].http.json.scopes = "=[permissions.('note:' & $substringAfter(id, '.') & ':' & parameters.notebook)]";
  report = await rehearseDescription({ description: otherScopes, rehearsal: example });
  assert.match(failed(report), /the rehearsal has no answer for POST \/admin\/keys at https:\/\/notes\.example while the access is given and in force.*granted\[0\] differs in json\.scopes\[0\]/);

  // Its credential is built from a value nobody saved: the static check stops that one.
  const noSecret = structuredClone(notes);
  delete noSecret.procedures.grant[0].secret;
  report = await rehearseDescription({ description: noSecret, rehearsal: example });
  assert.equal(report.ok, false);
  assert.match(failed(report), /static checks/);
});

test('an observation that repeats what was asked is found out', async () => {
  const echo = structuredClone(notes);
  for (const permission of echo.permissions) delete permission.probe;
  // It makes its call, and reports the request instead of what the service answered.
  echo.procedures.observe = [{ id: 'read_key', http: { path: '/admin/keys/{state.key_id}' }, expect: '=$exists(response.body.id)', entitlements: "=permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook)" }];
  const rehearsal = structuredClone(example);
  for (const scenario of rehearsal.scenarios) {
    scenario.granted = scenario.granted.filter((exchange) => !exchange.when.path.startsWith('/notebooks'));
    scenario.removed = scenario.removed.filter((exchange) => !exchange.when.path.startsWith('/notebooks'));
  }
  const report = await rehearseDescription({ description: echo, rehearsal });
  assert.equal(report.ok, false);
  assert.match(failed(report), /notices notes\.(read|write) when it was not approved: the extra permission went unnoticed/);
});

test('calls nobody answers and answers nobody calls are both failures', async () => {
  const more = structuredClone(example);
  more.scenarios[0].granted.push({ when: { method: 'PUT', path: '/admin/keys/key_1/enable' }, answer: { status: 204 } });
  let report = await rehearseDescription({ description: notes, rehearsal: more });
  assert.match(failed(report), /read one notebook: every answer of the scenario was used: the description never made these calls: granted\[4\] PUT \/admin\/keys\/key_1\/enable/);
  more.scenarios[0].granted.at(-1).optional = true;
  report = await rehearseDescription({ description: notes, rehearsal: more });
  assert.equal(report.ok, true, failed(report));

  const less = structuredClone(example);
  less.scenarios[0].removed = less.scenarios[0].removed.filter((exchange) => exchange.when.method !== 'DELETE');
  report = await rehearseDescription({ description: notes, rehearsal: less });
  assert.match(failed(report), /read one notebook: revoke again: .*no answer for DELETE \/admin\/keys\/key_1 at https:\/\/notes\.example while the access is gone/);
});

test('every permission must be asked, and two of them together', async () => {
  const one = structuredClone(example);
  one.scenarios.pop();
  let report = await rehearseDescription({ description: notes, rehearsal: one });
  assert.match(failed(report), /every permission is asked in a scenario: never asked: notes\.write/);

  const apart = structuredClone(example);
  apart.scenarios[1].request.permissions.shift();
  apart.scenarios[1].granted[1].answer.body.scopes = ['notes:write:ops'];
  apart.scenarios[1].granted[2].answer = { status: 403 };
  report = await rehearseDescription({ description: notes, rehearsal: apart });
  assert.match(failed(report), /an extra permission would be noticed: no scenario asks for two permissions together.*notes\.read and notes\.write/);
});

test('a rehearsal that is not well formed says where', async () => {
  const errors = checkRehearsal({ oasi: '0.0.1-draft', type: 'rehearsal', scenarios: [{ name: 'x', request: { permissions: [{ id: 'notes.delete' }] }, granted: [{ when: { path: 'admin' }, answer: { status: 99 }, then: 1 }] }] }, notes);
  assert.match(errors.join('\n'), /asks for "notes\.delete", which the description does not have/);
  assert.match(errors.join('\n'), /granted\[0\]\.then is not a member of "exchange"/);
  assert.match(errors.join('\n'), /when\.path is the path of the call/);
  assert.match(errors.join('\n'), /answer\.status is an HTTP status/);
  const report = await rehearseDescription({ description: notes, rehearsal: { oasi: '0.0.1-draft', type: 'rehearsal', scenarios: [] } });
  assert.equal(report.ok, false);
  assert.match(failed(report), /the rehearsal document: "scenarios" must hold at least one scenario/);
});

test('SQL statements, a session that is refused once the role is gone, and what the owner does by hand', async () => {
  const description = {
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'postgres://{connection.host}/app',
    name: 'Db',
    permissions: [{
      id: 'table.read',
      description: 'Read every row of one table.',
      parameters: { table: { description: 'Table name', pattern: '[a-z_]{1,30}' } },
      native: { privilege: 'SELECT' },
      entitlements: ['SELECT on {table}'],
      probe: { sql: { statements: ['SELECT 1 FROM {table|ident} LIMIT 0'] }, refused: ['42501', '28P01'] },
    }],
    credential: { type: 'url', url: 'postgres://{state.role}:{secret.password}@{connection.host}/app' },
    connection: {
      inputs: { host: { description: 'Host and port' }, admin: { description: 'Administrator URL', secret: true } },
      origins: ['postgres://{connection.host}'],
      authentication: { type: 'url', url: '{connection.admin}' },
      requires: 'A role that can create roles.',
    },
    procedures: {
      grant: [
        { id: 'ticket', manual: { title: 'Open a ticket', instructions: ['Note the ticket number.'], inputs: { ticket: { description: 'Ticket number' } } } },
        { id: 'password', generate: { password: { bytes: 24 } } },
        { id: 'role', sql: { transaction: true, statements: ['CREATE ROLE {grant.name|ident} LOGIN PASSWORD {secret.password|literal}', 'GRANT {permissions[0].native.privilege|keyword} ON {permissions[0].parameters.table|ident} TO {grant.name|ident}'] }, save: { role: '{grant.name}' } },
      ],
      observe: [{ id: 'privileges', sql: { statements: ['SELECT privilege_type, table_name FROM information_schema.role_table_grants WHERE grantee = {grant.name|literal}'] }, entitlements: "=response.rows.(privilege_type & ' on ' & table_name)" }],
      revoke: [{ id: 'drop', sql: { statements: ['DROP ROLE IF EXISTS {grant.name|ident}'] } }],
    },
    guarantees: { expiry: 'authority', observation: 'service' },
  };
  const rehearsal = {
    oasi: '0.0.1-draft',
    type: 'rehearsal',
    connection: { host: 'db.example:5432', admin: 'postgres://admin:example-admin-password@db.example:5432/app' },
    scenarios: [{
      name: 'read one table',
      request: { permissions: [{ id: 'table.read', parameters: { table: 'orders' } }] },
      owner: { ticket: 'T-1' },
      granted: [
        { when: { sql: 'CREATE ROLE "oasi-*" LOGIN PASSWORD *' } },
        { when: { sql: 'GRANT SELECT ON "orders" TO "oasi-*"' } },
        { when: { sql: 'SELECT privilege_type, table_name FROM information_schema.role_table_grants WHERE grantee = *' }, answer: { rows: [{ privilege_type: 'SELECT', table_name: 'orders' }] } },
        { when: { sql: 'SELECT 1 FROM "orders" LIMIT 0', user: 'oasi-*' }, answer: { rows: [] } },
      ],
      removing: [{ when: { sql: 'DROP ROLE IF EXISTS "oasi-*"' } }],
      removed: [
        { when: { sql: 'DROP ROLE IF EXISTS "oasi-*"' } },
        { when: { sql: 'connect', user: 'oasi-*' }, answer: { error: { code: '28P01', message: 'password authentication failed' } } },
        { when: { sql: 'SELECT privilege_type, table_name FROM information_schema.role_table_grants WHERE grantee = *' }, answer: { rows: [] } },
      ],
    }],
  };
  const report = await rehearseDescription({ description, rehearsal });
  assert.equal(report.ok, true, failed(report));
  assert.equal(report.level, 'service');

  // Without what the owner types, the step by hand has no value.
  const silent = structuredClone(rehearsal);
  delete silent.scenarios[0].owner;
  assert.match(failed(await rehearseDescription({ description, rehearsal: silent })), /read one table: grant: .*the owner gave no value for ticket/);
});

test('commands over a protocol of the service itself: words, documents, and a refusal at the door once the account is gone', async () => {
  const description = {
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'store://{connection.host}',
    name: 'Store',
    permissions: [{
      id: 'keys.read',
      description: 'Read the keys under one prefix.',
      parameters: { prefix: { description: 'Key prefix', pattern: '[a-z]{1,20}' } },
      entitlements: ['read {prefix}'],
      probe: { command: { run: ['GET', '{prefix}:oasi-none'] }, refused: ['NOPERM', 'WRONGPASS'], safe: true, note: 'GET reads one key and changes nothing.' },
    }],
    credential: { type: 'url', url: 'store://{state.account}:{secret.password}@{connection.host}' },
    connection: {
      inputs: { host: { description: 'Host and port' }, admin: { description: 'Administrator URL', secret: true } },
      origins: ['store://{connection.host}'],
      authentication: { type: 'url', url: '{connection.admin}' },
      requires: 'An account that can manage accounts.',
    },
    procedures: {
      grant: [
        { id: 'password', generate: { password: { bytes: 24 } } },
        { id: 'account', command: { run: "=$append(['ACCOUNT', 'SET', grant.name, 'on', '>' & secret.password], permissions.('read:' & parameters.prefix))" }, expect: ['ok'], save: { account: '{grant.name}' } },
        { id: 'record', command: { target: 'admin', run: { note: 'made for {grant.id}', account: '{grant.name}', until: '=grant.expires' } }, expect: ['ok'] },
      ],
      observe: [{ id: 'account', command: { run: ['ACCOUNT', 'GET', '{grant.name}'] }, expect: ['ok'], entitlements: "=response.result.rights.('read ' & $)" }],
      revoke: [{ id: 'delete', command: { run: ['ACCOUNT', 'DEL', '{grant.name}'] }, expect: ['ok'] }],
    },
    guarantees: { expiry: 'authority', observation: 'service' },
  };
  assert.deepEqual(checkDescription(description).errors, []);
  const rehearsal = {
    oasi: '0.0.1-draft',
    type: 'rehearsal',
    connection: { host: 'store.example:7000', admin: 'store://admin:example-admin-password@store.example:7000' },
    scenarios: [{
      name: 'read one prefix',
      request: { permissions: [{ id: 'keys.read', parameters: { prefix: 'jobs' } }] },
      granted: [
        { when: { command: ['ACCOUNT', 'SET', 'oasi-*', 'on', '>*', 'read:jobs'], user: 'admin' }, answer: { result: 'OK' } },
        { when: { command: { account: 'oasi-*' }, target: 'admin' }, answer: { result: { ok: 1 } } },
        { when: { command: ['ACCOUNT', 'GET', 'oasi-*'] }, answer: { result: { rights: "=[$substringAfter(calls[command[1] = 'SET'].command[5], ':')]" } } },
        { when: { command: ['GET', 'jobs:oasi-none'], user: 'oasi-*' }, answer: { result: null } },
      ],
      removing: [{ when: { command: ['ACCOUNT', 'DEL', 'oasi-*'] }, answer: { result: 1 } }],
      removed: [
        { when: { command: ['ACCOUNT', 'DEL', 'oasi-*'] }, answer: { result: 0 } },
        { when: { command: 'connect', user: 'oasi-*' }, answer: { error: { code: 'WRONGPASS', message: 'no such account' } } },
        { when: { command: ['ACCOUNT', 'GET', 'oasi-*'] }, answer: { result: null } },
      ],
    }],
  };
  const report = await rehearseDescription({ description, rehearsal });
  assert.equal(report.ok, true, failed(report));
  assert.equal(report.level, 'service');

  // A command, just like an SQL step, stays on an origin the owner saw.
  const elsewhere = structuredClone(rehearsal);
  elsewhere.connection.admin = 'store://admin:example-admin-password@other.example:7000';
  assert.match(failed(await rehearseDescription({ description, rehearsal: elsewhere })), /command at store:\/\/other.example:7000 is not one of connection.origins/);

  // A command that no exchange answers is said with its words.
  const short = structuredClone(rehearsal);
  short.scenarios[0].granted.splice(1, 1);
  assert.match(failed(await rehearseDescription({ description, rehearsal: short })), /no answer for command \{"note":"made for /);

  // A probe that is a command says itself that it only reads: the Authority knows the words of no protocol.
  const unsaid = structuredClone(description);
  delete unsaid.permissions[0].probe.safe;
  assert.match(checkDescription(unsaid).errors.join('\n'), /probe is a command, and nothing tells the Authority that it only reads/);

  // A step by hand cannot stand in a command, and a command needs what is sent.
  const empty = structuredClone(description);
  delete empty.procedures.revoke[0].command.run;
  assert.match(checkDescription(empty).errors.join('\n'), /procedures\.revoke\[0\]\.command\.run is what is sent/);
});

test('a rehearsal takes no time: waits and the time a service is given to settle are skipped', async () => {
  const slow = structuredClone(notes);
  slow.limits = { ...slow.limits, settle: 300 };
  slow.procedures.grant.push({ id: 'pause', wait: { seconds: 30 } });
  const missing = structuredClone(example);
  // The service reports less than was asked: with a real service the check would wait five minutes.
  missing.scenarios[0].granted[1].answer.body.scopes = [];
  const started = Date.now();
  const report = await rehearseDescription({ description: slow, rehearsal: missing });
  assert.ok(Date.now() - started < 5000, 'no real waiting');
  assert.match(failed(report), /read one notebook: grant: the service gave less than was asked: notes:read:ops/);
});

test('a service the Authority cannot call is described by hand, and says that nothing is observed', async () => {
  const description = {
    oasi: '0.0.1-draft',
    type: 'service',
    service: 'cache://{connection.address}',
    name: 'Cache',
    permissions: [{ id: 'keys.read', description: 'Read the keys under one prefix.', parameters: { prefix: { description: 'Key prefix', pattern: '[a-z]{1,20}' } } }],
    credential: { type: 'url', url: 'cache://{grant.name}:{secret.password}@{connection.address}', summary: 'For a client of the cache.' },
    connection: { inputs: { address: { description: 'Host and port' } }, origins: ['cache://{connection.address}'], authentication: { type: 'none' }, requires: 'Nothing: the owner does every step.' },
    procedures: {
      grant: [
        { id: 'create_user', manual: { title: 'Create the user {grant.name}', instructions: ['Create a user named {grant.name} that can read {permissions[0].parameters.prefix}:*.', 'Paste the line the server shows for it.'], inputs: { password: { description: 'Its password', secret: true }, shown: { description: 'The line the server shows' } } } },
        { id: 'as_asked', expect: "=$contains(state.shown, grant.name) and $contains(state.shown, permissions[0].parameters.prefix & ':*')", message: 'The user the server shows is not the one asked for.' },
      ],
      revoke: [{ id: 'delete_user', manual: { title: 'Delete the user {grant.name}', instructions: ['Delete the user {grant.name}.'] } }],
    },
    guarantees: { expiry: 'owner', removal: 'owner', observation: 'none' },
  };
  const rehearsal = {
    oasi: '0.0.1-draft',
    type: 'rehearsal',
    connection: { address: 'cache.example:6000' },
    scenarios: [{ name: 'read one prefix', request: { permissions: [{ id: 'keys.read', parameters: { prefix: 'jobs' } }] }, owner: { password: 'example-password-0001', shown: 'user oasi-rehearsal-1 on ~jobs:* +@read' } }],
  };
  let report = await rehearseDescription({ description, rehearsal });
  // The name the owner pasted is not the name of the grant: the slip is caught.
  assert.match(failed(report), /read one prefix: grant: .*not the one asked for/);
  const shown = [];
  await rehearseDescription({ description: { ...description, procedures: { ...description.procedures, grant: [description.procedures.grant[0]] } }, rehearsal, log: (event) => shown.push(event) });
  report = await rehearseDescription({ description: { ...description, procedures: { ...description.procedures, grant: [description.procedures.grant[0]] } }, rehearsal });
  assert.equal(report.ok, true, failed(report));
  assert.equal(report.level, 'none');
  assert.match(report.checks.find((check) => check.name === 'read one prefix: revoke').detail, /rests on the owner's word/);

  // What a person types is not what the service answers: observe cannot ask the owner.
  const asking = structuredClone(description);
  asking.procedures.observe = [{ id: 'look', manual: { title: 'Look', instructions: ['Type what the server shows.'], inputs: { seen: { description: 'What it shows' } } }, entitlements: '=[state.seen]' }];
  asking.permissions[0].entitlements = ['read {prefix}'];
  asking.guarantees.observation = 'probes';
  assert.match(failed(await rehearseDescription({ description: asking, rehearsal })), /procedures\.observe cannot ask the owner/);
});

test('the time stands still, a form in parts is read as a form, and a number is written as one', async () => {
  const description = structuredClone(notes);
  description.procedures.grant[0].http = { method: 'POST', path: '/admin/keys', multipart: { name: '{grant.name}', seconds: '{grant.ttl}', scopes: "=$join(permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook), ',')" } };
  const rehearsal = structuredClone(example);
  // Left as it was, the exchange asks for JSON, and the message says where the call differs.
  let report = await rehearseDescription({ description, rehearsal });
  assert.match(failed(report), /granted\[0\] differs in json: it has an object, the call has nothing/);
  for (const scenario of rehearsal.scenarios) {
    const create = scenario.granted.find((exchange) => exchange.when.method === 'POST' && exchange.when.path === '/admin/keys');
    create.when = { method: 'POST', path: '/admin/keys', form: { seconds: String(scenario.request.ttl ?? 900), scopes: '*' } };
    create.answer.body.scopes = "=$split(call.form.scopes, ',')";
  }
  for (let run = 0; run < 3; run += 1) {
    report = await rehearseDescription({ description, rehearsal });
    assert.equal(report.ok, true, failed(report));
  }
});

test('an answer may work out its status, and a grant that fails names its cause, with its removal answered as a removal', async () => {
  const counted = structuredClone(example);
  counted.scenarios[0].granted[0].answer.status = '=200 + 1';
  assert.deepEqual(checkRehearsal(counted, notes), []);
  let report = await rehearseDescription({ description: notes, rehearsal: counted });
  assert.equal(report.ok, true, failed(report));

  const worded = structuredClone(example);
  worded.scenarios[0].granted[0].answer.status = '="created"';
  report = await rehearseDescription({ description: notes, rehearsal: worded });
  assert.match(failed(report), /with the status "created": an HTTP status is a whole number from 200 to 599/);

  // The read back of the key fails. What the grant created is removed with the calls of a removal, so the
  // report names the read that failed and nothing about a call the rehearsal would not have answered.
  const broken = structuredClone(example);
  broken.scenarios[0].granted[1].answer = { status: 500 };
  report = await rehearseDescription({ description: notes, rehearsal: broken });
  const grant = report.checks.find((check) => check.name === 'read one notebook: grant');
  assert.equal(grant.ok, false);
  assert.match(grant.detail, /GET \/admin\/keys\/key_1 answered 500/);
  assert.doesNotMatch(grant.detail, /Cleanup also failed|has no answer/);

  // When the removal fails as well, the cause comes first and the removal is said to follow from it.
  const stuck = structuredClone(broken);
  stuck.scenarios[0].removing[0].answer = { status: 500 };
  report = await rehearseDescription({ description: notes, rehearsal: stuck });
  assert.match(failed(report), /read one notebook: grant: .*GET \/admin\/keys\/key_1 answered 500[^\n]*\n\s+Repair that first\. The removal of what the grant had created failed after it/);
});

test('after removal even a permission that was never granted must not work', async () => {
  const rehearsal = structuredClone(example);
  rehearsal.scenarios[0].removed[3].answer.status = 204;
  const report = await rehearseDescription({ description: notes, rehearsal });
  assert.match(failed(report), /the old credential still works: notes.write answered 204/);
});

test('a broken computed answer is not proof of removal', async () => {
  const rehearsal = structuredClone(example);
  rehearsal.scenarios[0].removed[1].answer.status = '="missing"';
  const report = await rehearseDescription({ description: notes, rehearsal });
  assert.match(failed(report), /removed\[1\] could not answer GET .*with the status "missing"/);
});

test('each scenario and its excess check start at the first shared answer and run connection.check', async () => {
  const description = structuredClone(notes);
  description.connection.check.push({ id: 'check_again', http: { path: '/admin/keys' }, expect: [204] });
  const rehearsal = structuredClone(example);
  rehearsal.always.push({ when: { path: '/admin/keys' }, answer: { status: 204 } });
  for (const scenario of rehearsal.scenarios) scenario.granted[0].answer.status = '=$exists(calls[0].answer.body.keys) ? 201 : 400';
  const report = await rehearseDescription({ description, rehearsal });
  assert.equal(report.ok, true, failed(report));
});

test('an observation that claims to read the service must notice the extra permission itself', async () => {
  const echo = structuredClone(notes);
  echo.procedures.observe[0].entitlements = "=[permissions.('notes:' & $substringAfter(id, '.') & ':' & parameters.notebook)]";
  const report = await rehearseDescription({ description: echo, rehearsal: example });
  assert.match(failed(report), /only a probe noticed it/);
  echo.guarantees.observation = 'probes';
  const honest = await rehearseDescription({ description: echo, rehearsal: example });
  assert.equal(honest.ok, true, failed(honest));
});

test('a rate limit or server failure after deletion cannot establish removal', async () => {
  for (const [index, status] of [[1, 503], [2, 429], [3, 500]]) {
    const outage = structuredClone(example);
    outage.scenarios[0].removed[index].answer = { status };
    const report = await rehearseDescription({ description: notes, rehearsal: outage });
    assert.match(failed(report), /cannot confirm removal/);
  }
});
