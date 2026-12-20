// The `oasi` command line.

import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { checkDescription } from '../description/check.js';
import { testDescription } from '../description/acceptance.js';
import { rehearseDescription } from '../description/rehearse.js';
import { review, reviewText } from '../description/review.js';
import { DEFAULT_CATALOGUE, findInCatalogue, published, readCatalogue, readDescription } from '../description/source.js';
import { checkAuthority } from '../conformance.js';
import { OasiError } from '../messages.js';
import release from '../../package.json' with { type: 'json' };
import { ownerConsole } from './console.js';
import { GenericAuthority } from './generic.js';
import { mcpServer } from './mcp.js';
import { listen } from './server.js';
import { Session, callWith, summary } from './session.js';
import { openSql } from './sql.js';
import { openCommand } from './command.js';
import { trusting } from './tls.js';
import { readJson, writePrivate } from './store.js';

const HELP = `oasi, Open Agent-Service Integration (${release.version})
  oasi --version                   Print the release version.

Ask for access
  oasi services <authority>
      What can be asked at an Authority.
  oasi request <authority> <service> <permission> [parameter=value ...] [<permission> ...]
               --purpose <text> [--ttl <seconds>] [--subject <name>] [--no-wait]
      Ask for access and wait for the owner's decision.
  oasi status <request>            Where a request stands.
  oasi fetch <request> <url> [-X <method>] [-H <name: value>] [-d <body>]
      Call the service with the granted credential attached.
  oasi credential <request>        Print the opened credential, for scripts. Treat the output as a secret.
  oasi revoke <request> [--authority <authority>]
      End the access now. With --authority, also a request this machine has no record of.
  oasi requests [<authority>]
      Requests started from this machine. With an Authority: what this client has open there.

Run an Authority
  oasi authority serve [--url <url>] [--port <port>] [--host <host>] [--dir <directory>] [--name <name>]
      Serve a generic Authority. The owner's console is at <url>/owner.
  oasi authority connect <description.json | address> [input=value ...] [--connection <file>]
               [--with <parameter>=<value>] [--outside <parameter>=<value>] [--baseline <entitlement>]
               [--dir <directory>]
      Connect a service through its description. With --with, the acceptance test runs first.
      --baseline names something every identity has in your installation, on top of what the
      description lists.

  oasi authority check <authority> [<service> <permission> [parameter=value ...]]
      Check any Authority against the specification, yours or somebody else's. With a service
      and permissions, a whole exchange is tried too and somebody has to approve it.

Integrate a service nobody integrated yet
  oasi description check <file | address>
  oasi description show <file | address> [--json]
      What an owner reads before connecting it: the rights it needs, where the values are
      sent, what clients could ask for, how a grant is checked and ended, and the caveats.
  oasi description test <file | address> [input=value ...] [--connection <file>]
               --with <parameter>=<value> [--outside <parameter>=<value>] [--expiry <seconds>]
               [--baseline <entitlement>] [--pairs all|ring] [--verbose] [--json]
      Try a description against a real account: grant each permission alone, check what the
      service really gave, remove it, and make sure extra access is noticed. --verbose shows
      every call, what the service answered to each read of the observation, what was
      reported and what each probe answered. A connection file
      is a JSON object with one text value for each connection input.
  oasi description rehearse <description.json> <rehearsal.json> [--verbose] [--json]
      Run a description with no account and no network, against a document that says what
      its service answers to each call: connect, grant, check, remove, remove again. It shows
      that the description is coherent with those answers. Whether the service really answers
      so is what "oasi description test" shows.
  oasi find [<service address>] [words ...] [--catalogue <address>]
      Look for a description somebody already wrote: the one the service publishes about
      itself, and those of a catalogue (default ${DEFAULT_CATALOGUE}).
  oasi propose <authority> <description.json | address> [--with <parameter>=<value>] [--outside <parameter>=<value>]
               [--note <text>] [--no-wait]
      Send a description to an Authority. Its owner tries it and connects the service.

For agent hosts
  oasi mcp [--authority <url>] [--name <name>] [--catalogue <address> ...] [--no-catalogue]
      An MCP server on standard input and output. Catalogues are where it looks for
      descriptions that exist already.

Connection inputs can be given as input=value, in a JSON file, or in environment variables
named OASI_CONNECTION_<INPUT>.
`;

const print = (value) => console.log(typeof value === 'string' ? value : JSON.stringify(value, null, 2));

function pairs(list = []) {
  const out = {};
  for (const entry of list) {
    const cut = entry.indexOf('=');
    if (cut < 1) throw new Error(`expected name=value, got "${entry}"`);
    out[entry.slice(0, cut)] = entry.slice(cut + 1);
  }
  return out;
}

async function connectionValues(description, { file, inline }) {
  const values = file ? await readJson(file) : {};
  for (const name of Object.keys(description.connection?.inputs ?? {})) {
    const fromEnv = process.env[`OASI_CONNECTION_${name.toUpperCase()}`];
    if (fromEnv !== undefined && values[name] === undefined) values[name] = fromEnv;
  }
  return { ...values, ...inline };
}

function printChecks(checks) {
  for (const check of checks ?? []) {
    const mark = check.name === 'warning' ? '!' : check.skipped ? '-' : check.ok ? '✓' : '✗';
    console.log(`${mark} ${check.name}${check.skipped ? ' (not tried)' : ''}${check.detail ? `: ${check.detail}` : ''}`);
  }
}

// What --verbose shows: every call a procedure makes, what the service reported, what each probe answered.
function trace(event) {
  const line = (text) => console.error(`  · ${text}`);
  if (event.note) return console.error(`\n  ${event.note}`);
  if (event.answered) return line(`    ${event.answered} ← ${event.status}, from ${event.from}`);
  if (event.procedure) return console.error(`  ${event.procedure}`);
  if (event.skipped) return line(`${event.step}: skipped, its "if" does not hold`);
  if (event.step) {
    const failed = !event.failed ? '' : event.meant === 'gone' ? '  ← it ends here: after the removal that is expected' : '  ← the step failed here';
    line(`${event.step}${event.item === undefined ? '' : `[${event.item}]`}: ${event.request ?? event.action} → ${event.status}${failed}`);
    if (event.answer !== undefined) line(`    the service answered: ${event.answer}`);
    return undefined;
  }
  if (event.probe) {
    const aim = Object.entries(event.parameters ?? {}).map(([name, value]) => `${name}=${value}`).join(' ');
    const asked = `probe ${event.probe}${aim ? ` ${aim}` : ''}: answered ${event.status}`;
    // Asked after the end: any answer but "allowed" is right.
    if (event.meant === 'gone') return line(`${asked}, asked after the end${event.expect === 'allowed' && event.ok ? '  ← it still works' : ': no longer allowed'}`);
    // Asked while a permission was slipped in: a "wrong" answer is the excess being noticed.
    if (event.meant === 'noticed') return line(`${asked}, should be ${event.expect}${event.ok ? '' : '  ← noticed'}`);
    return line(`${asked}, should be ${event.expect}${event.ok ? '' : '  ← wrong'}`);
  }
  if (event.observed) {
    line(`observe reports: ${event.observed.join(', ') || 'nothing'}`);
    line(`expected: ${event.expected.join(', ') || 'nothing'}${event.baseline.length ? `; every identity has: ${event.baseline.join(', ')}` : ''}`);
  }
  return undefined;
}

// A description by file name or by address. An address with no path is the service's own well-known document.
async function loadDescription(where) {
  if (/^https?:\/\//i.test(where)) return readDescription(where);
  return { description: JSON.parse(await readFile(where, 'utf8')), source: undefined };
}

function authorityDirectory(given) {
  return given ?? (process.env.OASI_HOME ? join(process.env.OASI_HOME, 'authority') : join(homedir(), '.oasi', 'authority'));
}

// ---- descriptions ------------------------------------------------------------------------------

async function description(args) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      connection: { type: 'string' },
      with: { type: 'string', multiple: true },
      outside: { type: 'string', multiple: true },
      expiry: { type: 'string' },
      baseline: { type: 'string', multiple: true },
      pairs: { type: 'string' },
      json: { type: 'boolean' },
      verbose: { type: 'boolean' },
    },
  });
  const [action, file, ...rest] = positionals;
  if (!file || !['check', 'show', 'test', 'rehearse'].includes(action)) throw new Error('usage: oasi description check|show|test|rehearse <file | address>');
  if (values.pairs !== undefined && !['all', 'ring'].includes(values.pairs)) throw new Error('--pairs takes "all" or "ring"');
  if (action === 'rehearse' && /^https?:\/\//i.test(file)) throw new Error('an offline rehearsal needs a local description file');
  const { description: document, source } = await loadDescription(file);
  if (action === 'show') {
    const facts = review(document);
    if (values.json) print(facts);
    else console.log(reviewText(document));
    return facts.errors.length ? 1 : 0;
  }
  if (action === 'check') {
    const { errors, warnings } = checkDescription(document);
    if (values.json) print({ ok: errors.length === 0, errors, warnings });
    else {
      for (const warning of warnings) console.log(`! ${warning}`);
      for (const error of errors) console.log(`✗ ${error}`);
      if (!errors.length) console.log(`✓ ${file} is a valid description of ${document.name ?? document.service}`);
    }
    return errors.length ? 1 : 0;
  }
  if (action === 'rehearse') {
    if (!rest[0]) throw new Error('usage: oasi description rehearse <description.json> <rehearsal.json> [--verbose] [--json]');
    const report = await rehearseDescription({ description: document, rehearsal: JSON.parse(await readFile(rest[0], 'utf8')), log: values.verbose ? trace : undefined });
    if (values.json) print(report);
    else {
      printChecks(report.checks);
      console.log(report.ok
        ? `\nREHEARSED. ${report.scenarios} scenario${report.scenarios === 1 ? '' : 's'}, ${report.calls} calls answered. Effective access would be observed by: ${report.level}\nThis shows that the description is coherent with the answers of the rehearsal. Whether the service really answers so is what "oasi description test" shows, at a real account.`
        : '\nFAIL');
    }
    return report.ok ? 0 : 1;
  }
  const report = await testDescription({
    description: document,
    connection: await connectionValues(document, { file: values.connection, inline: pairs(rest) }),
    parameters: pairs(values.with),
    outside: pairs(values.outside),
    expiry: values.expiry ? Number(values.expiry) : undefined,
    baseline: values.baseline,
    pairs: values.pairs,
    runtime: { sql: openSql, command: openCommand, trusting, log: values.verbose ? trace : undefined },
  });
  if (values.json) print(report);
  else {
    printChecks(report.checks);
    console.log(report.ok ? `\nPASS. Effective access is observed by: ${report.level}` : '\nFAIL');
  }
  return report.ok ? 0 : 1;
}

// ---- the Authority -----------------------------------------------------------------------------

async function authority(args) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      dir: { type: 'string' },
      url: { type: 'string' },
      port: { type: 'string' },
      host: { type: 'string' },
      name: { type: 'string' },
      connection: { type: 'string' },
      with: { type: 'string', multiple: true },
      outside: { type: 'string', multiple: true },
      baseline: { type: 'string', multiple: true },
    },
  });
  const [action, ...rest] = positionals;
  const directory = authorityDirectory(values.dir);
  const config = (await readJson(join(directory, 'config.json')).catch(() => undefined)) ?? {};

  if (action === 'serve') {
    const port = Number(values.port ?? (values.url ? new URL(values.url).port || 443 : (config.port ?? 4180)));
    const url = (values.url ?? config.url ?? `http://127.0.0.1:${port}`).replace(/\/+$/, '');
    const generic = await GenericAuthority.open({ directory, url, name: values.name ?? config.name });
    await writePrivate(join(directory, 'config.json'), { url, port, name: values.name ?? config.name });
    const { close } = await listen(generic.authority, { port, host: values.host ?? '127.0.0.1', fallback: ownerConsole(generic) });
    console.log(`Authority    ${url}`);
    console.log(`Owner        ${url}/owner?token=${generic.ownerToken}`);
    console.log(`Services     ${generic.services().length ? generic.services().map((service) => service.name).join(', ') : 'none yet'}`);
    for (const problem of generic.problems) console.log(`! ${problem}`);
    await new Promise((resolve) => {
      process.once('SIGINT', resolve);
      process.once('SIGTERM', resolve);
    });
    await close();
    return 0;
  }

  if (action === 'connect') {
    const [file, ...inline] = rest;
    if (!file) throw new Error('usage: oasi authority connect <description.json | address> [input=value ...]');
    const { description: document, source } = await loadDescription(file);
    const connection = await connectionValues(document, { file: values.connection, inline: pairs(inline) });
    const test = values.with ? { parameters: pairs(values.with), outside: pairs(values.outside) } : undefined;
    const baseline = values.baseline ?? [];
    let result;
    const owner = (await readJson(join(directory, 'owner.json')).catch(() => undefined))?.token;
    const running = config.url && owner ? await fetch(`${config.url}/owner/api/state`, { headers: { authorization: `Bearer ${owner}` } }).then((response) => response.ok, () => false) : false;
    if (running) {
      const response = await fetch(`${config.url}/owner/api/connect`, { method: 'POST', headers: { authorization: `Bearer ${owner}`, 'content-type': 'application/json' }, body: JSON.stringify({ description: document, connection, test, baseline }) });
      result = await response.json();
      if (!response.ok) throw new Error(result.message);
    } else {
      if (!config.url && !values.url) throw new Error('run "oasi authority serve" once first, or pass --url, so that the Authority knows its address');
      const generic = await GenericAuthority.open({ directory, url: values.url ?? config.url, name: config.name });
      result = await generic.connect(document, connection, { test, baseline });
    }
    printChecks(result.report?.checks);
    if (!result.connected) return console.log('\nNot connected: the description did not pass its test.'), 1;
    console.log(`Connected ${result.service}${result.report ? `. Effective access is observed by: ${result.report.level}` : ' (not tested: pass --with to run the acceptance test)'}`);
    return 0;
  }
  if (action === 'check') {
    const [url, service, ...tokens] = rest;
    if (!url) throw new Error('usage: oasi authority check <authority> [<service> <permission> [parameter=value ...]]');
    const report = await checkAuthority(url, { exchange: service ? { service, permissions: parsePermissions(tokens) } : undefined, log: (line) => console.log(line) });
    console.log(report.ok ? '\nPASS' : '\nFAIL');
    return report.ok ? 0 : 1;
  }
  throw new Error('usage: oasi authority serve|connect|check');
}

// ---- the client --------------------------------------------------------------------------------

function parsePermissions(tokens) {
  const permissions = [];
  for (const token of tokens) {
    const cut = token.indexOf('=');
    if (cut < 1) permissions.push({ id: token, parameters: {} });
    else if (!permissions.length) throw new Error(`"${token}" comes before any permission`);
    else permissions[permissions.length - 1].parameters[token.slice(0, cut)] = token.slice(cut + 1);
  }
  return permissions;
}

async function client(command, args) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      purpose: { type: 'string' },
      ttl: { type: 'string' },
      subject: { type: 'string' },
      name: { type: 'string' },
      'no-wait': { type: 'boolean' },
      authority: { type: 'string' },
      with: { type: 'string', multiple: true },
      outside: { type: 'string', multiple: true },
      note: { type: 'string' },
      method: { type: 'string', short: 'X' },
      header: { type: 'string', short: 'H', multiple: true },
      data: { type: 'string', short: 'd' },
      json: { type: 'boolean' },
    },
  });
  const session = new Session();
  const name = values.name ?? 'oasi command line';

  if (command === 'services') {
    const [url] = positionals;
    if (!url) throw new Error('usage: oasi services <authority>');
    const handle = await (await session.client(name)).authority(url);
    if (!handle.services.length) console.log(`${handle.metadata.name ?? url} answers for no service yet.${handle.metadata.proposals ? ' It takes proposals: see "oasi propose".' : ''}`);
    for (const entry of handle.services) {
      const document = await handle.describe(entry.service);
      console.log(`${document.name ?? entry.service}  ${entry.service}`);
      for (const permission of document.permissions) {
        const parameters = Object.keys(permission.parameters ?? {}).map((parameter) => `${parameter}=…`).join(' ');
        console.log(`  ${permission.id}${parameters ? ` ${parameters}` : ''}\n      ${permission.description}`);
      }
    }
    return 0;
  }

  if (command === 'request') {
    const [url, service, ...tokens] = positionals;
    if (!url || !service || !tokens.length || !values.purpose) throw new Error('usage: oasi request <authority> <service> <permission> [parameter=value ...] --purpose <text>');
    const handle = await (await session.client(name)).authority(url);
    const exchange = await handle.request({ service, permissions: parsePermissions(tokens), purpose: values.purpose, ttl: Number(values.ttl ?? 3600), subject: values.subject ?? name });
    await session.save(exchange, handle.url);
    if (exchange.status === 'pending' && !values['no-wait']) {
      console.error(`Request ${exchange.id} waits for the owner.`);
      if (exchange.decision.approval?.url) console.error(`Approve at   ${exchange.decision.approval.url}`);
      console.error(`Code         ${exchange.code()}`);
      await exchange.wait({ timeout: 900 });
      await session.save(exchange, handle.url);
    }
    print(summary(exchange));
    return exchange.status === 'granted' || exchange.status === 'pending' ? 0 : 1;
  }

  if (command === 'requests') {
    const [url] = positionals;
    if (url) {
      // Asked of the Authority: what this machine's client key has open there, also when its own records are gone.
      const open = await (await (await session.client(name)).authority(url)).list();
      for (const entry of open) console.log(`${entry.request}  ${entry.status}  ${entry.service}  for ${entry.subject}${entry.expires ? `  until ${new Date(entry.expires * 1000).toISOString()}` : ''}`);
      if (!open.length) console.log('Nothing is open there for this client.');
      return 0;
    }
    for (const entry of await session.list()) console.log(`${entry.id}  ${entry.status ?? '?'}  ${entry.authority}${entry.expires ? `  until ${new Date(entry.expires * 1000).toISOString()}` : ''}`);
    return 0;
  }

  if (command === 'propose') {
    const [url, file] = positionals;
    if (!url || !file) throw new Error('usage: oasi propose <authority> <description.json | address>');
    const handle = await (await session.client(name)).authority(url);
    const { description: document, source } = await loadDescription(file);
    const test = values.with ? { parameters: pairs(values.with), outside: pairs(values.outside) } : undefined;
    let receipt = await handle.propose(document, { test, note: values.note, source });
    if (receipt.status === 'pending' && !values['no-wait']) {
      console.error(`Proposal ${receipt.proposal} waits for the owner of ${handle.url} to try it.`);
      while (receipt.status === 'pending') receipt = await handle.proposalStatus(receipt.proposal, 30);
    }
    if (values.json) print(receipt);
    else {
      printChecks(receipt.checks);
      console.log(`${receipt.status}${receipt.reason ? `: ${receipt.reason}` : ''}${receipt.service ? `. Ask for access to ${receipt.service}` : ''}`);
    }
    return receipt.status === 'rejected' ? 1 : 0;
  }

  const [id, ...rest] = positionals;
  if (!id) throw new Error(`usage: oasi ${command} <request>`);
  if (command === 'status') return print(summary(await session.load(id, { name }))), 0;
  if (command === 'revoke') {
    if (values.authority) {
      // A request this machine no longer has on record: the id and the client key are enough to end it.
      const decision = await (await (await session.client(name)).authority(values.authority)).end(id);
      await session.forget(id);
      return print({ request: id, status: decision.status, reason: decision.reason }), 0;
    }
    const exchange = await session.load(id, { name, refresh: false });
    await exchange.revoke();
    await session.save(exchange, (await session.list()).find((entry) => entry.id === id).authority);
    return print(summary(exchange)), 0;
  }
  if (command === 'credential') return print(await (await session.load(id, { name })).credential()), 0;
  if (command === 'fetch') {
    const [url] = rest;
    if (!url) throw new Error('usage: oasi fetch <request> <url>');
    const headers = Object.fromEntries((values.header ?? []).map((header) => [header.slice(0, header.indexOf(':')).trim(), header.slice(header.indexOf(':') + 1).trim()]));
    const response = await callWith(await session.load(id, { name }), { url, method: values.method ?? (values.data ? 'POST' : 'GET'), headers, body: values.data });
    console.error(`${response.status} ${response.statusText}`);
    process.stdout.write(await response.text());
    return response.ok ? 0 : 1;
  }
  throw new Error(`unknown command ${command}`);
}

// Somebody may have described the service already: the service itself, or a catalogue.
async function find(args) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { catalogue: { type: 'string', multiple: true }, json: { type: 'boolean' } } });
  const service = /^https?:\/\//i.test(positionals[0] ?? '') ? positionals[0] : undefined;
  const words = positionals.slice(service ? 1 : 0).join(' ');
  const found = { catalogue: [] };
  if (service) {
    const own = await published(service);
    if (own) found.published = { source: own.source, name: own.description.name, speaks_oasi: own.speaks, operable: own.operable };
  }
  for (const address of values.catalogue ?? [DEFAULT_CATALOGUE]) {
    try {
      found.catalogue.push(...findInCatalogue(await readCatalogue(address), { service, words }));
    } catch (error) {
      console.error(`! ${error.message}`);
    }
  }
  if (values.json) return print(found), 0;
  if (found.published) {
    const { source, name, speaks_oasi: speaks, operable } = found.published;
    console.log(`${name ?? service} publishes a description at ${source}`);
    console.log(speaks ? '  It speaks OASI itself: ask it directly with "oasi request".' : operable ? `  Connect it with "oasi authority connect ${service}", or propose it with "oasi propose <authority> ${service}".` : '  It names no Authority and no procedures: nothing can be done with it.');
  }
  for (const entry of found.catalogue) {
    console.log(`${entry.name}  ${entry.url}`);
    if (entry.summary) console.log(`  ${entry.summary}`);
    console.log(`  ${entry.tried ? `Tried against ${entry.tried.against ?? 'the service'}${entry.tried.on ? ` on ${entry.tried.on}` : ''}: ${entry.tried.result ?? 'no result stated'}` : 'Not tried against the service: written from its documentation.'}`);
  }
  if (!found.published && !found.catalogue.length) console.log('Nothing found. Write one: the guide is section 11 of spec/descriptions.md.');
  return 0;
}

export async function main(argv = process.argv.slice(2)) {
  const [command, ...args] = argv;
  try {
    if (command === '--version' || command === '-v') {
      console.log(release.version);
      return 0;
    }
    if (command === 'description') return await description(args);
    if (command === 'authority') return await authority(args);
    if (command === 'mcp') {
      const { values } = parseArgs({ args, options: { authority: { type: 'string' }, name: { type: 'string' }, catalogue: { type: 'string', multiple: true }, 'no-catalogue': { type: 'boolean' } } });
      await mcpServer({ authority: values.authority ?? process.env.OASI_AUTHORITY, name: values.name, catalogues: values['no-catalogue'] ? [] : values.catalogue }).serve();
      return 0;
    }
    if (command === 'find') return await find(args);
    if (['services', 'request', 'requests', 'status', 'revoke', 'credential', 'fetch', 'propose'].includes(command)) return await client(command, args);
    console.log(HELP);
    return command && command !== 'help' && command !== '--help' ? 1 : 0;
  } catch (error) {
    console.error(`oasi: ${error instanceof OasiError ? `${error.code}: ` : ''}${error.message}`);
    return 1;
  }
}
