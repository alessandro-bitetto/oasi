import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import release from '../package.json' with { type: 'json' };
import { freePort } from '../src/node/index.js';
import { startNotes } from '../examples/notes/service.js';

const bin = fileURLToPath(new URL('../bin/oasi.js', import.meta.url));
const notesFile = fileURLToPath(new URL('../examples/notes/notes.json', import.meta.url));

function run(home, args, { input } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, OASI_HOME: home }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stderr.on('data', (chunk) => (err += chunk));
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
    child.on('close', (code) => resolve({ code, out, err }));
  });
}

test('the CLI reports the package version without starting a session', async () => {
  const { code, out } = await run(tmpdir(), ['--version']);
  assert.equal(code, 0);
  assert.equal(out.trim(), release.version);
});

async function until(read, timeout = 8000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const value = await read().catch(() => undefined);
    if (value) return value;
    if (Date.now() > deadline) throw new Error('timed out');
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

test('the command line carries a whole exchange, and the MCP server never shows a credential', async (t) => {
  const home = await mkdtemp(join(tmpdir(), 'oasi-cli-'));
  const notes = await startNotes();
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const server = spawn(process.execPath, [bin, 'authority', 'serve', '--port', String(port)], { env: { ...process.env, OASI_HOME: home }, stdio: ['ignore', 'pipe', 'inherit'] });
  let banner = '';
  server.stdout.on('data', (chunk) => (banner += chunk));
  t.after(async () => {
    server.kill('SIGTERM');
    await notes.close();
    await rm(home, { recursive: true, force: true });
  });
  const token = await until(async () => /owner\?token=(\S+)/.exec(banner)?.[1]);
  const owner = (path, body) => fetch(`${url}/owner/api/${path}`, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((response) => response.json());

  // The owner connects a service from its description, with the acceptance test.
  const connected = await run(home, ['authority', 'connect', notesFile, `origin=${notes.origin}`, `admin_token=${notes.adminToken}`, '--with', 'notebook=ops', '--outside', 'notebook=finance']);
  assert.equal(connected.code, 0, connected.err + connected.out);
  assert.match(connected.out, /Connected http:\/\/127\.0\.0\.1:\d+\. Effective access is observed by: service/);

  const listed = await run(home, ['services', url]);
  assert.match(listed.out, /notes\.read notebook=…\n\s+Read every note of one notebook\./);

  // A request waits for the owner, who approves in the console.
  const asking = run(home, ['request', url, notes.origin, 'notes.read', 'notebook=ops', '--purpose', 'Read the notes', '--ttl', '120']);
  const waiting = await until(async () => (await owner('state')).waiting.approvals[0]);
  await owner('approve', { id: waiting.id });
  const asked = await asking;
  assert.equal(asked.code, 0, asked.err);
  assert.match(asked.err, new RegExp(`Code\\s+${waiting.code}`));
  const granted = JSON.parse(asked.out);
  assert.equal(granted.status, 'granted');
  assert.equal(JSON.stringify(granted).includes('credential'), false);

  const fetched = await run(home, ['fetch', granted.request, `${notes.origin}/notebooks/ops/notes`]);
  assert.equal(fetched.code, 0, fetched.err);
  assert.match(fetched.out, /Rotate the staging certificates/);
  const elsewhere = await run(home, ['fetch', granted.request, 'http://127.0.0.1:9/steal']);
  assert.match(elsewhere.err, /wrong_origin/);

  // The same exchange through MCP: the model sees statuses and answers, never the key.
  const rpc = (id, method, params) => JSON.stringify({ jsonrpc: '2.0', id, method, params });
  const mcp = await run(home, ['mcp', '--authority', url], {
    input: [
      rpc(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } }),
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      rpc(2, 'tools/list'),
      rpc(3, 'tools/call', { name: 'oasi_services', arguments: {} }),
      rpc(4, 'tools/call', { name: 'oasi_status', arguments: { request: granted.request } }),
      rpc(5, 'tools/call', { name: 'oasi_call', arguments: { request: granted.request, url: `${notes.origin}/notebooks/ops/notes` } }),
      rpc(6, 'tools/call', { name: 'oasi_call', arguments: { request: granted.request, url: `${notes.origin}/notebooks/finance/notes` } }),
      rpc(8, 'tools/call', { name: 'oasi_requests', arguments: {} }),
      rpc(9, 'tools/call', { name: 'oasi_description_guide', arguments: {} }),
      rpc(10, 'tools/call', { name: 'oasi_description_check', arguments: { description: { oasi: '0.0.1-draft', type: 'service', service: 'https://x.example', permissions: [] } } }),
      rpc(12, 'tools/call', { name: 'oasi_description_rehearse', arguments: { description: JSON.parse(await readFile(notesFile, 'utf8')), rehearsal: JSON.parse(await readFile(notesFile.replace('notes.json', 'notes.rehearsal.json'), 'utf8')) } }),
      rpc(7, 'tools/call', { name: 'oasi_revoke', arguments: { request: granted.request } }),
      rpc(11, 'tools/call', { name: 'oasi_requests', arguments: {} }),
      '',
    ].join('\n'),
  });
  const answers = new Map(mcp.out.trim().split('\n').map((line) => JSON.parse(line)).map((message) => [message.id, message]));
  assert.deepEqual(answers.get(1).result.serverInfo, { name: 'oasi', version: release.version });
  assert.deepEqual(answers.get(2).result.tools.map((tool) => tool.name), ['oasi_services', 'oasi_request', 'oasi_status', 'oasi_call', 'oasi_revoke', 'oasi_requests', 'oasi_description_guide', 'oasi_description_check', 'oasi_description_rehearse', 'oasi_find_description', 'oasi_propose', 'oasi_proposal_status']);
  const text = (id) => JSON.parse(answers.get(id).result.content[0].text);
  assert.equal(text(3).services[0].permissions[0].id, 'notes.read');
  assert.equal(text(4).status, 'granted');
  assert.equal(text(5).status, 200);
  assert.equal(text(6).status, 403);
  assert.equal(text(7).status, 'revoked');
  // What the host has open at the Authority, before and after the revoke.
  assert.deepEqual(text(8).requests.map((entry) => [entry.request, entry.status, entry.usable_here]), [[granted.request, 'granted', true]]);
  assert.deepEqual(text(11).requests, []);
  // Everything an agent needs to integrate a service is one tool call away.
  assert.match(answers.get(9).result.content[0].text, /# OASI service descriptions[\s\S]+A complete example[\s\S]+"procedures"[\s\S]+Its rehearsal[\s\S]+"scenarios"/);
  assert.equal(text(12).passed, true, JSON.stringify(text(12).checks.filter((check) => check.result === 'failed')));
  assert.equal(text(12).observed_by, 'service');
  assert.equal(text(10).valid, false);
  assert.ok(text(10).errors.some((error) => error.includes('"permissions" must list at least one permission')));
  assert.doesNotMatch(mcp.out, /nk_[A-Za-z0-9_-]{20}/);
  assert.equal(notes.keys.size, 0);

  const after = await run(home, ['status', granted.request]);
  assert.equal(JSON.parse(after.out).status, 'revoked');

  // A request whose local record is lost can still be found and ended: the client key is enough.
  const second = run(home, ['request', url, notes.origin, 'notes.read', 'notebook=ops', '--purpose', 'Read again', '--ttl', '120']);
  const again = await until(async () => (await owner('state')).waiting.approvals[0]);
  await owner('approve', { id: again.id });
  const lost = JSON.parse((await second).out).request;
  await rm(join(home, 'client', 'exchanges', `${lost}.json`));
  const open = await run(home, ['requests', url]);
  assert.match(open.out, new RegExp(`^${lost}  granted  `));
  const ended = await run(home, ['revoke', lost, '--authority', url]);
  assert.equal(JSON.parse(ended.out).status, 'revoked');
  assert.match((await run(home, ['requests', url])).out, /Nothing is open there/);
  assert.equal(notes.keys.size, 0);
});

test('a description somebody already wrote is found and connected without anyone writing anything', async (t) => {
  const home = await mkdtemp(join(tmpdir(), 'oasi-find-'));
  const notes = await startNotes();
  const description = JSON.parse(await readFile(notesFile, 'utf8'));
  // One static host plays both parts: the service publishing its own description, and a catalogue.
  const files = {
    '/.well-known/oasi': description,
    '/catalogue/index.json': { oasi: '0.0.1-draft', type: 'catalogue', name: 'Test catalogue', descriptions: [{ name: 'Notes', summary: 'Notebooks and scoped keys.', url: 'notes.json' }, { name: 'Other', url: 'other.json', tried: { against: 'Other 1.0', on: '2026-12-20', result: 'pass' } }] },
    '/catalogue/notes.json': description,
  };
  const host = createServer((request, response) => {
    const file = files[request.url];
    response.writeHead(file ? 200 : 404, { 'content-type': 'application/json' }).end(JSON.stringify(file ?? {}));
  });
  await new Promise((resolve) => host.listen(0, '127.0.0.1', resolve));
  const published = `http://127.0.0.1:${host.address().port}`;
  const catalogue = `${published}/catalogue/index.json`;
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const server = spawn(process.execPath, [bin, 'authority', 'serve', '--port', String(port)], { env: { ...process.env, OASI_HOME: home }, stdio: ['ignore', 'pipe', 'inherit'] });
  let banner = '';
  server.stdout.on('data', (chunk) => (banner += chunk));
  t.after(async () => {
    server.kill('SIGTERM');
    host.close();
    await notes.close();
    await rm(home, { recursive: true, force: true });
  });
  const token = await until(async () => /owner\?token=(\S+)/.exec(banner)?.[1]);
  const owner = (path, body) => fetch(`${url}/owner/api/${path}`, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) }).then((response) => response.json());

  // By hand: what the service publishes, and what the catalogue lists.
  const found = await run(home, ['find', published, 'notes', '--catalogue', catalogue]);
  assert.match(found.out, new RegExp(`Notes publishes a description at ${published}/.well-known/oasi`));
  assert.match(found.out, new RegExp(`Notes  ${published}/catalogue/notes.json\n  Notebooks and scoped keys.\n  Not tried against the service`));
  assert.doesNotMatch(found.out, /Other/);
  assert.match((await run(home, ['find', 'other', '--catalogue', catalogue])).out, /Tried against Other 1\.0 on 2026-12-20: pass/);
  // The static check takes an address as well as a file.
  assert.match((await run(home, ['description', 'check', published])).out, /is a valid description of Notes/);

  // A rehearsal only reads local files, even for the description.
  let contacted = false;
  host.once('request', () => { contacted = true; });
  const offline = await run(home, ['description', 'rehearse', published, notesFile]);
  assert.match(offline.err, /offline rehearsal needs a local description file/);
  assert.equal(contacted, false);

  // An agent: finds it, proposes it unchanged, and the owner is told that the text is the published one.
  const rpc = (id, method, params) => JSON.stringify({ jsonrpc: '2.0', id, method, params });
  const mcp = await run(home, ['mcp', '--authority', url, '--catalogue', catalogue], {
    input: [
      rpc(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } }),
      rpc(2, 'tools/call', { name: 'oasi_find_description', arguments: { words: 'notes' } }),
      rpc(3, 'tools/call', { name: 'oasi_find_description', arguments: { service: published } }),
      rpc(4, 'tools/call', { name: 'oasi_propose', arguments: { source: `${published}/catalogue/notes.json`, test: { parameters: { notebook: 'ops' }, outside: { notebook: 'finance' } } } }),
      '',
    ].join('\n'),
  });
  const answers = new Map(mcp.out.trim().split('\n').map((line) => JSON.parse(line)).map((message) => [message.id, message]));
  const text = (id) => JSON.parse(answers.get(id).result.content[0].text);
  assert.deepEqual(text(2).catalogue.map((entry) => [entry.name, entry.source, entry.tried]), [['Notes', `${published}/catalogue/notes.json`, 'not tried against the service']]);
  assert.equal(text(3).published.source, `${published}/.well-known/oasi`);
  assert.equal(text(3).published.operable, true);
  assert.equal(text(3).published.speaks_oasi, false);
  assert.equal(text(4).status, 'pending');

  const waiting = await until(async () => (await owner('state')).waiting.proposals[0]);
  assert.equal(waiting.source, `${published}/catalogue/notes.json`);
  const report = await owner('proposal/try', { id: waiting.id, connection: { origin: notes.origin, admin_token: notes.adminToken } });
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal((await owner('state')).waiting.proposals[0].published, 'same');
  await owner('proposal/accept', { id: waiting.id });
  assert.match((await run(home, ['services', url])).out, /notes\.read notebook=…/);
  assert.equal(notes.keys.size, 0);

  // An owner: connects straight from the address of the service.
  const home2 = await mkdtemp(join(tmpdir(), 'oasi-find2-'));
  t.after(() => rm(home2, { recursive: true, force: true }));
  const connected = await run(home2, ['authority', 'connect', published, `origin=${notes.origin}`, `admin_token=${notes.adminToken}`, '--with', 'notebook=ops', '--outside', 'notebook=finance', '--url', 'http://127.0.0.1:9']);
  assert.equal(connected.code, 0, connected.err + connected.out);
  assert.match(connected.out, /Connected http:\/\/127\.0\.0\.1:\d+\. Effective access is observed by: service/);
});
