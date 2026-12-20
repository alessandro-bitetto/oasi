#!/usr/bin/env node
// A throwaway Authority for trying another implementation of the client against the reference one.
// It serves the example Notes service through its description and decides every request by itself:
//
//   a purpose that contains "refuse me"   is denied
//   a purpose that contains "hold me"     waits five seconds for its approval, so that "pending" can be seen
//   anything else                         is approved at once
//
//   node trials/interop/authority.js [port]      prints one JSON line, then serves until it is stopped

import { readFile } from 'node:fs/promises';
import { Authority, generateKey } from '../../src/index.js';
import { describedService } from '../../src/description/index.js';
import { listen } from '../../src/node/index.js';
import { startNotes } from '../../examples/notes/service.js';

const port = Number(process.argv[2] ?? 47210);
const notes = await startNotes({ port: port + 1 });
const description = JSON.parse(await readFile(new URL('../../examples/notes/notes.json', import.meta.url), 'utf8'));
const url = `http://127.0.0.1:${port}`;
const authority = new Authority({
  url,
  key: await generateKey('sig'),
  name: 'Interop Authority',
  approvalUrl: `${url}/owner#{id}`,
  approve: async ({ request }) => {
    if (request.purpose.includes('refuse me')) return { approve: false, reason: 'refused on request' };
    if (request.purpose.includes('hold me')) await new Promise((resolve) => setTimeout(resolve, 5000));
    return { approve: true };
  },
});
authority.addService(await describedService({ description, connection: { origin: notes.origin, admin_token: notes.adminToken } }));
await listen(authority, { port, sweepEvery: 1 });
console.log(JSON.stringify({ authority: url, service: notes.origin, notebook: 'ops', other_notebook: 'finance' }));
