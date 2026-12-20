// The client's own state on this machine: its requester key and the exchanges it started.
// Shared by the command line and the MCP server.

import { homedir } from 'node:os';
import { join } from 'node:path';
import { readdir, rm } from 'node:fs/promises';
import { Client, withCredential } from '../client.js';
import { fetchFor, trusting } from './tls.js';
import { generateKey } from '../jose.js';
import { OasiError } from '../messages.js';
import { signV4 } from '../description/sigv4.js';
import { loadOrCreate, readJson, writePrivate } from './store.js';

export function clientDirectory() {
  return process.env.OASI_HOME ? join(process.env.OASI_HOME, 'client') : join(homedir(), '.oasi', 'client');
}

export class Session {
  #directory;

  constructor(directory = clientDirectory()) {
    this.#directory = directory;
  }

  async client(name) {
    const key = await loadOrCreate(join(this.#directory, 'key.json'), () => generateKey('sig'));
    return new Client({ key, name });
  }

  async save(exchange, authority) {
    await writePrivate(join(this.#directory, 'exchanges', `${exchange.id}.json`), { authority, ...exchange.toJSON() });
  }

  /** Load a saved exchange and bring it up to date with the Authority. */
  async load(id, { name, refresh = true, wait = 0 } = {}) {
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(String(id))) throw new OasiError('unknown_request', 'no such request');
    const saved = await readJson(join(this.#directory, 'exchanges', `${id}.json`));
    if (!saved) throw new OasiError('unknown_request', `no request ${id} was started from this machine`);
    const handle = await (await this.client(name)).authority(saved.authority);
    const exchange = handle.resume(saved);
    if (refresh) {
      await exchange.poll(wait);
      await this.save(exchange, saved.authority);
    }
    return exchange;
  }

  async list() {
    const out = [];
    for (const file of await readdir(join(this.#directory, 'exchanges')).catch(() => [])) {
      if (!file.endsWith('.json')) continue;
      const saved = await readJson(join(this.#directory, 'exchanges', file));
      out.push({ id: saved.id, authority: saved.authority, status: saved.decision?.status, expires: saved.decision?.grant?.expires });
    }
    return out;
  }

  async forget(id) {
    await rm(join(this.#directory, 'exchanges', `${id}.json`), { force: true });
  }
}

/** What an agent may see of a decision: everything but the sealed credential. */
export function summary(exchange) {
  const decision = exchange.decision ?? {};
  const out = { request: exchange.id, status: decision.status };
  if (decision.reason) out.reason = decision.reason;
  if (decision.approval) out.approval = decision.approval;
  if (decision.grant) out.grant = { permissions: decision.grant.permissions, expires: decision.grant.expires, evidence: decision.grant.evidence };
  return out;
}

/**
 * Make one HTTP call with the credential of a granted request attached.
 * The credential is used here and returned to nobody.
 */
export async function callWith(exchange, { url, method = 'GET', headers = {}, body }) {
  const opened = await exchange.credential();
  const target = new URL(url);
  // Of a set, the credential whose origins hold the address is the one for this call.
  const members = opened.type === 'set' ? opened.credentials ?? [] : [opened];
  const overHttp = members.filter((member) => member.type === 'http' || member.type === 'sigv4');
  const credential = overHttp.find((member) => (member.origins ?? []).some((origin) => new URL(origin).origin === target.origin));
  if (!credential) {
    if (overHttp.length === 0) throw new OasiError('unsupported', `a credential of type "${members.map((member) => member.type).join(', ')}" is not used over HTTP. Read it with "oasi credential" from a script`);
    throw new OasiError('wrong_origin', `this credential is for ${overHttp.flatMap((member) => member.origins ?? []).join(', ')}`);
  }
  if (credential.type === 'http') return withCredential(credential, fetch, { trusting })(url, { method, headers, body });
  const request = { method: method.toUpperCase(), url: target, headers: new Headers(headers), body };
  await signV4(credential, request);
  return fetchFor(credential)(request.url, { method: request.method, headers: request.headers, body, redirect: 'manual' });
}
