// A generic Authority, ready to run: state on disk, the owner's decisions, standing approvals,
// services connected through descriptions, and intake of descriptions proposed by clients.
// It contains nothing about any particular service.

import { mkdir, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { Authority } from '../authority.js';
import { generateKey, randomId, sha256 } from '../jose.js';
import { permissionKey } from '../messages.js';
import { checkDescription } from '../description/check.js';
import { isDeepStrictEqual } from 'node:util';
import { describedService } from '../description/service.js';
import { readDescription } from '../description/source.js';
import { testDescription } from '../description/acceptance.js';
import { FileStore, loadOrCreate, readJson, writePrivate } from './store.js';
import { openSql } from './sql.js';
import { openCommand } from './command.js';
import { trusting } from './tls.js';

const now = () => Math.floor(Date.now() / 1000);

function inputsOf(description) {
  return Object.entries(description.connection?.inputs ?? {}).map(([name, rule]) => ({
    name,
    description: rule.description ?? '',
    secret: Boolean(rule.secret),
    optional: Boolean(rule.optional) || rule.default !== undefined,
    example: rule.example,
  }));
}

function permissionsOf(description, asked) {
  const known = new Map(description.permissions.map((permission) => [permission.id, permission]));
  return asked.map((permission) => ({ id: permission.id, parameters: permission.parameters ?? {}, description: known.get(permission.id)?.description ?? '' }));
}

export class GenericAuthority {
  #directory;
  #approvals = new Map();
  #tasks = new Map();
  #proposals = new Map();
  #trials = new Map();
  #connections = new Map();
  #rules = [];
  #fetch;
  #sql;
  #command;

  /**
   * @param {object} options
   * @param {string} options.directory Where the state lives. Created with mode 0700.
   * @param {string} options.url The public URL of this Authority.
   * @param {string} [options.name]
   * @param {boolean} [options.proposals] Take descriptions proposed by clients. Default true.
   */
  static async open({ directory, url, name, proposals = true, fetch: fetchImpl = globalThis.fetch, sql = openSql, command = openCommand }) {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const self = new GenericAuthority();
    self.#directory = directory;
    self.#fetch = fetchImpl;
    self.#sql = sql;
    self.#command = command;
    const key = await loadOrCreate(join(directory, 'key.json'), () => generateKey('sig'));
    self.ownerToken = (await loadOrCreate(join(directory, 'owner.json'), async () => ({ token: randomId(32) }))).token;
    self.#rules = (await readJson(join(directory, 'rules.json')).catch(() => undefined)) ?? [];
    self.authority = new Authority({
      url,
      key,
      name: name ?? 'OASI Authority',
      store: new FileStore(join(directory, 'records')),
      approvalUrl: `${url.replace(/\/+$/, '')}/owner#${'{id}'}`,
      approve: (context) => self.#approve(context),
      propose: proposals ? (context) => self.#propose(context) : undefined,
    });
    self.authority.onChange((record) => {
      if (record.status !== 'pending') self.#approvals.delete(record.id);
    });
    await mkdir(join(directory, 'services'), { recursive: true, mode: 0o700 });
    for (const file of await readdir(join(directory, 'services'))) {
      if (!file.endsWith('.json')) continue;
      const saved = await readJson(join(directory, 'services', file));
      try {
        await self.#add(saved.description, saved.connection, saved.baseline);
      } catch (error) {
        self.problems.push(`${saved.description?.name ?? file}: ${error.message}`);
      }
    }
    await self.authority.resume();
    return self;
  }

  /** Services that were saved but could not be loaded. */
  problems = [];

  #runtime() {
    return { fetch: this.#fetch, sql: this.#sql, command: this.#command, trusting, ask: (prompt) => this.#ask(prompt), redirect: { url: `${this.authority.url}/callback`, open: () => this.#openCallback() } };
  }

  #callbacks = new Map();

  #openCallback() {
    const state = randomId(24);
    return {
      state,
      wait: (prompt) =>
        new Promise((resolve, reject) => {
          const id = randomId();
          this.#tasks.set(id, { id, since: now(), ...prompt, browser: true, resolve, reject });
          this.#callbacks.set(state, id);
        }).finally(() => this.#callbacks.delete(state)),
    };
  }

  /** The service sent the owner's browser back. Returns false when nothing was waiting for it. */
  callback(query) {
    const id = this.#callbacks.get(String(query.state ?? ''));
    const task = id && this.#tasks.get(id);
    if (!task) return false;
    this.#tasks.delete(id);
    task.resolve(query);
    return true;
  }

  async #add(description, connection, baseline = []) {
    const handler = await describedService({ description, connection, baseline, ...this.#runtime() });
    this.authority.addService(handler);
    this.#connections.set(handler.description.service, { description, connection, baseline, handler });
    return handler;
  }

  // ---- services ---------------------------------------------------------------------------

  /**
   * Connect a service: check the connection, optionally run the acceptance test, then keep it.
   * `baseline` lists entitlements this installation gives every identity, beyond the description's own.
   */
  async connect(description, connection, { test, baseline = [] } = {}) {
    const { errors } = checkDescription(description);
    if (errors.length) throw new Error(`the description is not valid:\n- ${errors.join('\n- ')}`);
    const probe = await describedService({ description, connection, baseline, ...this.#runtime() });
    await probe.check();
    let report;
    if (test) {
      report = await testDescription({ description, connection, baseline, parameters: test.parameters, outside: test.outside, expiry: test.expiry, pairs: test.pairs, runtime: this.#runtime() });
      if (!report.ok) return { connected: false, report };
    }
    const handler = await this.#add(description, connection, baseline);
    const file = join(this.#directory, 'services', `${await sha256(handler.description.service)}.json`);
    await writePrivate(file, { description, connection, baseline, connected: now(), tested: report ? { ok: true, level: report.level, time: now() } : undefined });
    return { connected: true, service: handler.description.service, report };
  }

  async disconnect(service) {
    this.#connections.delete(service);
    this.authority.removeService(service);
    await rm(join(this.#directory, 'services', `${await sha256(service)}.json`), { force: true });
  }

  services() {
    return [...this.#connections.entries()].map(([service, { description }]) => ({
      service,
      name: description.name ?? service,
      permissions: description.permissions.map(({ id, description: text, parameters }) => ({ id, description: text, parameters: Object.keys(parameters ?? {}) })),
      guarantees: description.guarantees ?? {},
      caveats: description.caveats ?? [],
    }));
  }

  // ---- the owner's decisions ----------------------------------------------------------------

  async #approve({ id, request, service, requester, code }) {
    const rule = this.#rules.find((candidate) => matches(candidate, request, requester));
    if (rule) return { approve: true };
    return new Promise((resolve) => {
      this.#approvals.set(id, { id, requester, request, service, code, since: now(), resolve });
    });
  }

  /** Everything that waits for the owner. */
  async waiting() {
    const approvals = [];
    for (const entry of this.#approvals.values()) {
      approvals.push({
        id: entry.id,
        code: entry.code,
        since: entry.since,
        requester: entry.requester,
        client: entry.request.client?.name,
        subject: entry.request.subject.name,
        service: { service: entry.service.service, name: entry.service.name ?? entry.service.service },
        permissions: permissionsOf(entry.service, entry.request.permissions),
        purpose: entry.request.purpose,
        ttl: entry.request.ttl,
        guarantees: entry.service.guarantees ?? {},
        caveats: entry.service.caveats ?? [],
      });
    }
    const tasks = [...this.#tasks.values()].map(({ resolve, reject, ...task }) => task);
    const proposals = [...this.#proposals.values()].map((entry) => ({
      id: entry.id,
      since: entry.since,
      requester: entry.requester,
      name: entry.description.name ?? entry.description.service,
      service: entry.description.service,
      documentation: entry.description.documentation,
      note: entry.note,
      source: entry.source,
      published: entry.published,
      requires: entry.description.connection?.requires,
      origins: entry.description.connection?.origins ?? [],
      inputs: inputsOf(entry.description),
      permissions: entry.description.permissions.map(({ id, description: text, parameters }) => ({ id, description: text, parameters: Object.keys(parameters ?? {}) })),
      guarantees: entry.description.guarantees ?? {},
      caveats: entry.description.caveats ?? [],
      warnings: entry.warnings,
      test: entry.test ?? {},
      report: entry.report,
    }));
    return { approvals, tasks, proposals };
  }

  /**
   * Approve a waiting request.
   * @param {string} id
   * @param {object} [options]
   * @param {number} [options.ttl] A shorter duration, in seconds.
   * @param {boolean} [options.always] Also approve the same client asking the same again, without asking the owner.
   */
  async approve(id, { ttl, always } = {}) {
    const entry = this.#approvals.get(id);
    if (!entry) throw new Error('no such waiting request');
    if (always) await this.addRule({ requester: entry.requester, service: entry.request.service, permissions: entry.request.permissions, max_ttl: entry.request.ttl, subject: entry.request.subject.name });
    this.#approvals.delete(id);
    entry.resolve({ approve: true, ttl });
  }

  deny(id, reason = 'the owner refused') {
    const entry = this.#approvals.get(id);
    if (!entry) throw new Error('no such waiting request');
    this.#approvals.delete(id);
    entry.resolve({ approve: false, reason });
  }

  rules() {
    return this.#rules.map((rule) => ({ ...rule }));
  }

  /** A standing approval: this client may get exactly these permissions at this service again. */
  async addRule({ requester, service, permissions, max_ttl: maxTtl, subject }) {
    const rule = { id: randomId(), requester, service, permissions: permissions.map(({ id, parameters }) => ({ id, parameters: parameters ?? {} })), max_ttl: maxTtl, subject, created: now() };
    this.#rules.push(rule);
    await writePrivate(join(this.#directory, 'rules.json'), this.#rules);
    return rule;
  }

  async removeRule(id) {
    this.#rules = this.#rules.filter((rule) => rule.id !== id);
    await writePrivate(join(this.#directory, 'rules.json'), this.#rules);
  }

  /** Requests and what became of them, newest first, without credentials. */
  async grants() {
    return (await this.authority.records())
      .filter((record) => record.kind === 'request')
      .map((record) => ({
        id: record.id,
        status: record.status,
        reason: record.reason,
        requester: record.requester,
        client: record.request.client?.name,
        subject: record.request.subject.name,
        service: record.request.service,
        permissions: record.request.permissions,
        purpose: record.request.purpose,
        created: record.created,
        expires: record.grant?.expires,
        evidence: record.grant?.evidence,
      }));
  }

  revoke(id) {
    return this.authority.revoke(id);
  }

  // ---- steps only the owner can do ----------------------------------------------------------

  #ask(prompt) {
    return new Promise((resolve, reject) => {
      const id = randomId();
      this.#tasks.set(id, { id, since: now(), ...prompt, resolve, reject });
    });
  }

  /** Give the values a manual step asked for. */
  answer(id, values) {
    const task = this.#tasks.get(id);
    if (!task) throw new Error('no such step');
    this.#tasks.delete(id);
    task.resolve(values);
  }

  /** Refuse a manual step. The grant it belongs to fails. */
  cancel(id) {
    const task = this.#tasks.get(id);
    if (!task) throw new Error('no such step');
    this.#tasks.delete(id);
    task.reject(new Error('the owner did not do this step'));
  }

  // ---- proposed descriptions ----------------------------------------------------------------

  async #propose({ id, description, test, note, source, requester }) {
    const { errors, warnings } = checkDescription(description);
    if (errors.length) {
      return { status: 'rejected', reason: 'the description does not pass the static checks', checks: errors.map((detail) => ({ name: 'static checks', ok: false, detail })) };
    }
    if (!description.procedures) return { status: 'rejected', reason: 'the description has no procedures: there is nothing a generic Authority can operate' };
    const entry = { id, description, test, note, source, requester, warnings, since: now() };
    const outcome = new Promise((resolve) => {
      entry.resolve = resolve;
    });
    this.#proposals.set(id, entry);
    // The owner may have let this client try again with the values typed before.
    const trial = this.#trials.get(requester);
    if (trial && trial.remaining > 0 && inputsOf(description).every((input) => input.optional || input.name in trial.connection)) {
      trial.remaining -= 1;
      this.tryProposal(id, { connection: trial.connection, parameters: test?.parameters ?? trial.parameters, outside: test?.outside ?? trial.outside }).catch(() => {});
    }
    return outcome;
  }

  /**
   * Try a proposed description at the owner's account.
   * A failed test answers the proposer with the checks, so the description can be corrected.
   * @param {object} values
   * @param {Record<string, string>} values.connection Values for the description's connection inputs.
   * @param {Record<string, string>} [values.parameters] Test resources that exist in the account.
   * @param {Record<string, string>} [values.outside] Resources the grants must not reach.
   * @param {number} [values.retries] Let the same client propose corrected descriptions this many times with the same values.
   */
  async tryProposal(id, { connection, parameters, outside, retries, baseline }) {
    const entry = this.#proposals.get(id);
    if (!entry) throw new Error('no such proposal');
    if (Number.isInteger(retries) && retries > 0) this.#trials.set(entry.requester, { connection, parameters, outside, baseline, remaining: Math.min(retries, 20) });
    // The proposer says where the text was read. The owner is told whether that is so: it changes
    // nothing about what is checked, and it says who keeps the description.
    if (entry.source && !entry.published) {
      entry.published = await readDescription(entry.source).then(
        (found) => (isDeepStrictEqual(found.description, entry.description) ? 'same' : 'different'),
        () => 'unreachable',
      );
    }
    const report = await testDescription({
      description: entry.description,
      connection,
      baseline,
      parameters: parameters ?? entry.test?.parameters ?? {},
      outside: outside ?? entry.test?.outside ?? {},
      runtime: this.#runtime(),
    });
    entry.report = report;
    entry.connection = connection;
    entry.baseline = baseline;
    if (!report.ok) {
      this.#proposals.delete(id);
      const failed = report.checks.filter((check) => !check.ok).length;
      entry.resolve({ status: 'rejected', reason: `${failed} of ${report.checks.length} checks failed`, checks: report.checks });
    }
    return report;
  }

  /** Keep a proposed description that passed its test, and connect the service with it. */
  async acceptProposal(id) {
    const entry = this.#proposals.get(id);
    if (!entry) throw new Error('no such proposal');
    if (!entry.report?.ok) throw new Error('the description has not passed its test yet');
    const result = await this.connect(entry.description, entry.connection, { baseline: entry.baseline });
    this.#proposals.delete(id);
    this.#trials.delete(entry.requester);
    entry.resolve({ status: 'accepted', checks: entry.report.checks, observation: entry.report.level, service: result.service });
    return result;
  }

  rejectProposal(id, reason = 'the owner refused') {
    const entry = this.#proposals.get(id);
    if (!entry) throw new Error('no such proposal');
    this.#proposals.delete(id);
    entry.resolve({ status: 'rejected', reason, checks: entry.report?.checks });
  }
}

function matches(rule, request, requester) {
  if (rule.requester !== requester || rule.service !== request.service) return false;
  if (Number.isInteger(rule.max_ttl) && request.ttl > rule.max_ttl) return false;
  const allowed = new Set(rule.permissions.map(permissionKey));
  return request.permissions.every((permission) => allowed.has(permissionKey(permission)));
}
