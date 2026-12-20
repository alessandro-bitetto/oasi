// An Authority answers OASI messages for one or more services on behalf of their owner.
// A service that speaks OASI natively is its own Authority. For every other service the owner
// runs this same class with a described service behind it (see ./description).

import { checkPublicKey, open as openSealed, randomCode, randomId, seal, sign, thumbprint, verify, JoseError } from './jose.js';
import {
  FINAL,
  OBSERVATIONS,
  OasiError,
  VERSION,
  checkAgainstDescription,
  checkEnvelope,
  checkRequest,
  isObject,
  normalizeUrl,
  textLength,
} from './messages.js';

// A removal the Authority still owes the service: of a grant that ended, or of what a failed attempt left there.
const owed = (record) => record.leftover === true || record.grant?.evidence?.removed === 'unconfirmed';

/** In-memory record store. Any object with the same four async methods can replace it. */
export class MemoryStore {
  #records = new Map();
  async get(id) {
    return this.#records.get(id);
  }
  async put(record) {
    this.#records.set(record.id, structuredClone(record));
  }
  async list() {
    return [...this.#records.values()].map((record) => structuredClone(record));
  }
  async delete(id) {
    this.#records.delete(id);
  }
}

/**
 * @typedef {object} ServiceHandler
 * @property {object} description The service description served to clients.
 * @property {(input: {id: string, request: object, expires: number}) => Promise<{credential: object, expires?: number, evidence: object, state?: unknown}>} grant
 *   Create the access and return the credential. Throw to fail the request; clean up first.
 * @property {(input: {id: string, request: object, state: unknown}) => Promise<{removed?: string}|void>} revoke
 *   Remove the access. Called on revocation and on expiry.
 */

export class Authority {
  #key;
  #kid;
  #store;
  #services = new Map();
  #approve;
  #admit;
  #propose;
  #now;
  #locks = new Map();
  #removals = new Map();
  #removalWait;
  #waiters = new Map();
  #listeners = new Set();

  /**
   * @param {object} options
   * @param {string} options.url Where this Authority is reached. It is also its identifier.
   * @param {{public: object, private: object}} options.key Signing key pair (see generateKey).
   * @param {(context: {request: object, service: object, requester: string, id: string, code: string}) => Promise<{approve: boolean, reason?: string, ttl?: number}>} options.approve
   *   The owner's decision. Nothing is granted unless this resolves with `approve: true`. `code` is the
   *   verification code to show the owner next to the request.
   * @param {(context: {request: object, requester: string, key: object}) => Promise<void>} [options.admit]
   *   Optional gate that runs before a request is recorded. Throw OasiError('not_allowed') to refuse a requester.
   * @param {(context: {description: object, test?: object, note?: string, requester: string, id: string}) => Promise<{status: string, reason?: string, checks?: object[], observation?: string, service?: string}>} [options.propose]
   *   Optional intake of service descriptions proposed by clients. It decides, usually by trying the
   *   description with the owner, and answers "accepted" or "rejected" with the checks it ran.
   * @param {string} [options.name]
   * @param {string} [options.approvalUrl] Page where the owner decides. `{id}` is replaced by the request id.
   * @param {object} [options.store]
   * @param {() => number} [options.now] Seconds since the epoch. For tests.
   */
  constructor({ url, key, approve, admit, propose, name, approvalUrl, store, now, removalWait = 20 }) {
    if (!url) throw new TypeError('Authority needs a url');
    if (!key?.private) throw new TypeError('Authority needs a signing key pair');
    if (typeof approve !== 'function') throw new TypeError('Authority needs an approve function');
    this.url = normalizeUrl(url);
    this.name = name ?? 'OASI Authority';
    this.approvalUrl = approvalUrl;
    this.#key = key;
    this.#approve = approve;
    this.#admit = admit;
    this.#propose = propose;
    this.#store = store ?? new MemoryStore();
    this.#now = now ?? (() => Math.floor(Date.now() / 1000));
    this.#removalWait = removalWait;
  }

  /** Make a service grantable through this Authority. */
  addService(handler) {
    const description = handler?.description;
    if (!isObject(description) || typeof description.service !== 'string') throw new TypeError('handler.description.service is required');
    if (typeof handler.grant !== 'function' || typeof handler.revoke !== 'function') throw new TypeError('handler needs grant and revoke');
    this.#services.set(description.service, handler);
    return this;
  }

  removeService(service) {
    return this.#services.delete(service);
  }

  /** Listen to every change of a request record: `(record) => void`. Returns a function that stops listening. */
  onChange(listener) {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  /** The public document served at the Authority URL. */
  async metadata() {
    await this.ready();
    return {
      oasi: VERSION,
      type: 'authority',
      authority: this.url,
      name: this.name,
      keys: [{ ...this.#key.public, kid: this.#kid }],
      services: [...this.#services.values()].map(({ description }) => ({
        service: description.service,
        name: description.name ?? description.service,
        description: `${this.url}/services/${encodeURIComponent(description.service)}`,
      })),
      proposals: Boolean(this.#propose),
    };
  }

  description(service) {
    return this.#services.get(service)?.description;
  }

  /** Finish what the constructor cannot: name the signing key. Called by whatever starts the Authority. */
  async ready() {
    this.#kid ??= await thumbprint(this.#key.public);
    return this;
  }

  /**
   * Handle one signed message and return the signed answer.
   * This is the whole protocol surface of an Authority: every transport calls it.
   */
  async receive(compact) {
    let verified;
    try {
      verified = await verify(compact);
    } catch (error) {
      if (error instanceof JoseError) throw new OasiError('invalid_message', error.message);
      throw error;
    }
    await this.ready();
    const message = checkEnvelope(verified.payload, ['request', 'status', 'revoke', 'proposal', 'list']);
    // Compared as text: a client that named this Authority differently would not recognise the answer.
    if (message.authority !== this.url) throw new OasiError('wrong_authority', `this Authority is ${this.url}`);
    switch (message.type) {
      case 'request':
        return this.#request(message, verified);
      case 'proposal':
        return this.#proposal(message, verified);
      default:
        this.#fresh(message);
        if (message.type === 'status') return this.#status(message, verified);
        if (message.type === 'revoke') return this.#revoke(message, verified);
        return this.#list(message, verified);
    }
  }

  // A message is taken within five minutes of the time it states. A request or proposal sent again
  // is recognised before this check, so a retry is answered however old it is.
  #fresh(message) {
    if (Math.abs(message.time - this.#now()) > 300) throw new OasiError('invalid_message', 'time is more than 300 seconds from now: check the clock, then sign a new message');
  }

  async #request(message, { thumbprint: requester, key, hash }) {
    checkRequest(message);
    const existing = await this.#store.get(message.id);
    if (existing) {
      if (existing.kind !== 'request' || existing.hash !== hash) throw new OasiError('conflict', 'this id was already used for a different message', 409);
      return this.#decision(existing, message);
    }
    this.#fresh(message);
    try {
      await checkPublicKey(message.subject.key);
    } catch (error) {
      throw new OasiError('invalid_message', `subject.key: ${error.message}`);
    }
    const handler = this.#services.get(message.service);
    if (!handler) {
      const hint = this.#propose ? ' A service description can be proposed with a "proposal" message.' : '';
      throw new OasiError('unknown_service', `no service ${message.service} at this Authority.${hint}`, 404);
    }
    checkAgainstDescription(message, handler.description);
    if (handler.admit) await handler.admit(message);
    if (this.#admit) await this.#admit({ request: message, requester, key });
    const now = this.#now();
    // The code is chosen here, after the request exists: nobody can prepare a request that will show a given code.
    const record = { kind: 'request', id: message.id, hash, requester, request: message, code: randomCode(), status: 'pending', created: now, updated: now };
    await this.#store.put(record);
    this.#emit(record);
    // The owner's decision and the installation take as long as they take. The client polls.
    this.#decide(record.id).catch(async (error) => {
      const stuck = await this.#store.get(record.id);
      if (stuck?.status === 'pending') await this.#finish(stuck, 'failed', `the request could not be handled: ${error.message}`);
    });
    return this.#decision(record, message);
  }

  async #decide(id) {
    const pending = await this.#store.get(id);
    const handler = this.#services.get(pending.request.service);
    let verdict;
    try {
      verdict = await this.#approve({ id, request: pending.request, service: handler.description, requester: pending.requester, code: pending.code });
    } catch (error) {
      verdict = { approve: false, reason: `the decision could not be taken: ${error.message}` };
    }
    await this.#locked(id, async () => {
      const record = await this.#store.get(id);
      if (!record || record.status !== 'pending') return; // revoked while waiting
      if (!verdict?.approve) return this.#finish(record, 'denied', verdict?.reason ?? 'the owner refused');
      const ttl = Number.isInteger(verdict.ttl) && verdict.ttl > 0 ? Math.min(verdict.ttl, record.request.ttl) : record.request.ttl;
      const expires = this.#now() + ttl;
      let result;
      try {
        result = await handler.grant({ id, request: record.request, expires });
      } catch (error) {
        // An attempt that could not undo itself left something at the service. It is not forgotten:
        // what was saved by then is kept, and the removal is tried again until it goes through.
        if (error?.leftover) {
          record.state = error.leftover;
          record.leftover = true;
          record.removal = { tries: 1, next: this.#now() + 60 };
        }
        return this.#finish(record, 'failed', error.message || 'the access could not be installed');
      }
      // The service has created the access already. A bad result or a credential we cannot
      // deliver needs the same removal and retry as a grant that has reached its deadline.
      record.state = result?.state;
      try {
        checkGrantResult(result);
      } catch (error) {
        return this.#remove(record, 'failed', error.message);
      }
      let sealed;
      try {
        sealed = await seal(result.credential, record.request.subject.key);
      } catch (error) {
        return this.#remove(record, 'failed', `the credential could not be sealed to the Subject's key: ${error.message}`);
      }
      record.grant = {
        permissions: record.request.permissions,
        expires: Math.min(expires, Number.isInteger(result.expires) ? result.expires : expires),
        credential: sealed,
        evidence: result.evidence,
      };
      const ends = result.credential.expires;
      if (Number.isInteger(ends) && ends < record.grant.expires) record.grant.credential_expires = ends;
      await this.#finish(record, 'granted');
    });
  }

  async #status(message, { thumbprint: requester }) {
    if ((typeof message.request === 'string') === (typeof message.proposal === 'string')) {
      throw new OasiError('invalid_message', 'status names one request or one proposal');
    }
    if (message.wait !== undefined && !(Number.isInteger(message.wait) && message.wait >= 0)) {
      throw new OasiError('invalid_message', 'wait must be a whole number of seconds, 0 to 30');
    }
    const record = await this.#owned(message, requester, typeof message.request === 'string' ? 'request' : 'proposal');
    const wait = Math.min(message.wait ?? 0, 30);
    if (record.kind === 'proposal') {
      if (record.status !== 'pending' || wait === 0) return this.#receipt(record, message);
      await this.#changed(record.id, wait * 1000);
      return this.#receipt(await this.#store.get(record.id), message);
    }
    let current = await this.#expire(record.id);
    current = await this.#renew(current.id);
    if (current.status === 'pending' && wait > 0) {
      await this.#changed(record.id, wait * 1000);
      current = await this.#store.get(record.id);
    }
    return this.#decision(current, message);
  }

  async #revoke(message, { thumbprint: requester }) {
    if (typeof message.request !== 'string') throw new OasiError('invalid_message', 'revoke names one request');
    const record = await this.#owned(message, requester, 'request');
    return this.#decision(await this.revoke(record.id, 'revoked by the requester'), message);
  }

  // What this client has open here: the way back to a request whose state the client lost.
  async #list(message, { thumbprint: requester }) {
    const requests = [];
    for (const record of await this.#store.list()) {
      if (record.kind !== 'request' || record.requester !== requester) continue;
      const current = await this.#expire(record.id);
      if (FINAL.has(current.status)) continue;
      const entry = { request: current.id, request_hash: current.hash, service: current.request.service, status: current.status, subject: current.request.subject.name };
      if (current.grant) entry.expires = current.grant.expires;
      requests.push(entry);
    }
    requests.sort((a, b) => (a.request < b.request ? -1 : 1));
    return sign({ ...this.#envelope('listing', message), requests }, this.#key, { kid: true });
  }

  async #proposal(message, { thumbprint: requester, hash }) {
    if (!this.#propose) throw new OasiError('unsupported', 'this Authority does not take proposals', 501);
    if (!isObject(message.description)) throw new OasiError('invalid_message', 'proposal.description must be a service description');
    if (message.test !== undefined && !isObject(message.test)) throw new OasiError('invalid_message', 'proposal.test must be an object');
    if (message.source !== undefined && !(typeof message.source === 'string' && message.source.length <= 2048 && /^https?:\/\/[^\s]+$/.test(message.source))) {
      throw new OasiError('invalid_message', 'proposal.source must be the http(s) URL the description was read from');
    }
    if (message.note !== undefined && (typeof message.note !== 'string' || textLength(message.note) > 2000)) throw new OasiError('invalid_message', 'proposal.note must be text of at most 2000 characters');
    const existing = await this.#store.get(message.id);
    if (existing) {
      if (existing.kind !== 'proposal' || existing.hash !== hash) throw new OasiError('conflict', 'this id was already used for a different message', 409);
      return this.#receipt(existing, message);
    }
    this.#fresh(message);
    const now = this.#now();
    const record = { kind: 'proposal', id: message.id, hash, requester, description: message.description, test: message.test, note: message.note, source: message.source, status: 'pending', created: now, updated: now };
    await this.#store.put(record);
    this.#emit(record);
    this.#consider(record);
    return this.#receipt(record, message);
  }

  #consider(record) {
    Promise.resolve()
      .then(() => this.#propose({ id: record.id, description: record.description, test: record.test, note: record.note, source: record.source, requester: record.requester }))
      .then((outcome) => ({ ...outcome, status: outcome?.status === 'accepted' ? 'accepted' : 'rejected' }))
      .catch((error) => ({ status: 'rejected', reason: error.message }))
      .then(async (outcome) => {
        const current = await this.#store.get(record.id);
        if (!current || current.status !== 'pending') return;
        current.status = outcome.status;
        current.reason = outcome.reason;
        if (Array.isArray(outcome.checks)) current.checks = outcome.checks;
        if (OBSERVATIONS.includes(outcome.observation)) current.observation = outcome.observation;
        if (outcome.status === 'accepted') current.service = outcome.service ?? record.description.service;
        current.updated = this.#now();
        await this.#store.put(current);
        this.#emit(current);
      });
  }

  /**
   * Pick up what was pending when the process last stopped: requests wait for the owner again,
   * proposals are considered again. Call it once after the services are added.
   */
  async resume() {
    for (const record of await this.#store.list()) {
      if (record.status !== 'pending') continue;
      if (record.kind === 'request') {
        if (this.#services.has(record.request.service)) this.#decide(record.id).catch(() => {});
        else await this.#finish(record, 'failed', 'the service is no longer connected');
      } else if (record.kind === 'proposal' && this.#propose) this.#consider(record);
    }
  }

  /** Remove a grant. The owner may call this at any time; clients reach it through a `revoke` message. */
  async revoke(id, reason = 'revoked by the owner') {
    return this.#locked(id, async () => {
      const record = await this.#store.get(id);
      if (!record || record.kind !== 'request') throw new OasiError('unknown_request', 'no such request', 404);
      if (FINAL.has(record.status)) return record;
      if (record.status === 'pending') return this.#finish(record, 'revoked', reason);
      return this.#remove(record, 'revoked', reason);
    });
  }

  /**
   * End every grant whose time is up, and try again every removal that is not confirmed yet.
   * Call it on a timer and at start.
   */
  async sweep() {
    const ended = [];
    for (const record of await this.#store.list()) {
      if (record.kind !== 'request') continue;
      if (record.status === 'granted' && record.grant.expires <= this.#now()) ended.push(await this.#expire(record.id));
      else if (FINAL.has(record.status) && owed(record) && (record.removal?.next ?? 0) <= this.#now()) this.#removeAgain(record.id);
    }
    return ended;
  }

  /** Every request record, newest first. For the owner's own tools. */
  async records() {
    return (await this.#store.list()).sort((a, b) => b.created - a.created);
  }

  async #expire(id) {
    return this.#locked(id, async () => {
      const record = await this.#store.get(id);
      if (record.kind !== 'request' || record.status !== 'granted' || record.grant.expires > this.#now()) return record;
      return this.#remove(record, 'expired', 'the approved time is over');
    });
  }

  // A credential that ends before its grant is replaced when the client asks and the end is near.
  async #renew(id) {
    return this.#locked(id, async () => {
      const record = await this.#store.get(id);
      const ends = record.grant?.credential_expires;
      if (record.kind !== 'request' || record.status !== 'granted' || !Number.isInteger(ends)) return record;
      const lifetime = Math.max(1, ends - (record.grant.credential_since ?? record.updated));
      if (this.#now() < ends - Math.max(1, Math.min(300, Math.floor(lifetime / 5)))) return record;
      const handler = this.#services.get(record.request.service);
      if (!handler?.renew) return record;
      try {
        const result = await handler.renew({ id, request: record.request, state: record.state, expires: record.grant.expires });
        checkGrantResult({ ...result, evidence: result.evidence ?? record.grant.evidence });
        record.state = result.state ?? record.state;
        record.grant.credential = await seal(result.credential, record.request.subject.key);
        record.grant.credential_since = this.#now();
        record.grant.evidence = result.evidence ?? record.grant.evidence;
        const next = result.credential.expires;
        if (Number.isInteger(next) && next < record.grant.expires) record.grant.credential_expires = next;
        else delete record.grant.credential_expires;
        record.updated = this.#now();
        await this.#store.put(record);
        this.#emit(record);
        return record;
      } catch (error) {
        return this.#remove(record, 'revoked', `the access was ended because its credential could not be renewed: ${error.message}`);
      }
    });
  }

  /**
   * Look again at every grant in force and end those the service no longer keeps as approved.
   * Returns what was found, one entry per grant that could be looked at.
   */
  async audit() {
    const findings = [];
    for (const listed of await this.#store.list()) {
      if (listed.kind !== 'request' || listed.status !== 'granted') continue;
      const handler = this.#services.get(listed.request.service);
      if (!handler?.audit) continue;
      findings.push(
        await this.#locked(listed.id, async () => {
          const record = await this.#store.get(listed.id);
          if (!record || record.status !== 'granted') return { id: listed.id, status: record?.status };
          let found;
          try {
            found = await handler.audit({ id: record.id, request: record.request, state: record.state });
          } catch (error) {
            return { id: record.id, status: 'granted', error: error.message };
          }
          if (found.excess.length || found.missing.length) {
            const parts = [found.excess.length ? `it now gives more (${found.excess.join(', ')})` : '', found.missing.length ? `it now gives less (${found.missing.join(', ')})` : ''].filter(Boolean);
            const ended = await this.#remove(record, 'revoked', `the service no longer keeps what was approved: ${parts.join(' and ')}`);
            return { id: record.id, status: ended.status, ...found };
          }
          record.grant.evidence = { ...record.grant.evidence, checked: this.#now() };
          await this.#store.put(record);
          return { id: record.id, status: 'granted', ...found };
        }),
      );
    }
    return findings;
  }

  // The work of removing one grant at its service. One at a time per request: a removal that waits
  // for the owner is not started twice.
  #removal(record) {
    let work = this.#removals.get(record.id);
    if (!work) {
      const handler = this.#services.get(record.request.service);
      work = (async () => {
        if (!handler) throw new Error('the service is no longer connected');
        const outcome = await handler.revoke({ id: record.id, request: record.request, state: record.state });
        return outcome?.removed ?? 'service';
      })();
      const done = () => {
        if (this.#removals.get(record.id) === work) this.#removals.delete(record.id);
      };
      work.then(done, done);
      this.#removals.set(record.id, work);
    }
    return work;
  }

  // The request ends now, whatever the service does. When the removal is slow, because the service is
  // or because the owner has to do it by hand, the decision says "unconfirmed" and is corrected later.
  async #remove(record, status, reason) {
    const work = this.#removal(record);
    const late = Symbol('late');
    let timer;
    const waited = new Promise((resolve) => {
      timer = setTimeout(() => resolve(late), this.#removalWait * 1000);
    });
    let removed = 'unconfirmed';
    try {
      const outcome = await Promise.race([work, waited]);
      if (outcome === late) {
        reason = `${reason}. Removal at the service is not confirmed yet`;
        work.then((value) => this.#confirmed(record.id, value), () => {});
      } else removed = outcome;
    } catch (error) {
      reason = `${reason}. Removal at the service is unconfirmed: ${error.message}`;
    } finally {
      clearTimeout(timer);
    }
    if (status === 'failed') {
      if (removed === 'unconfirmed') record.leftover = true;
      else delete record.state;
    } else record.grant = { ...record.grant, credential: undefined, evidence: { ...record.grant.evidence, removed } };
    if (removed === 'unconfirmed') record.removal = { tries: 1, next: this.#now() + 60 };
    return this.#finish(record, status, reason);
  }

  // A removal that came through after its request had ended: the record says so from now on.
  #confirmed(id, removed) {
    if (removed === 'unconfirmed') return;
    return this.#locked(id, async () => {
      const record = await this.#store.get(id);
      if (!record || !owed(record)) return;
      if (record.leftover) {
        // A failed attempt whose leftovers are gone now: nothing of it is kept any longer.
        delete record.leftover;
        delete record.state;
        record.reason = String(record.reason ?? '').replace(/ Cleanup also failed: .*$/s, '');
      } else {
        record.grant = { ...record.grant, evidence: { ...record.grant.evidence, removed } };
      }
      record.reason = String(record.reason ?? '').replace(/\. Removal at the service is (?:not confirmed yet|unconfirmed: .*)$/s, '');
      delete record.removal;
      record.updated = this.#now();
      await this.#store.put(record);
      this.#emit(record);
    }).catch(() => {});
  }

  // What could not be removed is tried again, further and further apart, for as long as it takes.
  #removeAgain(id) {
    return this.#locked(id, async () => {
      const record = await this.#store.get(id);
      if (!record || !owed(record) || this.#removals.has(id)) return;
      const tries = (record.removal?.tries ?? 1) + 1;
      record.removal = { tries, next: this.#now() + Math.min(3600, 60 * 2 ** Math.min(tries, 6)) };
      await this.#store.put(record);
      this.#removal(record).then((value) => this.#confirmed(id, value), () => {});
    }).catch(() => {});
  }

  async #finish(record, status, reason) {
    record.status = status;
    record.reason = reason;
    record.updated = this.#now();
    await this.#store.put(record);
    this.#emit(record);
    return record;
  }

  async #owned(message, requester, kind) {
    const record = await this.#store.get(message[kind]);
    // An unknown id and somebody else's id answer alike, so that ids cannot be probed.
    if (!record || record.kind !== kind || record.requester !== requester) throw new OasiError('unknown_request', `no such ${kind}`, 404);
    return record;
  }

  // Every answer names the message it answers, so an old answer cannot stand in for a new one.
  #envelope(type, to) {
    return { oasi: VERSION, type, id: randomId(), time: this.#now(), authority: this.url, reply_to: to.id };
  }

  async #decision(record, to) {
    const decision = { ...this.#envelope('decision', to), request: record.id, request_hash: record.hash, status: record.status };
    if (record.reason) decision.reason = record.reason;
    if (record.status === 'pending') {
      decision.approval = { code: record.code };
      if (this.approvalUrl) decision.approval.url = this.approvalUrl.replace('{id}', record.id);
    }
    if (record.grant) {
      decision.grant = {
        permissions: record.grant.permissions,
        expires: record.grant.expires,
        evidence: record.grant.evidence,
      };
      if (record.status === 'granted') {
        decision.grant.credential = record.grant.credential;
        if (record.grant.credential_expires) decision.grant.credential_expires = record.grant.credential_expires;
      }
    }
    return sign(decision, this.#key, { kid: true });
  }

  async #receipt(record, to) {
    const receipt = { ...this.#envelope('receipt', to), proposal: record.id, proposal_hash: record.hash, status: record.status };
    if (record.reason) receipt.reason = record.reason;
    if (record.checks) receipt.checks = record.checks;
    if (record.observation) receipt.observation = record.observation;
    if (record.status === 'accepted') receipt.service = record.service ?? record.description.service;
    return sign(receipt, this.#key, { kid: true });
  }

  #emit(record) {
    for (const resolve of this.#waiters.get(record.id) ?? []) resolve();
    this.#waiters.delete(record.id);
    for (const listener of this.#listeners) {
      try {
        listener(structuredClone(record));
      } catch {
        // a listener must not break the exchange
      }
    }
  }

  #changed(id, ms) {
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ms);
      const list = this.#waiters.get(id) ?? [];
      list.push(() => {
        clearTimeout(timer);
        resolve();
      });
      this.#waiters.set(id, list);
    });
  }

  // One change at a time per request, so that a revoke and an approval cannot interleave.
  #locked(id, work) {
    const previous = this.#locks.get(id) ?? Promise.resolve();
    const next = previous.catch(() => {}).then(work);
    const tail = next.catch(() => {});
    this.#locks.set(id, tail);
    tail.then(() => {
      if (this.#locks.get(id) === tail) this.#locks.delete(id);
    });
    return next;
  }
}

function checkGrantResult(result) {
  if (!isObject(result) || !isObject(result.credential) || typeof result.credential.type !== 'string') {
    throw new Error('the service returned no usable credential');
  }
  const evidence = result.evidence;
  if (!isObject(evidence) || !OBSERVATIONS.includes(evidence.observation)) {
    throw new Error('the service did not say how the granted access was observed');
  }
  if (!['service', 'authority', 'owner'].includes(evidence.expiry)) {
    throw new Error('the service did not say who ends the access at the deadline');
  }
}

export { openSealed, thumbprint };
