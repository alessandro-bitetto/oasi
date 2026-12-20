// The client side of OASI: ask an Authority for access, wait for the decision, open the credential.
// It needs only fetch and Web Crypto.

import { JoseError, generateKey, messageHash, open, randomId, readJson, sign, thumbprint, verify } from './jose.js';
import { FINAL, OBSERVATIONS, OasiError, STATUSES, VERSION, normalizeUrl, samePermissions } from './messages.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Default transport: HTTPS. `GET url` returns JSON, `POST url` exchanges one signed message for another.
 * Any object with `get(url)` and `post(url, compact)` can replace it, for example to carry messages in process.
 */
export function httpTransport(fetchImpl = globalThis.fetch) {
  return {
    async get(url) {
      const response = await fetchImpl(url, { headers: { accept: 'application/json' }, redirect: 'error' });
      if (!response.ok) throw new OasiError('unreachable', `GET ${url} answered ${response.status}`, response.status);
      try {
        return readJson(await response.text(), `what ${url} serves`);
      } catch (error) {
        throw new OasiError('invalid_message', error.message);
      }
    },
    async post(url, compact) {
      const response = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/jose', accept: 'application/jose' },
        body: compact,
        redirect: 'error',
      });
      const body = await response.text();
      if (!response.ok) {
        // An error body with a member written twice is not read: the failure then has no code.
        let problem;
        try {
          problem = readJson(body) ?? {};
        } catch {
          problem = {};
        }
        throw new OasiError(problem.error ?? 'unreachable', problem.message ?? `POST ${url} answered ${response.status}`, response.status);
      }
      // A signed answer is a 200 with application/jose, and nothing else is one.
      const type = String(response.headers?.get?.('content-type') ?? '').split(';')[0].trim().toLowerCase();
      if (response.status !== 200 || type !== 'application/jose') {
        throw new OasiError('invalid_message', `POST ${url} answered ${response.status} ${type || 'without a media type'}, which is not a signed answer`, response.status);
      }
      return body;
    },
  };
}

export class Client {
  #key;
  #transport;

  /**
   * @param {object} options
   * @param {{public: object, private: object}} options.key The requester's signing key pair. Keep it: it owns the requests it signs.
   * @param {string} [options.name] Shown to the owner next to each request.
   * @param {{get: Function, post: Function}} [options.transport]
   */
  constructor({ key, name, transport }) {
    if (!key?.private) throw new TypeError('Client needs a signing key pair');
    this.#key = key;
    this.name = name;
    this.#transport = transport ?? httpTransport();
  }

  /** A client with a fresh requester key. */
  static async create(options = {}) {
    return new Client({ ...options, key: options.key ?? (await generateKey('sig')) });
  }

  get key() {
    return this.#key;
  }

  /** Thumbprint of the requester key: what the owner sees and may remember. */
  requester() {
    return thumbprint(this.#key.public);
  }

  /**
   * Find what answers for a service. A service that speaks OASI publishes its description at
   * `/.well-known/oasi`; when the description names an Authority, requests go straight there.
   */
  async discover(service) {
    const asked = normalizeUrl(service);
    const description = await this.#transport.get(`${new URL(asked).origin}/.well-known/oasi`);
    if (description?.oasi !== VERSION || description.type !== 'service') throw new OasiError('invalid_message', 'not a service description');
    // The document speaks for the service that was asked about. One that says how a product is operated
    // may name the service by a template over the connection, for a product each owner runs at their own address.
    const template = description.authority === undefined && typeof description.service === 'string' && /\{[^{}]+\}/.test(description.service);
    if (description.service !== asked && !template) throw new OasiError('invalid_message', `the document at ${new URL(asked).origin} describes another service: ${String(description.service).slice(0, 200)}`);
    return description;
  }

  /** Read an Authority's metadata and return a handle for talking to it. */
  async authority(url) {
    const normalized = normalizeUrl(url);
    const handle = new AuthorityHandle({ url: normalized, key: this.#key, name: this.name, transport: this.#transport });
    await handle.refresh();
    return handle;
  }
}

export class AuthorityHandle {
  #keys = [];
  #key;
  #transport;
  #name;

  constructor({ url, key, name, transport }) {
    this.url = url;
    this.metadata = undefined;
    this.#key = key;
    this.#name = name;
    this.#transport = transport;
  }

  /**
   * Read the metadata again. The Authority's keys are the ones its own URL lists: this is where a
   * client learns them, and where it learns a new key after the Authority changed its own.
   */
  async refresh() {
    const metadata = await this.#transport.get(this.url);
    if (metadata?.oasi !== VERSION || metadata.type !== 'authority') throw new OasiError('invalid_message', `${this.url} is not a ${VERSION} Authority`);
    if (metadata.authority !== this.url) throw new OasiError('wrong_authority', `the metadata at ${this.url} names another Authority: ${metadata.authority}`);
    if (!Array.isArray(metadata.keys) || metadata.keys.length === 0) throw new OasiError('invalid_message', 'the Authority lists no keys');
    // A key is named by its own thumbprint. A list that says otherwise is not believed at all.
    for (const key of metadata.keys) {
      const named = await thumbprint(key).catch(() => undefined);
      if (named === undefined || key.kid !== named) throw new OasiError('invalid_message', `the metadata at ${this.url} lists a key whose kid is not its thumbprint`);
    }
    this.metadata = metadata;
    this.#keys = metadata.keys;
    return metadata;
  }

  /** Services this Authority can grant access to. */
  get services() {
    return this.metadata.services ?? [];
  }

  /** The description of one service: its permissions and what a credential for it looks like. */
  async describe(service) {
    const entry = this.services.find((candidate) => candidate.service === service);
    if (!entry) throw new OasiError('unknown_service', `no service ${service} at ${this.url}`, 404);
    return this.#transport.get(entry.description);
  }

  #envelope(type) {
    return { oasi: VERSION, type, id: randomId(), time: Math.floor(Date.now() / 1000), authority: this.url };
  }

  /**
   * Ask for access. Returns an Exchange that follows the request to its end.
   * @param {object} input
   * @param {string} input.service
   * @param {{id: string, parameters?: Record<string, string>}[]} input.permissions
   * @param {string} input.purpose Why the access is needed, for the owner.
   * @param {number} input.ttl Seconds the access should last.
   * @param {string} input.subject Name of the identity that will use the access.
   * @param {{public: object, private: object}} [input.subjectKey] Sealing key pair of that identity. Generated when absent.
   */
  async request({ service, permissions, purpose, ttl, subject, subjectKey }) {
    const sealingKey = subjectKey ?? (await generateKey('enc'));
    const { use, ...bare } = sealingKey.public;
    const message = {
      ...this.#envelope('request'),
      service,
      subject: { name: subject, key: bare },
      permissions,
      purpose,
      ttl,
    };
    if (this.#name) message.client = { name: this.#name };
    const compact = await sign(message, this.#key);
    const exchange = new Exchange({ handle: this, id: message.id, request: compact, hash: await messageHash(compact), subjectKey: sealingKey });
    await exchange.accept(await this.#transport.post(this.url, compact), message.id);
    return exchange;
  }

  /** Continue an exchange saved with `exchange.toJSON()`. */
  resume(saved) {
    return new Exchange({ handle: this, ...saved });
  }

  /**
   * The requests this client has open at the Authority: `[{ request, request_hash, service, status, subject, expires? }]`.
   * It is the way back to a request whose state was lost: with its id, the same key can follow or revoke it.
   */
  async list() {
    const { id, answer } = await this.send('list', {});
    const { requests } = await this.verified(answer, 'listing', id);
    if (!Array.isArray(requests)) throw new OasiError('invalid_message', 'a listing has a list of requests');
    for (const entry of requests) {
      const text = (name) => typeof entry?.[name] === 'string' && entry[name] !== '';
      if (!['request', 'request_hash', 'service', 'subject'].every(text) || !['pending', 'granted'].includes(entry.status)) {
        throw new OasiError('invalid_message', 'a listing entry has request, request_hash, service, subject and a status of pending or granted');
      }
      if (entry.status === 'granted' && !Number.isInteger(entry.expires)) throw new OasiError('invalid_message', 'a granted entry of a listing says when it expires');
    }
    return requests;
  }

  /**
   * End a request of this client key that is known only by its id, for example from `list()`.
   * Returns the verified decision. Give the hash too when it is known.
   */
  async end(id, hash) {
    const { id: sent, answer } = await this.send('revoke', { request: id });
    const decision = await this.verified(answer, 'decision', sent);
    if (decision.request !== id || (hash !== undefined && decision.request_hash !== hash)) {
      throw new OasiError('invalid_message', 'the decision answers another request');
    }
    return decision;
  }

  /**
   * Propose a description for a service this Authority does not know yet.
   * `test` names resources the Authority can try it on: `{ parameters: {...}, outside: {...} }`.
   * `source` is the address the description was read from, when the proposer did not write it.
   */
  async propose(description, { test, note, source } = {}) {
    const message = { ...this.#envelope('proposal'), description };
    if (test) message.test = test;
    if (note) message.note = note;
    if (source) message.source = source;
    const compact = await sign(message, this.#key);
    const receipt = await this.verified(await this.#transport.post(this.url, compact), 'receipt', message.id);
    if (receipt.proposal !== message.id || receipt.proposal_hash !== (await messageHash(compact))) {
      throw new OasiError('invalid_message', 'the receipt answers another proposal');
    }
    return receipt;
  }

  /** The receipt of a proposal. `wait` lets the Authority hold the answer up to that many seconds while it is pending. */
  async proposalStatus(id, wait = 0) {
    const { id: sent, answer } = await this.send('status', { proposal: id, ...(wait ? { wait } : {}) });
    const receipt = await this.verified(answer, 'receipt', sent);
    if (receipt.proposal !== id) throw new OasiError('invalid_message', 'the receipt answers another proposal');
    return receipt;
  }

  /** Sign and send one message. Returns its id and the Authority's signed answer. */
  async send(type, fields) {
    const message = { ...this.#envelope(type), ...fields };
    return { id: message.id, answer: await this.#transport.post(this.url, await sign(message, this.#key)) };
  }

  /**
   * Verify a message signed by this Authority and return its payload. With `replyTo`, the message
   * must be the answer to the message of that id: an answer kept from earlier is refused.
   */
  async verified(compact, type, replyTo) {
    let result;
    try {
      result = await verify(compact, { keys: this.#keys });
    } catch (error) {
      if (!(error instanceof JoseError)) throw error;
      if (!error.unknownKey) throw new OasiError('invalid_message', error.message);
      // The Authority may have a new key. Its metadata, read from its own URL, says so.
      await this.refresh();
      try {
        result = await verify(compact, { keys: this.#keys });
      } catch (again) {
        throw new OasiError('invalid_message', again instanceof JoseError ? 'signed by a key the Authority does not list' : again.message);
      }
    }
    const { payload } = result;
    if (payload.oasi !== VERSION || payload.type !== type) throw new OasiError('invalid_message', `expected a ${type}`);
    if (payload.authority !== this.url) throw new OasiError('wrong_authority', 'answer from another Authority');
    if (replyTo !== undefined && payload.reply_to !== replyTo) throw new OasiError('invalid_message', 'this is not the answer to the message that was sent');
    return payload;
  }
}

export class Exchange {
  #handle;
  #subjectKey;

  constructor({ handle, id, request, hash, subjectKey, decision }) {
    this.#handle = handle;
    this.id = id;
    this.request = request;
    this.hash = hash;
    this.#subjectKey = subjectKey;
    /** The latest verified decision payload. */
    this.decision = decision;
  }

  get status() {
    return this.decision?.status;
  }

  get done() {
    return this.status === 'granted' || FINAL.has(this.status);
  }

  /**
   * Six digits to show next to the approval link while the request is pending. The Authority chose them
   * for this request, and its owner sees the same code on the approval screen.
   */
  code() {
    return this.decision?.approval?.code;
  }

  /**
   * Check a signed decision against this request and keep it. Throws if it does not belong here.
   * `replyTo` is the id of the message it should answer.
   */
  async accept(compact, replyTo) {
    const decision = await this.#handle.verified(compact, 'decision', replyTo);
    if (decision.request !== this.id || decision.request_hash !== this.hash) {
      throw new OasiError('invalid_message', 'the decision answers another request');
    }
    if (!STATUSES.includes(decision.status)) throw new OasiError('invalid_message', `unknown status ${decision.status}`);
    if (decision.status === 'pending' && !/^[0-9]{6}$/.test(decision.approval?.code ?? '')) {
      throw new OasiError('invalid_message', 'a pending decision must carry a verification code');
    }
    const { grant } = decision;
    if (grant !== undefined && !['granted', 'revoked', 'expired'].includes(decision.status)) throw new OasiError('invalid_message', `a ${decision.status} decision carries no grant`);
    if (grant?.credential !== undefined && decision.status !== 'granted') throw new OasiError('invalid_message', 'only a granted decision carries a credential');
    if (decision.status === 'granted') {
      const asked = this.asked();
      if (typeof grant?.credential !== 'string') throw new OasiError('invalid_message', 'a granted decision must carry a sealed credential');
      if (!samePermissions(grant.permissions, asked.permissions)) throw new OasiError('invalid_message', 'the grant is not what was asked');
      // Approved at or before the time of this decision, for no longer than was asked.
      if (!Number.isInteger(grant.expires) || grant.expires > decision.time + asked.ttl) throw new OasiError('invalid_message', 'the grant lasts longer than was asked');
      if (!OBSERVATIONS.includes(grant.evidence?.observation) || !['service', 'authority', 'owner'].includes(grant.evidence?.expiry)) {
        throw new OasiError('invalid_message', 'a granted decision says how the access was checked and what ends it');
      }
    }
    this.decision = decision;
    return decision;
  }

  /** The request as it was signed, read from the text this exchange keeps. */
  asked() {
    const body = this.request.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(body), (c) => c.charCodeAt(0))));
  }

  /** Ask the Authority for the current decision. `wait` lets it hold the answer up to that many seconds. */
  async poll(wait = 0) {
    const { id, answer } = await this.#handle.send('status', wait ? { request: this.id, wait } : { request: this.id });
    return this.accept(answer, id);
  }

  /** Poll until the request is granted or closed. */
  async wait({ timeout = 300, interval = 2 } = {}) {
    const deadline = Date.now() + timeout * 1000;
    while (!this.done) {
      if (Date.now() >= deadline) throw new OasiError('timeout', 'no decision yet');
      const before = Date.now();
      await this.poll(Math.min(30, Math.max(1, Math.ceil((deadline - before) / 1000))));
      if (!this.done && Date.now() - before < interval * 1000) await sleep(interval * 1000);
    }
    return this.decision;
  }

  /** Open the sealed credential of a granted request. Only the subject's key can. */
  async credential() {
    const ends = this.decision?.grant?.credential_expires;
    if (this.status === 'granted' && Number.isInteger(ends) && ends - Date.now() / 1000 < 30) await this.poll();
    if (this.status !== 'granted') throw new OasiError('not_granted', `the request is ${this.status}`);
    return checkCredential(await open(this.decision.grant.credential, this.#subjectKey));
  }

  async revoke() {
    const { id, answer } = await this.#handle.send('revoke', { request: this.id });
    return this.accept(answer, id);
  }

  /** Everything needed to continue later, including the subject's private key. Store it like a secret. */
  toJSON() {
    return { id: this.id, request: this.request, hash: this.hash, subjectKey: this.#subjectKey, decision: this.decision };
  }
}

/** Scheme, host and port of a URL, with the default port left out. */
function originOf(url) {
  const parsed = new URL(url);
  return `${parsed.protocol}//${parsed.host}`;
}

/**
 * What a holder checks of an opened credential before it uses it. A set that is not well formed is
 * refused whole. A set inside a set and an end date on a member are ignored: the set has the one that counts.
 */
export function checkCredential(credential) {
  const bad = (message) => {
    throw new OasiError('invalid_message', message);
  };
  if (credential === null || typeof credential !== 'object' || Array.isArray(credential) || typeof credential.type !== 'string') bad('a credential is an object with a type');
  if (credential.type !== 'set') return credential;
  const members = credential.credentials;
  if (!Array.isArray(members) || members.length < 2 || members.length > 8) bad('a set holds two to eight credentials');
  const seen = new Set();
  for (const member of members) {
    if (member === null || typeof member !== 'object' || Array.isArray(member)) bad('a member of a set is a credential');
    for (const origin of Array.isArray(member.origins) ? member.origins : []) {
      let key;
      try {
        key = originOf(origin);
      } catch {
        bad('an origin of the credential is not a URL');
      }
      if (seen.has(key)) bad(`the origin ${key} appears in two members of the set`);
      seen.add(key);
    }
  }
  return { ...credential, credentials: members.filter((member) => member.type !== 'set').map(({ expires: _ignored, ...member }) => member) };
}

/**
 * Add an `http` credential to a fetch call. The credential is sent only to the origins it names,
 * its headers and query values replace the caller's, and redirects are not followed: a credential
 * never reaches a host it was not issued for.
 */
export function withCredential(credential, fetchImpl = globalThis.fetch, { trusting } = {}) {
  // Of a set, the "http" credentials are the ones a fetch call can carry: each goes to its own origins.
  const members = (credential?.type === 'set' ? checkCredential(credential).credentials : [credential]).filter((member) => member?.type === 'http');
  if (members.length === 0) throw new TypeError('withCredential needs a credential of type "http", alone or in a set');
  const byOrigin = new Map();
  for (const member of members) for (const origin of member.origins ?? []) byOrigin.set(originOf(origin), member);
  if (byOrigin.size === 0) throw new TypeError('the credential names no origin it may be sent to');
  return (input, init = {}) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    const member = byOrigin.get(originOf(url));
    if (!member) throw new OasiError('wrong_origin', `this credential is for ${[...byOrigin.keys()].join(', ')}`);
    const headers = new Headers(init.headers ?? {});
    for (const [name, value] of Object.entries(member.headers ?? {})) headers.set(name, value);
    for (const [name, value] of Object.entries(member.query ?? {})) url.searchParams.set(name, value);
    // A service with a certificate authority of its own is reached only by a fetch that trusts it.
    let send = fetchImpl;
    if (typeof member.ca === 'string' && member.ca) {
      if (!trusting) throw new OasiError('unsupported', 'this credential names a certificate authority of the service: give withCredential a "trusting" function that returns a fetch for it');
      send = trusting(member.ca);
    }
    return send(url, { ...init, headers, redirect: 'manual' });
  };
}
