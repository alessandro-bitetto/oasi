// Black box checks of an Authority, for anyone who implements one: a service that wants to speak
// OASI itself can point this at its endpoint. Only what the specification requires is checked.

import { b64u, generateKey, messageHash, open, randomId, sign, verify } from './jose.js';
import { STATUSES, VERSION, normalizeUrl, samePermissions } from './messages.js';

const utf8 = new TextEncoder();
const LOOPBACK = /^(localhost|.*\.localhost|127(\.\d{1,3}){3}|\[::1\])$/;

/**
 * @param {string} url The Authority's URL.
 * @param {object} [options]
 * @param {{service: string, permissions: object[], purpose?: string, ttl?: number}} [options.exchange]
 *   When given, a whole exchange is also tried. Somebody has to approve it at the Authority.
 * @param {number} [options.timeout] Seconds to wait for the approval. Default 300.
 * @param {(line: string) => void} [options.log]
 * @returns {Promise<{ok: boolean, checks: {name: string, ok: boolean, detail?: string}[]}>}
 */
export async function checkAuthority(url, { exchange, timeout = 300, log, fetch: fetchImpl = globalThis.fetch } = {}) {
  const base = normalizeUrl(url);
  const checks = [];
  const record = (name, ok, detail) => {
    const said = detail && !ok ? detail : undefined; // a detail explains a failure
    checks.push(said ? { name, ok: false, detail: said } : { name, ok: Boolean(ok) });
    log?.(`${ok ? '✓' : '✗'} ${name}${said ? `: ${said}` : ''}`);
    return ok;
  };
  const done = () => ({ ok: checks.every((check) => check.ok), checks });

  // ---- metadata --------------------------------------------------------------------------------
  let metadata;
  try {
    const response = await fetchImpl(base, { headers: { accept: 'application/json' } });
    metadata = await response.json();
    record('metadata is served as JSON', response.ok && /json/.test(response.headers.get('content-type') ?? ''), `status ${response.status}`);
  } catch (error) {
    record('metadata is served as JSON', false, error.message);
    return done();
  }
  record('metadata names this version and this Authority', metadata.oasi === VERSION && metadata.type === 'authority' && metadata.authority === base, `"authority" is ${JSON.stringify(metadata.authority)}, asked at ${base}`);
  const keys = Array.isArray(metadata.keys) ? metadata.keys : [];
  record('metadata lists P-256 signing keys', keys.length > 0 && keys.every((key) => key.kty === 'EC' && key.crv === 'P-256' && key.x && key.y && !key.d));
  record('the Authority uses https, or is on a loopback address', base.startsWith('https://') || LOOPBACK.test(new URL(base).hostname));
  for (const entry of metadata.services ?? []) {
    try {
      const description = await (await fetchImpl(entry.description, { headers: { accept: 'application/json' } })).json();
      record(`description of ${entry.service}`, description.oasi === VERSION && description.type === 'service' && description.service === entry.service && Array.isArray(description.permissions) && description.permissions.every((permission) => permission.id && permission.description),
        'needs oasi, type "service", the same "service" as the metadata, and permissions with id and description');
    } catch (error) {
      record(`description of ${entry.service}`, false, error.message);
    }
  }

  // ---- refusals --------------------------------------------------------------------------------
  const key = await generateKey('sig');
  const post = async (body) => {
    const response = await fetchImpl(base, { method: 'POST', headers: { 'content-type': 'application/jose', accept: 'application/jose' }, body });
    const raw = await response.text();
    let problem;
    try {
      problem = JSON.parse(raw);
    } catch {
      problem = undefined;
    }
    return { status: response.status, raw, error: problem?.error };
  };
  const now = () => Math.floor(Date.now() / 1000);
  const envelope = (type, extra = {}) => ({ oasi: VERSION, type, id: randomId(), time: now(), authority: base, ...extra });
  const subject = await generateKey('enc');
  const subjectKey = { kty: 'EC', crv: 'P-256', x: subject.public.x, y: subject.public.y };
  const sample = (extra = {}) => envelope('request', { service: 'https://unknown.invalid', subject: { name: 'conformance', key: subjectKey }, permissions: [{ id: 'none' }], purpose: 'OASI conformance check', ttl: 60, ...extra });
  const refused = async (name, body, code) => {
    const answer = await post(body);
    record(name, answer.status >= 400 && answer.status < 500 && answer.error === code, `expected error "${code}", got status ${answer.status} with error "${answer.error ?? ''}"`);
  };
  // A message signed over a header of the test's choosing.
  const signedWith = async (header, payload) => {
    const real = await sign(payload, key);
    if (!header) return real;
    const subtle = globalThis.crypto.subtle;
    const signing = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: key.private.x, y: key.private.y, d: key.private.d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const input = `${b64u(utf8.encode(JSON.stringify(header)))}.${typeof payload === 'string' ? payload : b64u(utf8.encode(JSON.stringify(payload)))}`;
    return `${input}.${b64u(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signing, utf8.encode(input)))}`;
  };
  const publicJwk = { kty: 'EC', crv: 'P-256', x: key.public.x, y: key.public.y };
  const goodHeader = { alg: 'ES256', typ: 'oasi+jws', jwk: publicJwk };

  await refused('text that is not a signed message is refused', 'not a message', 'invalid_message');
  const signed = await sign(sample(), key);
  const [head, body, signature] = signed.split('.');
  const flipped = signature.slice(0, -2) + (signature.endsWith('AA') ? 'BB' : 'AA');
  await refused('a message with a broken signature is refused', `${head}.${body}.${flipped}`, 'invalid_message');
  await refused('a signature of the wrong length is refused, not an internal error', `${head}.${body}.A`, 'invalid_message');
  await refused('a client message that names its key with kid is refused', await signedWith({ alg: 'ES256', typ: 'oasi+jws', kid: 'unknown' }, sample()), 'invalid_message');
  await refused('a header with crit is refused', await signedWith({ ...goodHeader, crit: ['exp'] }, sample()), 'invalid_message');
  await refused('a header that carries a private key is refused', await signedWith({ ...goodHeader, jwk: { ...publicJwk, d: key.private.d } }, sample()), 'invalid_message');
  await refused('a payload that is not UTF-8 is refused', await signedWith(goodHeader, b64u(new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]))), 'invalid_message');
  await refused('another protocol version is refused', await sign({ ...sample(), oasi: 'draft-00' }, key), 'unsupported_version');
  await refused('a message for another Authority is refused', await sign({ ...sample(), authority: 'https://another-authority.invalid' }, key), 'wrong_authority');
  await refused('the Authority URL with a trailing slash is another name', await sign({ ...sample(), authority: `${base}/` }, key), 'wrong_authority');
  await refused('a request for an unknown service is refused', signed, 'unknown_service');
  await refused('the status of an unknown request is not found', await sign(envelope('status', { request: randomId() }), key), 'unknown_request');
  await refused('a status that names no request is malformed', await sign(envelope('status'), key), 'invalid_message');
  await refused('a message dated in the future is refused', await sign({ ...sample(), time: now() + 3600 }, key), 'invalid_message');
  await refused('a message dated long ago is refused', await sign({ ...sample(), time: now() - 3600 }, key), 'invalid_message');

  // ---- answers ---------------------------------------------------------------------------------
  // An answer is signed by a listed key, named by kid, and says which message it answers.
  const read = async (answer, type, sent, name) => {
    if (answer.status !== 200) return record(name, false, `status ${answer.status} ${answer.error ?? ''}`), undefined;
    try {
      const { payload } = await verify(answer.raw, { keys });
      const ok = payload.oasi === VERSION && payload.type === type && payload.authority === base && payload.reply_to === sent;
      record(name, ok, ok ? undefined : `needs oasi, type "${type}", this authority, and reply_to "${sent}"`);
      return ok ? payload : undefined;
    } catch (error) {
      return record(name, false, error.message), undefined;
    }
  };
  const listMessage = envelope('list');
  const listing = await read(await post(await sign(listMessage, key)), 'listing', listMessage.id, 'list is answered with a signed listing');
  if (listing) record('a client nobody knows has nothing open', Array.isArray(listing.requests) && listing.requests.length === 0);

  if (!exchange) return done();

  // ---- a whole exchange ------------------------------------------------------------------------
  const service = exchange.service;
  await refused('a subject key that is not a point of the curve is refused', await sign(envelope('request', { service, subject: { name: 'conformance', key: { ...subjectKey, y: subjectKey.x } }, permissions: exchange.permissions, purpose: 'OASI conformance check', ttl: 60 }), key), 'invalid_message');
  const request = envelope('request', { service, subject: { name: 'conformance', key: subjectKey }, permissions: exchange.permissions, purpose: exchange.purpose ?? 'OASI conformance check', ttl: exchange.ttl ?? 120 });
  const compact = await sign(request, key);
  const hash = await messageHash(compact);
  const decisionOf = async (answer, sent, name) => {
    const decision = await read(answer, 'decision', sent, name);
    if (!decision) return undefined;
    const ok = decision.request === request.id && decision.request_hash === hash && STATUSES.includes(decision.status);
    if (!ok) record(`${name}: bound to the request`, false, 'needs request, request_hash (SHA-256 of the signing input) and a known status');
    return ok ? decision : undefined;
  };
  let decision = await decisionOf(await post(compact), request.id, 'a request is answered with a signed decision bound to it');
  if (!decision) return done();
  const code = decision.approval?.code;
  if (decision.status === 'pending') {
    record('a pending decision carries a six digit verification code', /^[0-9]{6}$/.test(code ?? ''), `got ${JSON.stringify(code)}`);
    log?.(`  waiting for approval${decision.approval?.url ? ` at ${decision.approval.url}` : ''}, code ${code}`);
  }
  const again = await decisionOf(await post(compact), request.id, 'the same request sent again is answered for the same request');
  if (again?.status === 'pending' && code) record('a retry keeps its verification code', again.approval?.code === code);
  const resigned = await decisionOf(await post(await sign(request, key)), request.id, 'the same request signed again is the same request');
  record('signing again does not start a second request', resigned?.request === request.id);
  const clash = await post(await sign({ ...request, purpose: 'something else' }, key));
  record('the same id with other content is a conflict', clash.status === 409 && clash.error === 'conflict', `status ${clash.status}, error "${clash.error ?? ''}"`);
  const stranger = await post(await sign(envelope('status', { request: request.id }), await generateKey('sig')));
  record('another client cannot follow the request', stranger.status >= 400 && stranger.error === 'unknown_request', `status ${stranger.status}, error "${stranger.error ?? ''}"`);

  const deadline = Date.now() + timeout * 1000;
  while (decision.status === 'pending' && Date.now() < deadline) {
    const status = envelope('status', { request: request.id, wait: 20 });
    decision = (await decisionOf(await post(await sign(status, key)), status.id, 'status is answered with the current decision')) ?? decision;
    if (checks.at(-1).ok) checks.pop(); // keep one line for the polling
  }
  if (!record('the request was granted', decision.status === 'granted', `status ${decision.status}${decision.reason ? `: ${decision.reason}` : ''}`)) return done();
  const grant = decision.grant ?? {};
  record('the grant equals the request', samePermissions(grant.permissions, request.permissions));
  record('the grant ends no later than asked', Number.isInteger(grant.expires) && grant.expires <= now() + request.ttl + 5);
  record('the evidence says how the access was checked and who ends it', ['service', 'probes', 'none'].includes(grant.evidence?.observation) && ['service', 'authority'].includes(grant.evidence?.expiry));
  try {
    const credential = await open(grant.credential, subject);
    record('the credential opens with the Subject key and has a type', typeof credential.type === 'string', `type ${credential.type}`);
  } catch (error) {
    record('the credential opens with the Subject key and has a type', false, error.message);
  }
  const mine = envelope('list');
  const listed = await read(await post(await sign(mine, key)), 'listing', mine.id, 'the client can list what it has open');
  if (listed) record('the listing names the granted request', listed.requests?.some((entry) => entry.request === request.id && entry.service === service && entry.status === 'granted'));
  const revoke = envelope('revoke', { request: request.id });
  const revoked = await decisionOf(await post(await sign(revoke, key)), revoke.id, 'revoke is answered with a decision');
  record('after revoke the request is revoked and the credential is gone from the answer', revoked?.status === 'revoked' && revoked.grant?.credential === undefined);
  const twice = envelope('revoke', { request: request.id });
  const still = await decisionOf(await post(await sign(twice, key)), twice.id, 'revoking again is answered');
  record('revoking again changes nothing', still?.status === 'revoked');
  const after = envelope('list');
  const closed = await read(await post(await sign(after, key)), 'listing', after.id, 'the listing is answered after the end');
  if (closed) record('a closed request is no longer listed', !closed.requests?.some((entry) => entry.request === request.id));
  return done();
}
