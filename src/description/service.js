// Turns a service description plus the owner's connection into something an Authority can grant from.
// This is the generic bridge: one program for every service that has a description.

import { sha256, unb64u } from '../jose.js';
import { OBSERVATIONS, OasiError, checkAgainstDescription, permissionKey } from '../messages.js';
import { checkDescription } from './check.js';
import { ProcedureError, originOf, probeSays, runProbe, runSteps, unavailable } from './run.js';
import { evaluate, isExpression, render, renderList, TemplateError, withDefinitions } from './template.js';

/**
 * The service did not give what was approved. `detail` says how: `excess` and `missing` entitlements,
 * and `probes`, the probes that did not answer as expected.
 */
export class GrantMismatch extends Error {
  constructor(message, detail) {
    super(message);
    this.detail = detail;
  }

  /** True when the service gave something that was not approved, whatever else is wrong. */
  get hasExcess() {
    const { excess = [], probes = [] } = this.detail ?? {};
    return excess.length + probes.filter((probe) => probe.expect === 'refused' && !probe.unknown).length > 0;
  }

  /** True when the service gave something that was not approved, and nothing else is wrong. */
  get onlyExcess() {
    const { excess = [], missing = [], probes = [] } = this.detail ?? {};
    const tooMuch = probes.filter((probe) => probe.expect === 'refused' && !probe.unknown);
    return missing.length === 0 && tooMuch.length === probes.length && excess.length + tooMuch.length > 0;
  }
}

function secretsOf(value, found = new Set()) {
  if (typeof value === 'string') {
    if (value.length >= 6) found.add(value);
  } else if (value !== null && typeof value === 'object') {
    for (const member of Object.values(value)) secretsOf(member, found);
  }
  return found;
}

/** A short name for whatever identity a grant creates at the service. Safe in URLs, DNS labels and usernames. */
export async function grantName(id) {
  const bytes = unb64u(await sha256(`oasi grant ${id}`));
  return `oasi-${[...bytes.subarray(0, 6)].map((byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

const truthy = (value) => (Array.isArray(value) ? value.length > 0 : Boolean(value));

/**
 * What an Authority serves to clients: the vocabulary and the promises of a description, without
 * the part that says how the service is operated.
 */
export function publicDescription(description, { service = description.service, origins, credential } = {}) {
  const shown = {};
  for (const key of ['oasi', 'type']) shown[key] = description[key];
  shown.service = service;
  for (const key of ['name', 'summary', 'documentation', 'authority']) if (description[key] !== undefined) shown[key] = description[key];
  shown.permissions = description.permissions.map(({ id, description: text, parameters }) => (parameters ? { id, description: text, parameters } : { id, description: text }));
  if (description.rules) shown.rules = description.rules.map(({ message }) => ({ message }));
  for (const key of ['limits', 'guarantees', 'caveats']) if (description[key] !== undefined) shown[key] = description[key];
  if (credential) shown.credential = credential;
  else if (description.credential) {
    shown.credential = { type: description.credential.type };
    if (origins && description.credential.origins) shown.credential.origins = origins;
    if (description.credential.summary) shown.credential.summary = description.credential.summary;
  }
  return shown;
}

/**
 * @param {object} options
 * @param {object} options.description A service description with `connection` and `procedures`.
 * @param {Record<string, string>} options.connection The owner's values for `connection.inputs`.
 * @param {string[]} [options.baseline] Entitlements this installation gives every identity, on top of the description's own baseline.
 * @param {typeof fetch} [options.fetch]
 * @param {(prompt: object) => Promise<Record<string, string>>} [options.ask] Performs manual steps with the owner.
 * @param {{open: Function}} [options.redirect] Performs browser steps with the owner.
 * @param {(url: string, options?: {ca?: string}) => Promise<object>} [options.sql] Opens an SQL session.
 * @param {(url: string, options?: {ca?: string}) => Promise<object>} [options.command] Opens a session for commands.
 * @param {(pem: string) => typeof fetch} [options.trusting] Gives a fetch that also trusts the certificate authorities in `pem`.
 * @param {(event: object) => void} [options.log]
 */
export async function describedService({ description, connection = {}, baseline: ownBaseline = [], fetch: fetchImpl = globalThis.fetch, ask, redirect, sql, command, trusting, log, sleep, settle, now }) {
  // `now` gives the time in milliseconds. A rehearsal holds it still, so that what a description
  // works out from the time left is the same at every run.
  const clock = now ?? (() => Date.now());
  // `sleep` replaces the pauses of steps, and `settle` the time the description gives its service
  // to apply a change: a rehearsal, which has no service that could take time, passes both.
  const settleSeconds = settle ?? description?.limits?.settle ?? 0;
  const problems = checkDescription(description).errors;
  if (problems.length) throw new Error(`the description is not valid:\n- ${problems.join('\n- ')}`);
  if (!description.procedures) throw new Error('this description has no procedures: the service must be reached through its own Authority');

  const inputs = description.connection?.inputs ?? {};
  const values = {};
  for (const [name, rule] of Object.entries(inputs)) {
    const value = connection[name] ?? rule.default;
    if (typeof value !== 'string' || !value) {
      if (rule.optional) continue;
      throw new Error(`the connection needs "${name}": ${rule.description ?? ''}`.trim());
    }
    values[name] = value;
  }
  const secretInputs = Object.entries(inputs)
    .filter(([name, rule]) => rule.secret && values[name])
    .map(([name]) => values[name]);
  // What a rule may read: a refusal tells the requester something about the values it was decided on.
  const openInputs = Object.fromEntries(Object.entries(values).filter(([name]) => !inputs[name].secret));

  // Whatever a description does, the owner's secrets are not in what leaves: the credential, the
  // evidence, and what is kept for the grant. Short values are left to the static check, because a
  // short text can be found anywhere by chance.
  // The service may rotate a session mid-operation. Keep previous values private too,
  // even when a later call echoes a value that the active session no longer holds.
  const replacedSessions = new WeakMap();
  const privateValues = (context) => [...secretInputs, ...secretsOf(context.session), ...(replacedSessions.get(context) ?? [])];
  const ownerSecrets = (context) => privateValues(context).filter((value) => value.length >= 12);
  const keepsNothing = (context, parts) => {
    const text = JSON.stringify(parts);
    const found = ownerSecrets(context).find((value) => text.includes(value) || text.includes(JSON.stringify(value).slice(1, -1)));
    if (found !== undefined) {
      // Which one, by its name and never by its value.
      const input = Object.keys(inputs).find((name) => inputs[name].secret && values[name] === found);
      throw new ProcedureError(`the description put a secret of the owner (${input ? `connection.${input}` : 'a secret of the session'}) into what a grant keeps or hands out. Nothing was given. A new secret that the service hands out is never the same text as a secret of the owner`);
    }
  };

  // Every context carries the description's named expressions.
  const make = (context) => withDefinitions(context, description.expressions);
  const empty = (extra = {}) => make({ connection: values, state: {}, secret: {}, steps: {}, observed: [], ...extra });

  const base = make({ connection: values });
  // Each entry is an origin, possibly followed by the path the service lives under.
  const bases = (await render(description.connection.origins, base)).map((entry) => String(entry).replace(/\/+$/, ''));
  const origins = [...new Set(bases.map(originOf))];
  const service = await render(description.service, base);
  const definitions = new Map(description.permissions.map((permission) => [permission.id, permission]));

  // Where the credential will go is usually known from the connection alone: then it is checked
  // now, before anything is created at the service. The rest is checked when a credential is built.
  for (const member of description.credential?.type === 'set' ? description.credential.credentials : [description.credential ?? {}]) {
    let named;
    try {
      named = await render(member.origins ?? [], base);
    } catch {
      continue; // needs values of a grant
    }
    for (const origin of Array.isArray(named) ? named : []) {
      let place;
      try {
        place = originOf(origin);
      } catch {
        throw new Error(`the description is not valid: a credential names an origin that is not a URL (${origin})`);
      }
      if (!origins.includes(place)) {
        throw new Error(`the description is not valid: its credential is for ${place}, which is not one of connection.origins. A credential goes only where the connection goes: list that origin there, where the owner sees it`);
      }
    }
  }

  // A text that may be absent: an expression without a value, or an empty text, means there is none.
  const optionalText = async (value, context) => {
    if (value === undefined) return undefined;
    const text = isExpression(value) ? await evaluate(value, context) : await render(value, context);
    return typeof text === 'string' && text.trim() ? text : undefined;
  };
  // A service whose certificates are signed by an authority of its own: the owner supplies it once.
  const ca = await optionalText(description.connection.ca, base);
  if (ca) {
    if (!trusting) throw new Error('the description names a certificate authority of the service (connection.ca), and this installation cannot add one');
    fetchImpl = trusting(ca);
  }

  // A credential goes only where the connection goes: the holder attaches it to calls for these
  // origins, so they are origins the owner listed, where the owner's own secret goes as well.
  const within = (place) => {
    if (!origins.includes(place)) {
      throw new ProcedureError(`the credential is for ${place}, which is not one of connection.origins. A credential goes only where the connection goes: list that origin there, where the owner sees it`);
    }
  };
  const placeOf = (url) => {
    try {
      return originOf(url);
    } catch {
      throw new ProcedureError('a credential names an address that is not a URL');
    }
  };

  async function credentialOf(context) {
    const one = async (written) => {
      const { ca: authority, ...rest } = written;
      const credential = await render(rest, context);
      // Without a value the member is left out: the service is then one that everybody trusts already.
      const pem = await optionalText(authority, context);
      if (pem) credential.ca = pem;
      // A client compares origins, never paths.
      if (Array.isArray(credential.origins)) {
        credential.origins = [...new Set(credential.origins.map(placeOf))];
        credential.origins.forEach(within);
      }
      if (credential.type === 'url') within(placeOf(String(credential.url)));
      return credential;
    };
    let credential;
    if (description.credential.type === 'set') {
      const { credentials, ...rest } = description.credential;
      credential = await render(rest, context);
      credential.credentials = [];
      for (const member of credentials) credential.credentials.push(await one(member));
    } else credential = await one(description.credential);
    if (credential.expires !== undefined && !Number.isInteger(credential.expires)) {
      throw new ProcedureError('credential.expires must be a whole number of seconds since 1970');
    }
    return credential;
  }

  // What clients see: the vocabulary, named for this installation, and nothing about how it is operated.
  const shownMember = async (member) => {
    const shown = { type: member.type };
    try {
      const sample = await render(member.origins ?? [], base);
      if (sample.length) shown.origins = [...new Set(sample.map(originOf))];
    } catch {
      // they depend on the grant
    }
    if (member.summary !== undefined) shown.summary = await render(member.summary, base).catch(() => member.summary);
    return shown;
  };
  const shownCredential = await shownMember(description.credential);
  if (description.credential.type === 'set') shownCredential.credentials = await Promise.all(description.credential.credentials.map(shownMember));
  const published = publicDescription(description, { service, credential: shownCredential });

  function runtime(context, credential) {
    const redact = (textValue) => {
      let out = String(textValue);
      for (const secret of [...privateValues(context), ...secretsOf(context.secret), ...secretsOf(credential)]) {
        out = out.split(secret).join('***');
        const escaped = JSON.stringify(secret).slice(1, -1);
        if (escaped !== secret) out = out.split(escaped).join('***');
      }
      return out;
    };
    // A step may use the credential before it is handed over: it is then built from what is saved so far.
    const buildCredential = () => credentialOf(context).catch(() => undefined);
    const shared = { fetch: fetchImpl, origins, bases, credential, buildCredential, ask, redirect, sql, command, ca, log, redact, sleep };
    // The connection is signed in on first use, once per operation, and never stored.
    let pending;
    shared.connectionAuth = () => {
      pending ??= render(description.connection.authentication ?? { type: 'none' }, make({ connection: values, session: context.session ?? {} }), 'text');
      return pending;
    };
    // A service may end the session before the operation does. The connection then signs in again,
    // a few times at most in one operation, and whoever asked sends its call once more.
    if (description.connection.session?.length) {
      shared.signInAgain = async () => {
        const times = signedInAgain.get(context) ?? 0;
        if (!context.session || times >= 3) return false;
        signedInAgain.set(context, times + 1);
        log?.({ note: 'the service ended the session of the connection: signing in again' });
        const scratch = empty();
        try {
          await runSteps(description.connection.session, scratch, { ...runtime(scratch), connectionAuth: async () => ({ type: 'none' }), signInAgain: undefined });
        } catch (error) {
          throw new ProcedureError(redact(`the connection could not sign in again: ${error.message}`));
        }
        replacedSessions.set(context, secretsOf(context.session, replacedSessions.get(context)));
        context.session = { ...scratch.state, ...scratch.secret };
        pending = undefined;
        return true;
      };
    }
    return shared;
  }
  const signedInAgain = new WeakMap();

  // Every operation starts by signing in afresh, when the description says how. Session steps see the
  // owner's inputs and what they save themselves, and are sent without authentication unless they name one.
  async function startSession(context) {
    if (!description.connection.session?.length || context.session) return;
    const scratch = empty();
    await runSteps(description.connection.session, scratch, { ...runtime(scratch), connectionAuth: async () => ({ type: 'none' }), signInAgain: undefined });
    context.session = { ...scratch.state, ...scratch.secret };
  }

  // A session the description opened is closed when the operation that opened it ends.
  async function endSession(context) {
    if (!context.session) return;
    try {
      if (description.connection.session_end?.length) {
        // An expired session must never be replaced while we are closing it.
        await runSteps(description.connection.session_end, empty({ session: context.session }), { ...runtime(context), signInAgain: undefined });
      }
    } catch (error) {
      log?.({ note: `the session could not be closed: ${runtime(context).redact(error.message)}` });
    } finally {
      delete context.session;
    }
  }
  const closing = async (context, work) => {
    try {
      try {
        await startSession(context);
      } catch (error) {
        throw new ProcedureError(runtime(context).redact(`the connection could not sign in: ${error.message}`));
      }
      return await work();
    } finally {
      await endSession(context);
    }
  };

  /** Refuse what the description cannot grant: unknown permissions, parameters that do not fit, broken rules. */
  async function admit(request) {
    checkAgainstDescription(request, published);
    const context = make({ connection: openInputs, permissions: enrich(request.permissions), request: { purpose: request.purpose, subject: request.subject?.name, ttl: request.ttl } });
    for (const rule of description.rules ?? []) {
      let holds;
      try {
        holds = truthy(await evaluate(rule.require, context));
      } catch (error) {
        throw new OasiError('invalid_request', `${rule.message} (${error.message})`);
      }
      if (!holds) throw new OasiError('invalid_request', rule.message);
    }
  }

  function enrich(permissions) {
    return permissions.map((permission) => ({
      id: permission.id,
      parameters: permission.parameters ?? {},
      native: definitions.get(permission.id)?.native ?? {},
    }));
  }

  async function newContext({ id, request, expires, permissions }) {
    // Seconds from now to the end, to the nearest second: a grant approved for 900 seconds asks the service for 900.
    const ttl = Math.max(1, Math.round(expires - clock() / 1000));
    return empty({
      grant: { id, name: await grantName(id), expires, expires_iso: new Date(expires * 1000).toISOString(), ttl, callback: redirect?.url ?? '' },
      request: { purpose: request.purpose, subject: request.subject.name, ttl: request.ttl },
      permissions: enrich(permissions),
    });
  }

  async function expectedEntitlements(context, permissions) {
    const expected = new Set();
    for (const permission of enrich(permissions)) for (const entitlement of await entitlementsOf(context, permission)) expected.add(entitlement);
    return expected;
  }

  // What every identity has at this service: said by the description, and by the owner for this installation.
  async function baseline(context) {
    const allowed = new Set(ownBaseline.map(String));
    for (const entry of description.baseline ?? []) allowed.add(String(await render(entry.entitlement, context)));
    return allowed;
  }

  /** The entitlements one permission gives when asked with these parameters. */
  async function entitlementsOf(context, permission) {
    const scope = { ...context, ...permission.parameters, permission };
    return (await renderList(definitions.get(permission.id).entitlements ?? [], scope)).flat(Infinity).map(String);
  }

  /** Read what the grant's identity can do, as the service itself reports it. */
  async function observe(context, credential, approved) {
    const given = context.permissions;
    context.observed = [];
    // The observation is told what was approved. What the identity can really do has to come from the service.
    if (approved) context.permissions = enrich(approved);
    log?.({ procedure: 'observe' });
    try {
      await runSteps(description.procedures.observe, context, runtime(context, credential));
    } finally {
      context.permissions = given;
    }
    return new Set(context.observed);
  }

  /**
   * Try the probes with the credential, on the resources named by `aim`. A probe must be allowed when its
   * permission was granted for that resource, or is included in what was granted: everything it gives is
   * part of the expected access. Every other probe must be refused.
   */
  async function probe(context, credential, permissions, aim = permissions, afterRemoval = false) {
    const granted = new Set(permissions.map(permissionKey));
    const expected = await expectedEntitlements(context, permissions);
    const guard = runtime(context, credential);
    const results = [];
    for (const definition of description.permissions) {
      if (!definition.probe) continue;
      const names = Object.keys(definition.parameters ?? {});
      const tried = new Set();
      for (const target of enrich(aim)) {
        if (names.some((name) => !(name in target.parameters) && !definition.parameters[name].optional)) continue; // nothing to aim this probe at
        const parameters = Object.fromEntries(names.filter((name) => name in target.parameters).map((name) => [name, target.parameters[name]]));
        const permission = { id: definition.id, parameters, native: definition.native ?? {} };
        const key = permissionKey(permission);
        if (tried.has(key)) continue;
        tried.add(key);
        let expect = 'refused';
        // After removal *any* successful probe is a failure, even for access never requested.
        if (afterRemoval || granted.has(key)) expect = 'allowed';
        else {
          const own = await entitlementsOf(context, permission);
          if (own.length > 0 && own.every((entitlement) => expected.has(entitlement))) expect = 'allowed';
        }
        const scope = { ...context, ...parameters, permission };
        const response = await runProbe(definition.probe, scope, guard);
        const status = response.status === 'error' && response.code ? response.code : response.status;
        const result = { permission: definition.id, parameters, expect, status, ok: await probeSays(definition.probe, expect, response, scope) };
        if (unavailable(response)) result.unavailable = true;
        // An answer the probe reads neither as "allowed" nor as "refused" is a third case: the probe does not know it.
        if (!afterRemoval && !result.ok && !(await probeSays(definition.probe, expect === 'allowed' ? 'refused' : 'allowed', response, scope))) result.unknown = true;
        log?.({ probe: definition.id, parameters, expect, status, ok: result.ok });
        results.push(result);
      }
    }
    return results;
  }

  async function verify(context, credential, permissions) {
    const evidence = { observation: 'none', expiry: ['service', 'owner'].includes(description.guarantees?.expiry) ? description.guarantees.expiry : 'authority' };
    const problems = [];
    const found = { excess: [], missing: [], probes: [] };
    if (description.procedures.observe?.length) {
      const expected = await expectedEntitlements(context, permissions);
      const allowed = await baseline(context);
      const observed = await observe(context, credential, permissions);
      const excess = [...observed].filter((entitlement) => !expected.has(entitlement) && !allowed.has(entitlement));
      const missing = [...expected].filter((entitlement) => !observed.has(entitlement));
      evidence.observation = 'service';
      evidence.entitlements = [...observed].sort();
      log?.({ observed: evidence.entitlements, expected: [...expected].sort(), baseline: [...allowed].sort() });
      if (excess.length) problems.push(`the service gave more than was asked: ${excess.join(', ')}`);
      if (missing.length) problems.push(`the service gave less than was asked: ${missing.join(', ')}${observed.size ? '' : '. The observation read nothing at all about this access'}`);
      Object.assign(found, { excess, missing });
    }
    if (description.permissions.some((permission) => permission.probe)) {
      const results = await probe(context, credential, permissions);
      if (results.length) {
        if (evidence.observation === 'none') evidence.observation = 'probes';
        evidence.probes = results.length; // how many were tried. A grant is handed over only when all answered as expected.
        for (const result of results.filter((entry) => !entry.ok)) {
          problems.push(result.unknown
            ? `probe for ${result.permission} answered ${result.status}, which the probe reads neither as allowed nor as refused: it should be ${result.expect}. If this is what the service answers to someone who is ${result.expect}, the probe's "${result.expect}" must say so`
            : `probe for ${result.permission} should be ${result.expect}, and the probe reads what the service answered (${result.status}) as ${result.expect === 'allowed' ? 'refused' : 'allowed'}`);
          found.probes.push(result);
        }
      }
    }
    const declared = description.guarantees?.observation;
    if (OBSERVATIONS.includes(declared) && OBSERVATIONS.indexOf(declared) > OBSERVATIONS.indexOf(evidence.observation)) {
      evidence.observation = declared; // a description may claim less than it could, never more
    }
    if (problems.length) throw new GrantMismatch(problems.join('. '), { evidence, ...found });
    evidence.checked = Math.floor(clock() / 1000);
    return evidence;
  }

  // After a change, a service may go on answering as before for a while. What is still missing is
  // waited for, up to limits.settle seconds. What is too much is never waited away.
  async function settled(context, credential, permissions) {
    const until = clock() + settleSeconds * 1000;
    for (let pause = 1000; ; pause = Math.min(pause * 2, 15000)) {
      try {
        return await verify(context, credential, permissions);
      } catch (error) {
        const waitable = error instanceof GrantMismatch ? !error.hasExcess : error instanceof ProcedureError;
        const left = until - clock();
        if (!waitable || left <= 0) throw error;
        // The last look is taken when the time is over, not before it.
        const wait = Math.min(pause, left);
        log?.({ note: `not in force yet: looking again in ${Math.ceil(wait / 100) / 10} s` });
        await new Promise((resolve) => setTimeout(resolve, wait));
      }
    }
  }

  // With guarantees.expiry "service" the service ends the access on time: a credential that says it
  // lasts longer contradicts the description. Half a minute is left for clocks that differ.
  const endsOnTime = (credential, expires) => {
    if (description.guarantees?.expiry === 'service' && Number.isInteger(credential.expires) && credential.expires > expires + 30) {
      throw new ProcedureError('the credential says it ends after the grant does, while the description says the service ends the access on time (guarantees.expiry "service")');
    }
  };

  function stored({ request, state }) {
    return empty({
      grant: state?.grant ?? {},
      request: { purpose: request.purpose, subject: request.subject.name, ttl: request.ttl },
      permissions: enrich(request.permissions),
      state: state?.state ?? {},
      secret: state?.secret ?? {},
    });
  }

  // After the grant, the credential is rebuilt from what the grant saved, when a step needs it.
  const rebuilt = (context) => credentialOf(context).catch(() => undefined);
  const usesCredential = (steps) => (steps ?? []).some((step) => (step.http ?? step.sql ?? step.command)?.auth === 'credential');

  async function removeWith(context) {
    const credential = usesCredential(description.procedures.revoke) ? await rebuilt(context) : undefined;
    log?.({ procedure: 'revoke' });
    await runSteps(description.procedures.revoke, context, runtime(context, credential));
  }

  // A grant in force can be looked at again unless that needs a credential that has ended meanwhile.
  const canAudit = (description.procedures.observe ?? []).length > 0
    && !(usesCredential(description.procedures.observe) && description.credential.expires !== undefined);

  return {
    description: published,

    /** Where the procedures may send the owner's values. */
    origins,

    /** Seconds the service may take before a change of access is in force everywhere. */
    settle: settleSeconds,

    admit,

    /** Check that the connection works, by running `connection.check`. */
    async check() {
      const context = empty();
      await closing(context, () => runSteps(description.connection.check ?? [], context, runtime(context)));
    },

    /**
     * Install the access, check what the service really gave, and hand back the credential.
     * `verifyAs` is for tests of a description: it checks the result against another permission list.
     */
    async grant({ id, request, expires, verifyAs }) {
      // An Authority has checked this already. Nothing that reaches a service may skip it.
      checkAgainstDescription({ permissions: [...request.permissions, ...(verifyAs ?? [])] }, published);
      await admit(request);
      const context = await newContext({ id, request, expires, permissions: request.permissions });
      const guard = runtime(context);
      return closing(context, async () => {
        try {
          log?.({ procedure: 'grant' });
          await runSteps(description.procedures.grant, context, guard);
          const credential = await credentialOf(context);
          keepsNothing(context, [credential, context.state, context.secret]);
          endsOnTime(credential, expires);
          const evidence = await settled(context, credential, verifyAs ?? request.permissions);
          keepsNothing(context, [evidence]);
          return { credential, expires, evidence, state: { grant: context.grant, state: context.state, secret: context.secret } };
        } catch (error) {
          let cleanup = '';
          let leftover;
          try {
            log?.({ undoing: true, note: 'the grant did not go through: what it had created is removed' });
            await removeWith(context);
          } catch (failure) {
            cleanup = ` Cleanup also failed: ${guard.redact(failure.message)}`;
            // What the attempt created is still at the service. Whoever asked is told what was saved
            // by then, so that the removal can be tried again: nothing is forgotten at a service.
            leftover = { grant: context.grant, state: context.state, secret: context.secret };
          }
          const carrying = (thrown) => (leftover ? Object.assign(thrown, { leftover }) : thrown);
          if (error instanceof GrantMismatch) throw carrying(new GrantMismatch(guard.redact(error.message) + cleanup, error.detail));
          if (error instanceof ProcedureError || error instanceof TemplateError) throw carrying(new ProcedureError(guard.redact(error.message) + cleanup));
          throw carrying(error);
        }
      });
    },

    async revoke({ request, state }) {
      const context = stored({ request, state });
      await closing(context, () => removeWith(context));
      // Some services cannot end an access early. The description says so, and so does the answer.
      const stillRuns = description.guarantees?.removal === 'expiry' && Number(context.grant.expires) > clock() / 1000;
      return { removed: stillRuns ? 'expiry' : 'service' };
    },

    /**
     * Replace a credential that ends before its grant. Runs `procedures.renew`, then checks the
     * access again exactly as after a grant. Present only when the description can renew.
     */
    renew: description.procedures.renew
      ? async ({ request, state }) => {
          const context = stored({ request, state });
          const guard = runtime(context);
          return closing(context, async () => {
            try {
              log?.({ procedure: 'renew' });
              await runSteps(description.procedures.renew, context, guard);
              const credential = await credentialOf(context);
              keepsNothing(context, [credential, context.state, context.secret]);
              endsOnTime(credential, Number(context.grant.expires));
              const evidence = await settled(context, credential, request.permissions);
              return { credential, evidence, state: { grant: context.grant, state: context.state, secret: context.secret } };
            } catch (error) {
              if (error instanceof GrantMismatch) throw new GrantMismatch(guard.redact(error.message), error.detail);
              throw new ProcedureError(guard.redact(error.message));
            }
          });
        }
      : undefined,

    /** Look again at a grant in force: does the service still give exactly what was approved? */
    audit: canAudit
      ? async ({ request, state }) => {
          const context = stored({ request, state });
          const guard = runtime(context);
          return closing(context, async () => {
            try {
              const expected = await expectedEntitlements(context, request.permissions);
              const allowed = await baseline(context);
              const observed = await observe(context, usesCredential(description.procedures.observe) ? await rebuilt(context) : undefined);
              return {
                excess: [...observed].filter((entitlement) => !expected.has(entitlement) && !allowed.has(entitlement)),
                missing: [...expected].filter((entitlement) => !observed.has(entitlement)),
              };
            } catch (error) {
              throw new ProcedureError(guard.redact(error.message));
            }
          });
        }
      : undefined,

    /**
     * Read the effective access of an existing grant again. Returns the entitlements the service reports,
     * with `beyondBaseline` without what every identity has.
     */
    async observe({ request, state, credential, beyondBaseline = false }) {
      const context = stored({ request, state });
      return closing(context, async () => {
        const observed = await observe(context, credential ?? (await rebuilt(context)));
        const allowed = beyondBaseline ? await baseline(context) : new Set();
        return [...observed].filter((entitlement) => !allowed.has(entitlement)).sort();
      });
    },

    /**
     * Run the probes with a credential. `permissions` says what should work (default: what the request
     * asked); the probes are aimed at the resources named in the request.
     */
    async probe({ request, state, credential, permissions, afterRemoval = false }) {
      checkAgainstDescription({ permissions: [...request.permissions, ...(permissions ?? [])] }, published);
      // Probes run with the credential alone: the connection is not signed in for them.
      const context = stored({ request, state });
      return probe(context, credential ?? (await rebuilt(context)), permissions ?? request.permissions, request.permissions, afterRemoval);
    },

    /** Is permission `inner` included in `outer`: does a grant of `outer` give everything `inner` gives? */
    async includes(outer, inner) {
      const context = empty({ grant: {}, request: {}, permissions: enrich([outer]) });
      try {
        const given = new Set(await entitlementsOf(context, enrich([outer])[0]));
        const own = await entitlementsOf(context, enrich([inner])[0]);
        return own.length > 0 && own.every((entitlement) => given.has(entitlement));
      } catch {
        return false; // entitlements that depend on the grant itself cannot be compared ahead of it
      }
    },
  };
}

export { permissionKey };
