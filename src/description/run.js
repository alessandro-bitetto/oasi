// Runs the procedures of a service description: ordered steps that call the service's own API.
// Nothing here knows any particular service. Everything service specific is data in the description.

import { b64u } from '../jose.js';
import { TemplateError, evaluate, isExpression, render, renderList } from './template.js';
import { generateKeyPair } from './keys.js';
import { signV4 } from './sigv4.js';
import { looksLikeXml, parseXml } from './xml.js';

export class ProcedureError extends Error {}

// A timeout, rate limit or unavailable server says nothing about the old credential.
export function unavailable(response) {
  return response.status === 408 || response.status === 429 || response.status >= 500 ||
    (response.status === 'error' && ['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ETIMEDOUT', 'TIMEOUT', 'EAI_AGAIN'].includes(response.code));
}

export const ACTIONS = ['http', 'sql', 'command', 'generate', 'manual', 'redirect', 'wait'];
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * The action of a step. A step with no action calls nothing: it checks (`expect`) or works out values
 * from what is already known (`save`, `secret`, `entitlements`). Its action is "compute".
 */
export function actionOf(step) {
  const present = ACTIONS.filter((name) => step[name] !== undefined);
  if (present.length === 0 && ['expect', 'save', 'secret', 'entitlements'].some((name) => step[name] !== undefined)) return 'compute';
  return present.length === 1 ? present[0] : undefined;
}

/** Scheme, host and port of a URL, the unit procedures are confined to. Works for any scheme. */
export function originOf(url) {
  const parsed = new URL(url);
  return `${parsed.protocol}//${parsed.host}`;
}

/**
 * Does a list of statuses name this answer? For SQL the list may hold "ok", "error", an SQLSTATE
 * code, or the server's own error number where it has one.
 */
export function statusIn(list, response) {
  if (list.includes(response.status)) return true;
  if (response.status !== 'error') return false;
  // The code of an error is a name, and names are compared without regard to capitals.
  if (response.code !== undefined && list.some((entry) => String(entry).toLowerCase() === String(response.code).toLowerCase())) return true;
  return response.number !== undefined && list.some((entry) => String(entry) === String(response.number));
}

function truthy(value) {
  return Array.isArray(value) ? value.length > 0 : Boolean(value);
}

// Redact before truncating so that a secret crossing the cut cannot leave a visible prefix.
function snippet(body, runtime, limit = 300) {
  const textual = typeof body === 'string' ? body : JSON.stringify(body);
  return runtime.redact(textual ?? '').slice(0, limit);
}

/**
 * @typedef {object} Runtime
 * @property {typeof fetch} fetch
 * @property {string[]} origins Origins the procedures may call. Requests elsewhere are refused.
 * @property {() => Promise<object>} connectionAuth Gives the rendered `connection.authentication`, signing in first when needed.
 * @property {object} [credential] The issued credential, once known. Used by steps with `auth: "credential"`.
 * @property {(prompt: object) => Promise<Record<string, string>>} [ask] Lets the owner perform a manual step.
 * @property {{url: string, open: () => {state: string, wait: (prompt: object) => Promise<Record<string, string>>}}} [redirect]
 *   Sends the owner's browser to the service and waits for the service to send it back.
 * @property {(url: string) => Promise<{query: (text: string) => Promise<{rows: object[]}>, end: () => Promise<void>}>} [sql]
 * @property {(event: object) => void} [log]
 * @property {(text: string) => string} redact Removes secret values from text meant for people.
 */

/**
 * Which authentication a step uses. `auth` is "connection" (the default), "credential", "none", or an
 * authentication of its own: an object with a `type`, or an expression that gives one. The last form is
 * for services where one call must be signed differently from the others.
 */
async function authFor(spec, context, runtime) {
  const mode = spec.auth ?? 'connection';
  if (mode === 'connection') return runtime.connectionAuth();
  if (mode === 'credential') return grantedCredential(runtime);
  if (mode === 'none') return { type: 'none' };
  if (isObject(mode) || isExpression(mode)) {
    const own = await render(mode, context);
    if (!isObject(own) || typeof own.type !== 'string') throw new ProcedureError('"auth" must give an authentication: an object with a "type"');
    return own;
  }
  throw new ProcedureError('"auth" must be "connection", "credential", "none" or an authentication of its own');
}

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

// The credential of the grant at hand: the one already issued, or the one its saved values give by now.
async function grantedCredential(runtime) {
  const credential = runtime.credential ?? (await runtime.buildCredential?.());
  if (!credential) {
    throw new ProcedureError('auth "credential" is used where the credential cannot be built: in grant before its values are saved, or in revoke after a grant that failed early. Give such a step an "if"');
  }
  return credential;
}

// Which authentication can sign which kind of call.
const ABLE = { http: ['http', 'sigv4', 'basic', 'none'], sql: ['url'], command: ['url'] };

/** Of a set of credentials, the one for this kind of call: for HTTP, the one whose origins hold the address. */
export function memberFor(auth, kind, url) {
  if (auth?.type !== 'set') return auth;
  const able = (auth.credentials ?? []).filter((member) => ABLE[kind].includes(member?.type));
  const member = kind === 'http' ? able.find((entry) => (entry.origins ?? []).some((origin) => originOf(origin) === originOf(url))) : able[0];
  if (!member) throw new ProcedureError(kind === 'http' ? `no credential of the set is for ${originOf(url)}` : `no credential of the set opens ${kind === 'sql' ? 'an SQL session' : 'a session for commands'}`);
  return member;
}

async function applyAuth(auth, request) {
  if (!auth || auth.type === 'none') return;
  if (auth.type === 'http') {
    for (const [name, value] of Object.entries(auth.headers ?? {})) request.headers.set(name, value);
    for (const [name, value] of Object.entries(auth.query ?? {})) request.url.searchParams.set(name, value);
    return;
  }
  if (auth.type === 'basic') {
    const pair = new TextEncoder().encode(`${auth.username}:${auth.password}`);
    request.headers.set('authorization', `Basic ${btoa(String.fromCharCode(...pair))}`);
    return;
  }
  if (auth.type === 'sigv4') return signV4(auth, request);
  throw new ProcedureError(`a credential of type "${auth.type}" cannot authenticate an HTTP step`);
}

// The address of a following page, as the service sent it. It is followed only inside the base the
// step calls: the same origin, and the path the service lives under. A text that starts with "/"
// is read on that origin.
function followed(address, base) {
  if (typeof address !== 'string' || address.trim() === '') throw new ProcedureError('"pages.address" must give the address of the following page as text');
  let url;
  try {
    url = new URL(address.trim(), `${originOf(base)}/`);
  } catch {
    throw new ProcedureError('"pages.address" gave a text that is not an address');
  }
  const under = new URL(base).pathname.replace(/\/+$/, '');
  const inside = url.pathname === under || url.pathname.startsWith(`${under}/`);
  if (originOf(url) !== originOf(base) || url.username || url.password || !inside) {
    throw new ProcedureError(`the service sent the following page to an address outside ${base}: it is not followed`);
  }
  url.hash = '';
  return url;
}

async function runHttp(spec, context, runtime, follow) {
  // A following page at an address the service sent is read, whatever the first call was.
  const method = follow === undefined ? String(spec.method ?? 'GET').toUpperCase() : 'GET';
  if (!METHODS.has(method)) throw new ProcedureError(`unsupported method ${method}`);
  // A base is an entry of connection.origins: an origin, possibly followed by the path the service lives under.
  const base = spec.origin ? String(await render(spec.origin, context)).replace(/\/+$/, '') : runtime.bases[0];
  if (!runtime.bases.includes(base)) throw new ProcedureError(`origin ${base} is not one of connection.origins`);
  // A path is always a template: every value that enters it is percent encoded as one segment.
  if (isExpression(spec.path)) throw new ProcedureError('http.path must be a template, not an expression');
  let url;
  if (follow === undefined) {
    const path = await render(spec.path ?? '/', context, 'path');
    if (typeof path !== 'string' || !path.startsWith('/')) throw new ProcedureError('http.path must start with "/"');
    url = new URL(base + path);
    if (originOf(url) !== originOf(base)) throw new ProcedureError('http.path must stay on its origin');
    const query = spec.query ? await render(spec.query, context) : {};
    for (const [name, value] of Object.entries(query)) {
      for (const item of Array.isArray(value) ? value : [value]) url.searchParams.append(name, String(item));
    }
  } else {
    url = followed(follow, base);
  }
  const headers = new Headers();
  for (const [name, value] of Object.entries(spec.headers ? await render(spec.headers, context, 'header') : {})) headers.set(name, String(value));
  let body;
  if (follow !== undefined) {
    headers.delete('content-type');
    headers.delete('content-length');
  } else if (spec.json !== undefined) {
    body = JSON.stringify(await render(spec.json, context));
    if (!headers.has('content-type')) headers.set('content-type', 'application/json');
  } else if (spec.form !== undefined) {
    body = new URLSearchParams(Object.entries(await render(spec.form, context)).map(([k, v]) => [k, String(v)])).toString();
    if (!headers.has('content-type')) headers.set('content-type', 'application/x-www-form-urlencoded');
  } else if (spec.multipart !== undefined) {
    // Fields of text only, for the services that take a form in this shape and in no other.
    const boundary = `oasi-${crypto.randomUUID()}`;
    const fields = Object.entries(await render(spec.multipart, context));
    for (const [name, value] of fields) {
      if (/["\r\n]/.test(name)) throw new ProcedureError(`the multipart field name "${name.slice(0, 40)}" cannot be sent`);
      if (!['string', 'number', 'boolean'].includes(typeof value)) throw new ProcedureError(`the multipart field "${name}" must be text, a number or a boolean`);
    }
    body = `${fields.map(([name, value]) => `--${boundary}\r\ncontent-disposition: form-data; name="${name}"\r\n\r\n${String(value)}\r\n`).join('')}--${boundary}--\r\n`;
    headers.set('content-type', `multipart/form-data; boundary=${boundary}`);
  } else if (spec.body !== undefined) {
    body = String(await render(spec.body, context));
  }
  if (!headers.has('accept')) headers.set('accept', 'application/json');
  const request = { method, url, headers, body };
  await applyAuth(memberFor(await authFor(spec, context, runtime), 'http', url), request);

  let response;
  try {
    response = await runtime.fetch(request.url, {
      method,
      headers: request.headers,
      body: request.body,
      redirect: 'manual',
      signal: AbortSignal.timeout((spec.timeout ?? 30) * 1000),
    });
  } catch (error) {
    throw new ProcedureError(`${method} ${url.origin}${url.pathname} could not be sent: ${error.cause?.code ?? error.cause?.message ?? error.message}`);
  }
  const raw = await response.text();
  let parsed = null;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = raw;
      if (looksLikeXml(raw, response.headers.get('content-type') ?? '')) {
        try {
          parsed = parseXml(raw);
        } catch {
          parsed = raw;
        }
      }
    }
  }
  return { status: response.status, headers: Object.fromEntries(response.headers), body: parsed, text: raw, request: runtime.redact(`${method} ${url.pathname}${url.search}`) };
}

// One command, sent through the driver that the scheme of the URL names. What is sent is a JSON
// value: a list of words for a protocol of lines, a document for a protocol of documents. A value
// is one word or one member of it, and cannot become two.
async function runCommand(spec, context, runtime) {
  if (!runtime.command) throw new ProcedureError('this Authority has no driver for commands');
  const auth = memberFor(await authFor(spec, context, runtime), 'command');
  if (auth?.type !== 'url') throw new ProcedureError('a command step needs an authentication of type "url"');
  if (!runtime.origins.includes(originOf(auth.url))) throw new ProcedureError(`command at ${originOf(auth.url)} is not one of connection.origins`);
  const run = await render(spec.run, context);
  const target = spec.target === undefined ? undefined : String(await render(spec.target, context));
  const failed = (error, request) => ({ status: 'error', error: { code: error.code, number: error.number, message: runtime.redact(error.message) }, code: error.code, number: error.number, request });
  let session;
  try {
    session = await runtime.command(auth.url, { ca: auth.ca ?? runtime.ca });
  } catch (error) {
    return failed(error, 'command connect');
  }
  try {
    const result = await session.run(run, { target });
    return { status: 'ok', result: result === undefined ? null : result, request: 'command' };
  } catch (error) {
    return failed(error, 'command');
  } finally {
    await session.end().catch(() => {});
  }
}

// One session per step. Statements run in order, each on its own unless `transaction` is set;
// the first error ends the step. `undo` (probes) runs everything in a transaction that is rolled back.
async function runSql(spec, context, runtime, { undo = false } = {}) {
  if (!runtime.sql) throw new ProcedureError('this Authority has no SQL driver');
  const auth = memberFor(await authFor(spec, context, runtime), 'sql');
  if (auth?.type !== 'url') throw new ProcedureError('an SQL step needs an authentication of type "url"');
  if (!runtime.origins.includes(originOf(auth.url))) throw new ProcedureError(`SQL at ${originOf(auth.url)} is not one of connection.origins`);
  // A statement is always a template: every value that enters it is quoted by a filter.
  if ((spec.statements ?? []).some((statement) => typeof statement !== 'string' || isExpression(statement))) {
    throw new ProcedureError('sql.statements must be templates, not expressions');
  }
  const statements = await render(spec.statements ?? [], context, 'sql');
  let session;
  try {
    session = await runtime.sql(auth.url, { ca: auth.ca ?? runtime.ca });
  } catch (error) {
    return { status: 'error', error: { code: error.code, number: error.number, message: runtime.redact(error.message) }, code: error.code, number: error.number, rows: [], warnings: [], request: 'sql connect' };
  }
  const wrapped = undo || spec.transaction === true;
  let open = false;
  try {
    if (wrapped) {
      await session.query('BEGIN');
      open = true;
    }
    let rows = [];
    for (const statement of statements) rows = (await session.query(statement)).rows ?? [];
    if (wrapped) {
      open = false;
      await session.query(undo ? 'ROLLBACK' : 'COMMIT');
    }
    return { status: 'ok', rows, warnings: session.warnings?.() ?? [], request: 'sql' };
  } catch (error) {
    if (open) await session.query('ROLLBACK').catch(() => {});
    return { status: 'error', error: { code: error.code, number: error.number, message: runtime.redact(error.message) }, code: error.code, number: error.number, rows: [], warnings: session.warnings?.() ?? [], request: 'sql' };
  } finally {
    await session.end().catch(() => {});
  }
}

async function runGenerate(spec, context) {
  for (const [name, options] of Object.entries(spec)) {
    if (options?.keypair !== undefined) {
      // The private half is a secret, the public half is state: it may be shown and sent to the service.
      const pair = await generateKeyPair(await render(options.keypair, context));
      context.secret[name] = pair.secret;
      context.state[name] = pair.shown;
      continue;
    }
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(options?.bytes ?? 24));
    if (options?.format === 'hex') context.secret[name] = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
    else if (options?.format === 'base64') context.secret[name] = btoa(String.fromCharCode(...bytes));
    else context.secret[name] = b64u(bytes);
  }
  return { status: 'ok' };
}

async function runManual(spec, context, runtime) {
  if (!runtime.ask) throw new ProcedureError('this step needs the owner, and nobody can be asked here');
  const prompt = await render({ title: spec.title, url: spec.url, instructions: spec.instructions ?? [] }, context);
  const answers = await runtime.ask({ ...prompt, inputs: spec.inputs ?? {} });
  for (const [name, rule] of Object.entries(spec.inputs ?? {})) {
    const value = answers?.[name];
    if (typeof value !== 'string' || !value) throw new ProcedureError(`the owner gave no value for ${name}`);
    (rule.secret ? context.secret : context.state)[name] = value;
  }
  return { status: 'ok' };
}

// The owner's browser goes to the service, the service sends it back to the Authority with an answer.
async function runRedirect(spec, context, runtime) {
  if (!runtime.redirect) throw new ProcedureError('this step needs the owner in a browser, and nobody can be asked here');
  const callback = runtime.redirect.open();
  context.callback = { url: runtime.redirect.url, state: callback.state };
  try {
    const url = new URL(await render(spec.url, context));
    if (!runtime.origins.includes(url.origin)) throw new ProcedureError(`redirect.url goes to ${url.origin}, which is not one of connection.origins`);
    const title = await render(spec.title ?? 'Continue at the service', context);
    const query = await callback.wait({ title, url: url.toString(), instructions: await render(spec.instructions ?? [], context) });
    return { status: 'ok', query };
  } finally {
    delete context.callback;
  }
}

async function expected(step, action, response, context) {
  if (step.expect === undefined) {
    if (action === 'http') return response.status >= 200 && response.status < 300;
    return response.status === 'ok';
  }
  if (isExpression(step.expect)) return truthy(await evaluate(step.expect, context));
  if (Array.isArray(step.expect)) return statusIn(step.expect, response);
  throw new ProcedureError(`step ${step.id}: expect must be a list of statuses or an expression`);
}

async function runOnce(step, action, context, runtime, options) {
  if (action === 'http') return runHttp(step.http, context, runtime, step.pages?.address === undefined ? undefined : context.page?.next);
  if (action === 'sql') return runSql(step.sql, context, runtime, options);
  if (action === 'command') return runCommand(step.command, context, runtime);
  if (action === 'generate') return runGenerate(step.generate, context);
  if (action === 'manual') return runManual(step.manual, context, runtime);
  if (action === 'redirect') return runRedirect(step.redirect, context, runtime);
  if (action === 'compute') return { status: 'ok', request: 'compute' };
  await (runtime.sleep ?? sleep)(Math.min(Number(step.wait?.seconds ?? 1), 60) * 1000);
  return { status: 'ok' };
}

// Why a step failed, in words for the person or agent who has to act on it.
async function failure(step, action, response, context, runtime) {
  const said = step.message === undefined ? '' : String(await render(step.message, context).catch(() => step.message));
  if (action === 'compute') return said || 'its "expect" does not hold';
  let detail;
  if (action === 'http') detail = `${response.request} answered ${response.status}: ${snippet(response.body, runtime)}`;
  else if (response.status === 'error') detail = `${response.request ?? action} failed: ${[response.error?.code, response.error?.message ?? response.error].filter(Boolean).join(' ')}`;
  else detail = `${response.request ?? action} answered, but the step's "expect" does not hold`;
  // An expression that gives nothing is the usual reason why an answer that looks right is refused.
  if (isExpression(step.expect) && (await evaluate(step.expect, context).catch(() => null)) === undefined) {
    detail += '. The step\'s "expect" gave no value, which counts as false: a function of something that is not there gives nothing. Test for it with $exists';
  }
  return said ? `${said} (${detail})` : detail;
}

async function runStep(step, context, runtime) {
  const action = actionOf(step);
  if (!action) throw new ProcedureError(`step ${step.id} needs one of ${ACTIONS.join(', ')}, or no action and an "expect", "save", "secret" or "entitlements"`);
  // With "retry.from" the procedure goes back to an earlier step: that is done by whoever runs the list.
  const attempts = step.retry?.from !== undefined ? 1 : Math.max(1, Math.min(Number(step.retry?.attempts ?? 1), 20));
  let response;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    response = await runOnce(step, action, context, runtime);
    context.response = response;
    if (await expected(step, action, response, context)) break;
    // "Not signed in", to a call that was sent with the session of the connection: the service ended
    // the session. The call was not carried out, so it is sent once more after signing in again.
    if (action === 'http' && response.status === 401 && (step.http.auth ?? 'connection') === 'connection' && (await runtime.signInAgain?.())) {
      response = await runOnce(step, action, context, runtime);
      context.response = response;
      if (await expected(step, action, response, context)) break;
    }
    if (attempt === attempts) {
      runtime.log?.({ step: step.id, action, request: response.request, status: response.status, item: context.index, failed: true });
      const error = new ProcedureError(runtime.redact(`step ${step.id}: ${await failure(step, action, response, context, runtime)}`));
      // A following computation may check that a list the service returned contains the identity.
      error.answered = action === 'compute'
        ? Object.values(context.steps).flat().some((answer) => answer?.request && !unavailable(answer))
        : ['http', 'sql', 'command'].includes(action) && !unavailable(response);
      throw error;
    }
    await (runtime.sleep ?? sleep)(Math.min(Number(step.retry?.seconds ?? 1), 30) * 1000);
  }
  // A step that reports entitlements reads what the identity can do: whoever follows the run sees
  // the answer it read them from, with every secret taken out. That is how a reading that is
  // wrong is found, at a service that answers otherwise than its documentation says.
  const read = step.entitlements === undefined ? undefined : response.body ?? response.rows ?? response.result;
  const answer = read === undefined || !runtime.log ? undefined : snippet(read, runtime, 1500);
  runtime.log?.({ step: step.id, action, request: response.request, status: response.status, item: context.index ?? context.page?.index, ...(answer === undefined ? {} : { answer }) });
  // What is kept is plain JSON, whatever the expression engine handed back.
  const plain = (value) => JSON.parse(JSON.stringify(value));
  for (const [name, value] of Object.entries(step.save ?? {})) context.state[name] = plain(await render(value, context));
  for (const [name, value] of Object.entries(step.secret ?? {})) context.secret[name] = plain(await render(value, context));
  if (step.entitlements !== undefined) {
    // A list inside the list counts as its elements: nesting means nothing in a set of entitlements.
    for (const entitlement of (await renderList(step.entitlements, context)).flat(Infinity)) {
      if (typeof entitlement !== 'string') throw new ProcedureError(`step ${step.id}: entitlements must be text, got ${JSON.stringify(entitlement)}`);
      context.observed.push(entitlement);
    }
  }
  return response;
}

/**
 * Run a list of steps in order. The context is changed in place: `state`, `secret`, `steps` and
 * `observed` collect what the steps produce.
 */
export async function runSteps(steps, context, runtime) {
  const list = steps ?? [];
  const rounds = new Map();
  for (let at = 0; at < list.length; at++) {
    const step = list[at];
    try {
      if (step.if !== undefined && !truthy(await evaluate(step.if, context))) {
        runtime.log?.({ step: step.id, skipped: true });
        continue;
      }
      if (step.each !== undefined) {
        const results = [];
        const items = await renderList(step.each, context);
        for (const [index, item] of items.entries()) {
          context.item = item;
          context.index = index;
          results.push(await runStep(step, context, runtime));
        }
        delete context.item;
        delete context.index;
        context.steps[step.id] = results;
      } else if (step.pages !== undefined) {
        // One call for each page of a result. What "next" gives after a page is "page.next" in the following call.
        const results = [];
        const most = Math.max(1, Math.min(Number(step.pages.max ?? 10), 100));
        context.page = { index: 0 };
        for (;;) {
          results.push(await runStep(step, context, runtime));
          const next = await evaluate(step.pages.address ?? step.pages.next, context);
          if (!truthy(next)) break;
          if (results.length >= most) {
            throw new ProcedureError(`step ${step.id}: the service has more pages than "pages.max" allows (${most}). Nothing is read from a result that is cut short`);
          }
          context.page = { index: results.length, next: JSON.parse(JSON.stringify(next)) };
        }
        delete context.page;
        context.steps[step.id] = results;
      } else {
        context.steps[step.id] = await runStep(step, context, runtime);
      }
    } catch (error) {
      // A step that names an earlier one in "retry.from" sends the procedure back there. It is for a
      // change that is read, altered and written back, and that lost the race against another writer.
      const back = step.retry?.from === undefined ? -1 : list.findIndex((candidate) => candidate.id === step.retry.from);
      const round = rounds.get(step.id) ?? 1;
      if (error instanceof ProcedureError && back >= 0 && back <= at && round < Math.max(1, Math.min(Number(step.retry.attempts ?? 1), 20))) {
        rounds.set(step.id, round + 1);
        runtime.log?.({ note: `step ${step.id} did not go through: again from ${step.retry.from}` });
        await (runtime.sleep ?? sleep)(Math.min(Number(step.retry.seconds ?? 1), 30) * 1000);
        at = back - 1;
        continue;
      }
      if (error instanceof ProcedureError) throw error;
      if (error instanceof TemplateError) throw new ProcedureError(runtime.redact(`step ${step.id}: ${error.message}`));
      throw error;
    } finally {
      delete context.response;
      delete context.item;
      delete context.index;
      delete context.page;
    }
  }
  return context;
}

/** One call outside a procedure, used for probes. Returns the response without judging it. */
export async function runProbe(probe, context, runtime) {
  const action = ['http', 'sql', 'command'].find((name) => probe[name] !== undefined);
  if (!action) throw new ProcedureError('a probe needs "http", "sql" or "command"');
  try {
    return await runOnce({ [action]: { ...probe[action], auth: 'credential' } }, action, context, runtime, { undo: true });
  } catch (error) {
    if (error instanceof TemplateError) throw new ProcedureError(runtime.redact(error.message));
    throw error;
  }
}

/**
 * Does a probe's answer mean "allowed" (or "refused")? The description says so with a list of statuses,
 * or with an expression over `response` for services that tell the cases apart in the body.
 */
export async function probeSays(probe, which, response, context) {
  const sqlProbe = probe.http === undefined;
  const rule = probe[which] ?? (which === 'allowed' ? (sqlProbe ? ['ok'] : [200]) : sqlProbe ? ['error'] : [401, 403, 404]);
  if (isExpression(rule)) return truthy(await evaluate(rule, { ...context, response }));
  if (Array.isArray(rule)) return statusIn(rule, response);
  throw new ProcedureError(`probe.${which} must be a list of statuses or an expression`);
}
