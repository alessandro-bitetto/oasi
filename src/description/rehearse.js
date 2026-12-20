// A rehearsal runs a description against the answers a document gives for its service: no account,
// no network. It shows that the description is coherent with those answers, from the first call to
// the removal: the procedures run, the credential is built, what is read back is what was asked.
// Whether the service really answers so is what the acceptance test shows, at a real account.

import { checkAgainstDescription, isObject, VERSION } from '../messages.js';
import { checkCredential, withCredential } from '../client.js';
import { checkDescription } from './check.js';
import { describedService, GrantMismatch } from './service.js';
import { evaluate, isExpression } from './template.js';

const PHASES = ['granted', 'removing', 'removed'];
const MEMBERS = {
  rehearsal: ['oasi', 'type', 'service', 'connection', 'baseline', 'always', 'scenarios', 'note'],
  scenario: ['name', 'request', 'owner', 'callback', ...PHASES, 'note'],
  request: ['permissions', 'ttl'],
  exchange: ['when', 'answer', 'optional', 'note'],
  when: ['method', 'path', 'origin', 'query', 'headers', 'json', 'form', 'body', 'sql', 'command', 'target', 'user'],
  answer: ['status', 'headers', 'body', 'rows', 'result', 'error'],
};

const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** "*" stands for any text. In a path it stops at "/", and "**" does not. */
function wild(text, { path = false } = {}) {
  const any = path ? '[^/]*' : '[\\s\\S]*';
  const source = String(text).split('**').map((part) => part.split('*').map(escape).join(any)).join('[\\s\\S]*');
  return new RegExp(`^${source}$`);
}
const squeeze = (text) => String(text).replace(/\s+/g, ' ').trim();

/** Does what was sent hold everything the pattern names? Lists are compared whole, objects by the members named. */
function fits(expected, actual) {
  if (typeof expected === 'string') return ['string', 'number', 'boolean'].includes(typeof actual) && wild(expected).test(String(actual));
  if (Array.isArray(expected)) return Array.isArray(actual) && expected.length === actual.length && expected.every((item, index) => fits(item, actual[index]));
  if (isObject(expected)) return isObject(actual) && Object.entries(expected).every(([name, value]) => fits(value, actual[name]));
  return expected === actual;
}

function matches(when, call) {
  if (when.command !== undefined) {
    if (call.command === undefined) return false;
    if (when.user !== undefined && !wild(when.user).test(call.user ?? '')) return false;
    if (when.target !== undefined && !wild(when.target).test(call.target ?? '')) return false;
    return fits(when.command, call.command);
  }
  if (call.command !== undefined) return false;
  if (when.sql !== undefined) {
    if (call.sql === undefined) return false;
    if (when.user !== undefined && !wild(when.user).test(call.user ?? '')) return false;
    return wild(squeeze(when.sql)).test(squeeze(call.sql));
  }
  if (call.sql !== undefined) return false;
  if (String(when.method ?? 'GET').toUpperCase() !== call.method) return false;
  if (when.origin !== undefined && String(when.origin).replace(/\/+$/, '') !== call.origin) return false;
  if (when.path !== undefined) {
    const expected = wild(when.path, { path: true });
    let plain = call.path;
    try {
      plain = decodeURIComponent(call.path);
    } catch {
      // kept as sent
    }
    if (!expected.test(call.path) && !expected.test(plain)) return false;
  }
  if (when.query !== undefined && !fits(when.query, call.query)) return false;
  if (when.headers !== undefined && !fits(Object.fromEntries(Object.entries(when.headers).map(([name, value]) => [name.toLowerCase(), value])), call.headers)) return false;
  if (when.json !== undefined && !fits(when.json, call.json)) return false;
  if (when.form !== undefined && !fits(when.form, call.form)) return false;
  if (when.body !== undefined && !wild(when.body).test(call.text ?? '')) return false;
  return true;
}

const shownValue = (value) => (value === undefined ? 'nothing' : JSON.stringify(value).slice(0, 80));
/** Where what was sent first departs from a pattern, in words, or undefined when it fits. */
function differs(expected, actual, where) {
  if (typeof expected === 'string') return ['string', 'number', 'boolean'].includes(typeof actual) && wild(expected).test(String(actual)) ? undefined : `${where}: it has ${JSON.stringify(expected)}, the call has ${shownValue(actual)}`;
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual)) return `${where}: it has a list, the call has ${shownValue(actual)}`;
    if (expected.length !== actual.length) return `${where}: it has a list of ${expected.length}, the call has one of ${actual.length}`;
    for (const [index, item] of expected.entries()) {
      const at = differs(item, actual[index], `${where}[${index}]`);
      if (at) return at;
    }
    return undefined;
  }
  if (isObject(expected)) {
    if (!isObject(actual)) return `${where}: it has an object, the call has ${shownValue(actual)}`;
    for (const [name, value] of Object.entries(expected)) {
      const at = differs(value, actual[name], `${where}.${name}`);
      if (at) return at;
    }
    return undefined;
  }
  return expected === actual ? undefined : `${where}: it has ${JSON.stringify(expected)}, the call has ${shownValue(actual)}`;
}

/** For a call nobody answers: the exchanges that came closest, and the first thing in which each differs. */
function nearest(read, unread, call) {
  const reasons = [];
  for (const entry of unread) if (matches(entry.exchange.when, call)) reasons.push(`${entry.where} answers this call, but that list is not read at this moment`);
  if (call.command !== undefined) {
    for (const entry of read) {
      const when = entry.exchange.when;
      if (when.command === undefined) continue;
      const at = differs(when.command, call.command, 'command');
      if (!at) reasons.push(`${entry.where} has this command for the user "${when.user ?? ''}"${when.target === undefined ? '' : ` in "${when.target}"`}, and it was sent as "${call.user ?? ''}"${call.target === undefined ? '' : ` in "${call.target}"`}`);
      else if (Array.isArray(when.command) && Array.isArray(call.command) && when.command[0] === call.command[0]) reasons.push(`${entry.where} differs in ${at}`);
    }
    return reasons;
  }
  if (call.sql !== undefined) {
    const said = squeeze(call.sql);
    let best;
    for (const entry of read) {
      const when = entry.exchange.when;
      if (when.sql === undefined) continue;
      const expected = squeeze(when.sql);
      if (wild(expected).test(said)) {
        reasons.push(`${entry.where} has this statement for the user "${when.user}", and it was sent as "${call.user ?? ''}"`);
        continue;
      }
      const plain = expected.split('*')[0];
      let same = 0;
      while (same < plain.length && same < said.length && plain[same] === said[same]) same += 1;
      if (!best || same > best.same) best = { same, entry, expected };
    }
    if (best && best.same >= 6) reasons.push(`the closest is ${best.entry.where}: from character ${best.same + 1} it has "${best.expected.slice(best.same, best.same + 70)}" and the statement has "${said.slice(best.same, best.same + 70)}"`);
    return reasons;
  }
  for (const entry of read) {
    const when = entry.exchange.when;
    if (when.sql !== undefined) continue;
    let plain = call.path;
    try {
      plain = decodeURIComponent(call.path);
    } catch {
      // kept as sent
    }
    const expected = wild(when.path ?? '/**', { path: true });
    if (!expected.test(call.path) && !expected.test(plain)) continue;
    const method = String(when.method ?? 'GET').toUpperCase();
    if (method !== call.method) {
      reasons.push(`${entry.where} answers ${method} on this path, not ${call.method}`);
      continue;
    }
    if (when.origin !== undefined && String(when.origin).replace(/\/+$/, '') !== call.origin) {
      reasons.push(`${entry.where} is for ${when.origin}, and this call went to ${call.origin}. A call goes to the first origin of the connection unless its "http" names another with "origin"`);
      continue;
    }
    const parts = [['query', when.query, call.query], ['headers', when.headers && Object.fromEntries(Object.entries(when.headers).map(([name, value]) => [name.toLowerCase(), value])), call.headers], ['json', when.json, call.json], ['form', when.form, call.form]];
    let at;
    for (const [name, pattern, sent] of parts) if (!at && pattern !== undefined) at = differs(pattern, sent, name);
    if (!at && when.body !== undefined && !wild(when.body).test(call.text ?? '')) at = 'the body';
    if (at) reasons.push(`${entry.where} differs in ${at}`);
  }
  return reasons;
}

const shownCall = (call) => (call.command !== undefined ? `command ${JSON.stringify(call.command).slice(0, 120)}` : call.sql !== undefined ? `SQL ${squeeze(call.sql).slice(0, 120)}` : `${call.method} ${call.path}${call.search ?? ''}`);
const shownWhen = (when) => (when.command !== undefined ? `command ${JSON.stringify(when.command).slice(0, 80)}` : when.sql !== undefined ? `SQL ${squeeze(when.sql).slice(0, 80)}` : `${String(when.method ?? 'GET').toUpperCase()} ${when.path ?? '(any path)'}`);

/** An answer may compute its members from the call it answers and from the calls before it. */
async function settleAnswer(value, context) {
  if (isExpression(value)) return evaluate(value, context);
  if (Array.isArray(value)) return (await Promise.all(value.map((item) => settleAnswer(item, context)))).map((item) => (item === undefined ? null : item));
  if (isObject(value)) {
    const out = {};
    for (const [name, member] of Object.entries(value)) {
      const settled = await settleAnswer(member, context);
      if (settled !== undefined) out[name] = settled;
    }
    return out;
  }
  return value;
}

/** What the document is checked for before anything runs. */
export function checkRehearsal(rehearsal, description) {
  const errors = [];
  const closed = (value, kind, where) => {
    if (!isObject(value)) return errors.push(`${where} must be an object`) && false;
    for (const name of Object.keys(value)) if (!MEMBERS[kind].includes(name)) errors.push(`${where}.${name} is not a member of ${kind === 'rehearsal' ? 'a rehearsal' : `"${kind}"`}: it has ${MEMBERS[kind].join(', ')}`);
    return true;
  };
  if (!closed(rehearsal, 'rehearsal', 'the rehearsal')) return errors;
  if (rehearsal.oasi !== VERSION) errors.push(`"oasi" must be "${VERSION}"`);
  if (rehearsal.type !== 'rehearsal') errors.push('"type" must be "rehearsal"');
  if (rehearsal.connection !== undefined && (!isObject(rehearsal.connection) || Object.values(rehearsal.connection).some((value) => typeof value !== 'string'))) {
    errors.push('"connection" gives one text value for each input of the description\'s connection');
  }
  if (rehearsal.baseline !== undefined && (!Array.isArray(rehearsal.baseline) || rehearsal.baseline.some((entry) => typeof entry !== 'string'))) errors.push('"baseline" is a list of entitlements');
  const exchanges = (list, where) => {
    if (list === undefined) return;
    if (!Array.isArray(list)) return void errors.push(`${where} must be a list of exchanges`);
    list.forEach((exchange, index) => {
      const at = `${where}[${index}]`;
      if (!closed(exchange, 'exchange', at)) return;
      if (!closed(exchange.when, 'when', `${at}.when`)) return;
      if (exchange.when.command !== undefined) {
        for (const name of ['method', 'path', 'origin', 'query', 'headers', 'json', 'form', 'body', 'sql']) if (exchange.when[name] !== undefined) errors.push(`${at}.when: "${name}" does not belong to a command`);
      } else if (exchange.when.sql !== undefined) {
        if (typeof exchange.when.sql !== 'string') errors.push(`${at}.when.sql is the statement, as text. "*" stands for any text`);
        for (const name of ['method', 'path', 'origin', 'query', 'headers', 'json', 'form', 'body', 'target']) if (exchange.when[name] !== undefined) errors.push(`${at}.when: "${name}" belongs to another kind of call, and this one is SQL`);
      } else {
        if (typeof exchange.when.path !== 'string' || !exchange.when.path.startsWith('/')) errors.push(`${at}.when.path is the path of the call, starting with "/". "*" stands for one segment`);
        if (exchange.when.user !== undefined) errors.push(`${at}.when.user belongs to an SQL call or to a command`);
        if (exchange.when.target !== undefined) errors.push(`${at}.when.target belongs to a command`);
      }
      const answer = exchange.answer ?? {};
      if (!closed(answer, 'answer', `${at}.answer`)) return;
      if (exchange.when.command !== undefined) {
        for (const name of ['status', 'headers', 'body', 'rows']) if (answer[name] !== undefined) errors.push(`${at}.answer: a command is answered with "result" or with "error"`);
        if (answer.error !== undefined && !isObject(answer.error)) errors.push(`${at}.answer.error is an object with "code" and "message"`);
      } else if (exchange.when.sql !== undefined) {
        for (const name of ['status', 'headers', 'body', 'result']) if (answer[name] !== undefined) errors.push(`${at}.answer: an SQL call is answered with "rows" or with "error"`);
        if (answer.rows !== undefined && !Array.isArray(answer.rows) && !isExpression(answer.rows)) errors.push(`${at}.answer.rows is a list of rows`);
        if (answer.error !== undefined && !isObject(answer.error)) errors.push(`${at}.answer.error is an object with "code" and "message"`);
      } else {
        for (const name of ['rows', 'result', 'error']) if (answer[name] !== undefined) errors.push(`${at}.answer: an HTTP call is answered with "status", "headers" and "body"`);
        if (answer.status !== undefined && !isExpression(answer.status) && !(Number.isInteger(answer.status) && answer.status >= 200 && answer.status <= 599)) errors.push(`${at}.answer.status is an HTTP status, a whole number from 200 to 599, or an expression that gives one`);
      }
    });
    return undefined;
  };
  exchanges(rehearsal.always, 'always');
  if (!Array.isArray(rehearsal.scenarios) || rehearsal.scenarios.length === 0) {
    errors.push('"scenarios" must hold at least one scenario');
    return errors;
  }
  const known = new Map((Array.isArray(description?.permissions) ? description.permissions : []).map((permission) => [permission?.id, permission]));
  const names = new Set();
  rehearsal.scenarios.forEach((scenario, index) => {
    const at = `scenarios[${index}]`;
    if (!closed(scenario, 'scenario', at)) return;
    if (typeof scenario.name !== 'string' || !scenario.name.trim()) errors.push(`${at}.name says in a few words what is asked`);
    else if (names.has(scenario.name)) errors.push(`${at}.name "${scenario.name}" is used twice`);
    else names.add(scenario.name);
    if (!closed(scenario.request, 'request', `${at}.request`)) return;
    const asked = scenario.request.permissions;
    if (!Array.isArray(asked) || asked.length === 0) errors.push(`${at}.request.permissions must name at least one permission`);
    else {
      for (const permission of asked) {
        if (!isObject(permission) || typeof permission.id !== 'string') errors.push(`${at}.request.permissions: each entry is { "id": ..., "parameters": { ... } }`);
        else if (!known.has(permission.id)) errors.push(`${at}.request asks for "${permission.id}", which the description does not have`);
      }
    }
    if (scenario.request.ttl !== undefined && !(Number.isInteger(scenario.request.ttl) && scenario.request.ttl > 0)) errors.push(`${at}.request.ttl is a number of seconds`);
    for (const [name, values] of [['owner', scenario.owner], ['callback', scenario.callback]]) {
      if (values !== undefined && (!isObject(values) || Object.values(values).some((value) => typeof value !== 'string'))) errors.push(`${at}.${name} is an object of text values`);
    }
    for (const phase of PHASES) exchanges(scenario[phase], `${at}.${phase}`);
  });
  return errors;
}

/** The stand-in for the service: it answers each call with what the scenario says, and remembers what it was asked. */
class Player {
  constructor({ scenario, always, log }) {
    this.scenario = scenario;
    this.lists = Object.fromEntries(PHASES.map((phase) => [phase, (scenario[phase] ?? []).map((exchange, index) => ({ exchange, used: 0, where: `${phase}[${index}]` }))]));
    // Every scenario starts from the first shared answer. Track coverage separately so an
    // exchange used in just one scenario still counts towards the rehearsal as a whole.
    this.always = always.map((entry) => ({ ...entry, used: 0, shared: entry }));
    this.phase = 'granted';
    this.calls = [];
    this.unanswered = [];
    this.log = log;
  }

  // While the access is removed for the first time, the calls of the removal are answered first, and
  // everything else as if it were gone already.
  order() {
    if (this.phase === 'granted') return [this.lists.granted, this.always];
    if (this.phase === 'removing') return [this.lists.removing, this.lists.removed, this.always];
    return [this.lists.removed, this.always];
  }

  pick(call) {
    for (const list of this.order()) {
      const fitting = list.filter((entry) => matches(entry.exchange.when, call));
      // Several answers to the same call are given in their order, and the last one from then on.
      if (fitting.length) return fitting.find((entry) => entry.used === 0) ?? fitting.at(-1);
    }
    return undefined;
  }

  async answer(call) {
    const entry = this.pick(call);
    if (!entry) {
      const read = this.order().flat();
      const unread = [...PHASES.flatMap((phase) => this.lists[phase]), ...this.always].filter((entry) => !read.includes(entry));
      const near = nearest(read, unread, call).slice(0, 3);
      const problem = `the rehearsal has no answer for ${shownCall(call)}${call.sql === undefined && call.command === undefined ? ` at ${call.origin}` : ''} while the access is ${this.phase === 'granted' ? 'given and in force ("granted")' : this.phase === 'removing' ? 'being removed ("removing", then "removed")' : 'gone ("removed")'}${near.length ? `. ${near.join('; ')}` : ''}`;
      this.unanswered.push(problem);
      throw new Error(problem);
    }
    entry.used += 1;
    if (entry.shared) entry.shared.used += 1;
    let answer;
    try {
      answer = await settleAnswer(entry.exchange.answer ?? {}, { call, calls: this.calls });
      // Validate what expressions produced here. A procedure may tolerate an error from
      // the service, but a broken answer is a failure of the rehearsal itself.
      if (answer.status !== undefined && !(Number.isInteger(answer.status) && answer.status >= 200 && answer.status <= 599)) {
        throw new Error(`the rehearsal answers ${shownCall(call)} with the status ${JSON.stringify(answer.status)}: an HTTP status is a whole number from 200 to 599`);
      }
      if (answer.headers !== undefined) new Headers(answer.headers);
      if (answer.rows !== undefined && !Array.isArray(answer.rows)) throw new Error('an SQL answer needs a list of rows');
      if (answer.error !== undefined && !isObject(answer.error)) throw new Error('an error must be an object');
    } catch (error) {
      const problem = `${entry.where} could not answer ${shownCall(call)}: ${error.message}`;
      this.unanswered.push(problem);
      throw new Error(problem);
    }
    // Opening a session is the call a wide "user" pattern answers by mistake: say which answer it was.
    if (answer.error && (call.sql === 'connect' || call.command === 'connect')) {
      answer.error = { ...answer.error, message: `${answer.error.message ?? 'the session was refused'} (in the rehearsal, ${entry.where} answers the sign-in of ${JSON.stringify(call.user)} with this error)` };
    }
    this.calls.push({ ...call, answer });
    this.log?.({ answered: shownCall(call), from: entry.where, status: call.sql !== undefined || call.command !== undefined ? (answer.error ? `error ${answer.error.code ?? ''}`.trim() : 'ok') : (answer.status ?? 200) });
    return answer;
  }

  fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    const headers = Object.fromEntries(new Headers(init.headers ?? {}));
    const text = init.body === undefined || init.body === null ? '' : String(init.body);
    const call = {
      method: String(init.method ?? 'GET').toUpperCase(),
      origin: `${url.protocol}//${url.host}`,
      path: url.pathname,
      search: url.search,
      query: Object.fromEntries(url.searchParams),
      headers,
      text,
    };
    const type = headers['content-type'] ?? '';
    if (text && type.includes('json')) {
      try {
        call.json = JSON.parse(text);
      } catch {
        // left as text
      }
    } else if (text && type.includes('x-www-form-urlencoded')) call.form = Object.fromEntries(new URLSearchParams(text));
    else if (text && type.includes('multipart/form-data')) {
      const boundary = /boundary=([^;]+)/.exec(type)?.[1];
      call.form = {};
      for (const part of boundary ? text.split(`--${boundary}`) : []) {
        const field = /name="([^"]*)"\r\n\r\n([\s\S]*)\r\n$/.exec(part);
        if (field) call.form[field[1]] = field[2];
      }
    }
    const answer = await this.answer(call);
    const status = answer.status ?? 200;
    const empty = answer.body === undefined || answer.body === null || [204, 205, 304].includes(status);
    const answered = new Headers(answer.headers ?? {});
    if (!empty && !answered.has('content-type')) answered.set('content-type', typeof answer.body === 'string' ? 'text/plain; charset=utf-8' : 'application/json');
    return new Response(empty ? null : typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body), { status, headers: answered });
  };

  // An SQL session. Opening it is a call of its own, "connect", so that a rehearsal can refuse a
  // credential that is gone. What no exchange answers succeeds: opening, and the transaction words.
  sql = async (address) => {
    const url = new URL(address);
    const user = decodeURIComponent(url.username);
    const ask = async (text, quiet) => {
      const call = { sql: text, user };
      if (quiet && !this.pick(call)) return { rows: [] };
      const answer = await this.answer(call);
      if (answer.error) throw Object.assign(new Error(String(answer.error.message ?? 'the statement failed')), { code: answer.error.code, number: answer.error.number });
      return { rows: Array.isArray(answer.rows) ? answer.rows : [] };
    };
    await ask('connect', true);
    return {
      query: (text) => ask(text, ['BEGIN', 'COMMIT', 'ROLLBACK'].includes(String(text).trim().toUpperCase())),
      warnings: () => [],
      end: async () => {},
    };
  };

  // A session for commands. Opening it is a call of its own, "connect", as for SQL.
  command = async (address) => {
    const url = new URL(address);
    const user = decodeURIComponent(url.username);
    const ask = async (value, target, quiet) => {
      const call = { command: value, user, ...(target === undefined ? {} : { target }) };
      if (quiet && !this.pick(call)) return null;
      const answer = await this.answer(call);
      if (answer.error) throw Object.assign(new Error(String(answer.error.message ?? 'the command failed')), { code: answer.error.code, number: answer.error.number });
      return answer.result === undefined ? null : answer.result;
    };
    await ask('connect', undefined, true);
    return { run: (value, { target } = {}) => ask(value, target, false), end: async () => {} };
  };

  ask = async () => ({ ...(this.scenario.owner ?? {}) });

  redirect = {
    url: 'https://authority.example/callback',
    open: () => ({ state: 'rehearsal-state', wait: async () => ({ state: 'rehearsal-state', ...(this.scenario.callback ?? {}) }) }),
  };

  unused() {
    return PHASES.flatMap((phase) => this.lists[phase]).filter((entry) => entry.used === 0 && entry.exchange.optional !== true);
  }
}

const TEXT_LEFT = /undefined|\[object Object\]|\bNaN\b/;

// A grant that fails removes what it had created. When that removal fails too, both are reported:
// the first is the one to repair, and in a rehearsal the second is nearly always its consequence.
function causeFirst(message) {
  const [cause, ...cleanup] = String(message).split(' Cleanup also failed: ');
  if (!cleanup.length) return message;
  return `${cause}\n      Repair that first. The removal of what the grant had created failed after it, which here is usually a consequence and not a cause: ${cleanup.join(' Cleanup also failed: ')}`;
}

/** Can a holder use this credential as it stands? Returns the problems found. */
async function credentialProblems(credential) {
  const problems = [];
  let members;
  try {
    members = credential?.type === 'set' ? checkCredential(credential).credentials : [checkCredential(credential)];
  } catch (error) {
    return [error.message];
  }
  const text = (value) => typeof value === 'string' && value.length > 0;
  for (const [index, member] of members.entries()) {
    const at = members.length > 1 ? `member ${index + 1} (${member.type})` : `the ${member.type} credential`;
    const strings = [];
    const collect = (value) => {
      if (typeof value === 'string') strings.push(value);
      else if (value && typeof value === 'object') Object.values(value).forEach(collect);
    };
    collect(member);
    if (strings.some((value) => TEXT_LEFT.test(value))) problems.push(`${at} holds a value that was never filled in ("undefined", "NaN" or "[object Object]")`);
    if (strings.some((value) => value === '')) problems.push(`${at} holds an empty value`);
    if (member.type === 'http') {
      const parts = { ...(member.headers ?? {}), ...(member.query ?? {}) };
      if (Object.keys(parts).length === 0) problems.push(`${at} adds no header and no query parameter: a call would carry nothing`);
      if (!Array.isArray(member.origins) || member.origins.length === 0) problems.push(`${at} names no origin`);
      else {
        // The holder's own function attaches it: what arrives must be what the credential says.
        let seen;
        try {
          await withCredential(member, async (url, init) => {
            seen = { url: new URL(url), headers: new Headers(init.headers) };
            return new Response(null, { status: 204 });
          })(`${member.origins[0]}/`);
          for (const [name, value] of Object.entries(member.headers ?? {})) if (seen.headers.get(name) !== value) problems.push(`${at}: the header ${name} does not arrive as given`);
          for (const [name, value] of Object.entries(member.query ?? {})) if (seen.url.searchParams.get(name) !== value) problems.push(`${at}: the query parameter ${name} does not arrive as given`);
        } catch (error) {
          problems.push(`${at} cannot be attached to a call: ${error.message}`);
        }
      }
    } else if (member.type === 'sigv4') {
      for (const name of ['access_key_id', 'secret_access_key', 'region', 'service']) if (!text(member[name])) problems.push(`${at} has no ${name}`);
      if (!Array.isArray(member.origins) || member.origins.length === 0) problems.push(`${at} names no origin`);
    } else if (member.type === 'url') {
      try {
        if (!new URL(member.url).host) problems.push(`${at}: its URL names no host`);
      } catch {
        problems.push(`${at}: its "url" is not a URL`);
      }
    } else if (member.type === 'values') {
      if (!isObject(member.values) || Object.keys(member.values).length === 0) problems.push(`${at} holds no value`);
    } else problems.push(`${at} is of a type a holder does not know`);
  }
  return problems;
}

/**
 * Run a description against a rehearsal document.
 * @param {object} options
 * @param {object} options.description
 * @param {object} options.rehearsal
 * @param {(event: object) => void} [options.log]
 * @returns {Promise<{ok: boolean, level: string, scenarios: number, calls: number, asked: string[], checks: {name: string, ok: boolean, detail?: string, skipped?: boolean}[]}>}
 */
export async function rehearseDescription({ description, rehearsal, log }) {
  const checks = [];
  const record = (name, ok, detail) => {
    checks.push(detail ? { name, ok, detail } : { name, ok });
    return ok;
  };
  const skip = (name, detail) => checks.push({ name, ok: true, skipped: true, detail });
  let level = 'service';
  let calls = 0;
  const asked = new Set();
  const finish = () => ({ ok: checks.every((check) => check.ok), level: checks.some((check) => check.name.endsWith(': grant') && check.ok) ? level : 'none', scenarios: rehearsal?.scenarios?.length ?? 0, calls, asked: [...asked].sort(), checks });
  const weaker = (observation) => {
    const order = ['none', 'probes', 'service'];
    if (order.indexOf(observation) < order.indexOf(level)) level = observation;
  };
  const evidenceText = (evidence) => {
    const parts = [`observed by ${evidence.observation}`];
    if (evidence.entitlements) parts.push(`${evidence.entitlements.length} entitlement${evidence.entitlements.length === 1 ? '' : 's'} read back`);
    if (evidence.probes) parts.push(`${evidence.probes} probe${evidence.probes === 1 ? '' : 's'} answered as expected`);
    return parts.join(', ');
  };

  const { errors, warnings } = checkDescription(description);
  record('static checks', errors.length === 0, errors.join('; ') || undefined);
  for (const warning of warnings) checks.push({ name: 'warning', ok: true, detail: warning });
  if (errors.length) return finish();
  if (!description.procedures) {
    record('procedures', false, 'this description has no procedures: there is nothing to rehearse');
    return finish();
  }
  const problems = checkRehearsal(rehearsal, description);
  record('the rehearsal document', problems.length === 0, problems.join('; ') || undefined);
  if (problems.length) return finish();

  const always = (rehearsal.always ?? []).map((exchange, index) => ({ exchange, used: 0, where: `always[${index}]` }));
  // The time stands still at a whole second: what a description works out from the time left is the same at every run.
  const at = Math.floor(Date.now() / 1000) * 1000;
  // After the removal, a step that fails and a probe that is refused are what is looked for: the trace says so.
  let meant;
  const tell = log && ((event) => log(meant && (event.probe || event.step) ? { ...event, meant } : event));
  const byHand = (description.procedures.revoke ?? []).some((step) => step.manual !== undefined || step.redirect !== undefined);
  const { min_ttl: least = 1, max_ttl: most = Infinity } = description.limits ?? {};
  let pairTried = false;

  for (const [index, scenario] of rehearsal.scenarios.entries()) {
    const label = (name) => `${scenario.name}: ${name}`;
    const ttl = scenario.request.ttl ?? Math.min(Math.max(900, least), most);
    const request = { purpose: 'OASI rehearsal', subject: { name: 'oasi-rehearsal' }, ttl, permissions: scenario.request.permissions.map((permission) => ({ id: permission.id, parameters: permission.parameters ?? {} })) };
    const expires = at / 1000 + ttl;
    const id = `rehearsal-${index + 1}`;
    const make = async (player, quiet) => describedService({
      description,
      connection: rehearsal.connection ?? {},
      baseline: rehearsal.baseline,
      fetch: player.fetch,
      sql: player.sql,
      command: player.command,
      ask: player.ask,
      redirect: player.redirect,
      trusting: () => player.fetch,
      sleep: async () => {},
      settle: 0,
      now: () => at,
      // A grant that fails removes what it had created: from there on the stand-in answers as during a removal.
      log: (event) => {
        if (event.undoing) player.phase = 'removing';
        if (!quiet) tell?.(event);
      },
    });
    log?.({ note: `scenario "${scenario.name}"` });

    const player = new Player({ scenario, always, log });
    let service;
    try {
      service = await make(player);
      if (ttl < least || ttl > most) throw new Error(`a grant of ${ttl} seconds is outside the limits of the description (${least} to ${most === Infinity ? 'any' : most} seconds)`);
      checkAgainstDescription({ permissions: request.permissions }, service.description);
      await service.admit(request);
      record(label('the request fits the description'), true);
    } catch (error) {
      record(label('the request fits the description'), false, error.message);
      continue;
    }
    for (const permission of request.permissions) asked.add(permission.id);

    try {
      await service.check();
      record(label('connection'), true);
    } catch (error) {
      record(label('connection'), false, error.message);
      calls += player.calls.length;
      continue;
    }

    let granted;
    try {
      granted = await service.grant({ id, request, expires });
      weaker(granted.evidence.observation);
      record(label('grant'), true, evidenceText(granted.evidence));
    } catch (error) {
      record(label('grant'), false, causeFirst(error.message));
      calls += player.calls.length;
      continue;
    }

    const unusable = await credentialProblems(granted.credential);
    record(label('the credential can be used'), unusable.length === 0, unusable.join('; ') || `a credential of type ${granted.credential.type}${granted.credential.type === 'set' ? ` (${granted.credential.credentials.map((member) => member.type).join(', ')})` : ''}`);

    // With more than one permission asked: had one of them not been approved, would the check notice?
    if (request.permissions.length > 1 && granted.evidence.observation !== 'none') {
      for (const extra of request.permissions.slice(0, 4)) {
        const approved = request.permissions.filter((permission) => permission !== extra);
        const name = label(`notices ${extra.id} when it was not approved`);
        let included = false;
        for (const other of approved) included ||= await service.includes(other, extra);
        if (included) {
          skip(name, `another permission of the request includes ${extra.id}: there is nothing more to notice`);
          continue;
        }
        pairTried = true;
        // A second stand-in, so that this look does not use up the answers of the scenario.
        const second = new Player({ scenario, always: always.map((entry) => ({ ...entry })), log: undefined });
        try {
          const repeated = await make(second, true);
          await repeated.check();
          await repeated.grant({ id, request, expires, verifyAs: approved });
          record(name, false, 'the extra permission went unnoticed: neither what the description reads back nor a probe covers it. An observation must report what the service answers, not what was asked');
        } catch (error) {
          if (error instanceof GrantMismatch && error.onlyExcess && granted.evidence.observation === 'service' && !error.detail.excess.length) {
            record(name, false, `only a probe noticed it: procedures.observe did not report what ${extra.id} gives. Read the access back from the service, or say guarantees.observation "probes"`);
          } else if (error instanceof GrantMismatch && error.onlyExcess) record(name, true, 'the check stopped it, as it must');
          else record(name, false, `the grant was run once more with ${extra.id} left out of what was approved, on a fresh copy of the scenario's answers, and it failed before its check: ${causeFirst(error.message)}`);
        }
      }
    }

    if (service.renew) {
      try {
        const renewed = await service.renew({ id, request, state: granted.state });
        const fresh = JSON.stringify(renewed.credential) !== JSON.stringify(granted.credential);
        const still = await credentialProblems(renewed.credential);
        granted = { ...granted, ...renewed };
        record(label('renew'), still.length === 0, still.join('; ') || `${fresh ? 'a new credential was issued' : 'the credential was confirmed as it was'}, ${evidenceText(renewed.evidence)}`);
      } catch (error) {
        record(label('renew'), false, error.message);
      }
    }

    player.phase = 'removing';
    let removal;
    try {
      removal = await service.revoke({ id, request, state: granted.state });
    } catch (error) {
      record(label('revoke'), false, error.message);
      calls += player.calls.length;
      continue;
    }
    player.phase = 'removed';
    meant = 'gone';
    log?.({ note: 'after the removal: the old credential must be refused, and observe must find nothing or fail' });
    if (removal?.removed === 'expiry') {
      skip(label('revoke'), 'the service cannot end this access early: it ends by itself at the deadline, which a rehearsal does not wait for');
    } else {
      // The access must be gone: the old credential is refused, and the service shows nothing for it.
      const seen = [];
      let problem;
      try {
        const results = await service.probe({ request, state: granted.state, credential: granted.credential, afterRemoval: true });
        const alive = results.filter((result) => result.ok);
        if (alive.length) problem = `the old credential still works: ${alive.map((result) => `${result.permission} answered ${result.status}`).join(', ')}`;
        else if (results.some((result) => result.unavailable)) problem = 'cannot confirm removal: the service was unavailable';
        else if (results.length) seen.push(`the old credential answered ${[...new Set(results.map((result) => result.status))].join(', ')}`);
      } catch (error) {
        problem = `cannot confirm removal: ${error.message}`;
      }
      if (!problem && description.procedures.observe) {
        const before = player.unanswered.length;
        try {
          const left = await service.observe({ request, state: granted.state, credential: granted.credential, beyondBaseline: true });
          if (left.length) problem = `the service still shows ${left.join(', ')}`;
          else seen.push('the service shows nothing for it');
        } catch (error) {
          if (!error.answered || player.unanswered.length > before) problem = `cannot confirm removal: ${error.message}`;
          else seen.push('observe can no longer read it');
        }
      }
      if (!problem && seen.length === 0) {
        // Where the owner removes by hand at a service the Authority cannot read, their word is all there is.
        if (byHand) seen.push('the owner removed it by hand, and nothing at the service can be read: the removal rests on the owner\'s word');
        else problem = 'nothing can show that the access is gone: add a probe or an observe procedure';
      }
      record(label('revoke'), !problem, problem ?? seen.join(', '));
      meant = undefined;
      if (!problem && !byHand) {
        try {
          await service.revoke({ id, request, state: granted.state });
          record(label('revoke again'), true, 'a second removal found nothing to do and did not fail');
        } catch (error) {
          record(label('revoke again'), false, `${error.message}. An Authority repeats a removal it could not confirm: revoke must also succeed when what the grant created is already gone`);
        }
      }
    }

    // A call nobody answered may have been swallowed where a failure is tolerated, such as closing a session.
    if (player.unanswered.length) record(label('every call was answered'), false, [...new Set(player.unanswered)].join('; '));
    const unused = player.unused();
    record(label('every answer of the scenario was used'), unused.length === 0, unused.length
      ? `the description never made these calls: ${unused.map((entry) => `${entry.where} ${shownWhen(entry.exchange.when)}`).join('; ')}. Either the description leaves out a call its service needs, or the rehearsal lists one it does not make: mark that one "optional"${unused.some((entry) => entry.where.startsWith('removed')) ? `. A procedure ends at its first step that fails: after a removal, observe usually ends at its first call, and the reads that follow it are never made${byHand ? '. A removal with a step for a person is run once: it is not repeated, so the calls of a second removal are never made' : ''}` : ''}`
      : `${player.calls.length} calls answered`);
    calls += player.calls.length;
    meant = undefined;
  }

  const never = description.permissions.map((permission) => permission.id).filter((permission) => !asked.has(permission));
  record('every permission is asked in a scenario', never.length === 0, never.length ? `never asked: ${never.join(', ')}` : undefined);

  // The check that an extra permission is noticed needs a scenario that asks for two.
  if (!pairTried && description.permissions.length > 1 && level !== 'none' && asked.size > 1 && checks.every((check) => check.ok)) {
    const samples = new Map();
    for (const scenario of rehearsal.scenarios) {
      for (const permission of scenario.request.permissions) {
        const sample = { id: permission.id, parameters: permission.parameters ?? {} };
        if (samples.size < 16) samples.set(JSON.stringify(sample), sample);
      }
    }
    let together;
    try {
      const probeOnly = new Player({ scenario: rehearsal.scenarios[0], always: [], log: undefined });
      const service = await describedService({ description, connection: rehearsal.connection ?? {}, fetch: probeOnly.fetch, sql: probeOnly.sql, command: probeOnly.command, trusting: () => probeOnly.fetch, sleep: async () => {}, settle: 0, now: () => at });
      const list = [...samples.values()];
      search: for (const first of list) {
        for (const second of list) {
          if (first.id === second.id || (await service.includes(first, second)) || (await service.includes(second, first))) continue;
          try {
            await service.admit({ purpose: 'OASI rehearsal', subject: { name: 'oasi-rehearsal' }, ttl: Math.min(Math.max(900, least), most), permissions: [first, second] });
            together = [first.id, second.id];
            break search;
          } catch {
            // these two cannot be asked together
          }
        }
      }
    } catch {
      // reported by the scenarios above
    }
    if (together) record('an extra permission would be noticed', false, `no scenario asks for two permissions together, so this was not rehearsed. Add a scenario that asks for ${together.join(' and ')} in one request`);
    else skip('an extra permission would be noticed', 'no two permissions can be asked together with the parameters the scenarios use: that is fine where the description allows one at a time, or where one includes the other');
  }

  const idle = always.filter((entry) => entry.used === 0 && entry.exchange.optional !== true);
  if (idle.length) record('every answer of "always" was used', false, `never called: ${idle.map((entry) => `${entry.where} ${shownWhen(entry.exchange.when)}`).join('; ')}`);
  return finish();
}
