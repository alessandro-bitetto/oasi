// Static checks of a service description. Nothing is sent anywhere.
// The messages are written for whoever authors the description, person or agent.

import { OBSERVATIONS, VERSION, isObject } from '../messages.js';
import { ACTIONS, actionOf, originOf } from './run.js';
import { KEY_ALGORITHMS } from './keys.js';
import { FUNCTIONS } from './functions.js';
import { BUILTINS, calls, expressionSource, isExpression, isVariable, placeholders, reads, readsSecret, shadowed, TemplateError } from './template.js';

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const CONTEXT = ['connection', 'session', 'grant', 'request', 'permissions', 'permission', 'state', 'secret', 'steps', 'response', 'item', 'index', 'page', 'observed', 'callback'];
const GRANT_FIELDS = ['id', 'name', 'expires', 'expires_iso', 'ttl', 'callback'];
const REQUEST_FIELDS = ['purpose', 'subject', 'ttl'];
// Every object of the format has a closed list of members. "native" and "provenance" hold free data.
export const MEMBERS = {
  description: ['oasi', 'type', 'service', 'name', 'summary', 'documentation', 'authority', 'permissions', 'rules', 'baseline', 'limits',
    'credential', 'guarantees', 'caveats', 'connection', 'procedures', 'expressions', 'provenance'],
  permission: ['id', 'description', 'parameters', 'entitlements', 'probe', 'native'],
  parameter: ['description', 'pattern', 'values', 'optional', 'max_length', 'example'],
  probe: ['http', 'sql', 'command', 'allowed', 'refused', 'safe', 'note'],
  rule: ['require', 'message'],
  baseline: ['entitlement', 'description'],
  limits: ['min_ttl', 'max_ttl', 'settle'],
  guarantees: ['expiry', 'observation', 'removal', 'backstop'],
  connection: ['inputs', 'origins', 'ca', 'authentication', 'session', 'session_end', 'requires', 'check'],
  input: ['description', 'secret', 'optional', 'default', 'example'],
  step: ['id', 'if', 'each', 'pages', ...ACTIONS, 'expect', 'message', 'retry', 'save', 'secret', 'entitlements', 'note'],
  pages: ['next', 'address', 'max'],
  http: ['method', 'origin', 'path', 'query', 'headers', 'json', 'form', 'multipart', 'body', 'auth', 'timeout'],
  sql: ['statements', 'auth', 'transaction'],
  command: ['run', 'target', 'auth'],
  manual: ['title', 'url', 'instructions', 'inputs'],
  redirect: ['title', 'url', 'instructions'],
  wait: ['seconds'],
  retry: ['attempts', 'seconds', 'from'],
};
const SIMPLE = {
  http: ['origins', 'headers', 'query'],
  sigv4: ['access_key_id', 'secret_access_key', 'session_token', 'region', 'service', 'origins'],
  url: ['url'],
  values: ['values'],
};
// A credential may also say which certificate authorities sign the certificates of its service.
const CREDENTIALS = { http: [...SIMPLE.http, 'ca'], sigv4: [...SIMPLE.sigv4, 'ca'], url: [...SIMPLE.url, 'ca'], values: SIMPLE.values };
const AUTHENTICATIONS = { ...SIMPLE, basic: ['username', 'password'], none: [] };
const CREDENTIAL_TYPES = [...Object.keys(CREDENTIALS), 'set'];
// Which credential can authenticate which kind of call.
const CALLS = { http: ['http', 'sigv4'], sql: ['url'], command: ['url'] };
// What each place of a description may read.
const ROOTS = {
  rule: ['permissions', 'request', 'connection'],
  entitlement: ['connection', 'grant', 'request', 'permissions', 'permission', 'state'],
  probe: ['connection', 'permission'],
  baseline: ['connection', 'grant', 'request', 'permissions', 'state'],
  credential: ['connection', 'grant', 'request', 'permissions', 'state', 'secret'],
};
// The first word of a statement that only reads. Anything else in a probe needs "safe": true and a note.
const EXPIRIES = ['service', 'authority', 'owner'];
const READING = /^\s*(?:select|explain|show|with|values|table)\b/i;

/**
 * @returns {{errors: string[], warnings: string[]}}
 */
export function checkDescription(description) {
  const errors = [];
  const warnings = [];
  const error = (message) => errors.push(message);
  // "auth" of a step: a keyword, or an authentication of its own (an object with a type, or an expression giving one).
  const checkAuth = (auth, where, keywords) => {
    if (auth === undefined || keywords.includes(auth) || isExpression(auth)) return;
    if (isObject(auth) && Object.hasOwn(AUTHENTICATIONS, auth.type)) {
      for (const key of Object.keys(auth)) {
        if (key !== 'type' && !AUTHENTICATIONS[auth.type].includes(key)) error(`${where}: unknown member "${key}". Known: type, ${AUTHENTICATIONS[auth.type].join(', ')}`);
      }
      return;
    }
    error(`${where} must be ${keywords.map((word) => `"${word}"`).join(', ')}, or an authentication of its own: an object with "type" ${Object.keys(AUTHENTICATIONS).join(', ')}`);
  };
  if (!isObject(description)) return { errors: ['a description is a JSON object'], warnings };

  const closed = (value, kind, where, allowed = MEMBERS[kind]) => {
    if (!isObject(value)) return;
    for (const key of Object.keys(value)) {
      if (allowed.includes(key)) continue;
      // A member of a call written one level too high is the commonest slip.
      const inside = ['step', 'probe'].includes(kind) && MEMBERS.http.includes(key) ? `. "${key}" belongs inside "http"${['auth'].includes(key) ? ' or "sql"' : ''}, next to the path of the call` : '';
      error(`${where}: unknown member "${key}"${inside}. Known: ${allowed.join(', ')}`);
    }
  };
  closed(description, 'description', 'description');
  if (description.oasi !== VERSION) error(`"oasi" must be "${VERSION}"`);
  if (description.type !== 'service') error('"type" must be "service"');
  if (typeof description.service !== 'string' || !description.service) error('"service" must be the URI that identifies the service');
  if (description.name !== undefined && typeof description.name !== 'string') error('"name" must be text');
  if (description.authority !== undefined && !/^https?:\/\//.test(String(description.authority))) error('"authority" must be an http(s) URL');

  // What can be referenced, and where.
  const inputs = isObject(description.connection?.inputs) ? Object.keys(description.connection.inputs) : [];
  // The owner's secrets: inputs marked secret, and whatever a session holds. They may go into what is
  // sent to the service and nowhere else. Named expressions that read one carry the mark with them.
  const secretInputs = inputs.filter((name) => description.connection.inputs[name]?.secret === true);
  const isSecret = (root, field) => root === 'session' || (root === 'connection' && (field === undefined || secretInputs.includes(field)));
  const secretNames = new Set();
  if (isObject(description.expressions)) {
    for (let grown = true; grown; ) {
      grown = false;
      for (const [name, value] of Object.entries(description.expressions)) {
        if (secretNames.has(name) || !isExpression(value)) continue;
        try {
          if (readsSecret(expressionSource(value), isSecret, secretNames)) {
            secretNames.add(name);
            grown = true;
          }
        } catch {
          // reported where the expression is checked
        }
      }
    }
  }
  const KEEP_OUT = 'The owner\'s secret inputs and session values can be used only in what is sent to the service: authentication and the parts of a call. They cannot be saved, reported, shown or handed out';
  // One value read from the context: is there such a value here?
  // What the steps save, so that a name nobody saved is an error where it is read and not a silent nothing.
  const savedBy = (step) => {
    const state = new Set(Object.keys(isObject(step?.save) ? step.save : {}));
    const secret = new Set(Object.keys(isObject(step?.secret) ? step.secret : {}));
    for (const [name, options] of Object.entries(isObject(step?.generate) ? step.generate : {})) {
      secret.add(name);
      if (options?.keypair !== undefined) state.add(name);
    }
    for (const [name, rule] of Object.entries(isObject(step?.manual?.inputs) ? step.manual.inputs : {})) (rule?.secret ? secret : state).add(name);
    return { state, secret };
  };
  const savedIn = (...lists) => {
    const all = { state: new Set(), secret: new Set() };
    for (const steps of lists) {
      for (const step of Array.isArray(steps) ? steps : []) {
        const own = savedBy(step);
        for (const kind of ['state', 'secret']) for (const name of own[kind]) all[kind].add(name);
      }
    }
    return all;
  };
  const kept = savedIn(description.procedures?.grant, description.procedures?.renew);
  const signedIn = savedIn(description.connection?.session);
  const session = Array.isArray(description.connection?.session) ? new Set([...signedIn.state, ...signedIn.secret]) : undefined;
  const expressionNames = new Set(Object.keys(isObject(description.expressions) ? description.expressions : {}));
  const KEEP_IN = 'A secret of the grant goes into the credential and into what is sent to the service, and nowhere else: what is saved, reported or shown is not kept secret';
  const noted = new Set();
  const warn = (message) => {
    if (!noted.has(message)) warnings.push(message);
    noted.add(message);
  };

  // Is "root.field", written inside a path, likely to mean the value of the place and not a field of the items?
  const FIELDS = { grant: GRANT_FIELDS, request: REQUEST_FIELDS, permission: ['id', 'parameters', 'native'], permissions: ['id', 'parameters', 'native'], callback: ['url', 'state'], response: ['status', 'body', 'headers', 'rows', 'text'] };
  const plausible = (written, available = {}) => {
    const [root, field] = written.split('.');
    if (field === undefined) return true;
    if (root === 'connection') return inputs.includes(field);
    if (root === 'session') return session?.has(field) ?? false;
    if (root === 'state' || root === 'secret' || root === 'steps') return available[root]?.has(field) ?? true;
    return FIELDS[root]?.includes(field) ?? false;
  };

  // One value read from the context: is there such a value here?
  const known = (root, field, written, where, { roots, extra, available = {} }) => {
    if (extra.includes(root)) return false;
    if (!roots.includes(root)) {
      error(`${where}: ${written} is not a known value. Known roots: ${[...extra, ...roots].join(', ')}`);
      return false;
    }
    if (root === 'connection' && field && !inputs.includes(field)) error(`${where}: ${written} is not declared in connection.inputs`);
    if (root === 'grant' && field && !GRANT_FIELDS.includes(field)) error(`${where}: grant has ${GRANT_FIELDS.join(', ')}, not "${field}"`);
    if (root === 'request' && field && !REQUEST_FIELDS.includes(field)) error(`${where}: request has ${REQUEST_FIELDS.join(', ')}, not "${field}"`);
    const names = root === 'session' ? session : available[root];
    if (field && names && !names.has(field)) {
      const what = root === 'steps' ? `no earlier step of this procedure is called "${field}"` : root === 'session' ? `connection.session saves no "${field}"` : `nothing before it saves "${field}"`;
      error(`${where}: ${written} is read, and ${what}. Known here: ${[...names].join(', ') || 'none'}`);
    }
    return true;
  };
  /**
   * One template or expression. `roots` and `extra` say what can be read here, `available` which saved
   * names exist by now, `secrets` whether the owner's secrets may appear, `keeps` whether the grant's may.
   */
  const checkText = (value, where, { roots = CONTEXT, extra = [], optional = [], sql = false, secrets = false, keeps = false, available } = {}) => {
    const fits = { roots, extra, available };
    if (isExpression(value)) {
      try {
        const source = expressionSource(value);
        const { called, bound } = calls(source);
        for (const name of called) {
          if (name === 'eval') error(`${where}: $eval is not available, because text from a service is never run. Use $parseJson to read JSON text`);
          else if (!BUILTINS.has(name) && !Object.hasOwn(FUNCTIONS, name) && !expressionNames.has(name) && !bound.has(name)) {
            error(`${where}: $${name} is not a function. Section 6.5 lists the functions, "expressions" holds the description's own`);
          }
        }
        const carried = secrets ? undefined : readsSecret(source, isSecret, secretNames);
        if (carried) error(`${where}: the expression reads ${carried}. ${KEEP_OUT}`);
        const lent = keeps ? undefined : readsSecret(source, (root) => root === 'secret');
        if (lent) error(`${where}: the expression reads ${lent}. ${KEEP_IN}`);
        // A value is also the variable of its name, unless the expression gives that name to something else.
        const places = [...roots, ...extra];
        const variables = new Set(places.filter((name) => isVariable(name) && !expressionNames.has(name) && !bound.has(name)));
        const seen = new Set();
        for (const [root, field] of reads(source, variables)) {
          const written = field === undefined ? root : `${root}.${field}`;
          if (seen.has(written)) continue;
          seen.add(written);
          known(root, field, `"${written}" in the expression`, where, fits);
        }
        for (const written of shadowed(source, new Set(places)).filter((entry) => plausible(entry, available))) {
          warn(`${where}: inside a path, "${written}" is read from each item of that path, not from the values of this place. Write $${written} if the value of this place is meant`);
        }
      } catch (failure) {
        error(`${where}: ${failure instanceof TemplateError ? failure.message : String(failure)}`);
      }
      return;
    }
    if (typeof value !== 'string') return;
    for (const { path, filter } of placeholders(value)) {
      const [root, field] = path.replace(/\[[0-9]+\]/g, '').split('.');
      if (optional.includes(root)) warn(`${where}: {${path}} is an optional parameter, and a template fails when it is left out. Build the value in an expression that copes with its absence`);
      if (!known(root, field, `{${path}}`, where, fits)) continue;
      if (!secrets && isSecret(root, field)) error(`${where}: {${path}} is a secret of the owner. ${KEEP_OUT}`);
      if (!keeps && root === 'secret') error(`${where}: {${path}} is a secret of the grant. ${KEEP_IN}`);
      if (sql && !['ident', 'literal', 'number', 'keyword'].includes(filter)) {
        error(`${where}: {${path}} must be written {${path}|ident} (a name), {${path}|literal} (a text value), {${path}|number} (a number) or {${path}|keyword} (a keyword the description holds, such as native data) in SQL`);
      }
    }
  };
  const walkAll = (value, where, options) => {
    if (typeof value === 'string' || isExpression(value)) checkText(value, where, options);
    else if (Array.isArray(value)) value.forEach((item, index) => walkAll(item, `${where}[${index}]`, options));
    else if (isObject(value)) for (const [key, member] of Object.entries(value)) walkAll(member, `${where}.${key}`, options);
  };
  const walk = walkAll;

  // Does anything written in this step read the value "page"?
  const readsPage = (value) => {
    if (typeof value === 'string' || isExpression(value)) {
      try {
        if (isExpression(value)) return reads(expressionSource(value), new Set(['page'])).some(([root]) => root === 'page');
      } catch {
        return false; // reported where the expression is compiled
      }
      return placeholders(value).some(({ path }) => path.split(/[.[]/)[0] === 'page');
    }
    if (Array.isArray(value)) return value.some(readsPage);
    return isObject(value) && Object.values(value).some(readsPage);
  };

  // A text body is parsed by the service: a value that enters it as it is can change what it means.
  const REQUESTED = ['permissions', 'permission', 'request', 'item'];
  const limited = (name) => {
    const declared = (Array.isArray(description.permissions) ? description.permissions : []).map((permission) => permission?.parameters?.[name]).filter(isObject);
    return declared.length > 0 && declared.every((parameter) => typeof parameter.pattern === 'string' || Array.isArray(parameter.values));
  };
  const checkBody = (body, where, names = []) => {
    if (body === undefined) return;
    if (isExpression(body)) {
      let roots = [];
      try {
        roots = reads(expressionSource(body), new Set([...REQUESTED, ...names])).map(([root]) => root);
      } catch {
        return; // reported where the expression is compiled
      }
      const asked = roots.find((root) => REQUESTED.includes(root) || names.includes(root));
      if (asked) error(`${where} is worked out from ${asked} by an expression, where nothing says how a value is written into the text. Write the body as a template with a filter on each value, or send "json" or "form"`);
      return;
    }
    if (typeof body !== 'string') return;
    for (const { path, filter } of placeholders(body)) {
      if (!filter) {
        error(`${where}: {${path}} needs a filter. A body is text the service parses, so say how the value is written: |json, |literal, |ident, |keyword, |xml, |url, |b64, or |raw when nothing in the value could change the meaning of the text`);
        continue;
      }
      if (filter !== 'raw') continue;
      if (path.split(/[.[]/)[0] === 'request') {
        error(`${where}: {${path}|raw} writes text the client chose into the body as it is. Use a filter that quotes it`);
        continue;
      }
      const name = /(?:^|\.)parameters\.([A-Za-z_][A-Za-z0-9_-]*)$/.exec(path)?.[1] ?? (names.includes(path) ? path : undefined);
      if (name && !limited(name)) error(`${where}: {${path}|raw} writes the parameter "${name}" into the body as it is, and nothing limits what the parameter can hold: give it a "pattern" or "values", or use a filter that quotes it`);
    }
  };

  // Named expressions: each becomes a variable in every expression of the description.
  if (description.expressions !== undefined) {
    if (!isObject(description.expressions)) error('"expressions" must be an object of named expressions');
    else {
      for (const [name, value] of Object.entries(description.expressions)) {
        if (!NAME.test(name)) error(`expressions: "${name}" is not a valid name`);
        if (Object.hasOwn(FUNCTIONS, name)) error(`expressions: "${name}" is the name of a built-in function`);
        if (!isExpression(value)) error(`expressions.${name} must be an expression starting with "="`);
        else checkText(value, `expressions.${name}`, { secrets: true, keeps: true });
      }
    }
  }
  if (description.rules !== undefined) {
    if (!Array.isArray(description.rules)) error('"rules" must be a list');
    else {
      description.rules.forEach((rule, index) => {
        closed(rule, 'rule', `rules[${index}]`);
        if (!isObject(rule) || !isExpression(rule.require)) error(`rules[${index}].require must be an expression over "permissions", "request" and the inputs of "connection" that are not secret, which holds for every request the service can grant`);
        else checkText(rule.require, `rules[${index}].require`, { roots: ROOTS.rule });
        if (typeof rule?.message !== 'string' || rule.message.trim().length < 8) error(`rules[${index}].message must tell the requester what to ask instead`);
      });
    }
  }
  if (description.caveats !== undefined && !(Array.isArray(description.caveats) && description.caveats.every((entry) => typeof entry === 'string' && entry.trim()))) {
    error('"caveats" must be a list of sentences: what an owner should know before relying on this description');
  }

  // Permissions: the vocabulary a client may ask from.
  const ids = new Set();
  const shapes = new Map();
  const credentialTypes = description.credential?.type === 'set'
    ? (Array.isArray(description.credential.credentials) ? description.credential.credentials : []).map((member) => member?.type)
    : [description.credential?.type];
  if (!Array.isArray(description.permissions) || description.permissions.length === 0) {
    error('"permissions" must list at least one permission');
  } else {
    description.permissions.forEach((permission, index) => {
      const where = `permissions[${index}]`;
      if (!isObject(permission)) return error(`${where} must be an object`);
      closed(permission, 'permission', where);
      closed(permission.probe, 'probe', `${where}.probe`);
      if (typeof permission.id !== 'string' || !ID.test(permission.id)) error(`${where}.id must be a short identifier`);
      else if (ids.has(permission.id)) error(`${where}.id "${permission.id}" is used twice`);
      else ids.add(permission.id);
      if (typeof permission.description !== 'string' || permission.description.trim().length < 8) {
        error(`${where}.description must say in plain words what the permission allows`);
      }
      const names = [];
      for (const [name, rule] of Object.entries(permission.parameters ?? {})) {
        names.push(name);
        if (!NAME.test(name)) error(`${where}.parameters: "${name}" is not a valid name`);
        if (CONTEXT.includes(name)) error(`${where}.parameters: "${name}" is reserved, because procedures already have a value of that name. Reserved: ${CONTEXT.join(', ')}`);
        if (!isObject(rule) || typeof rule.description !== 'string') error(`${where}.parameters.${name} needs a description`);
        closed(rule, 'parameter', `${where}.parameters.${name}`);
        // A parameter of one name is one thing in every permission: probes are aimed across permissions by it.
        const shape = JSON.stringify([rule?.pattern ?? null, rule?.values ?? null]);
        if (shapes.has(name) && shapes.get(name) !== shape) error(`${where}.parameters.${name} has another pattern or other values than the parameter of the same name in an earlier permission. One name means one thing: give it one rule, or two names`);
        shapes.set(name, shape);
        if (rule?.pattern !== undefined) {
          try {
            new RegExp(`^(?:${rule.pattern})$`, 'u');
          } catch {
            error(`${where}.parameters.${name}.pattern is not a regular expression`);
          }
        } else if (!Array.isArray(rule?.values)) {
          warnings.push(`${where}.parameters.${name} has no pattern: any text up to 256 characters is accepted`);
        }
      }
      if (permission.entitlements !== undefined) {
        if (!Array.isArray(permission.entitlements) && !isExpression(permission.entitlements)) error(`${where}.entitlements must be a list of text or an expression`);
        walk(permission.entitlements, `${where}.entitlements`, { extra: names, roots: ROOTS.entitlement, available: kept });
      }
      if (permission.probe !== undefined) {
        const action = isObject(permission.probe) ? actionOf(permission.probe) : undefined;
        if (!['http', 'sql', 'command'].includes(action)) error(`${where}.probe needs "http", "sql" or "command"`);
        else {
          const optional = names.filter((name) => permission.parameters[name]?.optional === true);
          walk(permission.probe[action], `${where}.probe.${action}`, { extra: names, optional, roots: ROOTS.probe, sql: action === 'sql' });
          if (description.credential !== undefined && !credentialTypes.some((type) => CALLS[action].includes(type))) {
            error(`${where}.probe is ${action === 'http' ? 'an HTTP call' : action === 'sql' ? 'an SQL statement' : 'a command'}, and a credential of type ${credentialTypes.join(' and ')} cannot authenticate one. A probe runs with what the holder receives: hand out a credential of type ${CALLS[action].join(' or ')}, alone or in a "set", or leave this permission without a probe`);
          }
          const auth = permission.probe[action].auth;
          if (auth !== undefined && auth !== 'credential') error(`${where}.probe must use the granted credential (auth "credential")`);
          closed(permission.probe[action], action, `${where}.probe.${action}`);
          if (action === 'http') checkBody(permission.probe.http.body, `${where}.probe.http.body`, names);
          if (action === 'http' && (typeof permission.probe.http.path !== 'string' || !permission.probe.http.path.startsWith('/'))) {
            error(`${where}.probe.http.path must be a template that starts with "/", not an expression`);
          }
          const method = String(permission.probe.http?.method ?? 'GET').toUpperCase();
          const says = permission.probe.safe === true && typeof permission.probe.note === 'string' && permission.probe.note.trim().length >= 8;
          if (action === 'http' && !['GET', 'HEAD'].includes(method) && !says) {
            error(`${where}.probe uses ${method}. A probe must not change anything: use GET or HEAD, or set "safe": true and say in "note" why this call changes nothing`);
          }
          if (action === 'command') {
            if (permission.probe.command.run === undefined) error(`${where}.probe.command.run is what is sent`);
            // The Authority knows the words of no protocol: only the description can say that a command reads and changes nothing.
            if (!says) error(`${where}.probe is a command, and nothing tells the Authority that it only reads: set "safe": true and say in "note" why this command changes nothing`);
          }
          if (action === 'sql') {
            const statements = Array.isArray(permission.probe.sql.statements) ? permission.probe.sql.statements : [];
            if (statements.length === 0) error(`${where}.probe.sql.statements must list SQL statements`);
            if (statements.some((statement) => typeof statement !== 'string' || isExpression(statement))) error(`${where}.probe.sql.statements must be templates, not expressions`);
            if (statements.some((statement) => typeof statement === 'string' && !READING.test(statement)) && !says) {
              error(`${where}.probe runs a statement that is not SELECT, EXPLAIN, SHOW, WITH, VALUES or TABLE. A probe runs in a transaction that is rolled back, but must still change nothing: set "safe": true and say why in "note"`);
            }
            if (permission.probe.refused === undefined) {
              warnings.push(`${where}.probe takes any SQL error as a refusal: list in "refused" the error code of a refusal (for example "42501"), so that a missing table is not mistaken for one`);
            }
          }
        }
        for (const list of ['allowed', 'refused']) {
          const rule = permission.probe?.[list];
          if (rule !== undefined && !Array.isArray(rule) && !isExpression(rule)) error(`${where}.probe.${list} must be a list of statuses, or an expression over "response"`);
          if (isExpression(rule)) walk(rule, `${where}.probe.${list}`, { extra: names, roots: [...ROOTS.probe, 'response'] });
        }
        if (permission.probe?.note !== undefined && typeof permission.probe.note !== 'string') error(`${where}.probe.note must be text`);
      }
    });
  }

  (description.baseline ?? []).forEach((entry, index) => {
    if (!isObject(entry) || typeof entry.entitlement !== 'string' || typeof entry.description !== 'string') {
      error(`baseline[${index}] needs "entitlement" and "description"`);
    } else {
      closed(entry, 'baseline', `baseline[${index}]`);
      walk(entry.entitlement, `baseline[${index}].entitlement`, { roots: ROOTS.baseline, available: kept });
    }
  });
  closed(description.limits, 'limits', 'limits');
  closed(description.guarantees, 'guarantees', 'guarantees');
  for (const limit of ['min_ttl', 'max_ttl']) {
    const value = description.limits?.[limit];
    if (value !== undefined && !(Number.isInteger(value) && value > 0)) error(`limits.${limit} must be a positive number of seconds`);
  }
  if (description.limits?.min_ttl > description.limits?.max_ttl) error('limits.min_ttl is larger than limits.max_ttl');
  const settle = description.limits?.settle;
  if (settle !== undefined && !(Number.isInteger(settle) && settle >= 1 && settle <= 900)) error('limits.settle must be 1 to 900: the seconds the service may take before a change of access is in force everywhere');
  const guarantees = description.guarantees ?? {};
  if (guarantees.expiry !== undefined && !EXPIRIES.includes(guarantees.expiry)) error('guarantees.expiry must be "service", "authority" or "owner"');
  if (guarantees.observation !== undefined && !OBSERVATIONS.includes(guarantees.observation)) error(`guarantees.observation must be one of ${OBSERVATIONS.join(', ')}`);
  if (guarantees.removal !== undefined && !['immediate', 'expiry', 'owner'].includes(guarantees.removal)) error('guarantees.removal must be "immediate", "expiry" or "owner"');
  if (guarantees.backstop !== undefined) {
    if (!(Number.isInteger(guarantees.backstop) && guarantees.backstop >= 1)) error('guarantees.backstop must be a number of seconds: how long after the deadline, at most, the service ends the access by itself');
    else if (guarantees.expiry === 'service') error('guarantees.backstop is for a service that ends the access late. With guarantees.expiry "service" it ends on time: leave backstop out');
  }
  const endsOnlyByItself = guarantees.removal === 'expiry';
  if (endsOnlyByItself) {
    if (guarantees.expiry !== 'service') error('guarantees.removal is "expiry": the access cannot be removed early, so the service must end it by itself (guarantees.expiry "service")');
    if (!Number.isInteger(description.limits?.max_ttl)) error('guarantees.removal is "expiry": state limits.max_ttl, the longest time an access that cannot be withdrawn may last');
    else if (description.limits.max_ttl > 3600) warnings.push(`an access that cannot be withdrawn may last up to ${description.limits.max_ttl} seconds: keep limits.max_ttl as short as the service allows`);
  }

  // The credential a granted request receives.
  if (description.credential !== undefined) {
    const credential = description.credential;
    const one = (member, where, top) => {
      if (!isObject(member) || !Object.hasOwn(CREDENTIALS, member.type)) return error(`${where}.type must be one of ${Object.keys(CREDENTIALS).join(', ')}${top ? ', set' : ''}`);
      closed(member, 'credential', where, ['type', 'summary', ...(top ? ['expires'] : []), ...CREDENTIALS[member.type]]);
      const { summary, ...parts } = member;
      walk(parts, where, { roots: ROOTS.credential, available: kept, keeps: true });
      // The summary is served to clients before any grant exists: it can name the installation, nothing else.
      walk(summary, `${where}.summary`, { roots: ['connection'] });
      if (['http', 'sigv4'].includes(member.type) && !Array.isArray(member.origins) && !isExpression(member.origins)) error(`${where}: a credential of type "${member.type}" must list the origins it may be sent to`);
      // A credential goes only where the connection goes. What is written out in full is compared here,
      // and everything else when the credential is built.
      const written = (text) => typeof text === 'string' && !isExpression(text) && placeholders(text).length === 0;
      const place = (text) => {
        try {
          return originOf(text);
        } catch {
          return undefined;
        }
      };
      const listed = Array.isArray(description.connection?.origins) ? description.connection.origins : [];
      if (Array.isArray(member.origins) && listed.length > 0 && listed.every(written)) {
        const allowed = new Set(listed.map(place));
        for (const origin of member.origins.filter(written)) {
          if (place(origin) === undefined) error(`${where}.origins: "${origin}" is not a URL`);
          else if (!allowed.has(place(origin))) error(`${where}.origins names ${place(origin)}, which is not one of connection.origins. A credential goes only where the connection goes: list that origin there, where the owner sees it`);
        }
      }
      // A connection URL whose host is written out, whatever the user and the secret in it are.
      if (member.type === 'url' && typeof member.url === 'string' && !isExpression(member.url) && listed.length > 0 && listed.every(written)) {
        const marker = 'oasi0placeholder0oasi';
        const at = place(member.url.replace(/\{[^{}]*\}/g, marker));
        if (at !== undefined && !at.includes(marker) && !new Set(listed.map(place)).has(at)) {
          error(`${where}.url leads to ${at}, which is not one of connection.origins. A credential goes only where the connection goes: list that origin there, where the owner sees it`);
        }
      }
      return undefined;
    };
    if (isObject(credential) && credential.type === 'set') {
      closed(credential, 'credential', 'credential', ['type', 'summary', 'expires', 'credentials']);
      walk(credential.summary, 'credential.summary', { roots: ['connection'] });
      walk(credential.expires, 'credential.expires', { roots: ROOTS.credential, available: kept, keeps: true });
      if (!Array.isArray(credential.credentials) || credential.credentials.length < 2 || credential.credentials.length > 8) error('a credential of type "set" holds 2 to 8 credentials in "credentials"');
      else credential.credentials.forEach((member, index) => one(member, `credential.credentials[${index}]`, false));
    } else if (!isObject(credential) || !CREDENTIAL_TYPES.includes(credential.type)) {
      error(`credential.type must be one of ${CREDENTIAL_TYPES.join(', ')}`);
    } else one(credential, 'credential', true);
  }

  const procedures = description.procedures;
  if (procedures === undefined) {
    if (!description.authority) error('a description needs "authority" (the service answers OASI itself) or "procedures" (how a generic Authority operates it)');
    return { errors, warnings };
  }

  // Everything below is about operating the service through its existing API.
  if (description.credential === undefined) error('"credential" is required with procedures: it is what a granted request receives');
  const connection = description.connection;
  if (!isObject(connection)) error('"connection" is required with procedures');
  else {
    for (const [name, rule] of Object.entries(connection.inputs ?? {})) {
      if (!NAME.test(name)) error(`connection.inputs: "${name}" is not a valid name`);
      if (!isObject(rule) || typeof rule.description !== 'string') error(`connection.inputs.${name} needs a description`);
      closed(rule, 'input', `connection.inputs.${name}`);
    }
    if (!Array.isArray(connection.origins) || connection.origins.length === 0) {
      error('connection.origins must list the origins the procedures call, for example ["{connection.origin}"]');
    } else walk(connection.origins, 'connection.origins', { roots: ['connection'] });
    if (connection.ca !== undefined && typeof connection.ca !== 'string') error('connection.ca must be a template that gives the certificate authorities of the service as PEM text, for example "{connection.ca}"');
    walk(connection.ca, 'connection.ca', { roots: ['connection'] });
    if (connection.authentication !== undefined) {
      if (!isObject(connection.authentication) || !Object.hasOwn(AUTHENTICATIONS, connection.authentication.type)) {
        error(`connection.authentication.type must be one of ${Object.keys(AUTHENTICATIONS).join(', ')}`);
      } else closed(connection.authentication, 'authentication', 'connection.authentication', ['type', ...AUTHENTICATIONS[connection.authentication.type]]);
      walk(connection.authentication, 'connection.authentication', { roots: ['connection', 'session'], secrets: true });
    }
    closed(connection, 'connection', 'connection');
    if (typeof connection.requires !== 'string' || connection.requires.trim().length < 8) {
      error('connection.requires must say in plain words which rights the connecting account needs, and no more');
    }
  }
  walk(description.service, 'service', { roots: ['connection'] });

  if (!isObject(procedures)) return error('"procedures" must be an object'), { errors, warnings };
  for (const name of Object.keys(procedures)) {
    if (!['grant', 'observe', 'renew', 'revoke'].includes(name)) error(`procedures.${name} is not a procedure. Use grant, observe, renew and revoke`);
  }
  const stepIds = new Set();
  // What the credential is built from, so that a step cannot use it before those values exist.
  const credentialNeeds = [];
  const collect = (value) => {
    if (isExpression(value)) {
      try {
        for (const [root, field] of reads(expressionSource(value), new Set(['state', 'secret']))) if (field && (root === 'state' || root === 'secret')) credentialNeeds.push([root, field]);
      } catch {
        // reported where the credential is checked
      }
    } else if (typeof value === 'string') {
      for (const { path } of placeholders(value)) {
        const [root, field] = path.replace(/\[[0-9]+\]/g, '').split('.');
        if (field && (root === 'state' || root === 'secret')) credentialNeeds.push([root, field]);
      }
    } else if (Array.isArray(value)) value.forEach(collect);
    else if (isObject(value)) Object.values(value).forEach(collect);
  };
  collect(description.credential);
  const checkSteps = (steps, where, { observing = false, roots = CONTEXT, signingIn = false, before = { state: new Set(), secret: new Set() }, granting = false } = {}) => {
    if (!Array.isArray(steps)) return error(`${where} must be a list of steps`);
    const available = { state: new Set(before.state), secret: new Set(before.secret), steps: new Set() };
    // Session steps deal in the owner's secrets from start to end. Elsewhere only what is sent may hold one.
    const walk = (value, at, options) => walkAll(value, at, { roots, secrets: signingIn, available, ...options });
    const sent = { secrets: true, keeps: true };
    steps.forEach((step, index) => {
      const at = `${where}[${index}]`;
      if (!isObject(step)) return error(`${at} must be an object`);
      // What this step saves can be read by its own "expect" and by what it saves next.
      const own = savedBy(step);
      for (const kind of ['state', 'secret']) for (const name of own[kind]) available[kind].add(name);
      if (typeof step.id === 'string') available.steps.add(step.id);
      const actions = ACTIONS.filter((name) => step[name] !== undefined);
      if (actions.length > 1) return error(`${at} has ${actions.join(' and ')}: a step has at most one action. Make two steps`);
      if (typeof step.id !== 'string' || !NAME.test(step.id)) error(`${at}.id must be a name like "create_key"`);
      else if (stepIds.has(`${where}:${step.id}`)) error(`${at}.id "${step.id}" is used twice in ${where}`);
      else stepIds.add(`${where}:${step.id}`);
      closed(step, 'step', at);
      const action = actionOf(step);
      if (!action) return error(`${at} needs one of ${ACTIONS.join(', ')}, or no action and an "expect", "save", "secret" or "entitlements" worked out from what is already known`);
      // What a person types is not what the service answers.
      if (observing && ['manual', 'redirect'].includes(action)) {
        error(`${at}: procedures.observe cannot ask the owner. What a person types is not the service's answer, and observe also runs with nobody there. Where the Authority has no call to read an access back, leave observe out and say guarantees.observation "none"; a grant by hand may still check what the owner pastes with "expect"`);
      }
      for (const kind of ['manual', 'redirect', 'wait']) if (action === kind) closed(step[kind], kind, `${at}.${kind}`);
      closed(step.retry, 'retry', `${at}.retry`);
      if (action === 'wait' && !(isObject(step.wait) && typeof step.wait.seconds === 'number' && step.wait.seconds >= 0 && step.wait.seconds <= 60)) {
        error(`${at}.wait must be {"seconds": n}, with n from 0 to 60`);
      }
      if (step.retry !== undefined) {
        const { attempts = 1, seconds = 1, from } = isObject(step.retry) ? step.retry : {};
        if (!isObject(step.retry) || !(Number.isInteger(attempts) && attempts >= 1 && attempts <= 20) || !(typeof seconds === 'number' && seconds >= 0 && seconds <= 30)) {
          error(`${at}.retry must be {"attempts": 1 to 20, "seconds": 0 to 30}`);
        }
        if (from !== undefined) {
          const back = steps.findIndex((candidate) => candidate?.id === from);
          if (back < 0 || back > index) error(`${at}.retry.from must name this step or an earlier step of the same procedure: the steps from there to here are run again`);
          else if (steps.slice(back, index + 1).some((candidate) => candidate?.manual !== undefined || candidate?.redirect !== undefined)) error(`${at}.retry.from would ask the owner again: no manual or redirect step may lie between "${from}" and this step`);
        }
      }
      if (action === 'compute' && step.expect !== undefined && !isExpression(step.expect)) error(`${at} has no action: its "expect" must be an expression`);
      if (action === 'compute' && step.retry !== undefined) error(`${at} has no action: there is nothing to retry`);
      if (step.message !== undefined && typeof step.message !== 'string') error(`${at}.message must be text: what to tell the requester when the step fails`);
      if (action === 'generate') {
        for (const [name, options] of Object.entries(isObject(step.generate) ? step.generate : {})) {
          if (!isObject(options)) { error(`${at}.generate.${name} must be an object, for example {"bytes": 24}`); continue; }
          if (options.keypair !== undefined) {
            const algorithm = typeof options.keypair === 'string' ? options.keypair : options.keypair?.algorithm ?? 'ed25519';
            if (!KEY_ALGORITHMS.includes(algorithm)) error(`${at}.generate.${name}.keypair must be one of ${KEY_ALGORITHMS.join(', ')}`);
            closed(options, 'generate', `${at}.generate.${name}`, ['keypair']);
            if (isObject(options.keypair)) closed(options.keypair, 'keypair', `${at}.generate.${name}.keypair`, ['algorithm', 'comment']);
          } else {
            closed(options, 'generate', `${at}.generate.${name}`, ['bytes', 'format']);
            if (options.format !== undefined && !['base64url', 'base64', 'hex'].includes(options.format)) error(`${at}.generate.${name}.format must be base64url, base64 or hex`);
            if (options.bytes !== undefined && !(Number.isInteger(options.bytes) && options.bytes >= 8 && options.bytes <= 256)) error(`${at}.generate.${name}.bytes must be between 8 and 256`);
          }
        }
      }
      if (action === 'redirect') {
        if (!isObject(step.redirect) || (typeof step.redirect.url !== 'string' && !isExpression(step.redirect.url))) error(`${at}.redirect needs "url": where the owner's browser is sent`);
        else {
          walk(step.redirect, `${at}.redirect`);
          let carries = false;
          try {
            carries = isExpression(step.redirect.url)
              ? reads(expressionSource(step.redirect.url), new Set(['callback'])).some(([root, field]) => root === 'callback' && field === 'state')
              : placeholders(step.redirect.url).some(({ path }) => path === 'callback.state');
          } catch {
            // reported above
          }
          if (!carries) error(`${at}.redirect.url must carry callback.state, so that the answer can be recognised`);
        }
      }
      if (step.if !== undefined && !isExpression(step.if)) error(`${at}.if must be an expression starting with "="`);
      if (step.each !== undefined && !isExpression(step.each)) error(`${at}.each must be an expression starting with "="`);
      if (step.entitlements !== undefined && !observing) error(`${at}.entitlements belongs in procedures.observe`);
      if (step.pages !== undefined) {
        if (!isObject(step.pages)) error(`${at}.pages must be an object with "next" or "address"`);
        else {
          closed(step.pages, 'pages', `${at}.pages`);
          if (action !== 'http') error(`${at}.pages is for an "http" step`);
          if (step.each !== undefined) error(`${at} has "each" and "pages": a step is repeated over a list or over the pages of one result, not both`);
          if (step.pages.address !== undefined) {
            // The address of a following page is what the service sent, and nothing else: a value of the
            // request written into an address would not be encoded as the values of a path are.
            if (step.pages.next !== undefined) error(`${at}.pages has "next" and "address": a following page is asked for with a value in the same call, or read at an address the service sent, not both`);
            if (!isExpression(step.pages.address)) error(`${at}.pages.address must be an expression starting with "=": it is worked out after each answer, and gives the address of the following page as the service sent it`);
            else walk(step.pages.address, `${at}.pages.address`, { ...sent, roots: ['response'] });
          } else if (!isExpression(step.pages.next)) error(`${at}.pages.next must be an expression starting with "=": it is worked out after each answer, and what it gives is "page.next" in the following call`);
          else walk(step.pages.next, `${at}.pages.next`, sent);
          if (step.pages.max !== undefined && !(Number.isInteger(step.pages.max) && step.pages.max >= 1 && step.pages.max <= 100)) error(`${at}.pages.max must be a whole number from 1 to 100`);
        }
      } else if (readsPage(step)) error(`${at} reads "page", which exists only in a step with "pages"`);
      if (action === 'http') {
        const http = step.http;
        if (!isObject(http)) return error(`${at}.http must be an object`);
        closed(http, 'http', `${at}.http`);
        if (typeof http.path !== 'string' || !http.path.startsWith('/')) error(`${at}.http.path must be a template that starts with "/", not an expression. The origin comes from connection.origins`);
        if (/^https?:/i.test(String(http.path))) error(`${at}.http.path is a path, not a URL`);
        if ([http.json, http.form, http.multipart, http.body].filter((body) => body !== undefined).length > 1) error(`${at}.http takes one of json, form, multipart, body`);
        if (http.multipart !== undefined && !isExpression(http.multipart) && (!isObject(http.multipart) || Object.keys(http.multipart).some((name) => /["\r\n]/.test(name)))) error(`${at}.http.multipart is an object of fields: each name is plain text, each value text`);
        checkAuth(http.auth, `${at}.http.auth`, ['connection', 'credential', 'none']);
        if (http.auth === 'credential' && granting) {
          const missing = credentialNeeds.filter(([root, field]) => !available[root].has(field)).map(([root, field]) => `${root}.${field}`);
          if (missing.length) error(`${at}.http.auth is "credential", and the credential needs ${[...new Set(missing)].join(', ')}, which no step has saved by then`);
        }
        walk(http.path, `${at}.http.path`, sent);
        for (const part of ['origin', 'query', 'headers', 'json', 'form', 'multipart', 'body', 'auth']) walk(http[part], `${at}.http.${part}`, sent);
        checkBody(http.body, `${at}.http.body`);
      }
      if (action === 'sql') {
        if (!isObject(step.sql) || !Array.isArray(step.sql.statements) || step.sql.statements.length === 0) error(`${at}.sql.statements must list SQL statements`);
        else {
          closed(step.sql, 'sql', `${at}.sql`);
          if (step.sql.statements.some((statement) => typeof statement !== 'string' || isExpression(statement))) {
            error(`${at}.sql.statements must be templates, not expressions: every value enters a statement through |ident, |literal, |number or |keyword. Use "each" to repeat a statement`);
          }
          walk(step.sql.statements, `${at}.sql.statements`, { sql: true, keeps: true });
          checkAuth(step.sql.auth, `${at}.sql.auth`, ['connection', 'credential']);
          walk(step.sql.auth, `${at}.sql.auth`, sent);
        }
      }
      if (action === 'command') {
        if (!isObject(step.command) || step.command.run === undefined) error(`${at}.command.run is what is sent: a list of words or a document, as the driver of the connection takes it`);
        else {
          closed(step.command, 'command', `${at}.command`);
          walk(step.command.run, `${at}.command.run`, sent);
          walk(step.command.target, `${at}.command.target`, sent);
          checkAuth(step.command.auth, `${at}.command.auth`, ['connection', 'credential']);
          walk(step.command.auth, `${at}.command.auth`, sent);
        }
      }
      if (action === 'manual') {
        const manual = step.manual;
        if (!isObject(manual) || typeof manual.title !== 'string' || !Array.isArray(manual.instructions) || manual.instructions.length === 0) {
          error(`${at}.manual needs "title" and "instructions" the owner can follow`);
        } else walk({ title: manual.title, url: manual.url, instructions: manual.instructions }, `${at}.manual`);
      }
      if (step.expect !== undefined && !Array.isArray(step.expect) && !isExpression(step.expect)) error(`${at}.expect must be a list of statuses or an expression`);
      walk(step.if, `${at}.if`, sent);
      walk(step.each, `${at}.each`);
      walk(step.expect, `${at}.expect`, sent);
      walk(step.message, `${at}.message`);
      walk(step.save, `${at}.save`);
      walk(step.secret, `${at}.secret`, { keeps: true });
      walk(step.entitlements, `${at}.entitlements`);
      for (const name of [...Object.keys(step.save ?? {}), ...Object.keys(step.secret ?? {}), ...Object.keys(step.generate ?? {})]) {
        if (!NAME.test(name)) error(`${at}: "${name}" is not a valid name`);
      }
    });
    return undefined;
  };
  const SESSION_ROOTS = ['connection', 'state', 'secret', 'steps', 'response', 'item', 'index'];
  if (connection?.session !== undefined) checkSteps(connection.session, 'connection.session', { roots: SESSION_ROOTS, signingIn: true });
  if (connection?.session_end !== undefined) {
    checkSteps(connection.session_end, 'connection.session_end', { roots: [...SESSION_ROOTS, 'session'], signingIn: true });
    if (connection.session === undefined) error('connection.session_end closes what connection.session opened: there is no connection.session');
  }
  if (connection?.check !== undefined) checkSteps(connection.check, 'connection.check');
  if (!Array.isArray(procedures.grant) || procedures.grant.length === 0) error('procedures.grant must have at least one step');
  else checkSteps(procedures.grant, 'procedures.grant', { granting: true });
  if (Array.isArray(procedures.revoke) && procedures.revoke.length > 0) checkSteps(procedures.revoke, 'procedures.revoke', { before: kept });
  else if (!endsOnlyByItself) error('procedures.revoke must have at least one step: every grant must be removable. When the service has no way to end an access early, say so with guarantees.removal "expiry"');
  if (procedures.observe !== undefined) checkSteps(procedures.observe, 'procedures.observe', { observing: true, before: kept });
  if (procedures.renew !== undefined) {
    checkSteps(procedures.renew, 'procedures.renew', { before: kept });
    if (description.credential?.expires === undefined) error('procedures.renew needs credential.expires: it says when the credential must be replaced');
  } else if (description.credential?.expires !== undefined) {
    warnings.push('credential.expires says the credential may end before its grant, and there is no procedures.renew to replace it: the holder is then left without access. Add renew, or keep limits.max_ttl within the life of a credential');
  }
  // Somebody has to end an access. When that is the owner, by hand, the description says so.
  const byHand = (Array.isArray(procedures.revoke) ? procedures.revoke : []).some((step) => step?.manual !== undefined || step?.redirect !== undefined);
  if (byHand) {
    if (guarantees.removal !== 'owner') error('procedures.revoke has a step the owner performs: say so with guarantees.removal "owner"');
    if (!['service', 'owner'].includes(guarantees.expiry)) error('procedures.revoke has a step the owner performs, so the Authority alone cannot end the access at the deadline: guarantees.expiry must be "owner", or "service" when the service ends it by itself');
  } else {
    if (guarantees.removal === 'owner') error('guarantees.removal is "owner", and procedures.revoke asks the owner nothing: use "immediate"');
    if (guarantees.expiry === 'owner') error('guarantees.expiry is "owner", and procedures.revoke asks the owner nothing: use "authority"');
  }

  const observes = Array.isArray(procedures.observe) && procedures.observe.some((step) => step?.entitlements !== undefined);
  const probes = Array.isArray(description.permissions) && description.permissions.some((permission) => permission?.probe);
  if (procedures.observe !== undefined && !observes) error('procedures.observe must report what it finds: give at least one step an "entitlements" expression');
  if (observes && (guarantees.observation ?? 'service') === 'service') {
    // What the service answered: in observe itself, or kept by grant or renew from an answer, such as
    // the scopes an issuing call returns.
    const ANSWERS = ['response', 'steps', 'observed'];
    const rootsOf = (source, variables) => {
      try {
        return isExpression(source) ? reads(expressionSource(source), new Set(variables)) : placeholders(String(source ?? '')).map(({ path }) => path.split(/[.[]/));
      } catch {
        return [[ANSWERS[0]]]; // reported where the expression is compiled
      }
    };
    const kept = new Set();
    for (const step of [...(Array.isArray(procedures.grant) ? procedures.grant : []), ...(Array.isArray(procedures.renew) ? procedures.renew : [])]) {
      if (!isObject(step)) continue;
      for (const [name, value] of [...Object.entries(isObject(step.save) ? step.save : {}), ...Object.entries(isObject(step.secret) ? step.secret : {})]) {
        if (rootsOf(value, ANSWERS).some(([root]) => ANSWERS.includes(root))) kept.add(name);
      }
    }
    const fromAnswer = (step) => [step.entitlements, step.each].flat().some((source) => source !== undefined
      && rootsOf(source, [...ANSWERS, 'state', 'secret']).some(([root, name]) => ANSWERS.includes(root) || (['state', 'secret'].includes(root) && (name === undefined || kept.has(name)))));
    const reporting = procedures.observe.filter((step) => isObject(step) && step.entitlements !== undefined);
    const unread = reporting.filter((step) => !fromAnswer(step));
    const calling = procedures.observe.some((step) => isObject(step) && (step.http !== undefined || step.sql !== undefined || step.command !== undefined));
    if (unread.length === reporting.length && !calling) {
      error('procedures.observe reports nothing that the service answered: it makes no call, and what it reads was not kept from an answer. Read the access back from the service, or say guarantees.observation "probes"');
    } else if (unread.length) {
      warn(`procedures.observe: ${unread.map((step) => step.id).join(', ')} report${unread.length === 1 ? 's' : ''} entitlements that are not read from an answer of the service. What the Authority itself wrote, such as the claims of a token it signed, is not the service's word: when nothing else shows that access, say guarantees.observation "probes"`);
    }
  }
  if (observes) {
    (description.permissions ?? []).forEach((permission, index) => {
      if (isObject(permission) && permission.entitlements === undefined) {
        error(`permissions[${index}] (${permission.id}) needs "entitlements": what procedures.observe reports when exactly this permission is granted`);
      }
    });
  }
  if (!observes && !probes) {
    warnings.push('nothing checks what a grant can really do: add procedures.observe (best) or a probe per permission. Grants will carry observation "none"');
  }
  if (guarantees.observation === 'service' && !observes) error('guarantees.observation is "service" but procedures.observe reports nothing');
  if (guarantees.observation === 'probes' && !probes && !observes) error('guarantees.observation is "probes" but no permission has a probe');
  if (guarantees.expiry === undefined) warnings.push('guarantees.expiry is not stated: "authority" is assumed, so the Authority removes the access at the deadline');
  return { errors, warnings };
}
