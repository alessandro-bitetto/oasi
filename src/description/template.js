// Templates and expressions inside a service description.
//
//   "Bearer {connection.token}"      a template: each {path} is replaced by a value from the context
//   "=permissions.parameters.name"   an expression: JSONata evaluated against the context, any JSON type
//
// Templates never run code. Expressions are JSONata, which has no input or output of its own.

import jsonata from 'jsonata';
import { FUNCTIONS } from './functions.js';

export class TemplateError extends Error {}

// {name}, {a.b}, {list[0].name}, each optionally followed by |filter. "{{" and "}}" are literal braces.
const PLACEHOLDER = /\{\{|\}\}|\{([A-Za-z_][A-Za-z0-9_-]*(?:\[[0-9]+\])*(?:\.[A-Za-z_][A-Za-z0-9_-]*(?:\[[0-9]+\])*)*)(?:\|([a-z]+))?\}/g;

// A "." or ".." segment would be resolved away by URL parsing and aim the call at another resource.
const DOT_SEGMENT = /^\.{1,2}$/;
const KEYWORD = /^[A-Za-z][A-Za-z0-9_]*(?: [A-Za-z][A-Za-z0-9_]*)*$/;
const DOLLAR_QUOTE = /\$[A-Za-z0-9_]*\$/;

const FILTERS = {
  raw: (value) => value,
  url: (value) => {
    if (DOT_SEGMENT.test(value)) throw new TemplateError('"." and ".." cannot be used as a path segment');
    return encodeURIComponent(value);
  },
  path: (value) => {
    const segments = value.split('/');
    if (segments.some((segment) => DOT_SEGMENT.test(segment))) throw new TemplateError('"." and ".." cannot be used as a path segment');
    return segments.map(encodeURIComponent).join('/');
  },
  json: (value) => JSON.stringify(value),
  b64: (value) => btoa(String.fromCharCode(...new TextEncoder().encode(value))),
  // Text inside an XML element or attribute.
  xml: (value) => {
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value)) throw new TemplateError('XML text cannot contain control characters');
    return value.replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[character]));
  },
  // SQL: a quoted identifier, a quoted text literal, or one of the description's own keywords.
  ident: (value) => {
    // A backslash escapes the closing quote in some SQL dialects, so it is refused in all of them.
    if (/[\u0000\\]/.test(value)) throw new TemplateError('an SQL identifier cannot contain a NUL character or a backslash');
    return `"${value.replace(/"/g, '""')}"`;
  },
  literal: (value) => {
    // A backslash escapes the closing quote in some SQL dialects, so it is refused in all of them.
    if (/[\u0000\\]/.test(value)) throw new TemplateError('an SQL literal cannot contain a NUL character or a backslash');
    return `'${value.replace(/'/g, "''")}'`;
  },
  keyword: (value) => {
    if (value.length > 64 || !KEYWORD.test(value)) throw new TemplateError(`"${value.slice(0, 40)}" is not an SQL keyword: letters, digits, underscores and single spaces only, starting with a letter. A number is written with |number`);
    return value;
  },
  // SQL: a number, written as it is, such as the id of a session or a limit.
  number: (value) => {
    if (!/^-?\d{1,18}(\.\d{1,18})?$/.test(value)) throw new TemplateError(`"${value.slice(0, 40)}" is not a number: digits, with an optional sign and an optional decimal part`);
    return value;
  },
};

// What a placeholder without a filter means in each place a template can appear.
const DEFAULT_FILTER = { text: 'raw', path: 'url', header: 'raw', sql: undefined };

export function lookup(context, path) {
  let value = context;
  for (const part of path.replace(/\[([0-9]+)\]/g, '.$1').split('.')) {
    if (value === null || typeof value !== 'object' || !Object.hasOwn(value, part)) {
      throw new TemplateError(`{${path}} has no value here`);
    }
    value = value[part];
  }
  return value;
}

/** Every placeholder of a template string: `[{ path, filter }]`. */
export function placeholders(template) {
  const found = [];
  for (const match of String(template).matchAll(PLACEHOLDER)) {
    if (match[1]) found.push({ path: match[1], filter: match[2] });
  }
  return found;
}

/**
 * The source of an expression, or undefined when the value is not one. An expression is a string
 * that starts with one "=", or, for long ones, an object {"=": ["line", "line", ...]}.
 */
export function expressionSource(value) {
  if (typeof value === 'string') return value.startsWith('=') && !value.startsWith('==') ? value.slice(1) : undefined;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const keys = Object.keys(value);
  if (keys.length !== 1 || keys[0] !== '=') return undefined;
  const lines = value['='];
  if (typeof lines === 'string') return lines;
  if (Array.isArray(lines) && lines.every((line) => typeof line === 'string')) {
    if (/^\s*=(?!=)/.test(lines[0] ?? '')) throw new TemplateError('{"=": [...]} holds the lines of the expression itself: remove the "=" at the start of its first line');
    return lines.join('\n');
  }
  throw new TemplateError('{"=": ...} takes the lines of one expression, as a list of strings');
}

export function isExpression(value) {
  try {
    return expressionSource(value) !== undefined;
  } catch {
    return true; // malformed, and reported when it is compiled or evaluated
  }
}

// Named expressions of a description travel with the context, out of reach of the expressions themselves.
const PRELUDE = Symbol('prelude');

/** Attach a description's named expressions to a context: each becomes a variable `$name`. */
export function withDefinitions(context, definitions) {
  const names = Object.keys(definitions ?? {});
  if (names.length === 0) return context;
  const prelude = names.map((name) => `$${name} := (${expressionSource(definitions[name])});`).join('\n');
  return Object.defineProperty(context, PRELUDE, { value: prelude, enumerable: true, configurable: true, writable: true });
}

/** Give a derived context the named expressions of the context it comes from. */
export function inherit(context, from) {
  return from?.[PRELUDE] ? Object.defineProperty(context, PRELUDE, { value: from[PRELUDE], enumerable: true, configurable: true, writable: true }) : context;
}

function renderTemplate(template, context, mode) {
  const literal = template.startsWith('==') ? template.slice(1) : template;
  return literal.replace(PLACEHOLDER, (whole, path, filter) => {
    if (whole === '{{') return '{';
    if (whole === '}}') return '}';
    const name = filter ?? DEFAULT_FILTER[mode];
    if (!name) throw new TemplateError(`{${path}} needs |ident, |literal, |number or |keyword in SQL`);
    const apply = FILTERS[name];
    if (!apply) throw new TemplateError(`unknown filter |${name}`);
    const value = lookup(context, path);
    if (value === null || typeof value === 'object') {
      if (name === 'json') return apply(value);
      throw new TemplateError(`{${path}} is not text. Use an expression ("=...") to pass structured values`);
    }
    let rendered;
    try {
      rendered = apply(String(value));
    } catch (error) {
      throw new TemplateError(`{${path}}: ${error.message}`);
    }
    if (mode === 'header' && /[\r\n\u0000]/.test(rendered)) throw new TemplateError(`{${path}} would break a header`);
    // Inside a dollar-quoted body no filter protects: a value that carries a delimiter would end the body.
    if (mode === 'sql' && DOLLAR_QUOTE.test(literal) && DOLLAR_QUOTE.test(String(value))) throw new TemplateError(`{${path}} would end a dollar-quoted body`);
    return rendered;
  });
}

const compiled = new Map();
const BUDGET = 'oasi_budget';

/** The functions the expression language brings with it. */
export const BUILTINS = new Set(('sum count max min average string substring substringBefore substringAfter lowercase uppercase length trim pad match contains '
  + 'replace split join formatNumber formatBase formatInteger parseInteger number floor ceil round abs sqrt power random boolean not map zip filter single reduce '
  + 'sift keys lookup append exists spread merge reverse each error assert type sort shuffle distinct base64encode base64decode encodeUrlComponent encodeUrl '
  + 'decodeUrlComponent decodeUrl eval toMillis fromMillis clone now millis').split(' '));
const VARIABLE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Can a value of this name also be read as the variable of the same name? Not when a function has the name. */
export const isVariable = (name) => VARIABLE.test(name) && !BUILTINS.has(name) && !Object.hasOwn(FUNCTIONS, name) && name !== BUDGET;

// An expression comes from a description, which anyone may have written: it gets a budget of time,
// of steps and of depth, so that a loop without end stops the one procedure and not the Authority.
const LIMITS = { seconds: 5, steps: 2_000_000, depth: 400 };
class Budget {
  constructor() {
    this.deadline = Date.now() + LIMITS.seconds * 1000;
    this.steps = 0;
    this.depth = 0;
  }
}
const budgetOf = (environment) => {
  const budget = environment.lookup(BUDGET);
  // An expression can shadow the name, but it cannot make a Budget: anything else ends the evaluation.
  if (!(budget instanceof Budget)) throw new TemplateError(`"${BUDGET}" is reserved`);
  return budget;
};
function onEntry(expression, input, environment) {
  const budget = budgetOf(environment);
  budget.depth += 1;
  budget.steps += 1;
  if (budget.depth > LIMITS.depth) throw new TemplateError('the expression nests too deeply');
  if (budget.steps > LIMITS.steps || Date.now() > budget.deadline) throw new TemplateError(`the expression did not finish within its budget of ${LIMITS.seconds} seconds`);
}
function onExit(expression, input, environment) {
  budgetOf(environment).depth -= 1;
}

export function compile(expression) {
  let program = compiled.get(expression);
  if (!program) {
    try {
      program = jsonata(expression);
    } catch (error) {
      // The commonest slip: a placeholder of a template inside an expression.
      const braces = /\{\s*[A-Za-z_][\w.[\]]*(\|\w+)?\s*\}/.test(String(expression)) ? '. Inside an expression a value is read by its name, as in item.id: {braces} around a name belong to templates' : '';
      throw new TemplateError(`expression "${shown(expression)}" does not parse: ${error.message}${braces}`);
    }
    for (const [name, { signature, run }] of Object.entries(FUNCTIONS)) program.registerFunction(name, run, signature);
    program.assign(Symbol.for('jsonata.__evaluate_entry'), onEntry);
    program.assign(Symbol.for('jsonata.__evaluate_exit'), onExit);
    compiled.set(expression, program);
  }
  return program;
}

const shown = (source) => (source.length > 160 ? `${source.slice(0, 160)}...` : source).replace(/\s+/g, ' ');

/**
 * The values an expression reads from where it is evaluated: `[root, field]` for `root.field...` written
 * at the top of the expression, or after `$$`. Names inside a path belong to the items of that path and
 * are not listed. Used by the static check, so that a misspelt root is an error and not a silent nothing.
 * Every value is also a variable of its own name, which reads the same value wherever it is written:
 * `variables` says which names are values, and those reads are listed too.
 * @param {string} source
 * @param {{has: (name: string) => boolean}} [variables]
 * @returns {Array<[string, string | undefined]>}
 */
export function reads(source, variables = new Set()) {
  const found = [];
  const nameOf = (step) => (step?.type === 'name' ? step.value : undefined);
  const each = (value, top) => {
    if (Array.isArray(value)) for (const item of value) each(item, top);
    else if (value && typeof value === 'object') visit(value, top);
  };
  const visit = (node, top) => {
    if (node.type === 'path') {
      const [first, second, third] = node.steps;
      if (first.type === 'name') {
        if (top) found.push([first.value, nameOf(second)]);
      } else if (first.type === 'variable' && first.value === '$') {
        if (nameOf(second) !== undefined) found.push([second.value, nameOf(third)]);
      } else if (first.type === 'variable' && first.value === '') {
        if (top && nameOf(second) !== undefined) found.push([second.value, nameOf(third)]);
      } else if (first.type === 'variable' && variables.has(first.value)) {
        found.push([first.value, nameOf(second)]);
      } else visit(first, top);
      // Filters of the first step, every later step and what groups the result see the items, not the top.
      for (const key of ['stages', 'predicate', 'group']) each(first[key], false);
      for (const step of node.steps.slice(1)) visit(step, false);
      each(node.group, false);
      return;
    }
    if (node.type === 'name') {
      if (top) found.push([node.value, undefined]);
      return;
    }
    if (node.type === 'variable' && variables.has(node.value)) found.push([node.value, undefined]);
    if (node.type === 'transform') {
      visit(node.pattern, top);
      each(node.update, false);
      each(node.delete, false);
      return;
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'type' || key === 'value' || key === 'position') continue;
      each(value, key === 'stages' || key === 'predicate' || key === 'group' || key === 'terms' ? false : top);
    }
  };
  visit(compile(source).ast(), true);
  return found;
}

/**
 * Names that are written inside a path and are also values of the place: there, "state.id" is read from
 * each item of the path and not from the step's values, which is rarely what was meant. Returns what was
 * written, so that the author can be told to write the variable form.
 */
export function shadowed(source, roots) {
  const found = new Set();
  const each = (value, top) => {
    if (Array.isArray(value)) for (const item of value) each(item, top);
    else if (value && typeof value === 'object') visit(value, top);
  };
  const visit = (node, top) => {
    if (node.type === 'path') {
      const [first, second] = node.steps;
      if (!top && first.type === 'name' && roots.has(first.value)) {
        if (second?.type === 'name') found.add(`${first.value}.${second.value}`);
        else if (node.steps.length === 1 && (first.value === 'item' || first.value === 'index')) found.add(first.value);
      }
      for (const key of ['stages', 'predicate', 'group']) each(first[key], false);
      if (first.type !== 'name' && first.type !== 'variable') visit(first, top);
      for (const step of node.steps.slice(1)) visit(step, false);
      each(node.group, false);
      return;
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'type' || key === 'value' || key === 'position') continue;
      each(value, key === 'stages' || key === 'predicate' || key === 'group' || key === 'terms' ? false : top);
    }
  };
  visit(compile(source).ast(), true);
  return [...found];
}

/** The functions an expression calls by name, and the names it gives to values of its own. */
export function calls(source) {
  const called = new Set();
  const bound = new Set();
  const visit = (node) => {
    if (Array.isArray(node)) return node.forEach(visit);
    if (!node || typeof node !== 'object') return undefined;
    if ((node.type === 'function' || node.type === 'partial') && node.procedure?.type === 'variable') called.add(node.procedure.value);
    if (node.type === 'bind' && node.lhs?.type === 'variable') bound.add(node.lhs.value);
    if (node.type === 'lambda') for (const argument of node.arguments ?? []) if (argument.type === 'variable') bound.add(argument.value);
    for (const [key, value] of Object.entries(node)) if (key !== 'type' && key !== 'value' && key !== 'position') visit(value);
    return undefined;
  };
  visit(compile(source).ast());
  return { called: [...called], bound };
}

// One-way functions: what they are given cannot be read back from what they return.
const ONE_WAY = { hmac: 'all', sha256: 'all', hash: 'all', pbkdf2: 'all', jwt: [1], jwtClaims: 'all' };

/**
 * Does an expression read something secret, in a way that could carry it out? `secret(root, field)`
 * says which values are secret, `variables` names the variables that hold one. What goes into a one-way
 * function is clean: the key of `$jwt`, everything given to `$hmac`, `$sha256`, `$hash` and `$pbkdf2`. Reading
 * the whole context counts as reading everything in it.
 * @returns {string | undefined} What is read, in words, or nothing.
 */
export function readsSecret(source, secret, variables = new Set()) {
  let found;
  const mark = (what) => {
    found ??= what;
  };
  const nameOf = (step) => (step?.type === 'name' ? step.value : undefined);
  const value = (root, field) => {
    if (secret(root, field)) mark(field === undefined ? root : `${root}.${field}`);
  };
  const each = (item, top) => {
    if (Array.isArray(item)) for (const one of item) each(one, top);
    else if (item && typeof item === 'object') visit(item, top);
  };
  const visit = (node, top) => {
    if (found) return;
    if (node.type === 'path') {
      const [first, second, third] = node.steps;
      if (first.type === 'name') {
        if (top) value(first.value, nameOf(second));
      } else if (first.type === 'variable' && (first.value === '$' || (first.value === '' && top))) {
        if (nameOf(second) === undefined) mark('the whole context');
        else value(second.value, nameOf(third));
      } else if (first.type === 'variable' && first.value !== '' && first.value !== '$') {
        // A value read as the variable of its own name, or a named expression that carries a secret.
        if (variables.has(first.value)) mark(`the named expression ${first.value}`);
        else value(first.value, nameOf(second));
      } else if ((first.type === 'wildcard' || first.type === 'descendant') && top) mark('the whole context');
      else visit(first, top);
      for (const key of ['stages', 'predicate', 'group']) each(first[key], false);
      for (const step of node.steps.slice(1)) visit(step, false);
      each(node.group, false);
      return;
    }
    if (node.type === 'name') {
      if (top) value(node.value, undefined);
      return;
    }
    if (node.type === 'variable') {
      if (node.value === '$' || (node.value === '' && top)) mark('the whole context');
      else if (variables.has(node.value)) mark(`the named expression ${node.value}`);
      else if (node.value !== '') value(node.value, undefined);
      return;
    }
    if ((node.type === 'wildcard' || node.type === 'descendant') && top) return mark('the whole context');
    if ((node.type === 'function' || node.type === 'partial') && node.procedure?.type === 'variable' && Object.hasOwn(ONE_WAY, node.procedure.value)) {
      const clean = ONE_WAY[node.procedure.value];
      if (clean !== 'all') node.arguments.forEach((argument, index) => !clean.includes(index) && visit(argument, top));
      return;
    }
    if (node.type === 'transform') {
      visit(node.pattern, top);
      each(node.update, false);
      each(node.delete, false);
      return;
    }
    for (const [key, item] of Object.entries(node)) {
      if (key === 'type' || key === 'value' || key === 'position') continue;
      each(item, key === 'stages' || key === 'predicate' || key === 'group' || key === 'terms' ? false : top);
    }
  };
  visit(compile(source).ast(), true);
  return found;
}

export async function evaluate(expression, context) {
  const source = expressionSource(expression);
  if (source === undefined) throw new TemplateError(`"${String(expression).slice(0, 60)}" is not an expression: start it with "="`);
  const prelude = context?.[PRELUDE];
  // Every value of the place is also a variable of its own name: inside a path, where a bare name
  // belongs to the items, the variable still reads the step's own value.
  const bindings = { [BUDGET]: new Budget() };
  for (const [name, value] of Object.entries(context ?? {})) if (isVariable(name)) bindings[name] = value;
  try {
    return await compile(prelude ? `(\n${prelude}\n(${source})\n)` : source).evaluate(context, bindings);
  } catch (error) {
    if (error instanceof TemplateError) throw new TemplateError(error.message.replace(prelude ?? '\u0000', ''));
    throw new TemplateError(`expression "${shown(source)}" failed: ${error.message}`);
  }
}

/**
 * Render any JSON value: strings are templates or expressions, containers are rendered member by member.
 * @param {'text'|'path'|'header'|'sql'} [mode] decides how placeholders are encoded
 */
export async function render(value, context, mode = 'text') {
  if (isExpression(value)) {
    const result = await evaluate(value, context);
    if (result === undefined) throw new TemplateError(`expression "${shown(expressionSource(value))}" has no value here`);
    return result;
  }
  if (typeof value === 'string') return renderTemplate(value, context, mode);
  if (Array.isArray(value)) return Promise.all(value.map((item) => render(item, context, mode)));
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const [key, member] of Object.entries(value)) out[key] = await render(member, context, mode);
    return out;
  }
  return value;
}

/** An expression or template that must yield a list. JSONata returns a lone match bare, so wrap it. */
export async function renderList(value, context) {
  if (value === undefined) return [];
  if (isExpression(value)) {
    const result = await evaluate(value, context);
    if (result === undefined || result === null) return [];
    return Array.isArray(result) ? [...result] : [result];
  }
  const rendered = await render(value, context);
  return Array.isArray(rendered) ? rendered : [rendered];
}
