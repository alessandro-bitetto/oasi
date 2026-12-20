// What an owner reads before trusting a description with an account: taken from the description and
// from nothing else, so that it can be shown before anything runs.

import { checkDescription } from './check.js';

const ACTIONS_BY_HAND = ['manual', 'redirect'];

/**
 * The facts of a description that matter to the person who connects it.
 * @param {object} description
 * @returns {{
 *   name: string, service: string, summary?: string, documentation?: string, errors: string[], warnings: string[],
 *   permissions: {id: string, description: string, parameters: string[]}[],
 *   requires?: string, origins: string[], inputs: {name: string, description?: string, secret: boolean, optional: boolean}[],
 *   observation: string, expiry: string, removal: string, backstop?: number, limits: object, credential?: string,
 *   baseline: {entitlement: string, description?: string}[], caveats: string[], rules: string[],
 *   byHand: {procedure: string, step: string, kind: string, title?: string}[], safeProbes: {permission: string, note?: string}[],
 * }}
 */
export function review(description) {
  const { errors, warnings } = checkDescription(description);
  const list = (value) => (Array.isArray(value) ? value : []);
  const object = (value) => (value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {});
  const connection = object(description?.connection);
  const guarantees = object(description?.guarantees);
  const procedures = object(description?.procedures);
  const observes = list(procedures.observe).length > 0;
  const probes = list(description?.permissions).some((permission) => permission?.probe);
  const byHand = [];
  for (const [procedure, steps] of [['connection.session', connection.session], ...Object.entries(procedures)]) {
    for (const step of list(steps)) {
      const kind = ACTIONS_BY_HAND.find((action) => step?.[action] !== undefined);
      if (kind) byHand.push({ procedure, step: step.id, kind, title: step[kind]?.title });
    }
  }
  return {
    name: description?.name ?? description?.service,
    service: description?.service,
    summary: description?.summary,
    documentation: description?.documentation,
    errors,
    warnings,
    permissions: list(description?.permissions).map((permission) => ({ id: permission?.id, description: permission?.description, parameters: Object.keys(object(permission?.parameters)) })),
    requires: connection.requires,
    origins: list(connection.origins),
    inputs: Object.entries(object(connection.inputs)).map(([name, input]) => ({ name, description: input?.description, secret: input?.secret === true, optional: input?.optional === true })),
    // What a description promises when it says nothing: the strongest check it provides, and the Authority ending the access.
    observation: guarantees.observation ?? (observes ? 'service' : probes ? 'probes' : 'none'),
    expiry: guarantees.expiry ?? 'authority',
    removal: guarantees.removal ?? 'immediate',
    backstop: guarantees.backstop,
    limits: object(description?.limits),
    credential: description?.credential?.type,
    baseline: list(description?.baseline).map((entry) => ({ entitlement: entry?.entitlement, description: entry?.description })),
    caveats: list(description?.caveats),
    rules: list(description?.rules).map((rule) => rule?.message),
    byHand,
    safeProbes: list(description?.permissions).filter((permission) => permission?.probe?.safe === true).map((permission) => ({ permission: permission.id, note: permission.probe.note })),
    // Which permissions are tried with the credential itself, and which are not.
    probed: list(description?.permissions).filter((permission) => permission?.probe).map((permission) => permission.id),
    unprobed: list(description?.permissions).filter((permission) => permission && !permission.probe).map((permission) => permission.id),
  };
}

const OBSERVATION = {
  service: 'The service itself is asked what each new identity can do, and the answer must be exactly what was approved.',
  probes: 'The credential is tried: what was approved must work, and the other permissions must be refused. The service is not asked what it gave.',
  none: 'Nothing is checked. A grant is as good as the promise of the service.',
};
const EXPIRY = {
  service: 'The service ends the access by itself at the deadline.',
  authority: 'The Authority ends the access at the deadline. If it is not running then, the access lasts until it is.',
  owner: 'Nothing ends the access by itself. At the deadline you are asked to remove it by hand, and it lasts until you have.',
};
const REMOVAL = {
  immediate: 'An access can be ended at any time.',
  expiry: 'An access cannot be ended before its time: once given, it lasts until the deadline.',
  owner: 'Ending an access takes you, by hand.',
};

/** The review as lines of text, for a terminal. */
export function reviewText(description) {
  const facts = review(description);
  const lines = [];
  const say = (text = '') => lines.push(text);
  const span = (seconds) => (seconds % 86400 === 0 ? `${seconds / 86400} days` : seconds % 3600 === 0 ? `${seconds / 3600} hours` : seconds % 60 === 0 ? `${seconds / 60} minutes` : `${seconds} seconds`);
  say(`${facts.name}${facts.summary ? `: ${facts.summary}` : ''}`);
  if (facts.documentation) say(`Written from: ${facts.documentation}`);
  say();
  say('It needs from you');
  say(`  ${facts.requires ?? '(the description does not say which rights the connecting account needs)'}`);
  for (const input of facts.inputs) {
    say(`  - ${input.name}${input.optional ? ' (optional)' : ''}: ${input.description ?? ''}${input.secret ? '' : '  [not marked secret: clients may be shown this value]'}`);
  }
  say(`  Your values are sent only to: ${facts.origins.join(', ') || '(no origin)'}`);
  say();
  say('Clients could ask for');
  for (const permission of facts.permissions) say(`  - ${permission.id}${permission.parameters.length ? ` (${permission.parameters.join(', ')})` : ''}: ${permission.description ?? ''}`);
  for (const rule of facts.rules) say(`  Rule: ${rule}`);
  say();
  say('How a grant is checked and ended');
  say(`  ${OBSERVATION[facts.observation] ?? facts.observation}`);
  if (facts.probed.length && facts.unprobed.length) say(`  Tried with the credential itself: ${facts.probed.join(', ')}. Not tried, for want of a probe: ${facts.unprobed.join(', ')}.`);
  else if (facts.unprobed.length && facts.observation === 'service') say('  No permission is tried with the credential itself: the check rests on what the service reports.');
  say(`  ${EXPIRY[facts.expiry] ?? facts.expiry}${facts.backstop !== undefined ? ` The service ends it too, at most ${span(facts.backstop)} later.` : ''}`);
  say(`  ${REMOVAL[facts.removal] ?? facts.removal}`);
  if (facts.limits.min_ttl !== undefined || facts.limits.max_ttl !== undefined) {
    say(`  A grant lasts ${facts.limits.min_ttl !== undefined ? `at least ${span(facts.limits.min_ttl)}` : ''}${facts.limits.min_ttl !== undefined && facts.limits.max_ttl !== undefined ? ' and ' : ''}${facts.limits.max_ttl !== undefined ? `at most ${span(facts.limits.max_ttl)}` : ''}.`);
  }
  if (facts.baseline.length) {
    say();
    say('Every identity at the service has anyway');
    for (const entry of facts.baseline) say(`  - ${entry.entitlement}${entry.description ? `: ${entry.description}` : ''}`);
  }
  if (facts.caveats.length) {
    say();
    say('Caveats');
    for (const caveat of facts.caveats) say(`  - ${caveat}`);
  }
  if (facts.byHand.length) {
    say();
    say('Steps that need you');
    for (const step of facts.byHand) say(`  - ${step.procedure}, ${step.step}: ${step.kind === 'manual' ? 'something you do by hand' : 'a page of the service you agree on'}${step.title ? ` (${step.title})` : ''}`);
  }
  if (facts.safeProbes.length) {
    say();
    say('Probes that are not plain reads, and why the description says they change nothing');
    for (const probe of facts.safeProbes) say(`  - ${probe.permission}: ${probe.note ?? '(no reason given)'}`);
  }
  say();
  for (const warning of facts.warnings) say(`! ${warning}`);
  for (const error of facts.errors) say(`✗ ${error}`);
  say(facts.errors.length ? 'The description is not valid: nothing can be run with it.' : 'The description is valid. Whether it works at your account is what the acceptance test shows: oasi description test');
  return lines.join('\n');
}
