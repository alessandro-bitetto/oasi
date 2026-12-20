#!/usr/bin/env node
// The judge of the suite. It reads what an agent delivered for one test and decides, without the
// agent's word and without any account, whether the integration it proposed holds together.
//
//   node trials/suite/verify.js <tests.json> [--out <results.json>]
//
// tests.json is a list of { "test": "...", "service": "...", "attempt": 1, "folder": "..." }.
// A folder holds description.json, rehearsal.json and report.json.

import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { checkDescription, rehearseDescription, review } from '../../src/description/index.js';
import { SQL_PROTOCOLS } from '../../src/node/sql.js';
import { COMMAND_PROTOCOLS } from '../../src/node/command.js';

const VERDICTS = ['expressible', 'expressible with caveats', 'only with steps by hand', 'not expressible'];

async function json(path) {
  let text;
  try {
    text = await readFile(path, 'utf8');
  } catch {
    return { missing: true };
  }
  try {
    return { value: JSON.parse(text) };
  } catch (error) {
    return { broken: error.message };
  }
}

/** How much of a grant needs a person, from the description alone. */
function automation(description) {
  const kinds = (steps) => (Array.isArray(steps) ? steps : []).map((step) => (step?.manual !== undefined ? 'manual' : step?.redirect !== undefined ? 'redirect' : undefined)).filter(Boolean);
  const grant = [...kinds(description.connection?.session), ...kinds(description.procedures?.grant), ...kinds(description.procedures?.renew)];
  const revoke = kinds(description.procedures?.revoke);
  if (grant.includes('manual')) return 'by hand';
  if (grant.includes('redirect')) return 'consent on a page';
  if (revoke.length) return 'removal by hand';
  return 'automatic';
}

export async function judge(folder) {
  const failures = [];
  const facts = {};
  const [description, rehearsal, report] = await Promise.all(['description.json', 'rehearsal.json', 'report.json'].map((name) => json(join(folder, name))));
  for (const [name, file] of [['description.json', description], ['rehearsal.json', rehearsal]]) {
    if (file.missing) failures.push(`${name} was not delivered`);
    else if (file.broken) failures.push(`${name} is not JSON: ${file.broken}`);
    else if (!file.value || typeof file.value !== 'object' || Array.isArray(file.value)) failures.push(`${name} must be a JSON object`);
  }
  if (report.value && typeof report.value === 'object' && !Array.isArray(report.value)) {
    const said = report.value;
    facts.report = {
      result: said.result,
      verdict: VERDICTS.includes(said.verdict) ? said.verdict : undefined,
      easy: Number.isInteger(said.easy) && said.easy >= 1 && said.easy <= 5 ? said.easy : undefined,
      documentation: said.documentation,
      prior_knowledge: said.prior_knowledge,
      mechanism: typeof said.mechanism === 'string' ? said.mechanism : undefined,
      hardest: typeof said.hardest === 'string' ? said.hardest : undefined,
      specification_unclear: Array.isArray(said.specification_unclear) ? said.specification_unclear.map(String) : [],
      format_gaps: Array.isArray(said.format_gaps) ? said.format_gaps.map(String) : [],
      tool_problems: Array.isArray(said.tool_problems) ? said.tool_problems.map(String) : [],
    };
  } else facts.report = { missing: true };

  if (failures.length === 0) {
    const document = description.value;
    const { errors, warnings } = checkDescription(document);
    facts.warnings = warnings.length;
    if (errors.length) failures.push(`static check: ${errors.join('; ')}`);
    else {
      const seen = review(document);
      const members = document.credential?.type === 'set' ? document.credential.credentials.map((member) => member.type) : [document.credential?.type];
      const steps = [
        ...Object.values(document.procedures ?? {}),
        document.connection?.check, document.connection?.session, document.connection?.session_end,
      ].filter(Array.isArray).flat();
      const actions = [...steps, ...document.permissions.map((permission) => permission.probe)];
      Object.assign(facts, {
        name: document.name,
        permissions: document.permissions.length,
        probes: document.permissions.filter((permission) => permission.probe).length,
        credential: [...new Set(members)].sort().join('+'),
        observation: seen.observation,
        expiry: seen.expiry,
        removal: seen.removal,
        automation: automation(document),
        steps: steps.length,
        sql: actions.some((action) => action?.sql !== undefined),
        command: actions.some((action) => action?.command !== undefined),
        documents: Array.isArray(document.provenance?.documents) ? document.provenance.documents.filter((page) => typeof page === 'string' && /^https?:\/\/[^/\s]+/i.test(page)).length : 0,
        unverified: Array.isArray(document.provenance?.unverified) ? document.provenance.unverified.length : 0,
        caveats: Array.isArray(document.caveats) ? document.caveats.length : 0,
      });
      // SQL steps and commands need a driver: an integration the reference Authority cannot run is not usable yet.
      if (facts.sql || facts.command) {
        // Where an origin comes from an input of the owner, the value of the rehearsal says what kind of server is meant.
        const given = rehearsal.value?.connection ?? {};
        const filled = (origin) => String(origin).replace(/\{connection\.([A-Za-z0-9_]+)(\|[^}]*)?\}/g, (whole, name) => (typeof given[name] === 'string' ? given[name] : whole));
        const schemes = [...new Set((document.connection?.origins ?? []).map((origin) => /^([a-z][a-z0-9+.-]*):\/\//i.exec(filled(origin))?.[1]?.toLowerCase()).filter((scheme) => scheme && !['http', 'https'].includes(scheme)))];
        facts.sql_schemes = schemes;
        const drivers = [...(facts.sql ? SQL_PROTOCOLS : []), ...(facts.command ? COMMAND_PROTOCOLS : [])];
        const without = schemes.filter((scheme) => !drivers.includes(`${scheme}:`));
        if (without.length) failures.push(`the reference Authority has no ${facts.sql && !facts.command ? 'SQL driver' : facts.command && !facts.sql ? 'driver for commands' : 'driver'} for ${without.join(', ')}: this integration could not be run`);
        if (schemes.length === 0) failures.push('the description has steps that need a driver, and none of connection.origins says over which protocol: this integration could not be run');
      }
      // An integration written from documentation names the pages it was written from.
      if (facts.documents === 0) failures.push('provenance.documents names no page: the description does not say what it was written from');
      if (rehearsal.value) {
        let outcome;
        try {
          outcome = await rehearseDescription({ description: document, rehearsal: rehearsal.value });
        } catch (error) {
          failures.push(`the rehearsal could not run: ${error.message}`);
        }
        if (outcome) {
          Object.assign(facts, { scenarios: outcome.scenarios, calls: outcome.calls, rehearsed_observation: outcome.level });
          for (const check of outcome.checks.filter((entry) => !entry.ok)) failures.push(`${check.name}: ${String(check.detail ?? '').slice(0, 600)}`);
        }
      }
    }
  }
  return { green: failures.length === 0, failures, facts };
}

async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { out: { type: 'string' } } });
  if (!positionals[0]) throw new Error('usage: node trials/suite/verify.js <tests.json> [--out <results.json>]');
  const tests = JSON.parse(await readFile(positionals[0], 'utf8'));
  if (!Array.isArray(tests) || !tests.length) throw new Error('expected a non-empty list of tests');
  const results = [];
  const seen = new Set();
  const folders = new Set();
  for (const entry of tests) {
    const key = `${entry.service}#${entry.attempt}`;
    if (!entry.service || ![1, 2, 3].includes(entry.attempt) || !entry.folder) throw new Error(`invalid test: ${key}`);
    if (seen.has(key) || folders.has(entry.folder)) throw new Error(`repeated test or folder: ${key}`);
    seen.add(key);
    folders.add(entry.folder);
    results.push({ ...entry, ...(await judge(entry.folder)) });
  }

  // Three agents worked on each service without seeing each other. A protocol is reliable when they
  // end in the same place: all green, and with the same answer to "does this need a person".
  const byService = new Map();
  for (const result of results) byService.set(result.service, [...(byService.get(result.service) ?? []), result]);
  const services = [...byService.entries()].map(([service, runs]) => {
    const greens = runs.filter((run) => run.green);
    const kinds = [...new Set(greens.map((run) => run.facts.automation))];
    return {
      service,
      runs: runs.length,
      green: greens.length,
      agree_on_automation: runs.length === 3 && greens.length === runs.length && kinds.length === 1,
      automation: kinds,
      credential: [...new Set(greens.map((run) => run.facts.credential))],
      observation: [...new Set(greens.map((run) => run.facts.rehearsed_observation))],
      expiry: [...new Set(greens.map((run) => run.facts.expiry))],
    };
  });
  const summary = {
    tests: results.length,
    green: results.filter((result) => result.green).length,
    services: services.length,
    services_all_green: services.filter((service) => service.green === 3).length,
    services_agreeing: services.filter((service) => service.agree_on_automation).length,
  };
  if (values.out) await writeFile(values.out, `${JSON.stringify({ summary, services, results }, null, 1)}\n`);
  for (const result of results) {
    console.log(`${result.green ? '✓' : '✗'} ${result.test}${result.green ? ` (${result.facts.automation}, ${result.facts.credential}, observed by ${result.facts.rehearsed_observation})` : `: ${result.failures[0]?.slice(0, 260)}${result.failures.length > 1 ? ` (+${result.failures.length - 1})` : ''}`}`);
  }
  console.log(`\n${summary.green} of ${summary.tests} tests green. ${summary.services_all_green} of ${summary.services} services green in every run, ${summary.services_agreeing} with the same answer on what needs a person.`);
  return summary.green === summary.tests ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((code) => process.exit(code), (error) => {
    console.error(error.message);
    process.exit(2);
  });
}
