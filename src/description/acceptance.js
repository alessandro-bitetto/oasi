// Live acceptance test of a service description against a real account of the service.
// It decides mechanically whether a description can be trusted to grant exactly what is asked:
// each permission is granted alone, checked, removed, and every extra permission must be noticed.

import { randomId } from '../jose.js';
import { checkAgainstDescription } from '../messages.js';
import { checkDescription } from './check.js';
import { describedService, GrantMismatch } from './service.js';
import { runProbe } from './run.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const answers = (results) => [...new Set(results.map((result) => result.status))].join(', ');

/**
 * @param {object} options
 * @param {object} options.description
 * @param {Record<string, string>} options.connection Values for connection.inputs.
 * @param {string[]} [options.baseline] Entitlements this installation gives every identity.
 * @param {Record<string, string>} options.parameters Values for permission parameters that exist in the test account.
 * @param {Record<string, string>} [options.outside] Parameter values of resources the grants must NOT reach.
 * @param {number} [options.expiry] When set, also grant for this many seconds and check that the access ends by itself.
 * @param {'all'|'ring'} [options.pairs] Which pairs of permissions the excess check covers. Default: all up to 30 pairs.
 * @param {object} [options.runtime] fetch, sql, ask, log: passed to the bridge.
 * @returns {Promise<{ok: boolean, level: string, checks: {name: string, ok: boolean, detail?: string, skipped?: boolean}[]}>}
 */
export async function testDescription({ description, connection, baseline, parameters = {}, outside = {}, expiry, pairs, runtime = {} }) {
  const checks = [];
  const record = (name, ok, detail) => {
    checks.push(detail ? { name, ok, detail } : { name, ok });
    return ok;
  };
  // Something the test did not try. It never counts as passed in what is shown.
  const skip = (name, detail) => checks.push({ name, ok: true, skipped: true, detail });
  // What a failed grant could not remove after itself. It is tried once more when the test ends.
  const leftovers = [];
  const finish = async (level = 'none') => {
    for (const left of leftovers.splice(0)) {
      // A failed attempt's state may contain the very secret its checks rejected.
      // Reports go back to proposers, so only name the identity generated here.
      const identity = left.state.grant.name;
      try {
        await left.service.revoke({ request: left.request, state: left.state });
        checks.push({ name: 'warning', ok: true, detail: `a grant that failed could not remove what it had created. A second try at the end of the test removed it. An Authority does the same, later and until it goes through` });
      } catch (error) {
        checks.push({ name: 'left at the service', ok: false, detail: `a grant that failed could not remove what it had created, and a second try at the end of the test failed too: ${error.message}. Remove the identity named ${identity} by hand at the service.` });
      }
    }
    // The same access nobody asked for, at every grant that failed: the service gives it to every
    // identity, and the description does not say so yet.
    const extra = checks
      .filter((check) => !check.ok && /^grant /.test(check.name) && check.detail)
      .map((check) => /the service gave more than was asked: ([^.]*)/.exec(check.detail)?.[1].split(', ') ?? []);
    const everywhere = extra.length >= 2 ? extra[0].filter((entitlement) => extra.every((list) => list.includes(entitlement))) : [];
    if (everywhere.length) {
      checks.push({ name: 'warning', ok: true, detail: `every grant came back with ${everywhere.join(', ')}. If this service gives it to every identity, whatever was asked, the description says so in "baseline" (section 7.2), or its observation leaves out what is not access` });
    }
    // A grant that went through and an observation that then read nothing: the calls worked and
    // showed nothing, which is rarely the service refusing and usually the read looking elsewhere.
    if (checks.some((check) => !check.ok && /^grant /.test(check.name) && /The observation read nothing at all/.test(check.detail ?? ''))) {
      checks.push({ name: 'warning', ok: true, detail: 'the observation read nothing at all after a grant whose calls succeeded. The usual causes: the account of the connection may not read what other identities hold, and the right to do so belongs in "connection.requires"; the read asks for the identity under another name or spelling than the service keeps; or the service needs a moment, which is "limits.settle" (section 7.4). "--verbose" shows what the service answered to each read' });
    }
    return { ok: checks.every((check) => check.ok), level, checks };
  };
  const note = (text) => runtime.log?.({ note: text });
  // Some probes are asked on purpose after the end, or about a permission that was slipped in: the
  // trace says so, because their answers are meant to differ from what a live grant expects.
  let meant;
  const log = runtime.log && ((event) => runtime.log(event.probe && meant ? { ...event, meant } : event));
  const during = async (what, work) => {
    meant = what;
    try {
      return await work();
    } finally {
      meant = undefined;
    }
  };

  const { errors, warnings } = checkDescription(description);
  record('static checks', errors.length === 0, errors.join('; ') || undefined);
  for (const warning of warnings) checks.push({ name: 'warning', ok: true, detail: warning });
  if (errors.length) return finish();

  // A session can be kept open across the deadline, to see whether expiry reaches sessions already open.
  const held = new Map();
  const hold = { on: false };
  const heldDriver = (kind) => runtime[kind] && (async (url, options) => {
    if (!hold.on) return runtime[kind](url, options);
    const key = `${kind} ${url}`;
    if (!held.has(key)) held.set(key, await runtime[kind](url, options));
    return { ...held.get(key), end: async () => {} };
  });

  let service;
  try {
    service = await describedService({ description, connection, baseline, ...runtime, sql: heldDriver('sql'), command: heldDriver('command'), log });
    const grant = service.grant.bind(service);
    const tested = service;
    service.grant = async (input) => {
      try {
        return await grant(input);
      } catch (error) {
        if (error?.leftover) leftovers.push({ service: tested, request: input.request, state: error.leftover });
        throw error;
      }
    };
    await service.check();
    record('connection', true);
  } catch (error) {
    record('connection', false, error.message);
    return finish();
  }

  const usable = description.permissions.filter((permission) =>
    Object.entries(permission.parameters ?? {}).every(([name, rule]) => rule.optional || name in parameters),
  );
  const untested = description.permissions.filter((permission) => !usable.includes(permission));
  if (untested.length) record('every permission can be tested', false, `no test value for the parameters of: ${untested.map((p) => p.id).join(', ')}`);
  if (usable.length === 0) return finish();

  const ask = (permission, values = parameters) => ({
    id: permission.id,
    parameters: Object.fromEntries(Object.keys(permission.parameters ?? {}).filter((name) => name in values).map((name) => [name, values[name]])),
  });
  // Test grants last fifteen minutes, or as near to that as the limits of the service allow.
  const { min_ttl: least = 1, max_ttl: most = Infinity } = description.limits ?? {};
  const life = Math.min(Math.max(900, least), most);
  const request = (permissions, ttl = life) => ({ purpose: 'OASI description test', subject: { name: 'oasi-description-test' }, ttl, permissions });
  const until = (seconds) => Math.floor(Date.now() / 1000) + seconds;
  const endsOnlyByItself = description.guarantees?.removal === 'expiry';
  // What a failed removal leaves behind, so that somebody can remove it by hand.
  const left = (granted) => `Still at the service: the identity named ${granted.state?.grant?.name}${Object.keys(granted.state?.state ?? {}).length ? `, saved as ${JSON.stringify(granted.state.state)}` : ''}`;

  // The test values are requests like any other: they must fit the description before anything is sent.
  try {
    for (const permission of usable) {
      checkAgainstDescription({ permissions: [ask(permission)] }, service.description);
      if (Object.keys(permission.parameters ?? {}).some((name) => name in outside)) {
        checkAgainstDescription({ permissions: [ask(permission, { ...parameters, ...outside })] }, service.description);
      }
    }
    record('test values fit the description', true);
  } catch (error) {
    record('test values fit the description', false, error.message);
    return finish();
  }

  let level = 'service';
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

  // The access of a removed grant must be gone. Returns how that was seen, or the problem.
  // Where a change takes a while to be in force, the look is repeated for as long as the description says.
  // The description says that the service itself reports what an identity can do.
  const claimsService = Boolean(description.procedures.observe?.length) && (description.guarantees?.observation ?? 'service') === 'service';

  const gone = async (granted) => {
    const until = Date.now() + service.settle * 1000;
    for (let pause = 1000; ; pause = Math.min(pause * 2, 15000)) {
      const outcome = await during('gone', () => goneNow(granted));
      const left = until - Date.now();
      if (!outcome.problem || left <= 0) return outcome;
      // The last look is taken when the time is over, not before it.
      await sleep(Math.min(pause, left));
    }
  };
  const goneNow = async (granted) => {
    const seen = [];
    try {
      const results = await service.probe({ request: request([granted.asked].flat()), state: granted.state, credential: granted.credential, afterRemoval: true });
      // Asked as if the grant were alive: an answer that is still "allowed" means the access is not gone.
      const alive = results.filter((result) => result.ok);
      if (alive.length) return { problem: `the old credential still works: ${alive.map((result) => `${result.permission} answered ${result.status}`).join(', ')}. If the service takes a while to forget a credential it has removed, say how long in "limits.settle", and say it in "caveats"` };
      if (results.some((result) => result.unavailable)) return { problem: `cannot confirm removal: the service was unavailable (${answers(results)})` };
      if (results.length) seen.push(`the old credential answered ${answers(results)}`);
    } catch (error) {
      return { problem: `cannot confirm removal: ${error.message}` };
    }
    if (description.procedures.observe) {
      try {
        // What every identity has is not access of this grant: the baseline may be all that is left.
        const left = await service.observe({ request: request([granted.asked].flat()), state: granted.state, credential: granted.credential, beyondBaseline: true });
        if (left.length) return { problem: `the service still shows ${left.join(', ')}` };
        seen.push('the service shows nothing for it');
      } catch (error) {
        if (!error.answered) return { problem: `cannot confirm removal: ${error.message}` };
        seen.push('observe can no longer read it');
      }
    }
    if (seen.length) return { detail: seen.join(', ') };
    // Where the owner removes by hand at a service the Authority cannot read, their word is all there is,
    // and the description says so with observation "none".
    const handed = (description.procedures.revoke ?? []).some((step) => step.manual !== undefined || step.redirect !== undefined);
    if (handed) return { detail: 'the owner removed it by hand, and nothing at the service can be read: the removal rests on the owner\'s word' };
    return { problem: 'nothing can show that the access is gone: add a probe or an observe procedure' };
  };

  // A removal that could not be confirmed is run again, so a second one must find nothing to do and not fail.
  // Where the owner removes by hand, they are not asked twice.
  const byHand = (description.procedures.revoke ?? []).some((step) => step.manual !== undefined || step.redirect !== undefined);
  const again = async (name, id, asked, state) => {
    if (byHand) return;
    try {
      await service.revoke({ id, request: request([asked].flat()), state });
      record(`${name} again`, true, 'a second removal found nothing to do and did not fail');
    } catch (error) {
      record(`${name} again`, false, `${error.message}. An Authority repeats a removal it could not confirm: revoke must also succeed when what the grant created is already gone, so accept the answer the service gives for that`);
    }
  };

  const alone = new Set();
  for (const permission of usable) {
    const asked = ask(permission);
    const id = randomId();
    let granted;
    note(`grant ${permission.id} alone`);
    try {
      const result = await service.grant({ id, request: request([asked]), expires: until(life) });
      granted = { ...result, asked };
      weaker(result.evidence.observation);
      alone.add(permission.id);
      record(`grant ${permission.id}`, true, evidenceText(result.evidence));
    } catch (error) {
      record(`grant ${permission.id}`, false, error.message);
      continue;
    }

    try {
      const removal = await service.revoke({ id, request: request([asked]), state: granted.state });
      if (removal?.removed === 'expiry') {
        skip(`revoke ${permission.id}`, 'the service cannot end this access early: it ends by itself at the deadline');
        continue;
      }
      const outcome = await gone(granted);
      record(`revoke ${permission.id}`, !outcome.problem, outcome.problem ?? outcome.detail);
      if (!outcome.problem) await again(`revoke ${permission.id}`, id, asked, granted.state);
    } catch (error) {
      record(`revoke ${permission.id}`, false, `${error.message}. ${left(granted)}`);
    }
  }

  // A credential that ends before its grant is replaced by procedures.renew: the replacement is tried too.
  if (service.renew) {
    const permission = usable.find((candidate) => alone.has(candidate.id));
    if (!permission) record('renew', false, 'not tried: no permission could be granted alone');
    else {
      const asked = ask(permission);
      const id = randomId();
      note(`renew: ${permission.id} is granted, then its credential is replaced`);
      let current;
      try {
        current = await service.grant({ id, request: request([asked]), expires: until(life) });
        const renewed = await service.renew({ id, request: request([asked]), state: current.state });
        const fresh = JSON.stringify(renewed.credential) !== JSON.stringify(current.credential);
        current = { ...current, ...renewed };
        record('renew', true, `${fresh ? 'a new credential was issued' : 'the credential was confirmed as it was'}, ${evidenceText(renewed.evidence)}`);
      } catch (error) {
        record('renew', false, error.message);
      }
      if (current) {
        try {
          const removal = await service.revoke({ id, request: request([asked]), state: current.state });
          if (removal?.removed !== 'expiry') {
            const outcome = await gone({ ...current, asked });
            if (outcome.problem) record('revoke after renew', false, outcome.problem);
          }
        } catch (error) {
          record('remove the grant made for the renew check', false, `${error.message}. ${left(current)}`);
        }
      }
    }
  }

  // Scope: a grant for one resource must be refused on another resource of the same kind, for every permission.
  for (const permission of usable) {
    const names = Object.keys(permission.parameters ?? {}).filter((name) => name in outside);
    if (names.length === 0 || !alone.has(permission.id)) continue;
    const where = names.map((name) => `${name}=${outside[name]}`).join(', ');
    // Without a probe of its own, what the permission itself allows is not tried elsewhere: the line says so.
    const borrowed = permission.probe ? '' : `. ${permission.id} has no probe of its own: this shows only what the probes of other permissions can`;
    const asked = ask(permission);
    const id = randomId();
    note(`scope of ${permission.id}: granted on the test resource, tried on ${where}`);
    let result;
    try {
      result = await service.grant({ id, request: request([asked]), expires: until(life) });
      const other = ask(permission, { ...parameters, ...outside });
      const results = await service.probe({ request: request([other]), state: result.state, credential: result.credential, permissions: [] });
      if (results.length === 0) skip(`scope of ${permission.id}`, `no probe can be aimed at ${where}`);
      else {
        const wrong = results.filter((entry) => !entry.ok);
        record(`scope of ${permission.id}`, wrong.length === 0, wrong.length
          ? `on ${where} the credential was not refused: ${wrong.map((entry) => `${entry.permission} answered ${entry.status}`).join(', ')}. If anybody can use that resource without a credential, choose an outside value that is private`
          : `on ${where} the credential answered ${answers(results)} to ${results.length} probe${results.length === 1 ? '' : 's'}${borrowed}`);
      }
    } catch (error) {
      record(`scope of ${permission.id}`, false, error.message);
    }
    // The grant made for this check is removed whatever the check found. A failure here is its own line.
    if (result) {
      try {
        await service.revoke({ id, request: request([asked]), state: result.state });
      } catch (error) {
        record(`remove the grant made for the scope check of ${permission.id}`, false, `${error.message}. ${left(result)}`);
      }
    }
  }

  // One request can name the same permission on two resources: every procedure then works on a list of two.
  for (const permission of usable) {
    const names = Object.keys(permission.parameters ?? {}).filter((name) => name in outside);
    if (names.length === 0 || !alone.has(permission.id)) continue;
    const name = `grant ${permission.id} on two resources together`;
    const asked = [ask(permission), ask(permission, { ...parameters, ...outside })];
    try {
      await service.admit(request(asked));
    } catch (error) {
      skip(name, `they cannot be asked together: ${error.message}`);
      continue;
    }
    const id = randomId();
    note(`${name}: the test resource and ${names.map((key) => `${key}=${outside[key]}`).join(', ')}`);
    let result;
    try {
      result = await service.grant({ id, request: request(asked), expires: until(life) });
      record(name, true, evidenceText(result.evidence));
    } catch (error) {
      record(name, false, `${error.message}. A request may name the same permission on several resources: give each its own access, or refuse such requests with a rule`);
      continue;
    }
    try {
      const removal = await service.revoke({ id, request: request(asked), state: result.state });
      if (removal?.removed !== 'expiry') {
        const outcome = await gone({ ...result, asked });
        if (outcome.problem) record(`revoke ${permission.id} on two resources`, false, outcome.problem);
      }
    } catch (error) {
      record(`remove the grant of ${permission.id} on two resources`, false, `${error.message}. ${left(result)}`);
    }
  }

  // Excess: when the service ends up giving P and Q while only P was approved, the bridge must notice.
  if (usable.length > 1) {
    const ordered = [];
    for (const base of usable) for (const extra of usable) if (base !== extra) ordered.push([base, extra]);
    let chosen = ordered;
    if (pairs === 'ring' || (pairs !== 'all' && ordered.length > 30)) {
      // One extra permission per permission: the next one it does not include.
      chosen = [];
      for (const [index, base] of usable.entries()) {
        for (let step = 1; step < usable.length; step++) {
          const extra = usable[(index + step) % usable.length];
          if (!(await service.includes(ask(base), ask(extra)))) {
            chosen.push([base, extra]);
            break;
          }
        }
      }
      skip('every pair of permissions', `${ordered.length} pairs exist, ${chosen.length} were tried: one extra permission for each. Ask for all pairs to try the rest`);
    }
    for (const [base, extra] of chosen) {
      const name = `notices ${extra.id} given on top of ${base.id}`;
      if (await service.includes(ask(base), ask(extra))) {
        skip(name, `${base.id} includes ${extra.id}: there is nothing more to notice`);
        continue;
      }
      if (!alone.has(base.id)) {
        record(name, false, `not tried: ${base.id} alone could not be granted`);
        continue;
      }
      let both = request([ask(base), ask(extra)]);
      let instead = false;
      try {
        await service.admit(both);
      } catch {
        // The description's own rules refuse the two together. The extra one is then given in place of
        // the approved one, which shows as well whether the check can tell them apart.
        both = request([ask(extra)]);
        instead = true;
      }
      const shown = instead ? `notices ${extra.id} given in place of ${base.id}` : name;
      note(instead ? `${shown}: the rules refuse the two together, so ${extra.id} is granted and the check is told ${base.id} was approved` : `${name}: both are granted, the check is told only ${base.id} was approved`);
      try {
        const result = await during('noticed', () => service.grant({ id: randomId(), request: both, expires: until(life), verifyAs: [ask(base)] }));
        try {
          await service.revoke({ id: 'cleanup', request: both, state: result.state });
        } catch (error) {
          record('remove the grant made for the excess check', false, `${error.message}. ${left(result)}`);
        }
        record(shown, false, 'the extra permission went unnoticed: neither observation nor a probe covers it');
      } catch (error) {
        // Noticed means: the check found more than was approved, and with both granted it found nothing else wrong.
        const noticed = error instanceof GrantMismatch && (instead ? error.hasExcess : error.onlyExcess);
        if (noticed && claimsService && (error.detail?.excess ?? []).length === 0) {
          record(shown, false, `only a probe noticed it: procedures.observe did not report what ${extra.id} gives, so the service was not asked what the identity can do. Read the access back from the service, or say guarantees.observation "probes". The check said: ${error.message}`);
        } else if (noticed) record(shown, true, `the check stopped it, as it must. It said: ${error.message}`);
        else record(shown, false, `the grant failed for another reason, so nothing is shown: ${error.message}`);
      }
    }
    const all = request(usable.map((permission) => ask(permission)));
    let together = true;
    try {
      await service.admit(all);
    } catch (error) {
      together = false;
      skip('grant every permission together', `they cannot be asked together: ${error.message}`);
    }
    if (together) {
      const id = randomId();
      note('grant every permission together');
      let result;
      try {
        result = await service.grant({ id, request: all, expires: until(life) });
        record('grant every permission together', true, evidenceText(result.evidence));
      } catch (error) {
        record('grant every permission together', false, error.message);
      }
      if (result) {
        try {
          await service.revoke({ id, request: all, state: result.state });
        } catch (error) {
          record('remove the grant of every permission together', false, `${error.message}. ${left(result)}`);
        }
      }
    }
  }

  if (endsOnlyByItself && !expiry) {
    record('access ends by itself', false, 'guarantees.removal is "expiry": nothing but the deadline ends this access, so the deadline must be tried. Run the test with an expiry');
  }
  if (expiry) {
    const permission = usable.find((candidate) => candidate.probe) ?? usable[0];
    const asked = ask(permission);
    const id = randomId();
    const name = `access ends by itself after ${expiry} seconds`;
    if (description.guarantees?.expiry !== 'service') {
      skip(name, 'not claimed: the Authority removes the access at the deadline, which the revoke checks above cover');
    } else if (expiry < least || expiry > most) {
      record(name, false, `${expiry} seconds is outside the limits of the description (${least} to ${most === Infinity ? 'any' : most} seconds): try an expiry inside them`);
    } else if (!permission.probe) {
      record(name, false, 'guarantees.expiry is "service" but no probe can show it');
    } else {
      note(`${name}: granted, then left alone until after the deadline`);
      let result;
      try {
        result = await service.grant({ id, request: request([asked], expiry), expires: until(expiry) });
        const tryIt = async () => {
          const results = await service.probe({ request: request([asked]), state: result.state, credential: result.credential });
          return results.filter((entry) => entry.permission === permission.id);
        };
        // A use that began before the deadline: where the service has sessions, this one stays open.
        hold.on = true;
        const before = await tryIt();
        await sleep((expiry + 2) * 1000);
        const kept = held.size ? await during('gone', tryIt) : [];
        hold.on = false;
        for (const session of held.values()) await session.end().catch(() => {});
        held.clear();
        const fresh = await during('gone', tryIt);
        const still = [...kept, ...fresh].filter((entry) => entry.ok);
        if (!before.some((entry) => entry.ok)) record(name, false, `before the deadline the credential answered ${answers(before)}`);
        else if (still.length) record(name, false, kept.some((entry) => entry.ok) ? 'a session opened before the deadline still works after it: the service does not end the access by itself' : `after the deadline the credential still answered ${answers(fresh)}`);
        else if ([...kept, ...fresh].some((entry) => entry.unavailable)) record(name, false, 'cannot confirm expiry: the service was unavailable');
        else record(name, true, `after the deadline the credential answered ${answers(fresh)}${kept.length ? `, and ${answers(kept)} in a session opened before it` : ''}`);
      } catch (error) {
        record(name, false, error.message);
      } finally {
        hold.on = false;
        for (const session of held.values()) await session.end().catch(() => {});
        held.clear();
      }
      // Even if a probe threw, a grant made to check expiry must still be removed.
      if (result) {
        try {
          await service.revoke({ id, request: request([asked], expiry), state: result.state });
          record('revoke after the access ended by itself', true, 'nothing of the grant is left at the service');
        } catch (error) {
          record('revoke after the access ended by itself', false, `${error.message}. revoke must also work when the credential is already gone, so that what the grant created is cleared. ${left(result)}`);
        }
      }
    }
  }

  return finish(level);
}

export { runProbe };
