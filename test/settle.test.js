// A service that goes on answering as before for a while, an access every identity has, a rule about
// something the Authority keeps for itself, and a check that gives no value.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkDescription, describedService } from '../src/description/index.js';
import { testDescription } from '../src/description/acceptance.js';

const describe = () => ({
  oasi: '0.0.1-draft',
  type: 'service',
  service: 'https://svc.example',
  name: 'Svc',
  permissions: [
    {
      id: 'team.read',
      description: 'Read what one team can read.',
      parameters: { team: { description: 'Team name', pattern: '[a-z]{1,20}' } },
      entitlements: ['member:{team}'],
      probe: { http: { path: '/teams/{team}' }, allowed: [200], refused: [401, 403] },
    },
  ],
  baseline: [{ entitlement: 'self:read', description: 'Every token can read its own name.' }],
  credential: { type: 'http', origins: ['{connection.origin}'], headers: { authorization: 'Bearer {secret.token}' } },
  connection: {
    inputs: { origin: { description: 'Base URL' }, key: { description: 'Administrator key', secret: true }, kept: { description: 'The team the Authority keeps for itself', optional: true } },
    origins: ['{connection.origin}'],
    authentication: { type: 'http', headers: { authorization: 'Key {connection.key}' } },
    requires: 'An account that can create tokens.',
  },
  procedures: {
    grant: [{ id: 'create', http: { method: 'POST', path: '/tokens', json: { teams: '=[permissions.parameters.team]' } }, save: { id: '=response.body.id' }, secret: { token: '=response.body.token' } }],
    observe: [{ id: 'read', http: { path: '/tokens/{state.id}' }, entitlements: "=[response.body.teams.('member:' & $), response.body.everyone]" }],
    revoke: [{ id: 'remove', http: { method: 'DELETE', path: '/tokens/{state.id}' }, expect: [204, 404] }],
  },
  guarantees: { expiry: 'authority', observation: 'service' },
  limits: { settle: 2 },
});

// Tokens go on working for `lag` milliseconds after they are deleted, as with a service that remembers them.
function standIn({ lag = 0 } = {}) {
  const tokens = new Map();
  let made = 0;
  const answer = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetch = async (url, init = {}) => {
    const { pathname } = new URL(url);
    const method = init.method ?? 'GET';
    const sent = new Headers(init.headers).get('authorization') ?? '';
    if (method === 'POST' && pathname === '/tokens') {
      const id = `t${++made}`;
      tokens.set(id, { token: `token-${id}-${'x'.repeat(12)}`, teams: JSON.parse(init.body).teams, deleted: undefined });
      return answer(200, { id, token: tokens.get(id).token });
    }
    const one = pathname.match(/^\/tokens\/(\w+)$/);
    if (one && method === 'DELETE') {
      const entry = tokens.get(one[1]);
      if (!entry || entry.deleted !== undefined) return answer(404);
      entry.deleted = Date.now();
      return answer(204);
    }
    // What every identity has is reported for a token that is gone as well.
    if (one) return answer(200, { teams: tokens.get(one[1])?.deleted === undefined ? (tokens.get(one[1])?.teams ?? []) : [], everyone: ['self:read'] });
    const team = pathname.match(/^\/teams\/(\w+)$/);
    if (team) {
      const entry = [...tokens.values()].find((candidate) => sent === `Bearer ${candidate.token}`);
      if (!entry || (entry.deleted !== undefined && Date.now() - entry.deleted >= lag)) return answer(401);
      return answer(entry.teams.includes(team[1]) ? 200 : 403);
    }
    return answer(404);
  };
  return { fetch, tokens };
}

const connection = { origin: 'https://svc.example', key: 'admin-key-000001' };

test('after a removal the look is repeated until the settle time is over, and the baseline is not access of the grant', async () => {
  const service = standIn({ lag: 1500 });
  const report = await testDescription({ description: describe(), connection, parameters: { team: 'alpha' }, runtime: { fetch: service.fetch } });
  assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
  assert.equal(report.level, 'service');
  assert.ok([...service.tokens.values()].every((entry) => entry.deleted !== undefined), 'nothing is left');

  // The same service, described as one that applies a removal at once: the test finds the token alive.
  const hasty = describe();
  delete hasty.limits;
  const second = await testDescription({ description: hasty, connection, parameters: { team: 'alpha' }, runtime: { fetch: standIn({ lag: 1500 }).fetch } });
  assert.equal(second.ok, false);
  assert.match(second.checks.find((check) => !check.ok).detail, /the old credential still works/);
});

test('a rule can read what the owner entered, and never a secret', async () => {
  const description = describe();
  description.rules = [{ require: '=$not($connection.kept in permissions.parameters.team)', message: 'That team is kept for the Authority itself: ask for another one.' }];
  assert.deepEqual(checkDescription(description).errors, []);
  const service = await describedService({ description, connection: { ...connection, kept: 'vault' }, fetch: standIn().fetch });
  const request = (team) => ({ purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'team.read', parameters: { team } }] });
  await service.admit(request('alpha'));
  await assert.rejects(service.admit(request('vault')), /kept for the Authority itself/);

  // A refusal says something about the values it was decided on, so a secret takes no part in it.
  description.rules = [{ require: "=$substring(connection.key, 0, 1) != permissions[0].parameters.team", message: 'Ask for another team than this one.' }];
  assert.match(checkDescription(description).errors.join('\n'), /rules\[0\]\.require: the expression reads .*connection\.key/);
});

test('a check that gives no value says so', async () => {
  const description = describe();
  // The answer has no "error" member: $not of nothing is nothing, and nothing counts as false.
  description.procedures.grant[0].expect = '=$not(response.body.error)';
  const service = await describedService({ description, connection, fetch: standIn().fetch });
  const request = { purpose: 'test', subject: { name: 'test' }, ttl: 60, permissions: [{ id: 'team.read', parameters: { team: 'alpha' } }] };
  await assert.rejects(service.grant({ id: 'grant-settle-000001', request, expires: Math.floor(Date.now() / 1000) + 60 }), /"expect" gave no value.*\$exists/);
});
