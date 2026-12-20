// The protocol and its reference implementation are written for no service in particular. What they
// know are wire formats: HTTP, SQL through a driver, one request signing scheme. Everything about a
// particular service lives in a description, which is data.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';

const root = new URL('../', import.meta.url);

// Products and providers that descriptions in this repository are written for, and other common ones.
const NAMES = ['gitea', 'forgejo', 'github', 'gitlab', 'bitbucket', 'keycloak', 'okta', 'auth0', 'stripe', 'slack', 'amazon', 'google', 'gcp',
  'azure', 'microsoft', 'minio', 'grafana', 'rabbitmq', 'meilisearch', 'kubernetes', 'cloudflare', 'consul', 'influx', 'qdrant', 'clickhouse', 'couchdb',
  'mongodb', 'mysql', 'redis', 'elastic', 'snowflake', 'salesforce', 'twilio', 'openai', 'anthropic', 'jira', 'atlassian', 'digitalocean',
  'scaleway', 'hetzner', 'heroku', 'vercel', 'netlify', 'supabase', 'firebase', 'datadog', 'hubspot', 'shopify', 'dropbox'];

// Wire formats that carry a product's name: the signing scheme writes it into every signature, and a
// driver is named after the wire protocol it speaks, which many servers share.
const WIRE = [
  ['src/description/sigv4.js', /aws4/i],
  ['src/node/sql.js', /postgres|mysql|mariadb|sqlserver|mssql|cassandra|cql/i],
  ['src/node/command.js', /redis|mongodb/i],
  ['spec/descriptions.md', /postgres:\/\/db\.example|`(postgres(ql)?|mysql|mariadb|sqlserver|mssql|cassandra|cql|rediss?|mongodb(\+srv)?):\/\/[^`]*`/],
];

async function files(folder) {
  const out = [];
  for (const entry of await readdir(new URL(folder, root), { withFileTypes: true })) {
    const path = `${folder}${entry.name}`;
    if (entry.isDirectory()) out.push(...await files(`${path}/`));
    else if (/\.(js|md|json)$/.test(entry.name)) out.push(path);
  }
  return out;
}

test('nothing in the specification or in the implementation is written for one service or provider', async () => {
  const found = [];
  for (const path of [...await files('src/'), ...await files('spec/'), ...await files('bin/')]) {
    const lines = (await readFile(new URL(path, root), 'utf8')).split('\n');
    lines.forEach((line, index) => {
      const allowed = WIRE.some(([file, pattern]) => file === path && pattern.test(line));
      for (const name of NAMES) {
        if (new RegExp(`\\b${name}`, 'i').test(line) && !allowed) found.push(`${path}:${index + 1} names ${name}`);
      }
      if (/\b(aws|postgres|mariadb)/i.test(line) && !allowed) found.push(`${path}:${index + 1} names a product`);
    });
  }
  assert.deepEqual(found, []);
});
