#!/usr/bin/env node
// A small zoo of real, unmodified services for trying OASI on software it was never written for.
// Published ports bind to 127.0.0.1. The down command removes containers. Anonymous volumes may remain.
//
//   node trials/zoo/zoo.js up [name ...]     start services and print how to reach them
//   node trials/zoo/zoo.js down [name ...]   remove them
//   node trials/zoo/zoo.js env               print the connection values as JSON

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, existsSync, mkdtempSync, rmSync, chmodSync } from 'node:fs';
import { randomBytes, randomUUID, generateKeyPairSync } from 'node:crypto';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { signV4 } from '../../src/description/sigv4.js';
import { trusting } from '../../src/node/tls.js';

const STATE = process.env.OASI_ZOO_STATE ?? join(homedir(), '.oasi', 'zoo.json');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const tryDocker = (...args) => spawnSync('docker', args, { encoding: 'utf8' });
const secret = () => randomBytes(18).toString('base64url');

function load() {
  return existsSync(STATE) ? JSON.parse(readFileSync(STATE, 'utf8')) : {};
}
function save(state) {
  mkdirSync(join(STATE, '..'), { recursive: true, mode: 0o700 });
  writeFileSync(STATE, JSON.stringify(state, null, 2), { mode: 0o600 });
}
async function until(what, probe, seconds = 90) {
  const deadline = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < deadline) {
    try {
      if (await probe()) return;
    } catch (error) {
      last = error;
    }
    await sleep(1000);
  }
  throw new Error(`${what} did not become ready: ${last?.cause?.message ?? last?.message ?? 'timeout'}`);
}

const services = {
  gitea: {
    container: 'oasi-zoo-gitea',
    async up() {
      const origin = 'http://127.0.0.1:47301';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47301:3000',
        '-e', 'GITEA__security__INSTALL_LOCK=true', '-e', `GITEA__server__ROOT_URL=${origin}/`,
        '-e', 'GITEA__database__DB_TYPE=sqlite3', '-e', 'GITEA__service__DISABLE_REGISTRATION=true',
        'gitea/gitea:1.26.4');
      await until('gitea', async () => (await fetch(`${origin}/api/v1/version`)).ok);
      await until('gitea admin', async () => tryDocker('exec', '-u', 'git', this.container, 'gitea', 'admin', 'user', 'create',
        '--username', 'zoo-admin', '--password', password, '--email', 'zoo-admin@example.invalid', '--admin', '--must-change-password=false').status === 0, 30);
      const basic = `Basic ${Buffer.from(`zoo-admin:${password}`).toString('base64')}`;
      for (const name of ['alpha', 'beta']) {
        const made = await fetch(`${origin}/api/v1/user/repos`, { method: 'POST', headers: { authorization: basic, 'content-type': 'application/json' }, body: JSON.stringify({ name, private: true, auto_init: true, default_branch: 'main' }) });
        if (!made.ok) throw new Error(`gitea repo ${name}: ${made.status} ${await made.text()}`);
      }
      return { origin, admin_username: 'zoo-admin', admin_password: password, facts: 'Private repositories zoo-admin/alpha and zoo-admin/beta exist, each with a README.md on branch main.' };
    },
  },
  postgres: {
    container: 'oasi-zoo-postgres',
    async up() {
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47302:5432', '-e', `POSTGRES_PASSWORD=${password}`, '-e', 'POSTGRES_DB=shop', 'postgres:17-alpine');
      const sql = (statement) => tryDocker('exec', this.container, 'psql', '-U', 'postgres', '-d', 'shop', '-v', 'ON_ERROR_STOP=1', '-c', statement);
      await until('postgres', async () => sql('select 1').status === 0);
      await sleep(1500); // the image restarts once after initialisation
      await until('postgres', async () => sql('select 1').status === 0);
      for (const statement of [
        'create table orders (id serial primary key, customer_id int not null, total numeric not null, placed_at timestamptz default now())',
        'create table customers (id serial primary key, name text not null, email text not null)',
        "insert into customers (name, email) values ('Ada', 'ada@example.invalid'), ('Linus', 'linus@example.invalid')",
        'insert into orders (customer_id, total) values (1, 19.90), (2, 240.00), (1, 5.50)',
      ]) {
        const done = sql(statement);
        if (done.status !== 0) throw new Error(`postgres bootstrap: ${done.stderr}`);
      }
      return { host: '127.0.0.1', port: '47302', database: 'shop', admin_url: `postgres://postgres:${password}@127.0.0.1:47302/shop`, facts: 'Database shop has tables public.orders and public.customers.' };
    },
  },
  minio: {
    container: 'oasi-zoo-minio',
    async up() {
      const origin = 'http://127.0.0.1:47303';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47303:9000', '-e', 'MINIO_ROOT_USER=zooadmin', '-e', `MINIO_ROOT_PASSWORD=${password}`,
        'minio/minio:RELEASE.2025-04-08T15-41-24Z', 'server', '/data');
      await until('minio', async () => (await fetch(`${origin}/minio/health/live`)).ok);
      const credential = { access_key_id: 'zooadmin', secret_access_key: password, region: 'us-east-1', service: 's3' };
      const call = async (method, path, body) => {
        const request = { method, url: new URL(origin + path), headers: new Headers(), body };
        await signV4(credential, request);
        const response = await fetch(request.url, { method, headers: request.headers, body });
        if (!response.ok) throw new Error(`minio ${method} ${path}: ${response.status} ${await response.text()}`);
      };
      for (const bucket of ['reports', 'payroll']) {
        await call('PUT', `/${bucket}`);
        await call('PUT', `/${bucket}/2026-12.csv`, 'month,total\n2026-12,42\n');
      }
      return { origin, region: 'us-east-1', admin_access_key: 'zooadmin', admin_secret_key: password, facts: 'Buckets reports and payroll exist, each with an object 2026-12.csv.' };
    },
  },
  vault: {
    container: 'oasi-zoo-vault',
    async up() {
      const origin = 'http://127.0.0.1:47304';
      const token = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47304:8200', '--cap-add', 'IPC_LOCK',
        '-e', `VAULT_DEV_ROOT_TOKEN_ID=${token}`, '-e', 'VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200', 'hashicorp/vault:1.19');
      await until('vault', async () => (await fetch(`${origin}/v1/sys/health`)).ok);
      for (const path of ['reports/q4', 'payroll/q4']) {
        const made = await fetch(`${origin}/v1/secret/data/${path}`, { method: 'POST', headers: { 'x-vault-token': token, 'content-type': 'application/json' }, body: JSON.stringify({ data: { note: `example value of ${path}` } }) });
        if (!made.ok) throw new Error(`vault secret ${path}: ${made.status} ${await made.text()}`);
      }
      return { origin, admin_token: token, facts: 'Development server. A key/value secrets engine, version 2, is mounted at secret/. Secrets reports/q4 and payroll/q4 exist in it.' };
    },
  },
  meilisearch: {
    container: 'oasi-zoo-meilisearch',
    async up() {
      const origin = 'http://127.0.0.1:47305';
      const key = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47305:7700', '-e', `MEILI_MASTER_KEY=${key}`, '-e', 'MEILI_NO_ANALYTICS=true', 'getmeili/meilisearch:v1.13');
      await until('meilisearch', async () => (await fetch(`${origin}/health`)).ok);
      for (const index of ['products', 'invoices']) {
        const made = await fetch(`${origin}/indexes/${index}/documents?primaryKey=id`, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: JSON.stringify([{ id: 1, title: `first ${index} document` }]) });
        if (!made.ok) throw new Error(`meilisearch index ${index}: ${made.status} ${await made.text()}`);
      }
      await until('meilisearch indexes', async () => (await (await fetch(`${origin}/indexes`, { headers: { authorization: `Bearer ${key}` } })).json()).results.length === 2, 30);
      return { origin, master_key: key, facts: 'Indexes products and invoices exist, each with one document.' };
    },
  },
  rabbitmq: {
    container: 'oasi-zoo-rabbitmq',
    async up() {
      const origin = 'http://127.0.0.1:47306';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47306:15672', '-p', '127.0.0.1:47307:5672',
        '-e', 'RABBITMQ_DEFAULT_USER=zooadmin', '-e', `RABBITMQ_DEFAULT_PASS=${password}`, 'rabbitmq:4-management');
      const basic = `Basic ${Buffer.from(`zooadmin:${password}`).toString('base64')}`;
      const call = (method, path, body) => fetch(origin + path, { method, headers: { authorization: basic, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      await until('rabbitmq', async () => (await call('GET', '/api/overview')).ok, 120);
      for (const vhost of ['orders', 'billing']) {
        for (const [path, body] of [[`/api/vhosts/${vhost}`, {}], [`/api/permissions/${vhost}/zooadmin`, { configure: '.*', write: '.*', read: '.*' }], [`/api/queues/${vhost}/incoming`, { durable: true }]]) {
          const made = await call('PUT', path, body);
          if (!made.ok) throw new Error(`rabbitmq ${path}: ${made.status} ${await made.text()}`);
        }
      }
      return { origin, amqp: 'amqp://127.0.0.1:47307', admin_username: 'zooadmin', admin_password: password, facts: 'The management API is at the origin, AMQP at the amqp address. Virtual hosts orders and billing exist, each with a durable queue named incoming.' };
    },
  },
  grafana: {
    container: 'oasi-zoo-grafana',
    async up() {
      const origin = 'http://127.0.0.1:47308';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47308:3000', '-e', `GF_SECURITY_ADMIN_PASSWORD=${password}`,
        '-e', 'GF_ANALYTICS_REPORTING_ENABLED=false', '-e', 'GF_ANALYTICS_CHECK_FOR_UPDATES=false', 'grafana/grafana-oss:11.6.0');
      const basic = `Basic ${Buffer.from(`admin:${password}`).toString('base64')}`;
      const call = (method, path, body) => fetch(origin + path, { method, headers: { authorization: basic, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      await until('grafana', async () => (await call('GET', '/api/org')).ok, 120);
      for (const folder of ['ops', 'finance']) {
        const made = await call('POST', '/api/folders', { uid: folder, title: folder });
        if (!made.ok) throw new Error(`grafana folder ${folder}: ${made.status} ${await made.text()}`);
        const board = await call('POST', '/api/dashboards/db', { folderUid: folder, dashboard: { uid: `${folder}-overview`, title: `${folder} overview`, panels: [] } });
        if (!board.ok) throw new Error(`grafana dashboard ${folder}: ${board.status} ${await board.text()}`);
      }
      return { origin, admin_username: 'admin', admin_password: password, facts: 'Folders with uid ops and finance exist, each with one dashboard (uid ops-overview and finance-overview).' };
    },
  },
  keycloak: {
    container: 'oasi-zoo-keycloak',
    async up() {
      const origin = 'http://127.0.0.1:47309';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47309:8080', '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=zooadmin', '-e', `KC_BOOTSTRAP_ADMIN_PASSWORD=${password}`,
        'quay.io/keycloak/keycloak:26.1', 'start-dev');
      const signIn = async () => {
        const response = await fetch(`${origin}/realms/master/protocol/openid-connect/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: 'zooadmin', password }) });
        if (!response.ok) throw new Error(`keycloak sign in: ${response.status}`);
        return (await response.json()).access_token;
      };
      let token;
      await until('keycloak', async () => Boolean((token = await signIn())), 180);
      const call = (method, path, body) => fetch(origin + path, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      for (const realm of ['shop', 'crm']) {
        const made = await call('POST', '/admin/realms', { realm, enabled: true });
        if (!made.ok) throw new Error(`keycloak realm ${realm}: ${made.status} ${await made.text()}`);
        for (const username of ['alice', 'bob']) {
          const user = await call('POST', `/admin/realms/${realm}/users`, { username, enabled: true, email: `${username}@example.invalid` });
          if (!user.ok) throw new Error(`keycloak user ${username}: ${user.status} ${await user.text()}`);
        }
      }
      return { origin, admin_username: 'zooadmin', admin_password: password, facts: 'Realms shop and crm exist besides master, each with users alice and bob. The administrator signs in at realm master, for example with the admin-cli client and the password grant.' };
    },
  },
  consul: {
    container: 'oasi-zoo-consul',
    async up() {
      const origin = 'http://127.0.0.1:47310';
      const token = randomUUID();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47310:8500',
        '-e', `CONSUL_LOCAL_CONFIG=${JSON.stringify({ acl: { enabled: true, default_policy: 'deny', tokens: { initial_management: token } } })}`,
        'hashicorp/consul:1.22.7', 'agent', '-dev', '-client=0.0.0.0');
      const call = (method, path, body) => fetch(origin + path, { method, headers: { 'x-consul-token': token }, body });
      await until('consul', async () => (await call('GET', '/v1/acl/token/self')).ok);
      for (const key of ['reports/q4', 'payroll/q4']) {
        await until(`consul key ${key}`, async () => (await call('PUT', `/v1/kv/${key}`, `figures of ${key}`)).ok, 30);
      }
      return { origin, admin_token: token, facts: 'A development agent with access control on and everything denied by default. Keys reports/q4 and payroll/q4 exist in the key/value store.' };
    },
  },
  influxdb: {
    container: 'oasi-zoo-influxdb',
    async up() {
      const origin = 'http://127.0.0.1:47311';
      const token = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47311:8086',
        '-e', 'DOCKER_INFLUXDB_INIT_MODE=setup', '-e', 'DOCKER_INFLUXDB_INIT_USERNAME=zooadmin', '-e', `DOCKER_INFLUXDB_INIT_PASSWORD=${secret()}`,
        '-e', 'DOCKER_INFLUXDB_INIT_ORG=zoo', '-e', 'DOCKER_INFLUXDB_INIT_BUCKET=reports', '-e', `DOCKER_INFLUXDB_INIT_ADMIN_TOKEN=${token}`,
        'influxdb:2.10');
      const call = (method, path, body, type = 'application/json') => fetch(origin + path, { method, headers: { authorization: `Token ${token}`, 'content-type': type }, body });
      let org;
      await until('influxdb', async () => {
        const response = await call('GET', '/api/v2/orgs?org=zoo');
        org = response.ok ? (await response.json()).orgs?.[0]?.id : undefined;
        return Boolean(org);
      }, 120);
      const made = await call('POST', '/api/v2/buckets', JSON.stringify({ orgID: org, name: 'payroll' }));
      if (!made.ok) throw new Error(`influxdb bucket: ${made.status} ${await made.text()}`);
      for (const bucket of ['reports', 'payroll']) {
        const written = await call('POST', `/api/v2/write?org=zoo&bucket=${bucket}`, 'figures,quarter=q4 total=1', 'text/plain');
        if (!written.ok) throw new Error(`influxdb write ${bucket}: ${written.status} ${await written.text()}`);
      }
      return { origin, org: 'zoo', org_id: org, admin_token: token, facts: 'Organization zoo has buckets reports and payroll, each with one point of measurement figures.' };
    },
  },
  qdrant: {
    container: 'oasi-zoo-qdrant',
    async up() {
      const origin = 'http://127.0.0.1:47312';
      const key = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47312:6333', '-e', `QDRANT__SERVICE__API_KEY=${key}`, '-e', 'QDRANT__SERVICE__JWT_RBAC=true', 'qdrant/qdrant:v1.20.4');
      const call = (method, path, body) => fetch(origin + path, { method, headers: { 'api-key': key, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      await until('qdrant', async () => (await call('GET', '/collections')).ok);
      for (const name of ['products', 'invoices']) {
        const made = await call('PUT', `/collections/${name}`, { vectors: { size: 4, distance: 'Dot' } });
        if (!made.ok) throw new Error(`qdrant collection ${name}: ${made.status} ${await made.text()}`);
        const put = await call('PUT', `/collections/${name}/points?wait=true`, { points: [{ id: 1, vector: [0.1, 0.2, 0.3, 0.4], payload: { name: `first of ${name}` } }] });
        if (!put.ok) throw new Error(`qdrant point ${name}: ${put.status} ${await put.text()}`);
      }
      return { origin, api_key: key, facts: 'Started with an API key and with JWT based access control turned on. Collections products and invoices exist, each with one point.' };
    },
  },
  clickhouse: {
    container: 'oasi-zoo-clickhouse',
    async up() {
      const origin = 'http://127.0.0.1:47313';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47313:8123', '--ulimit', 'nofile=262144:262144',
        '-e', 'CLICKHOUSE_USER=zooadmin', '-e', `CLICKHOUSE_PASSWORD=${password}`, '-e', 'CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1', '-e', 'CLICKHOUSE_DB=shop',
        'clickhouse/clickhouse-server:26.8');
      const run = (statement) => fetch(`${origin}/`, { method: 'POST', headers: { authorization: `Basic ${Buffer.from(`zooadmin:${password}`).toString('base64')}` }, body: statement });
      await until('clickhouse', async () => (await run('SELECT 1')).ok, 120);
      for (const statement of [
        'CREATE TABLE shop.orders (id UInt32, total Float64) ENGINE = MergeTree ORDER BY id',
        'CREATE TABLE shop.customers (id UInt32, name String) ENGINE = MergeTree ORDER BY id',
        "INSERT INTO shop.orders VALUES (1, 10.5)",
        "INSERT INTO shop.customers VALUES (1, 'Ada')",
      ]) {
        const done = await run(statement);
        if (!done.ok) throw new Error(`clickhouse: ${done.status} ${await done.text()}`);
      }
      return { origin, admin_username: 'zooadmin', admin_password: password, facts: 'The HTTP interface is at the origin. Database shop has tables orders and customers, each with one row. The administrator can manage users and grants with SQL.' };
    },
  },
  couchdb: {
    container: 'oasi-zoo-couchdb',
    async up() {
      const origin = 'http://127.0.0.1:47314';
      const password = secret();
      docker('run', '-d', '--name', this.container, '-p', '127.0.0.1:47314:5984', '-e', 'COUCHDB_USER=zooadmin', '-e', `COUCHDB_PASSWORD=${password}`, 'couchdb:3.5.4');
      const call = (method, path, body) => fetch(origin + path, { method, headers: { authorization: `Basic ${Buffer.from(`zooadmin:${password}`).toString('base64')}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      await until('couchdb', async () => (await call('GET', '/_up')).ok);
      for (const name of ['_users', '_replicator', 'reports', 'payroll']) {
        const made = await call('PUT', `/${name}`);
        if (!made.ok && made.status !== 412) throw new Error(`couchdb database ${name}: ${made.status} ${await made.text()}`);
      }
      for (const name of ['reports', 'payroll']) {
        const put = await call('PUT', `/${name}/q4`, { title: `figures of ${name}` });
        if (!put.ok) throw new Error(`couchdb document ${name}: ${put.status} ${await put.text()}`);
      }
      return { origin, admin_username: 'zooadmin', admin_password: password, facts: 'A single node. Databases reports and payroll exist, each with a document q4, and are open to administrators only.' };
    },
  },
  kubernetes: {
    // The API server of Kubernetes with its store, and nothing else: no nodes and no controllers.
    // Namespaces, service accounts, roles, bindings, token requests and access reviews all work.
    container: 'oasi-zoo-kubernetes',
    also: ['oasi-zoo-kubernetes-etcd'],
    async up() {
      const origin = 'https://127.0.0.1:47315';
      const token = secret();
      const folder = mkdtempSync(join(tmpdir(), 'oasi-zoo-'));
      const at = (name) => join(folder, name);
      const openssl = (...args) => execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'] });
      try {
        writeFileSync(at('ca.cnf'), '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=oasi-zoo-ca\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
        writeFileSync(at('tls.ext'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
        openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', at('ca.key'));
        openssl('req', '-x509', '-new', '-sha256', '-key', at('ca.key'), '-out', at('ca.crt'), '-days', '30', '-config', at('ca.cnf'));
        openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', at('tls.key'));
        openssl('req', '-new', '-key', at('tls.key'), '-out', at('tls.csr'), '-subj', '/CN=localhost');
        openssl('x509', '-req', '-sha256', '-in', at('tls.csr'), '-CA', at('ca.crt'), '-CAkey', at('ca.key'), '-CAcreateserial', '-out', at('tls.crt'), '-days', '30', '-extfile', at('tls.ext'));
        const account = generateKeyPairSync('rsa', { modulusLength: 2048 });
        writeFileSync(at('sa.key'), account.privateKey.export({ type: 'pkcs8', format: 'pem' }));
        writeFileSync(at('sa.pub'), account.publicKey.export({ type: 'spki', format: 'pem' }));
        writeFileSync(at('tokens.csv'), `${token},zoo-admin,zoo-admin,"system:masters"\n`);
        for (const name of ['ca.key', 'ca.cnf', 'tls.ext', 'tls.csr', 'ca.srl']) rmSync(at(name), { force: true });
        chmodSync(folder, 0o755);
        for (const name of ['ca.crt', 'tls.crt', 'tls.key', 'sa.key', 'sa.pub', 'tokens.csv']) chmodSync(at(name), 0o644);
        docker('run', '-d', '--name', this.also[0], '-p', '127.0.0.1:47315:6443', 'registry.k8s.io/etcd:3.7.5-0',
          'etcd', '--listen-client-urls=http://127.0.0.1:2379', '--advertise-client-urls=http://127.0.0.1:2379');
        docker('create', '--name', this.container, '--network', `container:${this.also[0]}`, 'registry.k8s.io/kube-apiserver:v1.37.4',
          'kube-apiserver', '--etcd-servers=http://127.0.0.1:2379', '--secure-port=6443', '--bind-address=0.0.0.0',
          '--tls-cert-file=/zoo/tls.crt', '--tls-private-key-file=/zoo/tls.key',
          '--service-account-issuer=https://kubernetes.default.svc', '--service-account-key-file=/zoo/sa.pub', '--service-account-signing-key-file=/zoo/sa.key',
          '--authorization-mode=RBAC', '--token-auth-file=/zoo/tokens.csv', '--service-cluster-ip-range=10.96.0.0/16', '--anonymous-auth=false');
        docker('cp', folder, `${this.container}:/zoo`);
        docker('start', this.container);
        const ca = readFileSync(at('ca.crt'), 'utf8');
        const call = (method, path, body) => trusting(ca)(origin + path, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
        await until('kubernetes', async () => (await call('GET', '/readyz')).ok, 180);
        for (const namespace of ['shop', 'crm']) {
          for (const [path, body] of [
            ['/api/v1/namespaces', { metadata: { name: namespace } }],
            [`/api/v1/namespaces/${namespace}/configmaps`, { metadata: { name: 'settings' }, data: { mode: namespace } }],
            [`/api/v1/namespaces/${namespace}/secrets`, { metadata: { name: 'api' }, stringData: { key: `not-a-real-key-of-${namespace}` } }],
          ]) {
            const made = await call('POST', path, body);
            if (!made.ok) throw new Error(`kubernetes ${path}: ${made.status} ${await made.text()}`);
          }
        }
        return { origin, admin_token: token, ca, facts: 'The API server of Kubernetes and its store, with no nodes and no controllers: objects can be created and read, nothing runs. Its certificate is signed by the authority in ca. Namespaces shop and crm exist, each with a config map settings and a secret api. The administrator signs in with a bearer token and is in the group system:masters.' };
      } finally {
        rmSync(folder, { recursive: true, force: true });
      }
    },
  },
};

async function main() {
  const [command, ...names] = process.argv.slice(2);
  const chosen = names.length ? names : Object.keys(services);
  const state = load();
  if (command === 'env') return console.log(JSON.stringify(state, null, 2));
  if (command !== 'up' && command !== 'down') {
    console.log(`usage: zoo.js up|down [${Object.keys(services).join('|')} ...]  |  zoo.js env`);
    process.exitCode = 1;
    return undefined;
  }
  for (const name of chosen) {
    const service = services[name];
    if (!service) throw new Error(`unknown service ${name}`);
    for (const container of [service.container, ...(service.also ?? [])]) tryDocker('rm', '-f', container);
    delete state[name];
    if (command === 'up') {
      process.stderr.write(`starting ${name}...\n`);
      state[name] = await service.up();
    }
    save(state);
  }
  if (command === 'up') console.log(JSON.stringify(Object.fromEntries(chosen.map((name) => [name, { ...state[name] }])), null, 2));
  return undefined;
}

await main();
