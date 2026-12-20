import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:net';
import test from 'node:test';
import { openSql, sqlTransport } from '../src/node/sql.js';

const settings = (url, ca) => sqlTransport(new URL(url), ca);

test('remote SQL sessions require verified TLS by default, including the driver aliases', () => {
  for (const host of ['db.example', '10.0.0.1', '127.0.0.1.example', 'localhost.example', '[2001:db8::1]']) {
    assert.equal(settings(`postgres://${host}/db`).ssl.rejectUnauthorized, true);
    assert.deepEqual(settings(`mysql://${host}`).ssl, { rejectUnauthorized: true, verifyIdentity: true });
    assert.deepEqual(settings(`sqlserver://${host}`).options, { encrypt: true, trustServerCertificate: false });
    assert.equal(settings(`cassandra://${host}`).sslOptions.rejectUnauthorized, true);
  }
  assert.equal(settings('postgresql://db.example/db').ssl.rejectUnauthorized, true);
  assert.equal(settings('mariadb://db.example').ssl.verifyIdentity, true);
  assert.equal(settings('mssql://db.example').options.trustServerCertificate, false);
  assert.equal(settings('cql://db.example').sslOptions.servername, 'db.example');
  assert.throws(() => settings('postgres://localhost,db.example/db'), /single host/);
});

test('loopback SQL uses local defaults unless the URL asks for verification', () => {
  for (const host of ['localhost', '127.0.0.1', '127.0.0.2', '[::1]']) {
    assert.equal(settings(`mysql://${host}`).ssl, false);
    assert.equal(settings(`postgres://${host}/db`).ssl, false);
    assert.equal(settings(`cassandra://${host}`).sslOptions, undefined);
    assert.equal(settings(`sqlserver://${host}`).options.encrypt, true);
    assert.equal(settings(`sqlserver://${host}?encrypt=true`).options.trustServerCertificate, false);
    assert.equal(settings(`mysql://${host}?ssl-mode=REQUIRED`).ssl.verifyIdentity, true);
    assert.equal(settings(`postgres://${host}/db?sslmode=verify-full`).ssl.rejectUnauthorized, true);
    assert.equal(settings(`cql://${host}?ssl=true`).sslOptions.rejectUnauthorized, true);
  }
  assert.equal(settings('mysql://[::1]').host, '::1');
});

test('an explicit trusted-network opt-out cannot override a CA or a request for TLS', () => {
  assert.equal(settings('mysql://db.example?sslmode=disable').ssl, false);
  assert.equal(settings('mysql://db.example?sslmode=disable&ssl=true').ssl.verifyIdentity, true);
  assert.equal(settings('postgres://localhost/db?sslmode=disable', 'ca').ssl.ca, 'ca');
  assert.equal(settings('mysql://localhost?ssl=false', 'ca').ssl.ca, 'ca');
  assert.equal(settings('cql://localhost?ssl=false', 'ca').sslOptions.ca, 'ca');
  assert.deepEqual(settings('mssql://localhost?encrypt=false', 'ca').options, {
    encrypt: true, trustServerCertificate: false, cryptoCredentialsDetails: { ca: 'ca' },
  });
});

test('a MySQL server refusing TLS never gets a second login in clear', async (t) => {
  const mysql = await import('mysql2/promise').catch(() => undefined);
  if (!mysql) return t.skip('optional mysql2 driver missing');
  const attempts = [];
  t.mock.method(mysql.default, 'createConnection', async (options) => {
    attempts.push(options.ssl);
    throw Object.assign(new Error('Server does not support secure connection'), { code: 'HANDSHAKE_NO_SSL_SUPPORT' });
  });
  await assert.rejects(openSql('mysql://127.0.0.1:3306?sslmode=require'), { code: 'HANDSHAKE_NO_SSL_SUPPORT' });
  assert.deepEqual(attempts, [{ rejectUnauthorized: true, verifyIdentity: true }]);
});

test('the PostgreSQL driver starts with an SSLRequest even when the URL tries to disable the CA', async (t) => {
  if (!await import('postgres').catch(() => undefined)) return t.skip('optional postgres driver missing');
  let first;
  const server = createServer((socket) => {
    server.close();
    socket.once('data', (data) => {
      first = data;
      socket.end('N');
    });
  });
  t.after(() => server.close());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  await assert.rejects(openSql(`postgres://test:test@127.0.0.1:${server.address().port}/db?sslmode=disable`, { ca: 'test CA' }));
  assert.equal(first.readUInt32BE(0), 8);
  assert.equal(first.readUInt32BE(4), 80877103);
});

test('a PostgreSQL server closing during negotiation ends the session after one attempt', async (t) => {
  if (!await import('postgres').catch(() => undefined)) return t.skip('optional postgres driver missing');
  let attempts = 0;
  const server = createServer((socket) => {
    attempts += 1;
    if (attempts === 2) server.close();
    socket.once('data', () => socket.destroy());
  });
  t.after(() => server.close());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  await assert.rejects(openSql(`postgres://test:test@127.0.0.1:${server.address().port}/db?sslmode=require`), { code: 'CONNECTION_CLOSED' });
  assert.equal(attempts, 1);
});
