// SQL sessions for descriptions with "sql" steps. Drivers are optional packages, loaded on first use.

import { createConnection, isIP } from 'node:net';

/**
 * A statement with its names moved from the double quotes of the standard to back quotes, for a
 * server that reads double quotes as text. Text in single quotes is left as it is.
 */
export function backQuoted(statement) {
  let out = '';
  let at = 0;
  // The end of a quoted run that starts at "from": a doubled quote inside does not close it.
  const closing = (quote, from) => {
    let end = from;
    for (;;) {
      const next = statement.indexOf(quote, end);
      if (next < 0) return statement.length;
      if (statement[next + 1] !== quote) return next + 1;
      end = next + 2;
    }
  };
  while (at < statement.length) {
    const char = statement[at];
    if (char === "'" || char === '`') {
      const end = closing(char, at + 1);
      out += statement.slice(at, end);
      at = end;
    } else if (char === '"') {
      const end = closing('"', at + 1);
      const closed = end - 1 > at && statement[end - 1] === '"';
      // A name that is never closed is a mistake in the statement: the server says so.
      out += closed ? `\`${statement.slice(at + 1, end - 1).replaceAll('""', '"').replaceAll('`', '``')}\`` : statement.slice(at, end);
      at = end;
    } else {
      out += char;
      at += 1;
    }
  }
  return out;
}

/** The schemes of the connection URLs this Authority has a driver for. */
export const SQL_PROTOCOLS = ['postgres:', 'postgresql:', 'mysql:', 'mariadb:', 'sqlserver:', 'mssql:', 'cassandra:', 'cql:'];

/** Decide before opening the connection. A refused TLS handshake never causes a second, clear login. */
export function sqlTransport(target, ca) {
  const host = target.hostname.replace(/^\[(.*)\]$/, '$1');
  if (!host || /[,%]/.test(host)) throw new Error('an SQL URL needs a single host');
  const local = host.toLowerCase() === 'localhost' || host === '::1' || (isIP(host) === 4 && host.startsWith('127.'));
  const modes = [...target.searchParams].filter(([key]) => ['sslmode', 'ssl-mode', 'ssl', 'encrypt'].includes(key.toLowerCase()));
  // A CA always requires verification. A URL may opt out explicitly on a trusted network.
  const verify = Boolean(ca) || target.searchParams.has('sslrootcert') || target.searchParams.get('sslnegotiation') === 'direct' ||
    (modes.length ? modes.some(([, mode]) => !['disable', 'disabled', 'false', '0'].includes(mode.toLowerCase())) : !local);
  const ssl = verify && { rejectUnauthorized: true, ...(ca ? { ca } : {}) };
  switch (target.protocol) {
    case 'postgres:':
    case 'postgresql:':
      return { host: [host], port: [Number(target.port || 5432)], ssl };
    case 'mysql:':
    case 'mariadb:':
      // This driver has separate switches for the certificate chain and the server identity.
      return { host, ssl: ssl && { ...ssl, verifyIdentity: true } };
    case 'sqlserver:':
    case 'mssql:':
      return { server: host, options: { encrypt: true, trustServerCertificate: !verify, ...(ca ? { cryptoCredentialsDetails: { ca } } : {}) } };
    case 'cassandra:':
    case 'cql:':
      return { contactPoints: [host], ...(ssl ? { sslOptions: { ...ssl, ...(!isIP(host) ? { servername: host } : {}) } } : {}) };
    default:
      throw new Error(`no SQL driver for ${target.protocol}`);
  }
}

/**
 * Open a session for a connection URL. Drivers are listed in section 5.6 of the description format.
 *
 * Every driver gives the description the same SQL to write in: names in double quotes, text in
 * single quotes with a quote doubled, and a backslash that means nothing. A server that reads
 * these differently by default is told so when the session opens.
 * @returns {Promise<{query: (text: string) => Promise<{rows: object[]}>, end: () => Promise<void>}>}
 */
export async function openSql(url, { ca } = {}) {
  const target = new URL(url);
  const { protocol } = target;
  const transport = sqlTransport(target, ca);
  if (protocol === 'postgres:' || protocol === 'postgresql:') {
    let postgres;
    try {
      ({ default: postgres } = await import('postgres'));
    } catch {
      throw new Error('SQL steps for PostgreSQL need the "postgres" package: npm install postgres');
    }
    const warnings = [];
    let opened = false;
    const sql = postgres(target.href, {
      max: 1,
      ...transport,
      // One step is one session. The driver would otherwise reconnect indefinitely when the
      // server closes during the handshake, resetting the connection timeout on every try.
      socket: ({ host: [host], port: [port] }) => {
        if (opened) throw Object.assign(new Error('the server closed the SQL session'), { code: 'CONNECTION_CLOSED' });
        opened = true;
        // The driver uses socket.host for the TLS server name.
        return Object.assign(createConnection({ host, port }), { host, port });
      },
      connect_timeout: 10,
      idle_timeout: 5,
      // What the service says without failing the statement, for example a GRANT that granted nothing.
      onnotice: (notice) => {
        if (notice.severity !== 'NOTICE' && warnings.length < 20) warnings.push({ code: notice.code, message: notice.message });
      },
    });
    try {
      await sql`select 1`;
    } catch (error) {
      await sql.end({ timeout: 1 }).catch(() => {});
      throw error;
    }
    return {
      async query(text) {
        const rows = await sql.unsafe(text);
        return { rows: [...rows] };
      },
      warnings: () => warnings.splice(0),
      end: () => sql.end({ timeout: 2 }),
    };
  }
  if (protocol === 'mysql:' || protocol === 'mariadb:') {
    let mysql;
    try {
      ({ default: mysql } = await import('mysql2/promise'));
    } catch {
      throw new Error('SQL steps for MySQL and MariaDB need the "mysql2" package: npm install mysql2');
    }
    // The SQLSTATE code is what descriptions compare, as with every server; the server's own number comes with it.
    const told = (error) => Object.assign(new Error(error.sqlMessage ?? error.message), { code: error.sqlState ?? error.code, number: error.errno });
    let connection;
    try {
      connection = await mysql.createConnection({
        ...transport,
        port: Number(target.port || 3306),
        user: decodeURIComponent(target.username),
        password: decodeURIComponent(target.password),
        database: decodeURIComponent(target.pathname.slice(1)) || undefined,
        connectTimeout: 10000,
        multipleStatements: false,
      });
      // Text is read as the standard writes it: a backslash means nothing. Names are put into this
      // server's own quotes by backQuoted, statement by statement, and the mode that would make the
      // server read double quotes as names is taken away: it would also change what the server
      // prints, and a description reads the server's answers as its documentation shows them.
      await connection.query("SET SESSION sql_mode = CONCAT(REPLACE(@@SESSION.sql_mode, 'ANSI_QUOTES', ''), ',NO_BACKSLASH_ESCAPES')");
    } catch (error) {
      await connection?.end().catch(() => {});
      throw told(error);
    }
    let warnings = [];
    return {
      async query(text) {
        try {
          const [rows] = await connection.query(backQuoted(String(text)));
          // What the server said without failing the statement, such as a right given to nobody.
          const status = Array.isArray(rows) ? undefined : rows;
          if (status?.warningStatus > 0 && warnings.length < 20) {
            const [shown] = await connection.query('SHOW WARNINGS').catch(() => [[]]);
            for (const row of Array.isArray(shown) ? shown : []) if (row.Level !== 'Note' && warnings.length < 20) warnings.push({ code: String(row.Code), message: row.Message });
          }
          return { rows: Array.isArray(rows) ? rows.map((row) => ({ ...row })) : [] };
        } catch (error) {
          throw told(error);
        }
      },
      warnings: () => {
        const said = warnings;
        warnings = [];
        return said;
      },
      end: () => connection.end(),
    };
  }
  if (protocol === 'sqlserver:' || protocol === 'mssql:') {
    let driver;
    try {
      ({ default: driver } = await import('mssql'));
    } catch {
      throw new Error('SQL steps for this server need the "mssql" package: npm install mssql');
    }
    // A refused login has its SQLSTATE code, as other drivers give it; every other error has the server's number.
    const told = (error) => Object.assign(new Error(error.message), { code: error.code === 'ELOGIN' ? '28000' : undefined, number: error.number ?? error.originalError?.number });
    const pool = new driver.ConnectionPool({
      server: transport.server,
      port: Number(target.port || 1433),
      user: decodeURIComponent(target.username),
      password: decodeURIComponent(target.password),
      // The database is named by "database" in the query, as most clients of this protocol write it, or by the path.
      database: target.searchParams.get('database') || decodeURIComponent(target.pathname.slice(1)) || undefined,
      connectionTimeout: 10000,
      requestTimeout: 30000,
      // One connection, so that a transaction opened by one statement holds for the next.
      pool: { max: 1, min: 1 },
      options: { ...transport.options, enableArithAbort: true },
    });
    pool.on('error', () => {});
    try {
      await pool.connect();
      // Standard quoting is this server's default; it is said again so that a server set otherwise reads the same.
      await pool.request().batch('SET QUOTED_IDENTIFIER ON');
    } catch (error) {
      await pool.close().catch(() => {});
      throw told(error);
    }
    return {
      async query(text) {
        // The word that opens a transaction is longer here.
        const statement = String(text).trim().toUpperCase() === 'BEGIN' ? 'BEGIN TRANSACTION' : text;
        try {
          const answer = await pool.request().batch(statement);
          return { rows: (answer.recordset ?? []).map((row) => ({ ...row })) };
        } catch (error) {
          throw told(error);
        }
      },
      warnings: () => [],
      end: () => pool.close(),
    };
  }
  if (protocol === 'cassandra:' || protocol === 'cql:') {
    let driver;
    try {
      ({ default: driver } = await import('cassandra-driver'));
    } catch {
      throw new Error('SQL steps for this server need the "cassandra-driver" package: npm install cassandra-driver');
    }
    const names = { 0x0100: 'BAD_CREDENTIALS', 0x2100: 'UNAUTHORIZED', 0x2200: 'INVALID', 0x2000: 'SYNTAX_ERROR', 0x2300: 'CONFIG_ERROR', 0x2400: 'ALREADY_EXISTS' };
    const told = (error) => {
      // An error at the door comes wrapped: once for the hosts that were tried, and a refused login once more.
      const inner = error.innerErrors ? Object.values(error.innerErrors)[0] : undefined;
      const said = [error, inner, inner?.additionalInfo, error.additionalInfo].find((one) => typeof one?.code === 'number');
      const refused = [error, inner].some((one) => one?.name === 'AuthenticationError');
      const number = said?.code ?? (refused ? 0x0100 : undefined);
      return Object.assign(new Error(said?.message ?? inner?.message ?? error.message), { code: names[number] ?? (number === undefined ? error.name : undefined), number });
    };
    const client = new driver.Client({
      ...transport,
      protocolOptions: { port: Number(target.port || 9042) },
      // One contact point is talked to, whatever its data centre is called: "dc" in the URL names one where it matters.
      ...(target.searchParams.get('dc') ? { localDataCenter: target.searchParams.get('dc') } : { policies: { loadBalancing: new driver.policies.loadBalancing.RoundRobinPolicy() } }),
      credentials: target.username ? { username: decodeURIComponent(target.username), password: decodeURIComponent(target.password) } : undefined,
      keyspace: decodeURIComponent(target.pathname.slice(1)) || undefined,
      socketOptions: { connectTimeout: 10000, readTimeout: 30000 },
    });
    try {
      await client.connect();
    } catch (error) {
      await client.shutdown().catch(() => {});
      throw told(error);
    }
    return {
      async query(text) {
        // This language has no transactions: their words are passed over.
        if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(String(text).trim().toUpperCase())) return { rows: [] };
        try {
          const answer = await client.execute(text);
          return { rows: (answer.rows ?? []).map((row) => JSON.parse(JSON.stringify(Object.fromEntries(row.keys().map((key) => [key, row.get(key)]))))) };
        } catch (error) {
          throw told(error);
        }
      },
      warnings: () => [],
      end: () => client.shutdown(),
    };
  }
  throw new Error(`no SQL driver for ${protocol}`);
}
