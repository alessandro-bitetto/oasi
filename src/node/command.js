// Sessions for descriptions with "command" steps: services that are managed over a wire protocol of
// their own. A driver is named by the scheme of the connection URL and speaks one protocol, which
// many servers share. It knows nothing about any service: what a command means is in the description.

import net from 'node:net';
import tls from 'node:tls';

/** The schemes of the connection URLs this Authority has a driver for. */
export const COMMAND_PROTOCOLS = ['redis:', 'rediss:', 'mongodb:', 'mongodb+srv:'];

const told = (message, code, number) => Object.assign(new Error(message), { code, number });

// ---- A protocol of lines: one command is a list of words, and the answer is text, a number, nothing, or a list of these.

/** Reads the answers of the server out of the bytes received so far. */
class Replies {
  #buffer = Buffer.alloc(0);

  push(chunk) {
    this.#buffer = Buffer.concat([this.#buffer, chunk]);
  }

  /** The next whole answer, or undefined while it has not all arrived. */
  take() {
    const parsed = this.#read(0);
    if (!parsed) return undefined;
    this.#buffer = this.#buffer.subarray(parsed.next);
    return parsed;
  }

  #line(from) {
    const end = this.#buffer.indexOf('\r\n', from);
    return end < 0 ? undefined : { text: this.#buffer.toString('utf8', from, end), next: end + 2 };
  }

  #read(from) {
    if (from >= this.#buffer.length) return undefined;
    const kind = String.fromCharCode(this.#buffer[from]);
    const line = this.#line(from + 1);
    if (!line) return undefined;
    if (kind === '+') return { value: line.text, next: line.next };
    if (kind === '-') return { error: line.text, next: line.next };
    if (kind === ':') return { value: Number(line.text), next: line.next };
    if (kind === '_') return { value: null, next: line.next };
    if (kind === '#') return { value: line.text === 't', next: line.next };
    if (kind === ',' || kind === '(') return { value: Number(line.text), next: line.next };
    if (kind === '$' || kind === '=' || kind === '!') {
      const length = Number(line.text);
      if (length < 0) return { value: null, next: line.next };
      if (this.#buffer.length < line.next + length + 2) return undefined;
      const text = this.#buffer.toString('utf8', line.next, line.next + length);
      return kind === '!' ? { error: text, next: line.next + length + 2 } : { value: text, next: line.next + length + 2 };
    }
    if (kind === '*' || kind === '~' || kind === '>' || kind === '%') {
      const count = Number(line.text) * (kind === '%' ? 2 : 1);
      if (count < 0) return { value: null, next: line.next };
      const items = [];
      let at = line.next;
      for (let index = 0; index < count; index += 1) {
        const item = this.#read(at);
        if (!item) return undefined;
        // An error inside a list is an answer like the others: it is shown as its text.
        items.push(item.error !== undefined ? item.error : item.value);
        at = item.next;
      }
      return { value: items, next: at };
    }
    throw told(`the server sent something that is not an answer of this protocol (${JSON.stringify(kind)})`, 'PROTOCOL');
  }
}

async function openLines(target, { ca } = {}) {
  const secure = target.protocol === 'rediss:';
  const options = { host: target.hostname, port: Number(target.port || 6379) };
  const socket = await new Promise((resolve, reject) => {
    const opened = secure ? tls.connect({ ...options, servername: target.hostname, ...(ca ? { ca } : {}) }) : net.connect(options);
    const timer = setTimeout(() => opened.destroy(told('the server did not answer in 10 seconds', 'TIMEOUT')), 10000);
    opened.once(secure ? 'secureConnect' : 'connect', () => {
      clearTimeout(timer);
      resolve(opened);
    });
    opened.once('error', (error) => {
      clearTimeout(timer);
      reject(told(error.message, error.code));
    });
  });
  const replies = new Replies();
  let waiting;
  let broken;
  const settle = () => {
    if (!waiting) return;
    let reply;
    try {
      reply = replies.take();
    } catch (error) {
      broken = error;
    }
    if (broken) {
      waiting.reject(broken);
      waiting = undefined;
    } else if (reply) {
      waiting.resolve(reply);
      waiting = undefined;
    }
  };
  socket.on('data', (chunk) => {
    replies.push(chunk);
    settle();
  });
  socket.on('error', (error) => {
    broken = told(error.message, error.code);
    settle();
  });
  socket.on('close', () => {
    broken ??= told('the server closed the connection', 'CLOSED');
    settle();
  });
  const send = async (words) => {
    if (broken) throw broken;
    if (!Array.isArray(words) || words.length === 0 || words.some((word) => !['string', 'number', 'boolean'].includes(typeof word))) {
      throw told('a command of this protocol is a list of words: text or numbers', 'COMMAND');
    }
    const parts = words.map((word) => Buffer.from(String(word), 'utf8'));
    const reply = await new Promise((resolve, reject) => {
      // Only the timer of this request may end it. After a timeout the next answer could
      // belong to the old request, so that session cannot be reused.
      const timer = setTimeout(() => {
        broken = told('the server did not answer in 30 seconds', 'TIMEOUT');
        socket.destroy();
        settle();
      }, 30000).unref();
      waiting = {
        resolve(value) { clearTimeout(timer); resolve(value); },
        reject(error) { clearTimeout(timer); reject(error); },
      };
      socket.write(Buffer.concat([Buffer.from(`*${parts.length}\r\n`), ...parts.flatMap((part) => [Buffer.from(`$${part.length}\r\n`), part, Buffer.from('\r\n')])]));
    });
    if (reply.error !== undefined) {
      // The first word of an error is its code, in capitals: NOPERM, WRONGPASS, NOAUTH.
      const [, code, message] = /^([A-Z][A-Z0-9_]*)\s*(.*)$/s.exec(reply.error) ?? [undefined, 'ERR', reply.error];
      throw told(message || reply.error, code);
    }
    return reply.value;
  };
  const user = decodeURIComponent(target.username);
  const password = decodeURIComponent(target.password);
  try {
    if (password) await send(user ? ['AUTH', user, password] : ['AUTH', password]);
    const place = decodeURIComponent(target.pathname.slice(1));
    if (place) await send(['SELECT', place]);
  } catch (error) {
    socket.destroy();
    throw error;
  }
  return {
    run: (words) => send(words),
    end: async () => {
      socket.destroy();
    },
  };
}

// ---- A protocol of documents: one command is a document, run in a database, and the answer is a document.

async function openDocuments(url, { ca } = {}) {
  let driver;
  try {
    driver = await import('mongodb');
  } catch {
    throw new Error('command steps for this protocol need the "mongodb" package: npm install mongodb');
  }
  const fail = (error) => told(error.message, error.codeName ?? error.code ?? error.name, typeof error.code === 'number' ? error.code : undefined);
  const client = new driver.MongoClient(url, { serverSelectionTimeoutMS: 10000, connectTimeoutMS: 10000, ...(ca ? { tls: true, ca } : {}) });
  const fallback = decodeURIComponent(new URL(url).pathname.slice(1)) || 'admin';
  try {
    await client.connect();
    // A wrong password is only found out by the first command.
    await client.db(fallback).command({ ping: 1 });
  } catch (error) {
    await client.close().catch(() => {});
    throw fail(error);
  }
  return {
    async run(document, { target } = {}) {
      if (document === null || typeof document !== 'object' || Array.isArray(document)) throw told('a command of this protocol is a document', 'COMMAND');
      try {
        const answer = await client.db(target || fallback).command(document);
        // Plain JSON: the types this protocol adds are written as the protocol itself writes them in JSON.
        return JSON.parse(driver.BSON.EJSON.stringify(answer, { relaxed: true }));
      } catch (error) {
        throw fail(error);
      }
    },
    end: () => client.close(),
  };
}

/**
 * Open a session for commands at a connection URL.
 * @returns {Promise<{run: (value: any, options?: {target?: string}) => Promise<any>, end: () => Promise<void>}>}
 */
export async function openCommand(url, options = {}) {
  const target = new URL(url);
  if (target.protocol === 'redis:' || target.protocol === 'rediss:') return openLines(target, options);
  if (target.protocol === 'mongodb:' || target.protocol === 'mongodb+srv:') return openDocuments(url, options);
  throw new Error(`no driver for commands over ${target.protocol}`);
}
