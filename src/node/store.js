// File storage for an Authority's state: one JSON file per record, readable by the owner only.

import { chmod, mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

const SAFE = /^[A-Za-z0-9_-]{1,160}$/;

async function writePrivate(path, value) {
  await mkdir(join(path, '..'), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${randomUUID()}.tmp`;
  await writeFile(temporary, JSON.stringify(value, null, 2), { mode: 0o600 });
  await rename(temporary, path);
}

async function readJson(path) {
  try {
    return JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
}

/** A directory of JSON documents addressed by id. */
export class FileStore {
  constructor(directory) {
    this.directory = directory;
  }

  async #ready() {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await chmod(this.directory, 0o700);
  }

  #path(id) {
    if (!SAFE.test(id)) throw new Error('unsafe id');
    return join(this.directory, `${id}.json`);
  }

  async get(id) {
    return readJson(this.#path(id));
  }

  async put(record) {
    await this.#ready();
    await writePrivate(this.#path(record.id), record);
  }

  async list() {
    await this.#ready();
    const names = (await readdir(this.directory)).filter((name) => name.endsWith('.json'));
    const records = await Promise.all(names.map((name) => readJson(join(this.directory, name))));
    return records.filter(Boolean);
  }

  async delete(id) {
    await rm(this.#path(id), { force: true });
  }
}

/** Read a JSON file, or create it with `make()` when it does not exist yet. The file is private to the owner. */
export async function loadOrCreate(path, make) {
  const existing = await readJson(path);
  if (existing !== undefined) return existing;
  const created = await make();
  await mkdir(join(path, '..'), { recursive: true, mode: 0o700 });
  await writePrivate(path, created);
  return created;
}

export { readJson, writePrivate };
