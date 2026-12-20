// Where descriptions come from when nobody at hand wrote them: published by the service itself at
// its well-known address, or listed in a catalogue. A source says who to ask, never what to trust:
// every description goes through the same static check and the same acceptance test.

import { OasiError, VERSION, isObject } from '../messages.js';

/** The catalogue kept with the protocol: descriptions that were tried, and where. */
export const DEFAULT_CATALOGUE = 'https://oasi.dev/catalogue/index.json';

const DESCRIPTION_LIMIT = 256 * 1024;
const CATALOGUE_LIMIT = 4 * 1024 * 1024;

async function readJson(url, { fetch: fetchImpl = globalThis.fetch, limit }) {
  let target;
  try {
    target = new URL(url);
  } catch {
    throw new OasiError('invalid_request', `"${url}" is not a URL`);
  }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') throw new OasiError('invalid_request', `${url} is not an http(s) URL`);
  let response;
  try {
    response = await fetchImpl(target, { headers: { accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(15_000) });
  } catch (error) {
    throw new OasiError('not_found', `${target.origin} could not be read: ${error.cause?.code ?? error.message}`, 404);
  }
  if (!response.ok) throw new OasiError('not_found', `${url} answered ${response.status}`, 404);
  const text = await response.text();
  if (text.length > limit) throw new OasiError('invalid_message', `${url} is larger than ${limit} bytes`);
  try {
    return JSON.parse(text);
  } catch {
    throw new OasiError('invalid_message', `${url} is not JSON`);
  }
}

const wellKnown = (service) => `${new URL(service).origin}/.well-known/oasi`;

/**
 * The description at a URL. An address with no path means the service itself: its well-known document.
 * @returns {Promise<{description: object, source: string}>}
 */
export async function readDescription(url, options = {}) {
  const target = new URL(url);
  const source = target.pathname === '/' && !target.search ? wellKnown(url) : target.href;
  const description = await readJson(source, { ...options, limit: DESCRIPTION_LIMIT });
  if (!isObject(description) || description.oasi !== VERSION || description.type !== 'service') {
    throw new OasiError('invalid_message', `${source} is not a ${VERSION} service description`);
  }
  return { description, source };
}

/**
 * What a service publishes about itself, if anything.
 * `speaks` is true when it names its Authority, `operable` when the document says how to operate it.
 */
export async function published(service, options = {}) {
  try {
    const { description, source } = await readDescription(wellKnown(service), options);
    return { description, source, speaks: typeof description.authority === 'string', operable: isObject(description.procedures) && isObject(description.connection) };
  } catch {
    return undefined;
  }
}

/**
 * A catalogue: a list of descriptions somebody keeps. Entries come back with absolute addresses.
 * @returns {Promise<{name?: string, source: string, descriptions: Array<{name: string, url: string, summary?: string, documentation?: string, service?: string, tried?: object}>}>}
 */
export async function readCatalogue(url, options = {}) {
  const catalogue = await readJson(url, { ...options, limit: CATALOGUE_LIMIT });
  if (!isObject(catalogue) || catalogue.oasi !== VERSION || catalogue.type !== 'catalogue' || !Array.isArray(catalogue.descriptions)) {
    throw new OasiError('invalid_message', `${url} is not a ${VERSION} catalogue`);
  }
  const descriptions = [];
  for (const entry of catalogue.descriptions) {
    if (!isObject(entry) || typeof entry.name !== 'string' || typeof entry.url !== 'string') continue;
    let address;
    try {
      address = new URL(entry.url, url);
    } catch {
      continue;
    }
    if (address.protocol !== 'https:' && address.protocol !== 'http:') continue;
    descriptions.push({
      name: entry.name,
      url: address.href,
      ...(typeof entry.summary === 'string' ? { summary: entry.summary } : {}),
      ...(typeof entry.documentation === 'string' ? { documentation: entry.documentation } : {}),
      ...(typeof entry.service === 'string' ? { service: entry.service } : {}),
      ...(isObject(entry.tried) ? { tried: entry.tried } : {}),
    });
  }
  return { ...(typeof catalogue.name === 'string' ? { name: catalogue.name } : {}), source: String(url), descriptions };
}

/** Entries that fit: the exact service URI, or every word given, in name, summary or documentation address. */
export function findInCatalogue(catalogue, { service, words } = {}) {
  const wanted = String(words ?? '').toLowerCase().split(/\s+/).filter(Boolean);
  return catalogue.descriptions.filter((entry) => {
    if (service && entry.service === service) return true;
    if (!wanted.length) return !service;
    const text = `${entry.name} ${entry.summary ?? ''} ${entry.documentation ?? ''} ${entry.service ?? ''}`.toLowerCase();
    return wanted.every((word) => text.includes(word));
  });
}
