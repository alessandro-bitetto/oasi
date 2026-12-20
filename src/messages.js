// Message shapes shared by clients and Authorities. Everything here is plain data validation.

export const VERSION = '0.0.1-draft';

/** Every status a decision can carry. The last four are final. */
export const STATUSES = ['pending', 'granted', 'denied', 'failed', 'revoked', 'expired'];
export const FINAL = new Set(['denied', 'failed', 'revoked', 'expired']);

/** How an Authority learned what a grant can really do. */
export const OBSERVATIONS = ['service', 'probes', 'none'];

export class OasiError extends Error {
  /**
   * @param {string} code machine readable, one of the codes in the specification
   * @param {string} message for people
   * @param {number} [status] HTTP status used by the HTTP transport
   */
  constructor(code, message, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const ID = /^[A-Za-z0-9_-]{16,128}$/;

export function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function fail(message) {
  throw new OasiError('invalid_message', message);
}

// Empty, or nothing but characters that Unicode gives the property White_Space.
const BLANK = /^\p{White_Space}*$/u;

export function normalizeUrl(url) {
  return String(url).replace(/\/+$/, '');
}

/** Checks shared by every signed message. */
export function checkEnvelope(message, types) {
  if (!isObject(message)) fail('message must be an object');
  if (message.oasi !== VERSION) throw new OasiError('unsupported_version', `this implementation speaks ${VERSION}`);
  if (!types.includes(message.type)) fail(`type must be one of ${types.join(', ')}`);
  if (typeof message.id !== 'string' || !ID.test(message.id)) fail('id must be 16 to 128 URL-safe characters');
  if (!Number.isInteger(message.time) || message.time < 0) fail('time must be whole seconds since the Unix epoch');
  if (typeof message.authority !== 'string' || !message.authority) fail('authority must name the Authority');
  return message;
}

/** Length of a text as people count it: in Unicode code points. */
export function textLength(value) {
  return [...value].length;
}

/** Validate the parts of a request that do not depend on the service. */
export function checkRequest(request) {
  checkEnvelope(request, ['request']);
  if (typeof request.service !== 'string' || !request.service) fail('service must name the service');
  if (request.client !== undefined && !(isObject(request.client) && (request.client.name === undefined || (typeof request.client.name === 'string' && textLength(request.client.name) <= 200)))) {
    fail('client.name must be text of at most 200 characters');
  }
  const subject = request.subject;
  if (!isObject(subject) || typeof subject.name !== 'string' || BLANK.test(subject.name) || textLength(subject.name) > 200) {
    fail('subject.name must be 1 to 200 characters');
  }
  if (!isObject(subject.key) || subject.key.kty !== 'EC' || subject.key.crv !== 'P-256' || subject.key.d !== undefined) {
    fail('subject.key must be an EC P-256 public JWK');
  }
  if (typeof request.purpose !== 'string' || BLANK.test(request.purpose) || textLength(request.purpose) > 2000) {
    fail('purpose must say in 1 to 2000 characters why the access is needed');
  }
  if (!Number.isInteger(request.ttl) || request.ttl < 1) fail('ttl must be a positive number of seconds');
  if (!Array.isArray(request.permissions) || request.permissions.length === 0) fail('permissions must list at least one entry');
  const seen = new Set();
  for (const permission of request.permissions) {
    if (!isObject(permission) || typeof permission.id !== 'string' || !permission.id) fail('each permission needs an id');
    const parameters = permission.parameters ?? {};
    if (!isObject(parameters)) fail('permission.parameters must be an object');
    for (const [name, value] of Object.entries(parameters)) {
      if (typeof value !== 'string') fail(`parameter ${name} of ${permission.id} must be a string`);
    }
    for (const key of Object.keys(permission)) {
      if (key !== 'id' && key !== 'parameters') fail(`unknown member ${key} in a permission`);
    }
    const identity = permissionKey(permission);
    if (seen.has(identity)) fail(`permission ${permission.id} is listed twice with the same parameters`);
    seen.add(identity);
  }
  return request;
}

/** Canonical text of one requested permission, used to compare what was asked with what was granted. */
export function permissionKey(permission) {
  const parameters = permission.parameters ?? {};
  const sorted = Object.keys(parameters).sort().map((name) => [name, parameters[name]]);
  return JSON.stringify([permission.id, sorted]);
}

/** True when two permission lists name exactly the same access, in any order. */
export function samePermissions(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
  const left = a.map(permissionKey).sort();
  const right = b.map(permissionKey).sort();
  return left.every((value, index) => value === right[index]);
}

/**
 * Check a request against a service description: every permission exists and every parameter fits.
 * Throws `invalid_request` with a message the requesting agent can act on.
 */
export function checkAgainstDescription(request, description) {
  const known = new Map((description.permissions ?? []).map((permission) => [permission.id, permission]));
  const bad = (message) => {
    throw new OasiError('invalid_request', message);
  };
  for (const asked of request.permissions) {
    const defined = known.get(asked.id);
    if (!defined) bad(`${description.service} has no permission "${asked.id}". Known: ${[...known.keys()].join(', ')}`);
    const declared = defined.parameters ?? {};
    const given = asked.parameters ?? {};
    for (const name of Object.keys(given)) {
      if (!(name in declared)) bad(`permission ${asked.id} takes no parameter "${name}"`);
    }
    for (const [name, rule] of Object.entries(declared)) {
      if (!(name in given)) {
        if (rule.optional) continue;
        bad(`permission ${asked.id} needs parameter "${name}": ${rule.description ?? ''}`.trim());
      }
      const value = given[name];
      if (textLength(value) > (rule.max_length ?? 256)) bad(`parameter ${name} of ${asked.id} is too long`);
      if (/[\u0000-\u001f\u007f]/.test(value)) bad(`parameter ${name} of ${asked.id} contains control characters`);
      if (rule.pattern && !new RegExp(`^(?:${rule.pattern})$`, 'u').test(value)) {
        bad(`parameter ${name} of ${asked.id} must match ${rule.pattern}`);
      }
      if (Array.isArray(rule.values) && !rule.values.includes(value)) {
        bad(`parameter ${name} of ${asked.id} must be one of ${rule.values.join(', ')}`);
      }
    }
  }
  const { min_ttl: least, max_ttl: most } = description.limits ?? {};
  if (Number.isInteger(most) && request.ttl > most) bad(`ttl may be at most ${most} seconds at ${description.service}`);
  if (Number.isInteger(least) && request.ttl < least) bad(`ttl must be at least ${least} seconds at ${description.service}`);
}
