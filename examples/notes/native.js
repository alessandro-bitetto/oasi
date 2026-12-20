// The same Notes service, now speaking OASI itself: it is its own Authority.
// No description procedures, no admin API in between: the service creates the key in its own
// access control and answers the same messages a generic Authority would.
//
// This is all a service has to add to be reachable by every OASI client.

import { Authority, generateKey } from '../../src/index.js';
import { handler } from '../../src/node/index.js';
import { startNotes } from './service.js';

const PERMISSIONS = [
  { id: 'notes.read', description: 'Read every note of one notebook.', parameters: { notebook: { description: 'Notebook id, for example ops', pattern: '[a-z0-9-]{1,40}' } } },
  { id: 'notes.write', description: 'Add notes to one notebook. Does not allow reading it.', parameters: { notebook: { description: 'Notebook id, for example ops', pattern: '[a-z0-9-]{1,40}' } } },
];

/**
 * @param {object} options
 * @param {(context: object) => Promise<{approve: boolean, reason?: string}>} options.approve
 *   The account owner's decision. A real service shows its own consent screen here.
 */
export async function startNativeNotes({ approve, port = 0 } = {}) {
  let route;
  const notes = await startNotes({ port, extra: (request, response) => route?.(request, response) ?? false });
  const url = `${notes.origin}/oasi`;
  const description = {
    oasi: '0.0.1-draft',
    type: 'service',
    service: notes.origin,
    name: 'Notes',
    summary: 'Example service with notebooks, notes and scoped API keys.',
    authority: url,
    permissions: PERMISSIONS,
    limits: { max_ttl: 86400 },
    guarantees: { expiry: 'service', observation: 'service' },
    credential: { type: 'http', origins: [notes.origin] },
  };
  const authority = new Authority({ url, key: await generateKey('sig'), name: 'Notes', approve, approvalUrl: `${notes.origin}/settings/access/{id}` });
  authority.addService({
    description,
    async grant({ id, request, expires }) {
      const scopes = request.permissions.map((permission) => `notes:${permission.id.split('.')[1]}:${permission.parameters.notebook}`);
      const key = notes.createKey({ name: `oasi ${id}`, scopes, expires_at: new Date(expires * 1000).toISOString() });
      return {
        credential: { type: 'http', origins: [notes.origin], headers: { authorization: `Bearer ${key.secret}` } },
        expires,
        // The service is its own witness: it reports the scopes of the key it just made.
        evidence: { observation: 'service', expiry: 'service', entitlements: [...key.scopes].sort(), checked: Math.floor(Date.now() / 1000) },
        state: { key: key.id },
      };
    },
    async revoke({ state }) {
      notes.keys.delete(state?.key);
      return { removed: 'service' };
    },
  });
  const oasi = handler(authority, { wellKnown: () => description });
  route = async (request, response) => {
    const path = new URL(request.url, 'http://local').pathname;
    if (path !== '/.well-known/oasi' && path !== '/oasi' && !path.startsWith('/oasi/')) return false;
    await oasi(request, response);
    return true;
  };
  return { ...notes, authority };
}
