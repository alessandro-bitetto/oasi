// The owner's console of a generic Authority: one page and a small JSON API behind the owner token.
// It is where requests are approved, grants ended, manual steps done and proposed descriptions tried.

import { timingSafeEqual } from 'node:crypto';

const PAGE = String.raw`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OASI Authority</title>
<style>
  :root { color-scheme: light dark; --line: color-mix(in srgb, currentColor 16%, transparent); --soft: color-mix(in srgb, currentColor 6%, transparent); --ok: #1f8a4c; --bad: #c0392b; --accent: #2b6cb0; }
  body { font: 15px/1.5 system-ui, sans-serif; margin: 0 auto; max-width: 880px; padding: 28px 20px 80px; }
  h1 { font-size: 20px; margin: 0 0 4px; } h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .08em; opacity: .7; margin: 34px 0 10px; }
  .card { border: 1px solid var(--line); border-radius: 12px; padding: 16px 18px; margin: 0 0 12px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; } .grow { flex: 1; }
  .muted { opacity: .65; } .small { font-size: 13px; } code, .mono { font: 13px ui-monospace, Menlo, monospace; }
  .code { font: 600 22px ui-monospace, Menlo, monospace; letter-spacing: .12em; }
  ul { margin: 6px 0; padding-left: 20px; } li { margin: 2px 0; }
  button { font: inherit; padding: 7px 14px; border-radius: 8px; border: 1px solid var(--line); background: var(--soft); color: inherit; cursor: pointer; }
  button.primary { background: var(--accent); border-color: var(--accent); color: white; } button.danger { color: var(--bad); }
  input { font: inherit; padding: 7px 10px; border-radius: 8px; border: 1px solid var(--line); background: transparent; color: inherit; width: 100%; box-sizing: border-box; }
  label { display: block; margin: 8px 0 2px; font-size: 13px; }
  .pill { font-size: 12px; padding: 2px 8px; border-radius: 99px; background: var(--soft); border: 1px solid var(--line); }
  .ok { color: var(--ok); } .bad { color: var(--bad); } .empty { opacity: .55; padding: 6px 0; }
  .warn { border-left: 3px solid #d69e2e; padding: 4px 10px; margin: 8px 0; background: var(--soft); }
</style>
<h1>OASI Authority</h1>
<div class="muted small" id="who"></div>
<div id="gate" class="card" hidden>
  <label for="token">Owner token</label>
  <div class="row"><input id="token" type="password" class="grow" autocomplete="off"><button class="primary" id="enter">Open</button></div>
  <div class="small muted">The token was printed when the Authority started.</div>
</div>
<main id="main" hidden>
  <h2>Waiting for you</h2><div id="waiting"></div>
  <h2>Proposed services</h2><div id="proposals"></div>
  <h2>Access in force</h2><div id="active"></div>
  <h2>Connected services</h2><div id="services"></div>
  <h2>Standing approvals</h2><div id="rules"></div>
  <h2>History</h2><div id="history"></div>
</main>
<script>
const base = location.pathname.replace(/\/owner\/?$/, '');
const fromUrl = new URLSearchParams(location.search).get('token');
if (fromUrl) { sessionStorage.setItem('oasi-owner', fromUrl); history.replaceState(null, '', location.pathname + location.hash); }
let token = sessionStorage.getItem('oasi-owner') || '';
const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const span = (seconds) => seconds >= 86400 ? Math.round(seconds / 8640) / 10 + ' days' : seconds >= 3600 ? Math.round(seconds / 360) / 10 + ' hours' : seconds >= 60 ? Math.round(seconds / 60) + ' minutes' : seconds + ' seconds';
const when = (time) => new Date(time * 1000).toLocaleString();
const perms = (list) => '<ul>' + list.map((p) => '<li><b>' + esc(p.id) + '</b>' + (Object.keys(p.parameters || {}).length ? ' <span class="mono">' + esc(Object.entries(p.parameters).map(([k, v]) => k + '=' + v).join(', ')) + '</span>' : '') + (p.description ? '<br><span class="muted">' + esc(p.description) + '</span>' : '') + '</li>').join('') + '</ul>';
// What a grant of a service comes with, in the owner's words, and what the description admits it cannot do.
const terms = (g, caveats) => { g = g || {}; return '<div class="small muted">'
  + ({ service: 'After a grant the service is asked what it really gave.', probes: 'After a grant the access is tried, to see that it does what was approved and no more of what can be tried.', none: 'Nothing checks what the service really gives.' })[g.observation || 'none']
  + ' ' + ({ service: 'The service ends the access by itself.', owner: '<b class="bad">Nothing ends this access by itself: when it is over you are asked to remove it by hand at the service.</b>' })[g.expiry] || 'This Authority removes the access when it ends.')
  + (g.backstop ? ' If this Authority cannot do that, the description says the service ends it at most ' + Math.ceil(g.backstop / 3600) + ' h later (not tried).' : '')
  + (g.removal === 'expiry' ? ' <b class="bad">Once given, it cannot be withdrawn before it ends.</b>' : '')
  + (g.removal === 'owner' ? ' <b class="bad">Withdrawing it needs you, by hand, at the service.</b>' : '')
  + '</div>' + ((caveats || []).length ? '<ul class="small">' + caveats.map((c) => '<li>' + esc(c) + '</li>').join('') + '</ul>' : ''); };
async function api(path, body) {
  const response = await fetch(base + '/owner/api/' + path, { method: body ? 'POST' : 'GET', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  if (response.status === 401) { $('gate').hidden = false; $('main').hidden = true; throw new Error('token'); }
  const data = await response.json();
  if (!response.ok) throw new Error(data.message || 'failed');
  return data;
}
async function act(path, body) { try { await api(path, body); } catch (error) { if (error.message !== 'token') alert(error.message); } refresh(); }
const drafts = {};
function keep(root) { root.querySelectorAll('input[data-key]').forEach((input) => { drafts[input.dataset.key] = input.value; }); }
function restore(root) { root.querySelectorAll('input[data-key]').forEach((input) => { if (drafts[input.dataset.key] !== undefined) input.value = drafts[input.dataset.key]; }); }
function fields(prefix, root) { const out = {}; root.querySelectorAll('input[data-key^="' + prefix + '"]').forEach((input) => { if (input.value) out[input.dataset.key.slice(prefix.length)] = input.value; }); return out; }
function render(state) {
  $('who').textContent = state.authority.name + ' at ' + state.authority.url;
  const main = $('main'); keep(main);
  const w = state.waiting;
  $('waiting').innerHTML = (w.approvals.map((a) => '<div class="card" id="' + esc(a.id) + '"><div class="row"><div class="grow"><b>' + esc(a.subject) + '</b> asks for access to <b>' + esc(a.service.name) + '</b> for ' + span(a.ttl) + '</div><div class="code" title="Compare with the code your agent shows">' + esc(a.code) + '</div></div>' + perms(a.permissions) + '<div><span class="muted">Purpose:</span> ' + esc(a.purpose) + '</div>' + terms(a.guarantees, a.caveats) + '<div class="small muted">Asked by ' + esc(a.client || 'an unnamed client') + ', key <span class="mono">' + esc(a.requester.slice(0, 16)) + '</span></div><div class="row" style="margin-top:12px"><button class="primary" data-act="approve" data-id="' + esc(a.id) + '">Approve</button><button data-act="approve-always" data-id="' + esc(a.id) + '">Approve, and whenever this client asks the same</button><button class="danger" data-act="deny" data-id="' + esc(a.id) + '">Refuse</button></div></div>').join('')
    + w.tasks.map((t) => '<div class="card"><b>' + esc(t.title) + '</b><ul>' + (t.instructions || []).map((i) => '<li>' + esc(i) + '</li>').join('') + '</ul>' + (t.url ? '<div><a href="' + esc(t.url) + '" target="_blank" rel="noopener noreferrer">' + esc(t.url) + '</a></div>' : '') + Object.entries(t.inputs || {}).map(([name, rule]) => '<label>' + esc(rule.description || name) + '</label><input data-key="task:' + esc(t.id) + ':' + esc(name) + '" type="' + (rule.secret ? 'password' : 'text') + '" autocomplete="off">').join('') + '<div class="row" style="margin-top:12px">' + (t.browser ? '' : '<button class="primary" data-act="answer" data-id="' + esc(t.id) + '">Done</button>') + '<button class="danger" data-act="cancel" data-id="' + esc(t.id) + '">I will not do this</button></div></div>').join('')) || '<div class="empty">Nothing is waiting.</div>';
  $('proposals').innerHTML = w.proposals.map((p) => '<div class="card"><div><b>' + esc(p.name) + '</b> <span class="pill">proposed by key ' + esc(p.requester.slice(0, 12)) + '</span></div>' + (p.documentation ? '<div class="small"><a href="' + esc(p.documentation) + '" target="_blank" rel="noopener noreferrer">' + esc(p.documentation) + '</a></div>' : '') + (p.note ? '<div class="small muted">' + esc(p.note) + '</div>' : '') + (p.source ? '<div class="small ' + (p.published === 'different' ? 'bad' : 'muted') + '">' + ({ same: 'The same text is published at ', different: 'The proposer names a source that publishes a different text: ', unreachable: 'The source the proposer names could not be read: ' }[p.published] || 'The proposer says it was read from ') + '<span class="mono">' + esc(p.source) + '</span></div>' : '') + '<div style="margin-top:8px">It would let clients ask for:</div>' + perms(p.permissions) + terms(p.guarantees, p.caveats) + '<div class="warn small"><b>It needs from you:</b> ' + esc(p.requires) + '<br><b>Your values are sent only to:</b> <span class="mono">' + esc(p.origins.join(', ')) + '</span></div>' + p.warnings.map((x) => '<div class="small muted">Note: ' + esc(x) + '</div>').join('') + (p.report ? '<ul>' + p.report.checks.map((c) => '<li class="' + (c.ok ? 'ok' : 'bad') + '">' + esc(c.name) + (c.detail ? ' <span class="muted">' + esc(c.detail) + '</span>' : '') + '</li>').join('') + '</ul>' : '') + (p.report && p.report.ok ? '<div class="row"><button class="primary" data-act="accept" data-id="' + esc(p.id) + '">Connect this service</button><button class="danger" data-act="reject" data-id="' + esc(p.id) + '">Discard</button></div>' : p.inputs.map((i) => '<label>' + esc(i.description || i.name) + (i.optional ? ' (optional)' : '') + (i.secret ? '' : ' <span class="muted">(not protected: clients may be shown this value, never enter a password or a token here)</span>') + '</label><input data-key="c:' + esc(p.id) + ':' + esc(i.name) + '" type="' + (i.secret ? 'password' : 'text') + '" placeholder="' + esc(i.example || '') + '" autocomplete="off">').join('') + '<div class="small muted" style="margin-top:10px">To try it, name one resource it may use and one it must not reach.</div>' + [...new Set(p.permissions.flatMap((x) => x.parameters))].map((name) => '<div class="row"><div class="grow"><label>' + esc(name) + ' to test with</label><input data-key="p:' + esc(p.id) + ':' + esc(name) + '" value="' + esc((p.test.parameters || {})[name] || '') + '"></div><div class="grow"><label>' + esc(name) + ' that must stay out of reach</label><input data-key="o:' + esc(p.id) + ':' + esc(name) + '" value="' + esc((p.test.outside || {})[name] || '') + '"></div></div>').join('') + '<div class="row" style="margin-top:12px"><button class="primary" data-act="try" data-id="' + esc(p.id) + '">Try it on my account</button><button data-act="try-retries" data-id="' + esc(p.id) + '">Try it, and let the proposer correct it up to 5 times</button><button class="danger" data-act="reject" data-id="' + esc(p.id) + '">Discard</button></div>') + '</div>').join('') || '<div class="empty">No proposals.</div>';
  const active = state.grants.filter((g) => g.status === 'granted');
  $('active').innerHTML = active.map((g) => '<div class="card"><div class="row"><div class="grow"><b>' + esc(g.subject) + '</b> at <span class="mono">' + esc(g.service) + '</span></div><button class="danger" data-act="revoke" data-id="' + esc(g.id) + '">End now</button></div>' + perms(g.permissions) + '<div class="small muted">Until ' + when(g.expires) + '. Checked by: ' + esc(g.evidence.observation) + '. Ended by: ' + esc(g.evidence.expiry) + '. Purpose: ' + esc(g.purpose) + '</div></div>').join('') || '<div class="empty">No access is in force.</div>';
  $('services').innerHTML = state.services.map((s) => '<div class="card"><div class="row"><div class="grow"><b>' + esc(s.name) + '</b> <span class="mono small">' + esc(s.service) + '</span></div><button class="danger" data-act="disconnect" data-id="' + esc(s.service) + '">Disconnect</button></div>' + perms(s.permissions.map((p) => ({ id: p.id, description: p.description }))) + terms(s.guarantees, s.caveats) + '</div>').join('') || '<div class="empty">No service is connected. Connect one with <code>oasi authority connect</code>, or let an agent propose it.</div>';
  $('rules').innerHTML = state.rules.map((r) => '<div class="card"><div class="row"><div class="grow">Client key <span class="mono">' + esc(r.requester.slice(0, 16)) + '</span> at <span class="mono">' + esc(r.service) + '</span>, up to ' + span(r.max_ttl) + '</div><button class="danger" data-act="unrule" data-id="' + esc(r.id) + '">Remove</button></div>' + perms(r.permissions) + '</div>').join('') || '<div class="empty">Every request waits for you.</div>';
  $('history').innerHTML = state.grants.filter((g) => g.status !== 'granted' && g.status !== 'pending').slice(0, 30).map((g) => '<div class="small"><span class="pill">' + esc(g.status) + '</span> ' + esc(g.subject) + ' at <span class="mono">' + esc(g.service) + '</span>, ' + when(g.created) + (g.reason ? ' <span class="muted">' + esc(g.reason) + '</span>' : '') + '</div>').join('') || '<div class="empty">Nothing yet.</div>';
  restore(main);
}
document.addEventListener('click', (event) => {
  const button = event.target.closest('button[data-act]'); if (!button) return;
  const id = button.dataset.id, card = button.closest('.card');
  const run = { approve: () => act('approve', { id }), 'approve-always': () => act('approve', { id, always: true }), deny: () => act('deny', { id }), revoke: () => act('revoke', { id }),
    answer: () => act('answer', { id, values: fields('task:' + id + ':', card) }), cancel: () => act('cancel', { id }), unrule: () => act('rule/remove', { id }), disconnect: () => confirm('Disconnect ' + id + '?') && act('disconnect', { service: id }),
    try: () => tryIt(id, card, 0), 'try-retries': () => tryIt(id, card, 5), accept: () => act('proposal/accept', { id }), reject: () => act('proposal/reject', { id }) }[button.dataset.act];
  if (run) run();
});
async function tryIt(id, card, retries) { const body = { id, connection: fields('c:' + id + ':', card), parameters: fields('p:' + id + ':', card), outside: fields('o:' + id + ':', card), retries }; card.style.opacity = .5; await act('proposal/try', body); }
async function refresh() { try { const state = await api('state'); $('gate').hidden = true; $('main').hidden = false; render(state); } catch (error) { if (error.message !== 'token') console.error(error); } }
$('enter').onclick = () => { token = $('token').value.trim(); sessionStorage.setItem('oasi-owner', token); refresh(); };
refresh(); setInterval(refresh, 3000);
</script>
</html>`;

function same(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
}

function reply(response, status, body, type = 'application/json') {
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  response.writeHead(status, {
    'content-type': type,
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
  });
  response.end(payload);
}

async function readJsonBody(request) {
  let raw = '';
  for await (const chunk of request) {
    raw += chunk;
    if (raw.length > 256 * 1024) throw new Error('too large');
  }
  return raw ? JSON.parse(raw) : {};
}

/**
 * The `fallback` for the HTTP handler of a generic Authority: serves the console under `{authority}/owner`.
 * @param {import('./generic.js').GenericAuthority} generic
 */
export function ownerConsole(generic) {
  const base = `${new URL(generic.authority.url).pathname.replace(/\/+$/, '')}/owner`;
  return async (request, response) => {
    const target = new URL(request.url, 'http://local');
    const path = target.pathname.replace(/\/+$/, '');
    if (request.method === 'GET' && path === `${base.slice(0, -'/owner'.length)}/callback`) {
      const known = generic.callback(Object.fromEntries(target.searchParams));
      const words = known ? 'Done. You can close this page and go back to the Authority.' : 'Nothing was waiting for this answer. It may have been used already.';
      return reply(response, known ? 200 : 404, `<!doctype html><meta charset="utf-8"><title>OASI Authority</title><body style="font:16px system-ui;margin:15vh auto;max-width:30em;text-align:center">${words}</body>`, 'text/html; charset=utf-8'), true;
    }
    if (path !== base && !path.startsWith(`${base}/`)) return false;
    if (request.method === 'GET' && path === base) return reply(response, 200, PAGE, 'text/html; charset=utf-8'), true;
    const token = /^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1] ?? '';
    if (!same(token, generic.ownerToken)) return reply(response, 401, { message: 'owner token required' }), true;
    const action = path.slice(`${base}/api/`.length);
    try {
      if (request.method === 'GET' && action === 'state') {
        return reply(response, 200, {
          authority: { url: generic.authority.url, name: generic.authority.name },
          waiting: await generic.waiting(),
          grants: await generic.grants(),
          services: generic.services(),
          rules: generic.rules(),
          problems: generic.problems,
        }), true;
      }
      if (request.method !== 'POST') return reply(response, 405, { message: 'method not allowed' }), true;
      const body = await readJsonBody(request);
      const actions = {
        approve: () => generic.approve(body.id, { ttl: body.ttl, always: body.always }),
        deny: () => generic.deny(body.id, body.reason),
        revoke: () => generic.revoke(body.id).then(() => undefined),
        answer: () => generic.answer(body.id, body.values ?? {}),
        cancel: () => generic.cancel(body.id),
        'rule/remove': () => generic.removeRule(body.id),
        disconnect: () => generic.disconnect(body.service),
        connect: () => generic.connect(body.description, body.connection ?? {}, { test: body.test, baseline: body.baseline }),
        'proposal/try': () => generic.tryProposal(body.id, { connection: body.connection ?? {}, parameters: body.parameters, outside: body.outside, retries: body.retries, baseline: body.baseline }),
        'proposal/accept': () => generic.acceptProposal(body.id).then(({ service }) => ({ service })),
        'proposal/reject': () => generic.rejectProposal(body.id, body.reason),
      };
      if (!actions[action]) return reply(response, 404, { message: 'no such action' }), true;
      const result = await actions[action]();
      return reply(response, 200, result ?? { ok: true }), true;
    } catch (error) {
      return reply(response, 400, { message: error.message }), true;
    }
  };
}
