// Sign-in tests (AUTH_PROVIDER=entra/oidc) against a real Redis and the
// provider stand-in in oidc-mock.js.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { createApp } from '../src/app.js';
import { loadConfig } from './defaults.js';
import { Store } from '../src/store.js';
import { loadTheme } from '../src/theme.js';
import { Auth } from '../src/auth.js';
import { encryptSecret, unlockKey, verifierFor, decryptSecret } from '../public/js/vanishly-crypto.js';
import { makeCertificate, startMock } from './oidc-mock.js';

const haveRedis = Boolean(process.env.REDIS_URL) || spawnSync('redis-server', ['--version']).status === 0;
const opts = { skip: !haveRedis && 'no Redis (set REDIS_URL or install redis-server)' };
const TENANT = '11111111-2222-3333-4444-555555555555';
const OTHER_TENANT = '99999999-2222-3333-4444-555555555555';
const CLIENT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const SECRET = 'client-secret-for-tests';
const IT = '0f0f0f0f-1111-2222-3333-444444444444';
const HR = '0e0e0e0e-1111-2222-3333-444444444444';
const ALICE = { oid: '00000000-0000-0000-0000-00000000000a', tid: TENANT, name: 'Alice Example', preferred_username: 'alice@example.com' };
const BOB = { oid: '00000000-0000-0000-0000-00000000000b', tid: TENANT, name: 'Bob Example', preferred_username: 'Bob@Example.com' };
const CAROL = { oid: '00000000-0000-0000-0000-00000000000c', tid: TENANT, name: 'Carol', preferred_username: 'carol@example.com' };

/** @type {any} */ let redisProc;
let redisUrl = '';
/** @type {Awaited<ReturnType<typeof startMock>>} */ let mock;
/** @type {(() => Promise<void>)[]} */ const closers = [];

before(async () => {
  if (!haveRedis) return;
  redisUrl = process.env.REDIS_URL || '';
  if (!redisUrl) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    redisProc = spawn('redis-server', ['--port', String(port), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
    redisUrl = `redis://127.0.0.1:${port}`;
    await new Promise((r) => setTimeout(r, 300));
  }
  mock = await startMock({ tenant: TENANT, clientId: CLIENT, clientSecret: SECRET });
});

after(async () => {
  for (const c of closers) await c();
  await mock?.close();
  redisProc?.kill();
});

let n = 0;
/**
 * An app with sign-in on; BASE_URL is its own address.
 * @param {Record<string, string>} env
 */
async function startApp(env = {}) {
  /** @type {any} */ let handler = null;
  const server = createServer((req, res) => handler(req, res));
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  const base = `http://127.0.0.1:${/** @type {import('node:net').AddressInfo} */ (server.address()).port}`;
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `authtest${process.pid}-${n++}:`,
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    ACCESS_LOG_ENABLE: 'false',
    PASSPHRASE_ATTEMPTS: '2',
    BASE_URL: base,
    AUTH_PROVIDER: 'entra',
    ENTRA_TENANT_ID: TENANT,
    ENTRA_CLIENT_ID: CLIENT,
    ENTRA_CLIENT_SECRET: SECRET,
    ENTRA_AUTHORITY: mock.base,
    ENTRA_GRAPH_URL: mock.base,
    AUTH_SECRET: 'x'.repeat(40),
    ...env,
  });
  const store = await Store.connect(redisUrl, config);
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  handler = app;
  closers.push(async () => {
    server.close();
    await store.close();
  });
  /**
   * @param {string} path
   * @param {{ body?: any, cookie?: string, bearer?: string, headers?: Record<string, string> }} [o]
   */
  const call = async (path, o = {}) => {
    const res = await fetch(base + path, {
      method: o.body === undefined ? 'GET' : 'POST',
      headers: {
        'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0',
        // A browser with the session marks its requests (CSRF check, auth.sameOrigin).
        ...(o.cookie ? { Cookie: o.cookie, ...(o.headers?.Origin ? {} : { 'Sec-Fetch-Site': 'same-origin' }) } : {}),
        ...(o.bearer ? { Authorization: `Bearer ${o.bearer}` } : {}),
        ...o.headers,
      },
      body: o.body === undefined ? undefined : JSON.stringify(o.body),
      redirect: 'manual',
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    return { status: res.status, data, headers: res.headers };
  };
  /**
   * Signs in like a browser: /auth/login -> provider -> /auth/callback.
   * @param {Record<string, any>} claims
   * @param {string} [returnTo]
   */
  const login = async (claims, returnTo = '/') => {
    mock.user = claims;
    const start = await fetch(`${base}/auth/login?return=${encodeURIComponent(returnTo)}`, { redirect: 'manual' });
    assert.equal(start.status, 303);
    const atProvider = await fetch(String(start.headers.get('location')), { redirect: 'manual' });
    const callback = String(atProvider.headers.get('location'));
    assert.ok(callback.startsWith(`${base}/auth/callback?`));
    // The browser that started the login holds its state in a cookie.
    const state = String(start.headers.get('set-cookie')).split(';')[0];
    const done = await fetch(callback, { redirect: 'manual', headers: { cookie: state } });
    const cookie = String(done.headers.get('set-cookie') || '').split(';')[0];
    return { status: done.status, location: done.headers.get('location'), cookie, callback, state };
  };
  return { base, call, login, config, app, store };
}

/** @param {any} call @param {string} cookie @param {any} extra */
async function create(call, cookie, extra = {}, secret = 'for the chosen ones', pass = '') {
  const { key, payload } = await encryptSecret(secret, pass);
  const r = await call('/api/v1/secrets', { cookie, body: { ...payload, ttl: 600, ...extra } });
  return { ...r, key };
}

test('sign-in off: recipients are refused, nothing else changes', opts, async () => {
  const config = loadConfig({ REDIS_URL: redisUrl, REDIS_PREFIX: `authoff${process.pid}:`, ACCESS_LOG_ENABLE: 'false' });
  assert.equal(config.auth, null);
  const store = await Store.connect(redisUrl, config);
  const server = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' }).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  closers.push(async () => {
    server.close();
    await store.close();
  });
  const base = `http://127.0.0.1:${/** @type {import('node:net').AddressInfo} */ (server.address()).port}`;
  const { payload } = await encryptSecret('x');
  const post = (/** @type {any} */ b) =>
    fetch(`${base}/api/v1/secrets`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify(b) });
  const r = await post({ ...payload, recipients: ['a@example.com'] });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, 'recipients_disabled');
  assert.equal((await post({ ...payload, recipients: [] })).status, 201);
  const home = await (await fetch(base)).text();
  assert.doesNotMatch(home, /auth\/login|recipients-wrap/);
  assert.equal((await fetch(`${base}/auth/login`, { redirect: 'manual' })).status, 404);
});

test('login: state, nonce and PKCE; creators must sign in', opts, async () => {
  const { call, login, base } = await startApp();
  // Not signed in: the home page asks for a sign-in, the API refuses.
  const home = await call('/');
  assert.equal(home.status, 200);
  assert.match(home.data, /href="\/auth\/login\?return=\/"/);
  assert.doesNotMatch(home.data, /create-form/);
  const { payload } = await encryptSecret('x');
  const anon = await call('/api/v1/secrets', { body: { ...payload } });
  assert.equal(anon.status, 401);
  assert.equal(anon.data.error, 'login_required');

  const a = await login(ALICE, '/');
  assert.equal(a.status, 303);
  assert.equal(a.location, '/');
  assert.match(a.cookie, /^vanishly-session=[A-Za-z0-9_-]{43}$/);
  const q = /** @type {URLSearchParams} */ (mock.lastAuthorize);
  assert.equal(q.get('redirect_uri'), `${base}/auth/callback`);
  assert.equal(q.get('code_challenge_method'), 'S256');
  assert.ok(q.get('nonce') && q.get('state'));
  // The state works once.
  const again = await fetch(a.callback, { redirect: 'manual', headers: { cookie: a.state } });
  assert.equal(again.status, 400);
  // The state cookie: HttpOnly, SameSite=Lax, only for the callback.
  assert.match(a.state, /^vanishly-login=[A-Za-z0-9_-]{16,128}$/);
  // Only the browser that started the login may finish it (login CSRF):
  // no cookie or another login's cookie is refused, and the state stays usable.
  mock.user = ALICE;
  const start = await fetch(`${base}/auth/login?return=%2F`, { redirect: 'manual' });
  const setState = String(start.headers.get('set-cookie'));
  assert.match(setState, /HttpOnly/);
  assert.match(setState, /SameSite=Lax/);
  assert.match(setState, /Path=\/auth\/callback/);
  const cb = String((await fetch(String(start.headers.get('location')), { redirect: 'manual' })).headers.get('location'));
  assert.equal((await fetch(cb, { redirect: 'manual' })).status, 400);
  assert.equal((await fetch(cb, { redirect: 'manual', headers: { cookie: a.state } })).status, 400);
  const own = await fetch(cb, { redirect: 'manual', headers: { cookie: setState.split(';')[0] } });
  assert.equal(own.status, 303);
  assert.match(String(own.headers.get('set-cookie')), /vanishly-session=[A-Za-z0-9_-]{43}/);
  assert.match(String(own.headers.get('set-cookie')), /vanishly-login=;/);
  // Unknown state, provider error, open redirect.
  assert.equal((await call('/auth/callback?code=x&state=AAAAAAAAAAAAAAAAAAAAAA')).status, 400);
  assert.equal((await call('/auth/callback?error=access_denied&state=x')).status, 400);
  const evil = await login(ALICE, 'https://evil.example.com/');
  assert.equal(evil.location, '/');

  const me = await call('/api/v1/me', { cookie: a.cookie });
  assert.deepEqual(me.data, { signedIn: true, name: 'Alice Example', user: 'alice@example.com', app: false });
  const signedHome = await call('/', { cookie: a.cookie });
  assert.match(signedHome.data, /recipients-wrap/);
  assert.match(signedHome.data, /Alice Example/);
  const c = await create(call, a.cookie);
  assert.equal(c.status, 201);
  assert.equal(c.data.restricted, false);

  // Sign out ends the session in Redis too.
  const out = await call('/auth/logout', { cookie: a.cookie, body: {} });
  assert.equal(out.status, 303);
  assert.equal((await call('/api/v1/me', { cookie: a.cookie })).data.signedIn, false);
});

test('only a signed-in recipient gets the ciphertext; others use no view', opts, async () => {
  const { base, call, login } = await startApp({ RECEIPT_SHOW_VIEWER: 'true', RECEIPT_ACCESS: 'link' });
  const alice = (await login(ALICE)).cookie;
  const bob = (await login(BOB)).cookie;
  const c = await create(call, alice, { recipients: ['bob@example.COM'], views: 2 });
  assert.equal(c.status, 201);
  assert.equal(c.data.restricted, true);
  const id = c.data.id;

  // Not signed in / not a recipient: refused, nothing counted.
  const anon = await call(`/api/v1/secrets/${id}/reveal`, { body: {} });
  assert.equal(anon.status, 401);
  assert.equal(anon.data.error, 'login_required');
  const wrong = await call(`/api/v1/secrets/${id}/reveal`, { cookie: alice, body: {} });
  assert.equal(wrong.status, 403);
  assert.equal(wrong.data.error, 'not_recipient');
  // The status (salt, views) only for a recipient, the list never.
  assert.equal((await call(`/api/v1/secrets/${id}`)).status, 401);
  assert.equal((await call(`/api/v1/secrets/${id}`, { cookie: alice })).data.error, 'not_recipient');
  const meta = await call(`/api/v1/secrets/${id}`, { cookie: bob });
  assert.equal(meta.data.viewsLeft, 2);
  assert.equal(meta.data.restricted, true);
  assert.equal(JSON.stringify(meta.data).includes('bob'), false);
  // /v1/open without a session or as somebody else: refused too.
  const link = `http://x/s/${id}#${c.key}`;
  assert.equal((await call('/api/v1/open', { body: { link } })).data.error, 'login_required');
  assert.equal((await call('/api/v1/open', { cookie: alice, body: { link } })).data.error, 'not_recipient');
  // The receipt shows the state and the number of recipients, not who.
  const r0 = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(r0.data.viewsLeft, 2);
  assert.equal(JSON.stringify(r0.data).includes('bob'), false);

  // The page tells, without using a view.
  assert.match((await call(`/s/${id}`)).data, /data-locked="login"/);
  const denied = (await call(`/s/${id}`, { cookie: alice })).data;
  assert.match(denied, /data-locked="denied"/);
  assert.doesNotMatch(denied, /2 more time/); // no view count for others
  assert.match(denied, /alice@example\.com/);
  assert.match((await call(`/s/${id}`, { cookie: bob })).data, /data-locked=""/);

  // Bob (case of the address does not matter) opens it.
  const ok = await call(`/api/v1/secrets/${id}/reveal`, { cookie: bob, body: {} });
  assert.equal(ok.status, 200);
  assert.equal(await decryptSecret(ok.data, c.key), 'for the chosen ones');
  const receipt = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(receipt.data.recipients, 1);
  assert.deepEqual(receipt.data.viewedBy, [null]); // RECEIPT_ACCESS=link: the link shows no names

  // A cross-site request does not carry the session (CSRF).
  const csrf = await call(`/api/v1/secrets/${id}/reveal`, { cookie: bob, body: {}, headers: { 'Sec-Fetch-Site': 'cross-site' } });
  assert.equal(csrf.status, 401);
  const csrf2 = await call(`/api/v1/secrets/${id}/reveal`, { cookie: bob, body: {}, headers: { Origin: 'https://evil.example.com' } });
  assert.equal(csrf2.status, 401);
  // 6.0: neither Sec-Fetch-Site nor Origin (no browser since 2020 omits both): not from here either.
  const bare = await fetch(`${base}/api/v1/secrets/${id}/reveal`, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: bob }, body: '{}' });
  assert.equal(bare.status, 401);
});

/**
 * Reveals like the page does with API_SECRET_META_ENABLE=false: salt and
 * iterations from the /s/:id page data, then POST reveal.
 * @param {any} call @param {string} id @param {string} key @param {string} pass @param {string} [cookie]
 */
async function revealLikePage(call, id, key, pass, cookie) {
  const html = String((await call(`/s/${id}`, { cookie })).data);
  const salt = /data-salt="([^"]*)"/.exec(html)?.[1] || '';
  const iterations = Number(/data-iterations="([^"]*)"/.exec(html)?.[1] || 0);
  /** @type {Uint8Array | undefined} */ let pk;
  /** @type {Record<string, string>} */ const body = {};
  if (pass) {
    pk = await unlockKey(pass, { salt, iterations });
    body.verifier = await verifierFor(pk, { salt });
  }
  const r = await call(`/api/v1/secrets/${id}/reveal`, { cookie, body });
  return { html, salt, status: r.status, data: r.data, text: r.status === 200 ? await decryptSecret(r.data, key, pk) : null };
}

test('API_SECRET_META_ENABLE=false: restricted secrets reveal from the page data, only for recipients', opts, async () => {
  const { call, login } = await startApp({ API_SECRET_META_ENABLE: 'false' });
  const alice = (await login(ALICE)).cookie;
  const bob = (await login(BOB)).cookie;
  const c = await create(call, alice, { recipients: ['bob@example.com'] }, 'for bob', 'Pass phrase 1');
  assert.equal(c.status, 201);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}`, { cookie: bob })).status, 404);
  // Others get no salt in the page and no secret.
  const other = await revealLikePage(call, c.data.id, c.key, '', alice);
  assert.equal(other.salt, '');
  assert.match(other.html, /data-locked="denied"/);
  assert.equal(other.status, 403);
  // The recipient: salt from the page, the right passphrase opens it.
  const r = await revealLikePage(call, c.data.id, c.key, 'Pass phrase 1', bob);
  assert.notEqual(r.salt, '');
  assert.equal(r.text, 'for bob');
});

test('PASSPHRASE_REQUIRED=unless-recipients: a passphrase only for secrets without recipients', opts, async () => {
  const { call, login, base } = await startApp({ PASSPHRASE_REQUIRED: 'unless-recipients' });
  const alice = (await login(ALICE)).cookie;
  const none = await create(call, alice);
  assert.equal(none.status, 400);
  assert.equal(none.data.error, 'passphrase_required');
  assert.equal(none.data.message, 'A passphrase is required when no recipients are given');
  assert.equal((await create(call, alice, {}, 'with pass', 'Pass phrase 1')).status, 201);
  assert.equal((await create(call, alice, { recipients: ['bob@example.com'] })).status, 201);
  assert.equal((await create(call, alice, { recipientGroups: [] })).status, 400);
  const share = await call('/api/v1/share', { cookie: alice, body: { secret: 'x' } });
  assert.equal(share.data.message, 'A passphrase is required when no recipients are given');
  assert.equal((await call('/api/v1/share', { cookie: alice, body: { secret: 'x', recipients: ['bob@example.com'] } })).status, 201);
  const cfg = await call('/api/v1/config');
  assert.deepEqual([cfg.data.requirePassphrase, cfg.data.passphraseRule], [false, 'unless-recipients']);
  // The form: required until a recipient is chosen (the page script switches it).
  const html = String((await call('/', { cookie: alice })).data);
  assert.match(html, /data-pass-required="unless-recipients"/);
  assert.match(html, /<label for="passphrase" id="passphrase-label" data-required="Passphrase \(required\)" data-optional="Passphrase \(optional\)">Passphrase \(required\)<\/label>/);
  assert.ok(base);
});

test('a non-recipient cannot burn a restricted secret with wrong passphrases', opts, async () => {
  const { call, login } = await startApp();
  const alice = (await login(ALICE)).cookie;
  const bob = (await login(BOB)).cookie;
  const c = await create(call, alice, { recipients: ['bob@example.com'] }, 'pp', 'right one');
  for (let i = 0; i < 4; i++) {
    const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: alice, body: { verifier: 'A'.repeat(43) } });
    assert.equal(r.data.error, 'not_recipient');
  }
  const meta = (await call(`/api/v1/secrets/${c.data.id}`, { cookie: bob })).data;
  assert.equal(meta.passphrase, true);
  const pk = await unlockKey('right one', meta);
  const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: { verifier: await verifierFor(pk, meta) } });
  assert.equal(r.status, 200);
  assert.equal(await decryptSecret(r.data, c.key, pk), 'pp');
});

test('recipient rules: required, maximum, domains, address format', opts, async () => {
  const { call, login } = await startApp({ RECIPIENTS_MODE: 'required', RECIPIENTS_MAX: '2', RECIPIENTS_DOMAINS: 'example.com' });
  const alice = (await login(ALICE)).cookie;
  assert.equal((await create(call, alice)).data.error, 'recipients_required');
  assert.equal((await create(call, alice, { recipients: ['a@example.com', 'b@example.com', 'c@example.com'] })).data.error, 'too_many_recipients');
  const dom = await create(call, alice, { recipients: ['x@other.org'] });
  assert.equal(dom.data.error, 'recipient_domain');
  assert.deepEqual(dom.data.domains, ['example.com']);
  assert.equal((await create(call, alice, { recipients: ['not an address'] })).data.error, 'invalid_recipient');
  assert.equal((await create(call, alice, { recipients: 'a@example.com' })).data.error, 'invalid_recipients');
  assert.equal((await create(call, alice, { recipientGroups: [IT] })).data.error, 'groups_disabled');
  assert.equal((await create(call, alice, { recipients: ['b@example.com'] })).status, 201);
  // /v1/share follows the same rules.
  const share = await call('/api/v1/share', { cookie: alice, body: { secret: 's', recipients: ['b@example.com'] } });
  assert.equal(share.status, 201);
  assert.equal(share.data.restricted, true);
});

test('groups from a fixed list (groups claim)', opts, async () => {
  const { call, login } = await startApp({ RECIPIENTS_GROUPS: `IT Admins=${IT},HR=${HR}`, API_TOKEN_ENABLE: 'true' });
  const alice = (await login(ALICE)).cookie;
  // With a token the search needs the scope "create" (picking recipients).
  const statusOnly = (await call('/api/v1/tokens', { cookie: alice, body: { name: 's', scopes: ['status'] } })).data.token;
  const creator = (await call('/api/v1/tokens', { cookie: alice, body: { name: 'c', scopes: ['create'] } })).data.token;
  assert.equal((await call('/api/v1/groups?q=adm', { bearer: statusOnly })).data.error, 'insufficient_scope');
  assert.equal((await call('/api/v1/groups?q=adm', { bearer: creator })).data.groups.length, 1);
  const carol = (await login({ ...CAROL, groups: [IT.toUpperCase(), 'f0000000-0000-0000-0000-000000000000'] })).cookie;
  const bob = (await login({ ...BOB, groups: [HR] })).cookie;
  const home = (await call('/', { cookie: alice })).data;
  // The form searches the listed groups (no directory needed), no dropdown.
  assert.match(home, /id="group-search"[^>]*role="combobox"/);
  assert.doesNotMatch(home, /<select id="recipient-group"/);
  assert.equal((await call('/api/v1/groups?q=it')).status, 401);
  assert.deepEqual((await call('/api/v1/groups?q=adm', { cookie: alice })).data.groups, [{ name: 'IT Admins', id: IT }]);
  assert.deepEqual((await call('/api/v1/groups?q=h', { cookie: alice })).data.groups, []); // at least 2 letters
  assert.deepEqual((await call('/api/v1/groups?q=xyz', { cookie: alice })).data.groups, []);
  assert.equal((await call('/api/v1/config')).data.auth.groupList.length, 0); // only for signed-in users
  assert.equal((await call('/api/v1/config', { cookie: alice })).data.auth.groupList.length, 2);
  assert.equal((await create(call, alice, { recipientGroups: ['f0000000-0000-0000-0000-000000000000'] })).data.error, 'invalid_group');
  const c = await create(call, alice, { recipientGroups: [IT] });
  assert.equal(c.status, 201);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).data.error, 'not_recipient');
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: carol, body: {} })).status, 200);
});

test('RECIPIENTS_GROUPS=*: group search and overage via Graph', opts, async () => {
  const { call, login } = await startApp({ RECIPIENTS_GROUPS: '*', ENTRA_GRAPH_ENABLE: 'true', AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true', AUDIT_LOG_STDOUT_ENABLE: 'false' });
  mock.groups = [
    { id: IT, displayName: 'IT Admins', mail: 'it-admins@example.com' },
    { id: HR, displayName: 'HR' },
  ];
  mock.memberGroups[CAROL.oid] = [IT, 'f0000000-0000-0000-0000-000000000000'];
  const alice = (await login(ALICE)).cookie;
  assert.equal((await call('/api/v1/groups?q=it')).status, 401);
  const found = await call('/api/v1/groups?q=it', { cookie: alice });
  assert.deepEqual(found.data.groups, [{ id: IT, name: 'IT Admins' }]);
  assert.match((await call('/', { cookie: alice })).data, /id="group-search"/);
  const c = await create(call, alice, { recipientGroups: [IT] });
  assert.equal(c.status, 201);
  // Carol's token has too many groups (overage): Vanishly asks Graph.
  const before = mock.graphCalls;
  const carol = (await login({ ...CAROL, _claim_names: { groups: 'src1' } })).cookie;
  assert.ok(mock.graphCalls > before);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: carol, body: {} })).status, 200);
  // "My secrets" shows the group by name and mail, never by its object id; Carol still finds it as a member.
  const mine = await call('/api/v1/me/secrets', { cookie: carol });
  assert.deepEqual(mine.data.secrets[0].recipients, ['IT Admins · it-admins@example.com']);
});

test('API tokens with Graph: groups of now, not of the last sign-in; a user the tenant no longer has, no tokens', opts, async () => {
  const { call, login } = await startApp({ RECIPIENTS_GROUPS: '*', ENTRA_GRAPH_ENABLE: 'true', API_TOKEN_ENABLE: 'true' });
  mock.memberGroups[CAROL.oid] = [IT];
  const alice = (await login(ALICE)).cookie;
  const carol = (await login({ ...CAROL, _claim_names: { groups: 'src1' } })).cookie;
  const t = (await call('/api/v1/tokens', { cookie: carol, body: { name: 'cli', scopes: ['read'] } })).data.token;
  const c = await create(call, alice, { recipientGroups: [IT] });
  // Carol leaves the group in Entra and does not sign in again: her token no longer opens it.
  mock.memberGroups[CAROL.oid] = [];
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { bearer: t, body: {} })).data.error, 'not_recipient');
  // Bob is deleted in Entra: his token is refused.
  const bob = (await login(BOB)).cookie;
  const b = (await call('/api/v1/tokens', { cookie: bob, body: { name: 'cli', scopes: ['read'] } })).data.token;
  mock.memberGroups[BOB.oid] = null;
  assert.equal((await call('/api/v1/me', { bearer: b })).status, 401);
  delete mock.memberGroups[BOB.oid];
  delete mock.memberGroups[CAROL.oid];
});

test('ENTRA_CLIENT_CERTIFICATE_FILE: sign-in and Graph with a client assertion instead of the secret', opts, async () => {
  const c = makeCertificate();
  mock.clientCert = c.pem;
  try {
    const { call, login } = await startApp({ ENTRA_CLIENT_SECRET: '', ENTRA_CLIENT_CERTIFICATE_FILE: c.cert, ENTRA_CLIENT_KEY_FILE: c.key, RECIPIENTS_GROUPS: '*', ENTRA_GRAPH_ENABLE: 'true' });
    mock.groups = [{ id: IT, displayName: 'IT Admins' }];
    const alice = (await login(ALICE)).cookie;
    assert.ok(alice);
    assert.equal(mock.lastAssertion?.alg, 'PS256');
    const thumb = (/** @type {string} */ alg) => createHash(alg).update(new X509Certificate(c.pem).raw).digest('base64url');
    assert.equal(mock.lastAssertion?.['x5t#S256'], thumb('sha256'));
    assert.equal(mock.lastAssertion?.x5t, thumb('sha1'));
    // Graph: its app token (client credentials) came with the assertion too, there is no secret.
    assert.deepEqual((await call('/api/v1/groups?q=it', { cookie: alice })).data.groups, [{ id: IT, name: 'IT Admins' }]);
  } finally {
    mock.clientCert = '';
  }
});

test('people search for the owners of a service account: only API_SERVICE_ACCOUNT_OWNER_USERS_FILTER', opts, async () => {
  const { call, login } = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', API_TOKEN_ENABLE: 'true', API_SERVICE_ACCOUNT_OWNER_USERS_FILTER: '^bob@' });
  mock.members[IT] = [
    { displayName: 'Bob Example', mail: 'bob.example@example.com', userPrincipalName: 'bob@example.com' },
    { displayName: 'Bobby Guest', mail: 'bobby@partner.example', userPrincipalName: 'bobby_partner.example#EXT#@example.onmicrosoft.com' },
  ];
  const alice = (await login(ALICE)).cookie;
  const names = async (/** @type {string} */ url) => (await call(url, { cookie: alice })).data.people.map((/** @type {any} */ p) => p.user);
  assert.deepEqual(await names('/api/v1/people?q=bo'), ['bob@example.com', 'bobby@partner.example']);
  assert.deepEqual(await names('/api/v1/people?q=bo&for=owners'), ['bob@example.com']);
});

test('service accounts: the names of the creator (from before 5.2) and of the owners from the people search', opts, async () => {
  const { call, login, app } = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', API_TOKEN_ENABLE: 'true', ADMIN_USERS: 'alice@example.com' });
  mock.members[IT] = [{ displayName: 'Bob Example', mail: 'bob@example.com', userPrincipalName: 'bob@example.com' }];
  // Stored without a name, as before 5.2.
  await app.locals.tokens.saveService({ name: 'old_one', owners: ['bob@example.com', 'gone@example.com'] }, 'bob@example.com', true);
  await app.locals.tokens.saveService({ name: 'old_gone' }, 'gone@example.com', true);
  const list = (await call('/api/v1/admin/service-accounts', { cookie: (await login(ALICE)).cookie })).data.services;
  assert.deepEqual(list.map((/** @type {any} */ s) => [s.name, s.by, s.byName]), [['old_gone', 'gone@example.com', ''], ['old_one', 'bob@example.com', 'Bob Example']]);
  assert.deepEqual(list[1].ownerNames, ['Bob Example', '']);
});

test('RECIPIENTS_USER_GROUPS: people search from one group, picked person can open', opts, async () => {
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'entra', RECIPIENTS_USER_GROUPS: IT }), /RECIPIENTS_USER_GROUPS|required/);
  const { call, login } = await startApp({ RECIPIENTS_USER_GROUPS: IT.toUpperCase(), ENTRA_GRAPH_ENABLE: 'true' });
  mock.members[IT] = [
    { displayName: 'Bob Example', mail: 'bob.example@example.com', userPrincipalName: 'Bob@Example.com' },
    { displayName: 'Bobby Guest', mail: 'bobby@partner.example', userPrincipalName: 'bobby_partner.example#EXT#@example.onmicrosoft.com' },
    { displayName: 'Carol', mail: null, userPrincipalName: 'carol@example.com' },
  ];
  const alice = (await login(ALICE)).cookie;
  assert.equal((await call('/api/v1/people?q=bo')).status, 401);
  const found = await call('/api/v1/people?q=bo', { cookie: alice });
  assert.equal(found.status, 200);
  assert.deepEqual(found.data.people, [
    { name: 'Bob Example', user: 'bob@example.com', mail: 'bob.example@example.com' },
    { name: 'Bobby Guest', user: 'bobby@partner.example', mail: 'bobby@partner.example' },
  ]);
  assert.match(String(mock.lastSearch?.get('$search')), /"userPrincipalName:bo"/);
  assert.deepEqual((await call('/api/v1/people?q=b', { cookie: alice })).data.people, []);
  assert.equal((await call('/api/v1/config', { cookie: alice })).data.auth.peopleSearch, true);
  const home = (await call('/', { cookie: alice })).data;
  assert.match(home, /role="combobox"/);
  assert.match(home, /id="people-results" role="listbox"/);
  assert.match(home, /id="recipient-add"/);
  // RECIPIENTS_DIRECTORY_ONLY: people are picked like groups, no "Add" button.
  const only = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_DIRECTORY_ONLY: 'true' });
  const onlyHome = String((await only.call('/', { cookie: (await only.login(ALICE)).cookie })).data);
  assert.match(onlyHome, /id="people-results" role="listbox"/);
  assert.doesNotMatch(onlyHome, /id="recipient-add"/);
  // RESPONSIBLE_DIRECTORY_ONLY: unset it follows RECIPIENTS_DIRECTORY_ONLY, set it decides for "Responsible" alone.
  const home2 = async (/** @type {Record<string, string>} */ env) => {
    const a = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', RESPONSIBLE_MODE: 'optional', ...env });
    const h = String((await a.call('/', { cookie: (await a.login(ALICE)).cookie })).data);
    return [/id="recipient-add"/.test(h), /id="responsible-add"/.test(h)];
  };
  assert.deepEqual(await home2({}), [true, true]);
  assert.deepEqual(await home2({ RECIPIENTS_DIRECTORY_ONLY: 'true' }), [false, false]);
  assert.deepEqual(await home2({ RECIPIENTS_DIRECTORY_ONLY: 'true', RESPONSIBLE_DIRECTORY_ONLY: 'false' }), [false, true]);
  assert.deepEqual(await home2({ RESPONSIBLE_DIRECTORY_ONLY: 'true' }), [true, false]);
  // The address from the search is the one Bob signs in with.
  const c = await create(call, alice, { recipients: [found.data.people[0].user] });
  assert.equal(c.status, 201);
  const bob = (await login(BOB)).cookie;
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  // The status page shows each person with the full name from the search, an unknown address as it is.
  const named = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', RESPONSIBLE_MODE: 'optional' });
  const an = (await named.login(ALICE)).cookie;
  const cn = await create(named.call, an, { recipients: ['bob@example.com', 'dave@example.com'], responsible: ['Carol@example.com'] });
  const rn = (await named.call(`/api/v1/receipts/${cn.data.receiptId}`, { cookie: an })).data;
  assert.deepEqual(rn.recipientNames, { users: ['bob@example.com', 'dave@example.com'], groups: [], names: ['Bob Example', ''] });
  assert.deepEqual(rn.responsible, { users: ['carol@example.com'], groups: [], names: ['Carol'] });
  // Nobody found: no names at all (the page shows the address).
  const cx = await create(named.call, an, { recipients: ['dave@example.com'] });
  assert.deepEqual((await named.call(`/api/v1/receipts/${cx.data.receiptId}`, { cookie: an })).data.recipientNames, { users: ['dave@example.com'], groups: [] });
  // Graph down: a clear error, no crash.
  mock.members = {};
  const graphFetch = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', ENTRA_GRAPH_URL: 'http://127.0.0.1:9' });
  const a2 = (await graphFetch.login(ALICE)).cookie;
  assert.equal((await graphFetch.call('/api/v1/people?q=bo', { cookie: a2 })).data.error, 'directory_unavailable');
  // Off by default: no endpoint, plain e-mail field.
  const plain = await startApp({});
  const a3 = (await plain.login(ALICE)).cookie;
  assert.equal((await plain.call('/api/v1/people?q=bo', { cookie: a3 })).status, 404);
  assert.doesNotMatch((await plain.call('/', { cookie: a3 })).data, /role="combobox"/);
});

test('ENTRA_SHOW_ADDRESS=mail: the mail address is shown, searched and matches as recipient', opts, async () => {
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost', ENTRA_SHOW_ADDRESS: 'email' }), /ENTRA_SHOW_ADDRESS/);
  const { call, login } = await startApp({ RECIPIENTS_USER_GROUPS: IT, ENTRA_GRAPH_ENABLE: 'true', ENTRA_SHOW_ADDRESS: 'mail', AUDIT_LOG_ENABLE: 'false' });
  mock.members[IT] = [{ displayName: 'Bob Example', mail: 'bob.example@example.com', userPrincipalName: 'Bob@Example.com' }];
  mock.mail[BOB.oid] = 'Bob.Example@example.com';
  const alice = (await login(ALICE)).cookie;
  // Alice has no mail in Graph: her UPN stays.
  assert.deepEqual((await call('/api/v1/me', { cookie: alice })).data, { signedIn: true, name: 'Alice Example', user: 'alice@example.com', app: false });
  const found = await call('/api/v1/people?q=bo', { cookie: alice });
  assert.deepEqual(found.data.people, [{ name: 'Bob Example', user: 'bob.example@example.com', mail: 'bob.example@example.com' }]);
  const byMail = await create(call, alice, { recipients: ['bob.example@example.com'] });
  const byUpn = await create(call, alice, { recipients: ['bob@example.com'] });
  const bob = (await login(BOB)).cookie;
  const me = (await call('/api/v1/me', { cookie: bob })).data;
  assert.equal(me.user, 'bob@example.com');
  assert.equal(me.mail, 'bob.example@example.com');
  assert.match((await call('/', { cookie: bob })).data, /nav-user-mail">bob\.<wbr>example<wbr>@example\.<wbr>com</);
  for (const c of [byMail, byUpn]) assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  // Without Graph: the verified email claim.
  const noGraph = await startApp({ ENTRA_SHOW_ADDRESS: 'mail' });
  const carol = (await noGraph.login({ ...CAROL, email: 'Carol.Smith@example.com', xms_edov: true })).cookie;
  assert.equal((await noGraph.call('/api/v1/me', { cookie: carol })).data.mail, 'carol.smith@example.com');
  const unverified = (await noGraph.login({ ...CAROL, email: 'carol.smith@example.com' })).cookie;
  assert.equal((await noGraph.call('/api/v1/me', { cookie: unverified })).data.mail, undefined);
});

test('admin Secrets tab: who opened it with the mail address next to the UPN', opts, async () => {
  const { call, login } = await startApp({ ENTRA_GRAPH_ENABLE: 'true', ADMIN_USERS: 'alice@example.com', AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true', AUDIT_LOG_STDOUT_ENABLE: 'false' });
  mock.mail[BOB.oid] = 'Bob.Example@example.com';
  const alice = (await login(ALICE)).cookie;
  const c = await create(call, alice, {});
  const bob = (await login(BOB)).cookie;
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  const list = await call('/api/v1/admin/secrets', { cookie: alice });
  const v = list.data.secrets[0].views[0];
  assert.deepEqual([v.by, v.email], ['bob@example.com', 'bob.example@example.com']);
  // Alice has no other mail address: none twice.
  assert.equal((await call(`/api/v1/secrets/${(await create(call, alice, {})).data.id}/reveal`, { cookie: alice, body: {} })).status, 200);
  assert.equal((await call('/api/v1/admin/secrets', { cookie: alice })).data.secrets[0].views[0].email, '');
});

test('ENTRA_SHOW_ADDRESS=mail: every page shows the mail address, never the differing sign-in name', opts, async () => {
  const UPN = 'bob@example.com';
  const MAIL = 'bob.example@example.com';
  const { call, login } = await startApp({
    ENTRA_GRAPH_ENABLE: 'true', ENTRA_SHOW_ADDRESS: 'mail', RESPONSIBLE_MODE: 'optional', ADMIN_USERS: UPN, API_TOKEN_ENABLE: 'true', API_SERVICE_ACCOUNT_ENABLE: 'true',
    API_TOKEN_ADMIN_POLICY_ENABLE: 'true', AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true', AUDIT_LOG_STDOUT_ENABLE: 'false',
  });
  mock.mail[BOB.oid] = 'Bob.Example@example.com';
  const bob = (await login(BOB)).cookie;
  // The default responsible entry (the creator).
  const home = (await call('/', { cookie: bob })).data;
  assert.match(home, new RegExp(`data-self="${MAIL}"`));
  assert.doesNotMatch(home, /data-self="bob@example\.com"/);
  // Created with the default entry: the creator still burns it, the mail matches the same person.
  const c = await create(call, bob, { responsible: [MAIL] });
  assert.equal(c.status, 201);
  const receipt = (await call(`/api/v1/receipts/${c.data.receiptId}`, { cookie: bob })).data;
  assert.equal(receipt.creator.user, MAIL);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  // My secrets and the admin Secrets tab: creator and who opened it.
  for (const path of ['/api/v1/me/secrets', '/api/v1/admin/secrets']) {
    const [s] = (await call(path, { cookie: bob })).data.secrets;
    assert.equal(s.creator.user, MAIL, path);
    assert.deepEqual([s.views[0].by, s.views[0].email], [MAIL, ''], path);
  }
  // The admin filter by creator finds both addresses.
  for (const q of [UPN, MAIL]) assert.equal((await call(`/api/v1/admin/secrets?creator=${q}`, { cookie: bob })).data.secrets.length, 1);
  // Token owners, service account creators, who set a token permission.
  assert.equal((await call('/api/v1/tokens', { cookie: bob, body: { name: 'mine', expires: '30d' } })).status, 201);
  const [tok] = (await call('/api/v1/admin/tokens', { cookie: bob })).data.tokens;
  assert.equal(tok.owner, MAIL);
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: bob, body: { name: 'ci' } })).status, 201);
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: bob })).data.services[0].by, MAIL);
  assert.equal((await call('/api/v1/admin/token-policies', { cookie: bob, body: { type: 'user', subject: 'carol@example.com', scopes: ['read'] } })).status, 200);
  assert.equal((await call('/api/v1/admin/token-policies', { cookie: bob })).data.policies[0].by, MAIL);
  // Nothing in these answers carries the sign-in name, except what is the key (the audit log keeps it).
  for (const path of ['/api/v1/me/secrets', '/api/v1/admin/tokens', '/api/v1/admin/service-accounts', '/api/v1/admin/token-policies', '/api/v1/me']) {
    const text = JSON.stringify((await call(path, { cookie: bob })).data).replace(/"user":"bob@example\.com"/, '');
    assert.doesNotMatch(text, /"bob@example\.com"/, path);
  }
});

test('UPN and mail both work as recipient; RECIPIENTS_DIRECTORY_ONLY refuses unknown addresses', opts, async () => {
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost', RECIPIENTS_DIRECTORY_ONLY: 'true' }), /ENTRA_GRAPH_ENABLE=true/);
  mock.mail[BOB.oid] = 'bob.example@example.com';
  mock.users = [{ userPrincipalName: 'Bob@Example.com', mail: 'Bob.Example@example.com' }, { userPrincipalName: 'alice@example.com', mail: null }];
  // Without the check: Graph's mail of the signed-in user matches too (ENTRA_SHOW_ADDRESS=upn).
  const plain = await startApp({ ENTRA_GRAPH_ENABLE: 'true' });
  const pa = (await plain.login(ALICE)).cookie;
  const pByMail = await create(plain.call, pa, { recipients: ['bob.example@example.com'] });
  const pBob = (await plain.login(BOB)).cookie;
  assert.equal((await plain.call('/api/v1/me', { cookie: pBob })).data.mail, undefined);
  assert.equal((await plain.call(`/api/v1/secrets/${pByMail.data.id}/reveal`, { cookie: pBob, body: {} })).status, 200);
  // With the check: unknown addresses are refused, UPN and mail both accepted and both match.
  const { call, login } = await startApp({ ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_DIRECTORY_ONLY: 'true', AUDIT_LOG_ENABLE: 'false' });
  const alice = (await login(ALICE)).cookie;
  const unknown = await create(call, alice, { recipients: ['bob@example.com', 'nobody@example.com'] });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.data.error, 'unknown_recipient');
  assert.equal(unknown.data.recipient, 'nobody@example.com');
  const byUpn = await create(call, alice, { recipients: ['BOB@example.com'] });
  const byMail = await create(call, alice, { recipients: ['bob.example@example.com'] });
  assert.equal(byUpn.status, 201);
  assert.equal(byMail.status, 201);
  // One person, two directory addresses: the receipt counts one recipient.
  assert.equal((await call(`/api/v1/receipts/${byUpn.data.receiptId}`, { cookie: alice })).data.recipients, 1);
  // Bob signs in once without a mail in Graph: the mail entered still matches (its UPN was stored too).
  delete mock.mail[BOB.oid];
  const bob = (await login(BOB)).cookie;
  for (const c of [byUpn, byMail]) assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  // RESPONSIBLE_DIRECTORY_ONLY on its own: only responsible people are checked.
  const env = { AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost' };
  assert.throws(() => loadConfig({ ...env, RESPONSIBLE_MODE: 'optional', RESPONSIBLE_DIRECTORY_ONLY: 'true' }), /RESPONSIBLE_DIRECTORY_ONLY needs .*ENTRA_GRAPH_ENABLE=true/);
  assert.throws(() => loadConfig({ ...env, ENTRA_GRAPH_ENABLE: 'true', RESPONSIBLE_DIRECTORY_ONLY: 'true' }), /RESPONSIBLE_DIRECTORY_ONLY needs RESPONSIBLE_MODE/);
  const resp = await startApp({ ENTRA_GRAPH_ENABLE: 'true', RESPONSIBLE_MODE: 'optional', RESPONSIBLE_DIRECTORY_ONLY: 'true' });
  const ra = (await resp.login(ALICE)).cookie;
  const rNo = await create(resp.call, ra, { recipients: ['nobody@example.com'], responsible: ['nobody@example.com'] });
  assert.deepEqual([rNo.status, rNo.data.error, rNo.data.responsible], [400, 'unknown_responsible', 'nobody@example.com']);
  assert.equal((await create(resp.call, ra, { recipients: ['nobody@example.com'], responsible: ['bob@example.com'] })).status, 201);
  // RECIPIENTS_DIRECTORY_ONLY with RESPONSIBLE_DIRECTORY_ONLY=false: only recipients are checked.
  const rcp = await startApp({ ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_DIRECTORY_ONLY: 'true', RESPONSIBLE_MODE: 'optional', RESPONSIBLE_DIRECTORY_ONLY: 'false' });
  const rc = (await rcp.login(ALICE)).cookie;
  assert.equal((await create(rcp.call, rc, { recipients: ['bob@example.com'], responsible: ['nobody@example.com'] })).status, 201);
  assert.equal((await create(rcp.call, rc, { recipients: ['nobody@example.com'] })).data.error, 'unknown_recipient');
  // Graph down: a clear error, nothing created.
  const down = await startApp({ ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_DIRECTORY_ONLY: 'true', ENTRA_GRAPH_URL: 'http://127.0.0.1:9' });
  const da = (await down.login(ALICE)).cookie;
  assert.equal((await create(down.call, da, { recipients: ['bob@example.com'] })).data.error, 'directory_unavailable');
  mock.users = [];
});

test('API bearer tokens: create, open; other tenants and audiences refused', opts, async () => {
  const { call, base } = await startApp({ AUTH_API_AUDIENCE: `api://${CLIENT}` });
  const aud = `api://${CLIENT}`;
  const alice = await mock.sign(ALICE, { aud });
  const bob = await mock.sign({ ...BOB, upn: 'bob@example.com', preferred_username: undefined }, { aud });
  const share = await call('/api/v1/share', { bearer: alice, body: { secret: 'via api', recipients: ['bob@example.com'] } });
  assert.equal(share.status, 201);
  assert.ok(share.data.shareUrl.startsWith(`${base}/s/`));
  // Alice cannot open it, Bob can.
  assert.equal((await call('/api/v1/open', { bearer: alice, body: { link: share.data.shareUrl } })).data.error, 'not_recipient');
  const opened = await call('/api/v1/open', { bearer: bob, body: { link: share.data.shareUrl } });
  assert.equal(opened.status, 200);
  assert.equal(opened.data.secret, 'via api');
  // Wrong audience, other tenant, v1 issuer of Entra, an app without user.
  const wrongAud = await mock.sign(ALICE, { aud: 'api://other' });
  assert.equal((await call('/api/v1/share', { bearer: wrongAud, body: { secret: 's' } })).status, 401);
  const other = await mock.sign({ ...ALICE, tid: OTHER_TENANT }, { aud });
  assert.equal((await call('/api/v1/share', { bearer: other, body: { secret: 's' } })).status, 401);
  const app = await mock.sign({ tid: TENANT, idtyp: 'app', azp: 'my-script' }, { aud });
  const byApp = await call('/api/v1/share', { bearer: app, body: { secret: 's' } });
  assert.equal(byApp.status, 201);
  // The app by its display name (Entra v1 tokens), not by its client id.
  const named = await mock.sign({ tid: TENANT, idtyp: 'app', azp: '00000000-0000-0000-0000-0000000000aa', app_displayname: 'Backup job' }, { aud });
  assert.equal((await call('/api/v1/me', { bearer: named })).data.name, 'Backup job');
  // An app has no user: it cannot choose recipients' secrets to open.
  const s2 = await call('/api/v1/share', { bearer: alice, body: { secret: 's', recipients: ['bob@example.com'] } });
  assert.equal((await call('/api/v1/open', { bearer: app, body: { link: s2.data.shareUrl } })).data.error, 'not_recipient');
  assert.equal((await call('/api/v1/me', { bearer: 'not.a.token' })).data.signedIn, false);
});

test('provider tokens (AUTH_API_AUDIENCE) are no session: no admin API, no API tokens', opts, async () => {
  const { call, login } = await startApp({ AUTH_API_AUDIENCE: `api://${CLIENT}`, API_TOKEN_ENABLE: 'true', ADMIN_USERS: 'alice@example.com' });
  const alice = await mock.sign(ALICE, { aud: `api://${CLIENT}` });
  assert.equal((await call('/api/v1/me', { bearer: alice })).data.signedIn, true);
  assert.equal((await call('/api/v1/admin/status', { bearer: alice })).data.error, 'session_required');
  assert.equal((await call('/api/v1/tokens', { bearer: alice })).data.error, 'session_required');
  const made = await call('/api/v1/tokens', { bearer: alice, body: { name: 'x', scopes: ['create'] } });
  assert.equal(made.status, 403);
  assert.equal(made.data.error, 'session_required');
  // The same person with a session is admin.
  const cookie = (await login(ALICE)).cookie;
  assert.equal((await call('/api/v1/admin/status', { cookie })).status, 200);
});

test('API_TOKEN_GROUPS: a user taken out of the group loses their tokens at the next sign-in', opts, async () => {
  const { call, login } = await startApp({ API_TOKEN_ENABLE: 'true', API_TOKEN_GROUPS: HR });
  const cookie = (await login({ ...BOB, groups: [HR] })).cookie;
  const t = (await call('/api/v1/tokens', { cookie, body: { name: 'cli', scopes: ['create'] } })).data.token;
  assert.equal((await call('/api/v1/me', { bearer: t })).data.signedIn, true);
  // Signed in again without the group: the token is refused, not only new ones.
  await login({ ...BOB, groups: [] });
  const r = await call('/api/v1/me', { bearer: t });
  assert.equal(r.status, 401);
  assert.equal(r.data.error, 'invalid_token');
});

test('API_TOKEN_MAX_EXPIRY of today: a lowered limit also ends older tokens, "never" included', opts, async () => {
  const { call, login, store, config } = await startApp({ API_TOKEN_ENABLE: 'true' });
  const cookie = (await login(BOB)).cookie;
  const made = (await call('/api/v1/tokens', { cookie, body: { name: 'old', scopes: ['create'], expires: 'never' } })).data;
  assert.equal((await call('/api/v1/me', { bearer: made.token })).data.signedIn, true);
  // Made two years ago, then the admins set API_TOKEN_MAX_EXPIRY=1y.
  await store.redis.hSet(`${config.redisPrefix}tok:${made.id}`, 'created', String(Date.now() - 2 * 365 * 86400000));
  const capped = await startApp({ API_TOKEN_ENABLE: 'true', API_TOKEN_MAX_EXPIRY: '1y', REDIS_PREFIX: config.redisPrefix });
  const r = await capped.call('/api/v1/me', { bearer: made.token });
  assert.equal(r.status, 401);
  assert.equal(r.data.error, 'token_expired');
  // Without the limit it works again: nothing was changed in Redis.
  assert.equal((await call('/api/v1/me', { bearer: made.token })).data.signedIn, true);
});

test('HTTPS: the login state counts only with the __Host- cookie of this host (no login CSRF from a sibling subdomain)', () => {
  const cfg = loadConfig({ BASE_URL: 'https://ots.example.com', AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40) });
  const a = new Auth(/** @type {any} */ (cfg.auth), { redis: null, p: '' });
  const state = 'S'.repeat(43);
  const req = (/** @type {string} */ cookie) => /** @type {any} */ ({ headers: { cookie } });
  // A sibling subdomain can set __Secure-vanishly-login (Domain=example.com), not the __Host- one.
  assert.equal(a.boundState(req(`__Secure-vanishly-login=${state}`)), '');
  assert.equal(a.boundState(req(`__Secure-vanishly-login=${state}; __Host-vanishly-login-bind=${a.stateMac('T'.repeat(43))}`)), '');
  assert.equal(a.boundState(req(`__Secure-vanishly-login=${state}; __Host-vanishly-login-bind=${a.stateMac(state)}`)), state);
});

test('sign-in tokens from another tenant are refused; Entra e-mail only when verified', opts, async () => {
  const { login, call } = await startApp();
  const r = await login({ ...ALICE, tid: OTHER_TENANT });
  assert.equal(r.status, 400);
  assert.equal(r.cookie, '');
  const alice = (await login(ALICE)).cookie;
  const c = await create(call, alice, { recipients: ['boss@example.com'] });
  const fake = (await login({ ...CAROL, email: 'boss@example.com' })).cookie;
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: fake, body: {} })).data.error, 'not_recipient');
  const real = (await login({ ...CAROL, email: 'boss@example.com', xms_edov: true })).cookie;
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: real, body: {} })).status, 200);
});

test('AUTH_CREATE=anyone: anonymous secrets, restricting still needs a sign-in', opts, async () => {
  const { call } = await startApp({ AUTH_CREATE: 'anyone' });
  assert.match((await call('/')).data, /create-form/);
  assert.equal((await create(call, '')).status, 201);
  assert.equal((await create(call, '', { recipients: ['a@example.com'] })).status, 401);
});

test('group filters also hold for groups sent with a secret (Keycloak: the path)', opts, async () => {
  const kc = await startMock({ clientId: 'vanishly', clientSecret: SECRET, path: '/realms/test' });
  closers.push(() => kc.close());
  const saved = mock;
  mock = kc;
  try {
    const off = { ENTRA_TENANT_ID: '', ENTRA_CLIENT_ID: '', ENTRA_CLIENT_SECRET: '', ENTRA_AUTHORITY: '', ENTRA_GRAPH_URL: '' };
    const { call, login } = await startApp({ ...off, AUTH_PROVIDER: 'keycloak', OIDC_ISSUER: kc.issuer, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: SECRET, DIRECTORY_ENABLE: 'true', RECIPIENTS_GROUPS: '*', RECIPIENTS_GROUPS_FILTER: '^/team-', RESPONSIBLE_MODE: 'optional', RESPONSIBLE_GROUPS_FILTER: '^/ops-' });
    const a = (await login({ sub: 'a', email: 'alice@example.org' })).cookie;
    const no = await create(call, a, { recipientGroups: ['/finance'] });
    assert.deepEqual([no.status, no.data.error, no.data.group], [400, 'recipient_group_not_allowed', '/finance']);
    assert.equal((await create(call, a, { recipientGroups: ['team-a'] })).status, 201); // path normalized, case-insensitive
    assert.equal((await create(call, a, { responsibleGroups: ['/team-a'] })).data.error, 'responsible_group_not_allowed');
    assert.equal((await create(call, a, { responsibleGroups: ['/OPS-1'] })).status, 201);
    // API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: refused when saving; a stored group outside it does not count.
    const own = await startApp({ ...off, AUTH_PROVIDER: 'keycloak', OIDC_ISSUER: kc.issuer, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: SECRET, OIDC_GROUPS_CLAIM: 'groups', ADMIN_USERS: 'alice@example.org', API_TOKEN_ENABLE: 'true', AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true', AUDIT_LOG_STDOUT_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: '^/team-' });
    const al = (await own.login({ sub: 'a', email: 'alice@example.org' })).cookie;
    const dave = (await own.login({ sub: 'd', email: 'dave@example.org', groups: ['/team-a', '/finance'] })).cookie;
    const saved1 = await own.call('/api/v1/admin/service-accounts', { cookie: al, body: { name: 'api_ok', ownerGroups: ['/team-a', '/finance'] } });
    assert.deepEqual([saved1.status, saved1.data.error, saved1.data.refused], [400, 'owner_not_allowed', ['/finance']]);
    assert.equal((await own.call('/api/v1/admin/service-accounts', { cookie: al, body: { name: 'api_ok', ownerGroups: ['/team-a'] } })).status, 201);
    assert.equal((await own.call('/api/v1/service-accounts/api_ok/tokens', { cookie: dave })).status, 200);
    await own.app.locals.tokens.saveService({ name: 'api_old', ownerGroups: ['/finance'] }, 'alice@example.org', true);
    assert.equal((await own.call('/api/v1/service-accounts/api_old/tokens', { cookie: dave })).data.error, 'not_owner');
  } finally {
    mock = saved;
  }
});

test('sign-out at the provider; "another account" asks the provider again', opts, async () => {
  const kc = await startMock({ clientId: 'vanishly', clientSecret: SECRET, path: '/realms/test', logout: true });
  closers.push(() => kc.close());
  const saved = mock;
  mock = kc;
  try {
    const off = { ENTRA_TENANT_ID: '', ENTRA_CLIENT_ID: '', ENTRA_CLIENT_SECRET: '', ENTRA_AUTHORITY: '', ENTRA_GRAPH_URL: '' };
    const { base, login, call } = await startApp({ ...off, AUTH_PROVIDER: 'keycloak', OIDC_ISSUER: kc.issuer, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: SECRET });
    /** @param {string} cookie @param {string} body */
    const logout = (cookie, body = '') =>
      fetch(`${base}/auth/logout`, { method: 'POST', redirect: 'manual', headers: { cookie, 'Content-Type': 'application/x-www-form-urlencoded', 'Sec-Fetch-Site': 'same-origin' }, body });
    // Sign out: to the provider's end-session endpoint with the ID token, back to /auth/logged-out.
    const a = (await login({ sub: 'a', email: 'alice@example.org', name: 'Alice' })).cookie;
    // "Sign out" asks again at the next sign-in, so the menu has no "another account".
    const menu = String((await call('/', { cookie: a })).data);
    assert.match(menu, /class="nav-logout"/);
    assert.doesNotMatch(menu, /class="nav-switch"/);
    const out = await logout(a);
    const to = new URL(String(out.headers.get('location')));
    assert.equal(`${to.origin}${to.pathname}`, `${kc.base}/logout`);
    assert.equal(to.searchParams.get('post_logout_redirect_uri'), `${base}/auth/logged-out`);
    assert.equal(to.searchParams.get('client_id'), 'vanishly');
    assert.ok((to.searchParams.get('id_token_hint') || '').split('.').length === 3);
    assert.equal(to.searchParams.get('state'), null);
    const back = await fetch(`${base}/auth/logged-out`, { redirect: 'manual' });
    assert.equal(back.headers.get('location'), '/');
    // "Another account" on a secret: the return path rides in state, then a sign-in with prompt=login.
    const b = (await login({ sub: 'b', email: 'bert@example.org' })).cookie;
    const sw = new URL(String((await logout(b, 'return=%2Fs%2FAAAAAAAAAAAAAAAAAAAAAA')).headers.get('location')));
    const state = String(sw.searchParams.get('state'));
    const next = await fetch(`${base}/auth/logged-out?state=${state}`, { redirect: 'manual' });
    assert.equal(next.headers.get('location'), '/auth/login?fresh=1&return=%2Fs%2FAAAAAAAAAAAAAAAAAAAAAA');
    const start = await fetch(`${base}${next.headers.get('location')}`, { redirect: 'manual' });
    assert.equal(new URL(String(start.headers.get('location'))).searchParams.get('prompt'), 'login');
    // A forged state never leads off the site.
    const evil = Buffer.from('//evil.example.net').toString('base64url');
    assert.equal((await fetch(`${base}/auth/logged-out?state=${evil}`, { redirect: 'manual' })).headers.get('location'), '/');
    // AUTH_LOGOUT=local: no provider logout, no ID token kept.
    const local = await startApp({ ...off, AUTH_PROVIDER: 'keycloak', OIDC_ISSUER: kc.issuer, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: SECRET, AUTH_LOGOUT: 'local' });
    const c = (await local.login({ sub: 'c', email: 'carl@example.org' })).cookie;
    assert.match(String((await local.call('/', { cookie: c })).data), /class="nav-switch"/);
    const lo = await fetch(`${local.base}/auth/logout`, { method: 'POST', redirect: 'manual', headers: { cookie: c, 'Content-Type': 'application/x-www-form-urlencoded', 'Sec-Fetch-Site': 'same-origin' }, body: 'return=%2F' });
    assert.equal(lo.headers.get('location'), '/auth/login?fresh=1&return=%2F');
  } finally {
    mock = saved;
  }
});

test('"New secret" hidden while signed out; AUTH_AUTO_LOGIN_ENABLE signs in silently or quietly returns', opts, async () => {
  const plain = await startApp();
  assert.match((await plain.call('/', {})).data, /<body[^>]*class="[^"]*no-new-link/);
  assert.doesNotMatch((await plain.call('/', {})).data, /class="nav-new"/);
  const a = (await plain.login(ALICE)).cookie;
  assert.doesNotMatch((await plain.call('/', { cookie: a })).data, /no-new-link|auto-login/);
  assert.match((await plain.call('/', { cookie: a })).data, /class="nav-new"/);
  assert.doesNotMatch((await (await startApp({ AUTH_CREATE: 'anyone' })).call('/', {})).data, /no-new-link/);

  const { base, call } = await startApp({ AUTH_AUTO_LOGIN_ENABLE: 'true' });
  assert.match((await call('/s/AAAAAAAAAAAAAAAAAAAAAA', {})).data, /<body[^>]*class="[^"]*auto-login/);
  const start = await fetch(`${base}/auth/login?silent=1&return=%2Fs%2FAAAAAAAAAAAAAAAAAAAAAA`, { redirect: 'manual' });
  const at = new URL(String(start.headers.get('location')));
  assert.equal(at.searchParams.get('prompt'), 'none');
  // Nobody signed in at the provider: straight back to the page, no error, no session.
  mock.session = false;
  try {
    const declined = String((await fetch(at, { redirect: 'manual' })).headers.get('location'));
    const stateCookie = String(start.headers.get('set-cookie')).split(';')[0];
    const back = await fetch(declined, { redirect: 'manual', headers: { cookie: stateCookie } });
    assert.equal(back.status, 303);
    assert.equal(back.headers.get('location'), '/s/AAAAAAAAAAAAAAAAAAAAAA');
    assert.doesNotMatch(String(back.headers.get('set-cookie')), /vanishly-session=/);
  } finally {
    mock.session = true;
  }
  // Still signed in there: a session.
  mock.user = ALICE;
  const s2 = await fetch(`${base}/auth/login?silent=1&return=%2F`, { redirect: 'manual' });
  const cb = String((await fetch(String(s2.headers.get('location')), { redirect: 'manual' })).headers.get('location'));
  const done = await fetch(cb, { redirect: 'manual', headers: { cookie: String(s2.headers.get('set-cookie')).split(';')[0] } });
  assert.match(String(done.headers.get('set-cookie')), /vanishly-session=/);
  // An unrelated provider error still is an error; silent=1 without the setting is a normal login.
  assert.equal((await fetch(`${base}/auth/callback?error=login_required&state=${'x'.repeat(20)}`, { redirect: 'manual' })).status, 400);
  const off = await fetch(`${plain.base}/auth/login?silent=1&return=%2F`, { redirect: 'manual' });
  assert.equal(new URL(String(off.headers.get('location'))).searchParams.get('prompt'), null);
});

test('Entra: sign-out stays local by default; another account gets the account picker', opts, async () => {
  const { base, login } = await startApp();
  const a = (await login(ALICE)).cookie;
  const out = await fetch(`${base}/auth/logout`, { method: 'POST', redirect: 'manual', headers: { cookie: a, 'Content-Type': 'application/x-www-form-urlencoded', 'Sec-Fetch-Site': 'same-origin' }, body: '' });
  assert.equal(out.headers.get('location'), '/');
  const start = await fetch(`${base}/auth/login?fresh=1&return=%2F`, { redirect: 'manual' });
  assert.equal(new URL(String(start.headers.get('location'))).searchParams.get('prompt'), 'select_account');
  const plain = await fetch(`${base}/auth/login?return=%2F`, { redirect: 'manual' });
  assert.equal(new URL(String(plain.headers.get('location'))).searchParams.get('prompt'), null);
});

test('generic OIDC provider: issuer with a path, groups claim values', opts, async () => {
  const oidc = await startMock({ clientId: 'vanishly', clientSecret: SECRET, path: '/realms/test' });
  closers.push(() => oidc.close());
  const saved = mock;
  mock = oidc;
  try {
    const { call, login } = await startApp({
      AUTH_PROVIDER: 'oidc',
      ENTRA_TENANT_ID: '',
      ENTRA_CLIENT_ID: '',
      ENTRA_CLIENT_SECRET: '',
      ENTRA_AUTHORITY: '',
      ENTRA_GRAPH_URL: '',
      OIDC_ISSUER: oidc.issuer,
      OIDC_CLIENT_ID: 'vanishly',
      OIDC_CLIENT_SECRET: SECRET,
      RECIPIENTS_GROUPS: 'Ops=ops',
    });
    const alice = (await login({ sub: 'a', email: 'alice@example.org', name: 'Alice' })).cookie;
    const ops = (await login({ sub: 'b', email: 'bert@example.org', groups: ['ops'] })).cookie;
    // A user name the account may have picked itself, or an unverified e-mail, does not count.
    const c1 = await create(call, alice, { recipients: ['bert@example.org'] });
    const picked = (await login({ sub: 'x', preferred_username: 'bert@example.org' })).cookie;
    assert.equal(picked, ''); // no usable address: no session
    const unverified = (await login({ sub: 'y', email: 'bert@example.org', email_verified: false })).cookie;
    assert.equal(unverified, '');
    assert.equal((await call(`/api/v1/secrets/${c1.data.id}/reveal`, { cookie: ops, body: {} })).status, 200);
    const c = await create(call, alice, { recipientGroups: ['ops'] });
    assert.equal(c.status, 201);
    assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: ops, body: {} })).status, 200);
  } finally {
    mock = saved;
  }
});

test('RESPONSIBLE_MODE: off, optional and required, checked like recipients', opts, async () => {
  const off = await startApp({});
  const a0 = (await off.login(ALICE)).cookie;
  assert.equal((await create(off.call, a0, { responsible: ['carol@example.com'] })).data.error, 'responsibles_disabled');
  const req = await startApp({ RESPONSIBLE_MODE: 'required', RECIPIENTS_GROUPS: `IT Admins=${IT}`, RECIPIENTS_DOMAINS: 'example.com' });
  const a = (await req.login(ALICE)).cookie;
  const none = await create(req.call, a, { recipients: ['bob@example.com'] });
  assert.deepEqual([none.status, none.data.error], [400, 'responsibles_required']);
  assert.match(none.data.message, /responsible person or group/);
  const share = await req.call('/api/v1/share', { cookie: a, body: { secret: 'x', recipients: ['bob@example.com'] } });
  assert.equal(share.data.error, 'responsibles_required');
  assert.equal((await create(req.call, a, { responsible: ['nobody@other.org'] })).data.error, 'responsible_domain');
  assert.equal((await create(req.call, a, { responsible: ['not an address'] })).data.error, 'invalid_responsible');
  assert.equal((await create(req.call, a, { responsibleGroups: ['f0000000-0000-0000-0000-000000000000'] })).data.error, 'invalid_group');
  assert.equal((await create(req.call, a, { responsible: ['carol@example.com'] })).status, 201);
  assert.equal((await create(req.call, a, { responsibleGroups: [IT] })).status, 201);
  // RESPONSIBLE_USERS_FILTER: only matching addresses.
  const flt = await startApp({ RESPONSIBLE_MODE: 'optional', RESPONSIBLE_USERS_FILTER: '^carol@' });
  const af = (await flt.login(ALICE)).cookie;
  const refused = await create(flt.call, af, { responsible: ['bob@example.com'] });
  assert.deepEqual([refused.status, refused.data.error, refused.data.responsible], [400, 'responsible_not_allowed', 'bob@example.com']);
  assert.equal((await create(flt.call, af, { responsible: ['Carol@example.com'] })).status, 201);
  assert.equal((await create(flt.call, af, { recipients: ['bob@example.com'] })).status, 201, 'recipients are not filtered');
  assert.throws(() => loadConfig({ RESPONSIBLE_MODE: 'optional' }), /RESPONSIBLE_MODE needs sign-in/);
  assert.throws(() => loadConfig({ RECEIPT_ACCESS: 'signed-in' }), /RECEIPT_ACCESS=signed-in needs sign-in/);
  assert.equal(loadConfig({}).statusAccess, 'link');
  assert.equal(loadConfig({ RECEIPT_ACCESS: 'link', RESPONSIBLE_MODE: 'off' }).responsible, 'off'); // allowed without sign-in
  assert.equal(req.config.statusAccess, 'signed-in');
  assert.throws(() => loadConfig({ RESPONSIBLE_MODE: 'sometimes' }), /RESPONSIBLE_MODE/);
});

test('RECEIPT_ACCESS=signed-in: creator, responsible and openers see the status; only creator and responsible burn', opts, async () => {
  const { call, login } = await startApp({ RESPONSIBLE_MODE: 'optional', RECIPIENTS_GROUPS: `Finance=${HR}`, RECEIPT_SHOW_VIEWER: 'true' });
  const alice = (await login(ALICE)).cookie;
  const bob = (await login(BOB)).cookie;
  const carol = (await login({ ...CAROL, groups: [HR] })).cookie; // in Finance, responsible through the group
  const dave = (await login({ oid: '00000000-0000-0000-0000-00000000000d', tid: TENANT, name: 'Dave', preferred_username: 'dave@example.com' })).cookie;
  const c = await create(call, alice, { recipients: ['bob@example.com'], recipientGroups: [HR], responsibleGroups: [HR], views: 2 });
  assert.equal(c.status, 201);
  const rid = c.data.receiptId;
  // Nobody signed in: 401; somebody else: 403.
  assert.deepEqual([(await call(`/api/v1/receipts/${rid}`)).status, (await call(`/api/v1/receipts/${rid}`)).data.error], [401, 'login_required']);
  assert.equal((await call(`/api/v1/receipts/${rid}`, { cookie: dave })).data.error, 'not_allowed');
  assert.equal((await call(`/api/v1/receipts/${rid}`, { cookie: bob })).data.error, 'not_allowed'); // not opened yet
  // Creator and responsible see it, with the names.
  const ra = await call(`/api/v1/receipts/${rid}`, { cookie: alice });
  assert.equal(ra.status, 200);
  assert.deepEqual(ra.data.creator, { name: 'Alice Example', user: 'alice@example.com' });
  assert.deepEqual(ra.data.responsible, { users: [], groups: ['Finance'] });
  assert.deepEqual([ra.data.recipients, ra.data.recipientNames], [2, { users: ['bob@example.com'], groups: ['Finance'] }]);
  assert.equal(ra.data.mayBurn, true);
  assert.equal((await call(`/api/v1/receipts/${rid}`, { cookie: carol })).data.mayBurn, true);
  // Bob opens it: now he sees the status, but no names (only creator and responsible) and may not burn.
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).status, 200);
  const rb = await call(`/api/v1/receipts/${rid}`, { cookie: bob });
  assert.equal(rb.status, 200);
  assert.equal(rb.data.mayBurn, false);
  assert.deepEqual([rb.data.viewedBy, rb.data.viewedByUser], [[null], [null]]);
  const ra2 = await call(`/api/v1/receipts/${rid}`, { cookie: alice });
  assert.deepEqual([ra2.data.viewedBy[0], ra2.data.viewedByUser[0]], ['Bob Example', 'bob@example.com']);
  assert.equal((await call(`/api/v1/receipts/${rid}/burn`, { cookie: bob, body: {} })).data.error, 'not_allowed');
  assert.equal((await call(`/api/v1/receipts/${rid}/burn`, { cookie: dave, body: {} })).status, 403);
  assert.equal((await call(`/api/v1/receipts/${rid}/burn`, { body: {} })).status, 401);
  assert.equal((await call(`/api/v1/receipts/${rid}/burn`, { cookie: carol, body: {} })).status, 200);
  // The status page itself is open: the page script asks the API (and shows "Sign in").
  assert.equal((await call(`/r/${rid}`)).status, 200);
  // The creator as responsible (the default entry): shown with the sign-in name, also without a directory.
  const self = await create(call, alice, { responsible: ['Alice@example.com', 'carol@example.com'], responsibleGroups: [HR] });
  const rs = (await call(`/api/v1/receipts/${self.data.receiptId}`, { cookie: alice })).data;
  assert.deepEqual(rs.responsible, { users: ['alice@example.com', 'carol@example.com'], groups: ['Finance'], names: ['Alice Example', ''] });
});

test('RECEIPT_ACCESS: link keeps the old behaviour; anonymous secrets keep link access under signed-in', opts, async () => {
  const link = await startApp({ RECEIPT_ACCESS: 'link' });
  const a = (await link.login(ALICE)).cookie;
  const c = await create(link.call, a, { recipients: ['bob@example.com'] });
  const r = await link.call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(r.status, 200);
  assert.deepEqual([r.data.creator, r.data.responsible, r.data.recipientNames], [null, { users: [], groups: [] }, { users: [], groups: [] }]);
  assert.equal((await link.call(`/api/v1/receipts/${c.data.receiptId}/burn`, { body: {} })).status, 200);
  const anyone = await startApp({ AUTH_CREATE: 'anyone' });
  const anon = await anyone.call('/api/v1/share', { body: { secret: 'x' } });
  assert.equal(anon.status, 201);
  assert.equal((await anyone.call(`/api/v1/receipts/${anon.data.receiptId}`)).status, 200); // no creator: the link is the key
});

test('the form: a folded "Responsible" section with the same picker, open when required', opts, async () => {
  const opt = await startApp({ RESPONSIBLE_MODE: 'optional', RECIPIENTS_GROUPS: `IT Admins=${IT}` });
  const a = (await opt.login(ALICE)).cookie;
  const html = String((await opt.call('/', { cookie: a })).data);
  assert.match(html, /<details class="field picker-box"><summary>Responsible \(optional\)<\/summary><fieldset class="field recipients responsible" id="responsible-wrap" data-kind="responsible"/);
  assert.match(html, /id="responsible-wrap"[^>]* data-self="alice@example\.com" data-self-name="Alice Example">/); // the creator is the default
  assert.match(html, /id="responsible-email"/);
  assert.match(html, /<input type="text" id="responsible-group-search"[^>]*role="combobox"/);
  assert.match(html, /id="recipient-email"/); // the recipients keep their ids
  const req = await startApp({ RESPONSIBLE_MODE: 'required' });
  const b = (await req.login(ALICE)).cookie;
  assert.match(String((await req.call('/', { cookie: b })).data), /<details class="field picker-box" open><summary>Responsible \(required\)<\/summary>/);
  // RESPONSIBLE_USERS_FILTER that leaves the creator out: no default.
  const filtered = await startApp({ RESPONSIBLE_MODE: 'optional', RESPONSIBLE_USERS_FILTER: '^bob@' });
  assert.doesNotMatch(String((await filtered.call('/', { cookie: (await filtered.login(ALICE)).cookie })).data), /data-self=/);
  const off = await startApp({});
  assert.doesNotMatch(String((await off.call('/', { cookie: (await off.login(ALICE)).cookie })).data), /responsible-wrap/);
});

test('the form: "Only for these people" folded when optional, shown unfolded when required', opts, async () => {
  const opt = await startApp({});
  const html = String((await opt.call('/', { cookie: (await opt.login(ALICE)).cookie })).data);
  assert.match(html, /<details class="field picker-box"><summary>Only for these people \(optional\)<\/summary><fieldset class="field recipients" id="recipients-wrap"/);
  const req = await startApp({ RECIPIENTS_MODE: 'required' });
  const html2 = String((await req.call('/', { cookie: (await req.login(ALICE)).cookie })).data);
  assert.match(html2, /<fieldset class="field recipients" id="recipients-wrap"[^>]*data-required="1"/);
  assert.doesNotMatch(html2, /<summary>Only for these people/);
  // RECIPIENTS_/RESPONSIBLE_OPEN_ENABLE: unfolded, still optional.
  const open = await startApp({ RECIPIENTS_OPEN_ENABLE: 'true', RESPONSIBLE_MODE: 'optional', RESPONSIBLE_OPEN_ENABLE: 'true' });
  const html3 = String((await open.call('/', { cookie: (await open.login(ALICE)).cookie })).data);
  assert.match(html3, /<details class="field picker-box" open><summary>Only for these people \(optional\)<\/summary>/);
  assert.match(html3, /<details class="field picker-box" open><summary>Responsible \(optional\)<\/summary>/);
  assert.equal(open.config.auth?.recipients, 'optional');
  assert.throws(() => loadConfig({ RECIPIENTS_OPEN_ENABLE: 'true' }), /RECIPIENTS_OPEN_ENABLE needs AUTH_PROVIDER/);
  const entra = { AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost' };
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_MODE: 'off', RECIPIENTS_OPEN_ENABLE: 'true' }), /RECIPIENTS_OPEN_ENABLE needs RECIPIENTS_MODE/);
  assert.throws(() => loadConfig({ ...entra, RESPONSIBLE_OPEN_ENABLE: 'true' }), /RESPONSIBLE_OPEN_ENABLE needs RESPONSIBLE_MODE/);
});

test('header: the full name and below it the address of the signed-in user, escaped', opts, async () => {
  const { call, login } = await startApp({});
  const a = (await login({ ...ALICE, name: 'Alice <b>Example</b>' })).cookie;
  const html = String((await call('/', { cookie: a })).data);
  assert.match(html, /<summary class="nav-user"><span class="nav-user-who"><span class="nav-user-name">Alice &lt;b&gt;Example&lt;\/b&gt;<\/span><span class="nav-user-mail">alice<wbr>@example.<wbr>com<\/span><\/span>/);
  assert.match(html, /<form class="nav-logout" method="post" action="\/auth\/logout" data-idle="600">/);
  // Entra signs out only here: "another account" is the way to the account picker.
  assert.match(html, /class="nav-switch"/);
  const noName = (await login({ ...BOB, name: '' })).cookie;
  assert.match(String((await call('/', { cookie: noName })).data), /<span class="nav-user-who"><span class="nav-user-name">bob<wbr>@example.<wbr>com<\/span><\/span>/);
});

test('rate limits with sign-in: /auth/* per IP, and a ceiling for everything the sign-in check sees', opts, async () => {
  // RATE_LIMIT_READ=2, RATE_LIMIT_CREATE=1: /auth/* 2 per window, everything else 10 x 2 = 20.
  const { call } = await startApp({ RATE_LIMIT_READ: '2', RATE_LIMIT_CREATE: '1', RATE_LIMIT_WINDOW: '60' });
  const codes = [];
  for (let i = 0; i < 3; i++) codes.push((await call('/auth/login')).status);
  assert.deepEqual(codes, [303, 303, 429]);
  const page = await call('/auth/callback?code=x&state=y');
  assert.equal(page.status, 429);
  assert.match(String(page.data), /<html/i);
  // Static files and /healthz are not counted.
  for (let i = 0; i < 30; i++) assert.equal((await call('/theme/theme.css')).status, 200);
  assert.equal((await call('/healthz')).status, 200);
  // 4 requests so far; 16 more pass, the 21st is refused.
  let first = 0;
  for (let i = 1; i <= 20 && !first; i++) if ((await call('/api/v1/config')).status === 429) first = i;
  assert.equal(first, 17);
  const api = await call('/api/v1/config');
  assert.equal(api.status, 429);
  assert.equal(api.data.error, 'rate_limited');
  const retry = Number(api.headers.get('retry-after'));
  assert.ok(retry >= 1 && retry <= 60, String(retry));
  assert.equal((await call('/')).status, 429);
  assert.equal((await call('/static/js/vanishly-crypto.js')).status, 200);
});

test('MCP_OAUTH_ENABLE with Entra ID: an MCP client signs in through the provider and gets a token', opts, async () => {
  const { base, call, login, store, config } = await startApp({ API_TOKEN_ENABLE: 'true' });
  const cb = 'http://127.0.0.1:43210/callback';
  const reg = await call('/oauth/register', { body: { client_name: 'Claude Code', redirect_uris: [cb] } });
  assert.equal(reg.status, 201);
  const verifier = 'v'.repeat(50);
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ response_type: 'code', client_id: reg.data.client_id, redirect_uri: cb, code_challenge: challenge, code_challenge_method: 'S256', state: 'x' });
  const consent = String((await call(`/oauth/authorize?${q}`)).headers.get('location'));
  // The provider's sign-in returns to the consent page.
  const li = await login(BOB, consent);
  assert.equal(li.location, consent);
  const page = await call(consent, { cookie: li.cookie });
  assert.equal(page.status, 200);
  const ok = await fetch(base + consent, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Sec-Fetch-Site': 'same-origin', Cookie: li.cookie }, body: 'decision=allow' });
  const code = String(new URL(String(ok.headers.get('location'))).searchParams.get('code'));
  const tr = await fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: reg.data.client_id, redirect_uri: cb, code_verifier: verifier }).toString() });
  const t = await tr.json();
  assert.equal(tr.status, 200, JSON.stringify(t));
  // Valid only at /mcp (audience), there as the person.
  assert.equal((await call('/api/v1/me', { bearer: t.access_token })).status, 401);
  const mcp = await fetch(`${base}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', 'MCP-Protocol-Version': '2025-06-18', Authorization: `Bearer ${t.access_token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
  assert.equal(mcp.status, 200);
  // Like a token from the API tokens page it keeps the sign-in subject, so it checks the directory again when used.
  const key = (await store.redis.keys(`${config.redisPrefix}tok:*`)).find((k) => /tok:[0-9a-f]{16}$/.test(k));
  const rec = await store.redis.hGetAll(key);
  assert.equal(rec.aud, 'mcp');
  assert.ok(rec.sub && rec.uids !== undefined, JSON.stringify(Object.keys(rec)));
});

test('API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: service accounts as recipients and responsible', opts, async () => {
  const base = { AUTH_PROVIDER: 'entra', ENTRA_TENANT_ID: TENANT, ENTRA_CLIENT_ID: CLIENT, ENTRA_CLIENT_SECRET: SECRET, AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost', ADMIN_USERS: 'alice@example.com', API_TOKEN_ENABLE: 'true', API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: 'true' };
  assert.throws(() => loadConfig({ ...base, API_SERVICE_ACCOUNT_ENABLE: 'false' }), /API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE needs API_SERVICE_ACCOUNT_ENABLE/);
  // Off (the default): no search, no field, names refused.
  const off = await startApp({ ADMIN_USERS: 'alice@example.com', API_TOKEN_ENABLE: 'true', RESPONSIBLE_MODE: 'optional' });
  const offAlice = (await off.login(ALICE)).cookie;
  assert.equal((await off.call('/api/v1/people/service-accounts?q=ap', { cookie: offAlice })).status, 404);
  assert.doesNotMatch((await off.call('/', { cookie: offAlice })).data, /svc-search/);
  assert.equal((await create(off.call, offAlice, { recipientServiceAccounts: ['api_aap'] })).data.error, 'service_accounts_disabled');

  const { call, login } = await startApp({ ADMIN_USERS: 'alice@example.com', API_TOKEN_ENABLE: 'true', API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: 'true', RESPONSIBLE_MODE: 'optional', RECEIPT_ACCESS: 'signed-in' });
  const alice = (await login(ALICE)).cookie;
  const bob = (await login(BOB)).cookie;
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: alice, body: { name: 'api_aap' } })).status, 201);
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: alice, body: { name: 'api_off', enabled: false } })).status, 201);
  const issue = async () => (await call('/api/v1/admin/service-accounts/api_aap/tokens', { cookie: alice, body: { name: 't', scopes: ['read', 'status', 'burn'], expires: '30d' } })).data.token;
  const tok = await issue();
  // Both fields search the enabled service accounts by name.
  const home = (await call('/', { cookie: alice })).data;
  assert.match(home, /id="svc-search"[^>]*role="combobox"/);
  assert.match(home, /id="responsible-svc-search"/);
  assert.deepEqual((await call('/api/v1/people/service-accounts?q=AP', { cookie: alice })).data.serviceAccounts, [{ name: 'api_aap' }]);
  assert.equal((await call('/api/v1/people/service-accounts?q=ap')).status, 401);
  // Unknown or disabled: refused.
  for (const n of ['nope', 'api_off']) {
    const r = await create(call, alice, { recipientServiceAccounts: [n] });
    assert.deepEqual([r.status, r.data.error, r.data.serviceAccount], [400, 'unknown_service_account', n]);
  }
  // As recipient: its token opens it, a person who is not a recipient does not.
  const c = await create(call, alice, { recipients: ['carol@example.com'], recipientServiceAccounts: ['api_aap'] });
  assert.equal(c.status, 201);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { cookie: bob, body: {} })).data.error, 'not_recipient');
  const kept = await create(call, alice, { recipientServiceAccounts: ['API_AAP'] });
  const receipt = (await call(`/api/v1/receipts/${c.data.receiptId}`, { cookie: alice })).data;
  assert.deepEqual(receipt.recipientNames.serviceAccounts, ['api_aap']);
  assert.equal(receipt.recipients, 2);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, { bearer: tok, body: {} })).status, 200);
  // As responsible: status and burn with its token, not for bob.
  const r = await create(call, alice, { responsible: [], responsibleServiceAccounts: ['api_aap'] });
  assert.equal(r.status, 201);
  assert.equal((await call(`/api/v1/receipts/${r.data.receiptId}`, { cookie: bob })).status, 403);
  const st = (await call(`/api/v1/receipts/${r.data.receiptId}`, { bearer: tok })).data;
  assert.deepEqual(st.responsible.serviceAccounts, ['api_aap']);
  assert.equal((await call(`/api/v1/receipts/${r.data.receiptId}/burn`, { bearer: tok, body: {} })).status, 200);
  // Deleted and made again under the same name: the new account does not get the old one's secrets.
  assert.equal((await call('/api/v1/admin/service-accounts/api_aap/delete', { cookie: alice, body: {} })).status, 200);
  assert.equal((await call(`/api/v1/secrets/${kept.data.id}/reveal`, { bearer: tok, body: {} })).status, 401);
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: alice, body: { name: 'api_aap' } })).status, 201);
  const again = await issue();
  assert.equal((await call(`/api/v1/secrets/${kept.data.id}/reveal`, { bearer: again, body: {} })).data.error, 'not_recipient');
});
