// Local accounts (AUTH_PROVIDER=local) against a real Redis: hashing, the
// first admin, sign-in with lockout, sessions, the admin API.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { createApp } from '../src/app.js';
import { loadConfig } from './defaults.js';
import { Store } from '../src/store.js';
import { loadTheme } from '../src/theme.js';
import { hashPassword, verifyPassword } from '../src/users.js';

const haveRedis = Boolean(process.env.REDIS_URL) || spawnSync('redis-server', ['--version']).status === 0;
const opts = { skip: !haveRedis && 'no Redis (set REDIS_URL or install redis-server)' };
const ADMIN = 'admin@example.com';
const PW = 'change-me-admin-password';

/** @type {any} */ let redisProc;
let redisUrl = '';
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
});

after(async () => {
  for (const c of closers) await c();
  redisProc?.kill();
});

let n = 0;
/** @param {Record<string, string>} env */
async function startApp(env = {}) {
  /** @type {any} */ let handler = null;
  const server = createServer((req, res) => handler(req, res));
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  const base = `http://127.0.0.1:${/** @type {import('node:net').AddressInfo} */ (server.address()).port}`;
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `localtest${process.pid}-${n++}:`,
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    ACCESS_LOG_ENABLE: 'false',
    BASE_URL: base,
    AUTH_PROVIDER: 'local',
    AUTH_SECRET: 'x'.repeat(40),
    LOCAL_ADMIN_USERNAME: ADMIN,
    LOCAL_ADMIN_PASSWORD: PW,
    AUDIT_LOG_ENABLE: 'true',
    AUDIT_LOG_REDIS_ENABLE: 'true',
    ...env,
  });
  const store = await Store.connect(redisUrl, config);
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  /** @type {import('../src/users.js').Users} */
  const users = app.locals.users;
  handler = app;
  closers.push(async () => {
    server.closeAllConnections();
    server.close();
    await store.close();
  });
  await users.bootstrap();
  /** @param {string} path @param {{ body?: any, cookie?: string, bearer?: string }} [o] */
  const call = async (path, o = {}) => {
    const res = await fetch(base + path, {
      method: o.body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json', ...(o.cookie ? { Cookie: o.cookie, 'Sec-Fetch-Site': 'same-origin' } : {}), ...(o.bearer ? { Authorization: `Bearer ${o.bearer}` } : {}) },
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
  /** A form post like the browser's. @param {string} path @param {Record<string, string>} fields @param {{ cookie?: string, origin?: string }} [o] */
  const form = async (path, fields, o = {}) => {
    const res = await fetch(base + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: o.origin || base, ...(o.cookie ? { Cookie: o.cookie } : {}) },
      body: new URLSearchParams(fields).toString(),
      redirect: 'manual',
    });
    return { status: res.status, text: await res.text(), location: res.headers.get('location'), cookie: String(res.headers.get('set-cookie') || '').split(';')[0] };
  };
  /** @param {string} user @param {string} password @param {string} [cookie] */
  const login = (user, password, cookie) => form('/auth/login', { user, password, return: '/admin' }, { cookie });
  return { base, call, form, login, users, store, config, app };
}

test('password hashes: scrypt with salt and parameters, constant-time check, tampered parameters refused', async () => {
  const a = await hashPassword('correct horse battery');
  const b = await hashPassword('correct horse battery');
  assert.match(a, /^scrypt\$32768\$8\$3\$[\w-]{22}\$[\w-]{43}$/);
  assert.notEqual(a, b, 'a fresh salt each time');
  assert.equal(await verifyPassword('correct horse battery', a), true);
  assert.equal(await verifyPassword('correct horse batterz', a), false);
  assert.equal(await verifyPassword('', a), false);
  assert.equal(await verifyPassword('x', 'garbage'), false);
  // A record pointing at huge parameters is refused without hashing.
  assert.equal(await verifyPassword('correct horse battery', a.replace('$32768$', '$4194304$')), false);
  assert.equal(await verifyPassword('correct horse battery', a.replace('$32768$', '$30000$')), false);
});

test('the first admin: only while there are no users; a changed password stays; no admin, no start', opts, async () => {
  const { users, config } = await startApp();
  const first = await users.get(ADMIN);
  assert.equal(first?.role, 'admin');
  assert.ok(!JSON.stringify(first).includes(PW), 'only the hash is kept');
  assert.equal(await users.bootstrap(), null, 'second start: nothing to do');
  assert.ok(!('error' in (await users.setPassword(ADMIN, 'a-new-password-for-admin'))));
  assert.equal(await users.bootstrap(), null);
  assert.equal((await users.login(ADMIN, PW)).ok, false, 'the env password does not come back');
  assert.equal((await users.login(ADMIN, 'a-new-password-for-admin')).ok, true);
  // Another prefix = an empty store, without LOCAL_ADMIN_*: the start is refused.
  const empty = await startApp({ LOCAL_ADMIN_USERNAME: '', LOCAL_ADMIN_PASSWORD: '' }).catch((err) => err);
  assert.match(String(empty), /no users yet: set LOCAL_ADMIN_USERNAME and LOCAL_ADMIN_PASSWORD/);
  assert.equal(config.auth?.local?.minLength, 12);
});

test('sign-in: form, same answer for unknown and wrong, new session each time, only from this site', opts, async () => {
  const { call, login, form } = await startApp();
  const page = await call('/auth/login?return=%2Fadmin');
  assert.equal(page.status, 200);
  assert.match(String(page.data), /<form method="post" action="\/auth\/login">/);
  assert.match(String(page.data), /name="return" value="\/admin"/);
  assert.match(String(page.data), /autocomplete="current-password"/);
  const wrong = await login(ADMIN, 'wrong-password-123');
  const unknown = await login('nobody@example.com', 'wrong-password-123');
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  const msg = (/** @type {string} */ t) => /<p class="notice notice-error" role="alert">([^<]*)<\/p>/.exec(t)?.[1];
  assert.equal(msg(wrong.text), msg(unknown.text));
  assert.equal(wrong.cookie, '');
  const ok = await login(ADMIN, PW);
  assert.equal(ok.status, 303);
  assert.equal(ok.location, '/admin');
  assert.match(ok.cookie, /^vanishly-session=[\w-]{43}$/);
  const me = await call('/api/v1/me', { cookie: ok.cookie });
  assert.equal(me.data.user, ADMIN);
  // Signing in again from the same browser: a new id, the old one is gone.
  const again = await login(ADMIN, PW, ok.cookie);
  assert.notEqual(again.cookie, ok.cookie);
  assert.equal((await call('/api/v1/me', { cookie: ok.cookie })).data.signedIn, false);
  // A form from another site is refused, and an open redirect is not possible.
  assert.equal((await form('/auth/login', { user: ADMIN, password: PW }, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await form('/auth/login', { user: ADMIN, password: PW, return: 'https://evil.example/' })).location, '/');
  assert.equal((await form('/auth/login', { user: ADMIN, password: PW, return: '//evil.example/' })).location, '/');
  // Logout ends it; the CSP has no provider in form-action.
  assert.equal((await form('/auth/logout', {}, { cookie: again.cookie })).status, 303);
  assert.equal((await call('/api/v1/me', { cookie: again.cookie })).data.signedIn, false);
  assert.match(String(page.headers.get('content-security-policy')), /form-action 'self'(;|$)/);
});

test('lockout: LOCAL_LOGIN_ATTEMPTS per account, also for the right password; cleared by a success', opts, async () => {
  const { login, users } = await startApp({ LOCAL_LOGIN_ATTEMPTS: '3' });
  await users.create({ user: 'bob@example.com', password: 'bobs-password-123' });
  assert.equal((await login('bob@example.com', 'bad-password-1')).status, 401);
  assert.equal((await login('bob@example.com', 'bobs-password-123')).status, 303, 'a success clears the count');
  for (let i = 0; i < 3; i++) assert.equal((await login('bob@example.com', 'bad-password-1')).status, 401);
  const locked = await login('bob@example.com', 'bobs-password-123');
  assert.equal(locked.status, 429);
  assert.equal(locked.cookie, '');
  // Other accounts are not affected; unknown ones lock the same way.
  assert.equal((await login(ADMIN, PW)).status, 303);
  for (let i = 0; i < 3; i++) await login('ghost@example.com', 'bad-password-1');
  assert.equal((await login('ghost@example.com', 'bad-password-1')).status, 429);
});

/**
 * The audit sink fails for events of this type only (AUDIT_LOG_FAIL=closed, the default).
 * @param {any} app @param {string} type
 */
function failEvent(app, type) {
  const audit = app.locals.audit;
  const log = audit.log.bind(audit);
  audit.log = async (/** @type {any} */ e) => {
    if (e.type === type) throw new Error('sink down');
    return log(e);
  };
  return () => void (audit.log = log);
}

test('AUDIT_LOG_FAIL=closed: an account change whose event fails is undone, its tokens stay', opts, async () => {
  const { call, login, form, users, app } = await startApp({ API_TOKEN_ENABLE: 'true' });
  const admin = (await login(ADMIN, PW)).cookie;
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol@example.com', password: 'carols-password-1' } })).status, 201);
  const carol = (await login('carol@example.com', 'carols-password-1')).cookie;
  const tok = (await call('/api/v1/tokens', { cookie: carol, body: { name: 'ci', scopes: ['create'], expires: '30d' } })).data.token;
  const before = await users.get('carol@example.com');
  const refused = async (/** @type {string} */ type, /** @type {() => Promise<any>} */ run) => {
    const restore = failEvent(app, type);
    try {
      const r = await run();
      assert.equal(r.status, 503, type);
      assert.equal(r.data.error, 'audit_unavailable');
    } finally {
      restore();
    }
  };
  await refused('admin.user_created', () => call('/api/v1/admin/users', { cookie: admin, body: { user: 'mallory@example.com', password: 'mallorys-password-1', role: 'admin' } }));
  assert.equal(await users.get('mallory@example.com'), null, 'not created');
  assert.ok(!(await users.list()).some((u) => u.user === 'mallory@example.com'));
  await refused('admin.user_changed', () => call('/api/v1/admin/users/carol@example.com', { cookie: admin, body: { role: 'admin', name: 'Carol' } }));
  await refused('admin.user_disabled', () => call('/api/v1/admin/users/carol@example.com', { cookie: admin, body: { disabled: true } }));
  await refused('admin.user_password_reset', () => call('/api/v1/admin/users/carol@example.com/password', { cookie: admin, body: { password: 'a-new-password-for-carol' } }));
  await refused('admin.user_deleted', () => call('/api/v1/admin/users/carol@example.com/delete', { cookie: admin, body: {} }));
  // Carol's own password change from the settings page.
  const restore = failEvent(app, 'auth.password_changed');
  const own = await form('/settings/password', { current: 'carols-password-1', password: 'carols-new-password', repeat: 'carols-new-password' }, { cookie: carol });
  restore();
  assert.equal(own.status, 500, 'the error page, not the success page');
  // Everything as before: the same record (password, sessions), the session and the token still work.
  assert.deepEqual(await users.get('carol@example.com'), before);
  assert.equal((await users.login('carol@example.com', 'carols-password-1')).ok, true);
  assert.equal((await call('/api/v1/me', { cookie: carol })).data.user, 'carol@example.com');
  assert.equal((await call('/api/v1/me', { bearer: tok })).data.user, 'carol@example.com', 'the token was not revoked');
});

test('admin API: users, last admin, self, disabled and new passwords end sessions, tokens revoked', opts, async () => {
  const { call, login, users } = await startApp({ API_TOKEN_ENABLE: 'true' });
  const admin = (await login(ADMIN, PW)).cookie;
  const list = await call('/api/v1/admin/users', { cookie: admin });
  assert.equal(list.status, 200);
  assert.deepEqual(list.data.users.map((/** @type {any} */ u) => [u.user, u.role]), [[ADMIN, 'admin']]);
  assert.equal(list.data.me, ADMIN);
  assert.ok(!JSON.stringify(list.data).includes('scrypt'), 'no hashes in the API');
  // Create: checked fields.
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol', password: 'carols-password-1' } })).data.error, 'invalid_user');
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol@example.com', password: 'short' } })).data.error, 'invalid_password');
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol@example.com', password: 'carols-password-1', role: 'root' } })).data.error, 'invalid_role');
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol@example.com', password: 'carols-password-1', groups: ['a,b'] } })).data.error, 'invalid_groups');
  const made = await call('/api/v1/admin/users', { cookie: admin, body: { user: 'Carol@Example.com', name: 'Carol <b>', password: 'carols-password-1', groups: ['finance'] } });
  assert.equal(made.status, 201);
  assert.equal(made.data.user.user, 'carol@example.com');
  assert.equal((await call('/api/v1/admin/users', { cookie: admin, body: { user: 'carol@example.com', password: 'carols-password-1' } })).status, 409);
  // A user is no admin.
  const carol = (await login('carol@example.com', 'carols-password-1')).cookie;
  assert.equal((await call('/api/v1/admin/users', { cookie: carol })).status, 403);
  assert.equal((await call('/admin', { cookie: carol })).status, 403);
  assert.match(String((await call('/admin/users', { cookie: admin })).data), /id="tab-users"/);
  // Nobody deletes, disables or demotes themselves; the last admin stays.
  assert.equal((await call(`/api/v1/admin/users/${ADMIN}/delete`, { cookie: admin, body: {} })).data.error, 'self');
  assert.equal((await call(`/api/v1/admin/users/${ADMIN}`, { cookie: admin, body: { role: 'user' } })).data.error, 'self');
  assert.equal((await call(`/api/v1/admin/users/${ADMIN}`, { cookie: admin, body: { disabled: true } })).data.error, 'self');
  assert.equal(/** @type {any} */ (await users.update(ADMIN, { role: 'user' })).error, 'last_admin');
  assert.equal(/** @type {any} */ (await users.remove(ADMIN)).error, 'last_admin');
  // Two admins demoting each other at the same moment: one of them stays admin.
  await users.create({ user: 'erin@example.com', password: 'erins-password-123', role: 'admin' });
  const both = await Promise.all([users.update(ADMIN, { role: 'user' }), users.update('erin@example.com', { disabled: true })]);
  assert.deepEqual(both.map((r) => ('error' in r ? r.error : 'ok')).sort(), ['last_admin', 'ok']);
  assert.equal((await users.list()).filter((u) => u.role === 'admin' && !u.disabled).length, 1);
  // Back to one admin (the bootstrap one) for the rest of the test.
  if ((await users.get(ADMIN))?.role !== 'admin') await users.update(ADMIN, { role: 'admin' });
  await users.update('erin@example.com', { disabled: false });
  assert.ok(!('error' in (await users.remove('erin@example.com'))));
  // Role counts from the next request on: Carol becomes admin.
  assert.equal((await call('/api/v1/admin/users/carol@example.com', { cookie: admin, body: { role: 'admin' } })).status, 200);
  assert.equal((await call('/api/v1/admin/users', { cookie: carol })).status, 200);
  // Carol's token; disabling her ends her session and revokes it.
  const tok = await call('/api/v1/tokens', { cookie: carol, body: { name: 'ci', scopes: ['create'], expires: '30d' } });
  assert.equal(tok.status, 201);
  const off = await call('/api/v1/admin/users/carol@example.com', { cookie: admin, body: { disabled: true } });
  assert.equal(off.status, 200);
  assert.equal(off.data.revoked.length, 1);
  assert.equal((await call('/api/v1/me', { cookie: carol })).data.signedIn, false);
  assert.equal((await login('carol@example.com', 'carols-password-1')).status, 401, 'a disabled account cannot sign in');
  assert.equal(/** @type {any} */ (await users.update(ADMIN, { role: 'user' })).error, 'last_admin', 'a disabled admin does not count');
  // Enable and reset the password: old sessions end, the new password works.
  await call('/api/v1/admin/users/carol@example.com', { cookie: admin, body: { disabled: false } });
  const carol2 = (await login('carol@example.com', 'carols-password-1')).cookie;
  const tok2 = (await call('/api/v1/tokens', { cookie: carol2, body: { name: 'ci', scopes: ['create'], expires: '30d' } })).data.token;
  assert.equal((await call('/api/v1/admin/users/carol@example.com/password', { cookie: admin, body: { password: 'x' } })).data.error, 'invalid_password');
  const reset = await call('/api/v1/admin/users/carol@example.com/password', { cookie: admin, body: { password: 'carols-new-password' } });
  assert.equal(reset.status, 200);
  assert.equal(reset.data.revoked.length, 1, 'a reset revokes her tokens');
  assert.equal((await call('/api/v1/me', { bearer: tok2 })).status, 401);
  assert.equal((await call('/api/v1/me', { cookie: carol2 })).data.signedIn, false);
  assert.equal((await login('carol@example.com', 'carols-new-password')).status, 303);
  // Delete; unknown users are 404.
  assert.equal((await call('/api/v1/admin/users/carol@example.com/delete', { cookie: admin, body: {} })).status, 200);
  assert.equal((await call('/api/v1/admin/users/carol@example.com/delete', { cookie: admin, body: {} })).status, 404);
  assert.equal((await call('/api/v1/admin/users/..%2F..%2Fx/delete', { cookie: admin, body: {} })).status, 404);
  // All of it is in the audit log, without passwords.
  const audit = await call('/api/v1/admin/audit?type=admin.', { cookie: admin });
  const types = audit.data.events.map((/** @type {any} */ e) => e.type);
  for (const t of ['admin.user_created', 'admin.user_changed', 'admin.user_disabled', 'admin.user_enabled', 'admin.user_password_reset', 'admin.user_deleted']) assert.ok(types.includes(t), t);
  const all = JSON.stringify((await call('/api/v1/admin/audit', { cookie: admin })).data);
  for (const pw of [PW, 'carols-password-1', 'carols-new-password']) assert.ok(!all.includes(pw), 'no password in the log');
  assert.match(all, /"auth.failed"/);
});

test('admin token with API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false: no new admins, no promotion, no admin password resets', opts, async () => {
  const { base, call, login, users, store, config } = await startApp({ API_TOKEN_ENABLE: 'true', API_TOKEN_ADMIN_POLICY_ENABLE: 'true', API_ADMIN_TOKEN_ENABLE: 'true', API_ADMIN_TOKEN_CAN_ISSUE_ADMIN: 'false', ADMIN_GROUPS: 'ops-admins' });
  const admin = (await login(ADMIN, PW)).cookie;
  assert.equal((await call('/api/v1/admin/service-accounts', { cookie: admin, body: { name: 'ops' } })).status, 201);
  const adm = (await call('/api/v1/admin/service-accounts/ops/tokens', { cookie: admin, body: { name: 'adm', scopes: ['admin'], ips: ['127.0.0.1/32'], expires: '30d' } })).data.token;
  /** @param {string} path @param {any} body */
  const byToken = async (path, body) => {
    const res = await fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adm}`, 'X-Audit-Comment': 'probe' }, body: JSON.stringify(body) });
    return { status: res.status, data: await res.json() };
  };
  // The creator is kept: the admin's address, or the service account whose token made it.
  assert.equal((await byToken('/api/v1/admin/service-accounts', { name: 'pipe' })).data.service.by, 'svc:ops');
  const svcs = (await call('/api/v1/admin/service-accounts', { cookie: admin })).data.services;
  const me = (await call('/api/v1/me', { cookie: admin })).data;
  assert.deepEqual(svcs.map((/** @type {any} */ s) => [s.name, s.by, s.byName]), [['ops', ADMIN, me.name], ['pipe', 'svc:ops', 'ops']]);
  assert.equal((await call('/api/v1/admin/service-accounts/pipe', { cookie: admin, body: { description: 'changed' } })).data.service.by, 'svc:ops', 'a change keeps the creator');
  // No name stored (before 5.2) and no people search: nothing to look up.
  await store.redis.hDel(`${config.redisPrefix}svc:ops`, 'byn');
  const old = (await call('/api/v1/admin/service-accounts', { cookie: admin })).data.services.find((/** @type {any} */ s) => s.name === 'ops');
  assert.equal(old.byName, '', 'no people search: the address only');
  const denied = (/** @type {any} */ r) => assert.deepEqual([r.status, r.data.error], [403, 'admin_scope_not_allowed']);
  denied(await byToken('/api/v1/admin/users', { user: 'mallory@example.com', password: 'mallorys-password-1', role: 'admin' }));
  denied(await byToken('/api/v1/admin/users', { user: 'mallory@example.com', password: 'mallorys-password-1', groups: ['ops-admins'] }));
  assert.equal(await users.get('mallory@example.com'), null);
  // Ordinary users: still fine; making one an admin is not.
  assert.equal((await byToken('/api/v1/admin/users', { user: 'dave@example.com', password: 'daves-password-12' })).status, 201);
  denied(await byToken('/api/v1/admin/users/dave@example.com', { role: 'admin' }));
  denied(await byToken('/api/v1/admin/users/dave@example.com', { groups: ['ops-admins'] }));
  assert.equal((await byToken('/api/v1/admin/users/dave@example.com', { name: 'Dave' })).status, 200);
  assert.equal((await users.get('dave@example.com'))?.role, 'user');
  // Passwords: a user's yes, an admin's no.
  assert.equal((await byToken('/api/v1/admin/users/dave@example.com/password', { password: 'daves-new-password' })).status, 200);
  denied(await byToken(`/api/v1/admin/users/${ADMIN}/password`, { password: 'taken-over-password' }));
  assert.equal((await login(ADMIN, PW)).status, 303, 'the admin password is unchanged');
  const audit = await call('/api/v1/admin/audit?type=api.scope_denied', { cookie: admin });
  assert.ok(audit.data.events.some((/** @type {any} */ e) => e.reason === 'admin_issues_admin'));
  // No race around the check: the token changes one account at a time (a Redis lock across replicas),
  // so a demote, a promote and a password reset of one admin cannot interleave between check and write.
  await users.create({ user: 'xena@example.com', password: 'xenas-password-123', role: 'admin' });
  const { createHash } = await import('node:crypto');
  const lock = `${config.redisPrefix}lock:user:${createHash('sha256').update('xena@example.com').digest('hex')}`;
  await store.redis.set(lock, 'other-request', { PX: 15000 });
  const busy = (/** @type {any} */ r) => assert.deepEqual([r.status, r.data.error], [409, 'busy']);
  busy(await byToken('/api/v1/admin/users/xena@example.com', { role: 'user' }));
  busy(await byToken('/api/v1/admin/users/xena@example.com/password', { password: 'token-set-password' }));
  busy(await byToken('/api/v1/admin/users', { user: 'Xena@example.com', password: 'xenas-password-123' }));
  assert.equal(await store.redis.get(lock), 'other-request', 'a refused request leaves the other lock alone');
  await store.redis.del(lock);
  assert.equal((await byToken('/api/v1/admin/users/xena@example.com', { role: 'user' })).status, 200);
  assert.equal(await store.redis.exists(lock), 0, 'released after the change');
  denied(await byToken('/api/v1/admin/users/xena@example.com', { role: 'admin' }));
  assert.equal(await store.redis.exists(lock), 0, 'released after a refusal');
  // A signed-in admin still may.
  assert.equal((await call('/api/v1/admin/users/dave@example.com', { cookie: admin, body: { role: 'admin' } })).status, 200);
});

test('own password: current one needed, other sessions end, this one goes on; groups open secrets', opts, async () => {
  const { form, login, call, users } = await startApp({ RECIPIENTS_GROUPS: 'Finance=finance', API_TOKEN_ENABLE: 'true' });
  await users.create({ user: 'dave@example.com', password: 'daves-password-123', groups: ['finance'] });
  const a = (await login('dave@example.com', 'daves-password-123')).cookie;
  const b = (await login('dave@example.com', 'daves-password-123')).cookie;
  assert.match(String((await call('/settings/password', { cookie: a })).data), /autocomplete="new-password"/);
  // Local accounts: "Sign out" leads to the sign-in form anyway, no "another account" in the menu.
  const menu = String((await call('/', { cookie: a })).data);
  assert.match(menu, /class="nav-logout"/);
  assert.doesNotMatch(menu, /class="nav-switch"/);
  assert.equal((await call('/settings/password')).status, 303, 'signed out: to the sign-in');
  const bad = await form('/settings/password', { current: 'nope-nope-nope', password: 'daves-new-password', repeat: 'daves-new-password' }, { cookie: a });
  assert.equal(bad.status, 400);
  assert.equal((await form('/settings/password', { current: 'daves-password-123', password: 'daves-new-password', repeat: 'other' }, { cookie: a })).status, 400);
  assert.equal((await form('/settings/password', { current: 'daves-password-123', password: 'short', repeat: 'short' }, { cookie: a })).status, 400);
  const tok = (await call('/api/v1/tokens', { cookie: a, body: { name: 'ci', scopes: ['create'], expires: '30d' } })).data.token;
  const ok = await form('/settings/password', { current: 'daves-password-123', password: 'daves-new-password', repeat: 'daves-new-password' }, { cookie: a });
  assert.equal(ok.status, 200);
  assert.equal((await call('/api/v1/me', { bearer: tok })).status, 401, 'tokens made with the old password are revoked');
  assert.match(ok.cookie, /^vanishly-session=/);
  assert.equal((await call('/api/v1/me', { cookie: ok.cookie })).data.user, 'dave@example.com');
  assert.equal((await call('/api/v1/me', { cookie: b })).data.signedIn, false, 'the other session ended');
  assert.equal((await call('/api/v1/me', { cookie: a })).data.signedIn, false, 'the old id of this one too');
  // The groups of the account work as recipient groups.
  const { Auth } = await import('../src/auth.js');
  const who = users.identity(/** @type {any} */ (await users.get('dave@example.com')));
  assert.ok(Auth.allowed(who, [/** @type {any} */ (users).hash('g', 'finance')]));
});

test('AUTH_SESSION_IDLE: default 10m, off with 0/never; idle sessions end, use keeps them, the page gets the limit', opts, async () => {
  const base = { AUTH_PROVIDER: 'local', AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'http://localhost' };
  assert.equal(loadConfig(base).auth?.sessionIdle, 600);
  for (const v of ['0', 'never', 'Never']) assert.equal(loadConfig({ ...base, AUTH_SESSION_IDLE: v }).auth?.sessionIdle, 0, v);
  assert.throws(() => loadConfig({ ...base, AUTH_SESSION_IDLE: '30s' }), /AUTH_SESSION_IDLE/);

  // The one live session of an app (each app has its own prefix); found in Redis, not by hashing the cookie.
  /** @param {any} app */
  const keyOf = async (app) => {
    const keys = await app.store.redis.keys(`${app.config.redisPrefix}sess:*`);
    assert.equal(keys.length, 1, 'one session');
    return keys[0];
  };
  const app = await startApp({ AUTH_SESSION_IDLE: '2m' });
  const { call, login, form, store } = app;
  const redis = /** @type {any} */ (store).redis;
  const ok = await login(ADMIN, PW);
  const key = await keyOf(app);
  const ttl = await redis.ttl(key);
  assert.ok(ttl > 120 && ttl <= 420, `key lives idle + grace, not 8h (${ttl})`);
  // The page carries the limit for its script; /auth/alive counts as use.
  assert.match(String((await call('/', { cookie: ok.cookie })).data), /<form class="nav-logout" method="post" action="\/auth\/logout" data-idle="120">/);
  assert.equal((await form('/auth/alive', {}, { cookie: ok.cookie })).status, 204);
  assert.equal((await form('/auth/alive', {})).status, 401);
  // Use moves "seen" on; idle past the limit ends the sign-in, the key stays for the sign-out.
  await redis.hSet(key, 'seen', String(Date.now() - 100_000));
  assert.equal((await call('/api/v1/me', { cookie: ok.cookie })).data.signedIn, true);
  assert.ok(Number(await redis.hGet(key, 'seen')) > Date.now() - 5000);
  await redis.hSet(key, 'seen', String(Date.now() - 121_000));
  assert.equal((await call('/api/v1/me', { cookie: ok.cookie })).data.signedIn, false);
  assert.equal(await redis.exists(key), 1);
  assert.equal((await form('/auth/logout', {}, { cookie: ok.cookie })).status, 303);
  assert.equal(await redis.exists(key), 0);
  // AUTH_SESSION_TTL still ends a session in use.
  const used = await login(ADMIN, PW);
  await redis.hSet(await keyOf(app), 'created', String(Date.now() - 8 * 3600_000 - 1000));
  assert.equal((await call('/api/v1/me', { cookie: used.cookie })).data.signedIn, false);

  // Off: no "seen", no limit in the page, the key lives AUTH_SESSION_TTL.
  const off = await startApp({ AUTH_SESSION_IDLE: '0' });
  const c = await off.login(ADMIN, PW);
  const k3 = await keyOf(off);
  assert.ok((await /** @type {any} */ (off.store).redis.ttl(k3)) > 7 * 3600);
  assert.equal(await /** @type {any} */ (off.store).redis.hGet(k3, 'seen'), null);
  assert.doesNotMatch(String((await off.call('/', { cookie: c.cookie })).data), /data-idle/);
});
