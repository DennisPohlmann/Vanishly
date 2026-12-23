// API tests against a real Redis: REDIS_URL, or a redis-server started here.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { createApp } from '../src/app.js';
import { loadConfig } from './defaults.js';
import { Store } from '../src/store.js';
import { loadTheme } from '../src/theme.js';
import { decryptSecret, encryptSecret, unlockKey, verifierFor } from '../public/js/vanishly-crypto.js';

const haveRedis = Boolean(process.env.REDIS_URL) || spawnSync('redis-server', ['--version']).status === 0;
/** @type {any} */ let redisProc;
/** @type {any} */ let server;
/** @type {Store} */ let store;
let base = '';
let redisUrl = '';

before(async () => {
  if (!haveRedis) return;
  let url = process.env.REDIS_URL;
  if (!url) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    redisProc = spawn('redis-server', ['--port', String(port), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
    url = `redis://127.0.0.1:${port}`;
    await new Promise((r) => setTimeout(r, 300));
  }
  redisUrl = url;
  const config = loadConfig({
    REDIS_URL: url,
    REDIS_PREFIX: `test${process.pid}:`,
    PASSPHRASE_ATTEMPTS: '3',
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    SECRET_MAX_CHARS: '100',
    ACCESS_LOG_ENABLE: 'false',
  });
  store = await Store.connect(url, config);
  const theme = loadTheme(config, 'test');
  const app = createApp({ config, store, theme, version: 'test' });
  server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server?.close();
  await store?.close();
  redisProc?.kill();
});

/** @param {string} path @param {any} [body] */
async function call(path, body) {
  const res = await fetch(base + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}

const opts = { skip: !haveRedis && 'no Redis (set REDIS_URL or install redis-server)' };

test('one-view secret: reveal once, then gone; receipt follows', opts, async () => {
  const { key, payload } = await encryptSecret('top secret');
  const c = await call('/api/v1/secrets', { ...payload, ttl: 600 });
  assert.equal(c.status, 201);
  assert.match(c.data.secretPath, /^\/s\/[A-Za-z0-9_-]{22}$/);
  const r0 = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(r0.data.state, 'new');
  const page = await fetch(base + c.data.secretPath);
  assert.equal(page.status, 200); // the page itself uses no view
  assert.equal(page.headers.get('cache-control'), 'no-store');
  const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, {});
  assert.equal(r.status, 200);
  assert.equal(r.data.viewsLeft, 0);
  assert.equal(await decryptSecret(r.data, key), 'top secret');
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, {})).status, 404);
  assert.equal((await fetch(base + c.data.secretPath)).status, 404);
  const r1 = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(r1.data.state, 'received');
  assert.equal(r1.data.views.length, 1);
  assert.equal(r1.data.secretPath, null);
});

test('parallel reveals of a one-view secret: exactly one wins', opts, async () => {
  const { payload } = await encryptSecret('race');
  const c = await call('/api/v1/secrets', payload);
  const results = await Promise.all(Array.from({ length: 10 }, () => call(`/api/v1/secrets/${c.data.id}/reveal`, {})));
  assert.equal(results.filter((x) => x.status === 200).length, 1);
});

test('views: a 3-view secret can be read three times', opts, async () => {
  const { payload } = await encryptSecret('multi');
  const c = await call('/api/v1/secrets', { ...payload, views: 3 });
  const left = [];
  for (let i = 0; i < 4; i++) {
    const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, {});
    left.push(r.status === 200 ? r.data.viewsLeft : r.status);
  }
  assert.deepEqual(left, [2, 1, 0, 404]);
});

test('passphrase: wrong ones use no view, too many destroy the secret', opts, async () => {
  const { key, payload } = await encryptSecret('guarded', 'pw');
  const c = await call('/api/v1/secrets', payload);
  const meta = await call(`/api/v1/secrets/${c.data.id}`);
  assert.equal(meta.data.passphrase, true);
  assert.equal(meta.data.verifier, undefined);
  const badPk = await unlockKey('nope', meta.data);
  const bad = await verifierFor(badPk, meta.data);
  let r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier: bad });
  assert.equal(r.status, 403);
  assert.equal(r.data.attemptsLeft, 2);
  r = await call(`/api/v1/secrets/${c.data.id}/reveal`, {});
  assert.equal(r.status, 403);
  const pk = await unlockKey('pw', meta.data);
  r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier: await verifierFor(pk, meta.data) });
  assert.equal(r.status, 200);
  assert.equal(await decryptSecret(r.data, key, pk), 'guarded');

  const c2 = await call('/api/v1/secrets', (await encryptSecret('x', 'pw')).payload);
  for (const want of [403, 403, 410]) {
    assert.equal((await call(`/api/v1/secrets/${c2.data.id}/reveal`, { verifier: bad })).status, want);
  }
  assert.equal((await call(`/api/v1/receipts/${c2.data.receiptId}`)).data.state, 'burned');
});

test('parallel wrong passphrases: no more guesses than PASSPHRASE_ATTEMPTS, no key left behind', opts, async () => {
  const c = await call('/api/v1/secrets', (await encryptSecret('x', 'pw')).payload);
  const bad = 'A'.repeat(43);
  const rs = await Promise.all(Array.from({ length: 30 }, () => call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier: bad })));
  const counts = rs.reduce((m, r) => ({ ...m, [r.status]: (m[r.status] || 0) + 1 }), /** @type {Record<number, number>} */ ({}));
  assert.deepEqual(counts, { 403: 2, 410: 1, 404: 27 }); // PASSPHRASE_ATTEMPTS=3: two "wrong", the third burns
  assert.equal(await store.redis.exists(`test${process.pid}:s:${c.data.id}`), 0);
  const receipt = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(receipt.data.state, 'burned');
  assert.ok(!Number.isNaN(Date.parse(receipt.data.burned)), 'burn time is a time');
});

test('burn through the receipt', opts, async () => {
  const c = await call('/api/v1/secrets', (await encryptSecret('burn me')).payload);
  assert.equal((await call(`/api/v1/receipts/${c.data.receiptId}/burn`, {})).status, 200);
  assert.equal((await call(`/api/v1/receipts/${c.data.receiptId}/burn`, {})).status, 409);
  assert.equal((await call(`/api/v1/secrets/${c.data.id}/reveal`, {})).status, 404);
  const r = await call(`/api/v1/receipts/${c.data.receiptId}`);
  assert.equal(r.data.state, 'burned');
  assert.ok(r.data.burned);
});

test('share: server-side encryption returns working links', opts, async () => {
  const c = await call('/api/v1/share', { secret: 'from curl', passphrase: 'p', views: 2, ttl: 3600 });
  assert.equal(c.status, 201);
  const [, id, key] = /\/s\/([\w-]{22})#([\w-]{43})$/.exec(c.data.shareUrl) || [];
  assert.ok(id && key);
  const meta = (await call(`/api/v1/secrets/${id}`)).data;
  const pk = await unlockKey('p', meta);
  const r = await call(`/api/v1/secrets/${id}/reveal`, { verifier: await verifierFor(pk, meta) });
  assert.equal(await decryptSecret(r.data, key, pk), 'from curl');
});

test('input validation', opts, async () => {
  const { payload } = await encryptSecret('v');
  /** @type {[any, string][]} */
  const cases = [
    [{ ...payload, ttl: 10 }, 'invalid_ttl'],
    [{ ...payload, ttl: 99999999 }, 'invalid_ttl'],
    [{ ...payload, views: 0 }, 'invalid_views'],
    [{ ...payload, views: 1.5 }, 'invalid_views'],
    [{ ...payload, iv: 'short' }, 'invalid_iv'],
    [{ ...payload, ciphertext: '<script>' }, 'invalid_ciphertext'],
    [{ ...payload, iterations: 5_000_000 }, 'invalid_iterations'],
    [{ ...payload, verifier: 'x' }, 'invalid_verifier'],
    [{ ...payload, v: 2 }, 'invalid_version'],
  ];
  for (const [body, code] of cases) {
    const r = await call('/api/v1/secrets', body);
    assert.equal(r.status, 400, code);
    assert.equal(r.data.error, code);
  }
  assert.equal((await call('/api/v1/secrets', { ...payload, ciphertext: 'A'.repeat(5000) })).status, 413);
  assert.equal((await call('/api/v1/share', { secret: 'x'.repeat(101) })).status, 413);
  assert.equal((await call('/api/v1/share', { secret: '' })).status, 400);
  const raw = await fetch(`${base}/api/v1/secrets`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: '{nope' });
  assert.equal(raw.status, 400);
  assert.equal((await call('/api/v1/secrets/..%2f..%2fetc/reveal', {})).status, 404);
  assert.equal((await call('/api/v1/receipts/short')).status, 404);
  assert.equal((await call('/api/v1/nothing')).status, 404);
  assert.equal((await fetch(`${base}/s/not-an-id`)).status, 404);
});

test('headers, health, OpenAPI document, static files', opts, async () => {
  const res = await fetch(`${base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy') || '', /script-src 'self'/);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(await (await fetch(`${base}/healthz`)).text(), 'ok');
  const spec = (await call('/api/openapi.json')).data;
  assert.equal(spec.openapi, '3.1.0');
  assert.equal(spec.info.version, 'test');
  for (const p of ['/v1/secrets', '/v1/share', '/v1/secrets/{id}', '/v1/secrets/{id}/reveal', '/v1/receipts/{id}', '/v1/receipts/{id}/burn', '/v1/config']) {
    assert.ok(spec.paths[p], p);
  }
  const docs = await fetch(`${base}/api`, { headers: { Accept: 'text/html' } });
  assert.equal(docs.status, 200);
  assert.match(await docs.text(), /\/api\/assets\/scalar\.js/);
  assert.match(docs.headers.get('content-security-policy') ?? '', /script-src 'self';/);
  assert.equal((await fetch(`${base}/api/docs`, { headers: { Accept: 'text/html' } })).status, 404); // old path is gone
  const scalar = await fetch(`${base}/api/assets/scalar.js`);
  assert.equal(scalar.status, 200);
  // No URL in the bundle points to the font host (compared as host name).
  const hosts = new Set([...(await scalar.text()).matchAll(/(?:https?:)?\/\/([\w.-]+)/g)].map((m) => m[1].toLowerCase()));
  assert.equal(hosts.has('fonts.scalar.com'), false);
  assert.equal((await fetch(`${base}/static/js/vanishly-crypto.js`)).status, 200);
  const css = await fetch(`${base}/theme/theme.css`);
  assert.equal(css.status, 200);
  assert.match(css.headers.get('content-type') ?? '', /^text\/css/);
  assert.equal((await fetch(`${base}/theme/theme.css`, { headers: { 'If-None-Match': css.headers.get('etag') ?? '', 'Cache-Control': 'max-age=0' } })).status, 304);
  assert.equal((await fetch(`${base}/static/../package.json`)).status, 404);
  const de = await (await fetch(`${base}/`, { headers: { 'Accept-Language': 'de-DE,de;q=0.9' } })).text();
  assert.match(de, /Geheimnis teilen/);
});

test('minimum lengths, required passphrase, confirmation, expiry options', opts, async () => {
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `testmin${process.pid}:`,
    SECRET_MIN_CHARS: '12',
    PASSPHRASE_MIN_LENGTH: '8',
    PASSPHRASE_COMPLEXITY: 'upper,digit',
    RATE_LIMIT_CREATE: '1000',
    PASSPHRASE_REQUIRED: 'true',
    CONFIRM_CHECKBOX_ENABLE: 'true',
    CONFIRM_TEXT_EN: 'One password only, <b>please</b>',
    TTL_OPTIONS: '10m,1h,2d',
    ACCESS_LOG_ENABLE: 'false',
  });
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const b = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  /** @param {string} path @param {any} body */
  const post = async (path, body) => {
    const r = await fetch(b + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  try {
    const ok = { confirmed: true, ttl: 3600 };
    // client-encrypted: length from the ciphertext size, passphrase presence from the verifier
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('short', 'Longenough1')).payload, ...ok })).data.error, 'too_short');
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('twelve chars')).payload, ...ok })).data.error, 'passphrase_required');
    assert.equal((await post('/api/v1/secrets', (await encryptSecret('twelve chars', 'Longenough1')).payload)).data.error, 'confirmation_required');
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('twelve chars', 'Longenough1')).payload, ...ok })).status, 201);
    // a multibyte secret long enough in characters is never refused
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('äöüäöüäöüäöü', 'Longenough1')).payload, ...ok })).status, 201);
    // TTL_MAX follows TTL_OPTIONS
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('twelve chars', 'Longenough1')).payload, confirmed: true, ttl: 3 * 86400 })).data.error, 'invalid_ttl');
    // server-side encryption checks everything
    assert.equal((await post('/api/v1/share', { secret: 'short', passphrase: 'Longenough1', ...ok })).data.error, 'too_short');
    assert.equal((await post('/api/v1/share', { secret: 'twelve chars', ...ok })).data.error, 'passphrase_required');
    assert.equal((await post('/api/v1/share', { secret: 'twelve chars', passphrase: 'short', ...ok })).data.error, 'passphrase_too_short');
    assert.equal((await post('/api/v1/share', { secret: 'twelve chars', passphrase: 'Longenough1' })).data.error, 'confirmation_required');
    const weak = await post('/api/v1/share', { secret: 'twelve chars', passphrase: 'longenough', ...ok });
    assert.equal(weak.data.error, 'passphrase_too_weak');
    assert.deepEqual(weak.data.missing, ['upper', 'digit']);
    assert.equal((await post('/api/v1/share', { secret: 'twelve chars', passphrase: 'Longenough1', ...ok })).status, 201);
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.deepEqual([cfg.minSecretChars, cfg.minPassphraseLength, cfg.requirePassphrase], [12, 8, true]);
    const html = await (await fetch(`${b}/`)).text();
    assert.match(html, /data-min-chars="12" data-min-pass="8" data-pass-required="1"/);
    assert.match(html, /Passphrase \(required\)/);
    assert.match(html, /data-pass-classes="upper,digit"/);
    assert.match(html, /At least 8 characters\. Must contain an upper-case letter, a digit\./);
    assert.match(html, /<input type="checkbox" id="confirm" name="confirm" required><label for="confirm">One password only, &lt;b&gt;please&lt;\/b&gt;<\/label>/);
    assert.match(html, /<option value="600">10 minutes<\/option><option value="3600" selected>1 hour<\/option><option value="172800">2 days<\/option>/);
    const de = await (await fetch(`${b}/?lang=de`)).text();
    assert.match(de, /Ich bestätige/);
    assert.match(de, /2 Tagen/);
    assert.equal(cfg.confirmation.en, 'One password only, <b>please</b>');
  } finally {
    srv.close();
  }
});

test('switched-off features', opts, async () => {
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `testoff${process.pid}:`,
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    PASSPHRASE_ENABLE: 'false',
    VIEWS_ENABLE: 'false',
    RECEIPT_ENABLE: 'false',
    GENERATOR_ENABLE: 'false',
    THEME_TOGGLE_ENABLE: 'false',
    GITHUB_LINK_ENABLE: 'false',
    API_ENABLE: 'false',
    ACCESS_LOG_ENABLE: 'false',
  });
  assert.equal(config.maxViews, 1);
  assert.equal(config.features.burn, false);
  assert.equal(config.features.apiLink, false);
  const s2 = await Store.connect(redisUrl, config);
  const app = createApp({ config, store: s2, theme: loadTheme(config, 'test'), version: 'test' });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const b = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  const page = { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', 'Sec-Fetch-Site': 'same-origin' };
  /** @param {string} path @param {any} body @param {Record<string, string>} [headers] */
  const post = async (path, body, headers = page) => {
    const r = await fetch(b + path, { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  try {
    // API_ENABLE=false: scripts get 404, the own pages still work
    assert.equal((await post('/api/v1/secrets', (await encryptSecret('hi')).payload, { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' })).status, 404);
    assert.equal((await post('/api/v1/share', { secret: 'hi' })).status, 404);
    assert.equal((await fetch(`${b}/api/v1/config`)).status, 404);
    assert.equal((await post('/api/v1/open', { link: 'x' })).status, 404);
    assert.equal((await fetch(`${b}/api/openapi.json`)).status, 404);
    assert.equal((await fetch(`${b}/api`, { headers: { Accept: 'text/html' } })).status, 404);
    assert.equal((await fetch(`${b}/api/assets/scalar.js`)).status, 404);
    assert.equal((await post('/api/v1/secrets', (await encryptSecret('hi', 'pass')).payload)).data.error, 'passphrase_disabled');
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('hi')).payload, views: 2 })).data.error, 'invalid_views');
    const { key, payload } = await encryptSecret('hi');
    const c = await post('/api/v1/secrets', payload);
    assert.equal(c.status, 201);
    assert.equal(c.data.receiptId, null);
    assert.equal(c.data.receiptPath, null);
    const r = await post(`/api/v1/secrets/${c.data.id}/reveal`, {});
    assert.equal(await decryptSecret(r.data, key), 'hi');
    // no receipt was stored, and the receipt page and API are gone
    assert.equal((await s2.redis.keys(`testoff${process.pid}:r:*`)).length, 0);
    assert.equal((await fetch(`${b}/api/v1/receipts/${'a'.repeat(22)}`, { headers: page })).status, 404);
    assert.equal((await fetch(`${b}/r/${'a'.repeat(22)}`)).status, 404);
    const html = await (await fetch(`${b}/`)).text();
    assert.match(html, /class="no-passphrase no-views no-receipts no-burn no-view-log no-receipt-key no-generator no-theme-toggle no-api-link no-github-link no-downloads-link"/);
    assert.match(html, /data-mode-toggle="0"/);
  } finally {
    srv.close();
    await s2.close();
  }
});

test('view log off keeps the receipt without times', opts, async () => {
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `testlog${process.pid}:`,
    RECEIPT_VIEW_LOG_ENABLE: 'false',
    BURN_ENABLE: 'false',
    RECEIPT_SHARE_LINK_ENABLE: 'false',
    API_SERVER_CREATE_ENABLE: 'false',
    API_LINK_ENABLE: 'false',
    ACCESS_LOG_ENABLE: 'false',
  });
  const s2 = await Store.connect(redisUrl, config);
  const app = createApp({ config, store: s2, theme: loadTheme(config, 'test'), version: 'test' });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const b = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  /** @param {string} path @param {any} body */
  const post = async (path, body) => {
    const r = await fetch(b + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  try {
    assert.equal((await post('/api/v1/share', { secret: 'hi' })).status, 404);
    const c = await post('/api/v1/secrets', { ...(await encryptSecret('hi')).payload, views: 2 });
    await post(`/api/v1/secrets/${c.data.id}/reveal`, {});
    const r = await (await fetch(`${b}/api/v1/receipts/${c.data.receiptId}`)).json();
    assert.equal(r.state, 'viewed');
    assert.deepEqual(r.views, []);
    assert.equal(r.secretPath, null);
    assert.equal((await s2.redis.exists(`testlog${process.pid}:r:${c.data.receiptId}:v`)), 0);
    assert.equal((await post(`/api/v1/receipts/${c.data.receiptId}/burn`, {})).status, 404);
    // the API itself stays, only the footer link is gone
    assert.equal((await fetch(`${b}/api/openapi.json`)).status, 200);
    const home = await (await fetch(`${b}/`)).text();
    assert.match(home, /no-api-link/);
    // the GitHub link is on by default
    assert.doesNotMatch(home, /no-github-link/);
    assert.match(home, /class="github-link" href="https:\/\/github\.com\//);
  } finally {
    srv.close();
    await s2.close();
  }
});

/**
 * Starts the app with these settings and calls fn with its base URL.
 * @param {Record<string, string>} env
 * @param {(b: string) => Promise<void>} fn
 */
async function withApp(env, fn) {
  const config = loadConfig({ REDIS_URL: redisUrl, REDIS_PREFIX: `testlang${process.pid}:`, ACCESS_LOG_ENABLE: 'false', ...env });
  const s2 = await Store.connect(redisUrl, config);
  const app = createApp({ config, store: s2, theme: loadTheme(config, 'test'), version: 'test' });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  try {
    await fn(`http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`);
  } finally {
    srv.close();
    await s2.close();
  }
}

test('RECEIPT_SHARE_LINK_ENABLE: the status link has no key by default; on, a second one with the key', opts, async () => {
  for (const on of [false, true]) {
    await withApp({ API_SERVER_CREATE_ENABLE: 'true', ...(on ? { RECEIPT_SHARE_LINK_ENABLE: 'true' } : {}) }, async (b) => {
      const c = await (await fetch(`${b}/api/v1/share`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify({ secret: 'hi' }) })).json();
      const key = c.shareUrl.split('#')[1];
      assert.equal(c.receiptUrl, `${b}/r/${c.receiptId}${on ? `#${key}` : ''}`);
      const r = await (await fetch(`${b}/api/v1/receipts/${c.receiptId}`)).json();
      assert.equal(r.secretPath, on ? `/s/${c.id}` : null);
      const home = await (await fetch(`${b}/`)).text();
      assert.equal(/no-receipt-key/.test(home), !on);
      assert.match(home, /id="receipt-key-link"/);
    });
  }
});

/**
 * The page language and the Set-Cookie header of a request.
 * @param {string} url
 * @param {Record<string, string>} [headers]
 */
async function pageLang(url, headers = {}) {
  const r = await fetch(url, { headers });
  const html = await r.text();
  return { lang: /<html lang="(\w+)"/.exec(html)?.[1], cookie: r.headers.get('set-cookie'), html };
}

test('languages: browser language, ?lang= and cookie, fallback English', opts, async () => {
  await withApp({}, async (b) => {
    assert.equal((await pageLang(`${b}/`, { 'Accept-Language': 'de-CH,de;q=0.9,en;q=0.5' })).lang, 'de');
    assert.equal((await pageLang(`${b}/`, { 'Accept-Language': 'fr-FR,fr;q=0.9' })).lang, 'fr');
    assert.equal((await pageLang(`${b}/`, { 'Accept-Language': 'sv-SE,sv;q=0.9' })).lang, 'en');
    assert.equal((await pageLang(`${b}/`)).lang, 'en');
    const q = await pageLang(`${b}/?lang=de`, { 'Accept-Language': 'en' });
    assert.equal(q.lang, 'de');
    assert.match(q.cookie || '', /^lang=de;/);
    assert.match(q.html, /<a class="nav-menu-item" href="\?lang=en" hreflang="en" lang="en">English<\/a>/);
    assert.equal((await pageLang(`${b}/`, { Cookie: 'lang=de', 'Accept-Language': 'en' })).lang, 'de');
    assert.equal((await pageLang(`${b}/?lang=xx`)).lang, 'en');
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.deepEqual([cfg.languages, cfg.defaultLang, cfg.features.langSwitch], [['en', 'de', 'es', 'fr', 'it', 'nl', 'pl', 'pt'], 'en', true]);
  });
});

test('languages: LANG_AVAILABLE=en serves English only, whatever the visitor asks', opts, async () => {
  await withApp({ LANG_AVAILABLE: 'en' }, async (b) => {
    for (const [path, headers] of /** @type {[string, Record<string, string>][]} */ ([
      ['/?lang=de', {}],
      ['/', { Cookie: 'lang=de' }],
      ['/', { 'Accept-Language': 'de-DE,de;q=0.9' }],
    ])) {
      const p = await pageLang(b + path, headers);
      assert.equal(p.lang, 'en', path);
      assert.equal(p.cookie, null, path);
      assert.match(p.html, /class="[^"]*no-lang-switch/, path);
    }
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.deepEqual([cfg.languages, cfg.defaultLang, cfg.features.langSwitch], [['en'], 'en', false]);
  });
});

test('languages: LANG_SWITCH_ENABLE=false ignores ?lang= and the cookie, not the browser', opts, async () => {
  await withApp({ LANG_SWITCH_ENABLE: 'false' }, async (b) => {
    const q = await pageLang(`${b}/?lang=de`);
    assert.deepEqual([q.lang, q.cookie], ['en', null]);
    assert.equal((await pageLang(`${b}/`, { Cookie: 'lang=de' })).lang, 'en');
    assert.equal((await pageLang(`${b}/`, { 'Accept-Language': 'de' })).lang, 'de');
  });
});

test('languages: a file in LANG_TRANSLATIONS_DIR adds a language, missing texts in English', opts, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vanishly-tr-'));
  writeFileSync(join(dir, 'sv.json'), JSON.stringify({ 'lang.name': 'Svenska', 'home.title': 'Dela en hemlighet' }));
  writeFileSync(join(dir, 'de.json'), JSON.stringify({ 'home.title': 'Geheimnis weitergeben' }));
  await withApp({ LANG_TRANSLATIONS_DIR: dir, LANG_AVAILABLE: 'sv,en,de', CONFIRM_CHECKBOX_ENABLE: 'true' }, async (b) => {
    const sv = await pageLang(`${b}/`, { 'Accept-Language': 'sv' });
    assert.equal(sv.lang, 'sv');
    assert.match(sv.html, /Dela en hemlighet/);
    assert.match(sv.html, /Expires after/); // not translated: English
    assert.match(sv.html, /href="\?lang=en" hreflang="en" lang="en">English</); // in the language menu
    const de = await pageLang(`${b}/?lang=de`);
    assert.match(de.html, /Geheimnis weitergeben/); // replaced
    assert.match(de.html, /Läuft ab nach/); // the rest stays German
    assert.match(de.html, /lang="sv">Svenska</);
    assert.equal((await pageLang(`${b}/`)).lang, 'en'); // LANG_DEFAULT en, served
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.deepEqual(cfg.languages, ['sv', 'en', 'de']);
    assert.deepEqual(Object.keys(cfg.confirmation), ['sv', 'en', 'de']);
  });
});

test('confirmation: CONFIRM_TEXT_<CODE> for any language, CONFIRM_TEXT for the rest', opts, async () => {
  await withApp({ CONFIRM_CHECKBOX_ENABLE: 'true', CONFIRM_TEXT: 'All others', CONFIRM_TEXT_PL: 'Tylko jedno hasło' }, async (b) => {
    assert.match((await pageLang(`${b}/?lang=pl`)).html, /<label for="confirm">Tylko jedno hasło<\/label>/);
    assert.match((await pageLang(`${b}/?lang=fr`)).html, /<label for="confirm">All others<\/label>/);
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.equal(cfg.confirmation.pl, 'Tylko jedno hasło');
  });
});

test('confirmation: the API error states the same rule as the form', opts, async () => {
  /** @param {string} html */
  const label = (html) => /<label for="confirm">([^<]*)<\/label>/.exec(html)?.[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
  /**
   * @param {string} b @param {string} path @param {any} body @param {Record<string, string>} [headers]
   */
  const post = async (b, path, body, headers = {}) => {
    const r = await fetch(b + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', ...headers }, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  await withApp({ CONFIRM_CHECKBOX_ENABLE: 'true' }, async (b) => {
    const ui = label((await pageLang(`${b}/`)).html);
    assert.match(ui || '', /only one password/);
    const enc = (await encryptSecret('hi')).payload;
    for (const [path, base] of /** @type {[string, any][]} */ ([['/api/v1/secrets', enc], ['/api/v1/share', { secret: 'hi' }]])) {
      for (const confirmed of [undefined, false, 'true', 1]) {
        const r = await post(b, path, { ...base, ...(confirmed === undefined ? {} : { confirmed }) });
        assert.equal(r.status, 400, `${path} ${confirmed}`);
        assert.equal(r.data.error, 'confirmation_required');
        assert.equal(r.data.rule, ui);
        assert.ok(r.data.message.startsWith(ui), r.data.message);
        assert.match(r.data.message, /Send "confirmed": true to confirm\.$/);
      }
      assert.equal((await post(b, path, { ...base, confirmed: true })).status, 201);
    }
    // German request: the German label of the form, a German hint.
    const de = label((await pageLang(`${b}/`, { 'Accept-Language': 'de' })).html);
    const rde = await post(b, '/api/v1/share', { secret: 'hi' }, { 'Accept-Language': 'de' });
    assert.equal(rde.data.rule, de);
    assert.match(rde.data.message, /^Ich bestätige.*"confirmed": true/);
  });
  await withApp({ CONFIRM_CHECKBOX_ENABLE: 'true', CONFIRM_TEXT: 'Only one password, no user names.' }, async (b) => {
    assert.equal(label((await pageLang(`${b}/`)).html), 'Only one password, no user names.');
    const r = await post(b, '/api/v1/share', { secret: 'hi' });
    assert.equal(r.data.rule, 'Only one password, no user names.');
    assert.equal(r.data.message, 'Only one password, no user names. Send "confirmed": true to confirm.');
  });
  await withApp({ CONFIRM_CHECKBOX_ENABLE: 'true', LANG_AVAILABLE: 'en' }, async (b) => {
    const r = await post(b, '/api/v1/share', { secret: 'hi' }, { 'Accept-Language': 'de' });
    assert.match(r.data.message, /^I confirm/); // English only, whatever the browser asks
  });
});

test('GET /api and /api/v1: an index of the switched-on endpoints, browsers to the docs', opts, async () => {
  await withApp({}, async (b) => {
    for (const p of ['/api', '/api/', '/api/v1', '/api/v1/']) {
      const r = await fetch(b + p, { redirect: 'manual' });
      assert.equal(r.status, 200, p);
      const j = await r.json();
      assert.deepEqual([j.name, j.version, j.api, j.docs, j.openapi], ['Vanishly API', 'test', 'v1', '/api', '/api/openapi.json'], p);
      assert.ok(j.endpoints.includes('POST /api/v1/secrets') && j.endpoints.includes('GET /api/v1/secrets/{id}'));
    }
    for (const p of ['/api', '/api/']) {
      const html = await fetch(b + p, { headers: { Accept: 'text/html,application/xhtml+xml' }, redirect: 'manual' });
      assert.equal(html.status, 200, p);
      assert.match(await html.text(), /<div id="docs">/, p);
    }
    const v1 = await fetch(`${b}/api/v1`, { headers: { Accept: 'text/html' }, redirect: 'manual' });
    assert.deepEqual([v1.status, v1.headers.get('location')], [302, '/api']);
    const spec = await (await fetch(`${b}/api/openapi.json`)).json();
    assert.ok(spec.paths['/'] && spec.paths['/v1']);
  });
  await withApp({ API_DOCS_ENABLE: 'false', API_SECRET_META_ENABLE: 'false', API_SERVER_CREATE_ENABLE: 'false', API_SERVER_OPEN_ENABLE: 'false', API_CONFIG_ENABLE: 'false' }, async (b) => {
    const r = await fetch(`${b}/api`, { headers: { Accept: 'text/html' }, redirect: 'manual' });
    assert.equal(r.status, 200); // no docs: JSON for browsers too
    const j = await r.json();
    assert.equal(j.docs, undefined);
    assert.deepEqual(j.endpoints, ['GET /api/v1/downloads', 'POST /api/v1/secrets', 'POST /api/v1/secrets/{id}/reveal', 'GET /api/v1/receipts/{id}', 'POST /api/v1/receipts/{id}/burn']);
  });
  await withApp({ API_ENABLE: 'false' }, async (b) => {
    const r = await fetch(`${b}/api`);
    assert.deepEqual([r.status, (await r.json()).error], [404, 'endpoint_disabled']); // no public API
    assert.equal((await (await fetch(`${b}/api/v1/typo`)).json()).error, 'not_found');
  });
});

test('served OpenAPI document: only the switched-on endpoints, the same as the /api index', opts, async () => {
  /** @param {any} spec */
  const ops = (spec) => Object.entries(spec.paths).flatMap(([p, item]) => Object.keys(/** @type {any} */ (item)).map((m) => `${m.toUpperCase()} /api${p}`)).filter((e) => !/ \/api(\/v1)?\/?$/.test(e)).sort();
  for (const env of /** @type {Record<string, string>[]} */ ([
    {},
    { API_SERVER_CREATE_ENABLE: 'false', API_SERVER_OPEN_ENABLE: 'false', API_SECRET_META_ENABLE: 'false', API_CONFIG_ENABLE: 'false', API_ME_ENABLE: 'false' },
    { RECEIPT_ENABLE: 'false' },
    { BURN_ENABLE: 'false', API_DOCS_ENABLE: 'false' },
  ])) {
    await withApp(env, async (b) => {
      const spec = await (await fetch(`${b}/api/openapi.json`)).json();
      const index = await (await fetch(`${b}/api`)).json();
      assert.deepEqual(ops(spec), [...index.endpoints].sort(), JSON.stringify(env));
      assert.equal(spec.info.version, 'test');
      // No schema or tag is left that nothing uses.
      const text = JSON.stringify(spec.paths) + JSON.stringify(spec.components);
      for (const name of Object.keys(spec.components.schemas)) assert.ok(text.includes(`#/components/schemas/${name}"`), `${name} unused`);
      const tags = new Set(Object.values(spec.paths).flatMap((i) => Object.values(/** @type {any} */ (i)).flatMap((o) => o.tags || [])));
      assert.deepEqual(spec.tags.map((/** @type {any} */ t) => t.name).sort(), [...tags].sort());
    });
  }
  await withApp({ API_SERVER_CREATE_ENABLE: 'false', API_SERVER_OPEN_ENABLE: 'false', API_SECRET_META_ENABLE: 'false', API_CONFIG_ENABLE: 'false', API_ME_ENABLE: 'false', RECEIPT_ENABLE: 'false' }, async (b) => {
    const spec = await (await fetch(`${b}/api/openapi.json`)).json();
    assert.deepEqual(Object.keys(spec.paths), ['/', '/v1', '/v1/downloads', '/v1/secrets', '/v1/secrets/{id}/reveal']);
    assert.deepEqual(Object.keys(spec.paths['/v1/secrets/{id}']?.get ? {} : {}), []);
    assert.equal(spec.components.schemas.PlainSecret, undefined); // only /v1/share used it
    assert.equal(spec.components.schemas.Receipt, undefined);
    assert.ok(spec.components.schemas.EncryptedSecret && spec.components.schemas.Error);
  });
  // The file itself stays complete.
  const { readFileSync } = await import('node:fs');
  const file = JSON.parse(readFileSync(new URL('../openapi/openapi.json', import.meta.url), 'utf8'));
  assert.ok(file.paths['/v1/share'] && file.paths['/v1/open'] && file.paths['/v1/secrets/{id}']);
});

test('API_CREATE_ENABLE / REVEAL / RECEIPT / API_INDEX=false: 404 for scripts, the own pages keep working', opts, async () => {
  await withApp({ API_CREATE_ENABLE: 'false', API_REVEAL_ENABLE: 'false', API_RECEIPT_ENABLE: 'false', API_INDEX_ENABLE: 'false' }, async (b) => {
    const page = { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', 'Sec-Fetch-Site': 'same-origin' };
    const script = { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' };
    const { key, payload } = await encryptSecret('hi');
    /** @param {string} p @param {Record<string, string>} h @param {any} [body] */
    const call = (p, h, body) => fetch(b + p, { method: body === undefined ? 'GET' : 'POST', headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    assert.equal((await call('/api/v1/secrets', script, payload)).status, 404);
    assert.equal((await call('/api', script)).status, 404);
    assert.equal((await call('/api', { Accept: 'text/html' })).status, 200); // the docs page does not need the index
    const c = await (await call('/api/v1/secrets', page, payload)).json();
    assert.ok(c.id);
    assert.equal((await call(`/api/v1/receipts/${c.receiptId}`, script)).status, 404);
    assert.equal((await call(`/api/v1/receipts/${c.receiptId}`, page)).status, 200);
    assert.equal((await call(`/api/v1/secrets/${c.id}/reveal`, script, {})).status, 404);
    const r = await call(`/api/v1/secrets/${c.id}/reveal`, page, {});
    assert.equal(await decryptSecret(await r.json(), key), 'hi');
    assert.equal((await call(`/api/v1/receipts/${c.receiptId}/burn`, script, {})).status, 404);
    for (const p of ['/api', '/api/v1']) assert.equal((await call(p, script)).status, 404, p);
    const spec = await (await call('/api/openapi.json', script)).json();
    assert.deepEqual(Object.keys(spec.paths).filter((p) => /^\/(v1)?$/.test(p) || /secrets$|reveal$|receipts/.test(p)), []);
  });
});

test('API_CREATE_ENABLE: vanishly (default) takes the form and Vanishly clients, true everyone, false only the form', opts, async () => {
  const { payload } = await encryptSecret('hi');
  /** @param {string} b @param {Record<string, string>} h */
  const create = (b, h) => fetch(`${b}/api/v1/secrets`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...h }, body: JSON.stringify(payload) });
  const curl = {};
  const page = { 'Sec-Fetch-Site': 'same-origin' };
  const clients = ['cli/5.3.0', 'go/5.3.0', 'python/5.3.0', 'my-tool/0.0.0-dev', 'mytool/dev'].map((v) => ({ 'X-Vanishly-Client': v }));
  for (const [env, want] of /** @type {[Record<string, string>, number[]][]} */ ([
    [{}, [403, 201, 201, 201, 201, 201, 201, 403, 403]],
    [{ API_CREATE_ENABLE: 'Vanishly' }, [403, 201, 201, 201, 201, 201, 201, 403, 403]],
    [{ API_CREATE_ENABLE: 'true' }, [201, 201, 201, 201, 201, 201, 201, 201, 201]],
    [{ API_CREATE_ENABLE: 'false' }, [404, 201, 404, 404, 404, 404, 404, 404, 404]],
  ])) {
    await withApp({ RATE_LIMIT_CREATE: '1000', REDIS_PREFIX: `createmode${process.pid}:`, ...env }, async (b) => {
      const got = [];
      for (const h of [curl, page, ...clients, { 'X-Vanishly-Client': 'go' }, { 'X-Vanishly-Client': '' }]) got.push((await create(b, h)).status);
      assert.deepEqual(got, want, JSON.stringify(env));
      if (want[0] === 403) {
        const r = await (await create(b, curl)).json();
        assert.equal(r.error, 'client_required');
        assert.match(r.message, /X-Vanishly-Client/);
      }
    });
  }
  assert.deepEqual([loadConfig({}).createClientsOnly, loadConfig({}).features.createApi], [true, true]);
  assert.throws(() => loadConfig({ API_CREATE_ENABLE: 'clients' }), /API_CREATE_ENABLE.*true, false or vanishly/);
});

test('API switches: meta, config and me answer 404 when off; the reveal page still works', opts, async () => {
  await withApp({}, async (b) => {
    for (const p of ['/api/v1/config', '/api/v1/me']) assert.equal((await fetch(b + p)).status, 200, p);
    const cfg = await (await fetch(`${b}/api/v1/config`)).json();
    assert.deepEqual([cfg.features.secretMetaApi, cfg.features.configApi, cfg.features.meApi, cfg.passphraseRule], [true, true, true, 'off']);
  });
  await withApp({ API_SECRET_META_ENABLE: 'false', API_CONFIG_ENABLE: 'false', API_ME_ENABLE: 'false', API_SERVER_CREATE_ENABLE: 'false', API_SERVER_OPEN_ENABLE: 'false' }, async (b) => {
    for (const p of ['/api/v1/config', '/api/v1/me', `/api/v1/secrets/${'a'.repeat(22)}`]) {
      const r = await fetch(b + p);
      assert.equal(r.status, 404, p);
      assert.deepEqual(await r.json(), { error: 'endpoint_disabled', message: 'This endpoint is disabled on this server' });
    }
    // A wrong path stays not_found, so the two can be told apart.
    assert.equal((await (await fetch(`${b}/api/v1/nope`)).json()).error, 'not_found');
    for (const p of ['/api/v1/share', '/api/v1/open']) {
      const r = await fetch(b + p, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: '{}' });
      assert.deepEqual([r.status, (await r.json()).error], [404, 'endpoint_disabled'], p);
    }
    /** @param {string} pass */
    const roundTrip = async (pass) => {
      const { key, payload } = await encryptSecret(`secret ${pass}`, pass);
      const c = await (await fetch(`${b}/api/v1/secrets`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify(payload) })).json();
      const html = await (await fetch(`${b}/s/${c.id}`)).text();
      const salt = /data-salt="([^"]*)"/.exec(html)?.[1] || '';
      const iterations = Number(/data-iterations="([^"]*)"/.exec(html)?.[1] || 0);
      assert.equal(Boolean(salt), Boolean(pass));
      /** @type {Uint8Array | undefined} */ let pk;
      /** @type {Record<string, string>} */ const body = {};
      if (pass) {
        pk = await unlockKey(pass, { salt, iterations });
        body.verifier = await verifierFor(pk, { salt });
      }
      const r = await fetch(`${b}/api/v1/secrets/${c.id}/reveal`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: JSON.stringify(body) });
      assert.equal(r.status, 200);
      return decryptSecret(await r.json(), key, pk);
    };
    assert.equal(await roundTrip(''), 'secret ');
    assert.equal(await roundTrip('Pass phrase 1'), 'secret Pass phrase 1');
  });
});

test('open a secret from a script with link and passphrase', opts, async () => {
  const { key, payload } = await encryptSecret('db password', 'Sunflower-42');
  const c = (await call('/api/v1/secrets', { ...payload, views: 2 })).data;
  const link = `https://ots.example.com/s/${c.id}#${key}`;
  assert.equal((await call('/api/v1/open', { link: 'https://ots.example.com/s/nope' })).status, 400);
  assert.equal((await call('/api/v1/open', { link })).data.error, 'passphrase_required');
  const wrong = await call('/api/v1/open', { link, passphrase: 'wrong' });
  assert.equal(wrong.status, 403);
  assert.equal(wrong.data.attemptsLeft, 2);
  const ok = await call('/api/v1/open', { link, passphrase: 'Sunflower-42' });
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.data, { secret: 'db password', viewsLeft: 1 });
  // a wrong key uses the view and says so
  const bad = await call('/api/v1/open', { link: `https://x/s/${c.id}#${'A'.repeat(43)}`, passphrase: 'Sunflower-42' });
  assert.equal(bad.status, 422);
  assert.equal((await call('/api/v1/open', { link, passphrase: 'Sunflower-42' })).status, 404);
});

test('at most two passphrases are stretched on the server at once', opts, async () => {
  const { key, payload } = await encryptSecret('db password', 'Sunflower-42');
  const c = (await call('/api/v1/secrets', { ...payload, views: 1 })).data;
  const link = `https://ots.example.com/s/${c.id}#${key}`;
  // Three wrong tries at once: two stretch, the third is turned away before any PBKDF2 work.
  const rs = await Promise.all([1, 2, 3].map(() => call('/api/v1/open', { link, passphrase: 'wrong' })));
  const busy = rs.filter((r) => r.status === 503);
  assert.equal(busy.length, 1);
  assert.equal(busy[0].data.error, 'busy');
  assert.equal(busy[0].headers.get('retry-after'), '1');
  assert.deepEqual(rs.filter((r) => r.status === 403).map((r) => r.data.attemptsLeft).sort(), [1, 2]);
  // The slots are free again afterwards.
  assert.equal((await call('/api/v1/open', { link, passphrase: 'Sunflower-42' })).data.secret, 'db password');
});

// npm test runs this one alone afterwards: it makes the shared Redis read-only for a moment.
test('Redis refuses writes: nothing is handed out, burn fails, health is 503', opts, async () => {
  const { key, payload } = await encryptSecret('still here', 'pass phrase');
  const c = await call('/api/v1/secrets', { ...payload, ttl: 600 });
  assert.equal(c.status, 201);
  const meta = (await call(`/api/v1/secrets/${c.data.id}`)).data;
  const pk = await unlockKey('pass phrase', meta);
  const verifier = await verifierFor(pk, meta);
  const shareUrl = `${base}/s/${c.data.id}#${key}`;

  // A replica of an unreachable primary keeps its data but refuses writes,
  // like a failed-over or read-only Redis.
  const admin = await Store.connect(redisUrl, loadConfig({ REDIS_URL: redisUrl }));
  await admin.redis.sendCommand(['REPLICAOF', '127.0.0.1', '1']);
  try {
    const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier });
    assert.equal(r.status, 500);
    assert.ok(!JSON.stringify(r.data).includes(payload.ciphertext), 'no ciphertext in the error');
    const wrong = await call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier: 'A'.repeat(43) });
    assert.equal(wrong.status, 500); // the wrong try cannot be counted, so it is refused
    const o = await call('/api/v1/open', { link: shareUrl, passphrase: 'pass phrase' });
    assert.equal(o.status, 500);
    assert.ok(!JSON.stringify(o.data).includes('still here'));
    const b = await call(`/api/v1/receipts/${c.data.receiptId}/burn`, {});
    assert.equal(b.status, 500); // never reports "burned" when it is not
    const h = await fetch(`${base}/healthz`);
    assert.equal(h.status, 503);
    // The same below the rate limiter: the reveal script itself refuses.
    await assert.rejects(store.reveal(c.data.id, verifier), /READONLY/);
    await assert.rejects(store.reveal(c.data.id, 'A'.repeat(43)), /READONLY/);
    await assert.rejects(store.burn(c.data.receiptId), /READONLY/);
  } finally {
    await admin.redis.sendCommand(['REPLICAOF', 'NO', 'ONE']);
    await admin.close();
  }

  // Writable again: the secret was not used up by the failed tries.
  assert.equal((await fetch(`${base}/healthz`)).status, 200);
  const r = await call(`/api/v1/secrets/${c.data.id}/reveal`, { verifier });
  assert.equal(r.status, 200);
  assert.equal(await decryptSecret(r.data, key, pk), 'still here');
});

test('RATE_LIMIT_KEY: same key same bucket, other key other bucket, never in Redis', opts, async () => {
  const key = 'change-me-rate-limit-key-0123456789abcdef';
  const ip = '203.0.113.10';
  const prefix = `testrlk${process.pid}:`;
  /** @param {string} [rateLimitKey] */
  const make = (rateLimitKey) => new Store(store.redis, { redisPrefix: prefix, receiptKeep: 60, passphraseAttempts: 3, rateLimitKey });
  const a = make(key);
  assert.equal(a.ipKey(ip), make(key).ipKey(ip));
  assert.notEqual(a.ipKey(ip), make(`${key}x`).ipKey(ip));
  assert.notEqual(a.ipKey(ip), a.ipKey('203.0.113.11'));
  assert.match(a.ipKey(ip), /^[\w-]{22}$/);
  assert.notEqual(a.ipKey(ip), createHash('sha256').update(ip).digest('base64url').slice(0, 22), 'not the plain hash');
  // Without a key: the same within this process, not one of a given key.
  assert.equal(make().ipKey(ip), make().ipKey(ip));
  assert.notEqual(make().ipKey(ip), a.ipKey(ip));

  await a.rateLimit('read', ip, 5, 60);
  const keys = await store.redis.keys(`${prefix}*`);
  assert.deepEqual(keys, [`${prefix}rl:read:${a.ipKey(ip)}`]);
  const stored = `${keys[0]} ${await store.redis.get(keys[0])}`;
  assert.ok(!stored.includes(key) && !stored.includes(ip), 'neither key nor IP in Redis');
  await store.redis.del(keys);
});

test('RATE_LIMIT_KEY: one warning at the start without it, none with it, the key never logged', opts, async () => {
  const key = 'change-me-rate-limit-key-0123456789abcdef';
  /** @param {Record<string, string>} env */
  const startOutput = async (env) => {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const proc = spawn(process.execPath, ['src/server.js'], {
      env: { PATH: process.env.PATH, REDIS_URL: redisUrl, REDIS_PREFIX: `testrlk${process.pid}:`, HOST: '127.0.0.1', PORT: String(port), ...env },
    });
    let out = '';
    await new Promise((resolve, reject) => {
      /** @param {Buffer} d */
      const read = (d) => {
        out += d;
        if (out.includes('listening on')) resolve(undefined);
      };
      proc.stdout.on('data', read);
      proc.stderr.on('data', read);
      proc.once('exit', (code) => reject(new Error(`exit ${code}: ${out}`)));
    });
    proc.removeAllListeners('exit');
    await new Promise((resolve) => {
      proc.once('exit', resolve);
      proc.kill();
    });
    return out;
  };
  assert.equal((await startOutput({})).match(/RATE_LIMIT_KEY is not set/g)?.length, 1);
  const out = await startOutput({ RATE_LIMIT_KEY: key });
  assert.ok(!out.includes('RATE_LIMIT_KEY'), out);
  assert.ok(!out.includes(key));
});

test('access log: combined like nginx with the client IP (TRUST_PROXY), ids as :id, no query; short without IPs', opts, async () => {
  /** @param {Record<string, string>} env @param {string} path @param {Record<string, string>} headers */
  const logged = async (env, path, headers) => {
    const config = loadConfig({ REDIS_URL: redisUrl, TRUST_PROXY: 'true', ...env });
    const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
    const srv = app.listen(0, '127.0.0.1');
    await new Promise((r) => srv.once('listening', r));
    /** @type {string[]} */ const lines = [];
    const log = console.log;
    console.log = (/** @type {any} */ line) => lines.push(String(line));
    try {
      await (await fetch(`http://127.0.0.1:${/** @type {any} */ (srv.address()).port}${path}`, { headers })).text();
      await new Promise((r) => setTimeout(r, 50));
    } finally {
      console.log = log;
      srv.close();
    }
    return lines;
  };
  const id = 'AbCdEfGhIjKlMnOpQrStUv';
  const headers = { 'X-Forwarded-For': '198.51.100.7', Referer: `https://example.com/r/${id}?code=x`, 'User-Agent': 'Test "agent"\\1' };
  const [line, ...rest] = await logged({}, `/s/${id}?lang=de`, headers);
  assert.equal(rest.length, 0);
  assert.match(line, /^198\.51\.100\.7 - - \[\d\d\/[A-Z][a-z]{2}\/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "GET \/s\/:id HTTP\/1\.1" 404 \d+ "https:\/\/example\.com\/r\/:id" "Test \\x22agent\\x22\\x5c1"$/);
  assert.ok(!line.includes(id) && !line.includes('lang=') && !line.includes('code='), line);
  // A forwarded value that is no IP (TRUST_PROXY passes it on) is logged as -, so it cannot add fields.
  const [forged] = await logged({}, '/', { 'X-Forwarded-For': '203.0.113.9 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"' });
  assert.match(forged, /^- - - \[/);
  const [short] = await logged({ ACCESS_LOG_FORMAT: 'short' }, `/s/${id}`, headers);
  assert.match(short, /^GET \/s\/:id 404 \d+\.\dms$/);
  assert.deepEqual(await logged({ ACCESS_LOG_ENABLE: 'false' }, '/', headers), []);
});

test('IP access: CREATE_, READ_ and ADMIN_ALLOWED_IPS / _DENIED_IPS; deny wins; a refused read uses no view', opts, async () => {
  const config = loadConfig({
    REDIS_URL: redisUrl, ACCESS_LOG_ENABLE: 'false', TRUST_PROXY: 'true', RATE_LIMIT_CREATE: '1000', RATE_LIMIT_READ: '1000',
    CREATE_ALLOWED_IPS: '198.51.100.0/24, 2001:db8::/32', CREATE_DENIED_IPS: '198.51.100.66',
    READ_DENIED_IPS: '203.0.113.0/24', ADMIN_ALLOWED_IPS: '192.0.2.1',
  });
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const b = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  /** @param {string} ip @param {string} path @param {any} [body] */
  const as = (ip, path, body) =>
    fetch(b + path, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', 'X-Forwarded-For': ip }, body: body && JSON.stringify(body) });
  try {
    const { payload } = await encryptSecret('ip test');
    // Create: only the allowed networks, the denied address never.
    for (const ip of ['203.0.113.5', '198.51.100.66']) {
      const r = await as(ip, '/api/v1/secrets', { ...payload, ttl: 600 });
      assert.equal(r.status, 403, ip);
      assert.equal((await r.json()).error, 'ip_denied');
      assert.equal((await as(ip, '/')).status, 403);
      assert.equal((await as(ip, '/API/V1/share/', { text: 'x' })).status, 403);
    }
    const c = await as('2001:db8::7', '/api/v1/secrets', { ...payload, ttl: 600 });
    assert.equal(c.status, 201);
    const { id, receiptId } = await c.json();
    assert.equal((await as('198.51.100.9', '/')).status, 200);
    assert.equal((await as('203.0.113.5', `/api/v1/receipts/${receiptId}`)).status, 403);
    // Read: everybody but the denied network; a refusal uses no view.
    assert.equal((await as('203.0.113.5', `/s/${id}`)).status, 403);
    const denied = await as('203.0.113.5', `/api/v1/secrets/${id}/reveal`, {});
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error, 'ip_denied');
    assert.equal((await as('192.0.2.50', `/api/v1/secrets/${id}`)).status, 200);
    const ok = await as('192.0.2.50', `/api/v1/secrets/${id}/reveal`, {});
    assert.equal(ok.status, 200);
    // Admin: only 192.0.2.1 gets past the IP check (then the usual sign-in rules).
    assert.equal((await as('192.0.2.50', '/admin')).status, 403);
    assert.equal((await (await as('192.0.2.50', '/api/v1/admin/status')).json()).error, 'ip_denied');
    assert.notEqual((await as('192.0.2.1', '/api/v1/admin/status')).status, 403);
  } finally {
    srv.close();
  }
});

test('rate limits: 429 with Retry-After, per client IP, shared Redis counter, 0 = off', opts, async () => {
  /** @param {Record<string, string>} env */
  const serve = async (env) => {
    const config = loadConfig({ REDIS_URL: redisUrl, RATE_LIMIT_WINDOW: '60', ACCESS_LOG_ENABLE: 'false', ...env });
    const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
    const srv = app.listen(0, '127.0.0.1');
    await new Promise((r) => srv.once('listening', r));
    return { srv, b: `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}` };
  };
  const id = 'AAAAAAAAAAAAAAAAAAAAAA';
  const one = await serve({ RATE_LIMIT_READ: '3', RATE_LIMIT_CREATE: '1000' });
  // A second replica on the same Redis shares the counter.
  const two = await serve({ RATE_LIMIT_READ: '3', RATE_LIMIT_CREATE: '1000' });
  const off = await serve({ RATE_LIMIT_READ: '0', RATE_LIMIT_CREATE: '1000' });
  const six = await serve({ RATE_LIMIT_READ: '3', RATE_LIMIT_CREATE: '1000', TRUST_PROXY: 'true' });
  try {
    await store.resetHits('read', store.ipKey('127.0.0.1'));
    await store.resetHits('read', store.ipKey('2001:db8::/56'));
    // TRUST_PROXY=false: a forged X-Forwarded-For changes nothing.
    /** @param {string} b @param {number} i */
    const get = (b, i) => fetch(`${b}/api/v1/secrets/${id}`, { headers: { 'X-Forwarded-For': `198.51.100.${i}` } });
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await get(i % 2 ? two.b : one.b, i)).status);
    assert.ok(!codes.includes(429), codes.join(','));
    const r = await get(two.b, 9);
    assert.equal(r.status, 429);
    assert.deepEqual(await r.json(), { error: 'rate_limited', message: 'Too many requests' });
    const retry = Number(r.headers.get('retry-after'));
    assert.ok(retry >= 1 && retry <= 60, String(retry));
    assert.equal(r.headers.get('ratelimit'), null);
    assert.equal(r.headers.get('x-ratelimit-limit'), null);
    // The counter is the one store.rateLimit() uses (same Redis key).
    assert.equal((await store.rateLimit('read', '127.0.0.1', 3, 60)).ok, false);
    for (let i = 0; i < 5; i++) assert.notEqual((await get(off.b, i)).status, 429);
    // IPv6 counts per /56: a new address in the same prefix gets no new budget.
    const v6 = (/** @type {number} */ i) => fetch(`${six.b}/api/v1/secrets/${id}`, { headers: { 'X-Forwarded-For': `2001:db8:0:${i}::${i + 1}` } });
    const six6 = [];
    for (let i = 0; i < 4; i++) six6.push((await v6(i)).status);
    assert.deepEqual(six6.map((c) => c === 429), [false, false, false, true], six6.join(','));
  } finally {
    await store.resetHits('read', store.ipKey('127.0.0.1'));
    await store.resetHits('read', store.ipKey('2001:db8::/56'));
    for (const s of [one, two, off, six]) s.srv.close();
  }
});

test('wrong method on a known endpoint: 405 with Allow, unknown paths stay 404', opts, async () => {
  for (const [method, path, allow] of [
    ['DELETE', '/api/v1/secrets', 'POST'],
    ['GET', '/api/v1/share', 'POST'],
    ['PUT', `/api/v1/secrets/${'a'.repeat(22)}`, 'GET'],
    ['GET', `/api/v1/receipts/${'a'.repeat(22)}/burn`, 'POST'],
  ]) {
    const r = await fetch(base + path, { method });
    assert.equal(r.status, 405, `${method} ${path}`);
    assert.equal(r.headers.get('allow'), allow, path);
    assert.equal((await r.json()).error, 'method_not_allowed');
  }
  const r = await fetch(`${base}/api/v1/nothing`, { method: 'DELETE' });
  assert.equal(r.status, 404);
  assert.equal((await r.json()).error, 'not_found');
});

test('OpenAPI: every rate-limited operation documents 429', async () => {
  const { readFileSync } = await import('node:fs');
  const spec = JSON.parse(readFileSync(new URL('../openapi/openapi.json', import.meta.url), 'utf8'));
  // The only operations without a per-endpoint limit (src/app.js, limit()).
  const unlimited = new Set(['get /', 'get /v1', 'get /v1/config', 'get /v1/downloads', 'get /v1/me']);
  for (const [p, item] of Object.entries(spec.paths)) {
    for (const [m, op] of Object.entries(/** @type {Record<string, any>} */ (item))) {
      if (!unlimited.has(`${m} ${p}`)) assert.ok(op.responses['429'], `${m.toUpperCase()} ${p}`);
    }
  }
  // And the code agrees: a limit() on every route the spec says is limited.
  const src = readFileSync(new URL('../src/app.js', import.meta.url), 'utf8');
  for (const [, m, p] of src.matchAll(/api\.(get|post)\('(\/v1[^']*)',\s*(?:\w+,\s*)?(\w+)/g)) {
    const key = `${m} ${p.replace(/:(\w+)/g, '{$1}')}`;
    if (!unlimited.has(key)) assert.match(src, new RegExp(`api\\.${m}\\('${p.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}',\\s*(?:\\w+,\\s*)?limit\\(`), key);
  }
});

test('contract: answers match their OpenAPI response schemas', opts, async () => {
  const { readFileSync } = await import('node:fs');
  const { Ajv2020 } = await import('ajv/dist/2020.js');
  const spec = JSON.parse(readFileSync(new URL('../openapi/openapi.json', import.meta.url), 'utf8'));
  const ajv = new Ajv2020({ strict: false, allErrors: true, validateFormats: false });
  ajv.addSchema(spec, 'spec');
  /** @param {string} s */
  const ptr = (s) => s.replace(/~/g, '~0').replace(/\//g, '~1');
  /**
   * Calls the API and checks status and body against the documented answer.
   * @param {string} method @param {string} path @param {string} specPath @param {number} status @param {any} [body]
   */
  const check = async (method, path, specPath, status, body) => {
    const r = await fetch(base + path, { method, headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0' }, body: body === undefined ? undefined : JSON.stringify(body) });
    assert.equal(r.status, status, `${method} ${path}`);
    const data = await r.json();
    const ref = `spec#/paths/${ptr(specPath)}/${method.toLowerCase()}/responses/${status}/content/application~1json/schema`;
    const validate = ajv.getSchema(ref) || ajv.compile({ $ref: ref });
    assert.ok(validate(data), `${method} ${specPath} ${status}: ${ajv.errorsText(validate.errors)}`);
    return data;
  };
  await check('GET', '/api/v1', '/v1', 200);
  await check('GET', '/api/v1/config', '/v1/config', 200);
  await check('GET', '/api/v1/me', '/v1/me', 200);
  const { key, payload } = await encryptSecret('contract');
  const c = await check('POST', '/api/v1/secrets', '/v1/secrets', 201, { ...payload, ttl: 600, views: 2 });
  await check('GET', `/api/v1/secrets/${c.id}`, '/v1/secrets/{id}', 200);
  await check('POST', `/api/v1/secrets/${c.id}/reveal`, '/v1/secrets/{id}/reveal', 200, {});
  await check('GET', `/api/v1/receipts/${c.receiptId}`, '/v1/receipts/{id}', 200);
  await check('POST', `/api/v1/receipts/${c.receiptId}/burn`, '/v1/receipts/{id}/burn', 200);
  await check('GET', `/api/v1/secrets/${c.id}`, '/v1/secrets/{id}', 404);
  const s = await check('POST', '/api/v1/share', '/v1/share', 201, { secret: 'contract', ttl: 600 });
  await check('POST', '/api/v1/open', '/v1/open', 200, { link: s.shareUrl });
  await check('POST', '/api/v1/secrets', '/v1/secrets', 400, { ciphertext: 'x' });
  await check('POST', '/api/v1/open', '/v1/open', 404, { link: `${base}/s/${'a'.repeat(22)}#${key}` });
});
