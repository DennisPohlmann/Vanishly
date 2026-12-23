// DEMO_MODE_ENABLE: every new secret is the test secret (form, share API, MCP).
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { createApp } from '../src/app.js';
import { DEMO_MODE_SECRET } from '../src/config.js';
import { loadConfig } from './defaults.js';
import { Store } from '../src/store.js';
import { loadTheme } from '../src/theme.js';
import { decryptSecret, encryptSecret } from '../public/js/vanishly-crypto.js';

const haveRedis = Boolean(process.env.REDIS_URL) || spawnSync('redis-server', ['--version']).status === 0;

test('demo mode: off by default; its limits must fit the test secret', () => {
  assert.equal(loadConfig({}).features.demo, false);
  assert.equal(loadConfig({ DEMO_MODE_ENABLE: 'true' }).features.demo, true);
  assert.throws(() => loadConfig({ DEMO_MODE_ENABLE: 'true', SECRET_MIN_CHARS: String(DEMO_MODE_SECRET.length + 1) }), /DEMO_MODE_ENABLE/);
  assert.throws(() => loadConfig({ DEMO_MODE_ENABLE: 'true', SECRET_MAX_CHARS: String(DEMO_MODE_SECRET.length - 1) }), /DEMO_MODE_ENABLE/);
  // DEMO_MODE_SECRET: an own test secret, only with demo mode, within the limits.
  assert.equal(loadConfig({ DEMO_MODE_ENABLE: 'true' }).demoSecret, DEMO_MODE_SECRET);
  assert.equal(loadConfig({ DEMO_MODE_ENABLE: 'true', DEMO_MODE_SECRET: 'Our test secret' }).demoSecret, 'Our test secret');
  assert.throws(() => loadConfig({ DEMO_MODE_SECRET: 'Our test secret' }), /DEMO_MODE_SECRET needs DEMO_MODE_ENABLE/);
  assert.throws(() => loadConfig({ DEMO_MODE_ENABLE: 'true', DEMO_MODE_SECRET: 'x'.repeat(101), SECRET_MAX_CHARS: '100' }), /DEMO_MODE_SECRET/);
});

test('demo mode: the server stores only the test secret', { skip: !haveRedis && 'no Redis' }, async () => {
  let url = process.env.REDIS_URL;
  /** @type {any} */ let redis;
  if (!url) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    redis = spawn('redis-server', ['--port', String(port), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
    url = `redis://127.0.0.1:${port}`;
    await new Promise((r) => setTimeout(r, 300));
  }
  const config = loadConfig({ REDIS_URL: url, REDIS_PREFIX: `demo${process.pid}:`, DEMO_MODE_ENABLE: 'true', DEMO_MODE_SECRET: 'Our <test> secret', ACCESS_LOG_ENABLE: 'false' });
  const store = await Store.connect(url, config);
  const srv = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' }).listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const b = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  /** @param {string} path @param {any} body @param {Record<string, string>} [headers] */
  const post = async (path, body, headers = {}) => {
    const r = await fetch(b + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vanishly-Client': 'test/1.0.0', ...headers }, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  try {
    // The server encrypts: whatever is sent, the test secret is stored.
    const s = await post('/api/v1/share', { secret: 'my real password' });
    assert.equal(s.status, 201);
    assert.equal(s.data.demo, true);
    const [, id, key] = /\/s\/([\w-]{22})#([\w-]{43})$/.exec(s.data.shareUrl) || [];
    const r = await post(`/api/v1/secrets/${id}/reveal`, {});
    assert.equal(await decryptSecret(r.data, key), 'Our <test> secret');
    // Encrypted by the client: the server cannot check it, so only the form may.
    const { payload } = await encryptSecret('my real password');
    const c = await post('/api/v1/secrets', { ...payload, ttl: 600 });
    assert.equal(c.status, 403);
    assert.equal(c.data.error, 'demo_mode');
    assert.equal((await post('/api/v1/secrets', { ...(await encryptSecret('Our <test> secret')).payload, ttl: 600 }, { 'Sec-Fetch-Site': 'same-origin' })).status, 201);
    // The form starts with the test secret and says so.
    const home = await (await fetch(`${b}/?lang=en`)).text();
    assert.ok(home.includes('data-demo="Our &lt;test&gt; secret"'));
    assert.ok(home.includes('id="demo-notice"'));
    assert.ok(home.includes('Anything typed in by hand is replaced'));
  } finally {
    srv.close();
    await store.close();
    redis?.kill();
  }
});

test('demo mode off: no notice, no test secret', async () => {
  const config = loadConfig({ ACCESS_LOG_ENABLE: 'false' });
  // The home page needs no store.
  const srv = createApp({ config, store: /** @type {any} */ ({}), theme: loadTheme(config, 'test'), version: 'test' }).listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  try {
    const home = await (await fetch(`http://127.0.0.1:${/** @type {any} */ (srv.address()).port}/?lang=en`)).text();
    assert.ok(home.includes('data-demo=""'));
    assert.ok(!home.includes('demo-notice'));
  } finally {
    srv.close();
  }
});
