// HTTPS in the container (TLS_CERT_FILE, TLS_KEY_FILE): the real entry point.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { get } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { makeCertificate } from './oidc-mock.js';

const haveRedis = Boolean(process.env.REDIS_URL) || spawnSync('redis-server', ['--version']).status === 0;

/** @param {string[]} args */
function openssl(...args) {
  const r = spawnSync('openssl', args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`openssl: ${r.stderr}`);
}

const redisUrl = process.env.REDIS_URL || '';
/** @param {import('node:test').TestContext} t */
async function redis(t) {
  if (redisUrl) return redisUrl;
  const port = 20000 + Math.floor(Math.random() * 20000);
  const proc = spawn('redis-server', ['--port', String(port), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
  t.after(() => proc.kill());
  await new Promise((r) => setTimeout(r, 300));
  return `redis://127.0.0.1:${port}`;
}

/**
 * Starts src/server.js with these settings; resolves with its port.
 * @param {import('node:test').TestContext} t @param {Record<string, string>} tls
 */
async function start(t, tls) {
  const port = String(20000 + Math.floor(Math.random() * 20000));
  const env = { PATH: process.env.PATH, REDIS_URL: await redis(t), REDIS_PREFIX: `testtls${process.pid}:`, HOST: '127.0.0.1', PORT: port, RATE_LIMIT_KEY: 'change-me-0123456789abcdef0123456789', ...tls };
  const proc = spawn(process.execPath, ['src/server.js'], { env });
  t.after(() => proc.kill());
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
  assert.match(out, new RegExp(`listening on https://127\\.0\\.0\\.1:${port}`));
  return port;
}

/**
 * GET /healthz over HTTPS; the status, or the error code of a refused handshake.
 * The test certificates name no host, so only the name check is skipped.
 * @param {string} port @param {import('node:https').RequestOptions} [opts]
 */
function healthz(port, opts = {}) {
  return new Promise((resolve) => {
    get({ host: '127.0.0.1', port, path: '/healthz', checkServerIdentity: () => undefined, ...opts }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on('error', (/** @type {NodeJS.ErrnoException} */ err) => resolve(err.code || 'error'));
  });
}

/** The HEALTHCHECK command of the Dockerfile, run by sh as Docker does. @param {Record<string, string>} env */
function healthcheck(env) {
  const cmd = /CMD (node -e ".+")\n/.exec(readFileSync('Dockerfile', 'utf8'))?.[1];
  assert.ok(cmd, 'HEALTHCHECK command found');
  return new Promise((resolve) => spawn('sh', ['-c', cmd], { env: { PATH: process.env.PATH, ...env } }).once('exit', resolve));
}

test('serves HTTPS with TLS_CERT_FILE and TLS_KEY_FILE; the Dockerfile health check speaks it', { skip: !haveRedis && 'needs Redis' }, async (t) => {
  const cert = makeCertificate(); // test-only self-signed certificate, made fresh
  const port = await start(t, { TLS_CERT_FILE: cert.cert, TLS_KEY_FILE: cert.key });
  assert.equal(await healthz(port, { ca: cert.pem }), 200);
  assert.equal(await healthcheck({ PORT: port, TLS_CERT_FILE: cert.cert }), 0);
  assert.equal(await healthcheck({ PORT: port }), 1, 'plain HTTP against the HTTPS port fails');

  // The defaults, seen by an OpenSSL client: TLS 1.3 with post-quantum key
  // exchange, TLS 1.2 only with ECDHE + AEAD.
  /** @param {string[]} args */
  const sClient = (...args) => spawnSync('openssl', ['s_client', '-connect', `127.0.0.1:${port}`, ...args], { input: '', encoding: 'utf8' }).stdout;
  if (/^OpenSSL 3\.([5-9]|\d\d)|^OpenSSL [4-9]/.test(spawnSync('openssl', ['version'], { encoding: 'utf8' }).stdout)) {
    assert.match(sClient('-groups', 'X25519MLKEM768'), /Negotiated TLS1\.3 group: X25519MLKEM768/);
  }
  assert.match(sClient(), /New, TLSv1\.3, Cipher is TLS_AES_256_GCM_SHA384/);
  assert.match(sClient('-tls1_2'), /New, TLSv1\.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384/, 'the server order wins');
  assert.match(sClient('-tls1_2', '-cipher', 'ECDHE-RSA-CHACHA20-POLY1305'), /Cipher is ECDHE-RSA-CHACHA20-POLY1305/);
  for (const weak of ['ECDHE-RSA-AES128-SHA256', 'ECDHE-RSA-AES256-SHA', 'AES256-GCM-SHA384', 'DHE-RSA-AES128-GCM-SHA256']) {
    assert.match(sClient('-tls1_2', '-cipher', weak), /Cipher is \(NONE\)/, `${weak} refused`);
  }
  assert.match(sClient('-tls1_1'), /Cipher is \(NONE\)/, 'TLS 1.1 refused');
});

test('TLS_CA_FILE (client certificates), encrypted key with TLS_KEY_PASSPHRASE_FILE, TLS_MIN_VERSION=TLSv1.3', { skip: !haveRedis && 'needs Redis' }, async (t) => {
  // Test-only CA, made fresh: it signs the server certificate and a client certificate.
  const dir = mkdtempSync(join(tmpdir(), 'vanishly-mtls-'));
  const f = (/** @type {string} */ name) => join(dir, name);
  openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=vanishly-test-ca', '-days', '1', '-keyout', f('ca.key'), '-out', f('ca.crt'));
  for (const name of ['server', 'client']) {
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=vanishly-test-${name}`, '-keyout', f(`${name}.key`), '-out', f(`${name}.csr`));
    openssl('x509', '-req', '-in', f(`${name}.csr`), '-CA', f('ca.crt'), '-CAkey', f('ca.key'), '-CAcreateserial', '-days', '1', '-out', f(`${name}.crt`));
  }
  openssl('pkey', '-in', f('server.key'), '-aes256', '-passout', 'pass:change-me-test', '-out', f('server-enc.key'));
  writeFileSync(f('pass'), 'change-me-test\n');
  const tls = { TLS_CERT_FILE: f('server.crt'), TLS_KEY_FILE: f('server-enc.key'), TLS_KEY_PASSPHRASE_FILE: f('pass'), TLS_CA_FILE: f('ca.crt'), TLS_MIN_VERSION: 'TLSv1.3' };
  const port = await start(t, tls);
  const ca = readFileSync(f('ca.crt'));
  const client = { ca, cert: readFileSync(f('client.crt')), key: readFileSync(f('client.key')) };
  assert.equal(await healthz(port, client), 200, 'with a client certificate of the CA');
  assert.notEqual(await healthz(port, { ca }), 200, 'without a client certificate: refused');
  const other = makeCertificate();
  assert.notEqual(await healthz(port, { ca, cert: other.pem, key: readFileSync(other.key) }), 200, 'a certificate of another CA: refused');
  assert.equal(await healthz(port, { ...client, maxVersion: 'TLSv1.2' }), 'EPROTO', 'a TLS 1.2 client: refused (protocol version alert)');
  // The health check presents the server certificate, which the same CA signed.
  assert.equal(await healthcheck({ PORT: port, ...tls }), 0);
});
