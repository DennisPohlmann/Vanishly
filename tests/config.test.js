import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { duration } from '../src/app.js';
import { RENAMED, SETTINGS, TLS_CIPHERS_DEFAULT, loadConfig, parseDuration, parseDurations } from '../src/config.js';
import { makeCertificate } from './oidc-mock.js';

test('TTL_OPTIONS: units, order, duplicates, limits', () => {
  assert.deepEqual(parseDurations('1d, 15m,1h 2w,1d,3600'), [900, 3600, 86400, 1209600]);
  assert.throws(() => parseDurations('5x'));
  assert.throws(() => parseDurations('30s'));
  assert.throws(() => parseDurations('2y'));
  assert.deepEqual(parseDurations('30 minutes, 6 months; 1 year'), [1800, 15552000, 31536000]);
});

test('durations: one format for every setting (m minutes, mo months, plain numbers seconds)', () => {
  assert.equal(parseDuration('90'), 90);
  for (const [v, s] of /** @type {[string, number][]} */ ([['30s', 30], ['1m', 60], ['3 min', 180], ['2 hours', 7200], ['7d', 604800], ['2w', 1209600], ['6mo', 15552000], ['1 Year', 31536000]])) assert.equal(parseDuration(v), s, v);
  for (const bad of ['5x', '1.5h', 'ms', '10ms', '-1d', 'never', '']) assert.throws(() => parseDuration(bad), /not a duration/, bad);
  const c = loadConfig({ RECEIPT_KEEP: '30d', TTL_MAX: '6mo', RATE_LIMIT_WINDOW: '10m' });
  assert.deepEqual([c.receiptKeep, c.maxTtl, c.rateWindow], [2592000, 15552000, 600]);
  assert.equal(loadConfig({ RECEIPT_KEEP: '0' }).receiptKeep, 0, '0: gone with the secret');
  assert.equal(loadConfig({ RECEIPT_KEEP: '604800' }).receiptKeep, 604800, 'seconds still work');
  assert.throws(() => loadConfig({ RECEIPT_KEEP: '2y' }), /RECEIPT_KEEP: "2y" is out of range \(0s to 1y\)/);
  assert.throws(() => loadConfig({ RECEIPT_KEEP: 'never' }), /RECEIPT_KEEP: "never" is not a duration/);
});

test('RATE_LIMIT_KEY: optional, checked, also from a file; a wrong one stops the start without showing it', () => {
  const key = 'change-me-rate-limit-key-0123456789abcdef';
  assert.equal(loadConfig({}).rateLimitKey, '');
  assert.equal(loadConfig({ RATE_LIMIT_KEY: '' }).rateLimitKey, '');
  assert.equal(loadConfig({ RATE_LIMIT_KEY: key }).rateLimitKey, key);
  assert.throws(() => loadConfig({ RATE_LIMIT_KEY: 'a'.repeat(31) }), /RATE_LIMIT_KEY: at least 32/);
  assert.throws(() => loadConfig({ RATE_LIMIT_KEY: `${key} x` }), /RATE_LIMIT_KEY: at least 32/);
  const file = join(mkdtempSync(join(tmpdir(), 'vanishly-')), 'key');
  writeFileSync(file, `${key}\n`);
  assert.equal(loadConfig({ RATE_LIMIT_KEY_FILE: file }).rateLimitKey, key);
  assert.throws(() => loadConfig({ RATE_LIMIT_KEY: key, RATE_LIMIT_KEY_FILE: file }), /both set/);

  const bad = 'short-rate-limit-key';
  const r = spawnSync(process.execPath, ['src/server.js'], { env: { PATH: process.env.PATH, RATE_LIMIT_KEY: bad }, encoding: 'utf8' });
  assert.equal(r.status, 78);
  assert.match(r.stderr, /invalid setting: RATE_LIMIT_KEY/);
  assert.ok(!(r.stdout + r.stderr).includes(bad), 'the value is not logged');
});

/** The Compose examples, each with a full .env.example. */
const EXAMPLES = ['standalone', 'keycloak', 'entra', 'local', 'okta', 'auth0', 'google', 'ping', 'jumpcloud', 'cognito', 'oidc'];

/** The settings of an env file (comments and empty lines left out). @param {string} path */
const envFile = (path) => Object.fromEntries(
  readFileSync(path, 'utf8')
    .split('\n')
    .filter((l) => l && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]),
);

test('RECEIPT_SHARE_LINK_ENABLE: off by default, on when set, off without receipts', () => {
  assert.equal(loadConfig({}).features.receiptShareLink, false);
  assert.equal(loadConfig({ RECEIPT_SHARE_LINK_ENABLE: 'true' }).features.receiptShareLink, true);
  assert.equal(loadConfig({ RECEIPT_SHARE_LINK_ENABLE: 'true', RECEIPT_ENABLE: 'false' }).features.receiptShareLink, false);
});

test('the env files of the Compose examples: the defaults, and only settings of the app', () => {
  const standalone = envFile('docker-compose/standalone/.env.example');
  // The tar.gz ships .env.example as /etc/vanishly/vanishly.env: it must start as it is.
  assert.doesNotThrow(() => loadConfig(envFile('.env.example')));
  // LANG_DEFAULT=en is what empty means while LANG_AVAILABLE is empty.
  assert.deepEqual(loadConfig(standalone), loadConfig({ REDIS_URL: 'redis://:change-me@redis:6379', LANG_DEFAULT: 'en' }));
  // All settings in every .env.example (NAME= or #NAME=): a new, renamed or removed one fails here.
  // KEYCLOAK_PORT is no setting: only Compose reads it, for Keycloak's port.
  // The cognito example also has the standard AWS variables of its directory access.
  for (const path of ['.env.example', ...EXAMPLES.map((e) => `docker-compose/${e}/.env.example`)]) {
    const text = readFileSync(path, 'utf8');
    const other = (/** @type {string} */ name) => name === 'KEYCLOAK_PORT' || (path.includes('/cognito/') && /^AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)$/.test(name));
    for (const name of Object.keys(envFile(path))) assert.ok(SETTINGS.includes(name) || other(name), `${path}: ${name} is no setting`);
    for (const name of SETTINGS) assert.match(text, new RegExp(`^#?${name}=`, 'm'), `${path}: ${name} is missing`);
  }
  // The Compose files set no settings: their env files must be enough to start.
  for (const file of EXAMPLES) {
    // 6.0: their Redis needs the password of REDIS_URL, on stdin (not in its process list).
    const redis = readFileSync(`docker-compose/${file}/docker-compose.yml`, 'utf8').split(/^ {2}redis:/m)[1].split(/^ {2}\w+:/m)[0];
    assert.match(redis, /exec redis-server - [^\n]*<<EOF\n\s*requirepass "\$\$p"/, file);
    assert.doesNotMatch(redis, /--requirepass/, file);
    assert.equal(envFile(`docker-compose/${file}/.env.example`).REDIS_URL, 'redis://:change-me@redis:6379', file);
    assert.ok(!/^ +environment:/m.test(readFileSync(`docker-compose/${file}/docker-compose.yml`, 'utf8').split(/^ {2}vanishly:/m)[1].split(/^ {2}\w+:/m)[0]), file);
  }
  const c = loadConfig(envFile('docker-compose/keycloak/.env.example'));
  assert.equal(c.auth?.provider, 'keycloak');
  assert.equal(c.baseUrl, 'http://localhost:3000');
  assert.equal(c.rateLimitKey, '');
  assert.deepEqual(c.auth?.groups.list.map((g) => g.name), ['Finance', 'IT']);
  // The Entra example starts once the tenant's ids are in.
  const entra = envFile('docker-compose/entra/.env.example');
  assert.throws(() => loadConfig(entra), /ENTRA_TENANT_ID is required/);
  const id = '00000000-0000-0000-0000-000000000000';
  const e = loadConfig({ ...entra, ENTRA_TENANT_ID: id, ENTRA_CLIENT_ID: id, ENTRA_CLIENT_SECRET: 'x', AUTH_SECRET: 'x'.repeat(32) });
  assert.equal(e.auth?.provider, 'entra');
  assert.equal(e.auth?.graph, true);
  // Each provider example starts once its own values are in.
  const own = {
    okta: { OIDC_ISSUER: 'https://example.okta.com/oauth2/default', DIRECTORY_API_TOKEN: 'change-me-token' },
    auth0: { OIDC_ISSUER: 'https://example.eu.auth0.com/' },
    google: { AUTH_ALLOWED_DOMAINS: 'example.com', DIRECTORY_GOOGLE_CREDENTIALS_FILE: googleKey(), DIRECTORY_GOOGLE_ADMIN: 'admin@example.com' },
    ping: { OIDC_ISSUER: 'https://auth.pingone.eu/11111111-2222-3333-4444-555555555555/as' },
    jumpcloud: { DIRECTORY_API_TOKEN: 'change-me-token' },
    cognito: { OIDC_ISSUER: 'https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Example', AWS_ACCESS_KEY_ID: 'change-me', AWS_SECRET_ACCESS_KEY: 'change-me' },
    oidc: { OIDC_ISSUER: 'https://sso.example.com/application/o/vanishly/' },
  };
  for (const [provider, values] of Object.entries(own)) {
    const env = envFile(`docker-compose/${provider}/.env.example`);
    assert.throws(() => loadConfig(env), /is required/, provider);
    const p = loadConfig({ ...env, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: 'x', AUTH_SECRET: 'y'.repeat(32), ...values });
    assert.equal(p.auth?.provider, provider);
  }
});

/** A stand-in service account key file for the google example. */
function googleKey() {
  const file = join(mkdtempSync(join(tmpdir(), 'vanishly-')), 'key.json');
  writeFileSync(file, JSON.stringify({ type: 'service_account', client_email: 'reader@example.iam.gserviceaccount.com', private_key: 'change-me' }));
  return file;
}

test('MY_SECRETS_ENABLE: on by default with sign-in and the audit stream in Redis; asked for without it, an error', () => {
  const kc = envFile('docker-compose/keycloak/.env.example');
  assert.equal(loadConfig(kc).auth?.mySecrets, false, 'no audit stream: off');
  const redis = { ...kc, AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true' };
  assert.equal(loadConfig(redis).auth?.mySecrets, true);
  assert.equal(loadConfig({ ...redis, MY_SECRETS_ENABLE: 'false' }).auth?.mySecrets, false);
  assert.throws(() => loadConfig({ ...kc, MY_SECRETS_ENABLE: 'true' }), /MY_SECRETS_ENABLE needs AUDIT_LOG_ENABLE=true with AUDIT_LOG_REDIS_ENABLE=true/);
  assert.throws(() => loadConfig({ MY_SECRETS_ENABLE: 'true' }), /MY_SECRETS_ENABLE/, 'needs sign-in');
});

test('dropdown defaults follow TTL_OPTIONS', () => {
  let c = loadConfig({ TTL_OPTIONS: '1h,12h,3d' });
  assert.deepEqual(c.ttlOptions, [3600, 43200, 259200]);
  assert.equal(c.maxTtl, 259200);
  assert.equal(c.defaultTtl, 43200); // closest to one day
  c = loadConfig({ TTL_OPTIONS: '1h,1d,7d', TTL_DEFAULT: '1h' });
  assert.equal(c.defaultTtl, 3600);
  assert.throws(() => loadConfig({ TTL_OPTIONS: '1h,1d', TTL_DEFAULT: '2h' }), /one of TTL_OPTIONS/);
  assert.throws(() => loadConfig({ TTL_OPTIONS: '30d', TTL_MAX: '604800' }), /above TTL_MAX/);
  c = loadConfig({});
  assert.deepEqual(c.ttlOptions, [300, 3600, 86400, 259200, 604800]);
  assert.equal(c.defaultTtl, 86400);
  assert.equal(c.confirmCheckbox, false);
});

test('confirmation text per language', () => {
  const c = loadConfig({ CONFIRM_CHECKBOX_ENABLE: 'true', CONFIRM_TEXT: 'Same', CONFIRM_TEXT_DE: 'Deutsch' });
  assert.equal(c.confirmCheckbox, true);
  assert.deepEqual(c.confirmText, { any: 'Same', de: 'Deutsch' });
  // Any language code, also one only in LANG_TRANSLATIONS_DIR; no "did you mean" for it.
  assert.deepEqual(loadConfig({ CONFIRM_TEXT_PL: 'Polski', CONFIRM_TEXT_SV: 'Svenska', CONFIRM_TEXT_FR: '' }).confirmText, { any: '', pl: 'Polski', sv: 'Svenska' });
});

test('duration labels', () => {
  const t = { 'unit.d.1': '{n} day', 'unit.d.n': '{n} days', 'unit.w.n': '{n} weeks', 'unit.h.n': '{n} hours', 'unit.m.n': '{n} minutes' };
  assert.equal(duration(86400, t), '1 day');
  assert.equal(duration(1209600, t), '2 weeks');
  assert.equal(duration(259200, t), '3 days');
  assert.equal(duration(43200, t), '12 hours');
  assert.equal(duration(900, t), '15 minutes');
});

test('passphrase complexity', async () => {
  const { missingClasses } = await import('../public/js/rules.js');
  assert.deepEqual(loadConfig({ PASSPHRASE_COMPLEXITY: 'digit, upper' }).passphraseClasses, ['upper', 'digit']);
  assert.deepEqual(loadConfig({ PASSPHRASE_COMPLEXITY: 'all' }).passphraseClasses, ['upper', 'lower', 'digit', 'symbol']);
  assert.deepEqual(loadConfig({}).passphraseClasses, []);
  assert.throws(() => loadConfig({ PASSPHRASE_COMPLEXITY: 'emoji' }), /PASSPHRASE_COMPLEXITY/);
  const all = ['upper', 'lower', 'digit', 'symbol'];
  assert.deepEqual(missingClasses('abc', all), ['upper', 'digit', 'symbol']);
  assert.deepEqual(missingClasses('Äbc3!', all), []);
  assert.deepEqual(missingClasses('ABC def', all), ['digit', 'symbol']); // a space is no symbol
});

test('languages: LANG_AVAILABLE and LANG_DEFAULT are checked for form here, for existence in theme.js', () => {
  const none = loadConfig({});
  assert.deepEqual([none.languages, none.defaultLang], [null, '']);
  assert.deepEqual(loadConfig({ LANG_AVAILABLE: 'de, en' }).languages, ['de', 'en']);
  assert.equal(loadConfig({ LANG_AVAILABLE: 'en,de', LANG_DEFAULT: 'de' }).defaultLang, 'de');
  assert.throws(() => loadConfig({ LANG_AVAILABLE: 'en', LANG_DEFAULT: 'de' }), /LANG_DEFAULT=de is not one of LANG_AVAILABLE/);
});

test('feature switches', () => {
  const sw = loadConfig({}).features;
  assert.deepEqual([sw.secretMetaApi, sw.configApi, sw.meApi], [true, true, true]);
  const offs = loadConfig({ API_SECRET_META_ENABLE: 'false', API_CONFIG_ENABLE: 'no', API_ME_ENABLE: '0' }).features;
  assert.deepEqual([offs.secretMetaApi, offs.configApi, offs.meApi], [false, false, false]);
  assert.throws(() => loadConfig({ API_ME_ENABLE: 'maybe' }), /API_ME_ENABLE/);
  assert.deepEqual([loadConfig({}).passphraseRule, loadConfig({}).requirePassphrase], ['off', false]);
  assert.deepEqual([loadConfig({ PASSPHRASE_REQUIRED: 'true' }).passphraseRule, loadConfig({ PASSPHRASE_REQUIRED: 'true' }).requirePassphrase], ['always', true]);
  const ur = loadConfig({ PASSPHRASE_REQUIRED: 'Unless-Recipients' });
  assert.deepEqual([ur.passphraseRule, ur.requirePassphrase], ['unless-recipients', false]);
  assert.throws(() => loadConfig({ PASSPHRASE_REQUIRED: 'unless-recipients', PASSPHRASE_ENABLE: 'false' }), /PASSPHRASE_REQUIRED=unless-recipients needs PASSPHRASE_ENABLE=true/);
  assert.throws(() => loadConfig({ PASSPHRASE_REQUIRED: 'sometimes' }), /PASSPHRASE_REQUIRED/);
  assert.equal(loadConfig({}).features.passphrase, true);
  assert.equal(loadConfig({ PASSPHRASE_ENABLE: 'off' }).features.passphrase, false);
  assert.throws(() => loadConfig({ VIEWS_ENABLE: 'maybe' }), /invalid switch/);
  assert.equal(loadConfig({}).features.githubLink, true);
  assert.equal(loadConfig({ GITHUB_LINK_ENABLE: 'false' }).features.githubLink, false);
  assert.throws(() => loadConfig({ GITHUB_LINK_ENABLE: 'maybe' }), /invalid switch/);
  // "Generate specific password" has its own switch, independent of GENERATOR_ENABLE.
  assert.equal(loadConfig({}).features.generatorExtended, true);
  assert.deepEqual([loadConfig({ GENERATOR_ENABLE: 'false' }).features.generatorExtended, loadConfig({ GENERATOR_EXTENDED_ENABLE: 'false' }).features.generator], [true, true]);
  assert.equal(loadConfig({ GENERATOR_EXTENDED_ENABLE: 'false' }).features.generatorExtended, false);
  // GENERATOR_EXTENDED_*: starting values of the dialog; unset they follow the "Generate" button.
  assert.deepEqual(loadConfig({ GENERATOR_LENGTH: '12', GENERATOR_COMPLEXITY: 'lower,digit' }).generatorExtended, {
    length: 12, count: 1, classes: ['lower', 'digit'], pronounceable: false, noAmbiguous: true, noVowels: false, exclude: '',
  });
  assert.deepEqual(loadConfig({
    GENERATOR_EXTENDED_LENGTH: '128', GENERATOR_EXTENDED_COUNT: '50', GENERATOR_EXTENDED_COMPLEXITY: 'upper', GENERATOR_EXTENDED_PRONOUNCEABLE: 'true',
    GENERATOR_EXTENDED_NO_AMBIGUOUS: 'false', GENERATOR_EXTENDED_NO_VOWELS: 'yes', GENERATOR_EXTENDED_EXCLUDE: 'xyz',
  }).generatorExtended, { length: 128, count: 50, classes: ['upper'], pronounceable: true, noAmbiguous: false, noVowels: true, exclude: 'xyz' });
  // Shorter than the "Generate" button allows (8) is fine: only the dialog's bounds count.
  assert.equal(loadConfig({ GENERATOR_EXTENDED_LENGTH: '1', GENERATOR_EXTENDED_COMPLEXITY: 'lower' }).generatorExtended.length, 1);
  for (const [k, v] of [['GENERATOR_EXTENDED_LENGTH', '0'], ['GENERATOR_EXTENDED_LENGTH', '129'], ['GENERATOR_EXTENDED_COUNT', '0'], ['GENERATOR_EXTENDED_COUNT', '51'],
    ['GENERATOR_EXTENDED_COMPLEXITY', 'emoji'], ['GENERATOR_EXTENDED_NO_VOWELS', 'maybe'], ['GENERATOR_EXTENDED_EXCLUDE', 'x'.repeat(201)], ['GENERATOR_EXTENDED_EXCLUDE', 'a\tb']]) {
    assert.throws(() => loadConfig({ [k]: v }), new RegExp(k));
  }
  // Starting values that cannot make a password stop the start.
  assert.throws(() => loadConfig({ GENERATOR_EXTENDED_LENGTH: '2' }), /GENERATOR_EXTENDED_\*: these starting values cannot make a password/);
  assert.throws(() => loadConfig({ GENERATOR_EXTENDED_COMPLEXITY: 'lower', GENERATOR_EXTENDED_EXCLUDE: 'abcdefghijklmnopqrstuvwxyz' }), /cannot make a password/);
  assert.throws(() => loadConfig({ PASSPHRASE_ENABLE: 'false', PASSPHRASE_REQUIRED: 'true' }), /PASSPHRASE_REQUIRED/);
  const c = loadConfig({ API_ENABLE: 'false' });
  assert.deepEqual([c.api, c.apiDocs, c.features.shareApi, c.features.apiLink], [false, false, false, false]);
  // MCP_ENABLE: on by default with the API (creating and opening over it need MCP_SERVER_CREATE_ENABLE / MCP_SERVER_OPEN_ENABLE).
  assert.equal(loadConfig({}).mcp, true);
  assert.equal(loadConfig({ MCP_ENABLE: 'true' }).mcp, true);
  assert.equal(c.mcp, false);
  // The endpoints where the server sees a secret are off by default, the downloads on.
  assert.deepEqual([sw.shareApi, sw.openApi, sw.shareMcp, sw.openMcp, sw.downloads], [false, false, false, false, true]);
  // API and MCP each have their own switch.
  const api = loadConfig({ API_SERVER_CREATE_ENABLE: 'true', API_SERVER_OPEN_ENABLE: 'true' }).features;
  assert.deepEqual([api.shareApi, api.openApi, api.shareMcp, api.openMcp], [true, true, false, false]);
  const mcp = loadConfig({ MCP_SERVER_CREATE_ENABLE: 'true', MCP_SERVER_OPEN_ENABLE: 'true' }).features;
  assert.deepEqual([mcp.shareApi, mcp.openApi, mcp.shareMcp, mcp.openMcp], [false, false, true, true]);
  // Without the MCP server its switches are off.
  assert.equal(loadConfig({ MCP_ENABLE: 'false', MCP_SERVER_CREATE_ENABLE: 'true' }).features.shareMcp, false);
  // The old names stop the start with the new one.
  assert.throws(() => loadConfig({ ENABLE_SHARE_API: 'true' }), /ENABLE_SHARE_API is now called API_SERVER_CREATE_ENABLE/);
  assert.throws(() => loadConfig({ ENABLE_OPEN_API: 'false' }), /ENABLE_OPEN_API is now called API_SERVER_OPEN_ENABLE/);
  assert.throws(() => loadConfig({ API_DOCS: 'false' }), /API_DOCS is now called API_DOCS_ENABLE/);
  // 5.0: every old name stops the start with its new one, before the "did you mean" check.
  assert.throws(() => loadConfig({ ENABLE_GENERATOR_EXTENDED: 'false' }), /ENABLE_GENERATOR_EXTENDED is now called GENERATOR_EXTENDED_ENABLE/);
  assert.throws(() => loadConfig({ RECIPIENTS: 'off' }), /RECIPIENTS is now called RECIPIENTS_MODE/);
  assert.equal(Object.keys(RENAMED).length, 71, '67 renames of 5.0, the 3 older ones and RECIPIENTS_USER_GROUP');
  assert.throws(() => loadConfig({ RECIPIENTS_USER_GROUP: '/staff' }), /^Error: RECIPIENTS_USER_GROUP is now called RECIPIENTS_USER_GROUPS$/);
  for (const [old, now] of Object.entries(RENAMED)) {
    assert.ok(SETTINGS.includes(now), `${now} is a setting`);
    assert.ok(!SETTINGS.includes(old), `${old} is no setting any more`);
    assert.throws(() => loadConfig({ [old]: '' }), new RegExp(`^Error: ${old} is now called ${now}$`));
  }
  // CLIENT_MIN_VERSION / CLIENT_RECOMMENDED_VERSION: x.y.z, empty = no rule, recommended not below min.
  assert.deepEqual(loadConfig({}).clientVersions, { builtin: true, min: '', recommended: '' });
  assert.equal(loadConfig({ CLIENT_MIN_VERSION_BUILTIN_ENABLE: 'false' }).clientVersions.builtin, false);
  assert.deepEqual(loadConfig({ CLIENT_MIN_VERSION: '3.1.0', CLIENT_RECOMMENDED_VERSION: '3.10.0' }).clientVersions, { builtin: true, min: '3.1.0', recommended: '3.10.0' });
  assert.throws(() => loadConfig({ CLIENT_MIN_VERSION: '3.1' }), /CLIENT_MIN_VERSION: a version like/);
  assert.throws(() => loadConfig({ CLIENT_RECOMMENDED_VERSION: 'latest' }), /CLIENT_RECOMMENDED_VERSION/);
  assert.throws(() => loadConfig({ CLIENT_MIN_VERSION: '3.2.0', CLIENT_RECOMMENDED_VERSION: '3.1.9' }), /below CLIENT_MIN_VERSION/);
  assert.deepEqual([loadConfig({ MCP_ENABLE: 'false' }).mcp, loadConfig({ MCP_ENABLE: 'false' }).api], [false, true]);
  assert.throws(() => loadConfig({ API_ENABLE: 'false', MCP_ENABLE: 'true' }), /MCP_ENABLE=true needs API_ENABLE=true/);
});

test('every wrong setting stops the start', () => {
  /** @type {[string, string, RegExp][]} */
  const cases = [
    ['PORT', 'abc', /PORT/],
    ['HSTS_ENABLE', 'maybe', /HSTS_ENABLE/],
    ['PASSPHRASE_REQUIRED', 'ja', /PASSPHRASE_REQUIRED/],
    ['ACCESS_LOG_ENABLE', '2', /ACCESS_LOG_ENABLE/],
    ['ACCESS_LOG_FORMAT', 'json', /ACCESS_LOG_FORMAT/],
    ['TZ', 'Europe/Berlinn', /TZ: unknown time zone/],
    ['LANG_DEFAULT', 'german', /LANG_DEFAULT/],
    ['LANG_AVAILABLE', 'english', /LANG_AVAILABLE/],
    ['LANG_AVAILABLE', 'en,en', /LANG_AVAILABLE/],
    ['LANG_AVAILABLE', ',', /LANG_AVAILABLE/],
    ['REDIS_URL', 'localhost:6379', /REDIS_URL/],
    ['TRUST_PROXY', 'my proxy', /TRUST_PROXY/],
    ['CREATE_ALLOWED_IPS', '10.0.0.0/33', /CREATE_ALLOWED_IPS/],
    ['CREATE_DENIED_IPS', 'my-host', /CREATE_DENIED_IPS/],
    ['READ_ALLOWED_IPS', '1.2.3', /READ_ALLOWED_IPS/],
    ['READ_DENIED_IPS', '10.0.0.0/4', /READ_DENIED_IPS/],
    ['ADMIN_ALLOWED_IPS', '2001:db8::/129', /ADMIN_ALLOWED_IPS/],
    ['ADMIN_DENIED_IPS', 'any', /ADMIN_DENIED_IPS/],
    ['TEMPLATE', 'Bad Name', /TEMPLATE/],
    ['TEMPLATE_DIR', 'relative/dir', /TEMPLATE_DIR/],
    ['TTL_DEFAULT', '30d', /TTL_DEFAULT/],
    ['SECRET_MIN_CHARS', '20000', /SECRET_MIN_CHARS/],
    ['GENERATOR_LENGTH', '4', /GENERATOR_LENGTH/],
    ['GENERATOR_COMPLEXITY', 'emoji', /GENERATOR_COMPLEXITY/],
    ['VEIWS_ENABLE', 'false', /did you mean VIEWS_ENABLE/],
    ['RATE_LIMIT_CREAT', '5', /did you mean RATE_LIMIT_CREATE/],
  ];
  for (const [name, value, msg] of cases) {
    assert.throws(() => loadConfig({ [name]: value }), msg, `${name}=${value}`);
  }
  assert.throws(() => loadConfig({ PASSPHRASE_ENABLE: 'false', PASSPHRASE_MIN_LENGTH: '8' }), /PASSPHRASE_ENABLE/);
  // empty values (as in docker-compose/standalone/.env.example) mean the default; other variables are left alone
  const c = loadConfig({ PORT: '', HSTS_ENABLE: '', TTL_OPTIONS: '', PASSPHRASE_COMPLEXITY: '', PATH: '/bin', HOSTNAME: 'x', NODE_VERSION: '24' });
  assert.equal(c.port, 3000);
  assert.deepEqual(c.generatorClasses, ['upper', 'lower', 'digit', 'symbol']);
  assert.equal(c.generatorLength, 20);
});

test('THEME_DEFAULT_MODE', () => {
  assert.equal(loadConfig({}).defaultMode, '');
  assert.equal(loadConfig({ THEME_DEFAULT_MODE: 'dark' }).defaultMode, 'dark');
  assert.throws(() => loadConfig({ THEME_DEFAULT_MODE: 'sepia' }), /THEME_DEFAULT_MODE/);
});

test('sign-in settings: off by default, checked when on', () => {
  assert.equal(loadConfig({}).auth, null);
  assert.throws(() => loadConfig({ RECIPIENTS_MODE: 'required' }), /RECIPIENTS_MODE needs AUTH_PROVIDER/);
  const entra = {
    AUTH_PROVIDER: 'entra',
    BASE_URL: 'https://ots.example.com',
    ENTRA_TENANT_ID: '11111111-2222-3333-4444-555555555555',
    ENTRA_CLIENT_ID: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    ENTRA_CLIENT_SECRET: 'change-me',
    AUTH_SECRET: 'x'.repeat(32),
  };
  const a = /** @type {NonNullable<ReturnType<typeof loadConfig>['auth']>} */ (loadConfig(entra).auth);
  assert.equal(a.issuer, 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0');
  assert.equal(a.redirectUri, 'https://ots.example.com/auth/callback');
  assert.equal(a.createNeedsLogin, true);
  assert.equal(a.recipients, 'optional');
  assert.deepEqual(a.showViewer, { name: true, email: true }); // default: name and address for the creator
  assert.deepEqual(loadConfig({ ...entra, RECEIPT_SHOW_VIEWER: 'name' }).auth?.showViewer, { name: true, email: false });
  assert.equal(loadConfig({ ...entra, RECEIPT_SHOW_VIEWER: 'false' }).auth?.showViewer, null);
  assert.equal(loadConfig({ ...entra, RECEIPT_ENABLE: 'false' }).auth?.showViewer, null); // the default follows the receipts
  assert.throws(() => loadConfig({ ...entra, RECEIPT_SHOW_VIEWER: 'ip' }), /RECEIPT_SHOW_VIEWER: "ip" is not one of name, email/);
  assert.throws(() => loadConfig({ ...entra, BASE_URL: '' }), /BASE_URL is required/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_TENANT_ID: 'contoso' }), /ENTRA_TENANT_ID/);
  assert.throws(() => loadConfig({ ...entra, AUTH_SECRET: 'short' }), /at least 32/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_AUTHORITY: 'http://login.example.com' }), /https/);
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_GROUPS: '*' }), /ENTRA_GRAPH_ENABLE=true/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_GROUPS: '*', RECIPIENTS_GROUPS_FILTER: '(' }), /RECIPIENTS_GROUPS_FILTER: not a regular expression/);
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_GROUPS_FILTER: '^team-' }), /RECIPIENTS_GROUPS_FILTER: needs RECIPIENTS_GROUPS=\*/);
  assert.ok(loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_GROUPS: '*', RECIPIENTS_GROUPS_FILTER: '^team-' }).auth.groups.filter.test('Team-A'));
  const resp = { ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_GROUPS: '*', RESPONSIBLE_MODE: 'optional' };
  const rf = loadConfig({ ...resp, RESPONSIBLE_USERS_FILTER: '@example\\.com$', RESPONSIBLE_GROUPS_FILTER: '^ops-' }).auth.responsibleFilter;
  assert.ok(rf.users.test('Bob@EXAMPLE.com') && !rf.users.test('bob@example.org') && rf.groups.test('OPS-1'));
  assert.deepEqual(loadConfig(resp).auth.responsibleFilter, { users: null, groups: null });
  assert.throws(() => loadConfig({ ...resp, RESPONSIBLE_USERS_FILTER: '(' }), /RESPONSIBLE_USERS_FILTER: not a regular expression/);
  assert.throws(() => loadConfig({ ...resp, RESPONSIBLE_MODE: 'off', RESPONSIBLE_USERS_FILTER: 'x' }), /RESPONSIBLE_USERS_FILTER needs RESPONSIBLE_MODE=optional or required/);
  assert.throws(() => loadConfig({ ...entra, API_TOKEN_ENABLE: 'true', API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: '^team-' }), /not available with AUTH_PROVIDER=entra/);
  assert.throws(() => loadConfig({ ...entra, RESPONSIBLE_MODE: 'optional', RESPONSIBLE_GROUPS_FILTER: 'x' }), /RESPONSIBLE_GROUPS_FILTER: needs RECIPIENTS_GROUPS=\*/);
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_GROUPS: 'IT=it' }), /GUID/);
  assert.throws(() => loadConfig({ ...entra, OIDC_ISSUER: 'https://x.example.com' }), /does not apply/);
  assert.throws(() => loadConfig({ ...entra, AUTH_CREATE: 'nobody' }), /AUTH_CREATE/);
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_DOMAINS: 'not a domain' }), /RECIPIENTS_DOMAINS/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_CLIENT_SECRET_FILE: '/nope' }), /both set/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_CLIENT_SECRET: '', ENTRA_CLIENT_SECRET_FILE: '/nonexistent/x' }), /cannot read/);
  // A certificate instead of the client secret.
  const crt = makeCertificate();
  const withCert = { ...entra, ENTRA_CLIENT_SECRET: '', ENTRA_CLIENT_CERTIFICATE_FILE: crt.cert, ENTRA_CLIENT_KEY_FILE: crt.key };
  const ca = loadConfig(withCert).auth;
  assert.equal(ca?.clientSecret, '');
  assert.equal(ca?.clientCertificate?.key.asymmetricKeyType, 'rsa');
  assert.match(String(ca?.clientCertificate?.x5tS256), /^[\w-]{43}$/);
  assert.equal(loadConfig(entra).auth?.clientCertificate, null);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_SECRET: 'x' }), /both set/);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_KEY_FILE: '' }), /go together/);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_KEY_FILE: '/nonexistent/x' }), /ENTRA_CLIENT_KEY_FILE: cannot read/);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_CERTIFICATE_FILE: crt.key }), /no PEM certificate/);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_KEY_FILE: crt.cert }), /no unencrypted PEM private key/);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_KEY_FILE: makeCertificate().key }), /does not belong/);
  const ec = makeCertificate(['ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']);
  assert.throws(() => loadConfig({ ...withCert, ENTRA_CLIENT_CERTIFICATE_FILE: ec.cert, ENTRA_CLIENT_KEY_FILE: ec.key }), /RSA key/);
  const g = loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_GROUPS: 'IT Admins=0F0F0F0F-1111-2222-3333-444444444444' }).auth;
  assert.deepEqual(g?.groups.list, [{ name: 'IT Admins', id: '0f0f0f0f-1111-2222-3333-444444444444' }]);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_MODE: 'off', RECIPIENTS_GROUPS: '*' }), /RECIPIENTS_GROUPS needs/);
  const ug = '0F0F0F0F-1111-2222-3333-444444444444';
  assert.deepEqual(loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_USER_GROUPS: ug }).auth?.userGroups, [ug.toLowerCase()]);
  assert.deepEqual(loadConfig(entra).auth?.userGroups, []);
  // Several groups, comma-separated; repeats count once; one bad entry fails the whole list.
  const ug2 = '0f0f0f0f-5555-6666-7777-888888888888';
  assert.deepEqual(loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_USER_GROUPS: ` ${ug}, ${ug2},,${ug.toLowerCase()} ` }).auth?.userGroups, [ug.toLowerCase(), ug2]);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_USER_GROUPS: `${ug},IT Admins` }), /"IT Admins" is not the object id of a group, a GUID/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_USER_GROUPS: Array(21).fill(ug).join(',') }), /at most 20 groups/);
  assert.throws(() => loadConfig({ ...entra, RECIPIENTS_USER_GROUPS: ug }), /ENTRA_GRAPH_ENABLE=true/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_USER_GROUPS: 'IT Admins' }), /GUID/);
  assert.throws(() => loadConfig({ ...entra, ENTRA_GRAPH_ENABLE: 'true', RECIPIENTS_MODE: 'off', RECIPIENTS_USER_GROUPS: ug }), /RECIPIENTS_MODE=optional/);
  const o = loadConfig({
    AUTH_PROVIDER: 'oidc',
    BASE_URL: 'http://localhost:3000',
    OIDC_ISSUER: 'http://localhost:8080/default',
    OIDC_CLIENT_ID: 'vanishly',
    OIDC_CLIENT_SECRET: 'change-me',
    AUTH_SECRET: 'y'.repeat(32),
    RECIPIENTS_GROUPS: 'Ops=ops',
  }).auth;
  assert.equal(o?.issuer, 'http://localhost:8080/default');
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'oidc', BASE_URL: 'https://a.example.com', OIDC_ISSUER: 'https://x.example.com', OIDC_CLIENT_ID: 'v', OIDC_CLIENT_SECRET: 's', AUTH_SECRET: 'z'.repeat(32), ENTRA_GRAPH_ENABLE: 'true' }), /does not apply/);
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'oidc', BASE_URL: 'https://a.example.com', OIDC_ISSUER: 'https://x.example.com', OIDC_CLIENT_ID: 'v', OIDC_CLIENT_SECRET: 's', AUTH_SECRET: 'z'.repeat(32), RECIPIENTS_USER_GROUPS: 'ops' }), /needs a provider with a directory/);
  assert.throws(() => loadConfig({ AUTH_PROVIDER: 'onelogin' }), /none, entra, oidc, keycloak/);
});

test('sign-in presets: issuer forms, groups claim, directory credentials', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vanishly-dir-'));
  /** @param {string} provider @param {string} issuer @param {Record<string, string>} [more] */
  const cfg = (provider, issuer, more = {}) =>
    /** @type {NonNullable<ReturnType<typeof loadConfig>['auth']>} */ (
      loadConfig({ AUTH_PROVIDER: provider, BASE_URL: 'https://ots.example.com', OIDC_ISSUER: issuer, OIDC_CLIENT_ID: 'vanishly', OIDC_CLIENT_SECRET: 'change-me', AUTH_SECRET: 'z'.repeat(32), ...more }).auth
    );
  // Keycloak: groups claim, directory with the sign-in client, group path or id.
  const kc = cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', RECIPIENTS_USER_GROUPS: '/staff', RECIPIENTS_GROUPS: '*' });
  assert.equal(kc.groupsClaim, 'groups');
  assert.deepEqual(kc.userGroups, ['/staff']);
  assert.deepEqual(cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', RECIPIENTS_USER_GROUPS: '/staff,/staff/finance' }).userGroups, ['/staff', '/staff/finance']);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', RECIPIENTS_USER_GROUPS: '/staff,finance' }), /"finance" is not the path of a group/);
  assert.equal(kc.directory?.clientId, '');
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/auth'), /issuer of keycloak/);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { RECIPIENTS_USER_GROUPS: '/staff' }), /DIRECTORY_ENABLE=true/);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', RECIPIENTS_USER_GROUPS: 'staff' }), /path of a group/);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', DIRECTORY_CLIENT_ID: 'search' }), /go together/);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_URL: 'https://x.example.com' }), /needs DIRECTORY_ENABLE=true/);
  assert.throws(() => cfg('keycloak', 'https://sso.example.com/realms/main', { DIRECTORY_ENABLE: 'true', DIRECTORY_API_TOKEN: 'change-me-token' }), /does not apply/);
  // Okta: API token; group names with spaces.
  const okta = cfg('okta', 'https://example.okta.com/oauth2/default', { DIRECTORY_ENABLE: 'true', DIRECTORY_API_TOKEN: 'change-me-token', RECIPIENTS_GROUPS: 'IT=IT Admins' });
  assert.deepEqual(okta.groups.list, [{ name: 'IT', id: 'IT Admins' }]);
  assert.throws(() => cfg('okta', 'https://example.okta.com', { DIRECTORY_ENABLE: 'true' }), /DIRECTORY_API_TOKEN/);
  // Auth0 and JumpCloud keep the trailing slash of their issuer; Auth0 has no groups claim by default.
  assert.equal(cfg('auth0', 'https://example.eu.auth0.com/').issuer, 'https://example.eu.auth0.com/');
  assert.equal(cfg('jumpcloud', 'https://oauth.id.jumpcloud.com').issuer, 'https://oauth.id.jumpcloud.com/');
  assert.throws(() => cfg('auth0', 'https://example.eu.auth0.com/', { RECIPIENTS_GROUPS: 'Ops=ops' }), /OIDC_GROUPS_CLAIM/);
  assert.equal(cfg('auth0', 'https://example.eu.auth0.com/', { RECIPIENTS_GROUPS: 'Ops=ops', OIDC_GROUPS_CLAIM: 'https://ots.example.com/groups' }).groupsClaim, 'https://ots.example.com/groups');
  assert.throws(() => cfg('auth0', 'https://example.eu.auth0.com/', { DIRECTORY_ENABLE: 'true', RECIPIENTS_GROUPS: '*' }), /not available with AUTH_PROVIDER=auth0/);
  // Google: the Workspace domain is required; groups only through the directory.
  assert.throws(() => cfg('google', 'https://accounts.google.com'), /AUTH_ALLOWED_DOMAINS is required/);
  const gOk = { AUTH_ALLOWED_DOMAINS: 'example.com' };
  assert.equal(cfg('google', 'https://accounts.google.com', gOk).groupsClaim, '');
  assert.throws(() => cfg('google', 'https://accounts.google.com', { ...gOk, RECIPIENTS_GROUPS: 'Ops=ops@example.com' }), /Google puts no groups/);
  assert.throws(() => cfg('google', 'https://accounts.google.com', { ...gOk, DIRECTORY_ENABLE: 'true' }), /DIRECTORY_GOOGLE_CREDENTIALS_FILE/);
  const key = join(dir, 'sa.json');
  writeFileSync(key, JSON.stringify({ type: 'service_account', client_email: 'vanishly@example.iam.gserviceaccount.com', private_key: 'change-me', private_key_id: 'k1' }));
  const goo = cfg('google', 'https://accounts.google.com', { ...gOk, DIRECTORY_ENABLE: 'true', DIRECTORY_GOOGLE_CREDENTIALS_FILE: key, DIRECTORY_GOOGLE_ADMIN: 'Admin@Example.com', RECIPIENTS_GROUPS: 'Ops=Ops@Example.com', RECIPIENTS_USER_GROUPS: 'Staff@Example.com' });
  assert.deepEqual(goo.groups.list, [{ name: 'Ops', id: 'ops@example.com' }]);
  assert.deepEqual(goo.userGroups, ['staff@example.com']);
  assert.equal(goo.directory?.google?.admin, 'admin@example.com');
  writeFileSync(join(dir, 'bad.json'), '{"type":"authorized_user"}');
  assert.throws(() => cfg('google', 'https://accounts.google.com', { ...gOk, DIRECTORY_ENABLE: 'true', DIRECTORY_GOOGLE_CREDENTIALS_FILE: join(dir, 'bad.json'), DIRECTORY_GOOGLE_ADMIN: 'a@example.com' }), /service account/);
  assert.throws(() => cfg('google', 'https://evil.example.com', gOk), /issuer of google/);
  // Ping: environment id in the issuer.
  assert.throws(() => cfg('ping', 'https://auth.pingone.eu/as'), /issuer of ping/);
  assert.equal(cfg('ping', 'https://auth.pingone.eu/11111111-2222-3333-4444-555555555555/as').groupsClaim, 'groups');
  // Cognito: cognito:groups; AWS credentials from the usual variables.
  const iss = 'https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_AbC123';
  assert.equal(cfg('cognito', iss).groupsClaim, 'cognito:groups');
  assert.throws(() => cfg('cognito', iss, { DIRECTORY_ENABLE: 'true' }), /AWS credentials/);
  const cog = cfg('cognito', iss, { DIRECTORY_ENABLE: 'true', AWS_ACCESS_KEY_ID: 'AKIAEXAMPLE', AWS_SECRET_ACCESS_KEY: 'change-me' });
  assert.deepEqual([cog.directory?.aws?.region, cog.directory?.aws?.pool], ['eu-central-1', 'eu-central-1_AbC123']);
  // Generic OIDC has no directory; Entra keeps ENTRA_GRAPH_ENABLE.
  assert.throws(() => cfg('oidc', 'https://x.example.com', { DIRECTORY_ENABLE: 'true' }), /not oidc/);
  assert.throws(
    () => loadConfig({ AUTH_PROVIDER: 'entra', BASE_URL: 'https://a.example.com', ENTRA_TENANT_ID: '11111111-2222-3333-4444-555555555555', ENTRA_CLIENT_ID: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', ENTRA_CLIENT_SECRET: 's', AUTH_SECRET: 'z'.repeat(32), DIRECTORY_ENABLE: 'true' }),
    /uses ENTRA_GRAPH_ENABLE/,
  );
  assert.throws(() => cfg('okta', 'https://example.okta.com', { AUTH_ALLOWED_DOMAINS: 'not a domain' }), /AUTH_ALLOWED_DOMAINS/);
});

test('external Redis: REDIS_URL_FILE and REDIS_TLS_CA_FILE', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vanishly-redis-'));
  const urlFile = join(dir, 'url');
  writeFileSync(urlFile, 'rediss://app:change-me@redis.example.com:6380/2\n');
  assert.equal(loadConfig({ REDIS_URL_FILE: urlFile }).redisUrl, 'rediss://app:change-me@redis.example.com:6380/2');
  assert.equal(loadConfig({ REDIS_URL: 'redis://user:change-me@10.0.0.5:6379/1' }).redisUrl, 'redis://user:change-me@10.0.0.5:6379/1');
  assert.throws(() => loadConfig({ REDIS_URL: 'redis://a:6379', REDIS_URL_FILE: urlFile }), /REDIS_URL and REDIS_URL_FILE are both set/);
  assert.throws(() => loadConfig({ REDIS_URL_FILE: join(dir, 'missing') }), /REDIS_URL_FILE: cannot read/);
  writeFileSync(join(dir, 'bad'), 'localhost:6379');
  assert.throws(() => loadConfig({ REDIS_URL_FILE: join(dir, 'bad') }), /REDIS_URL: must look like/);
  const ca = join(dir, 'ca.pem');
  writeFileSync(ca, '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n');
  assert.match(loadConfig({ REDIS_URL: 'rediss://redis.example.com:6380', REDIS_TLS_CA_FILE: ca }).redisTlsCa, /BEGIN CERTIFICATE/);
  assert.equal(loadConfig({}).redisTlsCa, '');
  assert.throws(() => loadConfig({ REDIS_URL: 'redis://redis.example.com:6379', REDIS_TLS_CA_FILE: ca }), /REDIS_TLS_CA_FILE needs a rediss:\/\//);
  assert.throws(() => loadConfig({ REDIS_URL: 'rediss://r:6380', REDIS_TLS_CA_FILE: join(dir, 'nope.pem') }), /REDIS_TLS_CA_FILE: cannot read/);
  assert.throws(() => loadConfig({ REDIS_URL: 'rediss://r:6380', REDIS_TLS_CA_FILE: urlFile }), /no PEM certificate/);
});

test('HTTPS in the container: TLS_CERT_FILE and TLS_KEY_FILE', () => {
  assert.equal(loadConfig({}).tls, null);
  const a = makeCertificate();
  const both = { TLS_CERT_FILE: a.cert, TLS_KEY_FILE: a.key };
  const tls = /** @type {NonNullable<ReturnType<typeof loadConfig>['tls']>} */ (loadConfig(both).tls);
  assert.equal(tls.certFile, a.cert);
  // Defaults: TLS 1.2 and 1.3, ECDHE + AEAD suites, post-quantum key exchange first.
  assert.deepEqual(tls.options, {
    cert: a.pem, key: readFileSync(a.key, 'utf8'), minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', honorCipherOrder: true,
    ciphers: TLS_CIPHERS_DEFAULT, ecdhCurve: 'X25519MLKEM768:X25519:secp256r1:secp384r1',
  });
  for (const suite of TLS_CIPHERS_DEFAULT.split(':')) assert.match(suite, /^ECDHE-(ECDSA|RSA)-(AES(128|256)-GCM-SHA(256|384)|CHACHA20-POLY1305)$/);
  assert.throws(() => loadConfig({ TLS_CERT_FILE: a.cert }), /TLS_CERT_FILE and TLS_KEY_FILE must be set together/);
  assert.throws(() => loadConfig({ TLS_KEY_FILE: a.key }), /must be set together/);
  assert.throws(() => loadConfig({ TLS_CERT_FILE: join(tmpdir(), 'vanishly-missing.pem'), TLS_KEY_FILE: a.key }), /TLS_CERT_FILE: cannot read .*vanishly-missing\.pem \(ENOENT\)/);
  assert.throws(() => loadConfig({ TLS_CERT_FILE: a.key, TLS_KEY_FILE: a.key }), /holds no PEM certificate/);
  assert.throws(() => loadConfig({ TLS_CERT_FILE: a.cert, TLS_KEY_FILE: a.cert }), /holds no PEM private key/);
  // The key of another certificate: a clear error that shows no key material.
  const b = makeCertificate();
  const err = /** @type {Error} */ (catchError(() => loadConfig({ TLS_CERT_FILE: a.cert, TLS_KEY_FILE: b.key })));
  assert.match(err.message, /do not work together \(.*key values mismatch\)/);
  assert.ok(!err.message.includes('PRIVATE KEY') && !err.message.includes(readFileSync(b.key, 'utf8').split('\n')[1]));
});

test('HTTPS in the container: TLS_CA_FILE, TLS_DH_PARAM_FILE, TLS_KEY_PASSPHRASE_FILE, TLS_MIN_VERSION, TLS_CIPHERS', () => {
  const a = makeCertificate();
  const both = { TLS_CERT_FILE: a.cert, TLS_KEY_FILE: a.key };
  const dir = mkdtempSync(join(tmpdir(), 'vanishly-tls-'));
  const f = (/** @type {string} */ name) => join(dir, name);
  const options = (/** @type {Record<string, string>} */ env) => /** @type {any} */ (loadConfig(env).tls).options;
  // Each needs TLS_CERT_FILE and TLS_KEY_FILE.
  for (const [name, value] of [['TLS_CA_FILE', a.cert], ['TLS_DH_PARAM_FILE', a.cert], ['TLS_KEY_PASSPHRASE_FILE', a.cert], ['TLS_MIN_VERSION', 'TLSv1.3'], ['TLS_CIPHERS', 'ECDHE+AESGCM'], ['TLS_GROUPS', 'X25519']]) {
    assert.throws(() => loadConfig({ [name]: value }), new RegExp(`${name} needs TLS_CERT_FILE and TLS_KEY_FILE`));
  }
  // TLS_CA_FILE: a PEM certificate (bundle).
  assert.equal(options({ ...both, TLS_CA_FILE: a.cert }).ca, a.pem);
  assert.throws(() => loadConfig({ ...both, TLS_CA_FILE: a.key }), /TLS_CA_FILE: .* holds no PEM certificate/);
  assert.throws(() => loadConfig({ ...both, TLS_CA_FILE: f('missing.pem') }), /TLS_CA_FILE: cannot read/);
  // TLS_DH_PARAM_FILE: PEM DH parameters (an RFC 7919 group here).
  execFileSync('openssl', ['genpkey', '-genparam', '-algorithm', 'DH', '-pkeyopt', 'group:ffdhe2048', '-out', f('dh.pem')]);
  assert.match(options({ ...both, TLS_DH_PARAM_FILE: f('dh.pem') }).dhparam, /BEGIN DH PARAMETERS/);
  assert.throws(() => loadConfig({ ...both, TLS_DH_PARAM_FILE: a.cert }), /TLS_DH_PARAM_FILE: .* holds no PEM DH parameters/);
  // TLS_KEY_PASSPHRASE_FILE: the first line, for an encrypted key; a wrong one is named, not shown.
  execFileSync('openssl', ['pkey', '-in', a.key, '-aes256', '-passout', 'pass:change-me-test', '-out', f('enc.key')]);
  writeFileSync(f('pass'), 'change-me-test\n');
  writeFileSync(f('wrong'), 'change-me-wrong\n');
  const enc = { TLS_CERT_FILE: a.cert, TLS_KEY_FILE: f('enc.key') };
  assert.equal(options({ ...enc, TLS_KEY_PASSPHRASE_FILE: f('pass') }).passphrase, 'change-me-test');
  assert.throws(() => loadConfig(enc), /TLS_KEY_FILE: .* is encrypted: set TLS_KEY_PASSPHRASE_FILE/);
  const err = /** @type {Error} */ (catchError(() => loadConfig({ ...enc, TLS_KEY_PASSPHRASE_FILE: f('wrong') })));
  assert.match(err.message, /bad decrypt/);
  assert.ok(!err.message.includes('change-me-wrong'));
  // TLS_MIN_VERSION: TLSv1.2 (default) or TLSv1.3.
  assert.equal(options({ ...both, TLS_MIN_VERSION: 'TLSv1.3' }).minVersion, 'TLSv1.3');
  for (const v of ['TLSv1.1', 'tlsv1.3', '1.3']) assert.throws(() => loadConfig({ ...both, TLS_MIN_VERSION: v }), /TLS_MIN_VERSION: TLSv1\.2 or TLSv1\.3/);
  // TLS_CIPHERS: an OpenSSL list, checked by OpenSSL.
  assert.equal(options({ ...both, TLS_CIPHERS: 'ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL' }).ciphers, 'ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL');
  assert.throws(() => loadConfig({ ...both, TLS_CIPHERS: 'NO-SUCH-CIPHER' }), /no cipher match/);
  assert.throws(() => loadConfig({ ...both, TLS_CIPHERS: 'ECDHE AESGCM;x' }), /TLS_CIPHERS: an OpenSSL cipher list/);
  // TLS_GROUPS: key exchange groups OpenSSL knows.
  assert.equal(options({ ...both, TLS_GROUPS: 'X25519:secp384r1' }).ecdhCurve, 'X25519:secp384r1');
  assert.throws(() => loadConfig({ ...both, TLS_GROUPS: 'X25519:no-such-group' }), /TLS_GROUPS: .* has a group this OpenSSL does not know/);
  assert.throws(() => loadConfig({ ...both, TLS_GROUPS: 'X25519,P-256' }), /TLS_GROUPS: key exchange groups separated by :/);
});

/** @param {() => unknown} fn */
function catchError(fn) {
  try {
    fn();
  } catch (err) {
    return err;
  }
  throw new Error('no error');
}

// AUTH_PROVIDER=local: Vanishly's own accounts.
const LOCAL = { BASE_URL: 'https://ots.example.com', AUTH_PROVIDER: 'local', AUTH_SECRET: 'x'.repeat(40), LOCAL_ADMIN_USERNAME: 'Admin@Example.com', LOCAL_ADMIN_PASSWORD: 'change-me-long-pw' };

test('AUTH_PROVIDER=local: a valid setup, the first admin, password rules', () => {
  const c = loadConfig(LOCAL);
  assert.equal(c.auth?.provider, 'local');
  assert.deepEqual(c.auth?.local, { adminUser: 'admin@example.com', adminPassword: 'change-me-long-pw', minLength: 12, attempts: 5 });
  assert.equal(c.auth?.admin.any, true, 'admins come from the accounts');
  assert.equal(c.auth?.logout, 'local');
  assert.equal(c.auth?.clientSecret, '');
  // Without the first admin the settings are fine; the start checks the store (src/users.js).
  assert.equal(loadConfig({ ...LOCAL, LOCAL_ADMIN_USERNAME: '', LOCAL_ADMIN_PASSWORD: '' }).auth?.local?.adminUser, '');
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_ADMIN_PASSWORD: '' }), /LOCAL_ADMIN_USERNAME and LOCAL_ADMIN_PASSWORD .* go together/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_ADMIN_USERNAME: '' }), /go together/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_ADMIN_USERNAME: 'admin' }), /LOCAL_ADMIN_USERNAME: an e-mail address/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_ADMIN_PASSWORD: 'short' }), /LOCAL_ADMIN_PASSWORD: 12 to 1024/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_PASSWORD_MIN_LENGTH: '20' }), /LOCAL_ADMIN_PASSWORD: 20 to 1024/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_PASSWORD_MIN_LENGTH: '7' }), /LOCAL_PASSWORD_MIN_LENGTH/);
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_LOGIN_ATTEMPTS: '0' }), /LOCAL_LOGIN_ATTEMPTS/);
  const file = join(mkdtempSync(join(tmpdir(), 'vanishly-')), 'pw');
  writeFileSync(file, 'change-me-from-a-file\n');
  assert.equal(loadConfig({ ...LOCAL, LOCAL_ADMIN_PASSWORD: '', LOCAL_ADMIN_PASSWORD_FILE: file }).auth?.local?.adminPassword, 'change-me-from-a-file');
  assert.throws(() => loadConfig({ ...LOCAL, LOCAL_ADMIN_PASSWORD_FILE: file }), /both set/);
  // Required as with every provider.
  assert.throws(() => loadConfig({ ...LOCAL, AUTH_SECRET: '' }), /AUTH_SECRET: at least 32/);
  assert.throws(() => loadConfig({ ...LOCAL, BASE_URL: '' }), /BASE_URL is required with AUTH_PROVIDER=local/);
  // Groups of the accounts: listed groups and ADMIN_GROUPS work without a claim; no group search.
  assert.deepEqual(loadConfig({ ...LOCAL, RECIPIENTS_GROUPS: 'IT=it', ADMIN_GROUPS: 'ops' }).auth?.groups.list, [{ name: 'IT', id: 'it' }]);
  assert.throws(() => loadConfig({ ...LOCAL, RECIPIENTS_GROUPS: '*' }), /RECIPIENTS_GROUPS=\* is not available with AUTH_PROVIDER=local/);
});

test('AUTH_PROVIDER=local: every setting of the OpenID Connect providers stops the start, naming both', () => {
  const oidcOnly = [...SETTINGS.filter((k) => /^(ENTRA|OIDC|DIRECTORY)_/.test(k)), 'AUTH_ALLOWED_DOMAINS', 'AUTH_LOGOUT', 'AUTH_AUTO_LOGIN_ENABLE', 'AUTH_API_AUDIENCE', 'RECIPIENTS_USER_GROUPS', 'RECIPIENTS_DIRECTORY_ONLY', 'RESPONSIBLE_DIRECTORY_ONLY'];
  assert.ok(oidcOnly.length > 25);
  for (const k of oidcOnly) assert.throws(() => loadConfig({ ...LOCAL, [k]: 'x' }), new RegExp(`^Error: ${k} does not apply to AUTH_PROVIDER=local`), k);
});

test('LOCAL_* settings without AUTH_PROVIDER=local stop the start', () => {
  const kc = envFile('docker-compose/keycloak/.env.example');
  for (const k of SETTINGS.filter((s) => s.startsWith('LOCAL_'))) {
    assert.throws(() => loadConfig({ [k]: '12' }), new RegExp(`${k} needs AUTH_PROVIDER=local$`), k);
    assert.throws(() => loadConfig({ ...kc, [k]: '12' }), new RegExp(`${k} does not apply to AUTH_PROVIDER=keycloak`), k);
  }
});

test('the local Compose example starts once the first admin is in', () => {
  const env = envFile('docker-compose/local/.env.example');
  assert.throws(() => loadConfig(env), /AUTH_SECRET/);
  const c = loadConfig({ ...env, AUTH_SECRET: 'x'.repeat(40), LOCAL_ADMIN_PASSWORD: 'change-me-long-pw' });
  assert.equal(c.auth?.provider, 'local');
  assert.equal(c.auth?.local?.adminUser, 'admin@example.com');
});

test('contradictory combinations stop the start, naming both settings', () => {
  const kc = { ...envFile('docker-compose/keycloak/.env.example'), AUDIT_LOG_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'true', ADMIN_USERS: 'admin@example.com' };
  /** @type {[Record<string, string>, RegExp][]} */
  const bad = [
    [{ API_TOKEN_ENABLE: 'true', API_TOKEN_REQUIRED: 'true', AUTH_API_AUDIENCE: 'api://vanishly' }, /AUTH_API_AUDIENCE does not work with API_TOKEN_REQUIRED=true/],
    [{ ADMIN_BURN_ENABLE: 'true', BURN_ENABLE: 'false' }, /ADMIN_BURN_ENABLE=true needs BURN_ENABLE=true/],
    [{ ADMIN_BURN_ENABLE: 'true', RECEIPT_ENABLE: 'false' }, /ADMIN_BURN_ENABLE=true needs BURN_ENABLE=true/],
    [{ ADMIN_BURN_ENABLE: 'true', ADMIN_ENABLE: 'false' }, /ADMIN_BURN_ENABLE=true needs ADMIN_ENABLE=true/],
    [{ ADMIN_BURN_ENABLE: 'true', ADMIN_USERS: '' }, /ADMIN_BURN_ENABLE=true needs admins/],
    [{ ADMIN_BURN_ENABLE: 'true', AUDIT_LOG_REDIS_ENABLE: 'false', AUDIT_LOG_STDOUT_ENABLE: 'true' }, /ADMIN_BURN_ENABLE=true needs AUDIT_LOG_ENABLE=true with AUDIT_LOG_REDIS_ENABLE=true/],
    [{ RECEIPT_SHOW_VIEWER: 'true', RECEIPT_ENABLE: 'false' }, /RECEIPT_SHOW_VIEWER needs RECEIPT_ENABLE=true/],
  ];
  for (const [env, re] of bad) assert.throws(() => loadConfig({ ...kc, ...env }), re, JSON.stringify(env));
  // Each alone, or with its prerequisites, is fine; ADMIN_BURN_ENABLE left empty still switches itself off quietly.
  assert.equal(loadConfig({ ...kc, ADMIN_BURN_ENABLE: 'true' }).auth?.admin.burn, true);
  assert.equal(loadConfig({ ...kc, BURN_ENABLE: 'false' }).auth?.admin.burn, false);
  assert.equal(loadConfig({ ...kc, ADMIN_BURN_ENABLE: 'false', BURN_ENABLE: 'false' }).auth?.admin.burn, false);
  assert.equal(loadConfig({ ...kc, API_TOKEN_ENABLE: 'true', API_TOKEN_REQUIRED: 'true' }).auth?.tokens?.required, true);
  assert.equal(loadConfig({ ...kc, AUTH_API_AUDIENCE: 'api://vanishly' }).auth?.apiAudience, 'api://vanishly');
});

test('MCP_PROTOCOL_VERSIONS and MCP_OAUTH_TOKEN_EXPIRY: checked, ordered, within the limits', () => {
  assert.deepEqual(loadConfig({}).mcpVersions, ['2026-07-28', '2025-11-25', '2025-06-18']);
  assert.deepEqual(loadConfig({ MCP_PROTOCOL_VERSIONS: '2025-06-18, 2026-07-28' }).mcpVersions, ['2026-07-28', '2025-06-18']);
  for (const bad of ['2025-03-26', '2024-11-05', 'latest', ',']) assert.throws(() => loadConfig({ MCP_PROTOCOL_VERSIONS: bad }), /MCP_PROTOCOL_VERSIONS/, bad);
  const signIn = { AUTH_PROVIDER: 'local', AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'https://ots.example.com', API_TOKEN_ENABLE: 'true' };
  assert.equal(loadConfig(signIn).auth?.tokens?.mcpExpiry, '1d');
  assert.equal(loadConfig({ ...signIn, MCP_OAUTH_TOKEN_EXPIRY: '7D' }).auth?.tokens?.mcpExpiry, '7d');
  assert.throws(() => loadConfig({ ...signIn, MCP_OAUTH_TOKEN_EXPIRY: '12h' }), /MCP_OAUTH_TOKEN_EXPIRY/);
  assert.throws(() => loadConfig({ ...signIn, MCP_OAUTH_TOKEN_EXPIRY: '60d', API_TOKEN_MAX_EXPIRY: '30d' }), /MCP_OAUTH_TOKEN_EXPIRY=60d is above API_TOKEN_MAX_EXPIRY=30d/);
});

test('owners of service accounts: switch and rights, checked', () => {
  const signIn = { AUTH_PROVIDER: 'local', AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'https://ots.example.com', API_TOKEN_ENABLE: 'true' };
  assert.deepEqual(loadConfig(signIn).auth?.tokens?.owners, { enabled: true, rights: ['issue', 'rotate', 'revoke', 'edit', 'secrets'], defaultRights: ['issue', 'rotate', 'revoke', 'secrets'], types: ['users', 'groups'], usersFilter: null, groupsFilter: null });
  const of = loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_USERS_FILTER: '@example\\.com$', API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: '^team-' }).auth?.tokens?.owners;
  assert.ok(of?.usersFilter?.test('Bob@EXAMPLE.com') && of.groupsFilter?.test('Team-A') && !of.groupsFilter.test('ops'));
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: '(' }), /API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER: not a regular expression/);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNER_USERS_FILTER: 'x' }), /needs API_SERVICE_ACCOUNT_OWNERS_ENABLE=true/);
  assert.deepEqual(loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_RIGHTS: 'Revoke, issue' }).auth?.tokens?.owners.rights, ['issue', 'revoke']);
  assert.deepEqual(loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_RIGHTS: 'none' }).auth?.tokens?.owners.rights, []);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_RIGHTS: 'issue,delete' }), /API_SERVICE_ACCOUNT_OWNER_RIGHTS: "delete"/);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNER_RIGHTS: 'issue' }), /needs API_SERVICE_ACCOUNT_OWNERS_ENABLE=true/);
  assert.deepEqual(loadConfig(signIn).auth?.tokens?.owners.defaultRights, ['issue', 'rotate', 'revoke', 'secrets']);
  assert.deepEqual(loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: 'none' }).auth?.tokens?.owners.defaultRights, []);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: 'delete' }), /API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: "delete"/);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: 'issue' }), /needs API_SERVICE_ACCOUNT_OWNERS_ENABLE=true/);
  assert.equal(loadConfig({ ...signIn, API_SERVICE_ACCOUNT_ENABLE: 'false' }).auth?.tokens?.owners.enabled, false, 'off without service accounts');
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'true' }), /API_SERVICE_ACCOUNT_OWNERS_ENABLE needs API_SERVICE_ACCOUNT_ENABLE=true/);
  assert.throws(() => loadConfig({ ...signIn, API_TOKEN_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'true' }), /needs API_TOKEN_ENABLE=true/);
  assert.deepEqual(loadConfig(signIn).auth?.tokens?.owners.types, ['users', 'groups'], 'local accounts have groups');
  assert.deepEqual(loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_TYPES: 'Groups' }).auth?.tokens?.owners.types, ['groups']);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNER_TYPES: 'people' }), /API_SERVICE_ACCOUNT_OWNER_TYPES: users, groups or users,groups/);
  assert.throws(() => loadConfig({ ...signIn, API_SERVICE_ACCOUNT_OWNERS_ENABLE: 'false', API_SERVICE_ACCOUNT_OWNER_TYPES: 'users' }), /API_SERVICE_ACCOUNT_OWNER_TYPES needs API_SERVICE_ACCOUNT_OWNERS_ENABLE=true/);
  // Without groups from the sign-in: groups left out, an explicit one is an error.
  const noGroups = { AUTH_PROVIDER: 'auth0', OIDC_ISSUER: 'https://example.eu.auth0.com/', OIDC_CLIENT_ID: 'id', OIDC_CLIENT_SECRET: 's', AUTH_SECRET: 'x'.repeat(40), BASE_URL: 'https://ots.example.com', API_TOKEN_ENABLE: 'true', ADMIN_USERS: 'a@example.com' };
  assert.deepEqual(loadConfig(noGroups).auth?.tokens?.owners.types, ['users']);
  assert.throws(() => loadConfig({ ...noGroups, API_SERVICE_ACCOUNT_OWNER_TYPES: 'users,groups' }), /groups need OIDC_GROUPS_CLAIM/);
});

test('API_TOKEN_PREFIX: vnly_ by default, a letter then letters, digits or _', () => {
  const on = { ...LOCAL, API_TOKEN_ENABLE: 'true' };
  assert.equal(loadConfig(on).auth?.tokens?.prefix, 'vnly_');
  assert.equal(loadConfig({ ...on, API_TOKEN_PREFIX: 'acme_' }).auth?.tokens?.prefix, 'acme_');
  for (const bad of ['_x', '1abc', 'ac-me', 'a b', 'a'.repeat(33)]) assert.throws(() => loadConfig({ ...on, API_TOKEN_PREFIX: bad }), /API_TOKEN_PREFIX/, bad);
  assert.throws(() => loadConfig({ ...LOCAL, API_TOKEN_PREFIX: 'acme_' }), /needs API_TOKEN_ENABLE=true/);
});

test('TZ: IANA names and UTC pass, unset is fine', () => {
  for (const TZ of ['Europe/Berlin', 'UTC', 'America/New_York', '']) assert.doesNotThrow(() => loadConfig({ TZ }), TZ);
});
