// Vanishly - settings from the environment (see .env.example and docs/CONFIG.md).

import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { createSecureContext } from 'node:tls';
import { compareVersions, parseVersion } from './downloads.js';
import { MAX_COUNT, MAX_LENGTH, pwgen } from '../public/js/pwgen.js';

/**
 * @param {string | undefined} v
 * @param {number} def
 * @param {number} min
 * @param {number} max
 */
function int(v, def, min, max) {
  if (v === undefined || v === '') return def;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`invalid number ${JSON.stringify(v)} (allowed ${min}..${max})`);
  }
  return n;
}

/**
 * A switch: true/false (also 1/0, yes/no, on/off); empty = the default.
 * @param {string | undefined} v
 * @param {boolean} def
 */
function flag(v, def) {
  if (v === undefined || v === '') return def;
  if (/^(1|true|yes|on)$/i.test(v)) return true;
  if (/^(0|false|no|off)$/i.test(v)) return false;
  throw new Error(`invalid switch ${JSON.stringify(v)} (true or false)`);
}

/** @param {string | undefined} v */
function trustProxy(v) {
  if (!v || /^(0|false|no|off)$/i.test(v)) return false;
  if (/^\d+$/.test(v)) return Number(v);
  if (/^(1|true|yes|on)$/i.test(v)) return 1;
  // "loopback", "10.0.0.0/8, fd00::/8", passed to express
  for (const part of v.split(/\s*,\s*/)) {
    if (!/^(loopback|linklocal|uniquelocal|[0-9a-f.:]+(\/\d{1,3})?)$/i.test(part)) {
      throw new Error(`"${part}" is no number, IP address, network or loopback/linklocal/uniquelocal`);
    }
  }
  return v;
}

/**
 * "203.0.113.0/24, 2001:db8::/32, 198.51.100.7" to normalized networks;
 * throws on anything else.
 * @param {unknown} v string or list
 * @param {number} [max]
 */
export function parseNetworks(v, max = 20) {
  const parts = Array.isArray(v) ? v : String(v ?? '').split(/[\s,;]+/);
  /** @type {string[]} */
  const out = [];
  for (const raw of parts) {
    if (typeof raw !== 'string') throw new Error('a network must be a string');
    const p = raw.trim();
    if (!p) continue;
    const m = /^([0-9a-fA-F.:]+)(?:\/(\d{1,3}))?$/.exec(p);
    const fam = m ? isIP(m[1]) : 0;
    if (!m || !fam) throw new Error(`"${p.slice(0, 60)}" is no IP address or network (CIDR)`);
    const bits = m[2] === undefined ? (fam === 4 ? 32 : 128) : Number(m[2]);
    if (bits > (fam === 4 ? 32 : 128) || (fam === 4 ? bits < 8 : bits < 16)) throw new Error(`"${p}": prefix length out of range`);
    const n = `${m[1].toLowerCase()}/${bits}`;
    if (!out.includes(n)) out.push(n);
  }
  if (out.length > max) throw new Error(`at most ${max} networks`);
  return out;
}

// Every duration setting reads the same units; m is always minutes, mo months.
const UNIT = /** @type {Record<string, string>} */ ({
  '': 's', s: 's', sec: 's', second: 's', m: 'm', min: 'm', minute: 'm', h: 'h', hour: 'h',
  d: 'd', day: 'd', w: 'w', week: 'w', mo: 'mo', month: 'mo', y: 'y', year: 'y',
});
// Where a fixed length is needed (Redis TTLs), a month is 30 days, a year 365.
const UNITS = /** @type {Record<string, number>} */ ({ s: 1, m: 60, h: 3600, d: 86400, w: 604800, mo: 2592000, y: 31536000 });
const DURATION_HINT = 'a duration like 30s, 15m, 8h, 7d, 2w, 6mo or 1y (also 15 minutes, 6 months; a plain number is seconds)';

/**
 * "15m", "6 months", "3600" to [count, unit] (unit one of UNITS).
 * @param {string} v
 * @returns {[number, string]}
 */
function durationParts(v) {
  const m = /^(\d{1,9})\s*([a-z]*)$/i.exec(String(v ?? '').trim());
  const word = m ? m[2].toLowerCase() : '';
  // Plural words ("days", "mins"); "ms" stays unknown, it is no plural of m.
  const unit = m && (UNIT[word] || (word.length > 2 && word.endsWith('s') ? UNIT[word.slice(0, -1)] : undefined));
  if (!m || !unit) throw new Error(`"${v}" is not ${DURATION_HINT}`);
  return [Number(m[1]), unit];
}

/**
 * One duration ("7d", "6 months", "600") to seconds.
 * @param {string} v
 */
export function parseDuration(v) {
  const [n, unit] = durationParts(v);
  return n * UNITS[unit];
}

/**
 * A list of durations: "1d, 15m,1h 2w" or "30 days, 6 months".
 * @param {string} v
 */
function durationList(v) {
  return v.split(/[,;]|\s+(?=\d)/).map((x) => x.trim()).filter(Boolean);
}

/**
 * A duration setting in seconds; empty = the default.
 * @param {string | undefined} v
 * @param {number} def
 * @param {number} min
 * @param {number} max
 */
function seconds(v, def, min, max) {
  if (v === undefined || v === '') return def;
  const s = parseDuration(v);
  if (s < min || s > max) throw new Error(`"${v}" is out of range (${humanSeconds(min)} to ${humanSeconds(max)})`);
  return s;
}

/** @param {number} s */
function humanSeconds(s) {
  const unit = ['y', 'w', 'd', 'h', 'm'].find((u) => s >= UNITS[u] && s % UNITS[u] === 0) || 's';
  return `${s / UNITS[unit]}${unit}`;
}

/**
 * "5m,1h,1d,7d" (or seconds) to sorted seconds.
 * @param {string} v
 */
export function parseDurations(v) {
  const out = new Set();
  for (const part of durationList(v)) {
    const s = parseDuration(part);
    if (s < 60 || s > 365 * 86400) throw new Error(`"${part}" must be from 1 minute to 1 year`);
    out.add(s);
  }
  if (!out.size) throw new Error('empty');
  return [...out].sort((a, b) => a - b);
}

/**
 * An API token lifetime: "30d" (days), "2w" (weeks, kept as days), "6mo"
 * (calendar months), "1y" (calendar years) or "never". Returns it normalized
 * ("never" also for 0). "6m" is minutes like everywhere else, too short for a
 * token: it is refused with a hint, so an older "6m" (months) does not turn
 * into minutes.
 * @param {string} v
 */
export function parseExpiry(v) {
  const s = String(v ?? '').trim().toLowerCase();
  if (s === 'never' || s === '0') return 'never';
  const hint = `"${v}" is not a lifetime like 30d, 2w, 6mo, 1y or never (d days up to 3660, mo months up to 120, y years up to 10)`;
  let n, unit;
  try {
    [n, unit] = durationParts(s);
  } catch {
    throw new Error(hint);
  }
  if (unit === 'm' && /^\d+\s*m$/.test(s)) throw new Error(`"${v}": m means minutes; write ${n}mo for ${n} months (a token lives at least 1 day)`);
  if (unit === 'w') [n, unit] = [n * 7, 'd'];
  const max = /** @type {Record<string, number>} */ ({ d: 3660, mo: 120, y: 10 });
  if (!max[unit] || n < 1 || n > max[unit]) throw new Error(hint);
  return `${n}${unit}`;
}

/**
 * When a token made at `now` with this lifetime expires (ms); 0 = never.
 * Months and years are calendar ones; the 31st becomes the last day of a
 * shorter month (Jan 31 + 1mo = Feb 28/29).
 * @param {string} opt from parseExpiry
 * @param {number} now
 */
export function expiryAt(opt, now) {
  if (opt === 'never') return 0;
  const [, num, unit] = /^(\d+)(d|mo|y)$/.exec(opt) || [];
  if (!unit) throw new Error(`not a lifetime: ${opt}`);
  const n = Number(num);
  if (unit === 'd') return now + n * 86400000;
  const d = new Date(now);
  const months = d.getUTCMonth() + (unit === 'y' ? 12 * n : n);
  const year = d.getUTCFullYear() + Math.floor(months / 12);
  const month = months % 12;
  const last = new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
  return Date.UTC(year, month, Math.min(d.getUTCDate(), last), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds());
}

/**
 * What an API token may do: create secrets (POST /v1/secrets, /v1/share),
 * read (open/pull them: reveal, /v1/open, meta), status (receipts), burn
 * (destroy a secret by its receipt).
 */
/** DEMO_MODE_ENABLE: the default of DEMO_MODE_SECRET, the text every new secret is replaced with. */
export const DEMO_MODE_SECRET = 'Vanishly demo: this is a test secret.';

export const SCOPES = ['create', 'read', 'status', 'burn'];

/**
 * "create,read" to a checked, ordered list of SCOPES ("none" = empty).
 * @param {string} v
 */
export function parseScopes(v) {
  const list = String(v ?? '').toLowerCase().split(/[\s,+]+/).filter(Boolean);
  if (list.length === 1 && list[0] === 'none') return [];
  for (const s of list) if (!SCOPES.includes(s)) throw new Error(`"${s}" is not one of ${SCOPES.join(', ')} (or none)`);
  return SCOPES.filter((s) => list.includes(s));
}

/** What the owners of a service account may do (API_SERVICE_ACCOUNT_OWNER_RIGHTS). */
export const OWNER_RIGHTS = ['issue', 'rotate', 'revoke', 'edit', 'secrets'];

/** "issue,revoke" (or none) to a checked list in OWNER_RIGHTS order. @param {unknown} v */
export function parseOwnerRights(v) {
  const list = String(v ?? '').toLowerCase().split(/[\s,+]+/).filter(Boolean);
  if (list.length === 1 && list[0] === 'none') return [];
  for (const s of list) if (!OWNER_RIGHTS.includes(s)) throw new Error(`"${s}" is not one of ${OWNER_RIGHTS.join(', ')} (or none)`);
  return OWNER_RIGHTS.filter((s) => list.includes(s));
}

/** The MCP revisions src/mcp.js speaks, newest first. */
export const MCP_VERSIONS = ['2026-07-28', '2025-11-25', '2025-06-18'];

/**
 * MCP_PROTOCOL_VERSIONS: "2026-07-28,2025-06-18" to a checked list, newest
 * first; unset all that src/mcp.js speaks. Older revisions than 2025-06-18
 * are not offered (they had no MCP-Protocol-Version header).
 * @param {string | undefined} v
 */
export function parseMcpVersions(v) {
  if (v === undefined || v === '') return [...MCP_VERSIONS];
  const list = v.split(/[\s,;]+/).filter(Boolean);
  for (const x of list) if (!MCP_VERSIONS.includes(x)) throw new Error(`"${x}" is not one of ${MCP_VERSIONS.join(', ')}`);
  if (!list.length) throw new Error('at least one version');
  return MCP_VERSIONS.filter((x) => list.includes(x));
}

// Lifetimes are compared at this fixed date (a month is not always 30 days).
const EXPIRY_REF = Date.UTC(2001, 0, 1);

/**
 * @template T
 * @param {string} name
 * @param {() => T} fn
 */
function named(name, fn) {
  try {
    return fn();
  } catch (err) {
    throw new Error(`${name}: ${/** @type {Error} */ (err).message}`);
  }
}

/** A *_FILTER setting: a case-insensitive regular expression, or null when unset. @param {Record<string, string | undefined>} env @param {string} name */
function regexSetting(env, name) {
  return named(name, () => {
    const v = env[name] || '';
    if (!v) return null;
    try {
      return new RegExp(v, 'i');
    } catch (err) {
      throw new Error(`not a regular expression: ${/** @type {Error} */ (err).message}`);
    }
  });
}

/**
 * RECEIPT_SHOW_VIEWER: "name", "email" or both; true = both (the default),
 * false/off = none.
 * @param {string | undefined} v
 * @returns {{ name: boolean, email: boolean } | null}
 */
export function viewerFields(v) {
  if (v === undefined || v === '' || /^(1|true|yes|on)$/i.test(v)) return { name: true, email: true };
  if (/^(0|false|no|off|none)$/i.test(v)) return null;
  const list = v.toLowerCase().split(/[\s,;+]+/).filter(Boolean);
  for (const x of list) if (x !== 'name' && x !== 'email') throw new Error(`"${x}" is not one of name, email (or true, false)`);
  return { name: list.includes('name'), email: list.includes('email') };
}

/**
 * The pwgen options (public/js/pwgen.js) of the "Generate specific password" starting values.
 * @param {{ length: number, count: number, classes: string[] | null, pronounceable: boolean, noAmbiguous: boolean, noVowels: boolean, exclude: string }} g
 */
function pwgenOptions(g) {
  const c = g.classes || [];
  return { length: g.length, count: g.count, capitalize: c.includes('upper'), numerals: c.includes('digit'), symbols: c.includes('symbol'), secure: !g.pronounceable, ambiguous: g.noAmbiguous, noVowels: g.noVowels, remove: g.exclude };
}

/**
 * "upper,lower,digit,symbol" (any subset) to a list; "all" = all four.
 * @param {string} v
 */
function classes(v) {
  const all = ['upper', 'lower', 'digit', 'symbol'];
  const list = v.toLowerCase().split(/[\s,;]+/).filter(Boolean);
  if (list.includes('all')) return all;
  for (const c of list) if (!all.includes(c)) throw new Error(`"${c}" is not one of ${all.join(', ')}, all`);
  return all.filter((c) => list.includes(c));
}

// CONFIRM_TEXT_<language code>, e.g. CONFIRM_TEXT_FR, for every language,
// also those added in LANG_TRANSLATIONS_DIR (checked in src/theme.js).
const CONFIRM_TEXT_LANG = /^CONFIRM_TEXT_(?!ANY$)([A-Z]{2,3})$/;

/** @typedef {{ certFile: string, keyFile: string, caFile: string, dhParamFile: string, passphraseFile: string, minVersion: 'TLSv1.2' | 'TLSv1.3', ciphers: string, groups: string }} TlsSettings */

// TLS 1.2 suites by default: ECDHE (forward secrecy) with AEAD only, no CBC,
// RSA key exchange or SHA-1; TLS 1.3 keeps Node.js's three AEAD suites.
export const TLS_CIPHERS_DEFAULT = 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
// Key exchange: hybrid post-quantum ML-KEM first, classic groups for older clients.
export const TLS_GROUPS_DEFAULT = 'X25519MLKEM768:X25519:secp256r1:secp384r1';
const TLS_GROUPS_CLASSIC = 'X25519:secp256r1:secp384r1';

/**
 * The secure context options of the HTTPS server from the TLS_* files, checked
 * as a whole. Errors name the setting and the file, never key material.
 * @param {TlsSettings} t
 */
export function readTls(t) {
  /** @param {string} name @param {string} file */
  const read = (name, file) => {
    try {
      return readFileSync(file, 'utf8');
    } catch (err) {
      throw new Error(`${name}: cannot read ${file} (${/** @type {NodeJS.ErrnoException} */ (err).code || 'error'})`);
    }
  };
  const cert = read('TLS_CERT_FILE', t.certFile);
  const key = read('TLS_KEY_FILE', t.keyFile);
  if (!cert.includes('-----BEGIN CERTIFICATE-----')) throw new Error(`TLS_CERT_FILE: ${t.certFile} holds no PEM certificate`);
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(key)) throw new Error(`TLS_KEY_FILE: ${t.keyFile} holds no PEM private key`);
  /** @type {import('node:tls').SecureContextOptions} */
  const opts = { cert, key, minVersion: t.minVersion, maxVersion: 'TLSv1.3', ciphers: t.ciphers, honorCipherOrder: true, ecdhCurve: t.groups };
  if (t.passphraseFile) {
    // The first line, like the other *_FILE settings; never logged.
    opts.passphrase = read('TLS_KEY_PASSPHRASE_FILE', t.passphraseFile).split(/\r?\n/)[0];
  } else if (key.includes('ENCRYPTED')) {
    throw new Error(`TLS_KEY_FILE: ${t.keyFile} is encrypted: set TLS_KEY_PASSPHRASE_FILE`);
  }
  if (t.caFile) {
    opts.ca = read('TLS_CA_FILE', t.caFile);
    if (!opts.ca.includes('-----BEGIN CERTIFICATE-----')) throw new Error(`TLS_CA_FILE: ${t.caFile} holds no PEM certificate`);
  }
  if (t.dhParamFile) {
    opts.dhparam = read('TLS_DH_PARAM_FILE', t.dhParamFile);
    if (!opts.dhparam.includes('-----BEGIN DH PARAMETERS-----')) throw new Error(`TLS_DH_PARAM_FILE: ${t.dhParamFile} holds no PEM DH parameters`);
  }
  try {
    createSecureContext(opts);
  } catch (err) {
    // OpenSSL names the problem (key values mismatch, bad decrypt, no cipher match, dh key too small).
    throw new Error(`TLS_CERT_FILE/TLS_KEY_FILE: the certificate, key and TLS_* options do not work together (${/** @type {Error} */ (err).message})`);
  }
  return opts;
}

// Every setting this app reads. A name one or two letters off one of these
// is a typo (VEIWS_ENABLE) and stops the start, like any invalid value.
export const SETTINGS = [
  'PORT', 'HOST', 'TLS_CERT_FILE', 'TLS_KEY_FILE', 'TLS_KEY_PASSPHRASE_FILE', 'TLS_CA_FILE', 'TLS_DH_PARAM_FILE', 'TLS_MIN_VERSION', 'TLS_CIPHERS', 'TLS_GROUPS', 'BASE_URL', 'REDIS_URL', 'REDIS_URL_FILE', 'REDIS_TLS_CA_FILE', 'REDIS_PREFIX', 'TRUST_PROXY', 'HSTS_ENABLE',
  'SITE_NAME', 'TEMPLATE', 'TEMPLATE_DIR', 'LANG_TRANSLATIONS_DIR', 'LANG_AVAILABLE', 'LANG_DEFAULT', 'THEME_DEFAULT_MODE',
  'TTL_OPTIONS', 'TTL_DEFAULT', 'TTL_MAX', 'VIEWS_MAX', 'SECRET_MAX_CHARS', 'SECRET_MIN_CHARS',
  'PASSPHRASE_MIN_LENGTH', 'PASSPHRASE_COMPLEXITY', 'PASSPHRASE_REQUIRED', 'PASSPHRASE_ATTEMPTS',
  'CONFIRM_CHECKBOX_ENABLE', 'CONFIRM_TEXT', 'CONFIRM_TEXT_EN', 'CONFIRM_TEXT_DE',
  'GENERATOR_LENGTH', 'GENERATOR_COMPLEXITY',
  'GENERATOR_EXTENDED_LENGTH', 'GENERATOR_EXTENDED_COUNT', 'GENERATOR_EXTENDED_COMPLEXITY', 'GENERATOR_EXTENDED_PRONOUNCEABLE',
  'GENERATOR_EXTENDED_NO_AMBIGUOUS', 'GENERATOR_EXTENDED_NO_VOWELS', 'GENERATOR_EXTENDED_EXCLUDE', 'RECEIPT_KEEP',
  'RATE_LIMIT_CREATE', 'RATE_LIMIT_READ', 'RATE_LIMIT_WINDOW', 'RATE_LIMIT_KEY', 'RATE_LIMIT_KEY_FILE',
  'CREATE_ALLOWED_IPS', 'CREATE_DENIED_IPS', 'READ_ALLOWED_IPS', 'READ_DENIED_IPS', 'ADMIN_ALLOWED_IPS', 'ADMIN_DENIED_IPS',
  'ACCESS_LOG_ENABLE', 'ACCESS_LOG_FORMAT', 'TZ',
  'API_ENABLE', 'MCP_ENABLE', 'MCP_OAUTH_ENABLE', 'MCP_PROTOCOL_VERSIONS', 'MCP_OAUTH_TOKEN_EXPIRY', 'API_DOCS_ENABLE', 'API_LINK_ENABLE', 'API_SERVER_CREATE_ENABLE', 'API_SERVER_OPEN_ENABLE', 'MCP_SERVER_CREATE_ENABLE', 'MCP_SERVER_OPEN_ENABLE',
  'API_SECRET_META_ENABLE', 'API_CONFIG_ENABLE', 'API_ME_ENABLE',
  'API_CREATE_ENABLE', 'API_REVEAL_ENABLE', 'API_RECEIPT_ENABLE', 'API_INDEX_ENABLE',
  'RESPONSIBLE_MODE', 'RECEIPT_ACCESS',
  'PASSPHRASE_ENABLE', 'VIEWS_ENABLE', 'RECEIPT_ENABLE', 'BURN_ENABLE', 'RECEIPT_VIEW_LOG_ENABLE',
  'RECEIPT_SHARE_LINK_ENABLE', 'GENERATOR_ENABLE', 'GENERATOR_EXTENDED_ENABLE', 'LANG_SWITCH_ENABLE', 'THEME_TOGGLE_ENABLE',
  'GITHUB_LINK_ENABLE', 'DOCS_ENABLE', 'DOCS_URL', 'DEMO_MODE_ENABLE', 'DEMO_MODE_SECRET', 'VANISHLY_VERSION', 'DOWNLOADS_ENABLE', 'DOWNLOADS_LINK_ENABLE', 'CLIENT_MIN_VERSION', 'CLIENT_MIN_VERSION_BUILTIN_ENABLE', 'CLIENT_RECOMMENDED_VERSION',
  'AUDIT_LOG_ENABLE', 'AUDIT_LOG_FORMAT', 'AUDIT_LOG_PRETTY', 'AUDIT_LOG_FILE', 'AUDIT_LOG_FSYNC', 'AUDIT_LOG_STDOUT_ENABLE',
  'AUDIT_LOG_REDIS_ENABLE', 'AUDIT_LOG_REDIS_MAXLEN', 'AUDIT_LOG_HMAC_KEY', 'AUDIT_LOG_HMAC_KEY_FILE', 'AUDIT_LOG_FAIL',
  'AUDIT_LOG_IP', 'AUDIT_LOG_USER_AGENT', 'AUDIT_LOG_INSTANCE', 'AUDIT_LOG_CHECKPOINT', 'AUDIT_LOG_SYSLOG',
  'AUDIT_LOG_SYSLOG_CA_FILE', 'AUDIT_LOG_OTLP_URL', 'AUDIT_LOG_OTLP_HEADERS', 'AUDIT_LOG_OTLP_HEADERS_FILE',
  'AUDIT_LOG_WEBHOOK_URL', 'AUDIT_LOG_WEBHOOK_AUTH', 'AUDIT_LOG_WEBHOOK_AUTH_FILE', 'AUDIT_LOG_WEBHOOK_FORMAT',
  'AUDIT_COMMENT_MODE', 'AUDIT_COMMENT_MAX',
  'AUTH_PROVIDER', 'ENTRA_TENANT_ID', 'ENTRA_CLIENT_ID', 'ENTRA_CLIENT_SECRET', 'ENTRA_CLIENT_SECRET_FILE',
  'ENTRA_CLIENT_CERTIFICATE_FILE', 'ENTRA_CLIENT_KEY_FILE',
  'ENTRA_AUTHORITY', 'ENTRA_GRAPH_ENABLE', 'ENTRA_GRAPH_URL', 'ENTRA_SHOW_ADDRESS', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET',
  'OIDC_CLIENT_SECRET_FILE', 'OIDC_SCOPES', 'OIDC_GROUPS_CLAIM', 'AUTH_ALLOWED_DOMAINS', 'DIRECTORY_ENABLE', 'DIRECTORY_URL',
  'DIRECTORY_CLIENT_ID', 'DIRECTORY_CLIENT_SECRET', 'DIRECTORY_CLIENT_SECRET_FILE', 'DIRECTORY_API_TOKEN',
  'DIRECTORY_API_TOKEN_FILE', 'DIRECTORY_GOOGLE_CREDENTIALS_FILE', 'DIRECTORY_GOOGLE_ADMIN',
  'LOCAL_ADMIN_USERNAME', 'LOCAL_ADMIN_PASSWORD', 'LOCAL_ADMIN_PASSWORD_FILE', 'LOCAL_PASSWORD_MIN_LENGTH', 'LOCAL_LOGIN_ATTEMPTS', 'AUTH_SECRET', 'AUTH_SECRET_FILE', 'AUTH_SESSION_TTL', 'AUTH_SESSION_IDLE', 'AUTH_LOGOUT', 'AUTH_AUTO_LOGIN_ENABLE', 'AUTH_CREATE', 'AUTH_API_AUDIENCE', 'RECIPIENTS_MODE', 'RECIPIENTS_OPEN_ENABLE', 'RECIPIENTS_MAX', 'RECIPIENTS_GROUPS', 'RECIPIENTS_GROUPS_FILTER',
  'RESPONSIBLE_OPEN_ENABLE', 'RESPONSIBLE_USERS_FILTER', 'RESPONSIBLE_GROUPS_FILTER', 'RESPONSIBLE_DIRECTORY_ONLY',
  'RECIPIENTS_USER_GROUPS', 'RECIPIENTS_DOMAINS', 'RECIPIENTS_DIRECTORY_ONLY', 'RECEIPT_SHOW_VIEWER',
  'ADMIN_USERS', 'ADMIN_GROUPS', 'ADMIN_AUDIT_VIEW_ENABLE', 'ADMIN_BURN_ENABLE',
  'API_TOKEN_ENABLE', 'API_TOKEN_REQUIRED', 'API_TOKEN_USERS', 'API_TOKEN_GROUPS', 'API_TOKEN_IP_BINDING',
  'API_TOKEN_EXPIRY_OPTIONS', 'API_TOKEN_DEFAULT_EXPIRY', 'API_TOKEN_MAX_EXPIRY', 'API_TOKEN_MAX_PER_USER',
  'API_TOKEN_RATE_LIMIT', 'API_TOKEN_PREFIX', 'API_TOKEN_COMMENT', 'API_TOKEN_ALLOWED_SCOPES', 'API_TOKEN_DEFAULT_SCOPES',
  'API_TOKEN_SCOPES_BY_GROUP', 'API_TOKEN_ADMIN_POLICY_ENABLE', 'API_SERVICE_ACCOUNT_ENABLE', 'API_SERVICE_ACCOUNT_OWNERS_ENABLE', 'API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE', 'API_SERVICE_ACCOUNT_OWNER_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_TYPES', 'API_SERVICE_ACCOUNT_OWNER_USERS_FILTER', 'API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER', 'API_ADMIN_TOKEN_ENABLE',
  'API_ADMIN_TOKEN_REQUIRE_IP', 'API_ADMIN_TOKEN_MAX_EXPIRY', 'API_ADMIN_TOKEN_CAN_ISSUE_ADMIN', 'API_ADMIN_COMMENT', 'ADMIN_ENABLE', 'MY_SECRETS_ENABLE', 'MY_SECRETS_DETAILS_ENABLE',
];
const AUTH_SETTINGS = SETTINGS.slice(SETTINGS.indexOf('ENTRA_TENANT_ID'));
/**
 * Edit distance (insert, delete, replace, swap of two neighbours).
 * @param {string} a
 * @param {string} b
 */
function distance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * A secret value: NAME, or the first line of the file in NAME_FILE (Docker secrets).
 * @param {NodeJS.ProcessEnv} env
 * @param {string} name
 */
function secretValue(env, name) {
  const file = env[`${name}_FILE`];
  if (env[name] && file) throw new Error(`${name} and ${name}_FILE are both set; use one`);
  if (!file) return env[name] || '';
  try {
    return readFileSync(file, 'utf8').split(/\r?\n/)[0].trim();
  } catch (err) {
    throw new Error(`${name}_FILE: cannot read ${file} (${/** @type {NodeJS.ErrnoException} */ (err).code || 'error'})`);
  }
}

/**
 * ENTRA_CLIENT_CERTIFICATE_FILE + ENTRA_CLIENT_KEY_FILE: the certificate
 * uploaded to the app registration and its RSA key (PEM, both may be one file).
 * @param {NodeJS.ProcessEnv} env
 */
function entraCertificate(env) {
  /** @param {string} name */
  const read = (name) => {
    const file = env[name];
    if (!file) throw new Error('ENTRA_CLIENT_CERTIFICATE_FILE and ENTRA_CLIENT_KEY_FILE go together');
    try {
      return readFileSync(file);
    } catch (err) {
      throw new Error(`${name}: cannot read ${file} (${/** @type {NodeJS.ErrnoException} */ (err).code || 'error'})`);
    }
  };
  const certPem = read('ENTRA_CLIENT_CERTIFICATE_FILE');
  const keyPem = read('ENTRA_CLIENT_KEY_FILE');
  const pem = /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/.exec(certPem.toString('utf8'))?.[0];
  if (!pem) throw new Error('ENTRA_CLIENT_CERTIFICATE_FILE: no PEM certificate (-----BEGIN CERTIFICATE-----)');
  let cert;
  try {
    cert = new X509Certificate(pem);
  } catch {
    throw new Error('ENTRA_CLIENT_CERTIFICATE_FILE: the certificate cannot be read');
  }
  let key;
  try {
    key = createPrivateKey(keyPem);
  } catch {
    throw new Error('ENTRA_CLIENT_KEY_FILE: no unencrypted PEM private key');
  }
  if (key.asymmetricKeyType !== 'rsa') throw new Error('ENTRA_CLIENT_KEY_FILE: Entra needs an RSA key');
  if (!cert.checkPrivateKey(key)) throw new Error('ENTRA_CLIENT_KEY_FILE: the key does not belong to ENTRA_CLIENT_CERTIFICATE_FILE');
  // Entra finds the certificate by its thumbprint (x5t#S256; x5t, SHA-1, for older tenants).
  const thumb = (/** @type {string} */ alg) => createHash(alg).update(cert.raw).digest('base64url');
  return { key, x5t: thumb('sha1'), x5tS256: thumb('sha256') };
}

/**
 * AUTH_PROVIDER: the sign-in providers besides Entra. All use OpenID Connect
 * (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET); a preset adds what the
 * provider needs: the groups claim, the issuer format and, with
 * DIRECTORY_ENABLE=true, the people and group search in its directory.
 *   groupsClaim  default of OIDC_GROUPS_CLAIM ('' = none: set it, or groups come from the directory)
 *   example      an issuer, for the error message
 *   issuer       the issuer's form (checked); slash: the issuer ends with "/"
 *   access       what the directory needs: client (client credentials), token (API token), google, aws
 *   userGroup    the form of one group in RECIPIENTS_USER_GROUPS
 *   groupSearch  RECIPIENTS_GROUPS=* works (the directory lists groups by the claim's value)
 *   lower        group values are compared in lower case
 *   paths        group values are paths: "finance" (mapper without full path) counts as "/finance"
 * @type {Record<string, { groupsClaim: string, example: string, issuer?: RegExp, slash?: boolean, access?: 'client' | 'token' | 'google' | 'aws', userGroup?: [RegExp, string], groupSearch?: boolean, lower?: boolean, paths?: boolean }>}
 */
const PRESETS = {
  oidc: { groupsClaim: 'groups', example: 'https://login.example.com/realms/main' },
  keycloak: {
    groupsClaim: 'groups',
    example: 'https://login.example.com/realms/main',
    issuer: /\/realms\/[^/]+$/,
    access: 'client',
    userGroup: [/^((\/[^/]{1,100}){1,10}|[0-9a-f-]{36})$/i, 'the path of a group (/staff) or its id'],
    groupSearch: true,
    paths: true,
  },
  okta: {
    groupsClaim: 'groups',
    example: 'https://example.okta.com/oauth2/default',
    access: 'token',
    userGroup: [/^00g[A-Za-z0-9]{17}$/, 'the id of an Okta group (00g...)'],
    groupSearch: true,
  },
  auth0: {
    groupsClaim: '',
    example: 'https://example.eu.auth0.com/',
    slash: true,
    access: 'client',
    userGroup: [/^rol_[A-Za-z0-9]{16}$/, 'the id of an Auth0 role (rol_...)'],
  },
  google: {
    groupsClaim: '',
    example: 'https://accounts.google.com',
    issuer: /^https:\/\/accounts\.google\.com$/,
    access: 'google',
    userGroup: [/^[^\s@]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/i, 'the e-mail address of a Google group'],
    groupSearch: true,
    lower: true,
  },
  ping: {
    groupsClaim: 'groups',
    example: 'https://auth.pingone.eu/<environment id>/as',
    issuer: /^https:\/\/auth\.pingone\.[a-z.]+\/[0-9a-f-]{36}\/as$/,
    access: 'client',
    userGroup: [/^[0-9a-f-]{36}$/i, 'the id of a PingOne group'],
  },
  jumpcloud: {
    groupsClaim: 'groups',
    example: 'https://oauth.id.jumpcloud.com/',
    slash: true,
    access: 'token',
    userGroup: [/^[0-9a-f]{24}$/, 'the id of a JumpCloud user group'],
  },
  cognito: {
    groupsClaim: 'cognito:groups',
    example: 'https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Example',
    issuer: /^https:\/\/cognito-idp\.[a-z0-9-]+\.amazonaws\.com\/[a-z0-9-]+_[A-Za-z0-9]+$/,
    access: 'aws',
    userGroup: [/^[\p{L}\p{M}\p{S}\p{N}\p{P}]{1,128}$/u, 'the name of a Cognito group'],
    groupSearch: true,
  },
};
// local: Vanishly's own user accounts (src/users.js), no OpenID Connect.
export const PROVIDERS = ['entra', ...Object.keys(PRESETS), 'local'];
// What only the OpenID Connect providers use: refused with AUTH_PROVIDER=local.
const OIDC_ONLY = ['AUTH_ALLOWED_DOMAINS', 'AUTH_LOGOUT', 'AUTH_AUTO_LOGIN_ENABLE', 'AUTH_API_AUDIENCE', 'RECIPIENTS_USER_GROUPS', 'RECIPIENTS_DIRECTORY_ONLY', 'RESPONSIBLE_DIRECTORY_ONLY'];

/**
 * A group value as it is compared and hashed (the same in config, token and form).
 * @param {string} v
 * @param {boolean} lower Entra ids, Google addresses
 * @param {boolean} paths Keycloak: "/" in front
 */
export function groupValue(v, lower, paths) {
  const t = v.trim();
  const l = lower ? t.toLowerCase() : t;
  return paths && l && !l.startsWith('/') ? `/${l}` : l;
}

/**
 * RECIPIENTS_GROUPS: empty (no groups), "*" (search the directory) or
 * "Name=<group>,..." (the groups a sender may pick from): with Entra the
 * group object id, otherwise the value in the groups claim.
 * @param {string} v
 * @param {boolean} entra
 * @param {(id: string) => string} norm
 * @returns {{ any: boolean, list: { name: string, id: string }[], filter?: RegExp | null }}
 */
function recipientGroups(v, entra, norm) {
  if (!v.trim()) return { any: false, list: [] };
  if (v.trim() === '*') return { any: true, list: [] };
  const list = [];
  for (const part of v.split(',').map((p) => p.trim()).filter(Boolean)) {
    // Group names may hold spaces (Okta, Cognito), not an Entra id.
    const m = /^([^=]{1,64})=([^=]{1,200})$/.exec(part);
    const id = m ? m[2].trim() : '';
    if (!m || !id || /[\x00-\x1f]/.test(id) || (entra && !GUID.test(id))) {
      throw new Error(`"${part}" is not Name=${entra ? '<group object id> (a GUID)' : '<value of the groups claim>'}`);
    }
    list.push({ name: m[1].trim(), id: norm(id) });
  }
  if (!list.length) throw new Error('empty');
  return { any: false, list };
}

/**
 * The directory of a preset (DIRECTORY_ENABLE=true): where it is and how
 * Vanishly signs in to it. Credentials are checked here, used in src/directory/.
 * @param {NodeJS.ProcessEnv} env
 * @param {string} provider
 * @param {string} issuer
 * @param {(name: string, def: string, path?: boolean) => string} url
 */
function directoryConfig(env, provider, issuer, url) {
  const preset = PRESETS[provider];
  const dir = {
    provider,
    issuer,
    url: env.DIRECTORY_URL ? url('DIRECTORY_URL', 'https://admin.example.com', true) : '',
    clientId: '',
    clientSecret: '',
    token: '',
    /** @type {{ clientEmail: string, privateKey: string, keyId: string, tokenUri: string, admin: string } | null} */
    google: null,
    /** @type {{ region: string, pool: string, accessKeyId: string, secretAccessKey: string, sessionToken: string, roleArn: string, tokenFile: string } | null} */
    aws: null,
  };
  /** @param {string} name */
  const notHere = (name) => {
    if (env[name]) throw new Error(`${name} does not apply to AUTH_PROVIDER=${provider}`);
  };
  if (preset.access !== 'client') ['DIRECTORY_CLIENT_ID', 'DIRECTORY_CLIENT_SECRET', 'DIRECTORY_CLIENT_SECRET_FILE'].forEach(notHere);
  if (preset.access !== 'token') ['DIRECTORY_API_TOKEN', 'DIRECTORY_API_TOKEN_FILE'].forEach(notHere);
  if (preset.access !== 'google') ['DIRECTORY_GOOGLE_CREDENTIALS_FILE', 'DIRECTORY_GOOGLE_ADMIN'].forEach(notHere);
  if (preset.access === 'client') {
    // A client of its own (service account / worker app), or the sign-in client.
    dir.clientId = env.DIRECTORY_CLIENT_ID || '';
    if (dir.clientId && !/^[\w.:@/-]{1,200}$/.test(dir.clientId)) throw new Error('DIRECTORY_CLIENT_ID: letters, digits and _ . : @ / -');
    dir.clientSecret = named('DIRECTORY_CLIENT_SECRET', () => secretValue(env, 'DIRECTORY_CLIENT_SECRET'));
    if (Boolean(dir.clientId) !== Boolean(dir.clientSecret)) throw new Error('DIRECTORY_CLIENT_ID and DIRECTORY_CLIENT_SECRET go together');
  } else if (preset.access === 'token') {
    dir.token = named('DIRECTORY_API_TOKEN', () => secretValue(env, 'DIRECTORY_API_TOKEN'));
    if (!dir.token) throw new Error(`DIRECTORY_API_TOKEN (or DIRECTORY_API_TOKEN_FILE) is required with AUTH_PROVIDER=${provider} and DIRECTORY_ENABLE=true`);
    if (!/^[\x21-\x7e]{8,512}$/.test(dir.token)) throw new Error('DIRECTORY_API_TOKEN: the API token as issued, no spaces');
  } else if (preset.access === 'google') {
    const file = env.DIRECTORY_GOOGLE_CREDENTIALS_FILE || '';
    if (!file) throw new Error('DIRECTORY_GOOGLE_CREDENTIALS_FILE (the key file of a service account) is required with AUTH_PROVIDER=google and DIRECTORY_ENABLE=true');
    const admin = (env.DIRECTORY_GOOGLE_ADMIN || '').trim().toLowerCase();
    if (!/^[^\s@]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(admin)) {
      throw new Error('DIRECTORY_GOOGLE_ADMIN (the address of an admin the service account acts for) is required with AUTH_PROVIDER=google and DIRECTORY_ENABLE=true');
    }
    dir.google = named('DIRECTORY_GOOGLE_CREDENTIALS_FILE', () => {
      /** @type {any} */ let key;
      try {
        key = JSON.parse(readFileSync(file, 'utf8'));
      } catch (err) {
        throw new Error(`cannot read ${file} as JSON (${/** @type {NodeJS.ErrnoException} */ (err).code || 'invalid'})`);
      }
      if (key?.type !== 'service_account' || typeof key.client_email !== 'string' || typeof key.private_key !== 'string') {
        throw new Error('not the JSON key of a service account');
      }
      const tokenUri = typeof key.token_uri === 'string' ? key.token_uri : 'https://oauth2.googleapis.com/token';
      if (!/^https:\/\/[^/\s]+\/\S*$/.test(tokenUri)) throw new Error('token_uri: an https:// address');
      return { clientEmail: key.client_email, privateKey: key.private_key, keyId: String(key.private_key_id || ''), tokenUri, admin };
    });
  } else if (preset.access === 'aws') {
    // The standard AWS variables: keys, or a role through a web identity token (EKS IRSA).
    const m = /^https:\/\/cognito-idp\.([a-z0-9-]+)\.amazonaws\.com\/([a-z0-9-]+_[A-Za-z0-9]+)$/.exec(issuer);
    if (!m) throw new Error('OIDC_ISSUER: the Cognito issuer, e.g. https://cognito-idp.<region>.amazonaws.com/<user pool id>');
    const aws = {
      region: m[1],
      pool: m[2],
      accessKeyId: env.AWS_ACCESS_KEY_ID || '',
      secretAccessKey: env.AWS_SECRET_ACCESS_KEY || '',
      sessionToken: env.AWS_SESSION_TOKEN || '',
      roleArn: env.AWS_ROLE_ARN || '',
      tokenFile: env.AWS_WEB_IDENTITY_TOKEN_FILE || '',
    };
    if (!(aws.accessKeyId && aws.secretAccessKey) && !(aws.roleArn && aws.tokenFile)) {
      throw new Error('DIRECTORY_ENABLE=true with AUTH_PROVIDER=cognito needs AWS credentials: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE');
    }
    dir.aws = aws;
  }
  return dir;
}

/**
 * Optional sign-in (AUTH_PROVIDER=entra, oidc or a preset); null = off.
 * @param {NodeJS.ProcessEnv} env
 * @param {string} baseUrl
 */
function authConfig(env, baseUrl) {
  const provider = env.AUTH_PROVIDER || 'none';
  if (provider !== 'none' && !PROVIDERS.includes(provider)) throw new Error(`AUTH_PROVIDER: none, ${PROVIDERS.join(', ')}`);
  if (provider === 'none') {
    const set = AUTH_SETTINGS.find((k) => env[k]);
    if (set) throw new Error(`${set} needs AUTH_PROVIDER${set.startsWith('LOCAL_') ? '=local' : ` (${PROVIDERS.join(', ')})`}`);
    return null;
  }
  const entra = provider === 'entra';
  const local = provider === 'local';
  const preset = entra || local ? null : PRESETS[provider];
  const other = AUTH_SETTINGS.find(
    (k) => env[k] && (local ? /^(ENTRA|OIDC|DIRECTORY)_/.test(k) || OIDC_ONLY.includes(k) : k.startsWith('LOCAL_') || (entra ? /^(OIDC|DIRECTORY)_/.test(k) : k.startsWith('ENTRA_'))),
  );
  if (other) throw new Error(`${other} does not apply to AUTH_PROVIDER=${provider}${entra && other.startsWith('DIRECTORY_') ? ' (Entra uses ENTRA_GRAPH_ENABLE)' : ''}`);
  /** @param {string} name */
  const need = (name) => {
    if (!env[name]) throw new Error(`${name} is required with AUTH_PROVIDER=${provider}`);
    return env[name] || '';
  };
  if (!baseUrl) throw new Error(`BASE_URL is required with AUTH_PROVIDER=${provider} (${local ? 'the origin the sign-in form must come from' : 'it gives the redirect URI'})`);
  // https only; plain http just for a test server on this machine.
  /** @param {string} name @param {string} def @param {boolean} [path] */
  const url = (name, def, path = false) => {
    const v = (env[name] || def).replace(/\/+$/, '');
    const re = path ? /^https:\/\/[^/\s]+(\/\S*)?$/ : /^https:\/\/[^/\s]+$/;
    const local = path ? /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/\S*)?$/ : /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;
    if (!re.test(v) && !local.test(v)) throw new Error(`${name}: an https:// address${path ? '' : ' without a path'}, e.g. ${def}`);
    return v;
  };
  const prefix = entra ? 'ENTRA' : 'OIDC';
  let tenant = '';
  let issuer = '';
  let authority = '';
  let clientId = '';
  let clientSecret = '';
  /** @type {{ key: import('node:crypto').KeyObject, x5t: string, x5tS256: string } | null} */
  let clientCertificate = null;
  if (local) {
    // No provider: src/users.js checks the passwords.
  } else if (entra) {
    tenant = need('ENTRA_TENANT_ID').toLowerCase();
    if (!GUID.test(tenant)) throw new Error('ENTRA_TENANT_ID: the directory (tenant) id, a GUID');
    authority = url('ENTRA_AUTHORITY', 'https://login.microsoftonline.com');
    issuer = `${authority}/${tenant}/v2.0`;
  } else {
    need('OIDC_ISSUER');
    issuer = url('OIDC_ISSUER', preset?.example || '', true);
    const local = issuer.startsWith('http:');
    if (preset?.issuer && !local && !preset.issuer.test(issuer)) throw new Error(`OIDC_ISSUER: the issuer of ${provider}, e.g. ${preset.example}`);
    // Auth0 and JumpCloud name their issuer with a trailing slash; the token must match it exactly.
    if (preset?.slash) issuer += '/';
  }
  if (!local) {
    clientId = need(`${prefix}_CLIENT_ID`);
    if (entra && !GUID.test(clientId)) throw new Error('ENTRA_CLIENT_ID: the application (client) id, a GUID');
    if (!/^[\w.:@/-]{1,200}$/.test(clientId)) throw new Error(`${prefix}_CLIENT_ID: letters, digits and _ . : @ / -`);
    clientSecret = named(`${prefix}_CLIENT_SECRET`, () => secretValue(env, `${prefix}_CLIENT_SECRET`));
    if (entra && (env.ENTRA_CLIENT_CERTIFICATE_FILE || env.ENTRA_CLIENT_KEY_FILE)) {
      if (clientSecret) throw new Error('ENTRA_CLIENT_SECRET and ENTRA_CLIENT_CERTIFICATE_FILE are both set; use one');
      clientCertificate = entraCertificate(env);
    } else if (!clientSecret) {
      throw new Error(`${prefix}_CLIENT_SECRET (or ${prefix}_CLIENT_SECRET_FILE${entra ? ', or ENTRA_CLIENT_CERTIFICATE_FILE with ENTRA_CLIENT_KEY_FILE' : ''}) is required with AUTH_PROVIDER=${provider}`);
    }
  }
  const secret = named('AUTH_SECRET', () => secretValue(env, 'AUTH_SECRET'));
  if (secret.length < 32) throw new Error('AUTH_SECRET: at least 32 characters (e.g. openssl rand -base64 48)');
  if (secret === clientSecret) throw new Error(`AUTH_SECRET must differ from ${prefix}_CLIENT_SECRET`);
  // Who may sign in at all, by the domain of the address (Google: also the hd claim).
  const allowedDomains = (env.AUTH_ALLOWED_DOMAINS || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
  for (const d of allowedDomains) if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) throw new Error(`AUTH_ALLOWED_DOMAINS: "${d}" is no domain`);
  if (provider === 'google' && !allowedDomains.length) {
    throw new Error('AUTH_ALLOWED_DOMAINS is required with AUTH_PROVIDER=google (the Workspace domains; otherwise every Google account could sign in)');
  }
  const groupsClaim = entra ? 'groups' : (env.OIDC_GROUPS_CLAIM || preset?.groupsClaim || '').trim();
  if (groupsClaim && !/^[\w.:/-]{1,200}$/.test(groupsClaim)) throw new Error('OIDC_GROUPS_CLAIM: the name of a claim, e.g. groups');
  const directoryOn = entra
    ? named('ENTRA_GRAPH_ENABLE', () => flag(env.ENTRA_GRAPH_ENABLE, false))
    : named('DIRECTORY_ENABLE', () => flag(env.DIRECTORY_ENABLE, false));
  if (provider === 'oidc' && directoryOn) throw new Error('DIRECTORY_ENABLE needs a provider with a directory (keycloak, okta, auth0, google, ping, jumpcloud, cognito), not oidc');
  if (!directoryOn) {
    const set = ['DIRECTORY_URL', 'DIRECTORY_CLIENT_ID', 'DIRECTORY_CLIENT_SECRET', 'DIRECTORY_CLIENT_SECRET_FILE', 'DIRECTORY_API_TOKEN', 'DIRECTORY_API_TOKEN_FILE', 'DIRECTORY_GOOGLE_CREDENTIALS_FILE', 'DIRECTORY_GOOGLE_ADMIN'].find((k) => env[k]);
    if (set) throw new Error(`${set} needs DIRECTORY_ENABLE=true`);
  }
  const directory = !entra && directoryOn ? directoryConfig(env, provider, issuer, url) : null;
  const graph = entra && directoryOn;
  const groupSearch = graph || Boolean(directory && preset?.groupSearch);
  const lower = entra || Boolean(preset?.lower);
  const groupPaths = Boolean(preset?.paths);
  const groups = named('RECIPIENTS_GROUPS', () => recipientGroups(env.RECIPIENTS_GROUPS || '', entra, (id) => groupValue(id, lower, groupPaths)));
  // Only groups whose name matches are offered in the group search (case-insensitive).
  groups.filter = regexSetting(env, 'RECIPIENTS_GROUPS_FILTER');
  if (groups.filter && !groups.any) throw new Error('RECIPIENTS_GROUPS_FILTER: needs RECIPIENTS_GROUPS=* (list the groups otherwise)');
  // RESPONSIBLE_GROUPS_FILTER: the same for the group search of the responsible field
  // (unset: RECIPIENTS_GROUPS_FILTER); RESPONSIBLE_USERS_FILTER: the addresses allowed as responsible.
  const responsibleFilter = { users: regexSetting(env, 'RESPONSIBLE_USERS_FILTER'), groups: regexSetting(env, 'RESPONSIBLE_GROUPS_FILTER') };
  if (responsibleFilter.groups && !groups.any) throw new Error('RESPONSIBLE_GROUPS_FILTER: needs RECIPIENTS_GROUPS=* (list the groups otherwise)');
  if (groups.any && !groupSearch) {
    throw new Error(
      entra
        ? 'RECIPIENTS_GROUPS=* needs ENTRA_GRAPH_ENABLE=true (the group search uses Microsoft Graph)'
        : preset?.groupSearch
          ? 'RECIPIENTS_GROUPS=* needs DIRECTORY_ENABLE=true (the group search uses the directory)'
          : `RECIPIENTS_GROUPS=* is not available with AUTH_PROVIDER=${provider}; list the groups as Name=<value>`,
    );
  }
  if ((groups.any || groups.list.length) && !groupsClaim && !directory && !local) {
    throw new Error(
      provider === 'google'
        ? 'RECIPIENTS_GROUPS with AUTH_PROVIDER=google needs DIRECTORY_ENABLE=true (Google puts no groups into the token)'
        : `RECIPIENTS_GROUPS needs OIDC_GROUPS_CLAIM (the claim your ${provider} setup puts the groups into)`,
    );
  }
  const recipients = env.RECIPIENTS_MODE || 'optional';
  if (!/^(off|optional|required)$/.test(recipients)) throw new Error('RECIPIENTS_MODE: off, optional or required');
  if (recipients === 'off' && (groups.any || groups.list.length)) throw new Error('RECIPIENTS_GROUPS needs RECIPIENTS_MODE=optional or required');
  // The form shows "Only for these people" / "Responsible" unfolded, also when optional.
  const recipientsOpen = named('RECIPIENTS_OPEN_ENABLE', () => flag(env.RECIPIENTS_OPEN_ENABLE, false));
  if (recipientsOpen && recipients === 'off') throw new Error('RECIPIENTS_OPEN_ENABLE needs RECIPIENTS_MODE=optional or required');
  const responsibleOpen = named('RESPONSIBLE_OPEN_ENABLE', () => flag(env.RESPONSIBLE_OPEN_ENABLE, false));
  // The people search of the form: the members of these groups in the directory (comma-separated).
  const userGroups = (env.RECIPIENTS_USER_GROUPS || '').split(',').map((g) => g.trim()).filter(Boolean);
  if (userGroups.length) {
    if (userGroups.length > 20) throw new Error('RECIPIENTS_USER_GROUPS: at most 20 groups');
    if (entra) {
      if (!graph) throw new Error('RECIPIENTS_USER_GROUPS needs ENTRA_GRAPH_ENABLE=true (the people search uses Microsoft Graph)');
    } else {
      if (!preset?.userGroup) throw new Error('RECIPIENTS_USER_GROUPS needs a provider with a directory (entra, keycloak, okta, auth0, google, ping, jumpcloud, cognito)');
      if (!directory) throw new Error('RECIPIENTS_USER_GROUPS needs DIRECTORY_ENABLE=true (the people search uses the directory)');
    }
    userGroups.forEach((g, i) => {
      if (entra ? !GUID.test(g) : !preset?.userGroup?.[0].test(g)) throw new Error(`RECIPIENTS_USER_GROUPS: "${g}" is not ${entra ? 'the object id of a group, a GUID' : preset?.userGroup?.[1]}`);
      if (entra || preset?.lower) userGroups[i] = g.toLowerCase();
    });
    if (recipients === 'off') throw new Error('RECIPIENTS_USER_GROUPS needs RECIPIENTS_MODE=optional or required');
  }
  // Sign out also at the provider (RP-initiated logout), so the next sign-in
  // asks again. Not for Entra by default: that ends the Microsoft 365 session too.
  const logout = env.AUTH_LOGOUT || (entra || local ? 'local' : 'provider');
  if (!/^(provider|local)$/.test(logout)) throw new Error('AUTH_LOGOUT: provider or local');
  // Only addresses of users in the directory (Entra: UPN or mail, checked in Graph).
  const directoryOnly = named('RECIPIENTS_DIRECTORY_ONLY', () => flag(env.RECIPIENTS_DIRECTORY_ONLY, false));
  if (directoryOnly && !graph) throw new Error('RECIPIENTS_DIRECTORY_ONLY needs AUTH_PROVIDER=entra with ENTRA_GRAPH_ENABLE=true (the addresses are checked in Microsoft Graph)');
  // The same for responsible people; unset, it follows RECIPIENTS_DIRECTORY_ONLY.
  const responsibleDirectoryOnly = env.RESPONSIBLE_DIRECTORY_ONLY ? named('RESPONSIBLE_DIRECTORY_ONLY', () => flag(env.RESPONSIBLE_DIRECTORY_ONLY, false)) : directoryOnly;
  if (responsibleDirectoryOnly && !graph) throw new Error('RESPONSIBLE_DIRECTORY_ONLY needs AUTH_PROVIDER=entra with ENTRA_GRAPH_ENABLE=true (the addresses are checked in Microsoft Graph)');
  // The address shown for a person: the UPN (the sign-in name) or the mail address.
  const showAddress = env.ENTRA_SHOW_ADDRESS || 'upn';
  if (!/^(upn|mail)$/.test(showAddress)) throw new Error('ENTRA_SHOW_ADDRESS: upn or mail');
  const create = env.AUTH_CREATE || 'signed-in';
  if (!/^(signed-in|anyone)$/.test(create)) throw new Error('AUTH_CREATE: signed-in or anyone');
  const domains = (env.RECIPIENTS_DOMAINS || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
  for (const d of domains) if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) throw new Error(`RECIPIENTS_DOMAINS: "${d}" is no domain`);
  const audience = env.AUTH_API_AUDIENCE || '';
  if (audience && !/^[\w.:@/-]{1,200}$/.test(audience)) throw new Error('AUTH_API_AUDIENCE: the audience of API tokens, e.g. api://<client id>');
  const scopes = env.OIDC_SCOPES || 'openid profile email';
  if (!/^[\w.:/-]+( [\w.:/-]+)*$/.test(scopes) || !scopes.split(' ').includes('openid')) {
    throw new Error('OIDC_SCOPES: space-separated scopes including openid');
  }
  /** @param {string} name @param {number} def @param {number} min @param {number} max */
  const num = (name, def, min, max) => named(name, () => int(env[name], def, min, max));
  /** @param {string} name @param {boolean} def */
  const sw = (name, def) => named(name, () => flag(env[name], def));
  /** A list of addresses (ADMIN_USERS, API_TOKEN_USERS). @param {string} name */
  const addresses = (name) =>
    named(name, () => {
      const list = (env[name] || '').toLowerCase().split(/[\s,;]+/).filter(Boolean);
      for (const a of list) if (!/^[^\s@<>"',;]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(a)) throw new Error(`"${a}" is no e-mail address`);
      return list;
    });
  /** A list of groups as in the groups claim (ADMIN_GROUPS, API_TOKEN_GROUPS). @param {string} name */
  const groupList = (name) =>
    named(name, () => {
      const list = (env[name] || '').split(',').map((g) => g.trim()).filter(Boolean);
      for (const g of list) if (g.length > 200 || /[\x00-\x1f]/.test(g) || (entra && !GUID.test(g))) throw new Error(`"${g}" is no ${entra ? 'group object id (GUID)' : 'group'}`);
      if (list.length && !groupsClaim && !directory && !local) throw new Error(`groups need OIDC_GROUPS_CLAIM (or the directory) with AUTH_PROVIDER=${provider}`);
      return list.map((g) => groupValue(g, lower, groupPaths));
    });
  // Admins: may read the audit log and see and revoke every API token.
  // ADMIN_ENABLE: the admin pages (/admin) and the admin API at all.
  // With AUTH_PROVIDER=local also the users with the role "admin".
  const admin = { users: addresses('ADMIN_USERS'), groups: groupList('ADMIN_GROUPS'), auditView: sw('ADMIN_AUDIT_VIEW_ENABLE', true), ui: sw('ADMIN_ENABLE', true), burn: sw('ADMIN_BURN_ENABLE', true), any: false };
  // API_TOKEN_ENABLE: personal API tokens (src/tokens.js).
  const tokensOn = sw('API_TOKEN_ENABLE', false);
  if (!tokensOn) {
    const set = SETTINGS.filter((k) => k.startsWith('API_TOKEN_') && k !== 'API_TOKEN_ENABLE').find((k) => env[k]);
    if (set) throw new Error(`${set} needs API_TOKEN_ENABLE=true`);
    const svc = ['API_SERVICE_ACCOUNT_ENABLE', 'API_SERVICE_ACCOUNT_OWNERS_ENABLE', 'API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE', 'API_SERVICE_ACCOUNT_OWNER_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_TYPES', 'API_SERVICE_ACCOUNT_OWNER_USERS_FILTER', 'API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER', 'API_ADMIN_TOKEN_ENABLE', 'API_ADMIN_TOKEN_REQUIRE_IP', 'API_ADMIN_TOKEN_MAX_EXPIRY', 'API_ADMIN_TOKEN_CAN_ISSUE_ADMIN', 'API_ADMIN_COMMENT'].find((k) => env[k]);
    if (svc) throw new Error(`${svc} needs API_TOKEN_ENABLE=true`);
  }
  const tokens = tokensOn ? tokenConfig(env, { num, sw, addresses, groupList, normGroup: (g) => groupValue(g, lower, groupPaths), entra }) : null;
  const anyAdmin = local || admin.users.length > 0 || admin.groups.length > 0;
  admin.any = anyAdmin;
  // On by default where possible: only an explicit "true" without its prerequisites is an error.
  if (tokens?.adminPolicy && (!anyAdmin || !admin.ui)) {
    if (env.API_TOKEN_ADMIN_POLICY_ENABLE) throw new Error('API_TOKEN_ADMIN_POLICY_ENABLE needs ADMIN_USERS or ADMIN_GROUPS (who sets the policies) and ADMIN_ENABLE=true');
    tokens.adminPolicy = false;
  }
  // Service accounts are managed by admins on /admin: without them, none.
  if (tokens && (!anyAdmin || !admin.ui)) tokens.services = false;
  if (tokens?.owners.enabled && !tokens.services) {
    if (env.API_SERVICE_ACCOUNT_OWNERS_ENABLE) throw new Error('API_SERVICE_ACCOUNT_OWNERS_ENABLE needs API_SERVICE_ACCOUNT_ENABLE=true, ADMIN_USERS or ADMIN_GROUPS and ADMIN_ENABLE=true');
    tokens.owners.enabled = false;
  }
  // Groups as owners need groups (the groups claim, the directory or local groups).
  if (tokens?.owners.types.includes('groups') && !groupsClaim && !directory && !local) {
    if (env.API_SERVICE_ACCOUNT_OWNER_TYPES && tokens.owners.enabled) throw new Error(`API_SERVICE_ACCOUNT_OWNER_TYPES: groups need OIDC_GROUPS_CLAIM (or the directory) with AUTH_PROVIDER=${provider}`);
    tokens.owners.types = tokens.owners.types.filter((x) => x !== 'groups');
    if (!tokens.owners.types.length) tokens.owners.enabled = false;
  }
  // Entra owner groups are object ids: a name filter cannot apply.
  if (entra && tokens?.owners.groupsFilter) throw new Error('API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER is not available with AUTH_PROVIDER=entra (owner groups are object ids there)');
  if (tokens?.recipients && !tokens.services) throw new Error('API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE needs API_SERVICE_ACCOUNT_ENABLE=true, ADMIN_USERS or ADMIN_GROUPS and ADMIN_ENABLE=true');
  if (tokens?.adminTokens.enabled && !tokens.services) {
    if (env.API_ADMIN_TOKEN_ENABLE) throw new Error('API_ADMIN_TOKEN_ENABLE needs API_SERVICE_ACCOUNT_ENABLE=true, ADMIN_USERS or ADMIN_GROUPS and ADMIN_ENABLE=true');
    tokens.adminTokens.enabled = false;
  }
  if (tokens && !tokens.adminTokens.enabled) tokens.adminTokens.canIssueAdmin = false;
  // ADMIN_BURN_ENABLE: admins may burn any secret (/admin, Secrets tab, needs BURN_ENABLE).
  admin.burn = admin.burn && admin.ui && anyAdmin;
  return {
    provider,
    tenant,
    issuer,
    clientId,
    clientSecret,
    clientCertificate,
    secret,
    scopes,
    redirectUri: `${baseUrl}/auth/callback`,
    graph,
    directory,
    groupsClaim,
    lowerGroups: lower,
    groupPaths,
    allowedDomains,
    graphUrl: entra ? url('ENTRA_GRAPH_URL', 'https://graph.microsoft.com') : '',
    sessionTtl: named('AUTH_SESSION_TTL', () => seconds(env.AUTH_SESSION_TTL, 8 * 3600, 300, 7 * 86400)),
    // Sign-out after this long without a request; 0 = only AUTH_SESSION_TTL counts.
    sessionIdle: named('AUTH_SESSION_IDLE', () => (/^\s*(0|never)\s*$/i.test(env.AUTH_SESSION_IDLE || '') ? 0 : seconds(env.AUTH_SESSION_IDLE, 600, 60, 7 * 86400))),
    createNeedsLogin: create === 'signed-in',
    apiAudience: audience,
    recipients: /** @type {'off' | 'optional' | 'required'} */ (recipients),
    recipientsOpen,
    responsibleOpen,
    recipientsMax: num('RECIPIENTS_MAX', 10, 1, 50),
    groups,
    responsibleFilter,
    userGroups: [...new Set(userGroups)],
    domains,
    logout: /** @type {'provider' | 'local'} */ (logout),
    showMail: entra && showAddress === 'mail',
    directoryOnly,
    responsibleDirectoryOnly,
    // A visitor who is not signed in is signed in silently (prompt=none) when
    // the provider still knows them; otherwise the page stays as it is.
    autoLogin: named('AUTH_AUTO_LOGIN_ENABLE', () => flag(env.AUTH_AUTO_LOGIN_ENABLE, false)),
    // RECEIPT_SHOW_VIEWER: which fields of the signed-in viewer the creator sees (null: none).
    showViewer: named('RECEIPT_SHOW_VIEWER', () => viewerFields(env.RECEIPT_SHOW_VIEWER)),
    admin,
    // MY_SECRETS_ENABLE: "My secrets" in the user menu (needs AUDIT_LOG_REDIS_ENABLE, checked below).
    mySecrets: sw('MY_SECRETS_ENABLE', true),
    // MY_SECRETS_DETAILS_ENABLE: the creator opens the status page of a secret from "My secrets" (no link needed) and may burn it there.
    secretDetails: sw('MY_SECRETS_DETAILS_ENABLE', true),
    tokens,
    local: local ? localConfig(env, num) : null,
    // Groups the identity must keep besides RECIPIENTS_GROUPS (admins, token makers).
    extraGroups: [...new Set([...admin.groups, ...(tokens?.groups || []), ...(tokens?.scopesByGroup.map((g) => g.group) || [])])],
  };
}

/**
 * AUTH_PROVIDER=local: the first admin (only used while there are no users)
 * and the password and login rules.
 * @param {NodeJS.ProcessEnv} env
 * @param {(n: string, d: number, min: number, max: number) => number} num
 */
function localConfig(env, num) {
  const minLength = num('LOCAL_PASSWORD_MIN_LENGTH', 12, 8, 128);
  const adminUser = (env.LOCAL_ADMIN_USERNAME || '').trim().toLowerCase();
  if (adminUser && !/^[^\s@<>"',;]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(adminUser)) throw new Error('LOCAL_ADMIN_USERNAME: an e-mail address (local users sign in with their address)');
  const adminPassword = named('LOCAL_ADMIN_PASSWORD', () => secretValue(env, 'LOCAL_ADMIN_PASSWORD'));
  if (Boolean(adminUser) !== Boolean(adminPassword)) throw new Error('LOCAL_ADMIN_USERNAME and LOCAL_ADMIN_PASSWORD (or LOCAL_ADMIN_PASSWORD_FILE) go together');
  if (adminPassword && (adminPassword.length < minLength || adminPassword.length > 1024)) throw new Error(`LOCAL_ADMIN_PASSWORD: ${minLength} to 1024 characters (LOCAL_PASSWORD_MIN_LENGTH)`);
  return { adminUser, adminPassword, minLength, attempts: num('LOCAL_LOGIN_ATTEMPTS', 5, 1, 100) };
}

/**
 * API_TOKEN_*: who may make tokens, their lifetimes, IP binding, limits.
 * @param {NodeJS.ProcessEnv} env
 * @param {{ num: (n: string, d: number, min: number, max: number) => number, sw: (n: string, d: boolean) => boolean,
 *   addresses: (n: string) => string[], groupList: (n: string) => string[], normGroup: (g: string) => string, entra: boolean }} h
 */
function tokenConfig(env, h) {
  /** @param {string} name @param {string} v */
  const life = (name, v) => named(name, () => parseExpiry(v));
  /** @param {string} o */
  const length = (o) => (o === 'never' ? Infinity : expiryAt(o, EXPIRY_REF) - EXPIRY_REF);
  const maxExpiry = env.API_TOKEN_MAX_EXPIRY ? life('API_TOKEN_MAX_EXPIRY', env.API_TOKEN_MAX_EXPIRY) : 'never';
  let options = named('API_TOKEN_EXPIRY_OPTIONS', () => {
    const list = durationList(env.API_TOKEN_EXPIRY_OPTIONS || '30d,60d,90d,never').map(parseExpiry);
    if (!list.length) throw new Error('empty');
    return [...new Set(list)];
  });
  // A cap removes "never" and everything longer from the choices.
  if (maxExpiry !== 'never') {
    options = options.filter((o) => length(o) <= length(maxExpiry));
    if (!options.length) throw new Error(`API_TOKEN_EXPIRY_OPTIONS: no lifetime within API_TOKEN_MAX_EXPIRY=${maxExpiry}`);
  }
  options.sort((a, b) => length(a) - length(b));
  let defaultExpiry;
  if (env.API_TOKEN_DEFAULT_EXPIRY) {
    defaultExpiry = life('API_TOKEN_DEFAULT_EXPIRY', env.API_TOKEN_DEFAULT_EXPIRY);
    if (length(defaultExpiry) > length(maxExpiry)) throw new Error(`API_TOKEN_DEFAULT_EXPIRY=${defaultExpiry} is above API_TOKEN_MAX_EXPIRY=${maxExpiry}`);
    if (!options.includes(defaultExpiry)) options.push(defaultExpiry);
  } else {
    // 90 days, else the longest finite choice.
    defaultExpiry = options.includes('90d') ? '90d' : options.filter((o) => o !== 'never').pop() || options[0];
  }
  options.sort((a, b) => length(a) - length(b));
  const ipBinding = env.API_TOKEN_IP_BINDING || 'optional';
  if (!/^(optional|required)$/.test(ipBinding)) throw new Error('API_TOKEN_IP_BINDING: optional or required');
  const comment = env.API_TOKEN_COMMENT || 'optional';
  if (!/^(optional|required)$/.test(comment)) throw new Error('API_TOKEN_COMMENT: optional or required');
  // The start of new tokens; same shape as TOKEN in src/tokens.js.
  const prefix = env.API_TOKEN_PREFIX || 'vnly_';
  if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(prefix)) throw new Error('API_TOKEN_PREFIX: a letter, then up to 31 letters, digits or _ (e.g. vnly_)');
  // MCP_OAUTH_TOKEN_EXPIRY: the lifetime of a token an MCP client gets by signing in (short, CIS MCP 3.1.2).
  const mcpExpiry = life('MCP_OAUTH_TOKEN_EXPIRY', env.MCP_OAUTH_TOKEN_EXPIRY || '1d');
  if (length(mcpExpiry) > length(maxExpiry)) throw new Error(`MCP_OAUTH_TOKEN_EXPIRY=${mcpExpiry} is above API_TOKEN_MAX_EXPIRY=${maxExpiry}`);
  return {
    // API_TOKEN_REQUIRED: outside this server's own pages, the API takes only these tokens.
    required: h.sw('API_TOKEN_REQUIRED', false),
    users: h.addresses('API_TOKEN_USERS'),
    groups: h.groupList('API_TOKEN_GROUPS'),
    ipBinding: /** @type {'optional' | 'required'} */ (ipBinding),
    expiryOptions: options,
    defaultExpiry,
    maxExpiry,
    mcpExpiry,
    // Active (not revoked, not expired) tokens per user; 0 = no limit.
    maxPerUser: h.num('API_TOKEN_MAX_PER_USER', 10, 0, 1000),
    rateLimit: h.num('API_TOKEN_RATE_LIMIT', 0, 0, 100000),
    prefix,
    comment: /** @type {'optional' | 'required'} */ (comment),
    ...tokenScopes(env, h),
  };
}

/**
 * Which scopes users may give their tokens: API_TOKEN_ALLOWED_SCOPES (all
 * users), API_TOKEN_SCOPES_BY_GROUP (members of a group, wins over the
 * former), API_TOKEN_ADMIN_POLICY_ENABLE (per user and group on /admin, wins over
 * both); API_TOKEN_DEFAULT_SCOPES preselected.
 * @param {NodeJS.ProcessEnv} env
 * @param {{ sw: (n: string, d: boolean) => boolean, normGroup: (g: string) => string, entra: boolean }} h
 */
function tokenScopes(env, h) {
  const allowedScopes = named('API_TOKEN_ALLOWED_SCOPES', () => parseScopes(env.API_TOKEN_ALLOWED_SCOPES || SCOPES.join(',')));
  let defaultScopes;
  if (env.API_TOKEN_DEFAULT_SCOPES) {
    defaultScopes = named('API_TOKEN_DEFAULT_SCOPES', () => parseScopes(env.API_TOKEN_DEFAULT_SCOPES || ''));
    const extra = defaultScopes.filter((s) => !allowedScopes.includes(s));
    if (extra.length) throw new Error(`API_TOKEN_DEFAULT_SCOPES: ${extra.join(', ')} is not in API_TOKEN_ALLOWED_SCOPES`);
  } else {
    defaultScopes = ['create', 'status', 'burn'].filter((s) => allowedScopes.includes(s));
  }
  // "/finance=read;/it=create,read,status,burn": the scopes of a group's members.
  const scopesByGroup = named('API_TOKEN_SCOPES_BY_GROUP', () =>
    (env.API_TOKEN_SCOPES_BY_GROUP || '')
      .split(';')
      .map((p) => p.trim())
      .filter(Boolean)
      .map((part) => {
        const i = part.lastIndexOf('=');
        const group = i > 0 ? part.slice(0, i).trim() : '';
        if (!group || group.length > 200 || /[\x00-\x1f]/.test(group)) throw new Error(`"${part}" is not <group>=<scopes>, e.g. /finance=read;/it=create,read`);
        if (h.entra && !GUID.test(group)) throw new Error(`"${group}": with Entra the group object id (a GUID)`);
        return { group: h.normGroup(group), scopes: parseScopes(part.slice(i + 1)) };
      }),
  );
  const ownerSet = ['API_SERVICE_ACCOUNT_OWNER_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS', 'API_SERVICE_ACCOUNT_OWNER_TYPES', 'API_SERVICE_ACCOUNT_OWNER_USERS_FILTER', 'API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER'].find((k) => env[k]);
  if (ownerSet && !h.sw('API_SERVICE_ACCOUNT_OWNERS_ENABLE', true)) throw new Error(`${ownerSet} needs API_SERVICE_ACCOUNT_OWNERS_ENABLE=true`);
  const adminComment = env.API_ADMIN_COMMENT || 'required';
  if (!/^(optional|required)$/.test(adminComment)) throw new Error('API_ADMIN_COMMENT: optional or required');
  return {
    allowedScopes,
    defaultScopes,
    scopesByGroup,
    adminPolicy: h.sw('API_TOKEN_ADMIN_POLICY_ENABLE', true),
    // API_SERVICE_ACCOUNT_ENABLE: service accounts (API only, no sign-in), made by admins.
    services: h.sw('API_SERVICE_ACCOUNT_ENABLE', true),
    // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: service accounts can be chosen as recipients and responsible.
    recipients: h.sw('API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE', false),
    // API_SERVICE_ACCOUNT_OWNERS_ENABLE: people named by an admin manage a service account
    // ("My service accounts"), with at most API_SERVICE_ACCOUNT_OWNER_RIGHTS.
    owners: {
      enabled: h.sw('API_SERVICE_ACCOUNT_OWNERS_ENABLE', true),
      rights: named('API_SERVICE_ACCOUNT_OWNER_RIGHTS', () => parseOwnerRights(env.API_SERVICE_ACCOUNT_OWNER_RIGHTS || OWNER_RIGHTS.join(','))),
      // API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: preselected for a new service account (form, and the API without ownerRights).
      defaultRights: named('API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS', () => parseOwnerRights(env.API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS || 'issue,rotate,revoke,secrets')),
      // API_SERVICE_ACCOUNT_OWNER_TYPES: owners may be users (sign-in addresses), groups, or both.
      types: named('API_SERVICE_ACCOUNT_OWNER_TYPES', () => {
        const list = (env.API_SERVICE_ACCOUNT_OWNER_TYPES || 'users,groups').toLowerCase().split(/[\s,+]+/).filter(Boolean);
        if (!list.length || list.some((x) => x !== 'users' && x !== 'groups')) throw new Error('users, groups or users,groups');
        return /** @type {('users' | 'groups')[]} */ (['users', 'groups'].filter((x) => list.includes(x)));
      }),
      // API_SERVICE_ACCOUNT_OWNER_*_FILTER: only addresses / group names that match can be owners.
      usersFilter: regexSetting(env, 'API_SERVICE_ACCOUNT_OWNER_USERS_FILTER'),
      groupsFilter: regexSetting(env, 'API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER'),
    },
    // API_ADMIN_TOKEN_ENABLE: the "admin" scope for service accounts' tokens (the admin API).
    adminTokens: {
      enabled: h.sw('API_ADMIN_TOKEN_ENABLE', true),
      requireIp: h.sw('API_ADMIN_TOKEN_REQUIRE_IP', true),
      maxExpiry: named('API_ADMIN_TOKEN_MAX_EXPIRY', () => parseExpiry(env.API_ADMIN_TOKEN_MAX_EXPIRY || '90d')),
      canIssueAdmin: h.sw('API_ADMIN_TOKEN_CAN_ISSUE_ADMIN', true),
      comment: /** @type {'optional' | 'required'} */ (adminComment),
    },
  };
}

/**
 * AUDIT_LOG_ENABLE: the audit log (src/audit.js); null = off.
 * @param {NodeJS.ProcessEnv} env
 * @param {string} authSecret for the refs when AUDIT_LOG_HMAC_KEY is not set
 */
function auditConfig(env, authSecret) {
  /** @param {string} name @param {boolean} def */
  const sw = (name, def) => named(name, () => flag(env[name], def));
  if (!sw('AUDIT_LOG_ENABLE', false)) {
    const set = SETTINGS.filter((k) => (k.startsWith('AUDIT_LOG_') && k !== 'AUDIT_LOG_ENABLE') || k.startsWith('AUDIT_COMMENT_')).find((k) => env[k] && !(k === 'AUDIT_COMMENT_MODE' && env[k] === 'off'));
    if (set) throw new Error(`${set} needs AUDIT_LOG_ENABLE=true`);
    return null;
  }
  /** @param {string} name @param {RegExp} re @param {string} def @param {string} what */
  const pick = (name, re, def, what) => {
    const v = env[name] || def;
    if (!re.test(v)) throw new Error(`${name}: ${what}`);
    return v;
  };
  /** @param {string} name */
  const httpUrl = (name) => {
    const v = env[name] || '';
    if (v && !/^https?:\/\/[^/\s]+(\/\S*)?$/.test(v)) throw new Error(`${name}: an http(s):// address`);
    return v;
  };
  const file = pick('AUDIT_LOG_FILE', /^(|\/\S+)$/, '', 'an absolute path, e.g. /var/log/vanishly/audit.jsonl');
  const redis = sw('AUDIT_LOG_REDIS_ENABLE', false);
  const stdout = sw('AUDIT_LOG_STDOUT_ENABLE', !file && !redis);
  if (!file && !redis && !stdout) throw new Error('AUDIT_LOG_ENABLE=true needs a sink: AUDIT_LOG_FILE, AUDIT_LOG_STDOUT_ENABLE or AUDIT_LOG_REDIS_ENABLE');
  const hmacKey = named('AUDIT_LOG_HMAC_KEY', () => secretValue(env, 'AUDIT_LOG_HMAC_KEY'));
  if (hmacKey && hmacKey.length < 32) throw new Error('AUDIT_LOG_HMAC_KEY: at least 32 characters (e.g. openssl rand -base64 48)');
  const syslog = named('AUDIT_LOG_SYSLOG', () => {
    const v = env.AUDIT_LOG_SYSLOG || '';
    if (!v) return null;
    const m = /^(udp|tcp|tls):\/\/(\[[0-9a-fA-F:]+\]|[\w.-]+):(\d{1,5})$/.exec(v);
    if (!m || Number(m[3]) < 1 || Number(m[3]) > 65535) throw new Error('udp://host:514, tcp://host:514 or tls://host:6514');
    let ca = '';
    if (env.AUDIT_LOG_SYSLOG_CA_FILE) {
      if (m[1] !== 'tls') throw new Error('AUDIT_LOG_SYSLOG_CA_FILE needs a tls:// AUDIT_LOG_SYSLOG');
      try {
        ca = readFileSync(env.AUDIT_LOG_SYSLOG_CA_FILE, 'utf8');
      } catch (err) {
        throw new Error(`AUDIT_LOG_SYSLOG_CA_FILE: cannot read it (${/** @type {NodeJS.ErrnoException} */ (err).code || 'error'})`);
      }
    }
    return { proto: /** @type {'udp' | 'tcp' | 'tls'} */ (m[1]), host: m[2].replace(/^\[|\]$/g, ''), port: Number(m[3]), ca };
  });
  if (env.AUDIT_LOG_SYSLOG_CA_FILE && !syslog) throw new Error('AUDIT_LOG_SYSLOG_CA_FILE needs AUDIT_LOG_SYSLOG');
  const otlpUrl = httpUrl('AUDIT_LOG_OTLP_URL');
  const otlpHeaders = named('AUDIT_LOG_OTLP_HEADERS', () => {
    const v = secretValue(env, 'AUDIT_LOG_OTLP_HEADERS');
    if (v && !otlpUrl) throw new Error('needs AUDIT_LOG_OTLP_URL');
    /** @type {Record<string, string>} */
    const out = {};
    for (const part of v.split(',').map((p) => p.trim()).filter(Boolean)) {
      const m = /^([\w-]{1,64})=([\x20-\x7e]{1,4096})$/.exec(part);
      if (!m) throw new Error('name=value pairs, comma-separated');
      out[m[1]] = m[2].trim();
    }
    return out;
  });
  const webhookUrl = httpUrl('AUDIT_LOG_WEBHOOK_URL');
  const webhookAuth = named('AUDIT_LOG_WEBHOOK_AUTH', () => secretValue(env, 'AUDIT_LOG_WEBHOOK_AUTH'));
  if (webhookAuth && !/^[\x20-\x7e]{1,4096}$/.test(webhookAuth)) throw new Error('AUDIT_LOG_WEBHOOK_AUTH: the Authorization header value, e.g. "Bearer ..." or "Splunk ..."');
  const webhookFormat = pick('AUDIT_LOG_WEBHOOK_FORMAT', /^(json|splunk)$/, 'json', 'json or splunk');
  if ((webhookAuth || env.AUDIT_LOG_WEBHOOK_FORMAT) && !webhookUrl) throw new Error('AUDIT_LOG_WEBHOOK_AUTH and AUDIT_LOG_WEBHOOK_FORMAT need AUDIT_LOG_WEBHOOK_URL');
  return {
    format: /** @type {'ecs' | 'otel' | 'plain'} */ (pick('AUDIT_LOG_FORMAT', /^(ecs|otel|plain)$/, 'ecs', 'ecs, otel or plain')),
    pretty: sw('AUDIT_LOG_PRETTY', false),
    file,
    fsync: sw('AUDIT_LOG_FSYNC', true),
    stdout,
    redis,
    redisMaxLen: named('AUDIT_LOG_REDIS_MAXLEN', () => int(env.AUDIT_LOG_REDIS_MAXLEN, 0, 0, 100000000)),
    hmacKey,
    refKey: authSecret,
    // closed: an action whose event cannot be written is refused (or undone).
    failClosed: pick('AUDIT_LOG_FAIL', /^(closed|open)$/, 'closed', 'closed or open') === 'closed',
    ip: /** @type {'full' | 'hash' | 'off'} */ (pick('AUDIT_LOG_IP', /^(full|hash|off)$/, 'full', 'full, hash or off')),
    userAgent: sw('AUDIT_LOG_USER_AGENT', true),
    instance: pick('AUDIT_LOG_INSTANCE', /^[\w.-]{0,64}$/, '', 'letters, digits and _ . -, at most 64'),
    checkpoint: named('AUDIT_LOG_CHECKPOINT', () => int(env.AUDIT_LOG_CHECKPOINT, 100, 0, 1000000)),
    syslog,
    otlp: otlpUrl ? { url: otlpUrl, headers: otlpHeaders } : null,
    webhook: webhookUrl ? { url: webhookUrl, auth: webhookAuth, envelope: webhookFormat } : null,
  };
}

// Settings that were renamed: set, they stop the start with the new name
// (no second name for one setting).
// 5.0: area first, switches end in _ENABLE (upgrade table in docs/CONFIG.md).
export const RENAMED = {
  ENABLE_SHARE_API: 'API_SERVER_CREATE_ENABLE',
  ENABLE_OPEN_API: 'API_SERVER_OPEN_ENABLE',
  API_DOCS: 'API_DOCS_ENABLE',
  HSTS: 'HSTS_ENABLE',
  ACCESS_LOG: 'ACCESS_LOG_ENABLE',
  TEMPLATES_DIR: 'TEMPLATE_DIR',
  DEFAULT_MODE: 'THEME_DEFAULT_MODE',
  ENABLE_THEME_TOGGLE: 'THEME_TOGGLE_ENABLE',
  LANGUAGES: 'LANG_AVAILABLE',
  DEFAULT_LANG: 'LANG_DEFAULT',
  TRANSLATIONS_DIR: 'LANG_TRANSLATIONS_DIR',
  ENABLE_LANG_SWITCH: 'LANG_SWITCH_ENABLE',
  ENABLE_DOCS: 'DOCS_ENABLE',
  ENABLE_GITHUB_LINK: 'GITHUB_LINK_ENABLE',
  DEFAULT_TTL: 'TTL_DEFAULT',
  MAX_TTL: 'TTL_MAX',
  MAX_VIEWS: 'VIEWS_MAX',
  ENABLE_VIEWS: 'VIEWS_ENABLE',
  MAX_SECRET_CHARS: 'SECRET_MAX_CHARS',
  MIN_SECRET_CHARS: 'SECRET_MIN_CHARS',
  ENABLE_PASSPHRASE: 'PASSPHRASE_ENABLE',
  REQUIRE_PASSPHRASE: 'PASSPHRASE_REQUIRED',
  MIN_PASSPHRASE_LENGTH: 'PASSPHRASE_MIN_LENGTH',
  CONFIRM_CHECKBOX: 'CONFIRM_CHECKBOX_ENABLE',
  ENABLE_GENERATOR: 'GENERATOR_ENABLE',
  ENABLE_GENERATOR_EXTENDED: 'GENERATOR_EXTENDED_ENABLE',
  ENABLE_RECEIPTS: 'RECEIPT_ENABLE',
  ENABLE_RECEIPT_SHARE_LINK: 'RECEIPT_SHARE_LINK_ENABLE',
  ENABLE_VIEW_LOG: 'RECEIPT_VIEW_LOG_ENABLE',
  STATUS_ACCESS: 'RECEIPT_ACCESS',
  ENABLE_BURN: 'BURN_ENABLE',
  ENABLE_API: 'API_ENABLE',
  ENABLE_API_DOCS: 'API_DOCS_ENABLE',
  ENABLE_API_LINK: 'API_LINK_ENABLE',
  ENABLE_API_INDEX: 'API_INDEX_ENABLE',
  ENABLE_CREATE_API: 'API_CREATE_ENABLE',
  ENABLE_REVEAL_API: 'API_REVEAL_ENABLE',
  ENABLE_RECEIPT_API: 'API_RECEIPT_ENABLE',
  ENABLE_SECRET_META_API: 'API_SECRET_META_ENABLE',
  ENABLE_CONFIG_API: 'API_CONFIG_ENABLE',
  ENABLE_ME_API: 'API_ME_ENABLE',
  ENABLE_SERVER_CREATE_API: 'API_SERVER_CREATE_ENABLE',
  ENABLE_SERVER_OPEN_API: 'API_SERVER_OPEN_ENABLE',
  ENABLE_MCP: 'MCP_ENABLE',
  ENABLE_SERVER_CREATE_MCP: 'MCP_SERVER_CREATE_ENABLE',
  ENABLE_SERVER_OPEN_MCP: 'MCP_SERVER_OPEN_ENABLE',
  MCP_OAUTH: 'MCP_OAUTH_ENABLE',
  ENABLE_DOWNLOADS: 'DOWNLOADS_ENABLE',
  ENABLE_DOWNLOADS_LINK: 'DOWNLOADS_LINK_ENABLE',
  AUTH_AUTO_LOGIN: 'AUTH_AUTO_LOGIN_ENABLE',
  DIRECTORY_API: 'DIRECTORY_ENABLE',
  ENTRA_GRAPH: 'ENTRA_GRAPH_ENABLE',
  RECIPIENT_GROUPS: 'RECIPIENTS_GROUPS',
  RECIPIENT_USER_GROUP: 'RECIPIENTS_USER_GROUPS',
  RECIPIENT_DOMAINS: 'RECIPIENTS_DOMAINS',
  AUDIT_LOG: 'AUDIT_LOG_ENABLE',
  AUDIT_LOG_STDOUT: 'AUDIT_LOG_STDOUT_ENABLE',
  AUDIT_LOG_REDIS: 'AUDIT_LOG_REDIS_ENABLE',
  API_TOKENS: 'API_TOKEN_ENABLE',
  API_TOKEN_ADMIN_POLICY: 'API_TOKEN_ADMIN_POLICY_ENABLE',
  API_SERVICE_ACCOUNTS: 'API_SERVICE_ACCOUNT_ENABLE',
  API_ADMIN_TOKENS: 'API_ADMIN_TOKEN_ENABLE',
  ADMIN_UI: 'ADMIN_ENABLE',
  ADMIN_BURN: 'ADMIN_BURN_ENABLE',
  AUDIT_ADMIN_VIEW: 'ADMIN_AUDIT_VIEW_ENABLE',
  MY_SECRETS: 'MY_SECRETS_ENABLE',
  SECRET_DETAILS: 'MY_SECRETS_DETAILS_ENABLE',
  RECIPIENTS: 'RECIPIENTS_MODE',
  RESPONSIBLE: 'RESPONSIBLE_MODE',
  AUDIT_COMMENT: 'AUDIT_COMMENT_MODE',
  // 5.4: it takes several groups now.
  RECIPIENTS_USER_GROUP: 'RECIPIENTS_USER_GROUPS',
};

/** @param {NodeJS.ProcessEnv} env */
export function loadConfig(env = process.env) {
  for (const [old, now] of Object.entries(RENAMED)) if (env[old] !== undefined) throw new Error(`${old} is now called ${now}`);
  for (const name of Object.keys(env)) {
    if (SETTINGS.includes(name) || name.length < 6 || CONFIRM_TEXT_LANG.test(name)) continue;
    const near = SETTINGS.find((k) => distance(name.toUpperCase(), k) <= 2);
    if (near) throw new Error(`${name}: unknown setting, did you mean ${near}?`);
  }
  // TZ is read by Node itself (access log time); an unknown name would silently mean UTC.
  if (env.TZ) named('TZ', () => { try { new Intl.DateTimeFormat('en', { timeZone: env.TZ }); } catch { throw new Error(`unknown time zone ${env.TZ}, use an IANA name such as Europe/Berlin or UTC`); } });
  /** @param {string} name @param {number} def @param {number} min @param {number} max */
  const num = (name, def, min, max) => named(name, () => int(env[name], def, min, max));
  /** @param {string} name @param {boolean} def */
  const sw = (name, def) => named(name, () => flag(env[name], def));
  /** @param {string} name @param {RegExp} re @param {string} def @param {string} what */
  const str = (name, re, def, what) => {
    const v = env[name];
    if (v === undefined || v === '') return def;
    if (!re.test(v)) throw new Error(`${name}: ${what}`);
    return v;
  };

  const createMode = named('API_CREATE_ENABLE', () => {
    const v = env.API_CREATE_ENABLE || 'vanishly';
    if (/^vanishly$/i.test(v)) return 'vanishly';
    if (!/^(1|true|yes|on|0|false|no|off)$/i.test(v)) throw new Error(`invalid value ${JSON.stringify(v)} (true, false or vanishly)`);
    return flag(v, true);
  });
  const baseUrl = str('BASE_URL', /^https?:\/\/[^/\s]+(\/[^\s]*)?$/, '', 'must look like https://ots.example.com').replace(/\/+$/, '');
  // LANG_AVAILABLE: the languages served (empty: every translation found);
  // LANG_DEFAULT: the fallback (empty: en, or the first of LANG_AVAILABLE). Which
  // codes exist is checked when the translations are loaded (src/theme.js).
  const languages = named('LANG_AVAILABLE', () => {
    if (!env.LANG_AVAILABLE) return null;
    const list = env.LANG_AVAILABLE.toLowerCase().split(/[\s,;]+/).filter(Boolean);
    if (!list.length || list.some((l) => !/^[a-z]{2,3}$/.test(l))) throw new Error('a list of language codes, e.g. en or en,de');
    if (new Set(list).size !== list.length) throw new Error('a language is listed twice');
    return list;
  });
  const defaultLang = str('LANG_DEFAULT', /^[a-z]{2,3}$/, '', 'a language code, e.g. en');
  if (languages && defaultLang && !languages.includes(defaultLang)) throw new Error(`LANG_DEFAULT=${defaultLang} is not one of LANG_AVAILABLE`);
  const template = str('TEMPLATE', /^[a-z0-9_-]{1,32}$/, 'default', 'lower-case letters, digits, "-" and "_", at most 32 characters');
  // The expiry dropdown: TTL_OPTIONS, otherwise the built-in steps up to TTL_MAX.
  let maxTtl = named('TTL_MAX', () => seconds(env.TTL_MAX, 7 * 86400, 300, 365 * 86400));
  let ttlOptions = [300, 3600, 86400, 259200, 604800, 1209600, 2592000, 7776000].filter((t) => t <= maxTtl);
  if (env.TTL_OPTIONS) {
    ttlOptions = named('TTL_OPTIONS', () => parseDurations(env.TTL_OPTIONS || ''));
    if (!env.TTL_MAX) maxTtl = ttlOptions[ttlOptions.length - 1];
    else if (ttlOptions[ttlOptions.length - 1] > maxTtl) throw new Error('TTL_OPTIONS has an entry above TTL_MAX');
  }
  let defaultTtl;
  if (env.TTL_DEFAULT) {
    defaultTtl = named('TTL_DEFAULT', () => parseDurations(env.TTL_DEFAULT || '')[0]);
    if (defaultTtl > maxTtl) throw new Error('TTL_DEFAULT is above TTL_MAX');
    if (env.TTL_OPTIONS && !ttlOptions.includes(defaultTtl)) throw new Error('TTL_DEFAULT must be one of TTL_OPTIONS');
  } else {
    // 1 day if offered, otherwise the closest option to it
    defaultTtl = ttlOptions.reduce((a, b) => (Math.abs(b - 86400) < Math.abs(a - 86400) ? b : a));
  }
  if (!ttlOptions.includes(defaultTtl)) ttlOptions = [...ttlOptions, defaultTtl].sort((a, b) => a - b);
  /** @param {string} name */
  const text = (name) => {
    const v = (env[name] || '').trim();
    if (v.length > 1000) throw new Error(`${name}: at most 1000 characters`);
    return v;
  };
  const maxSecretChars = num('SECRET_MAX_CHARS', 10000, 1, 1000000);
  const auth = authConfig(env, baseUrl);
  const config = {
    port: num('PORT', 3000, 1, 65535),
    host: str('HOST', /^[\w.:-]+$/, '0.0.0.0', 'an IP address or host name'),
    // REDIS_URL or, with a password in it, REDIS_URL_FILE (Docker secret).
    redisUrl: named('REDIS_URL', () => {
      const url = secretValue(env, 'REDIS_URL') || 'redis://localhost:6379';
      if (!/^rediss?:\/\/\S+$/.test(url)) throw new Error('must look like redis://host:6379 or rediss://...');
      return url;
    }),
    // rediss:// with an own CA: the PEM file (the system CAs otherwise).
    redisTlsCa: named('REDIS_TLS_CA_FILE', () => {
      const file = env.REDIS_TLS_CA_FILE;
      if (!file) return '';
      let pem = '';
      try {
        pem = readFileSync(file, 'utf8');
      } catch (err) {
        throw new Error(`cannot read ${file} (${/** @type {NodeJS.ErrnoException} */ (err).code || 'error'})`);
      }
      if (!pem.includes('-----BEGIN CERTIFICATE-----')) throw new Error(`${file} holds no PEM certificate`);
      return pem;
    }),
    // HTTPS in the container: both PEM files, or neither (plain HTTP).
    tls: (() => {
      const extra = ['TLS_KEY_PASSPHRASE_FILE', 'TLS_CA_FILE', 'TLS_DH_PARAM_FILE', 'TLS_MIN_VERSION', 'TLS_CIPHERS', 'TLS_GROUPS'];
      if (!env.TLS_CERT_FILE && !env.TLS_KEY_FILE) {
        const set = extra.find((n) => env[n]);
        if (set) throw new Error(`${set} needs TLS_CERT_FILE and TLS_KEY_FILE (HTTPS in the container)`);
        return null;
      }
      if (!env.TLS_CERT_FILE || !env.TLS_KEY_FILE) throw new Error('TLS_CERT_FILE and TLS_KEY_FILE must be set together (or both left empty for HTTP)');
      /** @type {TlsSettings} */
      const t = {
        certFile: env.TLS_CERT_FILE,
        keyFile: env.TLS_KEY_FILE,
        passphraseFile: env.TLS_KEY_PASSPHRASE_FILE || '',
        caFile: env.TLS_CA_FILE || '',
        dhParamFile: env.TLS_DH_PARAM_FILE || '',
        minVersion: /** @type {'TLSv1.2' | 'TLSv1.3'} */ (str('TLS_MIN_VERSION', /^TLSv1\.[23]$/, 'TLSv1.2', 'TLSv1.2 or TLSv1.3')),
        ciphers: str('TLS_CIPHERS', /^[\w:+!@=.,-]{1,2000}$/, TLS_CIPHERS_DEFAULT, 'an OpenSSL cipher list, e.g. ECDHE+AESGCM:ECDHE+CHACHA20'),
        groups: str('TLS_GROUPS', /^[\w-]+(:[\w-]+){0,31}$/, '', 'key exchange groups separated by :, e.g. X25519MLKEM768:X25519'),
      };
      const groupsWork = (/** @type {string} */ g) => {
        try {
          createSecureContext({ ecdhCurve: g });
          return true;
        } catch {
          return false;
        }
      };
      if (t.groups && !groupsWork(t.groups)) throw new Error(`TLS_GROUPS: ${t.groups} has a group this OpenSSL does not know (${process.versions.openssl})`);
      // shortcut: OpenSSL before 3.5 (a distribution's Node.js) has no ML-KEM; the default then drops it.
      if (!t.groups) t.groups = groupsWork(TLS_GROUPS_DEFAULT) ? TLS_GROUPS_DEFAULT : TLS_GROUPS_CLASSIC;
      // Read once here, so the server starts with exactly the files checked.
      return { ...t, options: readTls(t) };
    })(),
    redisPrefix: str('REDIS_PREFIX', /^[\w:.-]{1,64}$/, 'vanishly:', 'letters, digits and _ : . -, at most 64'),
    baseUrl,
    trustProxy: named('TRUST_PROXY', () => trustProxy(env.TRUST_PROXY)),
    hsts: sw('HSTS_ENABLE', false),
    template,
    // Name in the header and the page title; '' = the template's siteName (default Vanishly).
    siteName: str('SITE_NAME', /^[^\r\n]{1,80}$/, '', 'at most 80 characters on one line').trim(),
    // Light/dark at the first visit; '' = the template's defaultMode.
    defaultMode: str('THEME_DEFAULT_MODE', /^(auto|light|dark)$/, '', 'auto, light or dark'),
    templatesDir: str('TEMPLATE_DIR', /^\/\S*$/, '/var/lib/vanishly/templates', 'an absolute path'),
    translationsDir: str('LANG_TRANSLATIONS_DIR', /^\/\S*$/, '/var/lib/vanishly/translations', 'an absolute path'),
    defaultTtl,
    maxTtl,
    ttlOptions,
    confirmCheckbox: sw('CONFIRM_CHECKBOX_ENABLE', false),
    // Own label text per language (CONFIRM_TEXT_<CODE>), any: CONFIRM_TEXT for
    // the others; empty = the text from translations/ or the template.
    confirmText: {
      any: text('CONFIRM_TEXT'),
      ...Object.fromEntries(
        Object.keys(env)
          .filter((k) => CONFIRM_TEXT_LANG.test(k) && text(k))
          .map((k) => [k.slice(13).toLowerCase(), text(k)]),
      ),
    },
    maxViews: num('VIEWS_MAX', 10, 1, 100),
    maxSecretChars,
    minSecretChars: num('SECRET_MIN_CHARS', 1, 1, 1000000),
    minPassphraseLength: num('PASSPHRASE_MIN_LENGTH', 0, 0, 1000),
    passphraseClasses: named('PASSPHRASE_COMPLEXITY', () => classes(env.PASSPHRASE_COMPLEXITY || '')),
    // PASSPHRASE_REQUIRED: false (off), true (always) or unless-recipients
    // (only for secrets without recipients).
    passphraseRule: named('PASSPHRASE_REQUIRED', () =>
      String(env.PASSPHRASE_REQUIRED || '').trim().toLowerCase() === 'unless-recipients'
        ? /** @type {'off' | 'always' | 'unless-recipients'} */ ('unless-recipients')
        : flag(env.PASSPHRASE_REQUIRED, false)
          ? 'always'
          : 'off',
    ),
    passphraseAttempts: num('PASSPHRASE_ATTEMPTS', 5, 1, 100),
    // The "Generate" button: length and character classes (empty = all four).
    generatorLength: num('GENERATOR_LENGTH', 20, 8, 128),
    generatorClasses: named('GENERATOR_COMPLEXITY', () => classes(env.GENERATOR_COMPLEXITY || 'all')),
    // "Generate specific password": only its starting values; unset = like the "Generate" button
    // (length 0 / classes null: GENERATOR_LENGTH / _COMPLEXITY, filled in below).
    generatorExtended: {
      length: num('GENERATOR_EXTENDED_LENGTH', 0, 1, MAX_LENGTH),
      count: num('GENERATOR_EXTENDED_COUNT', 1, 1, MAX_COUNT),
      classes: named('GENERATOR_EXTENDED_COMPLEXITY', () => (env.GENERATOR_EXTENDED_COMPLEXITY ? classes(env.GENERATOR_EXTENDED_COMPLEXITY) : null)),
      pronounceable: sw('GENERATOR_EXTENDED_PRONOUNCEABLE', false),
      noAmbiguous: sw('GENERATOR_EXTENDED_NO_AMBIGUOUS', true),
      noVowels: sw('GENERATOR_EXTENDED_NO_VOWELS', false),
      exclude: str('GENERATOR_EXTENDED_EXCLUDE', /^[^\x00-\x1f\x7f]{1,200}$/, '', 'at most 200 characters, no control characters'),
    },
    receiptKeep: named('RECEIPT_KEEP', () => seconds(env.RECEIPT_KEEP, 7 * 86400, 0, 365 * 86400)),
    rateCreate: num('RATE_LIMIT_CREATE', 30, 0, 100000),
    rateRead: num('RATE_LIMIT_READ', 120, 0, 100000),
    rateWindow: named('RATE_LIMIT_WINDOW', () => seconds(env.RATE_LIMIT_WINDOW, 600, 1, 86400)),
    // Keys the IP hashes of the rate limits; '' = a random key per process (src/store.js).
    rateLimitKey: named('RATE_LIMIT_KEY', () => {
      const v = secretValue(env, 'RATE_LIMIT_KEY');
      if (v && !/^\S{32,}$/.test(v)) throw new Error('at least 32 characters, no whitespace (e.g. openssl rand -base64 48)');
      return v;
    }),
    // Who may create, read and use the admin area, by client IP (req.ip, TRUST_PROXY); empty = everybody.
    // An allow list lets only its networks in; the deny list always wins.
    ipAccess: {
      create: { allow: named('CREATE_ALLOWED_IPS', () => parseNetworks(env.CREATE_ALLOWED_IPS, 100)), deny: named('CREATE_DENIED_IPS', () => parseNetworks(env.CREATE_DENIED_IPS, 100)) },
      read: { allow: named('READ_ALLOWED_IPS', () => parseNetworks(env.READ_ALLOWED_IPS, 100)), deny: named('READ_DENIED_IPS', () => parseNetworks(env.READ_DENIED_IPS, 100)) },
      admin: { allow: named('ADMIN_ALLOWED_IPS', () => parseNetworks(env.ADMIN_ALLOWED_IPS, 100)), deny: named('ADMIN_DENIED_IPS', () => parseNetworks(env.ADMIN_DENIED_IPS, 100)) },
    },
    languages,
    defaultLang,
    // API_ENABLE=false: no public API; only this server's own pages may call it.
    api: sw('API_ENABLE', true),
    // MCP_ENABLE: the MCP server at /mcp (src/mcp.js); by default on with the API. Creating and
    // opening over it follow MCP_SERVER_CREATE_ENABLE / MCP_SERVER_OPEN_ENABLE, so by default it lists, shows and burns.
    mcp: sw('MCP_ENABLE', sw('API_ENABLE', true)),
    // MCP_OAUTH_ENABLE: MCP clients sign in through the browser (OAuth, src/oauth.js); needs sign-in, API_TOKEN_ENABLE and MCP (checked below).
    mcpOauth: sw('MCP_OAUTH_ENABLE', true),
    // MCP_PROTOCOL_VERSIONS: the MCP revisions /mcp serves (src/mcp.js), newest first.
    mcpVersions: named('MCP_PROTOCOL_VERSIONS', () => parseMcpVersions(env.MCP_PROTOCOL_VERSIONS)),
    apiDocs: sw('API_DOCS_ENABLE', true),
    // DOCS_URL: own documentation; the footer's "Docs" link points there instead of /docs.
    docsUrl: str('DOCS_URL', /^https?:\/\/[^/\s]+(\/\S*)?$/, '', 'an http(s):// address, e.g. https://wiki.example.com/vanishly'),
    // Features an operator can switch off (*_ENABLE=false); on by default,
    // except the four that let the server see a secret (API_/MCP_SERVER_CREATE_ENABLE, API_/MCP_SERVER_OPEN_ENABLE).
    features: {
      passphrase: sw('PASSPHRASE_ENABLE', true),
      views: sw('VIEWS_ENABLE', true),
      receipts: sw('RECEIPT_ENABLE', true),
      burn: sw('BURN_ENABLE', true),
      viewLog: sw('RECEIPT_VIEW_LOG_ENABLE', true),
      receiptShareLink: sw('RECEIPT_SHARE_LINK_ENABLE', false),
      generator: sw('GENERATOR_ENABLE', true),
      // GENERATOR_EXTENDED_ENABLE: "Generate specific password", on its own (GENERATOR_* are only its starting values).
      generatorExtended: sw('GENERATOR_EXTENDED_ENABLE', true),
      // The server encrypts / decrypts: over the API (POST /v1/share, /v1/open) and over MCP
      // (create_secret, open_secret) each on its own, since an AI client passes the secret on.
      shareApi: sw('API_SERVER_CREATE_ENABLE', false),
      openApi: sw('API_SERVER_OPEN_ENABLE', false),
      shareMcp: sw('MCP_SERVER_CREATE_ENABLE', false),
      openMcp: sw('MCP_SERVER_OPEN_ENABLE', false),
      // The download page /downloads and GET /api/v1/downloads (the command line clients).
      downloads: sw('DOWNLOADS_ENABLE', true),
      // DOWNLOADS_LINK_ENABLE: the "Downloads" link in the footer, next to "API".
      downloadsLink: sw('DOWNLOADS_LINK_ENABLE', true),
      // Single API endpoints the web pages do not need (create and reveal only).
      secretMetaApi: sw('API_SECRET_META_ENABLE', true),
      configApi: sw('API_CONFIG_ENABLE', true),
      meApi: sw('API_ME_ENABLE', true),
      // Endpoints the pages need: off, only this server's own pages may call them.
      // API_CREATE_ENABLE: true, false or vanishly (the default, see createClientsOnly).
      createApi: createMode !== false,
      revealApi: sw('API_REVEAL_ENABLE', true),
      receiptApi: sw('API_RECEIPT_ENABLE', true),
      apiIndex: sw('API_INDEX_ENABLE', true),
      langSwitch: sw('LANG_SWITCH_ENABLE', true),
      themeToggle: sw('THEME_TOGGLE_ENABLE', true),
      apiLink: sw('API_LINK_ENABLE', true),
      githubLink: sw('GITHUB_LINK_ENABLE', true),
      // The user documentation /docs and /docs/clients and its "Docs" links.
      docs: sw('DOCS_ENABLE', true),
      // DEMO_MODE_ENABLE: a test system; every new secret becomes DEMO_MODE_SECRET (off by default).
      demo: sw('DEMO_MODE_ENABLE', false),
    },
    // API_CREATE_ENABLE=vanishly: POST /api/v1/secrets only for the form and requests with X-Vanishly-Client.
    createClientsOnly: createMode === 'vanishly',
    demoSecret: env.DEMO_MODE_SECRET || DEMO_MODE_SECRET,
    // ACCESS_LOG_ENABLE, ACCESS_LOG_FORMAT: null = off.
    accessLog: sw('ACCESS_LOG_ENABLE', true)
      ? /** @type {'combined' | 'short'} */ (str('ACCESS_LOG_FORMAT', /^(combined|short)$/, 'combined', 'combined or short'))
      : null,
    // CLIENT_MIN_VERSION: Vanishly clients (X-Vanishly-Client) below it get 426;
    // CLIENT_RECOMMENDED_VERSION: below it they work and show a notice. Empty: no rule.
    // CLIENT_MIN_VERSION_BUILTIN_ENABLE: also refuse the versions below the minimums
    // built into this release (CLIENT_MIN_VERSIONS in src/downloads.js, raised for a CVE).
    clientVersions: {
      builtin: sw('CLIENT_MIN_VERSION_BUILTIN_ENABLE', true),
      min: str('CLIENT_MIN_VERSION', /^\d{1,6}\.\d{1,6}\.\d{1,6}$/, '', 'a version like 3.1.0'),
      recommended: str('CLIENT_RECOMMENDED_VERSION', /^\d{1,6}\.\d{1,6}\.\d{1,6}$/, '', 'a version like 3.1.0'),
    },
    auth,
    audit: auditConfig(env, auth?.secret || ''),
    // AUDIT_COMMENT_MODE: a comment per secret for the audit log (off, optional,
    // required); it is kept with the receipt, never with the secret.
    comment: {
      mode: /** @type {'off' | 'optional' | 'required'} */ (str('AUDIT_COMMENT_MODE', /^(off|optional|required)$/, 'off', 'off, optional or required')),
      max: num('AUDIT_COMMENT_MAX', 500, 10, 2000),
    },
    // RESPONSIBLE_MODE: people/groups who look after a secret (status, burn):
    // off, optional or required. Needs sign-in.
    responsible: str('RESPONSIBLE_MODE', /^(off|optional|required)$/, 'off', 'off, optional or required'),
    // RECEIPT_ACCESS: who may see the status page. link: whoever has the link
    // (without sign-in the only choice); signed-in: the creator, the
    // responsible people and those who opened the secret, after sign-in.
    statusAccess: str('RECEIPT_ACCESS', /^(link|signed-in)$/, env.AUTH_PROVIDER && env.AUTH_PROVIDER !== 'none' ? 'signed-in' : 'link', 'link or signed-in'),
  };
  const cv = config.clientVersions;
  if (cv.min && cv.recommended && compareVersions(/** @type {number[]} */ (parseVersion(cv.recommended)), /** @type {number[]} */ (parseVersion(cv.min))) < 0) {
    throw new Error('CLIENT_RECOMMENDED_VERSION is below CLIENT_MIN_VERSION');
  }
  if (config.minSecretChars > maxSecretChars) throw new Error('SECRET_MIN_CHARS is above SECRET_MAX_CHARS');
  if (env.DEMO_MODE_SECRET && !config.features.demo) throw new Error('DEMO_MODE_SECRET needs DEMO_MODE_ENABLE=true');
  const demoLen = config.demoSecret.length;
  if (config.features.demo && (config.minSecretChars > demoLen || maxSecretChars < demoLen)) {
    throw new Error(`DEMO_MODE_ENABLE=true needs SECRET_MIN_CHARS of at most ${demoLen} and SECRET_MAX_CHARS of at least ${demoLen} (the length of DEMO_MODE_SECRET)`);
  }
  if (config.redisTlsCa && !config.redisUrl.startsWith('rediss://')) throw new Error('REDIS_TLS_CA_FILE needs a rediss:// REDIS_URL (TLS)');
  /** PASSPHRASE_REQUIRED=true: every secret needs one. */
  const requirePassphrase = config.passphraseRule === 'always';
  if (!config.features.passphrase) {
    if (config.passphraseRule !== 'off') throw new Error(`PASSPHRASE_REQUIRED=${config.passphraseRule === 'always' ? 'true' : config.passphraseRule} needs PASSPHRASE_ENABLE=true`);
    if (config.minPassphraseLength || config.passphraseClasses.length) {
      throw new Error('PASSPHRASE_MIN_LENGTH and PASSPHRASE_COMPLEXITY need PASSPHRASE_ENABLE=true');
    }
  }
  if (config.generatorLength < config.generatorClasses.length) throw new Error('GENERATOR_LENGTH is too short for GENERATOR_COMPLEXITY');
  const ge = config.generatorExtended;
  ge.length ||= config.generatorLength;
  ge.classes ??= config.generatorClasses;
  try {
    pwgen(pwgenOptions(ge));
  } catch {
    throw new Error('GENERATOR_EXTENDED_*: these starting values cannot make a password (check the length and the characters left out)');
  }
  if (!config.features.receipts) config.features.burn = config.features.viewLog = config.features.receiptShareLink = false;
  if (!config.features.views) config.maxViews = 1;
  if (!config.auth && config.responsible !== 'off') throw new Error('RESPONSIBLE_MODE needs sign-in (AUTH_PROVIDER)');
  const respFilter = ['RESPONSIBLE_USERS_FILTER', 'RESPONSIBLE_GROUPS_FILTER'].find((k) => env[k]);
  if (respFilter && config.responsible === 'off') throw new Error(`${respFilter} needs RESPONSIBLE_MODE=optional or required`);
  if (config.auth?.responsibleOpen && config.responsible === 'off') throw new Error('RESPONSIBLE_OPEN_ENABLE needs RESPONSIBLE_MODE=optional or required');
  if (env.RESPONSIBLE_DIRECTORY_ONLY && config.responsible === 'off') throw new Error('RESPONSIBLE_DIRECTORY_ONLY needs RESPONSIBLE_MODE=optional or required');
  if (!config.auth && config.statusAccess === 'signed-in') throw new Error('RECEIPT_ACCESS=signed-in needs sign-in (AUTH_PROVIDER)');
  if (auth?.tokens?.comment === 'required' && !config.audit) throw new Error('API_TOKEN_COMMENT=required needs AUDIT_LOG_ENABLE=true (the comment goes into the audit log)');
  if (auth && config.audit === null && env.ADMIN_AUDIT_VIEW_ENABLE && flag(env.ADMIN_AUDIT_VIEW_ENABLE, true)) throw new Error('ADMIN_AUDIT_VIEW_ENABLE needs AUDIT_LOG_ENABLE=true');
  if (auth && config.audit && env.ADMIN_AUDIT_VIEW_ENABLE && flag(env.ADMIN_AUDIT_VIEW_ENABLE, true) && !config.audit.file && !config.audit.redis) {
    throw new Error('ADMIN_AUDIT_VIEW_ENABLE needs AUDIT_LOG_FILE or AUDIT_LOG_REDIS_ENABLE=true (stdout cannot be read back)');
  }
  // An explicit "true" whose prerequisites are missing would do nothing: stop instead.
  const asked = (/** @type {string} */ name) => Boolean(env[name]) && flag(env[name], false);
  if (auth && asked('ADMIN_BURN_ENABLE')) {
    if (!config.features.burn) throw new Error('ADMIN_BURN_ENABLE=true needs BURN_ENABLE=true (and RECEIPT_ENABLE=true)');
    if (!auth.admin.ui) throw new Error('ADMIN_BURN_ENABLE=true needs ADMIN_ENABLE=true');
    if (!auth.admin.any) throw new Error('ADMIN_BURN_ENABLE=true needs admins (ADMIN_USERS or ADMIN_GROUPS)');
    if (!config.audit?.redis) throw new Error('ADMIN_BURN_ENABLE=true needs AUDIT_LOG_ENABLE=true with AUDIT_LOG_REDIS_ENABLE=true (admins find the secrets in the audit stream)');
  }
  if (auth && !config.features.burn) auth.admin.burn = false;
  if (auth?.showViewer && !config.features.receipts) {
    if (env.RECEIPT_SHOW_VIEWER) throw new Error('RECEIPT_SHOW_VIEWER needs RECEIPT_ENABLE=true (it is shown on the status page)');
    auth.showViewer = null;
  }
  if (auth?.tokens?.required && auth.apiAudience) throw new Error('AUTH_API_AUDIENCE does not work with API_TOKEN_REQUIRED=true (the API then takes only Vanishly API tokens); set one of them');
  if (auth && env.MY_SECRETS_ENABLE && flag(env.MY_SECRETS_ENABLE, true) && !config.audit?.redis) throw new Error('MY_SECRETS_ENABLE needs AUDIT_LOG_ENABLE=true with AUDIT_LOG_REDIS_ENABLE=true (the overview reads the audit stream)');
  if (auth) auth.mySecrets = Boolean(auth.mySecrets && config.audit?.redis);
  if (auth) auth.admin.auditView = Boolean(auth.admin.auditView && auth.admin.ui && config.audit && (config.audit.file || config.audit.redis) && auth.admin.any);
  if (config.mcp && !config.api) throw new Error('MCP_ENABLE=true needs API_ENABLE=true (the MCP tools call the API)');
  if (asked('MCP_OAUTH_ENABLE') && !(config.mcp && auth?.tokens)) throw new Error('MCP_OAUTH_ENABLE=true needs MCP_ENABLE, sign-in (AUTH_PROVIDER) and API_TOKEN_ENABLE=true (the sign-in gives the client an API token)');
  config.mcpOauth = Boolean(config.mcpOauth && config.mcp && auth?.tokens);
  if (!config.api) {
    config.apiDocs = false;
    config.features.shareApi = false;
    config.features.openApi = false;
  }
  if (!config.mcp) {
    config.features.shareMcp = false;
    config.features.openMcp = false;
  }
  if (!config.api && !config.apiDocs) config.features.apiLink = false;
  return { ...config, requirePassphrase };
}

/** @typedef {ReturnType<typeof loadConfig>} Config */
