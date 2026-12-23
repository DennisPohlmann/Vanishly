// Vanishly - HTTP app: pages, JSON API (openapi/openapi.json), static files.

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isIP } from 'node:net';
import express from 'express';
import { Audit, normalize, parseTraceparent, sanitizeText, sizeBucket, verifyText } from './audit.js';
import { ADMIN_SCOPE, ipAllowed, isToken, PRIVILEGED, SERVICES_SCOPE, Tokens, SCOPES } from './tokens.js';
import { decryptSecret, encryptSecret, PBKDF2_ITERATIONS, unlockKey, verifierFor } from '../public/js/vanishly-crypto.js';
import { validId } from './store.js';
import { limiter } from './ratelimit.js';
import { Auth, RETURN } from './auth.js';
import { Users } from './users.js';
import { mcpRouter, SECRET_LINK, toolScopes } from './mcp.js';
import { oauthRouter } from './oauth.js';
import { ALGORITHMS, ARCH, clientStatus, loadDownloads, OS, SIGNER_REPO } from './downloads.js';
import { missingClasses } from '../public/js/rules.js';
import { escapeHtml, ROOT } from './theme.js';

/**
 * "3 days", "2 Wochen": the largest unit that divides the seconds evenly.
 * @param {number} s
 * @param {Record<string, string>} t
 */
export function duration(s, t) {
  for (const [u, n] of /** @type {const} */ ([['w', 604800], ['d', 86400], ['h', 3600], ['m', 60], ['s', 1]])) {
    if (s % n === 0) {
      const v = s / n;
      return (t[`unit.${u}.${v === 1 ? 1 : 'n'}`] || `{n}${u}`).replace('{n}', String(v));
    }
  }
  return `${s}s`;
}

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "manifest-src 'self'",
].join('; ');
// The API docs (Scalar) set inline styles; only that page allows them.
const CSP_DOCS = CSP.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'");

// Server-side passphrase stretches running now, in the whole process (see stretched in createApp).
let stretching = 0;
const STRETCH_MAX = 2;

class ApiError extends Error {
  /** @param {number} status @param {string} code @param {string} message @param {Record<string, any>} [extra] */
  constructor(status, code, message, extra = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

/**
 * The OpenAPI document as this server serves it: its version, the index
 * paths and only the endpoints switched on; schemas and tags no remaining
 * operation uses are left out. openapi/openapi.json itself stays complete.
 * @param {any} spec
 * @param {[string, string][]} on [method, path] pairs
 * @param {string} version
 * @param {boolean} [index] GET /api and /api/v1 (API_INDEX_ENABLE)
 */
export function servedSpec(spec, on, version, index = true) {
  const out = structuredClone(spec);
  out.info.version = version;
  const keep = new Set(on.map(([m, p]) => `${m.toLowerCase()} ${p}`));
  /** @type {Record<string, any>} */
  const paths = {};
  for (const [p, item] of Object.entries(out.paths)) {
    const ops = Object.fromEntries(Object.entries(item).filter(([m]) => ((p === '/' || p === '/v1') && index) || keep.has(`${m} ${p}`)));
    if (Object.keys(ops).length) paths[p] = ops;
  }
  out.paths = paths;
  // Components still referenced from the remaining paths (also through each other).
  const used = new Set();
  /** @param {any} v */
  const walk = (v) => {
    if (Array.isArray(v)) return v.forEach(walk);
    if (!v || typeof v !== 'object') return;
    for (const [k, x] of Object.entries(v)) {
      if (k === '$ref' && typeof x === 'string' && x.startsWith('#/components/') && !used.has(x)) {
        used.add(x);
        const [, , kind, name] = x.split('/');
        walk(out.components?.[kind]?.[name]);
      } else walk(x);
    }
  };
  walk(out.paths);
  for (const kind of ['schemas', 'responses', 'parameters', 'requestBodies', 'examples']) {
    const all = out.components?.[kind];
    if (!all) continue;
    for (const name of Object.keys(all)) if (!used.has(`#/components/${kind}/${name}`)) delete all[name];
  }
  const tags = new Set(Object.values(paths).flatMap((item) => Object.values(item).flatMap((op) => op.tags || [])));
  if (Array.isArray(out.tags)) out.tags = out.tags.filter((/** @type {any} */ t) => tags.has(t.name));
  return out;
}

/**
 * A CSV cell: quoted, and text that a spreadsheet would run as a formula
 * (=, +, -, @, tab, CR at the start) gets a ' in front.
 * @param {unknown} v
 */
export function csvCell(v) {
  const s = Array.isArray(v) ? v.join('; ') : String(v ?? '');
  // Also after leading blanks and as full-width ＝＋－＠, which some spreadsheets read as formulas.
  const safe = /^[\s\u3000]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]|^[\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

/** Text for a log line: line breaks out, so it cannot forge further lines. @param {string} s */
const oneLine = (s) => String(s).replace(/[\r\u2028\u2029]/g, ' ').replace(/\n/g, '');
/** Access log: a path or URL without query and with ids of secrets and receipts as :id. @param {string} url */
const maskIds = (url) => url.split(/[?#]/)[0].replace(/[A-Za-z0-9_-]{22}/g, ':id');
/** Access log, as nginx does: quotes, backslashes and control characters as \xHH. @param {string} s */
export const logEscape = (s) => s.replace(/["\\\x00-\x1f\x7f-\x9f\u2028\u2029]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** Access log time as nginx and httpd write it, in the local time zone (TZ): 22/Dec/2026:11:45:01 +0100. @param {Date} d */
export function clfTime(d) {
  const p = (/** @type {number} */ n) => String(n).padStart(2, '0');
  const off = -d.getTimezoneOffset();
  const zone = `${off < 0 ? '-' : '+'}${p(Math.floor(Math.abs(off) / 60))}${p(Math.abs(off) % 60)}`;
  return `${p(d.getDate())}/${MONTHS[d.getMonth()]}/${d.getFullYear()}:${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${zone}`;
}

/** A file served from memory, with its ETag. @param {string | Buffer} body */
const cached = (body) => ({ body, etag: `"${createHash('sha256').update(body).digest('base64url').slice(0, 27)}"` });

/**
 * @param {{ config: import('./config.js').Config, store: import('./store.js').Store,
 *   theme: import('./theme.js').Theme, version: string, auth?: Auth | null, audit?: Audit | null, downloadsDir?: string }} deps
 */
export function createApp({ config, store, theme, version, auth: authIn, audit: auditIn, downloadsDir = join(ROOT, 'downloads') }) {
  const app = express();
  // Sign-in (AUTH_PROVIDER); null = off, Vanishly works without any login.
  const auth = authIn === undefined ? (config.auth ? new Auth(config.auth, store) : null) : authIn;
  // AUDIT_LOG_ENABLE (src/audit.js); null = off.
  const audit = auditIn === undefined ? (config.audit ? new Audit(config.audit, { redis: store.redis, p: store.p, version }) : null) : auditIn;
  // API_TOKEN_ENABLE (src/tokens.js): personal API tokens; needs sign-in.
  const tokens = auth?.c.tokens ? new Tokens(auth.c.tokens, store, auth.c, (k, v) => auth.hash(k, v)) : null;
  if (tokens && auth?.directory) tokens.groupsNow = (sub, email) => auth.groupsNow(sub, email);
  app.locals.audit = audit;
  app.locals.tokens = tokens;
  // AUTH_PROVIDER=local: the accounts (src/server.js creates the first admin).
  const users = auth?.users || null;
  app.locals.users = users;
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);
  app.set('etag', false);

  const maxCtLen = Math.ceil(((config.maxSecretChars * 4 + 16) * 4) / 3);
  const ttlOptions = config.ttlOptions;

  // Security headers on everything; no caching of pages or API answers.
  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': /^\/api\/?$/.test(req.path) ? CSP_DOCS : auth ? auth.csp(CSP) : CSP,
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
      'X-Robots-Tag': 'noindex, nofollow',
    });
    if (config.hsts) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    if (!req.path.startsWith('/static/') && !req.path.startsWith('/theme/')) {
      res.set('Cache-Control', 'no-store');
    }
    next();
  });

  // AUDIT_LOG_ENABLE: a run id per request (X-Run-Id or X-Request-Id from the
  // caller, else new) and the W3C trace context; both go into the events
  // and back in the answer.
  if (audit) {
    app.use((req, res, next) => {
      const tp = parseTraceparent(req.get('traceparent'));
      const given = [req.get('x-run-id'), req.get('x-request-id')].find((v) => typeof v === 'string' && /^[\w.:@/+=-]{1,128}$/.test(v));
      const runId = given || randomUUID();
      const spanId = randomBytes(8).toString('hex');
      res.locals.run = { runId, traceId: tp?.traceId || '', spanId: tp ? spanId : '' };
      res.set({ 'X-Run-Id': runId, 'X-Request-Id': runId });
      if (tp) res.set('traceparent', `00-${tp.traceId}-${spanId}-${tp.flags}`);
      next();
    });
  }

  // Access log (ACCESS_LOG_ENABLE): one line per request on stdout, in the
  // combined format of nginx and httpd or short (without IPs and user agents).
  // Ids of secrets and receipts become :id and the query string is left out
  // (sign-in codes), also in the referer.
  if (config.accessLog) {
    const format = config.accessLog;
    app.use((req, res, next) => {
      const start = process.hrtime.bigint();
      const at = new Date();
      res.on('finish', () => {
        const path = maskIds(req.originalUrl);
        if (format === 'short') {
          const ms = Number(process.hrtime.bigint() - start) / 1e6;
          console.log(`${req.method} ${oneLine(path)} ${res.statusCode} ${ms.toFixed(1)}ms`);
          return;
        }
        const bytes = res.getHeader('content-length');
        const referer = req.get('referer');
        // logEscape already escapes every control character; oneLine is the barrier CodeQL recognizes.
        console.log(
          oneLine(
            `${req.ip && isIP(req.ip) ? req.ip : '-'} - - [${clfTime(at)}] "${logEscape(`${req.method} ${path} HTTP/${req.httpVersion}`)}" ${res.statusCode} ${bytes === undefined ? '-' : Number(bytes)} ` +
              `"${referer ? logEscape(maskIds(referer)) : '-'}" "${logEscape(req.get('user-agent') || '-')}"`,
          ),
        );
      });
      next();
    });
  }

  // Language, only among the served ones (LANG_AVAILABLE): while visitors may
  // switch, ?lang= (remembered in a cookie) and the cookie; then the
  // browser's Accept-Language; then LANG_DEFAULT.
  const langs = theme.languages;
  app.use((req, res, next) => {
    const q = theme.langSwitch && typeof req.query.lang === 'string' ? req.query.lang : '';
    const c = theme.langSwitch ? /(?:^|;\s*)lang=(\w+)/.exec(req.headers.cookie || '')?.[1] || '' : '';
    /** @type {string} */
    let lang = '';
    if (langs.includes(q)) {
      lang = q;
      res.cookie('lang', q, { maxAge: 365 * 86400 * 1000, sameSite: 'lax', httpOnly: true, path: '/' });
    } else if (langs.includes(c)) {
      lang = c;
    } else {
      // The browser decides only when it names a served language ("*" or
      // nothing: LANG_DEFAULT).
      const pick = req.acceptsLanguages(...langs);
      const asked = String(req.headers['accept-language'] || '').toLowerCase();
      lang = pick && new RegExp(`(^|,)\\s*${pick}(-|;|,|$)`).test(asked) ? pick : theme.defaultLang;
    }
    res.locals.lang = lang;
    next();
  });

  // Who is signed in (session cookie, or a bearer token on the API).
  /** @param {import('express').Response} res @returns {import('./auth.js').User | null} */
  const userOf = (res) => res.locals.user || null;
  /** @param {import('express').Request} req */
  const assetPath = (req) => req.path.startsWith('/static/') || req.path.startsWith('/theme/') || req.path === '/healthz';
  if (auth) {
    // Every request the sign-in check below looks up (session or token in
    // Redis): a ceiling per client IP well above the per-endpoint limits,
    // which still count as before. Static files and /healthz are not counted.
    const rateAll = 10 * Math.max(config.rateRead, config.rateCreate);
    app.use(
      limiter({
        store,
        bucket: 'all',
        limit: rateAll,
        window: config.rateWindow,
        skip: assetPath,
        onLimit: (req, res, _next, retryAfter) => {
          res.set('Retry-After', String(retryAfter));
          if (req.path.startsWith('/api/') || req.path === '/mcp') return void res.status(429).json({ error: 'rate_limited', message: 'Too many requests' });
          errorPage(req, res, 429, theme.strings[lang(res)]['error.ratelimit']);
        },
      }),
    );
    app.use(async (req, res, next) => {
      if (assetPath(req)) return next();
      try {
        const bearer = /^Bearer\s+(\S+)$/i.exec(req.get('authorization') || '')?.[1] || '';
        if (tokens && isToken(bearer)) {
          // A personal API token: acts as its owner (src/tokens.js).
          const r = await tokens.verify(bearer, req.ip || '');
          // A token an MCP client got by signing in (audience "mcp") works only at /mcp (RFC 8707).
          if (r.ok && r.record.aud === 'mcp' && req.path !== '/mcp') {
            res.locals.user = null;
            res.locals.tokenDenied = { ok: false, reason: 'wrong_audience', record: r.record };
          } else if (r.ok) {
            const t = r.record;
            // scopes: what the token may do under the owner's policy of today.
            res.locals.user = { name: t.ownerName, user: t.owner, ids: t.ids, token: { id: t.id, name: t.name, scopes: r.scopes }, ...(t.svc ? { service: t.svc } : {}) };
            res.locals.tokenGranted = t.scopes;
          } else {
            res.locals.user = null;
            res.locals.tokenDenied = r;
          }
        } else if (tokens?.c.required && bearer && req.path.startsWith('/api/')) {
          // API_TOKEN_REQUIRED: no other bearer tokens (AUTH_API_AUDIENCE).
          res.locals.user = null;
          res.locals.tokenDenied = { ok: false, reason: 'token_required' };
        } else {
          res.locals.user = await auth.user(req);
        }
      } catch (err) {
        console.error(`auth: ${/** @type {Error} */ (err).message}`);
        res.locals.user = null;
      }
      next();
    });
  }

  // Static files: the app's own (public/) and the active template.
  const staticOpts = { dotfiles: /** @type {const} */ ('deny'), index: false, maxAge: '1h', fallthrough: true };
  app.use('/static', express.static(join(ROOT, 'public'), staticOpts));
  // theme.css from memory (read with the views at start), no file access per request.
  const themeCss = cached(theme.css);
  app.get('/theme/theme.css', (_req, res) => {
    res.set({ 'Cache-Control': 'public, max-age=3600', ETag: themeCss.etag }).type('css').send(themeCss.body);
  });
  app.use('/theme/assets', express.static(join(theme.dir, 'assets'), staticOpts));

  app.get('/healthz', async (_req, res) => {
    // Redis must accept writes, not only answer: else nothing can be viewed or burned.
    const ok = await store.writable().catch(() => false);
    res.status(ok ? 200 : 503).type('text/plain').send(ok ? 'ok' : 'unavailable');
  });

  // ---------------------------------------------------------------- IP access
  // CREATE_/READ_/ADMIN_ALLOWED_IPS and _DENIED_IPS: which client IPs may
  // create, read, or use the admin area. Empty lists = everybody.
  /** @param {import('express').Request} req @param {'create' | 'read' | 'admin'} kind */
  const ipOk = (req, kind) => {
    const a = config.ipAccess[kind];
    if (a.deny.length && ipAllowed(req.ip || '', a.deny)) return false;
    return !a.allow.length || ipAllowed(req.ip || '', a.allow);
  };
  // Express matches paths case-insensitively and with a trailing slash: so does this.
  /** @param {import('express').Request} req */
  const ipPath = (req) => req.path.toLowerCase().replace(/\/+$/, '') || '/';
  /** @param {string} p path below /api @returns {'create' | 'read' | 'admin' | ''} */
  const apiIpKind = (p) => {
    if (/^\/v1\/admin(\/|$)/.test(p)) return 'admin';
    if (/^\/v1\/(secrets\/[^/]+(\/reveal)?|open)$/.test(p)) return 'read';
    if (/^\/v1\/(secrets|share|groups|people)$/.test(p) || p.startsWith('/v1/receipts/') || p.startsWith('/v1/me/secrets/')) return 'create';
    return '';
  };
  /** @param {string} p @returns {'create' | 'read' | 'admin' | ''} */
  const pageIpKind = (p) => {
    if (p === '/') return 'create';
    if (p.startsWith('/s/')) return 'read';
    // The status pages: by the receipt link, or from "My secrets" (MY_SECRETS_DETAILS_ENABLE).
    if (p.startsWith('/r/') || p.startsWith('/secrets/')) return 'create';
    if (p === '/admin' || p.startsWith('/admin/')) return 'admin';
    return '';
  };

  // ---------------------------------------------------------------- API
  const api = express.Router();
  api.use((req, _res, next) => {
    const kind = apiIpKind(ipPath(req));
    next(kind && !ipOk(req, kind) ? new ApiError(403, 'ip_denied', 'Not allowed from this network') : undefined);
  });
  // A switched-off endpoint (*_ENABLE): 404, but told apart from a wrong path.
  const disabled = () => new ApiError(404, 'endpoint_disabled', 'This endpoint is disabled on this server');
  // DOWNLOADS_ENABLE: the command line clients in downloads/, read once (src/downloads.js).
  const downloads = config.features.downloads ? loadDownloads(downloadsDir) : { files: [], sums: {} };
  // CLIENT_MIN_VERSION / CLIENT_RECOMMENDED_VERSION and the built-in minimums
  // (CLIENT_MIN_VERSIONS, CLIENT_MIN_VERSION_BUILTIN_ENABLE) for Vanishly's own
  // clients (X-Vanishly-Client); calls without the header are not affected.
  api.use((req, res, next) => {
    const { status, min } = clientStatus(req.get('x-vanishly-client'), config.clientVersions);
    if (status === 'outdated') res.set('X-Vanishly-Client-Recommended', config.clientVersions.recommended);
    if (status !== 'refused') return next();
    const dl = config.features.downloads ? { downloadUrl: `${origin(req)}/downloads` } : {};
    next(new ApiError(426, 'client_outdated', `This client is too old for this server; version ${min} or newer is needed`, { minVersion: min, ...dl }));
  });
  // MY_SECRETS_ENABLE: "My secrets" (page, menu entry, API) only with sign-in and the audit stream in Redis.
  const mySecretsOn = Boolean(auth?.c.mySecrets && audit?.c.redis);
  // MY_SECRETS_DETAILS_ENABLE: the status page of the user's own secrets from "My secrets" (needs receipts).
  const myDetailsOn = Boolean(mySecretsOn && auth?.c.secretDetails && config.features.receipts);
  // MY_SECRETS_DETAILS_ENABLE: the same status page from the admins' Secrets tab (any secret).
  const adminDetailsOn = Boolean(auth?.c.admin.ui && auth.c.secretDetails && audit?.c.redis && config.features.receipts);
  // AUTH_PROVIDER=local: the "Users" tab and its admin API.
  const usersOn = Boolean(users && auth?.c.admin.ui);
  // API_SERVICE_ACCOUNT_OWNERS_ENABLE: "My service accounts" (page, menu entry, API).
  const ownersOn = Boolean(tokens?.c.services && tokens.c.owners.enabled);
  /**
   * Is this person an owner: by address or (API_SERVICE_ACCOUNT_OWNER_TYPES)
   * as a member of an owner group? Entries of a type switched off do not count.
   * @param {import('./tokens.js').Service} svc @param {import('./auth.js').User} u
   */
  const isOwnerOf = (svc, u) => {
    const { types = [], usersFilter = null, groupsFilter = null } = tokens?.c.owners || {};
    // API_SERVICE_ACCOUNT_OWNER_*_FILTER: stored owners that no longer match do not count.
    const mine = (/** @type {string | undefined} */ a) => Boolean(a && svc.owners.includes(a) && (!usersFilter || usersFilter.test(a)));
    if (types.includes('users') && (mine(u.user) || mine(u.mail))) return true;
    return Boolean(auth) && types.includes('groups') && svc.ownerGroups.some((g) => (!groupsFilter || groupsFilter.test(g)) && u.ids.includes(/** @type {Auth} */ (auth).hash('g', g)));
  };
  // The endpoints switched on (*_ENABLE, sign-in features): the /api index
  // and the served OpenAPI document both list exactly these.
  const f = config.features;
  /** @type {[boolean | undefined, string, string][]} */
  const endpointTable = [
    [f.configApi, 'GET', '/v1/config'],
    [f.downloads, 'GET', '/v1/downloads'],
    [f.createApi, 'POST', '/v1/secrets'],
    [f.shareApi, 'POST', '/v1/share'],
    [f.secretMetaApi, 'GET', '/v1/secrets/{id}'],
    [f.revealApi, 'POST', '/v1/secrets/{id}/reveal'],
    [f.openApi, 'POST', '/v1/open'],
    [f.receipts && f.receiptApi, 'GET', '/v1/receipts/{id}'],
    [f.receipts && f.burn && f.receiptApi, 'POST', '/v1/receipts/{id}/burn'],
    [Boolean(auth) && f.meApi, 'GET', '/v1/me'],
    [mySecretsOn, 'GET', '/v1/me/secrets'],
    [myDetailsOn, 'GET', '/v1/me/secrets/{ref}'],
    [myDetailsOn && f.burn, 'POST', '/v1/me/secrets/{ref}/burn'],
    [adminDetailsOn, 'GET', '/v1/admin/secrets/{ref}'],
    [Boolean(auth?.c.groups.any || auth?.c.groups.list.length), 'GET', '/v1/groups'],
    [Boolean(auth?.c.userGroups.length), 'GET', '/v1/people'],
    [Boolean(auth && tokens?.c.recipients), 'GET', '/v1/people/service-accounts'],
    [Boolean(tokens), 'GET', '/v1/tokens'],
    [Boolean(tokens), 'POST', '/v1/tokens'],
    [Boolean(tokens), 'POST', '/v1/tokens/{id}/revoke'],
    [Boolean(tokens && auth?.c.admin.any), 'GET', '/v1/admin/tokens'],
    [Boolean(tokens && auth?.c.admin.any), 'POST', '/v1/admin/tokens/{id}/revoke'],
    [Boolean(auth?.c.admin.auditView), 'GET', '/v1/admin/audit'],
    [Boolean(tokens?.c.adminPolicy), 'GET', '/v1/admin/token-policies'],
    [Boolean(auth?.c.admin.ui && auth.c.admin.any), 'GET', '/v1/admin/status'],
    [Boolean(auth?.c.admin.ui && audit?.c.redis && auth.c.admin.any), 'GET', '/v1/admin/secrets'],
    [Boolean(auth?.c.admin.burn && audit?.c.redis), 'POST', '/v1/admin/secrets/{ref}/burn'],
    [usersOn, 'GET', '/v1/admin/users'],
    [usersOn, 'POST', '/v1/admin/users'],
    [usersOn, 'POST', '/v1/admin/users/{user}'],
    [usersOn, 'POST', '/v1/admin/users/{user}/password'],
    [usersOn, 'POST', '/v1/admin/users/{user}/delete'],
    [Boolean(tokens?.c.services), 'GET', '/v1/admin/service-accounts'],
    [Boolean(tokens?.c.services), 'POST', '/v1/admin/service-accounts'],
    [Boolean(tokens?.c.services), 'POST', '/v1/admin/service-accounts/{name}'],
    [Boolean(tokens?.c.services), 'POST', '/v1/admin/service-accounts/{name}/delete'],
    [Boolean(tokens?.c.services), 'GET', '/v1/admin/service-accounts/{name}/tokens'],
    [Boolean(tokens?.c.services), 'POST', '/v1/admin/service-accounts/{name}/tokens'],
    [Boolean(tokens?.c.services), 'POST', '/v1/admin/service-accounts/{name}/tokens/{id}/rotate'],
    [ownersOn, 'GET', '/v1/service-accounts'],
    [ownersOn, 'POST', '/v1/service-accounts/{name}'],
    [ownersOn, 'GET', '/v1/service-accounts/{name}/tokens'],
    [ownersOn, 'POST', '/v1/service-accounts/{name}/tokens'],
    [ownersOn, 'POST', '/v1/service-accounts/{name}/tokens/{id}/rotate'],
    [ownersOn, 'POST', '/v1/service-accounts/{name}/tokens/{id}/revoke'],
    [Boolean(tokens?.c.adminPolicy), 'POST', '/v1/admin/token-policies'],
    [Boolean(auth?.c.admin.auditView && audit?.c.file), 'GET', '/v1/admin/audit/verify'],
  ];
  const endpointsOn = endpointTable.filter(([on]) => on).map(([, method, path]) => /** @type {[string, string]} */ ([method, path]));
  api.use(express.json({ limit: Math.max(64 * 1024, maxCtLen * 2) }));

  // ---------------------------------------------------------------- audit
  /** The route of a request without ids ("/api/v1/secrets/:id/reveal"). @param {import('express').Request} req */
  const routeOf = (req) => (req.route?.path ? `${req.baseUrl}${req.route.path}` : req.originalUrl.split('?')[0].replace(/[A-Za-z0-9_-]{22}/g, ':id').replace(/[A-Za-z0-9_]*[0-9a-f]{16}_/g, ':token').slice(0, 200));
  /**
   * A header with free text (X-Audit-Comment, X-On-Behalf-Of): percent-encoded
   * or raw UTF-8, cleaned like any comment.
   * @param {import('express').Request} req @param {string} name @param {number} max
   */
  const headerText = (req, name, max) => {
    const raw = req.get(name);
    if (typeof raw !== 'string' || !raw) return '';
    let v = raw;
    try {
      v = /%[0-9a-f]{2}/i.test(raw) ? decodeURIComponent(raw) : Buffer.from(raw, 'latin1').toString('utf8');
    } catch {}
    return sanitizeText(v, max);
  };
  /** Who acts: the signed-in user, an API token (with its owner), an app or nobody. @param {import('express').Request} req @param {import('express').Response} res */
  const actorOf = (req, res) => {
    const u = userOf(res);
    if (!u) return /** @type {import('./audit.js').Actor} */ ({ type: 'anonymous' });
    if (u.token && u.service) return /** @type {import('./audit.js').Actor} */ ({ type: 'service_account', user: u.user, name: u.name, token: { id: u.token.id, name: u.token.name }, onBehalfOf: headerText(req, 'x-on-behalf-of', 200) });
    if (u.token) return /** @type {import('./audit.js').Actor} */ ({ type: 'api_token', user: u.user, name: u.name, token: { id: u.token.id, name: u.token.name }, onBehalfOf: headerText(req, 'x-on-behalf-of', 200) });
    if (u.app) return /** @type {import('./audit.js').Actor} */ ({ type: 'app', name: u.name, onBehalfOf: headerText(req, 'x-on-behalf-of', 200) });
    return /** @type {import('./audit.js').Actor} */ ({ type: 'user', user: u.user, name: u.name, ...(u.email ? { email: u.email } : {}) });
  };
  /**
   * Writes an audit event for this request. critical: with AUDIT_LOG_FAIL=closed
   * a failed write throws (503), so the caller refuses or undoes the action.
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} type
   * @param {Partial<import('./audit.js').AuditEvent>} [e] @param {boolean} [critical]
   */
  const ev = async (req, res, type, e = {}, critical = false) => {
    if (!audit) return;
    res.locals.audited = true;
    const run = res.locals.run || {};
    try {
      await audit.log({
        type,
        outcome: 'success',
        actor: actorOf(req, res),
        runId: run.runId,
        traceId: run.traceId,
        spanId: run.spanId,
        source: { ip: audit.ip(req.ip || ''), userAgent: audit.c.userAgent ? sanitizeText(req.get('user-agent') || '', 300) : '' },
        http: { method: req.method, route: routeOf(req) },
        ...e,
      });
    } catch {
      if (critical) throw new ApiError(503, 'audit_unavailable', 'The audit log cannot be written right now; nothing was done');
    }
  };
  /** AUDIT_LOG_FAIL=closed: refuse before anything changes while the log fails. */
  const auditReady = () => {
    if (audit && !audit.ready()) throw new ApiError(503, 'audit_unavailable', 'The audit log cannot be written right now; nothing was done');
  };
  /**
   * The critical event of a change already written: if it cannot be logged,
   * undo puts the old state back, so "nothing was done" (503) stays true.
   * Steps that cannot be undone (revoking tokens) come after this.
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} type
   * @param {Partial<import('./audit.js').AuditEvent>} e @param {() => Promise<unknown>} undo
   */
  const changeLogged = async (req, res, type, e, undo) => {
    try {
      await ev(req, res, type, e, true);
    } catch (err) {
      await undo();
      throw err;
    }
  };
  /** The tokens revokeTokensOf would revoke now, for the event written before. @param {string} owner */
  const activeTokensOf = async (owner) => (tokens ? (await tokens.list(owner)).filter((t) => Tokens.active(t)) : []);
  /** The comment of a request: the "comment" field, else X-Audit-Comment. @param {import('express').Request} req @param {any} b */
  const commentOf = (req, b) => (b && typeof b.comment === 'string' ? sanitizeText(b.comment, config.comment.max) : headerText(req, 'x-audit-comment', config.comment.max));
  /**
   * AUDIT_COMMENT_MODE for a new secret: checked and returned (cleaned).
   * @param {import('express').Request} req @param {import('express').Response} res @param {any} b
   */
  const secretComment = (req, res, b) => {
    if (b.comment !== undefined && b.comment !== null && (typeof b.comment !== 'string' || b.comment.length > config.comment.max * 2)) {
      throw new ApiError(400, 'invalid_comment', `comment must be a string of at most ${config.comment.max} characters`);
    }
    const c = commentOf(req, b);
    if (config.comment.mode === 'off') {
      if (typeof b.comment === 'string' && b.comment.trim()) throw new ApiError(400, 'comment_disabled', 'Comments are switched off on this server');
      return userOf(res)?.token ? c : '';
    }
    if (config.comment.mode === 'required' && !c) throw new ApiError(400, 'comment_required', 'This server requires a comment (what the secret is for)');
    return c;
  };
  /**
   * The people of a secret, as names for the log and the status page; names:
   * the full name of each of users ("" unknown), only when one is known.
   * @param {{ users: string[], groups: string[], names?: string[], services?: string[] }} p
   */
  const people = (p) => ({ users: p.users, groups: p.groups, ...(p.names?.some(Boolean) ? { names: p.names } : {}), ...(p.services?.length ? { serviceAccounts: p.services } : {}) });
  /**
   * The pages show directory groups (RECIPIENTS_GROUPS=*, kept by id in the
   * log) by name and mail, never by their id.
   * @param {{ recipients: string[] }[]} list
   */
  const showGroups = async (list) => {
    const labels = auth ? await auth.groupLabels(list.flatMap((x) => x.recipients)) : new Map();
    if (labels.size) for (const x of list) x.recipients = x.recipients.map((v) => labels.get(v) || v);
    return list;
  };

  // API_TOKEN_ENABLE: refused tokens, API_TOKEN_REQUIRED, scopes, the token's rate
  // limit, API_TOKEN_COMMENT; and every token call is logged.
  if (tokens) {
    api.use(async (req, res, next) => {
      try {
        const d = res.locals.tokenDenied;
        if (d) {
          const type = d.reason === 'expired' ? 'api.token_expired' : d.reason === 'ip_denied' ? 'api.ip_denied' : d.reason === 'wrong_audience' ? 'api.token_audience_denied' : 'api.token_denied';
          const r = d.record;
          await ev(req, res, type, {
            outcome: 'denied',
            reason: d.reason,
            ...(r ? { actor: { type: 'api_token', user: r.owner, name: r.ownerName, token: { id: r.id, name: r.name } } } : {}),
            details: r && d.reason === 'ip_denied' ? { allowed_networks: r.ips } : r && d.reason === 'wrong_audience' ? { audience: r.aud } : undefined,
          });
          if (d.reason === 'ip_denied') throw new ApiError(403, 'ip_not_allowed', 'This token may not be used from this address');
          if (d.reason === 'token_required') throw new ApiError(401, 'token_required', `This server takes only its own API tokens (${tokens?.c.prefix}...)`);
          if (d.reason === 'wrong_audience') throw new ApiError(401, 'invalid_token', 'This token is valid only for the MCP server (/mcp)');
          throw new ApiError(401, d.reason === 'expired' ? 'token_expired' : 'invalid_token', d.reason === 'expired' ? 'The token has expired' : 'The token is unknown, revoked or malformed');
        }
        const u = userOf(res);
        if (u?.token) {
          // Every call with a token, with its answer: "api.token_used".
          res.on('finish', () => {
            // MCP (src/mcp.js) answers 200 around the API call; apiStatus is the call's own.
            const st = res.locals.apiStatus ?? res.statusCode;
            ev(req, res, 'api.token_used', {
              outcome: st < 400 ? 'success' : st >= 500 ? 'error' : 'denied',
              reason: res.locals.errorCode,
              comment: commentOf(req, req.body),
              http: { method: req.method, route: routeOf(req), status: st },
            });
          });
          if (tokens.c.rateLimit) {
            const r = await store.rateLimit('tok', u.token.id, tokens.c.rateLimit, config.rateWindow);
            if (!r.ok) {
              res.set('Retry-After', String(r.retryAfter));
              throw new ApiError(429, 'rate_limited', 'Too many requests with this token');
            }
          }
          if (tokens.c.comment === 'required' && req.method === 'POST' && !commentOf(req, req.body)) {
            throw new ApiError(400, 'comment_required', 'This server requires a comment on every API call (X-Audit-Comment or "comment")');
          }
          return next();
        }
        // API_TOKEN_REQUIRED: without a token only this server's own pages.
        if (tokens.c.required && /^\/v1\//.test(req.path) && !fromPage(req)) {
          await ev(req, res, 'api.denied', { outcome: 'denied', reason: 'token_required' });
          throw new ApiError(401, 'token_required', `This server requires an API token (Authorization: Bearer ${tokens.c.prefix}...); create one on the API tokens page`);
        }
        next();
      } catch (err) {
        next(err);
      }
    });
  }
  /**
   * A token needs the scope for this call (create, read, status, burn); a refusal
   * is logged as "api.scope_denied" (the token lacks it, or the owner's
   * policy took it away since).
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} scope
   */
  const needScope = async (req, res, scope) => {
    const t = userOf(res)?.token;
    if (!t || t.scopes.includes(scope)) return;
    const granted = /** @type {string[]} */ (res.locals.tokenGranted || []);
    const reason = granted.includes(scope) ? 'policy' : 'not_granted';
    await ev(req, res, 'api.scope_denied', { outcome: 'denied', reason, details: { scope, token_scopes: granted, allowed_now: t.scopes } });
    throw new ApiError(403, 'insufficient_scope', reason === 'policy' ? `The scope "${scope}" of this token is no longer allowed for its owner` : `This token lacks the scope "${scope}"`, { scope });
  };

  /**
   * The people and group search is for picking recipients (and owners): a token
   * needs "create", or a service account's "admin" or "services".
   * @param {import('express').Request} req @param {import('express').Response} res
   */
  const searchScope = async (req, res) => {
    const t = userOf(res)?.token;
    if (t && !t.scopes.includes('admin') && !t.scopes.includes('services')) await needScope(req, res, 'create');
  };

  /** @type {import('./ratelimit.js').OnLimit} */
  const apiLimited = (_req, res, next, retryAfter) => {
    res.set('Retry-After', String(retryAfter));
    next(new ApiError(429, 'rate_limited', 'Too many requests'));
  };
  const limiters = {
    create: limiter({ store, bucket: 'create', limit: config.rateCreate, window: config.rateWindow, onLimit: apiLimited }),
    read: limiter({ store, bucket: 'read', limit: config.rateRead, window: config.rateWindow, onLimit: apiLimited }),
  };
  /** @param {'create' | 'read'} bucket */
  const limit = (bucket) => limiters[bucket];

  /** @param {any} body */
  const options = (body) => {
    const ttl = body.ttl ?? config.defaultTtl;
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > config.maxTtl) {
      throw new ApiError(400, 'invalid_ttl', `ttl must be an integer from 60 to ${config.maxTtl}`);
    }
    const views = body.views ?? 1;
    if (!Number.isInteger(views) || views < 1 || views > config.maxViews) {
      throw new ApiError(400, 'invalid_views', `views must be an integer from 1 to ${config.maxViews}`);
    }
    return { ttl, views };
  };

  /** @param {import('express').Request} req */
  const origin = (req) => config.baseUrl || `${req.protocol}://${req.get('host')}`;

  /** @param {Awaited<ReturnType<typeof store.create>>} s */
  const created = (s) => ({
    id: s.id,
    receiptId: s.receiptId,
    secretPath: `/s/${s.id}`,
    receiptPath: s.receiptId ? `/r/${s.receiptId}` : null,
    expires: new Date(s.expires).toISOString(),
    views: s.views,
    passphrase: s.passphrase,
    restricted: s.restricted,
  });

  /** @param {any} v @param {RegExp} re */
  const check = (v, re) => typeof v === 'string' && re.test(v);

  // AUTH_CREATE=signed-in: only signed-in users (or API tokens) create secrets.
  /** @param {import('express').Response} res */
  const mayCreate = (res) => {
    if (auth?.c.createNeedsLogin && !userOf(res)) throw new ApiError(401, 'login_required', 'Sign in first: this server lets only signed-in users create secrets');
  };

  /**
   * "recipients" (addresses) and "recipientGroups" of a new secret, as hashes.
   * @param {any} b
   * @param {import('express').Response} res
   */
  /**
   * PASSPHRASE_REQUIRED: is a passphrase needed for a secret with these
   * recipients? The error says why.
   * @param {unknown[]} to
   */
  const passphraseNeeded = (to) => {
    if (config.passphraseRule === 'always') return new ApiError(400, 'passphrase_required', 'This server requires a passphrase');
    if (config.passphraseRule === 'unless-recipients' && !to.length) {
      return new ApiError(400, 'passphrase_required', 'A passphrase is required when no recipients are given');
    }
    return null;
  };
  /**
   * People and groups of a new secret (recipients or responsible), checked
   * the same way and returned as hashes, with what the status page shows.
   * @param {unknown} usersIn @param {unknown} groupsIn @param {import('express').Response} res
   * @param {{ field: string, groupField: string, svcField: string, services: unknown, mode: string, code: string, what: string, required: string, filter?: RegExp | null, directoryOnly: boolean }} k
   */
  const peopleOf = async (usersIn, groupsIn, res, k) => {
    const users = usersIn ?? [];
    const groups = groupsIn ?? [];
    const svcs = k.services ?? [];
    if (!Array.isArray(users) || !Array.isArray(groups) || !Array.isArray(svcs)) {
      throw new ApiError(400, `invalid_${k.code}s`, `${k.field}, ${k.groupField} and ${k.svcField} must be arrays`);
    }
    if (!users.length && !groups.length && !svcs.length) {
      if (k.mode === 'required') throw new ApiError(400, `${k.code}s_required`, k.required);
      return { ids: [], users: [], groups: [], names: [], services: [] };
    }
    if (!auth || k.mode === 'off') throw new ApiError(400, `${k.code}s_disabled`, `${k.what[0].toUpperCase()}${k.what.slice(1)}s are switched off on this server`);
    if (!userOf(res)) throw new ApiError(401, 'login_required', `Sign in to choose ${k.what}s`);
    if (users.length + groups.length + svcs.length > auth.c.recipientsMax) {
      throw new ApiError(400, `too_many_${k.code}s`, `At most ${auth.c.recipientsMax} ${k.what}s`, { max: auth.c.recipientsMax });
    }
    const ids = new Set();
    /** @type {string[]} */ const names = [];
    for (const u of users) {
      if (!Auth.validEmail(u)) throw new ApiError(400, `invalid_${k.code}`, `A ${k.what} is not a valid e-mail address`, { [k.code]: String(u).slice(0, 254) });
      if (!auth.domainAllowed(u)) {
        throw new ApiError(400, `${k.code}_domain`, `${k.what[0].toUpperCase()}${k.what.slice(1)}s must have an address of ${auth.c.domains.join(', ')}`, { [k.code]: u, domains: auth.c.domains });
      }
      // RESPONSIBLE_USERS_FILTER: only matching addresses.
      if (k.filter && !k.filter.test(String(u).trim())) throw new ApiError(400, `${k.code}_not_allowed`, `This address may not be a ${k.what} here`, { [k.code]: String(u).slice(0, 254) });
      ids.add(auth.hash('u', u));
      names.push(String(u).trim().toLowerCase());
    }
    // RECIPIENTS_/RESPONSIBLE_DIRECTORY_ONLY: every address must be a user in the directory;
    // their UPN and mail both count, whichever was entered.
    if (k.directoryOnly && names.length) {
      const found = await Promise.all(
        names.map((u) =>
          auth.findUser(u).catch((err) => {
            console.error(`auth: address check failed: ${/** @type {Error} */ (err).message}`);
            throw new ApiError(502, 'directory_unavailable', 'The directory is not available right now to check the addresses');
          }),
        ),
      );
      found.forEach((addrs, i) => {
        if (!addrs?.length) throw new ApiError(400, `unknown_${k.code}`, `A ${k.what} is not a user in the directory`, { [k.code]: names[i] });
        for (const v of addrs) ids.add(auth.hash('u', v));
      });
    }
    if (groups.length && !auth.c.groups.any && !auth.c.groups.list.length) {
      throw new ApiError(400, 'groups_disabled', `Groups as ${k.what}s are switched off on this server`);
    }
    /** @type {string[]} */ const groupNames = [];
    for (const g of groups) {
      if (typeof g !== 'string' || !auth.groupAllowed(g)) throw new ApiError(400, 'invalid_group', 'A group is unknown or not allowed', { group: String(g).slice(0, 200) });
      if (auth.groupFiltered(g, k.code === 'responsible')) throw new ApiError(400, `${k.code}_group_not_allowed`, `This group may not be a ${k.what} group here`, { group: g.slice(0, 200) });
      ids.add(auth.hash('g', auth.c.provider === 'entra' ? g.toLowerCase() : g));
      groupNames.push(auth.c.groups.list.find((x) => x.id === g)?.name || g);
    }
    // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: service accounts by name, checked against Vanishly's own list (not the directory).
    if (svcs.length && !tokens?.c.recipients) throw new ApiError(400, 'service_accounts_disabled', `Service accounts as ${k.what}s are switched off on this server`);
    /** @type {string[]} */ const svcNames = [];
    for (const n of svcs) {
      const svc = typeof n === 'string' ? await tokens?.service(n.trim().toLowerCase()) : null;
      if (!svc?.enabled) throw new ApiError(400, 'unknown_service_account', 'A service account is unknown or disabled', { serviceAccount: String(n).slice(0, 64) });
      ids.add(/** @type {Tokens} */ (tokens).serviceId(svc));
      svcNames.push(svc.name);
    }
    const list = [...new Set(names)];
    // Their full names to show next to the address (RECIPIENTS_USER_GROUPS); the
    // signed-in user's own address (the default responsible) takes their sign-in name.
    const me = userOf(res);
    const own = (/** @type {string} */ u) => (me?.name && !me.app && [me.user, me.mail, me.email].some((a) => a && String(a).trim().toLowerCase() === u) && me.name.trim().toLowerCase() !== u ? me.name : '');
    return { ids: [...ids], users: list, groups: [...new Set(groupNames)], names: await Promise.all(list.map((u) => own(u) || auth.nameOf(u))), services: [...new Set(svcNames)] };
  };
  /** "recipients" (addresses) and "recipientGroups": who may open it. @param {any} b @param {import('express').Response} res */
  const recipientsOf = (b, res) =>
    peopleOf(b.recipients, b.recipientGroups, res, { field: 'recipients', groupField: 'recipientGroups', svcField: 'recipientServiceAccounts', services: b.recipientServiceAccounts, mode: auth?.c.recipients || 'optional', code: 'recipient', what: 'recipient', directoryOnly: Boolean(auth?.c.directoryOnly), required: 'This server requires at least one recipient' });
  /**
   * "responsible" and "responsibleGroups" (RESPONSIBLE_MODE): who looks after it:
   * may see the status and burn it (RECEIPT_ACCESS=signed-in).
   * @param {any} b @param {import('express').Response} res
   */
  const responsibleOf = (b, res) => peopleOf(b.responsible, b.responsibleGroups, res, { field: 'responsible', groupField: 'responsibleGroups', svcField: 'responsibleServiceAccounts', services: b.responsibleServiceAccounts, mode: config.responsible, code: 'responsible', what: 'responsible person', filter: auth?.c.responsibleFilter.users, directoryOnly: Boolean(auth?.c.responsibleDirectoryOnly), required: 'This server requires at least one responsible person or group (responsible or responsibleGroups): who may see the status and burn the secret' });
  /**
   * What the receipt keeps for the status page (RECEIPT_ACCESS=signed-in):
   * the creator, the responsible people, the recipients and their names to show.
   * @param {import('express').Response} res @param {{ ids: string[], users: string[], groups: string[], names: string[], services: string[] }} resp @param {{ ids: string[], users: string[], groups: string[], names: string[], services: string[] }} rcp
   */
  const statusOf = async (res, resp, rcp) => {
    const user = userOf(res);
    const creator = user?.user && !user.app ? auth?.hash('u', user.user) || '' : '';
    const show = config.statusAccess === 'signed-in';
    return {
      creator,
      responsible: resp.ids,
      who:
        show && (creator || resp.ids.length || rcp.ids.length)
          ? {
              creator: creator ? { name: user?.name || '', user: user?.mail || user?.user || '' } : null,
              responsible: { ...people(resp), groups: (await showGroups([{ recipients: resp.groups }]))[0].recipients },
              recipients: { ...people(rcp), groups: (await showGroups([{ recipients: rcp.groups }]))[0].recipients },
            }
          : null,
    };
  };

  /**
   * Restricted secrets: only a signed-in recipient gets the ciphertext. Checked
   * before the passphrase, so others cannot burn it with wrong attempts.
   * @param {string} id
   * @param {import('express').Response} res
   */
  const mayOpen = async (id, res) => {
    const to = validId(id) ? await store.recipients(id) : null;
    if (!to?.length) return;
    const user = userOf(res);
    if (!user) throw new ApiError(401, 'login_required', 'This secret is only for certain people: sign in first');
    if (!Auth.allowed(user, to)) throw new ApiError(403, 'not_recipient', 'This secret was not shared with your account');
  };
  /**
   * mayOpen() with the refusal in the audit log ("secret.reveal_denied").
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} id
   */
  const mayOpenLogged = async (req, res, id) => {
    try {
      await mayOpen(id, res);
    } catch (err) {
      await ev(req, res, 'secret.reveal_denied', { outcome: 'denied', reason: /** @type {ApiError} */ (err).code, secret: { ref: audit?.ref('s', id) } });
      throw err;
    }
  };
  /**
   * The outcome of a reveal (page or /v1/open) in the audit log. A handed-out
   * secret is logged before the answer (critical): without the event no
   * ciphertext leaves the server.
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} id @param {any} r from store.reveal()
   * @param {string} via
   */
  const revealLogged = async (req, res, id, r, via) => {
    const secret = validId(id) ? { ref: audit?.ref('s', id) } : undefined;
    if (r.status === 'ok') return ev(req, res, 'secret.revealed', { secret, details: { views_left: r.viewsLeft, via } }, true);
    if (r.status === 'badpass') return ev(req, res, 'secret.reveal_denied', { outcome: 'denied', reason: 'bad_passphrase', secret, details: { attempts_left: r.attemptsLeft, via } });
    if (r.status === 'burned') return ev(req, res, 'secret.burned', { reason: 'passphrase_attempts', secret, details: { via } });
    return ev(req, res, 'secret.reveal_denied', { outcome: 'denied', reason: 'not_found', secret, details: { via } });
  };
  /**
   * "secret.created" (critical): when it cannot be written (AUDIT_LOG_FAIL=closed)
   * the new secret is deleted again and the request fails.
   * @param {import('express').Request} req @param {import('express').Response} res
   * @param {Awaited<ReturnType<typeof store.create>>} s @param {any} e
   */
  const createdLogged = async (req, res, s, e) => {
    try {
      await ev(req, res, 'secret.created', { secret: { ref: audit?.ref('s', s.id), receiptRef: s.receiptId ? audit?.ref('r', s.receiptId) : undefined }, ...e }, true);
    } catch (err) {
      await store.discard(s.id, s.rid);
      throw err;
    }
  };
  /** RECEIPT_SHOW_VIEWER: "name<TAB>address" for the view log, only the chosen fields. @param {import('express').Response} res */
  const viewerName = (res) => {
    const u = userOf(res);
    const f = auth?.c.showViewer;
    // Only shown to the creator and the responsible people (RECEIPT_ACCESS=signed-in): else not kept.
    if (!f || !u || config.statusAccess !== 'signed-in') return '';
    /** @param {string} v */ const clean = (v) => String(v || '').replace(/[\t\r\n]/g, ' ');
    return `${f.name ? clean(u.name || u.mail || u.user) : ''}\t${f.email ? clean(u.mail || u.user) : ''}`;
  };
  /** RECEIPT_ACCESS=signed-in: who opened it may see the status. @param {import('express').Response} res */
  const openerOf = (res) => {
    const u = userOf(res);
    return config.statusAccess === 'signed-in' && u?.user && !u.app ? auth?.hash('u', u.user) || '' : '';
  };
  /**
   * RECEIPT_ACCESS=signed-in: may this user see the status of the receipt
   * (creator, responsible, opened it) or burn it (creator, responsible)?
   * Receipts without creator and responsible (anonymous, older) keep link access.
   * @param {any} r from store.receipt() @param {import('express').Response} res @param {'view' | 'burn'} action
   */
  const statusAccessOf = (r, res, action) => {
    if (config.statusAccess !== 'signed-in' || (!r.creator && !r.responsible.length)) return { view: true, burn: true };
    const user = userOf(res);
    if (!user) throw new ApiError(401, 'login_required', 'Sign in to see the status of this secret');
    // The creator: by the hashes of the user, or (service accounts have none) by their name.
    const self = user.user && !user.app ? auth?.hash('u', user.user) : '';
    const burn = user.ids.includes(r.creator) || Boolean(self && self === r.creator) || Auth.allowed(user, r.responsible);
    const view = burn || (Boolean(user.user) && r.openers.includes(auth?.hash('u', user.user)));
    if (action === 'burn' ? !burn : !view) {
      throw new ApiError(403, 'not_allowed', action === 'burn' ? 'Only the creator and the responsible people may burn this secret' : 'This status is only for the creator, the responsible people and who opened the secret');
    }
    return { view, burn };
  };

  // API_ENABLE=false: the API only answers the pages of this server. Browsers
  // mark their own fetches with Sec-Fetch-Site; scripts could fake that
  // header, so this hides the API from casual use but is no access control.
  /** @param {import('express').Request} req */
  const fromPage = (req) => req.get('sec-fetch-site') === 'same-origin';
  if (!config.api) {
    api.use((req, _res, next) => {
      const own = fromPage(req) && /^\/v1\/(secrets|receipts|me|groups|people|tokens|admin)(\/|$)/.test(req.path);
      // Known paths: switched off; anything else falls through to not_found.
      const known = /^\/(v1(\/(config|downloads|secrets|share|open|receipts|me|groups|people|tokens|admin)(\/.*)?)?\/?|openapi\.json|docs(\/.*)?)?$/.test(req.path);
      next(own ? undefined : known ? disabled() : undefined);
    });
  }


  /**
   * The confirmation the sender must give (CONFIRM_CHECKBOX_ENABLE): the same text
   * as the checkbox label of the form, in that language.
   * @param {string} l
   */
  const confirmRule = (l) =>
    /** @type {Record<string, string>} */ (config.confirmText)[l] || config.confirmText.any || (theme.strings[l] || theme.strings[theme.defaultLang])['home.confirm'];
  /**
   * The API error without "confirmed": true; the message states the rule.
   * @param {import('express').Response} res
   */
  const confirmationRequired = (res) => {
    const l = /** @type {string} */ (res.locals.lang);
    const rule = confirmRule(l);
    const hint = (theme.strings[l] || theme.strings[theme.defaultLang])['api.confirmHint'];
    return new ApiError(400, 'confirmation_required', `${rule} ${hint}`, { rule });
  };

  // API_CONFIG_ENABLE / API_ME_ENABLE / API_SECRET_META_ENABLE=false: 404,
  // the web pages do not use these endpoints.
  /** @param {boolean} on */
  const switchedOff = (on) => {
    if (!on) throw disabled();
  };
  // API_CREATE_ENABLE / API_REVEAL_ENABLE / API_RECEIPT_ENABLE=false: the
  // web pages need these, so they still answer this server's own pages
  // (Sec-Fetch-Site; a guard against casual use, no access control).
  /** @param {boolean} on @param {import('express').Request} req */
  const pagesOnly = (on, req) => switchedOff(on || fromPage(req));

  /** What /downloads and GET /api/v1/downloads show. @param {import('express').Request} req */
  const downloadList = (req) => {
    const o = origin(req);
    const tag = /^\d+\.\d+\.\d+$/.test(version) ? `v${version}` : '';
    return {
      version,
      minVersion: config.clientVersions.min || null,
      recommendedVersion: config.clientVersions.recommended || null,
      page: `${o}/downloads`,
      files: downloads.files.map((d) => ({ ...d, url: `${o}/downloads/${d.name}` })),
      checksumFiles: Object.fromEntries(ALGORITHMS.map(([key, , file]) => [key, `${o}/downloads/${file}`])),
      // Built and signed in GitHub Actions (Sigstore, artifact attestations); reproducible, so the files here have the same checksums.
      signatures: {
        repository: `https://github.com/${SIGNER_REPO}`,
        release: tag ? `https://github.com/${SIGNER_REPO}/releases/tag/${tag}` : `https://github.com/${SIGNER_REPO}/releases`,
        verify: `gh attestation verify <file> --repo ${SIGNER_REPO} --signer-workflow ${SIGNER_REPO}/.github/workflows/build.yml --source-ref refs/heads/main`,
      },
    };
  };

  api.get('/v1/downloads', (req, res) => {
    switchedOff(config.features.downloads);
    res.json(downloadList(req));
  });

  api.get('/v1/config', (_req, res) => {
    switchedOff(config.features.configApi);
    res.json({
      ttlOptions,
      languages: theme.languages,
      defaultLang: theme.defaultLang,
      defaultTtl: config.defaultTtl,
      maxTtl: config.maxTtl,
      maxViews: config.maxViews,
      maxSecretChars: config.maxSecretChars,
      minSecretChars: config.minSecretChars,
      minPassphraseLength: config.minPassphraseLength,
      passphraseComplexity: config.passphraseClasses,
      requirePassphrase: config.requirePassphrase,
      passphraseRule: config.passphraseRule,
      confirmation: config.confirmCheckbox
        ? Object.fromEntries(
            theme.languages.map((l) => [l, confirmRule(l)]),
          )
        : null,
      passphraseAttempts: config.passphraseAttempts,
      iterations: PBKDF2_ITERATIONS,
      features: { ...config.features, langSwitch: theme.langSwitch },
      auth: auth
        ? {
            provider: auth.c.provider,
            createNeedsLogin: auth.c.createNeedsLogin,
            recipients: auth.c.recipients,
            recipientsMax: auth.c.recipientsMax,
            recipientDomains: auth.c.domains,
            groups: auth.c.groups.any ? 'search' : auth.c.groups.list.length ? 'list' : 'off',
            // The group list only for signed-in users.
            groupList: userOf(res) ? auth.c.groups.list : [],
            peopleSearch: Boolean(auth.c.userGroups.length),
          }
        : null,
    });
  });

  api.get('/v1/me', (_req, res) => {
    switchedOff(config.features.meApi);
    const u = userOf(res);
    res.json(u ? { signedIn: true, name: u.name, user: u.user, ...(u.mail ? { mail: u.mail } : {}), app: Boolean(u.app) } : { signedIn: false });
  });

  // RECIPIENTS_GROUPS: group search for the form (the directory with "*", otherwise the listed groups).
  api.get('/v1/groups', limit('read'), async (req, res) => {
    if (!auth?.c.groups.any && !auth?.c.groups.list.length) throw disabled();
    if (!userOf(res)) throw new ApiError(401, 'login_required', 'Sign in first');
    await searchScope(req, res);
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    try {
      // for=responsible: RESPONSIBLE_GROUPS_FILTER; for=owners: API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER (both fall back to RECIPIENTS_GROUPS_FILTER).
      const filter = req.query.for === 'responsible' ? auth.c.responsibleFilter.groups : req.query.for === 'owners' ? tokens?.c.owners.groupsFilter : null;
      res.json({ groups: await auth.searchGroups(q, filter) });
    } catch (err) {
      console.error(`auth: group search failed: ${/** @type {Error} */ (err).message}`);
      throw new ApiError(502, 'directory_unavailable', 'The group search is not available right now');
    }
  });

  // RECIPIENTS_USER_GROUPS: people search for the form (Microsoft Graph).
  api.get('/v1/people', limit('read'), async (req, res) => {
    if (!auth?.c.userGroups.length) throw disabled();
    if (!userOf(res) || userOf(res)?.app) throw new ApiError(401, 'login_required', 'Sign in first');
    await searchScope(req, res);
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    try {
      // for=owners: only addresses API_SERVICE_ACCOUNT_OWNER_USERS_FILTER allows.
      const only = req.query.for === 'owners' ? tokens?.c.owners.usersFilter : null;
      res.json({ people: (await auth.searchPeople(q)).filter((/** @type {{ user: string }} */ p) => !only || only.test(p.user)) });
    } catch (err) {
      console.error(`auth: people search failed: ${/** @type {Error} */ (err).message}`);
      throw new ApiError(502, 'directory_unavailable', 'The people search is not available right now');
    }
  });

  // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: the enabled service accounts by name, for the recipient and responsible fields.
  api.get('/v1/people/service-accounts', limit('read'), async (req, res) => {
    if (!auth || !tokens?.c.recipients) throw disabled();
    if (!userOf(res) || userOf(res)?.app) throw new ApiError(401, 'login_required', 'Sign in first');
    await searchScope(req, res);
    const q = (typeof req.query.q === 'string' ? req.query.q : '').trim().toLowerCase();
    // shortcut: reads every service account per search, fine for the few hundred an admin makes.
    const found = q.length < 2 ? [] : (await tokens.services()).filter((s) => s.enabled && s.name.includes(q)).slice(0, 20);
    res.json({ serviceAccounts: found.map((s) => ({ name: s.name })) });
  });

  // Stores a secret the client has encrypted itself (the browser does this).
  api.post('/v1/secrets', limit('create'), async (req, res) => {
    pagesOnly(config.features.createApi, req);
    // API_CREATE_ENABLE=vanishly: besides the form only Vanishly's clients ("<name>/<version>"); the header can be faked, a guard, no access control.
    if (config.createClientsOnly && !fromPage(req) && !/^[^/]*\/\S+$/.test(req.get('x-vanishly-client') || '')) {
      throw new ApiError(403, 'client_required', 'This server accepts new secrets only from its web form and the Vanishly clients (they send the header X-Vanishly-Client: <name>/<version>); use a client from /downloads');
    }
    // DEMO_MODE_ENABLE: the server cannot see what a client encrypted, so only the form (which puts in the test secret) may use this.
    if (config.features.demo && !fromPage(req)) {
      throw new ApiError(403, 'demo_mode', 'Demo mode: this server stores only its test secret; use the form or POST /api/v1/share');
    }
    mayCreate(res);
    await needScope(req, res, 'create');
    auditReady();
    const b = req.body || {};
    if (b.v !== undefined && b.v !== 1) throw new ApiError(400, 'invalid_version', 'Only format v1 is known');
    if (!check(b.ciphertext, /^[A-Za-z0-9_-]{22,}$/)) {
      throw new ApiError(400, 'invalid_ciphertext', 'ciphertext must be base64url');
    }
    if (b.ciphertext.length > maxCtLen) throw new ApiError(413, 'too_large', 'The secret is too long');
    // The server cannot see the plaintext, only its size: UTF-8 bytes minus
    // the 16-byte GCM tag. A string has at least as many UTF-8 bytes as
    // characters, so this never refuses a long enough secret.
    if (Math.floor((b.ciphertext.length * 3) / 4) - 16 < config.minSecretChars) {
      throw new ApiError(400, 'too_short', `The secret must be at least ${config.minSecretChars} characters long`);
    }
    if (!check(b.iv, /^[A-Za-z0-9_-]{16}$/)) throw new ApiError(400, 'invalid_iv', 'iv must be 12 bytes, base64url');
    if (!check(b.salt, /^[A-Za-z0-9_-]{22}$/)) throw new ApiError(400, 'invalid_salt', 'salt must be 16 bytes, base64url');
    if (!Number.isInteger(b.iterations) || b.iterations < 100000 || b.iterations > 2000000) {
      throw new ApiError(400, 'invalid_iterations', 'iterations must be from 100000 to 2000000');
    }
    if (b.verifier !== undefined && b.verifier !== null && !check(b.verifier, /^[A-Za-z0-9_-]{43}$/)) {
      throw new ApiError(400, 'invalid_verifier', 'verifier must be 32 bytes, base64url');
    }
    if (b.verifier && !config.features.passphrase) {
      throw new ApiError(400, 'passphrase_disabled', 'Passphrases are switched off on this server');
    }
    // PASSPHRASE_MIN_LENGTH cannot be checked here: the passphrase never
    // leaves the browser. The form enforces it; /v1/share checks it.
    if (config.confirmCheckbox && b.confirmed !== true) throw confirmationRequired(res);
    const comment = secretComment(req, res, b);
    const rcp = await recipientsOf(b, res);
    const to = rcp.ids;
    const resp = await responsibleOf(b, res);
    const noPass = b.verifier ? null : passphraseNeeded(to);
    if (noPass) throw noPass;
    const { ttl, views } = options(b);
    const s = await store.create(
      { ciphertext: b.ciphertext, iv: b.iv, salt: b.salt, iterations: b.iterations, verifier: b.verifier || undefined },
      ttl,
      views,
      to,
      { ...(await statusOf(res, resp, rcp)), recipients: rcp.users.length + rcp.groups.length + rcp.services.length, comment: config.comment.mode !== 'off' ? comment : '' },
    );
    await createdLogged(req, res, s, {
      recipients: people(rcp),
      responsible: people(resp),
      comment,
      details: { encrypted: 'browser', ttl_s: ttl, expires: new Date(s.expires).toISOString(), max_views: views, passphrase: s.passphrase, restricted: s.restricted, size: sizeBucket(Math.floor((b.ciphertext.length * 3) / 4) - 16) },
    });
    res.status(201).json({ ...created(s), ...(comment && config.comment.mode !== 'off' ? { comment } : {}) });
  });

  /**
   * Stretches a passphrase on the server (PBKDF2, about 1 s, up to 3 s at
   * the 2,000,000 iterations a creator may choose). That runs on libuv's
   * threadpool (4 threads), which static files and downloads share, so at
   * most STRETCH_MAX run at once; more get 503 busy right away instead of queuing.
   * @template T @param {import('express').Response} res @param {() => Promise<T>} fn
   */
  const stretched = async (res, fn) => {
    if (stretching >= STRETCH_MAX) {
      res.set('Retry-After', '1');
      throw new ApiError(503, 'busy', 'The server is stretching other passphrases right now; try again in a moment');
    }
    stretching++;
    try {
      return await fn();
    } finally {
      stretching--;
    }
  };

  // Encrypts on the server for scripts without crypto (curl): the key is
  // returned in the links and forgotten right away.
  api.post('/v1/share', limit('create'), async (req, res) => {
    // The MCP tool create_secret runs this route with its own switch (res.locals.mcp, src/mcp.js).
    if (!(res.locals.mcp ? config.features.shareMcp : config.features.shareApi)) throw disabled();
    mayCreate(res);
    await needScope(req, res, 'create');
    auditReady();
    const b = req.body || {};
    if (typeof b.secret !== 'string' || b.secret.length === 0) {
      throw new ApiError(400, 'invalid_secret', 'secret must be a non-empty string');
    }
    // DEMO_MODE_ENABLE: whatever was sent, the test secret is stored.
    if (config.features.demo) b.secret = config.demoSecret;
    if (b.secret.length > config.maxSecretChars) throw new ApiError(413, 'too_large', 'The secret is too long');
    if (b.secret.length < config.minSecretChars) {
      throw new ApiError(400, 'too_short', `The secret must be at least ${config.minSecretChars} characters long`);
    }
    if (b.passphrase !== undefined && (typeof b.passphrase !== 'string' || b.passphrase.length > 1000)) {
      throw new ApiError(400, 'invalid_passphrase', 'passphrase must be a string of at most 1000 characters');
    }
    if (config.confirmCheckbox && b.confirmed !== true) throw confirmationRequired(res);
    const pass = b.passphrase || '';
    if (pass && !config.features.passphrase) {
      throw new ApiError(400, 'passphrase_disabled', 'Passphrases are switched off on this server');
    }
    const comment = secretComment(req, res, b);
    const rcp = await recipientsOf(b, res);
    const to = rcp.ids;
    const resp = await responsibleOf(b, res);
    const noPass = pass ? null : passphraseNeeded(to);
    if (noPass) throw noPass;
    if (pass && pass.length < config.minPassphraseLength) {
      throw new ApiError(400, 'passphrase_too_short', `The passphrase must be at least ${config.minPassphraseLength} characters long`);
    }
    const missing = pass ? missingClasses(pass, config.passphraseClasses) : [];
    if (missing.length) {
      throw new ApiError(400, 'passphrase_too_weak', `The passphrase must also contain: ${missing.join(', ')}`, { missing });
    }
    const { ttl, views } = options(b);
    const { key, payload } = pass ? await stretched(res, () => encryptSecret(b.secret, pass)) : await encryptSecret(b.secret, pass);
    const s = await store.create(payload, ttl, views, to, { ...(await statusOf(res, resp, rcp)), recipients: rcp.users.length + rcp.groups.length + rcp.services.length, comment: config.comment.mode !== 'off' ? comment : '' });
    await createdLogged(req, res, s, {
      recipients: people(rcp),
      responsible: people(resp),
      comment,
      details: { encrypted: 'server', ttl_s: ttl, expires: new Date(s.expires).toISOString(), max_views: views, passphrase: s.passphrase, restricted: s.restricted, size: sizeBucket(Buffer.byteLength(b.secret)) },
    });
    const o = origin(req);
    res.status(201).json({
      ...created(s),
      ...(comment && config.comment.mode !== 'off' ? { comment } : {}),
      ...(config.features.demo ? { demo: true } : {}),
      shareUrl: `${o}/s/${s.id}#${key}`,
      receiptUrl: s.receiptId ? `${o}/r/${s.receiptId}${config.features.receiptShareLink ? `#${key}` : ''}` : null,
    });
  });

  api.get('/v1/secrets/:id', limit('read'), async (req, res) => {
    switchedOff(config.features.secretMetaApi);
    await needScope(req, res, 'read');
    const id = String(req.params.id);
    // Restricted: the salt and the views only for a recipient.
    await mayOpenLogged(req, res, id);
    const m = validId(id) ? await store.meta(id) : null;
    if (!m) throw new ApiError(404, 'not_found', 'Unknown, viewed, burned or expired');
    res.json({ ...m, expires: new Date(m.expires).toISOString() });
  });

  api.post('/v1/secrets/:id/reveal', limit('read'), async (req, res) => {
    pagesOnly(config.features.revealApi, req);
    const id = String(req.params.id);
    const verifier = req.body?.verifier;
    if (verifier !== undefined && verifier !== null && !check(verifier, /^[A-Za-z0-9_-]{43}$/)) {
      throw new ApiError(400, 'invalid_verifier', 'verifier must be 32 bytes, base64url');
    }
    await needScope(req, res, 'read');
    auditReady();
    await mayOpenLogged(req, res, id);
    const r = validId(id) ? await store.reveal(id, verifier || undefined, viewerName(res), openerOf(res)) : /** @type {const} */ ({ status: 'notfound' });
    await revealLogged(req, res, id, r, 'browser');
    if (r.status === 'ok') return void res.json({ ...r.payload, viewsLeft: r.viewsLeft });
    if (r.status === 'badpass') {
      throw new ApiError(403, 'bad_passphrase', 'Wrong passphrase', { attemptsLeft: r.attemptsLeft });
    }
    if (r.status === 'burned') throw new ApiError(410, 'burned', 'Too many wrong passphrases, the secret was destroyed');
    throw new ApiError(404, 'not_found', 'Unknown, viewed, burned or expired');
  });

  // RECEIPT_ENABLE=false / BURN_ENABLE=false: these endpoints answer 404.
  /** @type {import('express').RequestHandler} */
  const receiptsOn = (_req, _res, next) => next(config.features.receipts ? undefined : disabled());

  // Opens a secret for scripts: the link (with the key after #) and, if the
  // secret has one, its passphrase go to the server, which decrypts and
  // forgets both. Same trust as /v1/share; browsers decrypt themselves.
  api.post('/v1/open', limit('read'), async (req, res) => {
    if (!(res.locals.mcp ? config.features.openMcp : config.features.openApi)) throw disabled();
    await needScope(req, res, 'read');
    auditReady();
    const b = req.body || {};
    const m = typeof b.link === 'string' ? SECRET_LINK.exec(b.link.trim()) : null;
    if (!m) throw new ApiError(400, 'invalid_link', 'link must be a full secret link: https://.../s/<id>#<key>');
    if (b.passphrase !== undefined && (typeof b.passphrase !== 'string' || b.passphrase.length > 1000)) {
      throw new ApiError(400, 'invalid_passphrase', 'passphrase must be a string of at most 1000 characters');
    }
    const [, id, key] = m;
    await mayOpenLogged(req, res, id);
    const meta = await store.meta(id);
    if (!meta) throw new ApiError(404, 'not_found', 'Unknown, viewed, burned or expired');
    /** @type {Uint8Array | undefined} */
    let pk;
    let verifier;
    if (meta.passphrase) {
      if (!b.passphrase) throw new ApiError(400, 'passphrase_required', 'This secret needs its passphrase');
      pk = await stretched(res, () => unlockKey(b.passphrase, meta));
      verifier = await verifierFor(pk, meta);
    }
    const r = await store.reveal(id, verifier, viewerName(res), openerOf(res));
    await revealLogged(req, res, id, r, 'server');
    if (r.status === 'badpass') {
      throw new ApiError(403, 'bad_passphrase', 'Wrong passphrase', { attemptsLeft: r.attemptsLeft });
    }
    if (r.status === 'burned') throw new ApiError(410, 'burned', 'Too many wrong passphrases, the secret was destroyed');
    if (r.status !== 'ok') throw new ApiError(404, 'not_found', 'Unknown, viewed, burned or expired');
    let secret;
    try {
      secret = await decryptSecret(r.payload, key, pk);
    } catch {
      // The view is used up: the server cannot tell a wrong key before decrypting.
      throw new ApiError(422, 'bad_key', 'The key in the link does not fit; the view was used');
    }
    res.json({ secret, viewsLeft: r.viewsLeft });
  });

  /**
   * The status of a receipt as the status page shows it (GET /v1/receipts/{id},
   * GET /v1/me/secrets/{ref}). share: the link to the secret (the page adds the key).
   * @param {any} r from store.receipt() @param {{ view: boolean, burn: boolean }} may @param {import('express').Response} res @param {boolean} share
   */
  const receiptBody = (r, may, res, share) => {
    const signedIn = config.statusAccess === 'signed-in';
    // RECEIPT_SHOW_VIEWER: names only for the creator and the responsible people,
    // never for whoever only has the link or opened it.
    const f = signedIn && (r.creator || r.responsible.length) && may.burn ? auth?.c.showViewer : null;
    return {
      state: r.state,
      secretPath: share && config.features.receiptShareLink && (r.state === 'new' || r.state === 'viewed') ? `/s/${r.secretId}` : null,
      created: new Date(r.created).toISOString(),
      expires: new Date(r.expires).toISOString(),
      maxViews: r.maxViews,
      viewsLeft: r.viewsLeft,
      passphrase: r.passphrase,
      burned: r.burned ? new Date(r.burned).toISOString() : null,
      recipients: r.recipients,
      views: config.features.viewLog ? r.views.map((t) => new Date(t).toISOString()) : [],
      // Who opened it (signed-in viewers), else null per view.
      viewedBy: config.features.viewLog ? r.viewers.map((n) => (f?.name && n) || null) : [],
      // And the address of each signed-in viewer.
      viewedByUser: config.features.viewLog ? r.viewerUsers.map((u) => (f?.email && u) || null) : [],
      // RECEIPT_ACCESS=signed-in: who created it, who is responsible and who gets it.
      creator: signedIn ? r.who?.creator || null : null,
      responsible: signedIn && r.who ? r.who.responsible : { users: [], groups: [] },
      // And the recipients by name (receipts from before keep only the count).
      recipientNames: signedIn && r.who?.recipients ? r.who.recipients : { users: [], groups: [] },
      // A token also needs the scope "burn".
      mayBurn: config.features.burn && may.burn && (userOf(res)?.token?.scopes.includes('burn') ?? true),
      ...(config.comment.mode !== 'off' && r.comment ? { comment: r.comment } : {}),
    };
  };

  api.get('/v1/receipts/:id', receiptsOn, limit('read'), async (req, res) => {
    pagesOnly(config.features.receiptApi, req);
    await needScope(req, res, 'status');
    const id = String(req.params.id);
    const r = validId(id) ? await store.receipt(id) : null;
    if (!r) throw new ApiError(404, 'not_found', 'Unknown or too old');
    const refs = { ref: audit?.ref('s', r.secretId), receiptRef: audit?.ref('r', id) };
    let may;
    try {
      may = statusAccessOf(r, res, 'view');
    } catch (err) {
      await ev(req, res, 'receipt.denied', { outcome: 'denied', reason: /** @type {ApiError} */ (err).code, secret: refs });
      throw err;
    }
    await ev(req, res, 'receipt.viewed', { secret: refs, details: { state: r.state } });
    res.json(receiptBody(r, may, res, true));
  });

  api.post('/v1/receipts/:id/burn', receiptsOn, limit('read'), async (req, res) => {
    pagesOnly(config.features.receiptApi, req);
    if (!config.features.burn) throw disabled();
    await needScope(req, res, 'burn');
    const id = String(req.params.id);
    const rec = validId(id) ? await store.receipt(id) : null;
    if (!rec) throw new ApiError(404, 'not_found', 'Unknown or too old');
    const refs = { ref: audit?.ref('s', rec.secretId), receiptRef: audit?.ref('r', id) };
    try {
      statusAccessOf(rec, res, 'burn');
    } catch (err) {
      await ev(req, res, 'secret.burn_denied', { outcome: 'denied', reason: /** @type {ApiError} */ (err).code, secret: refs });
      throw err;
    }
    const r = await store.burn(id);
    if (r === null) throw new ApiError(404, 'not_found', 'Unknown or too old');
    if (!r) throw new ApiError(409, 'gone', 'The secret is already gone');
    await ev(req, res, 'secret.burned', { reason: 'manual', secret: refs, comment: commentOf(req, req.body) });
    res.json({ state: 'burned' });
  });

  // ------------------------------------------------------------ API tokens
  // Only with a session (the token page), never with a token: a token cannot
  // make, list or revoke tokens.
  /** @param {import('express').Response} res */
  const sessionUser = (res) => {
    const u = userOf(res);
    if (!u || u.app || !u.user) throw new ApiError(401, 'login_required', 'Sign in first');
    if (u.token || u.bearer) throw new ApiError(403, 'session_required', 'Only with a session (sign-in on the pages), not with a token');
    return u;
  };
  /**
   * Who may use the admin API: a signed-in admin (ADMIN_USERS, ADMIN_GROUPS),
   * or a service account's token with the scope "admin" (API_ADMIN_TOKEN_ENABLE),
   * which must carry a comment (API_ADMIN_COMMENT=required). With
   * servicesOk, a token with the scope "services" is enough too (services:
   * true: the service accounts part only). Refusals of tokens are logged as
   * "api.scope_denied".
   * @param {import('express').Request} req @param {import('express').Response} res @param {boolean} [servicesOk]
   * @returns {Promise<{ user: string, name: string, token: boolean, services: boolean }>}
   */
  const adminActor = async (req, res, servicesOk = false) => {
    if (!auth?.c.admin.ui) throw disabled();
    const u = userOf(res);
    if (u?.token) {
      const full = Boolean(u.service && u.token.scopes.includes(ADMIN_SCOPE));
      const services = !full && servicesOk && Boolean(u.service && u.token.scopes.includes(SERVICES_SCOPE));
      if (!full && !services) {
        const scope = servicesOk ? `${ADMIN_SCOPE} ${SERVICES_SCOPE}` : ADMIN_SCOPE;
        await ev(req, res, 'api.scope_denied', { outcome: 'denied', reason: u.service ? 'not_granted' : 'personal_token', details: { scope } });
        throw new ApiError(403, 'insufficient_scope', `The admin API takes only tokens of service accounts with the scope "${servicesOk ? `${ADMIN_SCOPE}" or "${SERVICES_SCOPE}` : ADMIN_SCOPE}"`, { scope });
      }
      if (tokens?.c.adminTokens.comment === 'required' && !commentOf(req, req.body)) {
        throw new ApiError(400, 'comment_required', 'Admin API calls need a comment (X-Audit-Comment)');
      }
      return { user: u.user, name: u.name, token: true, services };
    }
    const s = sessionUser(res);
    if (!auth.isAdmin(s)) throw new ApiError(403, 'not_admin', 'Only admins (ADMIN_USERS, ADMIN_GROUPS)');
    return { user: s.user, name: s.name, token: false, services: false };
  };
  /**
   * A "services" token may not touch a service account that holds an active
   * "admin" or "services" token (no taking over or disabling another pipeline).
   * @param {import('express').Request} req @param {import('express').Response} res @param {{ services: boolean }} admin @param {string} name
   */
  const notPrivileged = async (req, res, admin, name) => {
    if (!admin.services) return;
    const held = (await /** @type {Tokens} */ (tokens).serviceTokens(name)).some((t) => Tokens.active(t) && t.scopes.some((s) => PRIVILEGED.includes(s)));
    if (!held) return;
    await ev(req, res, 'api.scope_denied', { outcome: 'denied', reason: 'privileged_service', details: { scope: SERVICES_SCOPE, service: name } });
    throw new ApiError(403, 'privileged_service', `A "${SERVICES_SCOPE}" token may not manage a service account that holds an "${ADMIN_SCOPE}" or "${SERVICES_SCOPE}" token`);
  };
  /** @param {import('express').Request} req */
  /** @param {import('express').Request} req @param {import('./tokens.js').Policy} policy */
  const tokenOptions = (req, policy) =>
    tokens && {
      expiry: tokens.c.expiryOptions,
      defaultExpiry: tokens.c.defaultExpiry,
      maxExpiry: tokens.c.maxExpiry,
      ipBinding: tokens.c.ipBinding,
      scopes: SCOPES,
      // This user's policy: the scopes a token may get, the preselected ones, the limit.
      allowedScopes: policy.scopes,
      defaultScopes: tokens.defaultScopes(policy),
      policy: policy.source,
      maxPerUser: policy.max,
      comment: tokens.c.comment,
      // The caller's own address as this server sees it (TRUST_PROXY), to bind a token to it.
      yourIp: String(req.ip || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1'),
    };
  /** @param {import('./tokens.js').TokenRecord} r */
  const tokenRef = (r) => ({ id: r.id, name: r.name });

  api.get('/v1/tokens', limit('read'), async (req, res) => {
    if (!tokens) throw disabled();
    const u = sessionUser(res);
    const [list, policy] = await Promise.all([tokens.list(u.user), tokens.policy(u.user, u.ids)]);
    // active: the tokens that count against the limit (options.maxPerUser, 0 = no limit).
    // allowedNow per token: its scopes within today's policy.
    res.json({
      mayCreate: tokens.mayCreate(u) && policy.scopes.length > 0,
      options: tokenOptions(req, policy),
      active: list.filter((t) => Tokens.active(t)).length,
      tokens: list.map((t) => ({ ...Tokens.view(t), allowedNow: t.scopes.filter((sc) => policy.scopes.includes(sc)) })),
    });
  });

  api.post('/v1/tokens', limit('create'), async (req, res) => {
    if (!tokens) throw disabled();
    const u = sessionUser(res);
    auditReady();
    if (!tokens.mayCreate(u)) {
      await ev(req, res, 'api.token_create_denied', { outcome: 'denied', reason: 'not_enabled' });
      throw new ApiError(403, 'tokens_not_allowed', 'Your account may not create API tokens; ask an admin to enable it');
    }
    const r = await tokens.create(u, req.body || {});
    if ('error' in r) {
      if (r.error === 'too_many_tokens') {
        await ev(req, res, 'api.token_create_denied', { outcome: 'denied', reason: 'limit_reached', details: { active: r.active, max: r.max } });
        throw new ApiError(400, r.error, r.message, { active: r.active, max: r.max });
      }
      if (r.error === 'scope_not_allowed') {
        await ev(req, res, 'api.token_create_denied', { outcome: 'denied', reason: 'scope_not_allowed', details: { requested: req.body?.scopes, allowed: r.allowed } });
        throw new ApiError(400, r.error, r.message, { allowed: r.allowed });
      }
      throw new ApiError(400, r.error, r.message);
    }
    const t = r.record;
    try {
      await ev(req, res, 'api.token_created', { details: { token: tokenRef(t), expires: t.expires ? new Date(t.expires).toISOString() : 'never', networks: t.ips, scopes: t.scopes } }, true);
    } catch (err) {
      await tokens.revoke(t.id, '', 'audit failure');
      throw err;
    }
    // The token itself only in this one answer.
    res.status(201).json({ token: r.token, ...Tokens.view(t) });
  });

  api.post('/v1/tokens/:id/revoke', limit('create'), async (req, res) => {
    if (!tokens) throw disabled();
    const u = sessionUser(res);
    const t = await tokens.revoke(String(req.params.id), u.user, u.user);
    if (!t) throw new ApiError(404, 'not_found', 'No such token');
    await ev(req, res, 'api.token_revoked', { details: { token: tokenRef(t), owner: t.owner } });
    res.json(Tokens.view(t));
  });

  // API_TOKEN_ADMIN_POLICY_ENABLE: per user and per group, which scopes tokens may
  // have and how many; set by admins on /admin.
  api.get('/v1/admin/token-policies', limit('read'), async (req, res) => {
    if (!tokens?.c.adminPolicy) throw disabled();
    await adminActor(req, res);
    res.json({
      scopes: SCOPES,
      defaults: { allowedScopes: tokens.c.allowedScopes, defaultScopes: tokens.c.defaultScopes, maxPerUser: tokens.c.maxPerUser, scopesByGroup: tokens.c.scopesByGroup },
      // Groups to pick from (RECIPIENTS_GROUPS list); otherwise typed, or searched (RECIPIENTS_GROUPS=*).
      groups: auth?.c.groups.list || [],
      groupSearch: Boolean(auth?.c.groups.any),
      peopleSearch: Boolean(auth?.c.userGroups.length),
      policies: await (async () => {
        const list = await tokens.policies();
        // ENTRA_SHOW_ADDRESS=mail: who set it, by mail address.
        const mails = auth?.c.showMail ? await auth.shownAddresses(list.map((p) => p.by)) : new Map();
        return list.map(({ key, ...p }) => ({ ...p, by: mails.get(p.by) || p.by, at: p.at ? new Date(p.at).toISOString() : null }));
      })(),
    });
  });

  api.post('/v1/admin/token-policies', limit('create'), async (req, res) => {
    if (!tokens?.c.adminPolicy || !auth) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const b = req.body || {};
    if (b.type !== 'user' && b.type !== 'group') throw new ApiError(400, 'invalid_type', 'type: user or group');
    let subject = typeof b.subject === 'string' ? b.subject.trim() : '';
    if (b.type === 'user') {
      if (!Auth.validEmail(subject)) throw new ApiError(400, 'invalid_subject', 'subject: the e-mail address the user signs in with');
      subject = subject.toLowerCase();
    } else {
      if (!subject || subject.length > 200 || /[\x00-\x1f]/.test(subject) || (auth.c.provider === 'entra' && !/^[0-9a-f-]{36}$/i.test(subject))) {
        throw new ApiError(400, 'invalid_subject', auth.c.provider === 'entra' ? 'subject: the object id of the group' : 'subject: the group as in the groups claim');
      }
      subject = auth.group(subject);
    }
    const r = await tokens.setPolicy({ type: b.type, subject, scopes: b.scopes, max: b.max, remove: b.remove === true }, admin.user);
    if ('error' in r) throw new ApiError(400, r.error, r.message);
    /** @param {import('./tokens.js').StoredPolicy | null} p */
    const brief = (p) => (p ? { scopes: p.scopes, max: p.max } : null);
    await changeLogged(req, res, b.remove === true ? 'admin.token_policy_deleted' : 'admin.token_policy_changed', { details: { subject_type: b.type, subject, old: brief(r.old), new: brief(r.new) }, comment: commentOf(req, b) }, () => tokens.restorePolicy(b.type, subject, r.old));
    // Optional: revoke at once what the new policy no longer allows (otherwise
    // such tokens just lose those scopes while the policy stands).
    let revoked = [];
    if (b.revokeExceeding === true) {
      revoked = await tokens.revokeExceeding(admin.user);
      for (const t of revoked) await ev(req, res, 'admin.token_revoked', { reason: 'policy', details: { token: tokenRef(t), owner: t.owner, scopes: t.scopes } });
    }
    res.json({ policy: r.new && { ...r.new, at: new Date(r.new.at).toISOString() }, revoked: revoked.map((t) => ({ ...tokenRef(t), owner: t.owner })) });
  });

  // ------------------------------------------------------------ admin
  /** What the admin pages need to know, and what is missing (warnings). */
  const adminStatus = async () => {
    const persistence = await store.persistence().catch(() => ({ aof: false, rdb: null }));
    const auditRedis = Boolean(audit?.c.redis);
    /** @type {string[]} */
    const warnings = [];
    if (!auditRedis) warnings.push('audit_not_in_redis');
    if (!persistence.aof && persistence.rdb !== true) warnings.push(persistence.rdb === null ? 'persistence_unknown' : 'no_persistence');
    return {
      audit: Boolean(audit),
      auditRedis,
      auditFile: Boolean(audit?.c.file),
      persistence,
      tokens: Boolean(tokens),
      services: Boolean(tokens?.c.services),
      adminTokens: Boolean(tokens?.c.adminTokens.enabled),
      policies: Boolean(tokens?.c.adminPolicy),
      warnings,
    };
  };

  api.get('/v1/admin/status', limit('read'), async (req, res) => {
    await adminActor(req, res);
    res.json(await adminStatus());
  });

  // The secrets as the audit log in Redis knows them: metadata only.
  /** The status filter of the secrets overviews. @param {import('express').Request} req */
  const secretStatus = (req) => {
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    if (status && !/^(open|partly_opened|opened|expired|burned)$/.test(status)) throw new ApiError(400, 'invalid_status', 'status: open, partly_opened, opened, expired or burned');
    return status;
  };

  // MY_SECRETS_ENABLE: the signed-in user's secrets as the audit log knows them: made
  // by them, or for them or one of their groups (metadata only, like /v1/admin/secrets).
  /**
   * The signed-in user for "My secrets": a session, or an API token of the
   * user with this scope (list and status: status; burn: burn).
   * @param {import('express').Request} req @param {import('express').Response} res @param {'status' | 'burn'} scope
   */
  const myUser = async (req, res, scope) => {
    const u = userOf(res);
    if (!u || u.app || !u.user) throw new ApiError(401, 'login_required', 'Sign in first');
    await needScope(req, res, scope);
    return u;
  };
  /**
   * Owner right "secrets": the creators ("svc:<name>") of the service accounts
   * this person owns with that right. Only with a session, like the owner API.
   * @param {import('./auth.js').User} u @returns {Promise<Set<string>>}
   */
  const ownedCreators = async (u) => {
    if (!ownersOn || !tokens || u.token || u.bearer) return new Set();
    const list = await tokens.ownedServices(u.ids, (s) => isOwnerOf(s, u) && ownerRights(s).includes('secrets'));
    return new Set(list.map((s) => `svc:${s.name}`.toLowerCase()));
  };
  /** Made by this user or by one of these service accounts. @param {any} s @param {string} me @param {Set<string>} svcs */
  const madeBy = (s, me, svcs) => {
    const c = String(s.creator.user || '').toLowerCase();
    return c === me || svcs.has(c);
  };
  /**
   * ENTRA_SHOW_ADDRESS=mail: the secrets list with the mail addresses in place of
   * the sign-in names the audit log keeps (creator, who opened, who burned). Display only:
   * matching ran before, on the sign-in names.
   * @param {any[]} list
   */
  const mailedSecrets = async (list) => {
    if (!auth?.c.showMail) return list;
    const m = await auth.shownAddresses(list.flatMap((s) => [s.creator.user, s.burned?.by, ...s.views.map((/** @type {any} */ v) => v.by)]));
    /** @param {string} a */ const to = (a) => m.get(a) || a;
    return list.map((s) => ({
      ...s,
      creator: { ...s.creator, user: to(s.creator.user) },
      burned: s.burned && { ...s.burned, by: to(s.burned.by) },
      views: s.views.map((/** @type {any} */ v) => ({ ...v, by: to(v.by), email: v.email === to(v.by) ? '' : v.email })),
    }));
  };
  api.get('/v1/me/secrets', limit('read'), async (req, res) => {
    if (!mySecretsOn || !audit || !auth) throw disabled();
    const u = await myUser(req, res, 'status');
    const f = auditFilter(req);
    const me = u.user.toLowerCase();
    const svcs = await ownedCreators(u);
    /** @param {any} s */
    const match = (s) =>
      madeBy(s, me, svcs) ||
      // The log keeps recipients in plain text (listed groups by their name): they match the user's hashes as an address or a group.
      Auth.allowed(u, s.recipients.flatMap((/** @type {string} */ r) => [auth.hash('u', r), auth.hash('g', auth.c.groups.list.find((g) => g.name === r)?.id || r)]));
    const all = await audit.secrets({ status: secretStatus(req), from: f.from, to: f.to, all: true, match });
    const list = all.slice(f.offset, f.offset + f.limit);
    // Addresses and browsers of who opened it: only for admins.
    for (const s of list) s.views = s.views.map((/** @type {any} */ { ip, userAgent, ...v }) => v);
    res.json({ count: list.length, total: all.length, offset: f.offset, details: myDetailsOn, secrets: await showGroups(await mailedSecrets(list)) });
  });

  /**
   * MY_SECRETS_DETAILS_ENABLE: the receipt of a secret the signed-in user created, by
   * its audit ref (no link needed). Only the creator and the owners of the service
   * account that created it (right "secrets"): recipients see the list row, not the status page.
   * @param {import('express').Request} req @param {import('express').Response} res @param {'status' | 'burn'} scope
   */
  const myReceipt = async (req, res, scope) => {
    if (!myDetailsOn || !audit || !auth) throw disabled();
    const u = await myUser(req, res, scope);
    const me = u.user.toLowerCase();
    const svcs = await ownedCreators(u);
    const r = await receiptByRef(String(req.params.ref), (x) => madeBy(x, me, svcs));
    // An owner, not the creator: the audit log says for which service account.
    const svc = r.creator.toLowerCase() === me ? undefined : r.creator.slice(4);
    return { ...r, details: { via: 'my_secrets', ...(svc ? { service: svc } : {}) } };
  };
  /**
   * The receipt of the secret with this audit ref, when match(its audit entry).
   * @param {string} ref @param {(s: any) => boolean} match
   */
  const receiptByRef = async (ref, match) => {
    if (!audit) throw disabled();
    const [s] = validId(ref) ? await audit.secrets({ limit: 1, match: (x) => x.ref === ref && match(x) }) : [];
    const rid = s?.receiptRef ? await store.findReceipt((id) => audit.ref('r', id) === s.receiptRef) : null;
    const r = rid ? await store.receipt(rid) : null;
    if (!rid || !r) throw new ApiError(404, 'not_found', 'Unknown or too old');
    return { rid, r, refs: { ref, receiptRef: s.receiptRef }, creator: String(s.creator.user || '') };
  };

  api.get('/v1/me/secrets/:ref', limit('read'), async (req, res) => {
    const { r, refs, details } = await myReceipt(req, res, 'status');
    await ev(req, res, 'receipt.viewed', { secret: refs, details: { state: r.state, ...details } });
    // The creator: all they would see with the link, but no link (the key is not on the server); an owner: also which service account created it.
    res.json({ ...receiptBody(r, { view: true, burn: true }, res, false), ...(details.service ? { service: details.service } : {}) });
  });

  api.post('/v1/me/secrets/:ref/burn', limit('read'), async (req, res) => {
    if (!config.features.burn) throw disabled();
    const { rid, refs, details } = await myReceipt(req, res, 'burn');
    const r = await store.burn(rid);
    if (r === null) throw new ApiError(404, 'not_found', 'Unknown or too old');
    if (!r) throw new ApiError(409, 'gone', 'The secret is already gone');
    await ev(req, res, 'secret.burned', { reason: 'manual', secret: refs, details, comment: commentOf(req, req.body) });
    res.json({ state: 'burned' });
  });

  api.get('/v1/admin/secrets', limit('read'), async (req, res) => {
    if (!audit?.c.redis) throw disabled();
    await adminActor(req, res);
    const f = auditFilter(req);
    const status = secretStatus(req);
    await ev(req, res, 'admin.secrets_viewed', { details: { filter: { creator: f.actor, recipient: f.recipient, status, q: f.q } } }, true);
    const all = await audit.secrets({ creator: f.actor || (typeof req.query.creator === 'string' ? sanitizeText(req.query.creator, 200) : ''), recipient: f.recipient, status, q: f.q, from: f.from, to: f.to, all: true });
    const list = all.slice(f.offset, f.offset + f.limit);
    res.json({ count: list.length, total: all.length, offset: f.offset, details: adminDetailsOn, secrets: await showGroups(await mailedSecrets(list)) });
  });

  // MY_SECRETS_DETAILS_ENABLE: an admin opens the status page of any secret, by its ref, as its creator sees it.
  api.get('/v1/admin/secrets/:ref', limit('read'), async (req, res) => {
    if (!adminDetailsOn || !auth) throw disabled();
    const u = await adminActor(req, res);
    const { r, refs } = await receiptByRef(String(req.params.ref), () => true);
    await ev(req, res, 'receipt.viewed', { secret: refs, details: { state: r.state, via: 'admin', admin: u.name || u.user } }, true);
    // Burn with POST /v1/admin/secrets/{ref}/burn (ADMIN_BURN_ENABLE).
    res.json({ ...receiptBody(r, { view: true, burn: true }, res, false), mayBurn: Boolean(config.features.burn && auth.c.admin.burn) });
  });

  // ADMIN_BURN_ENABLE: an admin destroys a secret, found by its ref from the list above.
  api.post('/v1/admin/secrets/:ref/burn', limit('create'), async (req, res) => {
    if (!audit?.c.redis || !auth?.c.admin.burn) throw disabled();
    const u = await adminActor(req, res);
    const ref = String(req.params.ref);
    if (!validId(ref)) throw new ApiError(404, 'not_found', 'Unknown secret');
    const s = await store.findSecret((id) => audit.ref('s', id) === ref);
    if (!s || !(await store.burnSecret(s.id, s.rid))) {
      const known = (await audit.secrets({ limit: 5000 })).find((x) => x.ref === ref);
      if (known) throw new ApiError(409, 'gone', `The secret is already gone (${known.status === 'open' || known.status === 'partly_opened' ? 'expired' : known.status})`);
      throw new ApiError(404, 'not_found', 'Unknown secret');
    }
    await ev(req, res, 'secret.burned', { reason: 'admin', secret: { ref, receiptRef: s.rid ? audit.ref('r', s.rid) : undefined }, details: { admin: u.name || u.user }, comment: commentOf(req, req.body) });
    res.json({ state: 'burned' });
  });

  // ------------------------------------------------------------ local users
  /** @param {import('express').Request} req */
  const localUserOf = async (req) => {
    const u = users ? await users.get(String(req.params.user)) : null;
    if (!u) throw new ApiError(404, 'not_found', 'No such user');
    return u;
  };
  /** An error of src/users.js as an API answer. @param {{ error: string, message: string }} r */
  const usersError = (r) => new ApiError(r.error === 'not_found' ? 404 : r.error === 'exists' || r.error === 'last_admin' ? 409 : 400, r.error, r.message);
  /**
   * A disabled or deleted account's API tokens stop working.
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} owner @param {string} by @param {string} reason
   */
  const revokeTokensOf = async (req, res, owner, by, reason, type = 'admin.token_revoked') => {
    /** @type {import('./tokens.js').TokenRecord[]} */
    const done = [];
    for (const t of tokens ? await tokens.list(owner) : []) {
      if (!Tokens.active(t)) continue;
      await /** @type {Tokens} */ (tokens).revoke(t.id, '', by);
      done.push(t);
      await ev(req, res, type, { reason, details: { token: tokenRef(t), owner: t.owner } });
    }
    return done;
  };

  /**
   * API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false: an admin token may not make a
   * local account an admin (role, ADMIN_USERS, ADMIN_GROUPS) or set an
   * admin's password, else it could sign in as that admin and mint admin tokens.
   * @param {import('express').Request} req @param {import('express').Response} res
   * @param {{ token: boolean }} admin @param {import('./users.js').LocalUser | null} before @param {import('./users.js').LocalUser} after
   */
  const noAdminByToken = async (req, res, admin, before, after) => {
    if (!admin.token || tokens?.c.adminTokens.canIssueAdmin || !users) return;
    const isAdmin = (/** @type {import('./users.js').LocalUser} */ u) => Boolean(auth?.isAdmin(/** @type {any} */ (users).identity(u)));
    // before === after: a password reset, refused for any admin; else only a new admin.
    if (!isAdmin(after) || (before !== after && before && isAdmin(before))) return;
    await ev(req, res, 'api.scope_denied', { outcome: 'denied', reason: 'admin_issues_admin', details: { scope: ADMIN_SCOPE, user: after.user } });
    throw new ApiError(403, 'admin_scope_not_allowed', 'An admin token may not create or promote admins or set their passwords (API_ADMIN_TOKEN_CAN_ISSUE_ADMIN)');
  };
  /**
   * Under API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false an admin token changes one
   * account at a time (Redis lock, all replicas): noAdminByToken checks the
   * account as it is, and no parallel demote, promote or password reset of the
   * same account can slip between that check and the write. Returns the unlock.
   * @param {{ token: boolean }} admin @param {string} user
   */
  const lockForToken = async (admin, user) => {
    if (!admin.token || tokens?.c.adminTokens.canIssueAdmin || !users) return async () => {};
    const key = `${store.p}lock:user:${createHash('sha256').update(String(user).trim().toLowerCase()).digest('hex')}`;
    const token = randomBytes(8).toString('hex');
    if ((await store.redis.set(key, token, { NX: true, PX: 15000 })) !== 'OK') throw new ApiError(409, 'busy', 'This account is being changed by another request; try again');
    return async () => {
      if ((await store.redis.get(key)) === token) await store.redis.del(key);
    };
  };
  /** The account as it would be with these fields. @param {any} b @param {import('./users.js').LocalUser} u */
  const withFields = (b, u) => ({
    ...u,
    role: b.role === 'admin' || b.role === 'user' ? b.role : u.role,
    groups: Array.isArray(b.groups) ? b.groups.map((/** @type {unknown} */ g) => String(g).trim()) : u.groups,
  });

  api.get('/v1/admin/users', limit('read'), async (req, res) => {
    if (!usersOn || !users) throw disabled();
    const admin = await adminActor(req, res);
    // me: the caller's own account, which they cannot disable, demote or delete.
    res.json({ me: admin.user, minPasswordLength: users.c.minLength, users: (await users.list()).map(Users.view) });
  });

  api.post('/v1/admin/users', limit('create'), async (req, res) => {
    if (!usersOn || !users) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const b = req.body || {};
    const user = typeof b.user === 'string' ? b.user.trim().toLowerCase() : '';
    const unlock = await lockForToken(admin, user);
    /** @type {Awaited<ReturnType<Users['create']>>} */ let r;
    try {
      await noAdminByToken(req, res, admin, null, withFields(b, /** @type {any} */ ({ user, name: user, role: 'user', groups: [] })));
      r = await users.create(b);
    } finally {
      await unlock();
    }
    if ('error' in r) throw usersError(r);
    const made = r.user;
    await changeLogged(req, res, 'admin.user_created', { details: { user: made.user, new: Users.view(made) }, comment: commentOf(req, req.body) }, () => users.restore(made.user, null));
    res.status(201).json({ user: Users.view(r.user) });
  });

  api.post('/v1/admin/users/:user', limit('create'), async (req, res) => {
    if (!usersOn || !users) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const b = req.body || {};
    const unlock = await lockForToken(admin, String(req.params.user));
    /** @type {Awaited<ReturnType<Users['update']>>} */ let r;
    try {
      const target = await localUserOf(req);
      if (target.user === admin.user && (b.disabled === true || b.role === 'user')) throw new ApiError(409, 'self', 'You cannot disable or demote yourself');
      await noAdminByToken(req, res, admin, target, withFields(b, target));
      r = await users.update(target.user, b);
    } finally {
      await unlock();
    }
    if ('error' in r) throw usersError(r);
    const toggled = r.old.disabled !== r.new.disabled;
    const type = toggled ? (r.new.disabled ? 'admin.user_disabled' : 'admin.user_enabled') : 'admin.user_changed';
    const was = r.old;
    await changeLogged(req, res, type, { details: { user: r.new.user, old: Users.view(r.old), new: Users.view(r.new) }, comment: commentOf(req, req.body) }, () => users.restore(was.user, was));
    // Disabled: its tokens go; otherwise they act with the new groups.
    const revoked = r.new.disabled && toggled ? await revokeTokensOf(req, res, r.new.user, admin.user, 'user_disabled') : [];
    if (!r.new.disabled) await tokens?.refresh(users.identity(r.new)).catch(() => {});
    res.json({ user: Users.view(r.new), revoked: revoked.map(tokenRef) });
  });

  api.post('/v1/admin/users/:user/password', limit('create'), async (req, res) => {
    if (!usersOn || !users) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const unlock = await lockForToken(admin, String(req.params.user));
    /** @type {import('./users.js').LocalUser} */ let target;
    /** @type {Awaited<ReturnType<Users['setPassword']>>} */ let r;
    try {
      target = await localUserOf(req);
      await noAdminByToken(req, res, admin, target, target);
      r = await users.setPassword(target.user, req.body?.password);
    } finally {
      await unlock();
    }
    if ('error' in r) throw usersError(r);
    const was = target;
    await changeLogged(req, res, 'admin.user_password_reset', { details: { user: target.user, revoked: (await activeTokensOf(target.user)).map(tokenRef) }, comment: commentOf(req, req.body) }, () => users.restore(was.user, was));
    // A new password is for a lost or taken account: tokens made with the old one go too.
    const revoked = await revokeTokensOf(req, res, target.user, admin.user, 'password_reset');
    res.json({ user: Users.view(r.user), revoked: revoked.map(tokenRef) });
  });

  api.post('/v1/admin/users/:user/delete', limit('create'), async (req, res) => {
    if (!usersOn || !users) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const target = await localUserOf(req);
    if (target.user === admin.user) throw new ApiError(409, 'self', 'You cannot delete yourself');
    const r = await users.remove(target.user);
    if ('error' in r) throw usersError(r);
    await changeLogged(req, res, 'admin.user_deleted', { details: { user: target.user, old: Users.view(target), revoked: (await activeTokensOf(target.user)).map(tokenRef) }, comment: commentOf(req, req.body) }, () => users.restore(target.user, target));
    const revoked = await revokeTokensOf(req, res, target.user, admin.user, 'user_deleted');
    res.json({ deleted: target.user, revoked: revoked.map(tokenRef) });
  });

  // ------------------------------------------------------------ service accounts
  /** @param {import('express').Request} req */
  const svcOf = async (req) => {
    const svc = tokens ? await tokens.service(String(req.params.name)) : null;
    if (!svc) throw new ApiError(404, 'not_found', 'No such service account');
    return svc;
  };
  /** @param {import('./tokens.js').Service} s */
  /**
   * The names to show for the owner groups (ownerGroupNames, same order): a
   * listed group (RECIPIENTS_GROUPS) by its name, others as the directory
   * names them, else as stored (Keycloak: the path); the owners' full names
   * (ownerNames, same order, "" unknown) and byName, the creator's, from the people search.
   * @template {{ owners: string[], ownerGroups: string[], by: string, byName: string }} S @param {S[]} list @returns {Promise<(S & { ownerGroupNames: string[], ownerNames: string[] })[]>}
   */
  const withGroupNames = async (list) => {
    const listed = (/** @type {string} */ g) => auth?.c.groups.list.find((x) => x.id === g)?.name;
    const labels = auth ? await auth.groupLabels(list.flatMap((s) => s.ownerGroups).filter((g) => !listed(g))) : new Map();
    // The creator's name when none was stored (accounts from before 5.2): from the people search, like recipients.
    const byNames = await Promise.all(list.map((s) => (s.byName || !s.by || s.by.startsWith('svc:') || !auth ? s.byName : auth.nameOf(s.by))));
    const ownerNames = await Promise.all(list.map((s) => Promise.all(s.owners.map((o) => (auth ? auth.nameOf(o) : '')))));
    // ENTRA_SHOW_ADDRESS=mail: the creator by mail address (owners stay as entered: the form saves them back).
    const mails = auth?.c.showMail ? await auth.shownAddresses(list.map((s) => s.by)) : new Map();
    return list.map((s, i) => ({ ...s, by: mails.get(s.by) || s.by, byName: byNames[i], ownerNames: ownerNames[i], ownerGroupNames: s.ownerGroups.map((g) => listed(g) || labels.get(g) || g) }));
  };
  const svcView = (s) => ({ ...s, description: s.note, created: new Date(s.created).toISOString(), updated: s.updated ? new Date(s.updated).toISOString() : null });

  api.get('/v1/admin/service-accounts', limit('read'), async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    await adminActor(req, res, true);
    const list = await tokens.services();
    const all = await tokens.list('');
    res.json({
      adminScope: tokens.c.adminTokens.enabled,
      // For tokens with "admin" or "services": API_ADMIN_TOKEN_MAX_EXPIRY and API_ADMIN_TOKEN_REQUIRE_IP.
      adminExpiry: tokens.adminExpiry(),
      adminRequireIp: tokens.c.adminTokens.requireIp,
      expiry: tokens.c.expiryOptions,
      defaultExpiry: tokens.c.defaultExpiry,
      // API_TOKEN_MAX_PER_USER: what an empty "max" means (0 = no limit).
      maxPerUser: tokens.c.maxPerUser,
      // API_SERVICE_ACCOUNT_OWNERS_ENABLE: the owners fields of the form, and what owners may do at most.
      owners: { enabled: ownersOn, rights: tokens.c.owners.rights, defaultRights: tokens.c.owners.defaultRights, types: tokens.c.owners.types },
      // lastUsed: the latest use of any of its tokens (revoked ones too), null if none was ever used.
      services: await withGroupNames(
        list.map((s) => {
          const own = all.filter((t) => t.svc === s.name);
          const used = Math.max(0, ...own.map((t) => t.used));
          return { ...svcView(s), activeTokens: own.filter((t) => Tokens.active(t)).length, lastUsed: used ? new Date(used).toISOString() : null };
        }),
      ),
    });
  });

  /** @param {boolean} create */
  const saveSvc = (create) => /** @type {import('express').RequestHandler} */ (async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    const admin = await adminActor(req, res, true);
    auditReady();
    const b = { ...(req.body || {}), ...(create ? {} : { name: String(req.params.name) }) };
    if (!create) await notPrivileged(req, res, admin, String(req.params.name).trim().toLowerCase());
    // Owners switched off: the stored owners stay as they are.
    if (!ownersOn) {
      delete b.owners;
      delete b.ownerGroups;
      delete b.ownerRights;
    } else {
      // API_SERVICE_ACCOUNT_OWNER_TYPES: only the types switched on; with Entra groups by object id.
      const types = tokens.c.owners.types;
      if (Array.isArray(b.owners) && b.owners.length && !types.includes('users')) throw new ApiError(400, 'owner_type_not_allowed', 'owners: only groups may be owners here (API_SERVICE_ACCOUNT_OWNER_TYPES)');
      // API_SERVICE_ACCOUNT_OWNER_USERS_FILTER / _GROUPS_FILTER: only matching addresses and group names.
      const { usersFilter, groupsFilter } = tokens.c.owners;
      for (const [list, filter, field] of /** @type {const} */ ([[b.owners, usersFilter, 'owners'], [b.ownerGroups, groupsFilter, 'ownerGroups']])) {
        const refused = filter && Array.isArray(list) ? list.filter((/** @type {unknown} */ o) => typeof o === 'string' && !filter.test(o.trim())) : [];
        if (refused.length) throw new ApiError(400, 'owner_not_allowed', `${field}: ${refused.join(', ')} may not be owners here`, { refused });
      }
      if (Array.isArray(b.ownerGroups) && b.ownerGroups.length) {
        if (!types.includes('groups')) throw new ApiError(400, 'owner_type_not_allowed', 'ownerGroups: only users may be owners here (API_SERVICE_ACCOUNT_OWNER_TYPES)');
        if (auth?.c.provider === 'entra' && !b.ownerGroups.every((/** @type {unknown} */ g) => typeof g === 'string' && /^[0-9a-f-]{36}$/i.test(g.trim()))) throw new ApiError(400, 'invalid_owner_groups', 'ownerGroups: the object ids of the groups');
      }
    }
    const r = await tokens.saveService(b, admin.user, create, admin.name);
    if ('error' in r) throw new ApiError(r.error === 'not_found' ? 404 : r.error === 'exists' ? 409 : 400, r.error, r.message);
    await changeLogged(req, res, create ? 'admin.service_created' : 'admin.service_changed', { details: { service: r.new.name, old: r.old && svcView(r.old), new: svcView(r.new) }, comment: commentOf(req, req.body) }, () => tokens.restoreService(r.new, r.old));
    // Disabled: its tokens are revoked.
    let revoked = /** @type {import('./tokens.js').TokenRecord[]} */ ([]);
    if (!r.new.enabled && (create || r.old?.enabled)) {
      revoked = await tokens.revokeService(r.new.name, admin.user);
      for (const t of revoked) await ev(req, res, 'admin.token_revoked', { reason: 'service_disabled', details: { token: tokenRef(t), owner: t.owner } });
    }
    res.status(create ? 201 : 200).json({ service: svcView(r.new), revoked: revoked.map(tokenRef) });
  });
  api.post('/v1/admin/service-accounts', limit('create'), saveSvc(true));
  api.post('/v1/admin/service-accounts/:name', limit('create'), saveSvc(false));

  api.post('/v1/admin/service-accounts/:name/delete', limit('create'), async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    const admin = await adminActor(req, res);
    auditReady();
    const svc = await svcOf(req);
    const active = (await tokens.serviceTokens(svc.name)).filter((t) => Tokens.active(t));
    await tokens.deleteService(svc);
    await changeLogged(req, res, 'admin.service_deleted', { details: { service: svc.name, revoked: active.map(tokenRef) }, comment: commentOf(req, req.body) }, () => tokens.putService(svc, null));
    const revoked = await tokens.revokeService(svc.name, admin.user);
    res.json({ deleted: svc.name, revoked: revoked.map(tokenRef) });
  });

  api.get('/v1/admin/service-accounts/:name/tokens', limit('read'), async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    await adminActor(req, res, true);
    const svc = await svcOf(req);
    res.json({ service: svc.name, tokens: (await tokens.serviceTokens(svc.name)).map((t) => Tokens.view(t)) });
  });

  /**
   * Issues a token for a service account ("admin" only from a person, or with
   * API_ADMIN_TOKEN_CAN_ISSUE_ADMIN from an admin token; "services" only from
   * a person; a "services" token gives neither).
   * @param {import('express').Request} req @param {import('express').Response} res @param {import('./tokens.js').Service} svc
   * @param {any} b @param {{ user: string, token: boolean, services: boolean }} admin
   */
  const issueSvc = async (req, res, svc, b, admin) => {
    if (!svc.enabled) throw new ApiError(409, 'disabled', 'The service account is disabled');
    await notPrivileged(req, res, admin, svc.name);
    const wanted = Array.isArray(b.scopes) ? PRIVILEGED.filter((s) => b.scopes.includes(s)) : [];
    const privileged = !admin.token ? PRIVILEGED : admin.services ? [] : tokens?.c.adminTokens.canIssueAdmin ? [ADMIN_SCOPE] : [];
    const refused = wanted.find((s) => !privileged.includes(s));
    if (refused) {
      await ev(req, res, 'api.scope_denied', { outcome: 'denied', reason: 'admin_issues_admin', details: { scope: refused, service: svc.name } });
      throw new ApiError(403, 'admin_scope_not_allowed', `This token may not issue tokens with the scope "${refused}" (only a signed-in admin${refused === ADMIN_SCOPE ? ', or an admin token with API_ADMIN_TOKEN_CAN_ISSUE_ADMIN' : ''})`, { scope: refused });
    }
    const r = await /** @type {Tokens} */ (tokens).issueService(svc, b, privileged);
    if ('error' in r) throw new ApiError(400, r.error, r.message, { ...(r.allowed ? { allowed: r.allowed } : {}), ...(r.maxExpiry ? { maxExpiry: r.maxExpiry } : {}) });
    return r;
  };

  api.post('/v1/admin/service-accounts/:name/tokens', limit('create'), async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    const admin = await adminActor(req, res, true);
    auditReady();
    const svc = await svcOf(req);
    const r = await issueSvc(req, res, svc, req.body || {}, admin);
    const t = r.record;
    try {
      await ev(req, res, 'admin.service_token_issued', { details: { service: svc.name, token: tokenRef(t), scopes: t.scopes, networks: t.ips, expires: t.expires ? new Date(t.expires).toISOString() : 'never' }, comment: commentOf(req, req.body) }, true);
    } catch (err) {
      await tokens.revoke(t.id, '', 'audit failure');
      throw err;
    }
    res.status(201).json({ token: r.token, ...Tokens.view(t) });
  });

  // Rotate: a new token with the same name, scopes and networks; the old one
  // is revoked at once, or (graceSeconds, up to 7 days) expires a bit later.
  api.post('/v1/admin/service-accounts/:name/tokens/:id/rotate', limit('create'), async (req, res) => {
    if (!tokens?.c.services) throw disabled();
    const admin = await adminActor(req, res, true);
    auditReady();
    const svc = await svcOf(req);
    const old = await tokens.get(String(req.params.id));
    if (!old || old.svc !== svc.name || !Tokens.active(old)) throw new ApiError(404, 'not_found', 'No such active token of this service account');
    const grace = req.body?.graceSeconds ?? 0;
    if (!Number.isInteger(grace) || grace < 0 || grace > 7 * 86400) throw new ApiError(400, 'invalid_grace', 'graceSeconds: 0 to 604800');
    const r = await issueSvc(req, res, svc, { name: old.name, scopes: old.scopes, ips: old.ips, expires: req.body?.expires }, admin);
    await changeLogged(req, res, 'admin.service_token_rotated', { details: { service: svc.name, old: tokenRef(old), new: tokenRef(r.record), grace_s: grace }, comment: commentOf(req, req.body) }, () => tokens.revoke(r.record.id, '', 'audit failure'));
    if (grace) await tokens.shorten(old.id, Date.now() + grace * 1000);
    else await tokens.revoke(old.id, '', admin.user);
    res.status(201).json({ token: r.token, ...Tokens.view(r.record), replaced: { id: old.id, until: grace ? new Date(Date.now() + grace * 1000).toISOString() : 'now' } });
  });

  // ------------------------------------------------------------ owners of service accounts
  // The people an admin named as owners manage their service accounts here
  // ("My service accounts" in the user menu): only with a session, never with
  // a token. Not the owners, the name or the token limit, no enable or delete,
  // no "admin" scope. Others get the same 403 whether the name exists or not.
  /** What owners may do with this service account: its rights within API_SERVICE_ACCOUNT_OWNER_RIGHTS. @param {import('./tokens.js').Service} svc */
  const ownerRights = (svc) => svc.ownerRights.filter((x) => /** @type {Tokens} */ (tokens).c.owners.rights.includes(x));
  /**
   * The service account of the path, when the caller owns it (or is an admin)
   * and, with right, owners may do that.
   * @param {import('express').Request} req @param {import('express').Response} res @param {string} [right]
   * @returns {Promise<{ u: import('./auth.js').User, svc: import('./tokens.js').Service }>}
   */
  const ownedSvc = async (req, res, right) => {
    if (!ownersOn || !tokens) throw disabled();
    const u = sessionUser(res);
    const svc = await tokens.service(String(req.params.name));
    const admin = Boolean(auth?.isAdmin(u));
    if (!svc || (!admin && !isOwnerOf(svc, u))) {
      await ev(req, res, 'owner.denied', { outcome: 'denied', reason: 'not_owner' });
      throw new ApiError(403, 'not_owner', 'Only the owners of this service account');
    }
    if (right && !admin && !ownerRights(svc).includes(right)) {
      await ev(req, res, 'owner.denied', { outcome: 'denied', reason: 'right_not_granted', details: { service: svc.name, right } });
      throw new ApiError(403, 'right_not_granted', `Owners may not do this here (${right})`, { right });
    }
    return { u, svc };
  };
  /** @param {import('express').Request} req @param {import('express').Response} res @param {import('./tokens.js').Service} svc @param {any} b */
  const issueOwned = async (req, res, svc, b) => {
    if (!svc.enabled) throw new ApiError(409, 'disabled', 'The service account is disabled');
    const r = await /** @type {Tokens} */ (tokens).issueService(svc, b, []);
    if ('error' in r) throw new ApiError(400, r.error, r.message, { ...(r.allowed ? { allowed: r.allowed } : {}), ...(r.maxExpiry ? { maxExpiry: r.maxExpiry } : {}) });
    return r;
  };

  api.get('/v1/service-accounts', limit('read'), async (req, res) => {
    if (!ownersOn || !tokens) throw disabled();
    const u = sessionUser(res);
    const list = await tokens.ownedServices(u.ids, (s) => isOwnerOf(s, u));
    const active = await Promise.all(list.map(async (s) => (await tokens.serviceTokens(s.name)).filter((t) => Tokens.active(t)).length));
    res.json({ expiry: tokens.c.expiryOptions, defaultExpiry: tokens.c.defaultExpiry, services: await withGroupNames(list.map((s, i) => ({ ...svcView(s), activeTokens: active[i], rights: ownerRights(s) }))) });
  });

  api.post('/v1/service-accounts/:name', limit('create'), async (req, res) => {
    const { u, svc } = await ownedSvc(req, res, 'edit');
    auditReady();
    const b = req.body || {};
    const r = await tokens.saveService({ name: svc.name, note: b.note, description: b.description, ips: b.ips }, u.user, false, u.name);
    if ('error' in r) throw new ApiError(r.error === 'not_found' ? 404 : 400, r.error, r.message);
    await changeLogged(req, res, 'owner.service_changed', { details: { service: r.new.name, old: r.old && svcView(r.old), new: svcView(r.new) }, comment: commentOf(req, b) }, () => tokens.restoreService(r.new, r.old));
    res.json({ service: svcView(r.new) });
  });

  api.get('/v1/service-accounts/:name/tokens', limit('read'), async (req, res) => {
    const { svc } = await ownedSvc(req, res);
    res.json({ service: svc.name, tokens: (await tokens.serviceTokens(svc.name)).map((t) => Tokens.view(t)) });
  });

  api.post('/v1/service-accounts/:name/tokens', limit('create'), async (req, res) => {
    const { svc } = await ownedSvc(req, res, 'issue');
    auditReady();
    const r = await issueOwned(req, res, svc, req.body || {});
    const t = r.record;
    try {
      await ev(req, res, 'owner.service_token_issued', { details: { service: svc.name, token: tokenRef(t), scopes: t.scopes, networks: t.ips, expires: t.expires ? new Date(t.expires).toISOString() : 'never' }, comment: commentOf(req, req.body) }, true);
    } catch (err) {
      await tokens.revoke(t.id, '', 'audit failure');
      throw err;
    }
    res.status(201).json({ token: r.token, ...Tokens.view(t) });
  });

  api.post('/v1/service-accounts/:name/tokens/:id/rotate', limit('create'), async (req, res) => {
    const { u, svc } = await ownedSvc(req, res, 'rotate');
    auditReady();
    const old = await tokens.get(String(req.params.id));
    if (!old || old.svc !== svc.name || !Tokens.active(old)) throw new ApiError(404, 'not_found', 'No such active token of this service account');
    const grace = req.body?.graceSeconds ?? 0;
    if (!Number.isInteger(grace) || grace < 0 || grace > 7 * 86400) throw new ApiError(400, 'invalid_grace', 'graceSeconds: 0 to 604800');
    // A token with the "admin" scope is refused here (issueService without admin).
    const r = await issueOwned(req, res, svc, { name: old.name, scopes: old.scopes, ips: old.ips, expires: req.body?.expires });
    await changeLogged(req, res, 'owner.service_token_rotated', { details: { service: svc.name, old: tokenRef(old), new: tokenRef(r.record), grace_s: grace }, comment: commentOf(req, req.body) }, () => tokens.revoke(r.record.id, '', 'audit failure'));
    if (grace) await tokens.shorten(old.id, Date.now() + grace * 1000);
    else await tokens.revoke(old.id, '', u.user);
    res.status(201).json({ token: r.token, ...Tokens.view(r.record), replaced: { id: old.id, until: grace ? new Date(Date.now() + grace * 1000).toISOString() : 'now' } });
  });

  api.post('/v1/service-accounts/:name/tokens/:id/revoke', limit('create'), async (req, res) => {
    const { u, svc } = await ownedSvc(req, res, 'revoke');
    const t = await tokens.revoke(String(req.params.id), `svc:${svc.name}`, u.user);
    if (!t) throw new ApiError(404, 'not_found', 'No such token of this service account');
    await ev(req, res, 'owner.token_revoked', { details: { service: svc.name, token: tokenRef(t), owner: t.owner }, comment: commentOf(req, req.body) });
    res.json(Tokens.view(t));
  });

  api.get('/v1/admin/tokens', limit('read'), async (req, res) => {
    if (!tokens || !auth?.c.admin.any) throw disabled();
    await adminActor(req, res);
    await ev(req, res, 'admin.tokens_listed');
    const list = await tokens.list('');
    // ENTRA_SHOW_ADDRESS=mail: the owners by mail address.
    const mails = auth.c.showMail ? await auth.shownAddresses(list.map((t) => t.owner)) : new Map();
    res.json({ tokens: list.map((t) => Tokens.view({ ...t, owner: mails.get(t.owner) || t.owner, ownerName: t.ownerName === t.owner ? mails.get(t.owner) || t.owner : t.ownerName })) });
  });

  api.post('/v1/admin/tokens/:id/revoke', limit('create'), async (req, res) => {
    if (!tokens || !auth?.c.admin.any) throw disabled();
    const u = await adminActor(req, res, true);
    if (u.services) {
      // "services": only the tokens of service accounts it may manage.
      const old = await tokens.get(String(req.params.id));
      if (!old?.svc) throw new ApiError(403, 'insufficient_scope', `A "${SERVICES_SCOPE}" token may revoke only tokens of service accounts`, { scope: ADMIN_SCOPE });
      await notPrivileged(req, res, u, old.svc);
    }
    const t = await tokens.revoke(String(req.params.id), '', u.user);
    if (!t) throw new ApiError(404, 'not_found', 'No such token');
    await ev(req, res, 'admin.token_revoked', { details: { token: tokenRef(t), owner: t.owner }, comment: commentOf(req, req.body) });
    res.json(Tokens.view(t));
  });

  /**
   * The filter of the audit view from the query string.
   * @param {import('express').Request} req
   */
  const auditFilter = (req) => {
    /** @param {string} k @param {number} [max] */
    const q = (k, max = 200) => (typeof req.query[k] === 'string' ? sanitizeText(req.query[k], max) : '');
    /** @param {string} k */
    const time = (k) => {
      const v = q(k, 40);
      if (!v) return undefined;
      const t = Date.parse(v);
      if (Number.isNaN(t)) throw new ApiError(400, 'invalid_time', `${k}: an ISO 8601 time, e.g. 2026-10-29T12:00:00Z`);
      return t;
    };
    const limitN = q('limit', 6) ? Number(q('limit', 6)) : 200;
    if (!Number.isInteger(limitN) || limitN < 1 || limitN > 5000) throw new ApiError(400, 'invalid_limit', 'limit: 1 to 5000');
    // Paging: skip this many (newest first).
    const offsetN = q('offset', 10) ? Number(q('offset', 10)) : 0;
    if (!Number.isInteger(offsetN) || offsetN < 0 || offsetN > 1e9) throw new ApiError(400, 'invalid_offset', 'offset: 0 or more');
    const outcome = q('outcome', 10);
    if (outcome && !/^(success|denied|error)$/.test(outcome)) throw new ApiError(400, 'invalid_outcome', 'outcome: success, denied or error');
    return { type: q('type', 64), actor: q('actor'), recipient: q('recipient'), runId: q('runId', 128), outcome, q: q('q'), from: time('from'), to: time('to'), limit: limitN, offset: offsetN };
  };

  api.get('/v1/admin/audit', limit('read'), async (req, res) => {
    if (!auth?.c.admin.auditView || !audit) throw disabled();
    await adminActor(req, res);
    auditReady();
    const f = auditFilter(req);
    const format = req.query.format === 'csv' ? 'csv' : req.query.format === 'jsonl' ? 'jsonl' : 'json';
    // Reading the log is logged too (critical: no unlogged look).
    await ev(req, res, format === 'json' ? 'admin.audit_viewed' : 'admin.audit_exported', { details: { filter: { ...f, from: f.from ? new Date(f.from).toISOString() : undefined, to: f.to ? new Date(f.to).toISOString() : undefined }, format } }, true);
    const { records, source, total } = await audit.query(f);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    if (format === 'jsonl') {
      res.set('Content-Disposition', `attachment; filename="vanishly-audit-${stamp}.jsonl"`).type('application/x-ndjson');
      return void res.send(records.map((r) => JSON.stringify(r)).join('\n') + (records.length ? '\n' : ''));
    }
    if (format === 'csv') {
      const cols = ['ts', 'type', 'outcome', 'reason', 'actor_type', 'actor', 'actor_name', 'token', 'on_behalf_of', 'recipients', 'comment', 'run_id', 'ip', 'route', 'secret_ref', 'instance', 'seq', 'user_agent'];
      const rows = records.map((r) => {
        const n = normalize(r);
        return [n.ts, n.type, n.outcome, n.reason, n.actor.type, n.actor.user, n.actor.name, n.actor.token, n.actor.onBehalfOf, n.recipients, n.comment, n.runId, n.ip, n.route, n.secretRef, n.instance, n.seq, n.userAgent].map(csvCell).join(',');
      });
      res.set('Content-Disposition', `attachment; filename="vanishly-audit-${stamp}.csv"`).type('text/csv; charset=utf-8');
      return void res.send([cols.join(','), ...rows].join('\r\n') + '\r\n');
    }
    res.json({ source, format: audit.c.format, count: records.length, total, offset: f.offset, events: await showGroups(records.map((r) => ({ ...normalize(r), raw: r }))) });
  });

  api.get('/v1/admin/audit/verify', limit('read'), async (req, res) => {
    if (!auth?.c.admin.auditView || !audit?.c.file) throw disabled();
    await adminActor(req, res);
    const result = await audit.verifyFile();
    await ev(req, res, 'admin.audit_verified', { outcome: result?.ok ? 'success' : 'error', reason: result?.ok ? '' : 'chain_broken', details: { entries: result?.entries, errors: result?.errors.length } });
    res.json(result);
  });

  api.get('/openapi.json', (_req, res) => {
    res.set('Cache-Control', 'public, max-age=300').type('application/json').send(openapi);
  });

  if (config.apiDocs) {
    api.get('/assets/scalar.js', (_req, res, next) => {
      if (!scalarJs) return next();
      res.set({ 'Cache-Control': 'public, max-age=3600', ETag: scalarJs.etag }).type('js').send(scalarJs.body);
    });
  }

  // GET /api and /api/v1: a small index instead of 404, with the endpoints
  // that are switched on. A browser gets the docs page on /api if there is one.
  /** @type {import('express').RequestHandler} */
  const index = (req, res) => {
    if (config.apiDocs && req.accepts(['json', 'html']) === 'html') {
      // no-store stays: the same URL answers JSON to API clients.
      if (req.path !== '/') return void res.redirect(302, '/api');
      return void res.vary('Accept').type('html').send(docsHtml);
    }
    switchedOff(config.features.apiIndex);
    res.json({
      name: 'Vanishly API',
      version,
      api: 'v1',
      ...(config.apiDocs ? { docs: '/api' } : {}),
      openapi: '/api/openapi.json',
      endpoints: endpointsOn.map(([method, path]) => `${method} /api${path}`),
    });
  };
  api.get(['/', '/v1', '/v1/'], index);

  // A switched-on endpoint called with another method: 405 with Allow (RFC 9110), not 404.
  const routes = endpointsOn.map(([m, p]) => /** @type {[string, RegExp]} */ ([m, new RegExp(`^${p.replace(/\{[^}/]+\}/g, '[^/]+')}/?$`, 'i')]));
  api.use((req, res, next) => {
    const allow = [...new Set(routes.filter(([, re]) => re.test(req.path)).map(([m]) => m))];
    if (!allow.length) return next();
    res.set('Allow', allow.join(', '));
    next(new ApiError(405, 'method_not_allowed', `Use ${allow.join(' or ')} for this endpoint`));
  });
  api.use((_req, _res, next) => next(new ApiError(404, 'not_found', 'No such endpoint')));
  api.use(
    /** @type {import('express').ErrorRequestHandler} */ ((err, req, res, _next) => {
      if (err instanceof ApiError) {
        res.locals.errorCode = err.code;
        // Refusals (401, 403, 429) not logged yet: "api.request_denied". Token
        // calls are in "api.token_used" with the reason anyway.
        if (audit && !res.locals.audited && !userOf(res)?.token && [401, 403, 429].includes(err.status)) {
          ev(req, res, 'api.request_denied', { outcome: 'denied', reason: err.code });
        }
        return void res.status(err.status).json({ error: err.code, message: err.message, ...err.extra });
      }
      if (err?.type === 'entity.too.large') {
        return void res.status(413).json({ error: 'too_large', message: 'The request is too large' });
      }
      if (err?.type === 'entity.parse.failed' || err?.status === 400) {
        return void res.status(400).json({ error: 'invalid_json', message: 'The body is not valid JSON' });
      }
      console.error(`api error: ${err?.message || err}`);
      res.status(500).json({ error: 'internal', message: 'Internal error' });
    }),
  );
  app.use('/api', api);
  app.use((req, res, next) => {
    const kind = pageIpKind(ipPath(req));
    if (kind && !ipOk(req, kind)) return errorPage(req, res, 403, theme.strings[lang(res)]['error.ipDenied']);
    next();
  });
  // "My service accounts" in the user menu: only for people who own one (one SCARD per page).
  if (ownersOn && tokens) {
    app.use(async (req, res, next) => {
      const u = userOf(res);
      if (req.method === 'GET' && u?.user && !u.token && !u.app && !u.bearer) res.locals.ownsSvc = await tokens
          .ownedServices(u.ids, (s) => isOwnerOf(s, u), 1)
          .then((l) => l.length > 0)
          .catch(() => false);
      next();
    });
  }

  const spec = JSON.parse(readFileSync(join(ROOT, 'openapi', 'openapi.json'), 'utf8'));
  // MCP_ENABLE: the MCP server; its tools run the API endpoints above.
  const mcpFeatures = { ...config.features, mySecrets: mySecretsOn, mySecretDetails: myDetailsOn };
  if (config.mcp) {
    const mcpScopes = toolScopes(mcpFeatures);
    const prmUrl = (/** @type {import('express').Request} */ req) => `${origin(req)}/.well-known/oauth-protected-resource/mcp`;
    // Per client IP, besides the limits of the API calls the tools make (CIS MCP 10.2).
    app.use(
      '/mcp',
      limiter({
        store,
        bucket: 'mcp',
        limit: config.rateRead,
        window: config.rateWindow,
        onLimit: (_req, res, _next, retryAfter) => {
          res.set('Retry-After', String(retryAfter));
          res.status(429).json({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Too many requests' } });
        },
      }),
    );
    // MCP_OAUTH_ENABLE: /mcp needs a signed-in person; without (or with a refused
    // token) a 401 that points the client to the browser sign-in (src/oauth.js).
    if (config.mcpOauth) {
      app.post('/mcp', async (req, res, next) => {
        const d = res.locals.tokenDenied;
        // A token used from another address stays a 403 (the API logs and refuses it).
        if ((userOf(res) && !d) || d?.reason === 'ip_denied') return next();
        if (d) {
          const r = d.record;
          await ev(req, res, d.reason === 'expired' ? 'api.token_expired' : 'api.token_denied', {
            outcome: 'denied',
            reason: d.reason,
            ...(r ? { actor: { type: 'api_token', user: r.owner, name: r.ownerName, token: { id: r.id, name: r.name } } } : {}),
          });
        }
        res.set('WWW-Authenticate', `Bearer resource_metadata="${prmUrl(req)}", scope="${mcpScopes.join(' ')}"${d ? ', error="invalid_token"' : ''}`);
        res.status(401).json({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Sign in: this server takes its API tokens; MCP clients get one by signing in through the browser' } });
      });
    }
    app.use(
      '/mcp',
      mcpRouter({
        api,
        spec,
        features: mcpFeatures,
        version,
        origin,
        pinned: !!config.baseUrl,
        bodyLimit: Math.max(64 * 1024, config.maxSecretChars * 8),
        versions: config.mcpVersions,
        ev,
        // MCP_OAUTH_ENABLE: a missing scope is a 403 the client answers by signing in again (step-up).
        challenge: config.mcpOauth ? (req, scope) => `Bearer error="insufficient_scope", scope="${scope}", resource_metadata="${prmUrl(req)}"` : undefined,
        // CONFIRM_CHECKBOX_ENABLE: create_secret asks the person (elicitation) with the rule of the form.
        confirm: config.confirmCheckbox ? (res) => ({ rule: confirmRule(/** @type {string} */ (res.locals.lang)) }) : undefined,
        texts: (res) => {
          const t = theme.strings[/** @type {string} */ (res.locals.lang)] || theme.strings[theme.defaultLang];
          return (k) => t[k] || theme.strings[theme.defaultLang][k] || theme.strings.en[k];
        },
      }),
    );
  } else {
    // switched off: a JSON 404 for MCP clients, told apart from a wrong path
    app.all('/mcp', (_req, res) => void res.status(404).json({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'The MCP server is disabled on this server' } }));
  }

  const openapi = JSON.stringify(servedSpec(spec, endpointsOn, version, config.features.apiIndex), null, 2);
  const docsHtml = readFileSync(join(ROOT, 'views', 'api-docs.html'), 'utf8');
  // vendor/scalar.js: built by `npm run vendor` (also in the image and the
  // tar.gz), without the external web fonts of the npm package.
  // Read once at start, served from memory.
  const scalarFile = join(ROOT, 'vendor', 'scalar.js');
  const scalarJs = config.apiDocs && existsSync(scalarFile) ? cached(readFileSync(scalarFile)) : null;
  if (config.apiDocs && !scalarJs) console.error('Vanishly: API docs page without vendor/scalar.js (run npm run vendor)');

  // ---------------------------------------------------------------- pages
  /** @param {import('express').Response} res */
  const lang = (res) => /** @type {string} */ (res.locals.lang);

  const COMMON = ['theme', 'created', 'error', 'reveal', 'receipt', 'gone', 'views', 'rule', 'home', 'a11y', 'auth', 'tokens', 'admin', 'policy', 'secrets', 'svc', 'users', 'dialog', 'pager', 'unit'];

  /**
   * "Sign in" or the signed-in user with "Sign out" in the header.
   * @param {import('express').Request} req
   * @param {import('express').Response} res
   */
  const authNav = (req, res) => {
    if (!auth) return '';
    const t = theme.strings[lang(res)];
    const u = userOf(res);
    if (!u) {
      const back = RETURN.test(req.path) ? req.path : '/';
      return `<a class="nav-login" data-login href="/auth/login?return=${encodeURIComponent(back)}">${escapeHtml(t['nav.signIn'])}</a>`;
    }
    // A menu under the user's name (<details>: works with keyboard and without
    // script): the full name and address, "Sign out" and "another account".
    const shown = u.mail || u.user;
    const name = u.name || shown;
    const back = RETURN.test(req.path) ? req.path : '/';
    // <wbr>: a long address breaks before "@" and after "." and "-", not in a word.
    const breakable = (/** @type {string} */ v) => (v.includes('@') ? escapeHtml(v).replace(/@/g, '<wbr>@').replace(/([.-])/g, '$1<wbr>') : escapeHtml(v));
    return (
      // Name and address always in full: they wrap and get smaller instead of being cut.
      `<details class="nav-menu"><summary class="nav-user">` +
      `<span class="nav-user-who"><span class="nav-user-name">${breakable(name)}</span>` +
      (shown && shown !== name ? `<span class="nav-user-mail">${breakable(shown)}</span>` : '') +
      `</span><span class="nav-caret" aria-hidden="true"></span></summary>` +
      `<div class="nav-menu-panel">` +
      (mySecretsOn ? `<a class="nav-menu-item" href="/secrets">${escapeHtml(t['nav.mySecrets'])}</a>` : '') +
      // API_TOKEN_ENABLE: the user's own tokens; admins: the audit log and all tokens.
      (tokens?.mayCreate(u) ? `<a class="nav-menu-item" href="/settings/tokens">${escapeHtml(t['nav.tokens'])}</a>` : '') +
      (res.locals.ownsSvc ? `<a class="nav-menu-item" href="/settings/service-accounts">${escapeHtml(t['nav.services'])}</a>` : '') +
      (auth.c.admin.ui && auth.isAdmin(u) ? `<a class="nav-menu-item" href="/admin">${escapeHtml(t['nav.admin'])}</a>` : '') +
      (users && !u.token ? `<a class="nav-menu-item" href="/settings/password">${escapeHtml(t['nav.password'])}</a>` : '') +
      // data-idle: AUTH_SESSION_IDLE, the page script signs out after that long without use.
      `<form class="nav-logout" method="post" action="/auth/logout"${auth.c.sessionIdle && !u.token ? ` data-idle="${auth.c.sessionIdle}"` : ''}>` +
      `<button type="submit" class="nav-menu-item">${escapeHtml(t['nav.signOut'])}</button></form>` +
      // "Another account" only where "Sign out" would let the provider sign the same account in again.
      (users || auth.signOutAsksAgain()
        ? ''
        : `<form class="nav-switch" method="post" action="/auth/logout" data-login><input type="hidden" name="return" value="${escapeHtml(back)}">` +
          `<button type="submit" class="nav-menu-item">${escapeHtml(t['reveal.switchAccount'])}</button></form>`) +
      `</div></details>`
    );
  };

  /**
   * @param {string} view
   * @param {import('express').Request} req
   * @param {import('express').Response} res
   * @param {Record<string, any>} ctx
   */
  const page = (view, req, res, ctx) => {
    const signedOut = Boolean(auth) && !userOf(res);
    const bodyClasses = [
      // "New secret" in the header only for those who may create one.
      signedOut && auth?.c.createNeedsLogin ? 'no-new-link' : '',
      // AUTH_AUTO_LOGIN_ENABLE: the page script tries a silent sign-in once per tab.
      signedOut && auth?.c.autoLogin ? 'auto-login' : '',
      // The footer link (DOWNLOADS_LINK_ENABLE) only when this server has clients to offer.
      config.features.downloads && config.features.downloadsLink && downloads.files.length ? '' : 'no-downloads-link',
    ].filter(Boolean);
    return theme.page(view, lang(res), { authNav: authNav(req, res), bodyClasses, ...ctx }, COMMON);
  };

  /**
   * @param {import('express').Request} req
   * @param {import('express').Response} res
   * @param {number} status
   * @param {string} text
   */
  const errorPage = (req, res, status, text) => {
    const t = theme.strings[lang(res)];
    res.status(status).type('html').send(page('error', req, res, { page: 'error', title: t['error.title'], heading: t['error.title'], text }));
  };

  // ---------------------------------------------------------------- sign-in
  if (auth) {
    const authLimit = limiter({
      store,
      bucket: 'auth',
      limit: config.rateRead,
      window: config.rateWindow,
      onLimit: (req, res) => errorPage(req, res, 429, theme.strings[lang(res)]['error.ratelimit']),
    });

    if (users) localRoutes(authLimit);
    else oidcRoutes(authLimit);

    // AUTH_SESSION_IDLE: the page script reports use (typing, clicks) that sends
    // no request; the sign-in check above has already counted this one.
    app.post('/auth/alive', (_req, res) => {
      res.status(res.locals.user && !res.locals.user.token ? 204 : 401).end();
    });

    // "Sign out", or "another account" on a secret that is not for this one.
    app.post('/auth/logout', express.urlencoded({ extended: false, limit: '1kb' }), async (req, res) => {
      if (!auth.sameOrigin(req)) return errorPage(req, res, 403, theme.strings[lang(res)]['error.generic']);
      if (userOf(res)) await ev(req, res, 'auth.logout');
      const idToken = await auth.logout(req, res);
      const back = typeof req.body?.return === 'string' && RETURN.test(req.body.return) ? req.body.return : '';
      // AUTH_LOGOUT=provider: end the provider's session too, or it signs the same account in again.
      try {
        const out = users ? '' : await auth.endSessionUrl(idToken, back);
        if (out) return res.redirect(303, out);
      } catch (err) {
        console.error(`auth: sign-out at the provider not possible: ${/** @type {Error} */ (err).message}`);
      }
      res.redirect(303, back ? `/auth/login?fresh=1&return=${encodeURIComponent(back)}` : '/');
    });
  }

  // MCP_OAUTH_ENABLE: MCP clients sign in through the browser and get an API token (src/oauth.js).
  if (auth && tokens && config.mcpOauth) {
    const oauthLimit = limiter({
      store,
      bucket: 'oauth',
      limit: config.rateRead,
      window: config.rateWindow,
      onLimit: (req, res, _next, retryAfter) => {
        res.set('Retry-After', String(retryAfter));
        if (req.method === 'POST' && !/^\/oauth\/[A-Za-z0-9_-]{22}$/.test(req.path)) return void res.status(429).json({ error: 'slow_down', error_description: 'Too many requests' });
        errorPage(req, res, 429, theme.strings[lang(res)]['error.ratelimit']);
      },
    });
    app.use(
      oauthRouter({
        auth,
        tokens,
        store,
        origin,
        userOf,
        ev,
        page,
        errorPage,
        strings: (res) => theme.strings[lang(res)],
        limit: oauthLimit,
        csp: () => auth.csp(CSP),
        scopes: toolScopes(mcpFeatures),
      }),
    );
  }

  /** OpenID Connect: to the provider and back. @param {import('express').RequestHandler} authLimit */
  function oidcRoutes(authLimit) {
    if (!auth) return;
    app.get('/auth/login', authLimit, async (req, res) => {
      const back = typeof req.query.return === 'string' ? req.query.return : '/';
      try {
        res.redirect(303, await auth.loginUrl(res, back, req.query.fresh === '1', auth.c.autoLogin && req.query.silent === '1'));
      } catch (err) {
        console.error(`auth: sign-in provider not reachable: ${/** @type {Error} */ (err).message}`);
        errorPage(req, res, 502, theme.strings[lang(res)]['auth.unavailable']);
      }
    });

    app.get('/auth/callback', authLimit, async (req, res) => {
      const i = req.originalUrl.indexOf('?');
      const search = i < 0 ? '' : req.originalUrl.slice(i);
      const providerError = typeof req.query.error === 'string' ? req.query.error.replace(/[^\w.-]/g, '').slice(0, 40) : '';
      const bound = auth.boundState(req);
      try {
        // AUTH_AUTO_LOGIN_ENABLE: nobody signed in at the provider, so back to the page, no error.
        const declined = providerError ? await auth.silentDeclined(search, bound) : null;
        if (declined) {
          auth.dropState(res);
          return res.redirect(303, declined);
        }
        if (providerError) throw new Error(`the provider answered ${providerError}`);
        const { sid, returnTo, who } = await auth.callback(search, bound);
        try {
          await ev(req, res, 'auth.login', { actor: { type: 'user', user: who.user, name: who.name } }, true);
        } catch {
          // AUDIT_LOG_FAIL=closed: no sign-in the audit log does not know of.
          await auth.dropSession(sid);
          return errorPage(req, res, 503, theme.strings[lang(res)]['auth.unavailable']);
        }
        // The user's API tokens act with the groups of this sign-in.
        await tokens?.refresh(who).catch(() => {});
        auth.setCookie(res, sid);
        auth.dropState(res);
        res.redirect(303, returnTo);
      } catch (err) {
        // The state cookie stays: a forged callback must not break the browser's own login.
        console.error(`auth: sign-in failed: ${oneLine(/** @type {Error} */ (err).message)}`);
        await ev(req, res, 'auth.failed', { outcome: 'denied', reason: providerError || 'sign_in_failed' });
        errorPage(req, res, 400, theme.strings[lang(res)]['auth.failed']);
      }
    });


    // Back from the provider's logout; "another account" goes on to the sign-in.
    app.get('/auth/logged-out', (req, res) => {
      let back = '';
      try {
        back = typeof req.query.state === 'string' ? Buffer.from(req.query.state.slice(0, 200), 'base64url').toString() : '';
      } catch {
        back = '';
      }
      res.redirect(303, RETURN.test(back) && back !== '/' ? `/auth/login?fresh=1&return=${encodeURIComponent(back)}` : '/');
    });
  }

  /**
   * AUTH_PROVIDER=local: the sign-in form and "Change password". Both are
   * plain form posts, accepted only from this site (Sec-Fetch-Site, Origin);
   * failed passwords count per account (LOCAL_LOGIN_ATTEMPTS per
   * RATE_LIMIT_WINDOW) besides the per-IP limit of /auth/*.
   * @param {import('express').RequestHandler} authLimit
   */
  function localRoutes(authLimit) {
    if (!auth || !users) return;
    const form = express.urlencoded({ extended: false, limit: '4kb' });
    /** @param {import('express').Request} req */
    const fromHere = (req) => auth.sameOrigin(req);
    /** @param {string} text @param {'error' | 'ok'} [kind] */
    const notice = (text, kind = 'error') => (text ? `<p class="notice notice-${kind}" role="${kind === 'error' ? 'alert' : 'status'}">${escapeHtml(text)}</p>` : '');
    /** @param {unknown} v */
    const field = (v) => (typeof v === 'string' ? v : '');
    /** The counter of failed passwords of an account (an HMAC, as for IPs). @param {string} user */
    const lockKey = (user) => `u:${user}`;
    /** @param {import('express').Request} req @param {import('express').Response} res @param {number} status @param {{ back?: string, user?: string, error?: string }} [o] */
    const loginForm = (req, res, status, o = {}) => {
      const t = theme.strings[lang(res)];
      res.status(status).type('html').send(
        page('local-login', req, res, { page: 'login', title: t['auth.button'], heading: t['auth.button'], text: t['local.loginText'], returnTo: o.back || '/', user: o.user || '', notice: notice(o.error || '') }),
      );
    };

    app.get('/auth/login', authLimit, (req, res) => {
      const back = typeof req.query.return === 'string' && RETURN.test(req.query.return) ? req.query.return : '/';
      if (userOf(res) && req.query.fresh !== '1') return res.redirect(303, back);
      loginForm(req, res, 200, { back });
    });

    app.post('/auth/login', authLimit, form, async (req, res) => {
      const t = theme.strings[lang(res)];
      if (!fromHere(req)) return errorPage(req, res, 403, t['error.generic']);
      const ret = field(req.body?.return);
      const back = RETURN.test(ret) ? ret : '/';
      const user = field(req.body?.user).trim().toLowerCase().slice(0, 254);
      const lock = await store.rateLimit('login', lockKey(user), users.c.attempts, config.rateWindow);
      if (!lock.ok) {
        res.set('Retry-After', String(lock.retryAfter));
        await ev(req, res, 'auth.failed', { outcome: 'denied', reason: 'locked' });
        return loginForm(req, res, 429, { back, user, error: t['local.locked'] });
      }
      const r = await users.login(user, req.body?.password);
      if (!r.ok) {
        // The address only when the account exists: a password typed into the wrong field stays out of the log.
        await ev(req, res, 'auth.failed', { outcome: 'denied', reason: r.reason, ...(r.user ? { details: { user: r.user.user } } : {}) });
        return loginForm(req, res, 401, { back, user, error: t['local.failed'] });
      }
      await store.resetHits('login', store.ipKey(lockKey(user)));
      const who = users.identity(r.user);
      // A new session for every sign-in; one this browser had ends.
      const old = auth.sid(req);
      if (old) await auth.dropSession(old);
      const sid = await auth.createSession(who);
      try {
        await ev(req, res, 'auth.login', { actor: { type: 'user', user: who.user, name: who.name } }, true);
      } catch {
        // AUDIT_LOG_FAIL=closed: no sign-in the audit log does not know of.
        await auth.dropSession(sid);
        return errorPage(req, res, 503, t['auth.unavailable']);
      }
      await tokens?.refresh(who).catch(() => {});
      auth.setCookie(res, sid);
      res.redirect(303, back);
    });

    /** @param {import('express').Request} req @param {import('express').Response} res @param {number} status @param {string} [error] @param {string} [ok] */
    const passwordForm = (req, res, status, error = '', ok = '') => {
      const t = theme.strings[lang(res)];
      res.status(status).type('html').send(
        page('password', req, res, {
          page: 'password',
          title: t['local.passwordTitle'],
          user: userOf(res)?.user || '',
          minLength: users.c.minLength,
          hint: t['local.passwordHint'].replace('{n}', String(users.c.minLength)),
          notice: notice(error) + notice(ok, 'ok'),
        }),
      );
    };
    /** The signed-in local account (no API token), else null. @param {import('express').Response} res */
    const own = (res) => {
      const u = userOf(res);
      return u && !u.token && !u.app ? u : null;
    };

    app.get('/settings/password', (req, res) => {
      if (!own(res)) return res.redirect(303, '/auth/login?return=%2Fsettings%2Fpassword');
      passwordForm(req, res, 200);
    });

    app.post('/settings/password', authLimit, form, async (req, res) => {
      const t = theme.strings[lang(res)];
      if (!fromHere(req)) return errorPage(req, res, 403, t['error.generic']);
      const u = own(res);
      if (!u) return res.redirect(303, '/auth/login?return=%2Fsettings%2Fpassword');
      const pw = field(req.body?.password);
      if (pw !== field(req.body?.repeat)) return passwordForm(req, res, 400, t['local.mismatch']);
      if (users.passwordProblem(pw)) return passwordForm(req, res, 400, t['local.passwordHint'].replace('{n}', String(users.c.minLength)));
      // The current password counts like a sign-in, so a left-open session cannot guess it.
      const lock = await store.rateLimit('login', lockKey(u.user), users.c.attempts, config.rateWindow);
      if (!lock.ok) {
        res.set('Retry-After', String(lock.retryAfter));
        return passwordForm(req, res, 429, t['local.locked']);
      }
      const r = await users.login(u.user, req.body?.current);
      if (!r.ok) {
        await ev(req, res, 'auth.failed', { outcome: 'denied', reason: 'wrong_password', details: { user: u.user } });
        return passwordForm(req, res, 400, t['local.wrongCurrent']);
      }
      auditReady();
      const s = await users.setPassword(u.user, pw);
      if ('error' in s) return passwordForm(req, res, 400, t['local.passwordHint'].replace('{n}', String(users.c.minLength)));
      await store.resetHits('login', store.ipKey(lockKey(u.user)));
      const was = /** @type {import('./users.js').LocalUser} */ (r.user);
      await changeLogged(req, res, 'auth.password_changed', { details: { user: u.user } }, () => users.restore(was.user, was));
      // Tokens made with the old password go too (someone else may have made them).
      await revokeTokensOf(req, res, u.user, u.user, 'password_changed', 'api.token_revoked');
      // The new password ended all sessions (src/users.js): this one gets a new one.
      const old = auth.sid(req);
      if (old) await auth.dropSession(old);
      const who = users.identity(s.user);
      auth.setCookie(res, await auth.createSession(who));
      res.locals.user = who;
      passwordForm(req, res, 200, '', t['local.passwordChanged']);
    });
  }

  /**
   * The "Only for" field of the form: addresses, and groups from
   * RECIPIENTS_GROUPS (a search in the list, or in the directory with "*").
   * @param {import('express').Response} res
   */
  /** @param {import('express').Response} res can this sender choose recipients? */
  const recipientsOn = (res) => Boolean(auth && auth.c.recipients !== 'off' && userOf(res));
  /** The element ids of a picker (recipients keep theirs, the others get a prefix). @param {'recipients' | 'responsible' | 'owners'} kind */
  const pickerIds = (kind) => {
    const r = kind === 'recipients';
    const p = r ? '' : kind === 'responsible' ? 'responsible-' : 'owner-';
    return {
      wrap: r ? 'recipients-wrap' : `${p}wrap`,
      email: r ? 'recipient-email' : `${p}email`,
      add: r ? 'recipient-add' : `${p}add`,
      results: `${p}people-results`,
      status: `${p}people-status`,
      peopleHint: `${p}people-hint`,
      hint: r ? 'recipients-hint' : `${p}hint`,
      list: r ? 'recipient-list' : `${p}list`,
      groupSearch: `${p}group-search`,
      groupSearchHint: `${p}group-search-hint`,
      groupResults: `${p}group-results`,
      groupStatus: `${p}group-status`,
      groupOpt: `${p}group-opt`,
      groupAdd: `${p}group-add`,
      svcSearch: `${p}svc-search`,
      svcSearchHint: `${p}svc-search-hint`,
      svcResults: `${p}svc-results`,
      svcStatus: `${p}svc-status`,
      svcOpt: `${p}svc-opt`,
      opt: r ? 'people-opt' : `${p}opt`,
    };
  };
  /**
   * The picker for people and groups: "Only for these people" (recipients)
   * or "Responsible" (RESPONSIBLE_MODE), or the owners of a service account
   * (admin, API_SERVICE_ACCOUNT_OWNERS_ENABLE), with the same people and group search.
   * @param {import('express').Response} res @param {'recipients' | 'responsible' | 'owners'} kind
   */
  const pickerBlock = (res, kind) => {
    if (!recipientsOn(res) && kind === 'recipients') return '';
    if (kind === 'responsible' && (config.responsible === 'off' || !auth || !userOf(res))) return '';
    const owners = kind === 'owners';
    if (owners && !(auth && userOf(res) && tokens?.c.services && tokens.c.owners.enabled)) return '';
    const t = theme.strings[lang(res)];
    const ids = pickerIds(kind);
    const required = kind === 'recipients' ? auth.c.recipients === 'required' : kind === 'responsible' && config.responsible === 'required';
    // API_SERVICE_ACCOUNT_OWNER_TYPES: owners may be users, groups or both.
    const types = owners ? /** @type {Tokens} */ (tokens).c.owners.types : ['users', 'groups'];
    const g = auth.c.groups;
    const people = Boolean(auth.c.userGroups.length);
    // RECIPIENTS_GROUPS: a group search (ARIA combobox like the people search), in the directory with "*", otherwise in the listed groups.
    // Owner groups without that search: typed as the sign-in knows them.
    const groups = !types.includes('groups')
      ? ''
      : owners && !g.any && !g.list.length
        ? `<label for="${ids.groupSearch}">${escapeHtml(t['svc.col.ownerGroups'])}</label>` +
          `<div class="copy-row"><input type="text" id="${ids.groupSearch}" maxlength="200" autocomplete="off" spellcheck="false" aria-describedby="${ids.hint}">` +
          `<button type="button" class="btn" id="${ids.groupAdd}">${escapeHtml(t['home.recipientAdd'])}</button></div>`
        : g.any || g.list.length
        ? `<label for="${ids.groupSearch}">${escapeHtml(t['home.groupSearch'])}</label>` +
          `<div class="combo"><input type="text" id="${ids.groupSearch}" maxlength="64" autocomplete="off" spellcheck="false" ` +
          `role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="${ids.groupResults}" aria-describedby="${ids.groupSearchHint}">` +
          `<ul class="suggestions" id="${ids.groupResults}" role="listbox" aria-label="${escapeHtml(t['home.peopleResults'])}" hidden></ul></div>` +
          `<div class="hint" id="${ids.groupSearchHint}">${escapeHtml(t['home.groupSearchHint'])}</div>` +
          `<div class="suggestion-status" id="${ids.groupStatus}" role="status"></div>`
        : '';
    // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE: a service account search (ARIA combobox like the group search).
    const services = owners || !tokens?.c.recipients
      ? ''
      : `<label for="${ids.svcSearch}">${escapeHtml(t['home.svcSearch'])}</label>` +
        `<div class="combo"><input type="text" id="${ids.svcSearch}" maxlength="64" autocomplete="off" spellcheck="false" ` +
        `role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="${ids.svcResults}" aria-describedby="${ids.svcSearchHint}">` +
        `<ul class="suggestions" id="${ids.svcResults}" role="listbox" aria-label="${escapeHtml(t['home.peopleResults'])}" hidden></ul></div>` +
        `<div class="hint" id="${ids.svcSearchHint}">${escapeHtml(t['home.svcSearchHint'])}</div>` +
        `<div class="suggestion-status" id="${ids.svcStatus}" role="status"></div>`;
    const domains = auth.c.domains.length && !owners ? ` ${t['home.recipientDomains'].replace('{list}', auth.c.domains.join(', '))}` : '';
    const legend = owners ? t['svc.col.owners'] : kind === 'recipients' ? (required ? t['home.recipientsRequired'] : t['home.recipients']) : required ? t['home.responsibleRequired'] : t['home.responsible'];
    const hint = owners
      ? [types.includes('users') ? t['svc.ownersHint'] : '', types.includes('groups') ? t['svc.ownerGroupsHint'] : ''].filter(Boolean).join(' ')
      : kind === 'recipients' ? t['home.recipientsHint'] : t['home.responsibleHint'];
    // Responsible: the creator is the default entry (removable), when the server would take the address.
    const me = /** @type {import('./auth.js').User} */ (userOf(res));
    // ENTRA_SHOW_ADDRESS=mail: the mail address, as the people search offers it (both match the same person).
    const addr = (me.mail || me.user || '').trim().toLowerCase();
    const self = kind === 'responsible' && Auth.validEmail(addr) && auth.domainAllowed(addr) && (!auth.c.responsibleFilter.users || auth.c.responsibleFilter.users.test(addr)) ? addr : '';
    const fieldset =
      `<fieldset class="field recipients${kind === 'responsible' ? ' responsible' : ''}" id="${ids.wrap}" data-kind="${kind}" data-max="${owners ? 100 : auth.c.recipientsMax}" data-required="${required ? '1' : '0'}"${people ? ' data-people="1"' : ''}${self ? ` data-self="${escapeHtml(self)}" data-self-name="${escapeHtml(me.name || self)}"` : ''}>` +
      `<legend>${escapeHtml(legend)}</legend>` +
      (!types.includes('users')
        ? ''
        : people
        ? // RECIPIENTS_USER_GROUPS: the same field searches people (ARIA combobox); an address typed in full still works.
          `<label for="${ids.email}">${escapeHtml(t['home.recipientPerson'])}</label>` +
          `<div class="copy-row combo"><input type="text" id="${ids.email}" maxlength="254" autocomplete="off" spellcheck="false" ` +
          `role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="${ids.results}" aria-describedby="${ids.peopleHint} ${ids.hint}">` +
          // RECIPIENTS_/RESPONSIBLE_DIRECTORY_ONLY: people are picked from the search like groups (Enter still takes a full address), no "Add".
          (!owners && (kind === 'responsible' ? auth.c.responsibleDirectoryOnly : auth.c.directoryOnly) ? '' : `<button type="button" class="btn" id="${ids.add}">${escapeHtml(t['home.recipientAdd'])}</button>`) +
          `<ul class="suggestions" id="${ids.results}" role="listbox" aria-label="${escapeHtml(t['home.peopleResults'])}" hidden></ul></div>` +
          `<div class="hint" id="${ids.peopleHint}">${escapeHtml(t['home.peopleHint'])}</div>` +
          `<div class="suggestion-status" id="${ids.status}" role="status"></div>`
        : `<label for="${ids.email}">${escapeHtml(t['home.recipientEmail'])}</label>` +
          `<div class="copy-row"><input type="email" id="${ids.email}" maxlength="254" autocomplete="off" spellcheck="false" aria-describedby="${ids.hint}">` +
          `<button type="button" class="btn" id="${ids.add}">${escapeHtml(t['home.recipientAdd'])}</button></div>`) +
      groups +
      services +
      `<ul class="chips" id="${ids.list}" aria-label="${escapeHtml(t['home.recipientList'])}"></ul>` +
      `<div class="hint" id="${ids.hint}">${escapeHtml(hint + domains)}</div>` +
      `</fieldset>`;
    // Optional: folded away, unfolded with RECIPIENTS_/RESPONSIBLE_OPEN_ENABLE. Required: recipients shown as they are, responsible unfolded. Owners: as they are.
    if ((kind === 'recipients' && required) || owners) return fieldset;
    const open = required || (kind === 'recipients' ? auth.c.recipientsOpen : auth.c.responsibleOpen);
    return `<details class="field picker-box"${open ? ' open' : ''}><summary>${escapeHtml(legend)}</summary>${fieldset}</details>`;
  };
  /** @param {import('express').Response} res */
  const recipientsBlock = (res) => pickerBlock(res, 'recipients') + pickerBlock(res, 'responsible');

  app.get('/', (req, res) => {
    const t = theme.strings[lang(res)];
    const user = userOf(res);
    if (auth?.c.createNeedsLogin && !user) {
      return void res.type('html').send(
        page('login', req, res, { page: 'login', title: t['auth.title'], heading: t['auth.title'], text: t['auth.createText'], returnTo: '/' }),
      );
    }
    const ttlSelect = ttlOptions
      .map((s) => `<option value="${s}"${s === config.defaultTtl ? ' selected' : ''}>${escapeHtml(duration(s, t))}</option>`)
      .join('');
    const confirmText = confirmRule(lang(res));
    const confirmBlock = config.confirmCheckbox
      ? `<div class="field check"><input type="checkbox" id="confirm" name="confirm" required><label for="confirm">${escapeHtml(confirmText)}</label></div>`
      : '';
    const viewsSelect = Array.from({ length: config.maxViews }, (_, i) => i + 1)
      .filter((n) => n <= 5 || n % 5 === 0 || n === config.maxViews)
      .map((n) => {
        const t = theme.strings[lang(res)];
        const label = n === 1 ? t['views.1'] : t['views.n'].replace('{n}', String(n));
        return `<option value="${n}">${label}</option>`;
      })
      .join('');
    // AUDIT_COMMENT_MODE: what the secret is for; into the audit log, not the secret.
    const cm = config.comment;
    const commentBlock =
      cm.mode === 'off'
        ? ''
        : `<div class="field" id="comment-wrap"><label for="comment">${escapeHtml(t[cm.mode === 'required' ? 'home.commentRequired' : 'home.comment'])}</label>` +
          `<input type="text" id="comment" name="comment" maxlength="${cm.max}" autocomplete="off" aria-describedby="comment-hint"${cm.mode === 'required' ? ' aria-required="true" data-required="1"' : ''}>` +
          `<div class="hint" id="comment-hint">${escapeHtml(t['home.commentHint'])}</div></div>`;
    res.type('html').send(
      page('home', req, res, {
          page: 'home',
          recipientsBlock: recipientsBlock(res) + commentBlock,
          ttlSelect,
          viewsSelect,
          maxChars: config.maxSecretChars,
          minChars: config.minSecretChars,
          minPass: config.minPassphraseLength,
          // unless-recipients: required until a recipient is chosen (the
          // page script switches it); without the recipients field always.
          passRequired: config.passphraseRule === 'always' || (config.passphraseRule === 'unless-recipients' && !recipientsOn(res)) ? '1' : config.passphraseRule === 'unless-recipients' ? 'unless-recipients' : '0',
          passLabel: config.passphraseRule === 'off' ? t['home.passphrase'] : t['home.passphraseRequired'],
          passLabelRequired: t['home.passphraseRequired'],
          passLabelOptional: t['home.passphrase'],
          secretRule: config.minSecretChars > 1 ? t['home.minChars'].replace('{n}', String(config.minSecretChars)) : '',
          confirmBlock,
          // DEMO_MODE_ENABLE: the test secret for the form and the notice next to the field.
          demoSecret: config.features.demo ? config.demoSecret : '',
          demoBlock: config.features.demo ? `<p class="notice notice-error demo-notice" id="demo-notice">${escapeHtml(t['home.demoNotice'])}</p>` : '',
          passClasses: config.passphraseClasses.join(','),
          genLength: config.generatorLength,
          genSets: config.generatorClasses.join(','),
          // GENERATOR_EXTENDED_*: the starting values of "Generate specific password" (escaped by the template).
          genExtended: JSON.stringify(config.generatorExtended),
          passRule: [
            config.minPassphraseLength > 0 ? t['home.minChars'].replace('{n}', String(config.minPassphraseLength)) : '',
            config.passphraseClasses.length
              ? t['home.passNeeds'].replace('{list}', config.passphraseClasses.map((c) => t[`rule.${c}`]).join(', '))
              : '',
          ]
            .filter(Boolean)
            .join(' '),
        }),
    );
  });

  // DOWNLOADS_ENABLE: the download page and the files of downloads/, only
  // the names read at the start (no path from the request reaches the disk).
  if (config.features.downloads) {
    const byName = new Map(downloads.files.map((d) => [d.name, d]));
    app.get('/downloads', (req, res) => {
      const t = theme.strings[lang(res)];
      const { min, recommended } = config.clientVersions;
      const versionNotice = [
        min ? t['downloads.minVersion'].replace('{v}', min) : '',
        recommended ? t['downloads.recommended'].replace('{v}', recommended) : '',
      ].filter(Boolean).map((x) => `<p class="notice">${escapeHtml(x)}</p>`).join('');
      // One group per operating system, the common architectures first; each file with its
      // SHA-256 and the other checksums behind a <details>, each in a box that scrolls on its own
      // when the hash is longer than the box, with a copy button.
      const MONITOR_ICON = '<svg class="dl-os-icon" viewBox="0 0 16 16" width="18" height="18" aria-hidden="true" focusable="false"><path d="M2 3h12v8H2zM6 14h4M8 11v3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      const DOWNLOAD_ICON = '<svg class="dl-icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false"><path d="M8 1.5v8.5M4.5 6.5 8 10l3.5-3.5M2.5 13.5h11" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      const archOrder = ['amd64', 'arm64', '386', 'armv7', 'armv6'];
      const groups = Object.entries(OS)
        .map(([os, osName]) => {
          const items = downloads.files
            .filter((d) => d.os === os)
            .sort((a, b) => archOrder.indexOf(a.arch) - archOrder.indexOf(b.arch))
            .map((d) => {
              const sum = (/** @type {typeof ALGORITHMS[number]} */ [key, , , shown]) => {
                const id = `sum-${d.name.replace(/\W/g, '-')}-${key}`;
                return `<div class="dl-sum"><span class="dl-algo">${shown}</span>` +
                  `<div class="dl-hash" tabindex="0" role="group" aria-label="${shown} ${escapeHtml(d.name)}"><code id="${id}">${d.checksums[key]}</code></div>` +
                  `<button type="button" class="btn btn-small" data-copy="${id}">${escapeHtml(t['created.copy'])}</button></div>`;
              };
              const [first, ...rest] = ALGORITHMS;
              // One grid per file: name | content | button, the same three columns in every row.
              return `<li class="dl-item"><div class="dl-main">` +
                `<span class="dl-arch">${escapeHtml(ARCH[/** @type {keyof typeof ARCH} */ (d.arch)])}</span>` +
                `<span class="dl-name"><code>${escapeHtml(d.name)}</code><span class="dl-size">${(d.size / 1048576).toFixed(1)} MB</span></span>` +
                `<a class="btn btn-primary btn-small dl-get" href="/downloads/${escapeHtml(d.name)}" download>${DOWNLOAD_ICON}${escapeHtml(t['downloads.download'])}</a></div>` +
                sum(first) +
                `<details class="dl-sums"><summary>${escapeHtml(t['downloads.allChecksums'])}</summary><div class="dl-rest">${rest.map(sum).join('')}</div></details></li>`;
            })
            .join('');
          return items ? `<section class="dl-os"><h3>${MONITOR_ICON}${osName}</h3><ul class="dl-list">${items}</ul></section>` : '';
        })
        .join('');
      const fileTable = groups ? `<div class="dl-groups">${groups}</div>` : `<p class="notice">${escapeHtml(t['downloads.none'])}</p>`;
      const list = downloadList(req);
      res.type('html').send(
        page('downloads', req, res, {
          page: 'downloads',
          title: t['downloads.title'],
          versionNotice,
          fileTable,
          sumLinks: ALGORITHMS.map(([, , file]) => `<a href="/downloads/${file}" download>${file}</a>`).join(' '),
          repo: SIGNER_REPO,
          release: list.signatures.release,
        }),
      );
    });
    app.get('/downloads/:file', (req, res, next) => {
      const name = String(req.params.file);
      const sums = Object.hasOwn(downloads.sums, name) ? downloads.sums[name] : null;
      if (sums !== null) return void res.set('Cache-Control', 'public, max-age=300').type('text/plain').send(sums);
      if (!byName.has(name)) return next();
      res.set('Cache-Control', 'public, max-age=3600');
      res.download(name, name, { root: downloadsDir, dotfiles: 'deny' }, (err) => {
        if (err && !res.headersSent) next(err);
      });
    });
  }

  // The user documentation, served by the app itself without external links (works air-gapped).
  // Sections of switched-off features are hidden by the classes (base.css).
  const docsClasses = [auth ? '' : 'no-auth', mySecretsOn ? '' : 'no-mysecrets', tokens ? '' : 'no-tokens'].filter(Boolean).join(' ');
  // DOCS_ENABLE=false: both pages answer 404.
  for (const [path, view, title] of config.features.docs ? [['/docs', 'docs', 'docs.title'], ['/docs/clients', 'docs-clients', 'docs.clients.title']] : []) {
    app.get(path, (req, res) => {
      const t = theme.strings[lang(res)];
      res.type('html').send(page(view, req, res, { page: 'docs', title: t[title], origin: origin(req), docsClasses }));
    });
  }

  app.get('/s/:id', async (req, res) => {
    const id = String(req.params.id);
    const m = validId(id) ? await store.meta(id) : null;
    const t = theme.strings[lang(res)];
    if (!m) {
      return void res
        .status(404)
        .type('html')
        .send(page('error', req, res, { page: 'gone', title: t['gone.title'], heading: t['gone.title'], text: t['gone.text'] }));
    }
    // A restricted secret: "sign in" or "not for this account", checked
    // without using a view.
    let locked = '';
    const user = userOf(res);
    if (m.restricted) {
      if (!user) locked = 'login';
      else if (!Auth.allowed(user, (await store.recipients(id)) || [])) locked = 'denied';
    }
    res.type('html').send(
      page('secret', req, res, {
          page: 'secret',
          locked,
          lockedText: locked === 'login' ? t['reveal.lockedLogin'] : locked === 'denied' ? t['reveal.lockedDenied'].replace('{name}', user?.user || user?.name || '') : '',
          title: t['reveal.title'],
          id,
          // Locked: nothing about the secret (passphrase, views) for others.
          passphrase: m.passphrase && !locked ? '1' : '0',
          // What the browser needs to derive the passphrase verifier, so the
          // reveal works without GET /v1/secrets/{id} (API_SECRET_META_ENABLE).
          salt: m.passphrase && !locked ? m.salt : '',
          iterations: m.passphrase && !locked ? String(m.iterations) : '',
          viewsLeft: locked ? '' : m.viewsLeft,
          // One view (the default): no counter, just "only once".
          intro: locked
            ? t['reveal.introRestricted']
            : m.viewsLeft === 1
              ? t['reveal.introOnce']
              : t['reveal.intro'].replace('{n}', String(m.viewsLeft)),
        }),
    );
  });

  // API_TOKEN_ENABLE: the user's own tokens ("API tokens" in the user menu).
  app.get('/settings/tokens', async (req, res, next) => {
    if (!tokens) return next();
    const t = theme.strings[lang(res)];
    const u = userOf(res);
    if (!u) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['tokens.title'], heading: t['tokens.title'], text: t['tokens.loginText'], returnTo: '/settings/tokens' }));
    const c = tokens.c;
    const expirySelect = c.expiryOptions
      .map((o) => {
        const [, n, u] = /^(\d+)(\D+)$/.exec(o) || [];
        // The translation keys still call months "m" (tokens.unit.m.*).
        const label = o === 'never' ? t['tokens.never'] : (t[`tokens.unit.${u === 'mo' ? 'm' : u}.${n === '1' ? 1 : 'n'}`] || o).replace('{n}', n);
        return `<option value="${escapeHtml(o)}"${o === c.defaultExpiry ? ' selected' : ''}>${escapeHtml(label)}</option>`;
      })
      .join('');
    // What this user may give a token: "only create", "only read (pull)",
    // "both" as far as the policy allows, and "status" and "burn" as boxes of their own.
    const policy = await tokens.policy(u.user, u.ids);
    const def = tokens.defaultScopes(policy);
    const may = (/** @type {string} */ sc) => policy.scopes.includes(sc);
    const access = /** @type {[string, boolean][]} */ ([
      ['create', may('create')],
      ['read', may('read')],
      ['both', may('create') && may('read')],
      // No secrets at all: only the boxes below (status and/or burn).
      ['none', may('status') || may('burn')],
    ]).filter(([, on]) => on).map(([v]) => v);
    const preset = def.includes('create') && def.includes('read') ? 'both' : def.includes('read') ? 'read' : def.includes('create') ? 'create' : access.includes('none') ? 'none' : access[0];
    const scopeBoxes =
      access.map((v) => `<div class="check"><input type="radio" id="access-${v}" name="access" value="${v}"${v === preset ? ' checked' : ''}><label for="access-${v}">${escapeHtml(t[`tokens.access.${v}`])}</label></div>`).join('') +
      ['status', 'burn']
        .filter(may)
        .map((sc) => `<div class="check"><input type="checkbox" id="scope-${sc}" name="scopes" value="${sc}"${def.includes(sc) ? ' checked' : ''}><label for="scope-${sc}">${escapeHtml(t[`tokens.scope.${sc}`])}</label></div>`)
        .join('');
    res.type('html').send(
      page('tokens', req, res, {
        page: 'tokens',
        title: t['tokens.title'],
        allowed: tokens.mayCreate(u) && policy.scopes.length ? '1' : '0',
        maxPerUser: String(policy.max),
        expirySelect,
        scopeBoxes,
        ipsLabel: t[c.ipBinding === 'required' ? 'tokens.ipsRequired' : 'tokens.ips'],
        ipsRequired: c.ipBinding === 'required' ? '1' : '0',
        ipsHint: t['tokens.ipsHint'].replace('{ip}', String(req.ip || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1')),
        commentNote: c.comment === 'required' ? t['tokens.commentRequired'] : '',
        origin: config.baseUrl || `${req.protocol}://${req.get('host')}`,
      }),
    );
  });

  // API_SERVICE_ACCOUNT_OWNERS_ENABLE: the service accounts this person owns ("My service accounts" in the user menu).
  app.get('/settings/service-accounts', (req, res, next) => {
    if (!ownersOn) return next();
    const t = theme.strings[lang(res)];
    if (!userOf(res)) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['svc.mineTitle'], heading: t['svc.mineTitle'], text: t['svc.mineLogin'], returnTo: '/settings/service-accounts' }));
    res.type('html').send(page('services', req, res, { page: 'services', title: t['svc.mineTitle'] }));
  });

  // MY_SECRETS_ENABLE: the user's own secrets and those for their groups ("My secrets" in the user menu).
  app.get('/secrets', (req, res, next) => {
    if (!mySecretsOn) return next();
    const t = theme.strings[lang(res)];
    if (!userOf(res)) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['mine.title'], heading: t['mine.title'], text: t['mine.loginText'], returnTo: '/secrets' }));
    res.type('html').send(page('mysecrets', req, res, { page: 'mysecrets', title: t['mine.title'] }));
  });

  // Admins: the audit log (filter, export, chain check) and all API tokens.
  // MY_SECRETS_DETAILS_ENABLE: the status page of any secret from the admins' Secrets tab.
  app.get('/admin/secrets/:ref', async (req, res, next) => {
    if (!adminDetailsOn || !auth) return next();
    const ref = String(req.params.ref);
    const t = theme.strings[lang(res)];
    if (!validId(ref)) return errorPage(req, res, 404, t['receipt.notfound']);
    const u = userOf(res);
    if (!u) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['admin.title'], heading: t['admin.title'], text: t['admin.loginText'], returnTo: `/admin/secrets/${ref}` }));
    if (!auth.isAdmin(u)) {
      await ev(req, res, 'admin.denied', { outcome: 'denied', reason: 'not_admin' });
      return errorPage(req, res, 403, t['admin.notAllowed']);
    }
    res.type('html').send(page('receipt', req, res, { page: 'receipt', title: t['receipt.title'], id: ref }));
  });

  // Each tab has its own path, named after its label (/admin/audit-log ...).
  const adminSlug = /** @type {Record<string, string>} */ ({ audit: 'audit-log', users: 'users', secrets: 'secrets', tokens: 'api-tokens', services: 'service-accounts', policies: 'token-permissions' });
  const adminKey = (/** @type {string} */ v) => Object.keys(adminSlug).find((k) => adminSlug[k] === v || k === v);
  app.get(['/admin', '/admin/:tab'], async (req, res, next) => {
    if (!auth?.c.admin.ui || !auth.c.admin.any) return next();
    // The old addresses (?tab= with the slug or the old key, /admin/<old key>) lead to the new ones.
    const path = String(req.params.tab ?? '');
    const old = path ? (Object.hasOwn(adminSlug, path) && adminSlug[path] !== path ? path : '') : adminKey(String(req.query.tab ?? ''));
    if (old) return res.redirect(301, `/admin/${adminSlug[old]}`);
    const asked = path ? adminKey(path) : '';
    if (path && !asked) return next();
    const t = theme.strings[lang(res)];
    const u = userOf(res);
    if (!u) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['admin.title'], heading: t['admin.title'], text: t['admin.loginText'], returnTo: req.path }));
    if (!auth.isAdmin(u)) {
      await ev(req, res, 'admin.denied', { outcome: 'denied', reason: 'not_admin' });
      return errorPage(req, res, 403, t['admin.notAllowed']);
    }
    // The tabs that are switched on; the path picks one.
    const st = await adminStatus();
    const tabs = /** @type {[string, boolean][]} */ ([
      ['audit', auth.c.admin.auditView],
      ['users', usersOn],
      ['secrets', st.auditRedis],
      ['tokens', st.tokens],
      ['services', st.services],
      ['policies', st.policies],
    ]).filter(([, on]) => on).map(([k]) => k);
    // A tab that is switched off: back to the first one.
    if (asked && !tabs.includes(asked)) return res.redirect(302, '/admin');
    const tab = asked || tabs[0] || '';
    const adminTabs = tabs.map((k) => `<a href="/admin/${adminSlug[k]}"${k === tab ? ' aria-current="page"' : ''}>${escapeHtml(t[`admin.tab.${k}`])}</a>`).join('');
    // Redis must keep the audit stream and the tokens: say when it does not.
    const adminWarnings = st.warnings.map((w) => `<p class="notice notice-error">${escapeHtml(t[`admin.warn.${w}`])}</p>`).join('');
    res.type('html').send(
      page('admin', req, res, {
        page: 'admin',
        title: t['admin.heading'],
        tab,
        adminTabs,
        adminWarnings,
        services: st.services ? '1' : '0',
        adminScope: st.adminTokens ? '1' : '0',
        audit: auth.c.admin.auditView ? '1' : '0',
        verify: auth.c.admin.auditView && audit?.c.file ? '1' : '0',
        tokens: tokens ? '1' : '0',
        policies: tokens?.c.adminPolicy ? '1' : '0',
        burn: auth.c.admin.burn ? '1' : '0',
        ownersBlock: pickerBlock(res, 'owners'),
        passwordHint: users ? theme.strings[lang(res)]['local.passwordHint'].replace('{n}', String(users.c.minLength)) : '',
      }),
    );
  });

  // MY_SECRETS_DETAILS_ENABLE: the status page of an own secret, by its ref from "My secrets".
  app.get('/secrets/:ref', (req, res, next) => {
    if (!myDetailsOn) return next();
    const ref = String(req.params.ref);
    const t = theme.strings[lang(res)];
    if (!validId(ref)) return errorPage(req, res, 404, t['receipt.notfound']);
    if (!userOf(res)) return void res.type('html').send(page('login', req, res, { page: 'login', title: t['mine.title'], heading: t['mine.title'], text: t['mine.loginText'], returnTo: `/secrets/${ref}` }));
    res.type('html').send(page('receipt', req, res, { page: 'receipt', title: t['receipt.title'], id: ref }));
  });

  app.get('/r/:id', (req, res, next) => {
    if (!config.features.receipts) return next();
    const id = String(req.params.id);
    const t = theme.strings[lang(res)];
    if (!validId(id)) return errorPage(req, res, 404, t['receipt.notfound']);
    res.type('html').send(page('receipt', req, res, { page: 'receipt', title: t['receipt.title'], id }));
  });

  app.use((req, res) => errorPage(req, res, 404, theme.strings[lang(res)]['error.notfound']));

  app.use(
    /** @type {import('express').ErrorRequestHandler} */ ((err, _req, res, _next) => {
      console.error(`error: ${err?.message || err}`);
      const t = theme.strings[lang(res)] || theme.strings.en;
      res
        .status(500)
        .type('html')
        .send(theme.page('error', lang(res) || 'en', { page: 'error', title: t['error.title'], heading: t['error.title'], text: t['error.generic'] }, COMMON));
    }),
  );

  return app;
}
