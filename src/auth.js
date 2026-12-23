// Vanishly - optional sign-in (AUTH_PROVIDER=entra, oidc or a preset such as
// keycloak, okta, google): OpenID Connect login, sessions, API bearer tokens
// and the recipient check. People and group search: src/directory/.
// AUTH_PROVIDER=local: Vanishly's own accounts (src/users.js), same sessions.
//
// Keys (below REDIS_PREFIX):
//   sess:<sha256 of the cookie>  hash  name user mail ids created, it (the ID token, only
//                                      with AUTH_LOGOUT=provider), sv (local accounts), seen (last request,
//                                      with AUTH_SESSION_IDLE); expires with the session
//   oidc:<state>                 hash  PKCE verifier, nonce, return path; 10 minutes
// Recipients are stored as HMAC-SHA256(AUTH_SECRET, "u:<address>" | "g:<group>"),
// so Redis holds neither the addresses nor the groups a secret is for. A
// signed-in user carries the same hashes of their addresses and groups; a
// secret opens when the two lists share one.

import { createHash, createHmac, randomBytes } from 'node:crypto';
import * as client from 'openid-client';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { groupValue } from './config.js';
import { createDirectory } from './directory/index.js';
import { Users } from './users.js';

/** @typedef {NonNullable<import('./config.js').Config['auth']>} AuthConfig */
/**
 * @typedef {{ name: string, user: string, mail?: string, email?: string, ids: string[], app?: boolean,
 *   token?: { id: string, name: string, scopes: string[] }, service?: string, admin?: boolean, sv?: string, bearer?: boolean,
 *   sub?: string, groups?: string[] }} User
 * user: the sign-in address (the key); mail: the address shown instead (ENTRA_SHOW_ADDRESS=mail);
 * email: Entra: the mail address when it differs from user (for the audit log);
 * ids: the recipient hashes this user matches (addresses and groups);
 * token: set when the request came with an API token (src/tokens.js); service: the
 * service account it belongs to (then user is "svc:<name>"); admin: a local account
 * with the role admin; sv: the session version of a local account (src/users.js)
 */

const EMAIL = /^[^\s@<>"',;]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const STATE_TTL = 600;
/** Seconds a session idle past AUTH_SESSION_IDLE is kept, unusable, for the sign-out at the provider. */
const IDLE_GRACE = 300;
/** Seconds a sign-in name's mail address is kept for display (ENTRA_SHOW_ADDRESS=mail), renewed at each sign-in. */
const MAIL_TTL = 400 * 86400;
// Paths a login may return to: the home page, a secret, a receipt, the
// API token page, the admin page, an MCP client's sign-in (/oauth/<request>).
const RETURN = /^\/((s|r|oauth)\/[A-Za-z0-9_-]{22}|settings\/(tokens|password|service-accounts)|admin(\/[a-z-]+)?|secrets)?$/;

/** @param {string} v */
function sha256(v) {
  return createHash('sha256').update(v).digest('base64url');
}

/**
 * @param {unknown} v
 * @returns {string[]}
 */
function strings(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
}

export class Auth {
  /**
   * @param {AuthConfig} cfg
   * @param {{ redis: any, p: string }} store
   * @param {{ fetch?: typeof fetch }} [opts] fetch for the directory (tests)
   */
  constructor(cfg, store, opts = {}) {
    this.c = cfg;
    this.redis = store.redis;
    this.p = store.p;
    this.fetch = opts.fetch || fetch;
    this.secure = cfg.redirectUri.startsWith('https:');
    // __Host-: only over HTTPS, then the browser binds the cookie to this host and path /.
    this.cookie = this.secure ? '__Host-vanishly-session' : 'vanishly-session';
    // The login's state, bound to the browser that started it (only sent to the callback).
    this.stateCookie = this.secure ? '__Secure-vanishly-login' : 'vanishly-login';
    // __Secure- with the callback's path can be set by a sibling subdomain; this
    // __Host- cookie (only this host can set it) holds an HMAC of the state.
    this.bindCookie = '__Host-vanishly-login-bind';
    this.statePath = new URL(cfg.redirectUri).pathname;
    /** @type {Promise<client.Configuration> | null} */
    this.discovered = null;
    /** @type {ReturnType<typeof createRemoteJWKSet> | null} */
    this.jwks = null;
    this.directory = createDirectory(cfg, { fetch: this.fetch, oidc: () => this.oidc() });
    /** @type {string} origins of the provider for form-action (see csp()) */
    this.formOrigins = '';
    /** @type {Map<string, { ids: string[], until: number, gone?: boolean }>} groups of API callers and token owners (now:<sub>), 5 minutes */
    this.groupCache = new Map();
    /** @type {Map<string, { mail: string, until: number }>} mail addresses from the directory, 5 minutes */
    this.mailCache = new Map();
    /** @type {Map<string, { people: { name: string, user: string, mail: string }[], until: number }>} people search, 1 minute */
    this.peopleCache = new Map();
    /** @type {Map<string, { label: string, until: number }>} names of directory groups, 10 minutes */
    this.labelCache = new Map();
    /** Has the provider an end-session endpoint (known after the first discovery)? */
    this.endSession = false;
    /** AUTH_PROVIDER=local: the accounts. */
    this.users = cfg.local ? new Users(cfg, store, (k, v) => this.hash(k, v)) : null;
  }

  /**
   * Entra with a certificate: a signed client assertion (private_key_jwt)
   * instead of the client secret; undefined = client secret.
   */
  clientAuth() {
    const cert = this.c.clientCertificate;
    if (!cert) return undefined;
    // Entra wants its token endpoint as audience (openid-client puts the issuer there).
    const aud = this.c.issuer.replace(/\/v2\.0$/, '/oauth2/v2.0/token');
    const key = /** @type {CryptoKey} */ (/** @type {unknown} */ (cert.key.toCryptoKey({ name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign'])));
    return client.PrivateKeyJwt(key, {
      [client.modifyAssertion]: (header, payload) => {
        header.x5t = cert.x5t;
        header['x5t#S256'] = cert.x5tS256;
        payload.aud = aud;
      },
    });
  }

  /** The provider's settings, fetched once (again after a failure). */
  oidc() {
    if (!this.discovered) {
      const insecure = this.c.issuer.startsWith('http:') ? { execute: [client.allowInsecureRequests] } : undefined;
      this.discovered = client
        .discovery(new URL(this.c.issuer), this.c.clientId, this.c.clientCertificate ? undefined : this.c.clientSecret, this.clientAuth(), { timeout: 10, ...insecure })
        .then((cfg) => {
          this.endSession = Boolean(cfg.serverMetadata().end_session_endpoint);
          return cfg;
        })
        .catch((err) => {
          this.discovered = null;
          throw err;
        });
    }
    return this.discovered;
  }

  /**
   * Does "Sign out" end the session at the provider too, so the next sign-in
   * asks for the account again? Then "another account" in the menu adds nothing.
   * Unknown before the first discovery: false.
   */
  signOutAsksAgain() {
    return this.c.logout === 'provider' && this.endSession === true;
  }

  /**
   * The hash a recipient is stored as.
   * @param {'u' | 'g' | 's'} kind
   * @param {string} value address (lower-cased here), group, or service account ("name:created")
   */
  hash(kind, value) {
    const v = kind === 'u' ? value.trim().toLowerCase() : kind === 's' ? value : this.group(value);
    return createHmac('sha256', this.c.secret).update(`${kind}:${v}`).digest('base64url').slice(0, 32);
  }

  /**
   * A group value as compared and hashed: Entra ids and Google addresses in
   * lower case, Keycloak groups as paths.
   * @param {string} g
   */
  group(g) {
    return groupValue(g, this.c.lowerGroups, this.c.groupPaths);
  }

  /**
   * The page CSP with the provider in form-action: "Sign out" and "another
   * account" are forms whose answer redirects to the provider, and browsers
   * check form-action on those redirects too.
   * @param {string} csp
   */
  csp(csp) {
    if (this.users) return csp;
    if (!this.formOrigins) {
      this.formOrigins = new URL(this.c.issuer).origin;
      this.oidc()
        .then((cfg) => {
          const end = cfg.serverMetadata().end_session_endpoint;
          const authz = cfg.serverMetadata().authorization_endpoint;
          const extra = [end, authz].filter((u) => typeof u === 'string' && /^https?:\/\//.test(u)).map((u) => new URL(String(u)).origin);
          this.formOrigins = [...new Set([this.formOrigins, ...extra])].join(' ');
        })
        .catch(() => {});
    }
    return csp.replace("form-action 'self'", `form-action 'self' ${this.formOrigins}`);
  }

  /** @param {string} v */
  static validEmail(v) {
    return typeof v === 'string' && v.length <= 254 && EMAIL.test(v.trim().toLowerCase());
  }

  /** @param {string} email */
  domainAllowed(email) {
    if (!this.c.domains.length) return true;
    const d = email.trim().toLowerCase().split('@')[1];
    return this.c.domains.includes(d);
  }

  /** @param {string} group */
  groupAllowed(group) {
    if (this.c.groups.any) {
      return this.c.provider === 'entra' ? /^[0-9a-f-]{36}$/i.test(group) : group.trim().length > 0 && group.length <= 200 && !/[\x00-\x1f]/.test(group);
    }
    return this.c.groups.list.some((g) => g.id === this.group(group));
  }

  /**
   * AUTH_ALLOWED_DOMAINS: only accounts of these domains sign in. With Google
   * the Workspace domain (hd) must match too, so a private Google account
   * with an address of the domain is not enough.
   * @param {Record<string, any>} claims
   * @param {string} user the address from identity()
   */
  signInAllowed(claims, user) {
    const d = this.c.allowedDomains;
    if (!d.length) return true;
    if (!user || !d.includes(user.split('@')[1])) return false;
    return this.c.provider !== 'google' || (typeof claims.hd === 'string' && d.includes(claims.hd.toLowerCase()));
  }

  /**
   * The recipient hashes of a user from the claims of an ID or access token.
   * @param {Record<string, any>} claims
   * @returns {Promise<User>}
   */
  async identity(claims) {
    if (this.c.provider === 'entra' && String(claims.tid || '').toLowerCase() !== this.c.tenant) {
      throw new Error('token from another tenant');
    }
    // Only names the account cannot choose itself. Entra: the UPN and the
    // sign-in name are set by the tenant; "email" only when Entra verified
    // its domain (xms_edov). Other providers: "email" unless they call it
    // unverified; preferred_username is often free to pick there.
    const verified = claims.xms_edov === true || claims.xms_edov === '1' ? claims.email : '';
    const names =
      this.c.provider === 'entra'
        ? [claims.preferred_username, claims.upn, claims.unique_name, verified]
        : [claims.email_verified === false || claims.email_verified === 'false' ? '' : claims.email];
    const user = names.filter((v) => typeof v === 'string' && Auth.validEmail(v)).map((v) => v.trim().toLowerCase());
    if (!this.signInAllowed(claims, user[0] || '')) throw new Error('account of a domain that may not sign in');
    // The mail address from Graph (ENTRA_GRAPH_ENABLE=true) or the verified email
    // claim: recipients entered with it match too; ENTRA_SHOW_ADDRESS=mail shows it.
    let mail = '';
    if (this.c.provider === 'entra') {
      const m = (await this.mailOf(claims)) || verified;
      mail = typeof m === 'string' && Auth.validEmail(m) ? m.trim().toLowerCase() : '';
    }
    const ids = [...new Set(mail ? [...user, mail] : user)].map((u) => this.hash('u', u));
    const groups = await this.groupsOf(claims);
    for (const g of groups) ids.push(this.hash('g', g));
    const name = typeof claims.name === 'string' && claims.name.trim() ? claims.name.trim() : user[0] || '';
    const other = mail && mail !== user[0] ? mail : '';
    // sub and groups: for API tokens, which check the groups again at the directory (groupsNow).
    const sub = typeof claims.oid === 'string' ? claims.oid : typeof claims.sub === 'string' ? claims.sub : '';
    return { name: name.slice(0, 100), user: user[0] || '', ...(this.c.showMail && other ? { mail: other } : {}), ...(other ? { email: other } : {}), ids, ...(sub ? { sub } : {}), groups };
  }

  /**
   * The current groups of a token's owner from the directory (ENTRA_GRAPH_ENABLE,
   * DIRECTORY_ENABLE), as groupsOf: null when there is no directory or it could
   * not answer (the token keeps the groups of the last sign-in), 'gone' when the
   * directory no longer knows the user. Kept 5 minutes.
   * @param {string} sub oid (Entra) or sub @param {string} email
   * @returns {Promise<string[] | 'gone' | null>}
   */
  async groupsNow(sub, email) {
    if (!this.directory || !sub) return null;
    const key = `now:${sub}`;
    const cached = this.groupCache.get(key);
    if (cached && cached.until > Date.now()) return cached.gone ? 'gone' : cached.ids;
    /** @type {string[] | null} */
    let found;
    try {
      // _claim_names: as a token with too many groups, so Entra asks Graph.
      found = await this.directory.groupsOf({ oid: sub, sub, email, _claim_names: { groups: 'src1' } });
    } catch (err) {
      if (!/ answered 404$/.test(/** @type {Error} */ (err).message)) return null;
      this.groupCache.set(key, { ids: [], gone: true, until: Date.now() + 300000 });
      return 'gone';
    }
    if (!found) return null;
    const { any, list } = this.c.groups;
    const extra = this.c.extraGroups || [];
    const all = any || Boolean(this.c.tokens?.adminPolicy);
    const groups = found.map((g) => this.group(g)).filter(Boolean);
    const ids = all ? groups : groups.filter((g) => list.some((l) => l.id === g) || extra.includes(g));
    this.groupCache.set(key, { ids, until: Date.now() + 300000 });
    if (this.groupCache.size > 1000) this.groupCache.delete(this.groupCache.keys().next().value || '');
    return ids;
  }

  /**
   * RECIPIENTS_DIRECTORY_ONLY: the addresses (UPN and mail) of the directory
   * user with this address, null when there is none. Errors go to the caller.
   * @param {string} address
   */
  async findUser(address) {
    if (!this.directory) return null;
    const found = await this.directory.findUser(address.trim().toLowerCase());
    return found ? found.filter((v) => Auth.validEmail(v)) : null;
  }

  /**
   * The mail address from the directory (ENTRA_GRAPH_ENABLE=true), kept 5 minutes;
   * "" without directory or when Graph fails (then only the claims count).
   * @param {Record<string, any>} claims
   */
  async mailOf(claims) {
    const key = String(claims.oid || '');
    if (!this.directory || !key) return '';
    const cached = this.mailCache.get(key);
    if (cached && cached.until > Date.now()) return cached.mail;
    try {
      const mail = await this.directory.mailOf(claims);
      this.mailCache.set(key, { mail, until: Date.now() + 300000 });
      if (this.mailCache.size > 1000) this.mailCache.delete(this.mailCache.keys().next().value || '');
      return mail;
    } catch (err) {
      console.error(`auth: mail lookup failed: ${/** @type {Error} */ (err).message}`);
      return '';
    }
  }

  /**
   * The groups of a user that matter here: all with RECIPIENTS_GROUPS=*,
   * otherwise only the listed ones. From the groups claim (OIDC_GROUPS_CLAIM);
   * from the directory where the token has none: Entra with ENTRA_GRAPH_ENABLE=true
   * (no claim or overage), Google with DIRECTORY_ENABLE=true.
   * @param {Record<string, any>} claims
   */
  async groupsOf(claims) {
    const { any, list } = this.c.groups;
    // Admin and token groups (ADMIN_GROUPS, API_TOKEN_GROUPS) count too.
    const extra = this.c.extraGroups || [];
    // API_TOKEN_ADMIN_POLICY_ENABLE: admins may set token policies for any group, so all count.
    const all = any || Boolean(this.c.tokens?.adminPolicy);
    if (!all && !list.length && !extra.length) return [];
    const claim = this.c.groupsClaim ? claims[this.c.groupsClaim] : undefined;
    let groups = typeof claim === 'string' ? [claim] : strings(claim);
    const key = String(claims.oid || claims.sub || '');
    if (this.directory && key) {
      const cached = this.groupCache.get(key);
      if (cached && cached.until > Date.now()) groups = cached.ids;
      else {
        const found = await this.directory.groupsOf(claims);
        if (found) {
          groups = found;
          this.groupCache.set(key, { ids: groups, until: Date.now() + 300000 });
          if (this.groupCache.size > 1000) this.groupCache.delete(this.groupCache.keys().next().value || '');
        }
      }
    }
    groups = groups.map((g) => this.group(g)).filter(Boolean);
    return all ? groups : groups.filter((g) => list.some((l) => l.id === g) || extra.includes(g));
  }

  /**
   * ADMIN_USERS / ADMIN_GROUPS: may read the audit log and manage all tokens.
   * Not through an API token or an app.
   * @param {User | null} user
   */
  isAdmin(user) {
    if (!user?.user || user.app || user.token || user.bearer) return false;
    const { users, groups } = this.c.admin;
    return Boolean(user.admin) || users.includes(user.user) || groups.some((g) => user.ids.includes(this.hash('g', g)));
  }

  /**
   * RECIPIENTS_GROUPS_FILTER / RESPONSIBLE_GROUPS_FILTER on a group sent with a
   * new secret, not only in the search: true when it is filtered out. Entra
   * (object id) and Google ("Name (address)") show another name in the search
   * than the group value, so there the filter only shapes the search.
   * @param {string} group @param {boolean} [responsible]
   */
  groupFiltered(group, responsible = false) {
    const filter = (responsible && this.c.responsibleFilter.groups) || this.c.groups.filter;
    if (!filter || !this.c.groups.any || this.c.provider === 'entra' || this.c.provider === 'google') return false;
    return !filter.test(this.group(group));
  }

  // ------------------------------------------------------------ directory
  /**
   * Groups whose name starts with q, at most 10: the directory with
   * RECIPIENTS_GROUPS=* (only names matching RECIPIENTS_GROUPS_FILTER, for the
   * responsible field or the owners of a service account their filter when set),
   * otherwise the listed groups (name or value contains q).
   * @param {string} q
   * @param {RegExp | null} [filter] the filter of the field that searches (RESPONSIBLE_GROUPS_FILTER, API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER)
   * @returns {Promise<{ id: string, name: string }[]>}
   */
  async searchGroups(q, filter = null) {
    const term = q.replace(/["\\]/g, '').trim().toLowerCase().slice(0, 64);
    if (term.length < 2) return [];
    if (!this.c.groups.any) return this.c.groups.list.filter((g) => g.name.toLowerCase().includes(term) || g.id.toLowerCase().includes(term)).slice(0, 10);
    if (!this.directory) return [];
    const found = await this.directory.searchGroups(term);
    /** @type {{ id: string, name: string }[]} */
    const out = [];
    for (const g of found) {
      if (typeof g?.id !== 'string' || typeof g?.name !== 'string' || !this.groupAllowed(g.id)) continue;
      const id = this.group(g.id);
      const name = g.name.trim().slice(0, 200) || id;
      const f = filter || this.c.groups.filter;
      if (f && !f.test(name)) continue;
      if (!out.some((o) => o.id === id)) out.push({ id, name });
    }
    return out.slice(0, 10);
  }

  /**
   * How groups are shown: the listed ones (RECIPIENTS_GROUPS) by their name,
   * directory groups kept by an opaque id (Entra) by name and mail from the
   * directory. Anything else, and every failure, stays as it is.
   * @param {string[]} values recipients as the audit log keeps them
   * @returns {Promise<Map<string, string>>} value -> what to show
   */
  async groupLabels(values) {
    /** @type {Map<string, string>} */
    const out = new Map();
    const dir = this.directory;
    if (!dir) return out;
    const todo = [...new Set(values)].filter((v) => typeof v === 'string' && !v.includes('@') && !this.c.groups.list.some((g) => g.name === v));
    await Promise.all(
      todo.map(async (v) => {
        const hit = this.labelCache.get(v);
        let label = hit && hit.until > Date.now() ? hit.label : null;
        if (label === null) {
          label = await dir.groupLabel(v).catch((err) => {
            console.error(`auth: group lookup failed: ${/** @type {Error} */ (err).message}`);
            return '';
          });
          this.labelCache.set(v, { label, until: Date.now() + 600000 });
          if (this.labelCache.size > 1000) this.labelCache.delete(this.labelCache.keys().next().value || '');
        }
        if (label) out.set(v, label);
      }),
    );
    return out;
  }

  /**
   * Members of RECIPIENTS_USER_GROUPS whose name, mail or user name starts
   * with q, at most 10. "user" is the address the person signs in with, so
   * it matches identity(); with ENTRA_SHOW_ADDRESS=mail their mail address
   * (identity() adds it too). Answers are kept for a minute.
   * @param {string} q
   * @returns {Promise<{ name: string, user: string, mail: string }[]>}
   */
  async searchPeople(q) {
    const term = q.replace(/["\\]/g, '').trim().toLowerCase().slice(0, 64);
    if (term.length < 2 || !this.c.userGroups.length || !this.directory) return [];
    const cached = this.peopleCache.get(term);
    if (cached && cached.until > Date.now()) return cached.people;
    const people = [];
    for (const p of await this.directory.searchPeople(term)) {
      const mail = typeof p?.mail === 'string' ? p.mail.trim().toLowerCase() : '';
      const user = this.c.showMail && Auth.validEmail(mail) ? mail : typeof p?.user === 'string' ? p.user.trim().toLowerCase() : '';
      if (!Auth.validEmail(user) || people.some((x) => x.user === user)) continue;
      if (this.c.domains.length && !this.domainAllowed(user)) continue;
      const name = typeof p.name === 'string' && p.name.trim() ? p.name.trim().slice(0, 100) : user;
      people.push({ name, user, mail: Auth.validEmail(mail) ? mail : '' });
      if (people.length === 10) break;
    }
    people.sort((a, b) => a.name.localeCompare(b.name));
    this.peopleCache.set(term, { people, until: Date.now() + 60000 });
    if (this.peopleCache.size > 500) this.peopleCache.delete(this.peopleCache.keys().next().value || '');
    return people;
  }

  /**
   * The full name of the person with this address, from the people search
   * (RECIPIENTS_USER_GROUPS); "" when unknown or the directory fails, then only
   * the address is shown.
   * @param {string} address
   */
  async nameOf(address) {
    const a = address.trim().toLowerCase();
    try {
      const p = (await this.searchPeople(a)).find((x) => x.user === a || x.mail === a);
      return p && p.name !== p.user ? p.name : '';
    } catch (err) {
      console.error(`auth: name lookup failed: ${/** @type {Error} */ (err).message}`);
      return '';
    }
  }

  // ------------------------------------------------------------ login
  /**
   * Starts a login: remembers state, nonce and PKCE verifier, binds the
   * state to this browser with a cookie, returns the provider's address to
   * send the browser to.
   * @param {import('express').Response} res
   * @param {string} returnTo
   * @param {boolean} [fresh] "another account": the provider asks again
   *   instead of signing in the account it remembers
   * @param {boolean} [silent] AUTH_AUTO_LOGIN_ENABLE: prompt=none, the provider
   *   shows nothing and answers login_required when nobody is signed in there
   */
  async loginUrl(res, returnTo, fresh = false, silent = false) {
    const cfg = await this.oidc();
    const state = client.randomState();
    const nonce = client.randomNonce();
    const verifier = client.randomPKCECodeVerifier();
    const key = `${this.p}oidc:${state}`;
    await this.redis
      .multi()
      .hSet(key, { v: verifier, n: nonce, r: RETURN.test(returnTo) ? returnTo : '/' })
      .expire(key, STATE_TTL)
      .exec();
    // Only this browser may finish the login: a link with someone else's
    // state (login CSRF, a session fixed on the victim) has no matching cookie.
    res.cookie(this.stateCookie, state, { httpOnly: true, secure: this.secure, sameSite: 'lax', path: this.statePath, maxAge: STATE_TTL * 1000 });
    if (this.secure) res.cookie(this.bindCookie, this.stateMac(state), { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: STATE_TTL * 1000 });
    // Google: hd preselects the Workspace domain (only a hint; identity() checks it).
    const hd = this.c.provider === 'google' && this.c.allowedDomains.length === 1 ? { hd: this.c.allowedDomains[0] } : {};
    return client.buildAuthorizationUrl(cfg, {
      ...hd,
      redirect_uri: this.c.redirectUri,
      scope: this.c.provider === 'entra' ? 'openid profile email' : this.c.scopes,
      code_challenge: await client.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      state,
      nonce,
      response_mode: 'query',
      // Entra and Google offer an account picker; elsewhere the login form.
      ...(fresh ? { prompt: this.c.provider === 'entra' || this.c.provider === 'google' ? 'select_account' : 'login' } : silent ? { prompt: 'none' } : {}),
    }).href;
  }

  /**
   * Finishes a login: checks state, code, nonce and the ID token, creates
   * the session. The state is used once, and only by the browser that
   * started the login.
   * @param {string} search the query string of the callback ("?code=...&state=...")
   * @param {string} bound the state from this browser's cookie ({@link boundState})
   * @returns {Promise<{ sid: string, returnTo: string, who: User }>}
   */
  async callback(search, bound) {
    const params = new URLSearchParams(search);
    const state = params.get('state') || '';
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(state)) throw new Error('missing state');
    if (state !== bound) throw new Error('the sign-in was started in another browser');
    const key = `${this.p}oidc:${state}`;
    const [saved] = /** @type {[Record<string, string>]} */ (/** @type {unknown} */ (await this.redis.multi().hGetAll(key).del(key).exec()));
    if (!saved?.v) throw new Error('unknown or expired login');
    const cfg = await this.oidc();
    const tokens = await client.authorizationCodeGrant(cfg, new URL(`${this.c.redirectUri}${search}`), {
      pkceCodeVerifier: saved.v,
      expectedState: state,
      expectedNonce: saved.n,
      idTokenExpected: true,
    });
    const claims = tokens.claims();
    if (!claims) throw new Error('no ID token');
    const who = await this.identity(claims);
    if (!who.ids.length) throw new Error('the account has no e-mail address or user name');
    // The ID token is kept only as id_token_hint for the logout at the provider.
    const idToken = this.c.logout === 'provider' && typeof tokens.id_token === 'string' && tokens.id_token.length < 8192 ? tokens.id_token : '';
    return { sid: await this.createSession(who, idToken), returnTo: saved.r || '/', who };
  }

  /**
   * A silent sign-in the provider declined (nobody signed in there): forgets
   * the login and returns where the visitor came from; null for any other answer.
   * @param {string} search the query string of the callback
   * @param {string} bound the state from this browser's cookie
   */
  async silentDeclined(search, bound) {
    const params = new URLSearchParams(search);
    const state = params.get('state') || '';
    const error = params.get('error') || '';
    if (!/^(login_required|interaction_required|consent_required|account_selection_required)$/.test(error)) return null;
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(state) || state !== bound) return null;
    const key = `${this.p}oidc:${state}`;
    const [saved] = /** @type {[Record<string, string>]} */ (/** @type {unknown} */ (await this.redis.multi().hGetAll(key).del(key).exec()));
    return saved?.v && RETURN.test(saved.r || '') ? saved.r : null;
  }

  /** @param {User} who @param {string} [idToken] */
  async createSession(who, idToken = '') {
    const sid = randomBytes(32).toString('base64url');
    const key = `${this.p}sess:${sha256(sid)}`;
    const now = String(Date.now());
    await this.redis
      .multi()
      .hSet(key, { name: who.name, user: who.user, ...(who.mail ? { mail: who.mail } : {}), ...(who.email ? { email: who.email } : {}), ids: who.ids.join(' '), ...(who.sub && who.groups ? { sub: who.sub, gr: JSON.stringify(who.groups) } : {}), created: now, ...(this.c.sessionIdle ? { seen: now } : {}), ...(idToken ? { it: idToken } : {}), ...(who.sv ? { sv: who.sv } : {}) })
      .expire(key, this.c.sessionIdle ? Math.min(this.c.sessionTtl, this.c.sessionIdle + IDLE_GRACE) : this.c.sessionTtl)
      .exec();
    // ENTRA_SHOW_ADDRESS=mail: lists keep sign-in names (token owners, creators, who opened); shownAddresses() shows the mail address.
    if (who.mail && who.user) await this.redis.set(`${this.p}mail:${who.user}`, who.mail, { EX: MAIL_TTL });
    return sid;
  }

  /**
   * ENTRA_SHOW_ADDRESS=mail: the mail address for each sign-in name, as its last
   * sign-in brought it; names without one (never signed in here, other providers) are left out.
   * @param {(string | undefined)[]} names @returns {Promise<Map<string, string>>}
   */
  async shownAddresses(names) {
    const list = [...new Set(names.filter((n) => typeof n === 'string' && Auth.validEmail(n)))];
    if (!this.c.showMail || !list.length) return new Map();
    const mails = await this.redis.mGet(list.map((n) => `${this.p}mail:${n}`));
    return new Map(list.flatMap((n, i) => (mails[i] ? [[n, String(mails[i])]] : [])));
  }

  /** Ends a session at once (the audit log could not record the sign-in). @param {string} sid */
  async dropSession(sid) {
    await this.redis.del(`${this.p}sess:${sha256(sid)}`);
  }

  /** @param {import('express').Request} req */
  sid(req) {
    const m = new RegExp(`(?:^|;\\s*)${this.cookie.replace(/[\\^$.*+?()[\]{}|-]/g, '\\$&')}=([A-Za-z0-9_-]{43})(?:;|$)`).exec(req.headers.cookie || '');
    return m ? m[1] : '';
  }

  /** The login state this browser holds (set by {@link loginUrl}). @param {import('express').Request} req */
  boundState(req) {
    const m = new RegExp(`(?:^|;\\s*)${this.stateCookie}=([A-Za-z0-9_-]{16,128})(?:;|$)`).exec(req.headers.cookie || '');
    if (!m) return '';
    if (!this.secure) return m[1];
    // Over HTTPS only with the __Host- cookie of this host for the same state.
    const b = new RegExp(`(?:^|;\\s*)${this.bindCookie}=([A-Za-z0-9_-]{43})(?:;|$)`).exec(req.headers.cookie || '');
    return b && b[1] === this.stateMac(m[1]) ? m[1] : '';
  }

  /** The HMAC of a login state for the __Host- cookie. @param {string} state */
  stateMac(state) {
    return createHmac('sha256', this.c.secret).update(`login state ${state}`).digest('base64url');
  }

  /** The state cookie serves one callback only. @param {import('express').Response} res */
  dropState(res) {
    res.clearCookie(this.stateCookie, { httpOnly: true, secure: this.secure, sameSite: 'lax', path: this.statePath });
    if (this.secure) res.clearCookie(this.bindCookie, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });
  }

  /** @param {import('express').Response} res @param {string} sid */
  setCookie(res, sid) {
    res.cookie(this.cookie, sid, {
      httpOnly: true,
      secure: this.secure,
      sameSite: 'lax',
      path: '/',
      maxAge: this.c.sessionTtl * 1000,
    });
  }

  /**
   * Ends the session here; returns its ID token (for the logout at the provider).
   * @param {import('express').Request} req @param {import('express').Response} res
   */
  async logout(req, res) {
    const sid = this.sid(req);
    let idToken = '';
    if (sid) {
      const key = `${this.p}sess:${sha256(sid)}`;
      const [it] = /** @type {[string | null]} */ (/** @type {unknown} */ (await this.redis.multi().hGet(key, 'it').del(key).exec()));
      idToken = typeof it === 'string' ? it : '';
    }
    res.clearCookie(this.cookie, { httpOnly: true, secure: this.secure, sameSite: 'lax', path: '/' });
    return idToken;
  }

  /**
   * AUTH_LOGOUT=provider: the provider's end-session address (RP-initiated
   * logout), back to <BASE_URL>/auth/logged-out. "" when the provider has
   * none (Google) or the logout stays local. state carries the return path.
   * @param {string} idToken
   * @param {string} returnTo a path that matches RETURN, or ""
   */
  async endSessionUrl(idToken, returnTo) {
    if (this.c.logout !== 'provider') return '';
    const cfg = await this.oidc();
    if (!cfg.serverMetadata().end_session_endpoint) return '';
    return client.buildEndSessionUrl(cfg, {
      post_logout_redirect_uri: `${new URL(this.c.redirectUri).origin}/auth/logged-out`,
      client_id: this.c.clientId,
      ...(idToken ? { id_token_hint: idToken } : {}),
      ...(RETURN.test(returnTo) ? { state: Buffer.from(returnTo).toString('base64url') } : {}),
    }).href;
  }

  /**
   * Who sends this request: the session cookie or, on the API with
   * AUTH_API_AUDIENCE, a bearer token. null = nobody signed in.
   * A cookie on a cross-site request does not count (CSRF).
   * @param {import('express').Request} req
   * @returns {Promise<User | null>}
   */
  async user(req) {
    const bearer = /^Bearer ([\w.~+/-]+=*)$/i.exec(req.get('authorization') || '')?.[1];
    if (bearer) return this.c.apiAudience ? this.bearer(bearer) : null;
    const sid = this.sid(req);
    if (!sid) return null;
    if (req.method !== 'GET' && req.method !== 'HEAD' && !this.sameOrigin(req)) return null;
    const key = `${this.p}sess:${sha256(sid)}`;
    const h = await this.redis.hGetAll(key);
    if (!h?.ids) return null;
    if (this.c.sessionIdle) {
      // AUTH_SESSION_IDLE: too long without a request ends the sign-in. The key
      // stays IDLE_GRACE longer, so the sign-out can still send the ID token.
      const now = Date.now();
      if (now - Number(h.seen || h.created) > this.c.sessionIdle * 1000) return null;
      const left = Math.floor((Number(h.created) + this.c.sessionTtl * 1000 - now) / 1000);
      if (left <= 0) return null;
      await this.redis.multi().hSet(key, 'seen', String(now)).expire(key, Math.min(left, this.c.sessionIdle + IDLE_GRACE)).exec();
    }
    if (this.users) {
      // Local accounts: name, role and groups as they are now; disabled, deleted
      // or a new password (another sv) end the session.
      const u = await this.users.get(h.user);
      return u && !u.disabled && u.sv === h.sv ? this.users.identity(u) : null;
    }
    /** @type {string[] | undefined} */
    let groups;
    try {
      groups = h.gr ? strings(JSON.parse(h.gr)) : undefined;
    } catch {}
    return { name: h.name, user: h.user, ...(h.mail ? { mail: h.mail } : {}), ...(h.email ? { email: h.email } : {}), ids: h.ids.split(' ').filter(Boolean), ...(h.sub && groups ? { sub: h.sub, groups } : {}) };
  }

  /**
   * A request from this site (CSRF): Sec-Fetch-Site where the browser sends
   * it, else Origin. With Referrer-Policy: no-referrer a form post has
   * "Origin: null", so Sec-Fetch-Site decides when there is one.
   * @param {import('express').Request} req
   */
  sameOrigin(req) {
    const site = req.get('sec-fetch-site');
    if (site) return site === 'same-origin';
    // 6.0: neither header (only browsers from before 2020 send neither): not from here (fail closed).
    const origin = req.get('origin');
    return !!origin && origin === new URL(this.c.redirectUri).origin;
  }

  /**
   * Checks an access token for AUTH_API_AUDIENCE: signature (the provider's
   * keys), issuer, audience, expiry, with Entra the tenant.
   * @param {string} token
   * @returns {Promise<User | null>}
   */
  async bearer(token) {
    try {
      const cfg = await this.oidc();
      const meta = cfg.serverMetadata();
      if (!this.jwks) this.jwks = createRemoteJWKSet(new URL(String(meta.jwks_uri)));
      const issuers = [meta.issuer];
      // Entra v1 access tokens (accessTokenAcceptedVersion 1) have the old issuer.
      if (this.c.provider === 'entra') issuers.push(`https://sts.windows.net/${this.c.tenant}/`);
      // Cognito access tokens have no "aud"; their client_id is the audience.
      const cognito = this.c.provider === 'cognito';
      const { payload } = await jwtVerify(token, this.jwks, {
        issuer: issuers,
        ...(cognito ? {} : { audience: this.c.apiAudience }),
        algorithms: ['RS256', 'RS384', 'RS512', 'PS256', 'ES256'],
        clockTolerance: 60,
      });
      if (cognito && (payload.token_use !== 'access' || payload.client_id !== this.c.apiAudience)) return null;
      // An app (client credentials) has no user: it may create, not open restricted secrets.
      if (payload.idtyp === 'app' || (!payload.preferred_username && !payload.upn && !payload.email && !payload.unique_name)) {
        if (this.c.provider === 'entra' && String(payload.tid || '').toLowerCase() !== this.c.tenant) return null;
        // Entra (v1 tokens) names the app; its id only where it does not.
        return { name: String(payload.app_displayname || payload.azp || payload.appid || 'app'), user: '', ids: [], app: true };
      }
      // A provider token acts as a signed-in user, never as a session (tokens, admin API, owners).
      const who = await this.identity(payload);
      return who && { ...who, bearer: true };
    } catch {
      return null;
    }
  }

  /**
   * True when a signed-in user is one of the recipients.
   * @param {User | null} user
   * @param {string[]} to
   */
  static allowed(user, to) {
    return Boolean(user && user.ids.some((id) => to.includes(id)));
  }
}

export { RETURN };
