// Vanishly - secrets, receipts and rate limits in Redis.
//
// Keys (all below REDIS_PREFIX):
//   s:<id>      hash  ct iv salt it vh views attempts rid created expires [to]
//               expires with the secret; deleted on the last view or burn;
//               to = the hashed recipients (src/auth.js), space-separated
//   r:<rid>     hash  sid created expires maxViews viewsLeft state pass burned [rc] [cm]
//               the creator's receipt; kept RECEIPT_KEEP seconds longer;
//               rc = number of recipients (people and groups chosen); cm = the comment (AUDIT_COMMENT_MODE)
//   r:<rid>:v   list  times of the views (no IPs, no user agents); with
//               RECEIPT_SHOW_VIEWER "time<TAB>name<TAB>address" of the signed-in viewer
//   rl:<bucket>:<ip-hmac>  counter for the rate limits
// The server never sees the key of a secret, only the ciphertext.

import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createClient } from 'redis';

// Checks the passphrase and takes one view of the secret, in one atomic step:
// parallel reveals cannot both use the last view, and parallel wrong guesses
// cannot get past PASSPHRASE_ATTEMPTS. ARGV: view-log entry, log views (1/0),
// time, SHA-256 of the verifier, attempts. A plain compare is fine: the caller
// cannot steer the hash it is compared with. Fail-closed on purpose: the first
// write comes before the ciphertext is read; if Redis refuses writes (read-only,
// OOM), the script fails there, and the ciphertext is only returned after the
// view was counted and, on the last view, the key deleted.
const REVEAL = `
if redis.call('EXISTS', KEYS[1]) == 0 then return false end
local vh = redis.call('HGET', KEYS[1], 'vh')
if vh and vh ~= '' and vh ~= ARGV[4] then
  local tried = redis.call('HINCRBY', KEYS[1], 'attempts', 1)
  if tried < tonumber(ARGV[5]) then return {'badpass', tonumber(ARGV[5]) - tried} end
  redis.call('DEL', KEYS[1])
  if redis.call('EXISTS', KEYS[2]) == 1 then redis.call('HSET', KEYS[2], 'state', 'burned', 'burned', ARGV[3]) end
  return {'burned'}
end
local left = redis.call('HINCRBY', KEYS[1], 'views', -1)
local d = redis.call('HMGET', KEYS[1], 'ct', 'iv', 'salt', 'it')
if left <= 0 then redis.call('DEL', KEYS[1]) end
if redis.call('EXISTS', KEYS[2]) == 1 then
  redis.call('HSET', KEYS[2], 'viewsLeft', math.max(left, 0), 'state', left <= 0 and 'received' or 'viewed')
  if ARGV[2] == '1' then
    redis.call('RPUSH', KEYS[3], ARGV[1])
    local ttl = redis.call('PTTL', KEYS[2])
    if ttl > 0 then redis.call('PEXPIRE', KEYS[3], ttl) end
  end
end
return {'ok', left, d[1], d[2], d[3], d[4]}
`;

// Without RATE_LIMIT_KEY: one key for this process, so its limits are its own
// and start over on a restart (src/server.js warns).
const PROCESS_RATE_LIMIT_KEY = randomBytes(32);

const BURNED = `
if redis.call('EXISTS', KEYS[1]) == 1 then redis.call('HSET', KEYS[1], 'state', 'burned', 'burned', ARGV[1]) end
`;

/** 128 random bits, base64url (22 characters). */
export function newId() {
  return randomBytes(16).toString('base64url');
}

/** @param {string} id */
export function validId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{22}$/.test(id);
}

/** @param {string} v */
function sha256(v) {
  return createHash('sha256').update(v).digest();
}

/**
 * @typedef {{ ciphertext: string, iv: string, salt: string, iterations: number, verifier?: string }} Payload
 * @typedef {import('redis').RedisClientType} Redis
 */

export class Store {
  /**
   * @param {any} redis a connected node-redis client
   * @param {{ redisPrefix: string, receiptKeep: number, passphraseAttempts: number,
   *   rateLimitKey?: string, features?: { receipts: boolean, viewLog: boolean } }} config
   */
  constructor(redis, config) {
    this.redis = redis;
    this.p = config.redisPrefix;
    this.receiptKeep = config.receiptKeep;
    this.attempts = config.passphraseAttempts;
    this.rateLimitKey = config.rateLimitKey || PROCESS_RATE_LIMIT_KEY;
    // RECEIPT_ENABLE=false: no receipt is stored. RECEIPT_VIEW_LOG_ENABLE=false: no view times.
    this.receipts = config.features?.receipts !== false;
    this.viewLog = this.receipts && config.features?.viewLog !== false;
  }

  /** @param {string} url @param {ConstructorParameters<typeof Store>[1] & { redisTlsCa?: string }} config */
  static async connect(url, config) {
    // rediss:// is TLS with certificate checks; REDIS_TLS_CA_FILE adds an own CA.
    const redis = createClient({ url, ...(config.redisTlsCa ? { socket: { tls: true, ca: config.redisTlsCa } } : {}) });
    // The client retries about every second while Redis is away: log the
    // outage and the recovery once each instead of one line per retry.
    let down = false;
    redis.on('error', (/** @type {Error} */ err) => {
      if (down) return;
      down = true;
      console.error(`redis: ${err.message} (retrying)`);
    });
    redis.on('ready', () => {
      if (!down) return;
      down = false;
      console.error('redis: connected again');
    });
    await redis.connect();
    return new Store(redis, config);
  }

  /**
   * True when Redis answers and accepts a write within `ms`. A read-only
   * replica, a full memory (OOM) or a lost connection give false: then no
   * secret can be stored, viewed or burned, so the health check must fail.
   * @param {number} [ms]
   */
  async writable(ms = 2000) {
    /** @type {NodeJS.Timeout | undefined} */
    let timer;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => resolve(false), ms);
    });
    const write = this.redis
      .set(`${this.p}health`, String(Date.now()), { PX: 60000 })
      .then((/** @type {unknown} */ r) => r === 'OK')
      .catch(() => false);
    try {
      return Boolean(await Promise.race([write, timeout]));
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Whether Redis keeps its data over a restart: append-only file (aof)
   * and/or snapshots (rdb; null when CONFIG is not allowed, e.g. managed Redis).
   */
  async persistence() {
    const info = String(await this.redis.info('persistence'));
    const aof = /aof_enabled:1/.test(info);
    /** @type {boolean | null} */
    let rdb = null;
    try {
      const c = await this.redis.configGet('save');
      rdb = Boolean(String(c?.save || '').trim());
    } catch {}
    return { aof, rdb };
  }

  async close() {
    await this.redis.quit();
  }

  /**
   * @param {Payload} payload
   * @param {number} ttl seconds
   * @param {number} views
   * @param {string[]} [to] hashed recipients; empty = anyone with the link
   * @param {{ creator?: string, responsible?: string[], who?: any, recipients?: number, comment?: string }} [status] for the status page
   *   (RECEIPT_ACCESS=signed-in): the creator's hash, the hashed responsible people and groups, and
   *   names to show (creator, responsible), kept only with the receipt; the number of people and
   *   groups chosen (default: to.length); the comment (AUDIT_COMMENT_MODE)
   */
  async create(payload, ttl, views, to = [], status = {}) {
    const id = newId();
    const rid = newId();
    const now = Date.now();
    const expires = now + ttl * 1000;
    const pass = payload.verifier ? 1 : 0;
    const s = `${this.p}s:${id}`;
    const r = `${this.p}r:${rid}`;
    const tx = this.redis
      .multi()
      .hSet(s, {
        ct: payload.ciphertext,
        iv: payload.iv,
        salt: payload.salt,
        it: String(payload.iterations),
        vh: payload.verifier ? sha256(payload.verifier).toString('base64url') : '',
        views: String(views),
        attempts: '0',
        rid,
        created: String(now),
        expires: String(expires),
        ...(to.length ? { to: to.join(' ') } : {}),
      })
      .pExpireAt(s, expires);
    if (this.receipts) {
      tx.hSet(r, {
        sid: id,
        created: String(now),
        expires: String(expires),
        maxViews: String(views),
        viewsLeft: String(views),
        state: 'new',
        pass: String(pass),
        ...((status.recipients ?? to.length) > 0 ? { rc: String(status.recipients ?? to.length) } : {}),
        ...(status.creator ? { cr: status.creator } : {}),
        ...(status.responsible?.length ? { rs: status.responsible.join(' ') } : {}),
        ...(status.who ? { who: JSON.stringify(status.who) } : {}),
        ...(status.comment ? { cm: status.comment } : {}),
      }).pExpireAt(r, expires + this.receiptKeep * 1000);
    }
    await tx.exec();
    return { id, rid, receiptId: this.receipts ? rid : null, created: now, expires, views, passphrase: Boolean(pass), restricted: to.length > 0 };
  }

  /**
   * Removes a secret and its receipt that were just made (the audit log
   * could not record them, AUDIT_LOG_FAIL=closed).
   * @param {string} id @param {string} rid
   */
  async discard(id, rid) {
    await this.redis.del([`${this.p}s:${id}`, `${this.p}r:${rid}`]);
  }

  /**
   * What the reveal page needs before the reveal: whether the secret exists,
   * whether it needs a passphrase and the parameters to derive the verifier.
   * @param {string} id
   */
  async meta(id) {
    const [salt, it, vh, views, expires, to] = await this.redis.hmGet(`${this.p}s:${id}`, [
      'salt',
      'it',
      'vh',
      'views',
      'expires',
      'to',
    ]);
    if (salt == null) return null;
    return {
      passphrase: Boolean(vh),
      restricted: Boolean(to),
      salt,
      iterations: Number(it),
      viewsLeft: Number(views),
      expires: Number(expires),
    };
  }

  /**
   * The hashed recipients of a secret; [] = anyone with the link, null = gone.
   * @param {string} id
   */
  async recipients(id) {
    const [rid, to] = await this.redis.hmGet(`${this.p}s:${id}`, ['rid', 'to']);
    if (rid == null) return null;
    return to ? to.split(' ') : [];
  }

  /**
   * Hands out the ciphertext once per allowed view. Who may (recipients)
   * is checked before, in src/app.js.
   * @param {string} id
   * @param {string} [verifier]
   * @param {string} [viewer] name (and address) for the view log (RECEIPT_SHOW_VIEWER)
   * @param {string} [opener] hash of the signed-in viewer: may see the status (RECEIPT_ACCESS=signed-in)
   * @returns {Promise<{ status: 'ok', payload: Omit<Payload, 'verifier'>, viewsLeft: number }
   *   | { status: 'notfound' } | { status: 'badpass', attemptsLeft: number } | { status: 'burned' }>}
   */
  async reveal(id, verifier, viewer = '', opener = '') {
    const s = `${this.p}s:${id}`;
    const rid = await this.redis.hGet(s, 'rid');
    if (rid == null) return { status: 'notfound' };
    const r = `${this.p}r:${rid}`;
    const now = String(Date.now());
    const entry = viewer ? `${now}\t${viewer.replace(/[\r\n]/g, ' ')}` : now;
    // '-' is no base64url SHA-256, so a missing verifier never matches.
    const vh = typeof verifier === 'string' && verifier.length > 0 ? sha256(verifier).toString('base64url') : '-';
    const res = /** @type {any[] | null} */ (
      await this.redis.eval(REVEAL, {
        keys: [s, r, `${r}:v`],
        arguments: [entry, this.viewLog ? '1' : '0', now, vh, String(this.attempts)],
      })
    );
    if (!res) return { status: 'notfound' };
    if (res[0] === 'badpass') return { status: 'badpass', attemptsLeft: Number(res[1]) };
    if (res[0] === 'burned') return { status: 'burned' };
    if (Number(res[1]) < 0) return { status: 'notfound' };
    if (opener && this.receipts) {
      // Who opened it may see the status too; kept as long as the receipt.
      const ttl = Number(await this.redis.pTTL(r));
      await this.redis.multi().sAdd(`${r}:o`, opener).pExpire(`${r}:o`, ttl > 0 ? ttl : this.receiptKeep * 1000).exec();
    }
    return {
      status: 'ok',
      payload: { ciphertext: res[2], iv: res[3], salt: res[4], iterations: Number(res[5]) },
      viewsLeft: Number(res[1]),
    };
  }

  /** @param {string} id @param {string} rid */
  async burnSecret(id, rid) {
    if (Number(await this.redis.del(`${this.p}s:${id}`)) !== 1) return false;
    // Only an existing receipt: a new hash here would never expire.
    await this.redis.eval(BURNED, { keys: [`${this.p}r:${rid}`], arguments: [String(Date.now())] });
    return true;
  }

  /**
   * The id and receipt id of the stored secret for which match(id) is true,
   * else null (opened, expired or burned). The admin view knows secrets only
   * by audit refs (HMACs), so the live keys are scanned.
   * shortcut: a SCAN over all live secrets, fine for admin clicks; an index ref -> id if it ever gets slow.
   * @param {(id: string) => boolean} match
   */
  async findSecret(match) {
    const pattern = `${this.p.replace(/[*?[\]\\]/g, '\\$&')}s:*`;
    for await (const batch of this.redis.scanIterator({ MATCH: pattern, COUNT: 500 })) {
      for (const key of /** @type {string[]} */ ([]).concat(batch)) {
        const id = key.slice(this.p.length + 2);
        if (!validId(id) || !match(id)) continue;
        const rid = await this.redis.hGet(key, 'rid');
        return rid == null ? null : { id, rid };
      }
    }
    return null;
  }

  /**
   * The receipt id for which match(rid) is true, else null (MY_SECRETS_DETAILS_ENABLE:
   * "My secrets" knows receipts only by audit refs). Receipts outlive their
   * secret (RECEIPT_KEEP), so opened and expired ones are found too.
   * shortcut: a SCAN over all receipts like findSecret(); an index ref -> id if it ever gets slow.
   * @param {(rid: string) => boolean} match
   */
  async findReceipt(match) {
    const pattern = `${this.p.replace(/[*?[\]\\]/g, '\\$&')}r:*`;
    for await (const batch of this.redis.scanIterator({ MATCH: pattern, COUNT: 500 })) {
      for (const key of /** @type {string[]} */ ([]).concat(batch)) {
        // validId() also skips the view lists and opener sets (r:<rid>:v, r:<rid>:o).
        const rid = key.slice(this.p.length + 2);
        if (validId(rid) && match(rid)) return rid;
      }
    }
    return null;
  }

  /** @param {string} rid */
  async receipt(rid) {
    const r = `${this.p}r:${rid}`;
    const [h, views, openers] = await Promise.all([this.redis.hGetAll(r), this.redis.lRange(`${r}:v`, 0, -1), this.redis.sMembers(`${r}:o`)]);
    if (!h || !h.sid) return null;
    let state = h.state;
    if ((state === 'new' || state === 'viewed') && Number(h.expires) <= Date.now()) state = 'expired';
    else if (state === 'new' || state === 'viewed') {
      // The secret can also be gone without a view: expired a moment ago.
      if (!(await this.redis.exists(`${this.p}s:${h.sid}`))) state = 'expired';
    }
    return {
      secretId: h.sid,
      state,
      created: Number(h.created),
      expires: Number(h.expires),
      maxViews: Number(h.maxViews),
      viewsLeft: state === 'new' || state === 'viewed' ? Number(h.viewsLeft) : 0,
      passphrase: h.pass === '1',
      burned: h.burned ? Number(h.burned) : null,
      recipients: Number(h.rc || 0),
      views: views.map((v) => Number(v.split('\t')[0])),
      viewers: views.map((v) => v.split('\t')[1] || ''),
      viewerUsers: views.map((v) => v.split('\t')[2] || ''),
      creator: h.cr || '',
      responsible: h.rs ? h.rs.split(' ') : [],
      who: h.who ? JSON.parse(h.who) : null,
      comment: h.cm || '',
      openers,
    };
  }

  /**
   * Destroys the secret of a receipt before it is viewed (again).
   * @param {string} rid
   */
  async burn(rid) {
    const sid = await this.redis.hGet(`${this.p}r:${rid}`, 'sid');
    if (!sid) return null;
    return this.burnSecret(sid, rid);
  }

  /**
   * The rate-limit key of a client IP: a truncated HMAC, so Redis (and the
   * rate-limit middleware) never hold addresses. A plain hash would not do:
   * all IPv4 addresses can be tried in minutes.
   * @param {string} ip
   */
  ipKey(ip) {
    return createHmac('sha256', this.rateLimitKey).update(ip).digest('base64url').slice(0, 22);
  }

  /**
   * Counts a hit in a fixed window (src/ratelimit.js, rateLimit()).
   * @param {string} bucket
   * @param {string} key ipKey() or another non-personal key
   * @param {number} window seconds
   * @returns {Promise<{ count: number, ttl: number }>} ttl: seconds left in the window
   */
  async hit(bucket, key, window) {
    const k = `${this.p}rl:${bucket}:${key}`;
    const [count, ttl] = /** @type {[number, number]} */ (
      /** @type {unknown} */ (await this.redis.multi().incr(k).ttl(k).exec())
    );
    if (Number(ttl) < 0) await this.redis.expire(k, window);
    return { count: Number(count), ttl: Number(ttl) > 0 ? Number(ttl) : window };
  }

  /** Takes one hit back. @param {string} bucket @param {string} key */
  async unhit(bucket, key) {
    await this.redis.decr(`${this.p}rl:${bucket}:${key}`);
  }

  /** Clears a counter. @param {string} bucket @param {string} key */
  async resetHits(bucket, key) {
    await this.redis.del(`${this.p}rl:${bucket}:${key}`);
  }

  /**
   * Fixed-window rate limit. The IP is HMACed, so Redis holds no addresses.
   * @param {string} bucket
   * @param {string} ip
   * @param {number} limit 0 = off
   * @param {number} window seconds
   */
  async rateLimit(bucket, ip, limit, window) {
    if (!limit) return { ok: true, retryAfter: 0 };
    const { count, ttl } = await this.hit(bucket, this.ipKey(ip), window);
    return { ok: count <= limit, retryAfter: ttl };
  }
}
