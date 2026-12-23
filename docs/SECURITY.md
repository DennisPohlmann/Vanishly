# How Vanishly protects a secret

This page explains what happens to a secret from the moment it is typed in
until it is gone, what the server and Redis can see, and where the limits
are. The exact crypto format is in [INTERFACE.md](INTERFACE.md#crypto-format-v1).

## In short

- The secret is encrypted **in the sender's browser**. The server and Redis
  only ever get ciphertext.
- The key is a random 256-bit value that exists **only in the link**, after
  the `#`. Browsers never send that part to a server, so it never reaches
  Vanishly, the reverse proxy or any log.
- Redis keeps the ciphertext **in memory only**, with an expiry. It is
  deleted on the last view, on "Burn now", after too many wrong passphrases
  or when it expires, whichever comes first.
- If Redis cannot be written to, **no secret is handed out**: taking a view
  and handing out the ciphertext are one step that either fully happens or
  does not happen at all.

## The life of a secret

1. **Create.** The browser makes a random 32-byte key
   (`crypto.getRandomValues`) and a random salt, derives the encryption key
   with HKDF-SHA256 and encrypts the text with AES-256-GCM (Web Crypto). It
   sends ciphertext, IV, salt, the wanted expiry and number of views to
   `POST /api/v1/secrets`. The text and the key stay in the browser.
2. **Store.** The server picks a random 128-bit id and stores one Redis hash
   with the ciphertext, IV, salt, views left and the passphrase check value
   (see below). The hash gets a Redis expiry (`PEXPIREAT`), so Redis deletes
   it by itself at the expiry time, even if Vanishly is not running.
3. **Share.** The browser builds the link `https://…/s/<id>#<key>`. Only the
   person with the full link can decrypt.
4. **Open.** Opening the link shows only a button, so link previews in chat
   and mail apps cannot use up a view. After the click the browser asks for
   one view (`POST /api/v1/secrets/<id>/reveal`), gets the ciphertext and
   decrypts it locally with the key from the `#` part.
5. **Gone.** On the last view Redis deletes the ciphertext in the same step
   that hands it out. What stays is the receipt (status and view times, no
   content, no IP addresses) for `RECEIPT_KEEP` (default 7 days).

## Recipients (sign-in)

With `AUTH_PROVIDER` the sender can name who may open a secret. This is a
second lock next to the link, enforced by the server:

- The server hands out the ciphertext, the salt and the view count only
  after a signed-in user (session cookie or bearer token) matched the list.
  The check comes before the passphrase check and the view count, so a
  non-recipient can neither use a view nor burn the secret with wrong
  passphrases. The answer is the same for every non-recipient and never
  names the recipients.
- The encryption does not change: the key is still only in the link. An
  administrator who reads Redis gets ciphertext and keyed hashes, not the
  secret. The other way round, someone who reads Redis can skip the
  server's recipient check, so the check protects against people with the
  link, not against the server operator.
- The login uses OpenID Connect with the authorization code flow, PKCE,
  `state` and `nonce` (`openid-client`), checks the ID token and, with
  Entra, the tenant. The `state` is bound to the browser that started the
  login: a short-lived cookie (`HttpOnly`, `SameSite=Lax`, `Secure` behind
  HTTPS, path of the callback only) must match it, so a callback link with
  someone else's login (login CSRF) is refused. The session cookie is `HttpOnly`, `SameSite=Lax`,
  `Secure` with the `__Host-` prefix behind HTTPS; a cookie on a request
  from another site (`Sec-Fetch-Site`, `Origin`), or with neither header,
  does not count, against CSRF. After a login the browser returns only to `/`, `/s/<id>` or
  `/r/<id>`.
- The sign-in loses the part after `#` on its way through the provider, so
  the secret page keeps the key in the browser tab's `sessionStorage` for
  the round trip and removes it when the page comes back (any page of the
  tab removes it after 10 minutes, the sign-in's own limit). It never goes to
  the server. This is the only place Vanishly stores the key, and only in
  the recipient's own tab. The automatic sign-in (`AUTH_AUTO_LOGIN_ENABLE`) uses
  the same round trip, at most once per tab (a `sessionStorage` flag), and
  goes back only to `/`, `/s/<id>` or `/r/<id>`.
- Addresses are matched on the user name / e-mail claims. If an address is
  given to a new person while a secret for the old one is still open, the
  new person could open it; keep expiries short.
- The people search (`RECIPIENTS_USER_GROUPS`) shows every signed-in sender
  names and addresses of that group's members (at most 10 per search, from
  2 characters on, rate limited). It uses read-only directory access of
  the app itself (Graph application permissions, a Keycloak service
  account, an Okta API token, ... see [providers](providers/README.md));
  tokens, member lists (5 minutes) and answers (one minute) stay in
  memory, nothing goes to Redis or the logs. Errors are logged with the
  provider and the HTTP status only. Paging links from a directory are
  followed only on the same server, so its token never goes elsewhere.
- Directory credentials (API tokens, client secrets, the Google service
  account key, AWS keys) can be read from files (`*_FILE`, Docker or
  Kubernetes secrets); give them read access only.
- Sign-out with `AUTH_LOGOUT=provider` sends the browser to the provider's
  end-session endpoint with the ID token as `id_token_hint`; the ID token is
  kept in the session hash for that only and deleted with it. The page CSP
  allows the provider's origin in `form-action` (the sign-out and "another
  account" forms redirect there), nothing else. The way back
  (`/auth/logged-out`) only leads to `/`, `/s/<id>` or `/r/<id>`.
- "Sign out" (and "another account") also sends every other signed-in tab
  of the same browser to the start page, also one with an opened secret or
  typed text, so nothing of the account stays on screen. Each tab first asks
  the server (`/auth/alive`), so a refused sign-out clears nothing. Other
  browsers and devices keep their own sessions.
- `AUTH_ALLOWED_DOMAINS` limits sign-in by domain. With Google it is
  required and the Workspace domain (`hd`) must match too: without it any
  Google account could sign in and create secrets.
- `AUTH_PROVIDER=local` (own accounts, [providers/local.md](providers/local.md#security)):
  passwords as scrypt hashes (N=2^15, r=8, p=3, random salt, constant-time
  compare); unknown addresses cost the same hash and get the same answer.
  The sign-in and password forms are accepted only from this origin
  (`Sec-Fetch-Site`, `Origin`); every sign-in gets a new session id; failed
  attempts are counted per account (`LOCAL_LOGIN_ATTEMPTS`) and per IP. A
  session carries the account's session version: a new password, disabling
  or deleting ends it at once; role and groups are read on every request.
  The last active admin cannot be removed, and nobody removes themselves.

## Passphrase

A passphrase is a second factor next to the link: with it, the link alone
is not enough.

- The browser stretches the passphrase with PBKDF2-SHA256 (600,000
  iterations, random salt) and mixes the result into the encryption key. The
  passphrase itself never leaves the browser.
- So that the server can refuse a wrong passphrase **without** knowing it,
  the browser also derives a separate check value (HKDF, own label). Redis
  stores only the SHA-256 of that value; the server hashes what the browser
  sends and compares the two hashes inside the same Lua script that takes
  the view, so parallel guesses cannot get past the attempt limit.
- A wrong passphrase uses no view. After `PASSPHRASE_ATTEMPTS` wrong tries
  (default 5) the secret is destroyed.

## What Redis holds, and what it does not

| Stored | Not stored |
|---|---|
| ciphertext, IV, salt, iteration count | the secret in plain text |
| SHA-256 of the passphrase check value | the key (it is only in the link) |
| views left, wrong passphrase count, created, expires | the passphrase |
| receipt: state, view times, burn time | IP addresses, user agents, names (except `RECEIPT_SHOW_VIEWER` and `RECEIPT_ACCESS=signed-in`, below) |
| with `RECEIPT_ACCESS=signed-in`: creator, responsible people and openers as keyed hashes (who may see the status), and the names and addresses of creator, responsible people and recipients to show on the status page (full names of responsible people and recipients from the people search, `RECIPIENTS_USER_GROUPS`) | |
| rate limit counters, keyed by a truncated HMAC-SHA256 of the IP with `RATE_LIMIT_KEY` (never stored in Redis); a plain hash of an IPv4 address could be reversed by trying all addresses | |
| with sign-in: recipients and responsible people as keyed hashes (HMAC with `AUTH_SECRET`) | the addresses or groups a secret is for |
| with sign-in: sessions (name, user name, recipient hashes) under a hash of the cookie | access or refresh tokens of the provider |
| with `AUTH_PROVIDER=local`: the accounts (address, name, role, groups, scrypt hash), without expiry, so Redis needs persistence | passwords |

The Compose file runs Redis **without persistence** (`--save ""
--appendonly no`) and on a `tmpfs`, so nothing of a secret is ever written
to disk. A Redis restart drops all open secrets; that is on purpose.
Someone who copies Redis memory gets ciphertext that is useless without the
link.

## Can a secret survive when Redis has a problem?

Vanishly is built so that a Redis problem can **lose** a secret, but never
**leak** one or hand it out more often than allowed.

- **Taking a view is atomic.** One Lua script checks that the secret
  exists, checks the passphrase (counting wrong ones and burning at the
  limit), counts the view down, reads the ciphertext and deletes the hash
  on the last view. Redis runs a script as one step, so two people opening
  a one-view link at the same moment cannot both get it.
- **Fail-closed.** Before it reads the ciphertext the script writes (counting
  the view down). If Redis refuses writes (read-only replica, `OOM` with
  `maxmemory`, lost connection), the script stops there, nothing is read
  and the request fails with an error. The browser shows "something went
  wrong", not the secret.
- **Burn and wrong passphrases** are writes too. If they fail, the request
  fails and says so; it never reports "burned" when the secret still exists,
  and a wrong passphrase that cannot be counted is refused, not let through.
- **No Redis, no secret.** The ciphertext lives only in Redis. While Redis is
  down nobody can open a secret; when it comes back without persistence the
  open secrets are gone.
- **Health check.** `/healthz` answers 200 only when Redis answers **and
  accepts a write**; otherwise 503, and Docker marks the container
  unhealthy. At start Vanishly makes the same write check and stops with an
  error if Redis cannot be reached or written to.
- **Memory full.** With the Compose default `--maxmemory-policy volatile-ttl`
  Redis drops the secrets closest to expiry first; they are then gone, not
  readable. With `noeviction` new secrets are refused instead.

## Server-side exceptions: `/v1/share` and `/v1/open`

Two API endpoints exist for scripts that cannot run the crypto themselves
(e.g. `curl`). With them, the **server** sees the plain text for the
duration of the request:

- `POST /api/v1/share` gets the secret in plain text, encrypts it exactly
  like a browser would, returns the links with the key and forgets the key.
- `POST /api/v1/open` gets the full link with the key (and the passphrase),
  takes one view, decrypts and returns the text.

Neither stores or logs the text, key or passphrase. They still mean you
trust the server and the TLS connection to it, so both are off by default:
`API_SERVER_CREATE_ENABLE=true` and `API_SERVER_OPEN_ENABLE=true` switch them on for
scripts that cannot encrypt themselves (curl). The web pages never use
them, and neither do the [client libraries and the command line
client](CLIENTS.md), which encrypt and decrypt on their own machine like
the browser. The MCP server (`MCP_ENABLE`) runs the same two endpoints for
`create_secret` and `open_secret`, but with its own switches,
`MCP_SERVER_CREATE_ENABLE` and `MCP_SERVER_OPEN_ENABLE` (also off by
default): over MCP the secret also passes the AI client and its provider,
so an operator can allow scripts and still keep AI clients out.

The command line clients on `/downloads` come with checksums; that a
binary is genuine shows its Sigstore signature and GitHub attestation from
the release, which do not depend on the server
([CLIENTS.md](CLIENTS.md#checking-a-binary)).

## Quantum computers

A large quantum computer would break the asymmetric methods used today
(RSA, elliptic curves such as X25519 and ECDSA), not the symmetric ones:
AES-256, SHA-256 and HMAC keep about 128 bits of strength, which is still
enough. The new standards for the asymmetric part are
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM, key
exchange), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA)
and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA, both
signatures). The BSI (TR-02102) recommends them only **hybrid**, together
with a classic method.

- **The secret itself** uses no asymmetric crypto: a random 256-bit key,
  HKDF-SHA256 and AES-256-GCM. A quantum computer does not help to read it.
- **TLS** is the weak spot. Someone who records the traffic today could
  decrypt a classic key exchange later ("harvest now, decrypt later"). In
  the browser that gets them the ciphertext but not the key, which is never
  sent. With [`/v1/share` and `/v1/open`](#server-side-exceptions-v1share-and-v1open)
  it gets them the plain text or the key. Use the hybrid TLS key exchange
  `X25519MLKEM768` at the reverse proxy:
  [INSTALLATION.md](INSTALLATION.md#5-reverse-proxy) shows how to check it.
  HTTPS in the container (`TLS_CERT_FILE`) offers it first by default
  (`TLS_GROUPS`).
- **Outgoing connections** (sign-in provider, audit webhook, OTLP, syslog
  over TLS, Redis over TLS) offer `X25519MLKEM768` when Node.js runs with
  OpenSSL 3.5 or newer, as in the container image (Node.js 26). The other
  side decides whether it is used.
- **Signatures** (the sign-in provider's tokens, RS256/ES256) cannot be
  recorded now and broken later; only a working quantum computer could
  forge new ones. Post-quantum signatures for these tokens are not
  standardized yet and no provider issues them; nothing to do in Vanishly
  for now.

## The web pages

- **Content Security Policy:** only scripts and styles from the server
  itself, no inline scripts, no third-party requests, no framing.
- **No leaks through the address bar:** `Referrer-Policy: no-referrer`, and
  the key is in the `#` part, which browsers do not send anyway.
- **No caching:** pages and API answers carry `Cache-Control: no-store`.
- **No tracking:** the only cookie is the language choice; search engines
  are told not to index (`X-Robots-Tag`).
- **Access log** (`ACCESS_LOG_ENABLE`): by default in the combined format of
  nginx and httpd, so with the client IP and user agent (personal data under
  the GDPR: set the log retention, or use `ACCESS_LOG_FORMAT=short` for method,
  path, status and time only). In both formats ids of secrets and receipts in
  the path and referer are replaced by `:id` and query strings (sign-in codes)
  are left out; nothing in the log opens a secret.

## Abuse protection

- Rate limits per client IP (IPv6 per /56 prefix, which one client usually
  holds) for creating and for reading (`RATE_LIMIT_*`). Behind a reverse proxy set `TRUST_PROXY`, or every
  visitor counts as the proxy; set it as narrow as you can, and make sure
  only the proxy can reach Vanishly (in Kubernetes: `networkPolicy` with
  `ingress.from` limited to the ingress controller), or anything else in
  the trusted range can forge its client address. The counters are in Redis, so all replicas
  share them (express-rate-limit with a store on `src/store.js`). With
  sign-in the sign-in pages have their own counter, and every request the
  sign-in check looks at (not static files, `/healthz`) counts against a
  ceiling of 10 × the larger limit.
- Optional IP access lists (`CREATE_`, `READ_`, `ADMIN_ALLOWED_IPS` /
  `_DENIED_IPS`, [CONFIG.md](CONFIG.md#ip-access)), only in the
  environment: checked on `req.ip` before anything else, so a refused read
  uses no view. They rely on the client IP being right (`TRUST_PROXY`).
- Ids have 128 random bits, so guessing a link is not practical, and every
  guess counts against the read limit.
- Optional rules: `PASSPHRASE_REQUIRED`, `PASSPHRASE_MIN_LENGTH`,
  `PASSPHRASE_COMPLEXITY`, `SECRET_MIN_CHARS`, `CONFIRM_CHECKBOX_ENABLE`.

## Containers

Both containers run without root (Vanishly as `node`, uid 1000; Redis as
`redis`, uid 999), with read-only file systems, all Linux capabilities
dropped and `no-new-privileges`. Redis is reachable only inside the Compose
network, Vanishly only on `127.0.0.1` for the reverse proxy. CI scans the
code, the dependencies and both images on every build and every night
([DEVELOPMENT.md](DEVELOPMENT.md#security-checks)).

## Audit log and API tokens

Optional (`AUDIT_LOG_ENABLE`, `API_TOKEN_ENABLE`, see [CONFIG.md](CONFIG.md#audit-log)).

- **What the audit log holds:** who (signed-in address and name, or the
  API token with its owner), what (event type, outcome, reason), when, for
  whom (recipient addresses, with their full names where the people search
  knows them, groups, responsible), the comment, run id, source address
  and browser name (`AUDIT_LOG_IP`, `AUDIT_LOG_USER_AGENT`).
  **Never** the secret, its ciphertext, key, passphrase, verifier, the URL
  fragment, a full API token, or a secret/receipt id: secrets appear only
  as `ref`, an HMAC of the id, so the log cannot be used to open anything.
  The tests check this for every format. It is personal data: restrict who
  reads the file, the stream and the admin page, and set a retention.
- **Tamper evidence:** a hash chain per instance plus, with
  `AUDIT_LOG_HMAC_KEY`, an HMAC per event; `audit:verify` finds changed,
  removed, inserted or moved events. Keep the key away from where the log
  is stored and ship a copy elsewhere (stdout, syslog, OTLP), then a cut-off
  end shows too. The admin page itself is logged; with
  `AUDIT_LOG_FAIL=closed` (the default) no secret is created or handed out,
  no sign-in completed and no token made unless its event was written.
- **API tokens:** 256 random bits behind the prefix `vnly_<id>_` (secret
  scanners can find leaked ones; `API_TOKEN_PREFIX` sets another prefix). Redis keeps only an HMAC-SHA256 with a
  key derived from `AUTH_SECRET`, compared in constant time; the token is
  shown once (only in the create answer, `Cache-Control: no-store`; the
  page empties its fields when it is left, so Back or a reload does not
  show it again). A token acts as its owner with the scopes picked, cannot make
  or manage tokens, and with networks set (`API_TOKEN_IP_BINDING=required`
  makes it mandatory) works only from there: a token passed on to someone
  elsewhere is refused and logged. The client address comes from
  `TRUST_PROXY`; set it exactly to your proxies, else `X-Forwarded-For` can
  be forged. With `API_TOKEN_REQUIRED=true` scripts cannot use the API
  without a token; the pages of the server still call it with their
  session (the browser marks them `Sec-Fetch-Site: same-origin`). A script
  can fake that header: without a session it then gets only what an
  anonymous visitor of the pages gets, with a session of its own it acts as
  that user, logged under them. `API_TOKEN_REQUIRED` keeps scripts to tokens;
  what anonymous visitors may do decide the sign-in settings.
- **Sign-in of MCP clients (`MCP_OAUTH_ENABLE`):** an MCP client gets an API
  token only after the person signed in on this server and pressed
  "Allow" on a page that names the client and the local address the
  browser returns to. The flow is OAuth 2.1 with PKCE (S256 only): a code is
  useless without the verifier that stays in the client, works once and
  for one minute, and is bound to its client and redirect URI. Redirect URIs
  are loopback addresses only (`127.0.0.1`, `localhost`, `[::1]`; any port,
  RFC 8252), so a code never leaves the person's computer. Registered
  clients are not stored: the client id carries name and redirect URIs and
  an HMAC (key derived from `AUTH_SECRET`), so a client id cannot be
  changed to point elsewhere, and open registration fills no storage. The
  consent page is a same-origin form post (`Sec-Fetch-Site`/`Origin`), its
  CSP `form-action` allows only this site and that one loopback origin. The
  token is an ordinary API token of the person (HMAC in Redis, revocable,
  `api.token_created` with `details.via: oauth`). A local program the
  person runs could start this flow, but only the person can allow it.
- **Service accounts and admin tokens:** service accounts have no sign-in, only
  the tokens an admin or one of its owners issues; disabling or deleting one
  revokes them all. Owners (named by an admin, `API_SERVICE_ACCOUNT_OWNERS_ENABLE`)
  manage only their own service accounts and only as far as the admin allowed
  it for that service account, within `API_SERVICE_ACCOUNT_OWNER_RIGHTS`
  (`403 right_not_granted`), with a
  session, never with a token; they cannot give the
  scope `admin`, change owners or the token limit, disable or delete, and
  get the same `403 not_owner` for another service account as for a name that
  does not exist (logged as `owner.denied`). With the right `secrets` they see
  on "My secrets" the status of the secrets that service account created and can
  burn them, never content or keys; a personal token does not reach them.
  Removing an owner does not revoke the tokens that owner issued (they belong
  to the service account): rotate them when an owner leaves.
  The scope `admin` (the admin API) exists only with `API_ADMIN_TOKEN_ENABLE`
  (on by default when admins are set), only for service accounts, given by a
  signed-in admin or, unless `API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false`, by
  another admin token, bound to IP networks and for at most 90 days by
  default, and every call needs a comment. Set
  `API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false` (or `API_ADMIN_TOKEN_ENABLE=false`) to
  keep admin tokens in the hands of signed-in admins; then an admin token
  also cannot create or promote a local admin account or set an admin's
  password (`admin_scope_not_allowed`, logged as `api.scope_denied`). For a
  pipeline that only creates service accounts, give its token the scope
  `services` instead: only a signed-in admin gives it; it reaches only the
  service accounts part of the admin API, issues only `create`, `read`,
  `status` and `burn`, cannot delete, and never touches a service account that
  holds an active `admin` or `services` token, itself included
  (`403 privileged_service`); a stolen one cannot make an admin. The admin interface
  shows secrets' metadata only, never content or keys; with `ADMIN_BURN_ENABLE`
  (default on) an admin can burn a secret that is not opened yet (it never
  sees its content), logged as `secret.burned` with reason `admin`.

## MCP server and the CIS MCP Server Benchmark

`/mcp` ([CONFIG.md](CONFIG.md#mcp-server)) follows the CIS MCP Server
Benchmark v1.0.0 where it applies to a remote Streamable HTTP server with
tools only. **Pass**: met by Vanishly itself. **Operator**: depends on the
deployment. **Deviation**: deliberately not met, with the reason.
**n.a.**: Vanishly has no such feature (stdio, Resources, Prompts, Tasks,
Sampling, MCP Apps, files; Elicitation only for the confirmation below) or it is about MCP clients or
third-party servers (sections 4 and 8, except the server side of 4.1.3).

| Recommendation | Status | How |
|---|---|---|
| 1.1 Protocol version pinned and logged | Pass | `MCP_PROTOCOL_VERSIONS` (allowlist, floor `2025-06-18`); other versions `-32022`, header missing or differing `-32020`, missing `_meta` `-32602`, all `400` and logged (`mcp.request_denied`); version in every `mcp.*` event |
| 1.2, 1.3 Capability baseline, re-validation | Operator | `server/discover` advertises a fixed `{"tools":{}}`, no `listChanged`, no extensions; the tool list changes only with the `*_ENABLE` switches |
| 1.4 Client and server identity | Pass | `clientInfo` (name, version) in every `mcp.*` event; `serverInfo` in each 2026-07-28 result. Matching against an asset inventory: operator |
| 2.2 TLS only | Operator | TLS ends at the reverse proxy, or in the container with `TLS_CERT_FILE`/`TLS_KEY_FILE`; `HSTS_ENABLE=true` behind HTTPS |
| 2.3 Auth through proxies to SSE | n.a. | no SSE: one JSON answer per request |
| 2.4 Metadata headers match the body | Pass | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` (also in Base64 form) checked against the body, `-32020` |
| 2.5 Origin validated | Pass | a foreign `Origin` gets `403` and `mcp.request_denied` (`origin_not_allowed`); without `BASE_URL` (the own origin then comes from the `Host` header, which DNS rebinding controls) only a loopback `Origin` is taken |
| 3.1.2 OAuth 2.1 or short-lived tokens | Pass | `MCP_OAUTH_ENABLE` (OAuth 2.1, PKCE S256); token lifetime `MCP_OAUTH_TOKEN_EXPIRY` (`1d`), no refresh tokens. Hand-made API tokens follow `API_TOKEN_MAX_EXPIRY` (set it, e.g. `90d`) |
| 3.2.1 Per-tool authorization | Pass | each tool needs one scope (`create_secret`: `create`; `open_secret`: `read`; `get_secret_status`, `list_my_secrets`: `status`; `burn_secret`, `burn_my_secret`: `burn`), checked by the API with the owner's current policy; every call logged as `mcp.tool_called` |
| 3.2.2 No token passthrough | Pass | the token is checked by Vanishly and never sent on; tools call the in-process API |
| 3.2.3 Annotations not used for authorization | Pass | authorization comes only from token scopes and policy |
| 3.3.1 Audience-bound tokens (RFC 8707) | Pass | `resource` must be `<BASE_URL>/mcp` (else `invalid_target`); the token gets audience `mcp` and is refused on `/api/v1/*` (`api.token_audience_denied`) |
| 3.3.2 Discovery metadata over TLS, approved issuer | Pass / Operator | Vanishly is its own authorization server, named in the protected resource metadata; TLS by the proxy |
| 3.3.3 No shared downstream service accounts | n.a. | no downstream services |
| 3.3.4 Minimal scopes, step-up | Pass | OAuth offers only the scopes of the tools that are on: `status` and `burn`, `create` with `MCP_SERVER_CREATE_ENABLE`, `read` only with `MCP_SERVER_OPEN_ENABLE`; a missing scope answers `403` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` |
| 3.3.5 Confused deputy, static client ids | Pass / Deviation | no static client ids, no third-party authorization server; consent page per client; only `native` clients with loopback redirects. Any port on the loopback address is accepted, as RFC 8252 section 7.3 requires |
| 4.1.3 Elicitation consented, redacted, identity-bound (server side) | Pass / limit | every `burn_secret` and `burn_my_secret` asks the person (burning cannot be undone; `list_my_secrets` hands others' comments to the model, as `creatorComment`), so does every `open_secret` (it uses up a view and hands the text to the model; the question names the id, never the key), and with `CONFIRM_CHECKBOX_ENABLE=true` every `create_secret` asks the person (form mode, a yes/no only; no secret asked for or shown, warnings name only the kind of access data found). The model cannot confirm (no `confirmed` argument); without elicitation or on an older protocol the tool refuses (`confirmation_unavailable`). Logged as `mcp.tool_called` (`confirmation` `requested` / `accepted`, reason `confirmation_declined`), own rate limit counter. No `requestState`, no URL mode: nothing to bind or tamper with. Limit: the yes is what the MCP client reports; a compromised client can forge it, as any client input. Consent UI, decline buttons and the client-side records are the client's |
| 5.1.1 Tool argument validation | Pass | arguments checked against the tool's input schema (types, lengths, ranges, enums, no unknown fields) before the API, refusals as tool errors (`invalid_arguments`) |
| 5.2.2, 5.2.3 Sessions, legacy streams | Pass | no `Mcp-Session-Id`, no SSE stream, `GET`/`DELETE` `405`, `Last-Event-ID` ignored |
| 5.6.1 Idempotency keys | Deviation | a replay would have to store the answer, and the answer of `create_secret` holds the link with its key: the server would keep the key. Each call creates a new secret; `burn_secret` is idempotent |
| 6.1 Context minimized | Pass / limit | tools return only the API's answer (links, status; secret contents only from `open_secret`, `MCP_SERVER_OPEN_ENABLE`, off by default); the plaintext of `create_secret` and `open_secret` passes the AI client and its provider |
| 6.2 Tokens and keys protected | Pass | tokens stored only as HMAC; the server never holds a secret's key |
| 7.1.1 Lifecycle and invocation records | Pass | `mcp.request`, `mcp.tool_called`, `mcp.request_denied` with `AUDIT_LOG_ENABLE=true` |
| 7.1.2 Non-null request ids | Pass | an `id` that is `null` or not a string or integer is refused (`-32600`); the id is in the events |
| 7.1.3 Monotonic timestamps | Pass | audit timestamps never go back within one process; hash chain with `seq` |
| 7.2.1 Alerts on audience failures | Pass / Operator | `api.token_audience_denied`, `api.token_denied` in the audit log; alerting in the SIEM |
| 9.1, 9.2 Containers, least privilege | Pass / Operator | see [Containers](#containers); gateway ingress rules by the operator |
| 10.1 Caching | Pass | `Cache-Control: no-store` on `/mcp`; `tools/list` and `server/discover` say `ttlMs` 300000, `cacheScope` `public` (the same for everyone) |
| 10.2 Size limits and quotas | Pass | body limit (64 KiB or 8 × `SECRET_MAX_CHARS`, whichever is larger), own per-IP counter `mcp` (`RATE_LIMIT_READ`), per-token `API_TOKEN_RATE_LIMIT` |

For the strictest setup: `MCP_PROTOCOL_VERSIONS=2026-07-28` (clients that
start with `initialize` then cannot connect), `AUDIT_LOG_ENABLE=true` shipped to
a SIEM, `API_TOKEN_MAX_EXPIRY` set, TLS with `HSTS_ENABLE=true`, and
`MCP_OAUTH_ENABLE` instead of hand-made tokens.

## REST API and the CIS API Security Guide

### Who may do what

| Caller | May | Needs |
|---|---|---|
| Anyone with the link | open a secret without recipients (`/s`, `reveal`, `/v1/open`); with `RECEIPT_ACCESS=link` see its status and burn it | the full link (and the passphrase, if set) |
| Anyone | create secrets (`/v1/secrets`, `/v1/share`); `GET /v1/config`, the index, the OpenAPI document | `AUTH_CREATE=anyone` or no sign-in |
| Signed-in user | create; open secrets addressed to them or their groups; `/v1/me`, people and group search; with `RECEIPT_ACCESS=signed-in` the status of secrets they created, are responsible for or opened, and burn the ones they created or are responsible for | a session or a provider token (`AUTH_API_AUDIENCE`) |
| Signed-in user, session only | own API tokens (`/v1/tokens`) | the session cookie; a token cannot manage tokens |
| Owner of a service account, session only | "My service accounts" (`/v1/service-accounts/*`): that service account's tokens (issue without `admin`, rotate, revoke), its note (`note`) and default networks, and on "My secrets" the status of the secrets it created and burning them (`secrets`), as far as its rights allow (per service account, within `API_SERVICE_ACCOUNT_OWNER_RIGHTS`) | named in its `owners` by an admin, or a member of one of its `ownerGroups` (`API_SERVICE_ACCOUNT_OWNER_TYPES`), and the session cookie |
| API token | what its owner may, limited to its scopes: `create` (create; the people and group search), `read` (meta, reveal, open), `status` (status; "My secrets" of its owner, `/v1/me/secrets` and `/v1/me/secrets/{ref}`), `burn` (burn, also by ref, `MY_SECRETS_DETAILS_ENABLE`; learns only whether the secret was still there) | `vnly_` token, from its networks, re-checked against the owner's current policy and `API_TOKEN_USERS` / `API_TOKEN_GROUPS` on every call |
| Admin | the admin interface and `/v1/admin/*`: audit log, all tokens, token policies, secrets' metadata (never content) and their status page (`/v1/admin/secrets/{ref}`, `MY_SECRETS_DETAILS_ENABLE`), burn, local accounts, service accounts | `ADMIN_USERS` / `ADMIN_GROUPS` and a session |
| Service account | what its tokens' scopes allow; scope `admin` (the admin API) or `services` (only service accounts without `admin`/`services` tokens, issuing only `create`, `read`, `status`, `burn`) only with `API_ADMIN_TOKEN_ENABLE`, given by a signed-in admin, IP-bound, with a comment on every call | tokens issued by an admin or an owner; no sign-in |
| MCP client | the MCP tools of its person (`create`, `status`, `burn`) at `/mcp` only | an OAuth token with audience `mcp` |

### Mapping

The REST API (`/api/v1`) follows the CIS API Security Guide v1.0.0
(March 2025) where it applies to a self-hosted product. Most of the guide
is about the processes of whoever builds and runs an API (documentation
standards, threat modelling, release, incident response, decommissioning);
those points are listed once as **Operator**. Status words as in the
[MCP section](#mcp-server-and-the-cis-mcp-server-benchmark).

| Recommendation | Status | How |
|---|---|---|
| 1.1.1-1.1.8 Documentation | Pass | one OpenAPI 3.1 document ([openapi.json](../openapi/openapi.json)) for every endpoint, method, parameter, model, error and rate limit, linted in CI; served reduced to the switched-on endpoints at `/api/openapi.json` and `/api`; [INTERFACE.md](INTERFACE.md#rest-api) |
| 1.1.5 Automation-friendly format | Pass | OpenAPI; a contract test checks the answers of the main endpoints against their schemas (`tests/api.test.js`) |
| 1.1.9, 3.2.4 Communicate changes | Pass | `CHANGELOG.md` and the GitHub release notes for every release |
| 1.2.1-1.2.5, 2.1.1-2.1.5 Roles and access | Pass | see the table above; RBAC (admins, groups) plus per-token scopes; the recipient check (`mayOpen`) runs before the passphrase check and the view count |
| 2.1.3 MFA | Operator | through the OIDC provider; `AUTH_PROVIDER=local` has passwords only ([local.md](providers/local.md#security)) |
| 1.3.1 Data protection | Pass | end-to-end encryption; Redis holds ciphertext and keyed hashes only ([What Redis holds](#what-redis-holds-and-what-it-does-not)) |
| 1.3.3 Threat model | Pass / Operator | this page, including [what Vanishly cannot protect against](#what-vanishly-cannot-protect-against) |
| 2.1.6 Credentials and tokens | Pass | tokens 256 bits, stored as HMAC-SHA256, constant-time compare; local passwords as scrypt; sessions under a hash of the cookie |
| 2.2.1 Requirements per endpoint | Pass | one table in `src/app.js` with switch, rate-limit bucket, scope and IP class per endpoint; `security` per operation in the OpenAPI document |
| 2.2.2, 3.1.4 TLS | Operator | TLS and the HTTP-to-HTTPS redirect at the reverse proxy, `HSTS_ENABLE=true`; proxy to container over TLS with `TLS_CERT_FILE`/`TLS_KEY_FILE` (only the proxy with `TLS_CA_FILE`, client certificates); Redis over TLS with `rediss://` and `REDIS_TLS_CA_FILE` |
| 2.2.3 Request validation and authorization | Pass | every field checked on the server (types, base64url patterns, lengths, ranges); ids through `validId()`; body size limit; IP lists, scopes and recipients before anything is read or changed |
| 2.2.4 Response validation | Pass | answers built field by field, never whole records; salt and views only for recipients; admins see metadata only; contract test |
| 2.2.5 Rate limits | Pass | per client IP, IPv6 per /56 (`RATE_LIMIT_*`, shared in Redis, IPs HMACed), per token (`API_TOKEN_RATE_LIMIT`), own counters for sign-in, OAuth and MCP, `429` with `Retry-After`. WAF and DDoS protection: operator |
| 2.2.6, 2.3.3, 2.4.6, 4.1.1, 4.1.2 Logging | Pass | access log without ids or query strings (IPs and user agents only in the `combined` format); the [audit log](#audit-log-and-api-tokens) with hash chain, never secrets, keys or full tokens; shipping to a SIEM (syslog, OTLP, webhook) |
| 2.3.1, 2.3.2 Errors | Pass | one shape `{"error", "message"}`, no stack traces or internals (`500 internal`); status codes as meant (`401`, `403`, `404`, `405` with `Allow`, `409`, `410`, `413`, `422`, `429`, `502`, `503`) |
| 2.3.5 Error recovery | Pass | fail-closed view taking, `AUDIT_LOG_FAIL=closed`, `/healthz` with a write check |
| 2.4.1-2.4.5 Sessions | Pass | new session id per sign-in, `__Host-` cookie (`HttpOnly`, `SameSite=Lax`, `Secure`), `AUTH_SESSION_TTL` (8 hours), `AUTH_SESSION_IDLE` (sign-out after 10 minutes without use, on the server and in the page), sign-out ends the session in Redis and sends the other tabs of the browser to the start page, a new password or disabling ends all of an account |
| 2.4.3 Token lifetime | Pass / Operator | MCP tokens `1d` without refresh; hand-made tokens live as long as `API_TOKEN_MAX_EXPIRY` allows (default `never`): set it, e.g. `1y` |
| 2.5.1-2.5.5 Third-party code | Pass | five runtime dependencies ([THIRD-PARTY-LICENSES.md](../THIRD-PARTY-LICENSES.md)), SBOM with each release, `npm audit`, Trivy, CodeQL and Dependabot ([DEVELOPMENT.md](DEVELOPMENT.md#security-checks)) |
| 2.6.1-2.6.4 Testing | Pass | type check, tests, OpenAPI lint, accessibility and scans on every push and pull request |
| 3.1.3 Release process | Pass | semantic-release, started by hand on `main` only |
| 3.2.1-3.2.3 Versioning | Pass | `/api/v1`, only additive changes within it, breaking ones as `/api/v2` with `Deprecation` / `Sunset` ([Versioning](INTERFACE.md#versioning)) |
| 4.3.1 Audit reporting | Pass | audit export (JSON, CSV, JSONL), `audit:verify`, the admin view is logged itself |
| 4.3.2 Retention | Pass / Operator | secrets expire in Redis, receipts after `RECEIPT_KEEP`, the audit stream with `AUDIT_LOG_REDIS_MAXLEN`; rotating and keeping the audit file is the operator's |
| 1.2.2, 1.3.2, 2.2.7, 2.4.7, 2.5.6-2.5.8, 3.1.1, 3.1.2, 3.1.5, 3.3, 4.1.3, 4.1.4, 4.2, 4.3.3, 5 | Operator | exposure and IP lists, compliance, environments, secrets (`*_FILE`), monitoring and alerting (`/healthz`, the audit stream), scaling (Helm chart with autoscaling), penetration tests, decommissioning (Vanishly's data ends with Redis; [uninstall](INSTALLATION.md)) |

For the strictest API setup: `API_TOKEN_REQUIRED=true`,
`API_TOKEN_IP_BINDING=required`, `API_TOKEN_MAX_EXPIRY` set,
`API_TOKEN_RATE_LIMIT` set, the four `*_SERVER_*_ENABLE` switches
left off (the default; scripts use a client, MCP only lists, shows and burns),
`CLIENT_MIN_VERSION` set, `AUDIT_LOG_ENABLE=true` shipped
to a SIEM, TLS with `HSTS_ENABLE=true`, and an OIDC provider with MFA.

### Forcing client updates

Vanishly's own clients send `X-Vanishly-Client: <name>/<version>`. When a
client version has a known vulnerability (CVE), the next release raises that
client's built-in minimum version (`CLIENT_MIN_VERSIONS` in
`src/downloads.js`, empty by default); the server then answers every API call
of an older one with `426 client_outdated` and the version to update to. The
operator can turn this off with `CLIENT_MIN_VERSION_BUILTIN_ENABLE=false` and
set an own minimum with `CLIENT_MIN_VERSION`
([CONFIG.md](CONFIG.md#client-versions)). Calls without the header (curl, own
code) are not affected: this keeps clients current, it is no access control.

## What Vanishly cannot protect against

- **Whoever has the full link** (and the passphrase, if set) can read the
  secret. Send link and passphrase on different channels.
- **The sender's or recipient's device.** Malware, a browser extension or a
  screenshot sees the plain text.
- **A compromised server** could deliver changed JavaScript that leaks the
  next secrets typed in. This is true of every web-based tool; run Vanishly
  on a server you trust, behind HTTPS (`HSTS_ENABLE=true`).
- **The receipt link** has no key by default and cannot open the secret.
  With `RECEIPT_SHARE_LINK_ENABLE=true` a second receipt link with the key
  is shown as well; keep that one as private as the share link.
  With `RECEIPT_ACCESS=signed-in` the status page needs a sign-in and shows
  only to the creator, the responsible people and those who opened the
  secret; with `RECEIPT_ACCESS=link` whoever has the link sees it and may
  burn the secret.
- **Weak passphrases** can be guessed offline by someone with a copy of
  Redis, by testing them against the stored check value. That alone still
  decrypts nothing without the link, and the 600,000 PBKDF2 iterations
  make every guess slow; `PASSPHRASE_MIN_LENGTH` and
  `PASSPHRASE_COMPLEXITY` enforce strong ones.
- **A view is used when the ciphertext is handed out.** If the recipient's
  browser crashes right after, the view is gone.

## Reporting a vulnerability

Please report security problems privately via
[GitHub security advisories](https://github.com/DennisPohlmann/Vanishly/security/advisories/new),
not as a public issue.
