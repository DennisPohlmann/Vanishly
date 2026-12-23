# Interfaces

## REST API

The contract is [openapi/openapi.json](../openapi/openapi.json) (OpenAPI
3.1); a running instance serves it at `/api/openapi.json` and as an API
reference ([Scalar](https://github.com/scalar/scalar)) at `/api` (for a browser; API clients get the JSON index there). All endpoints are below `/api`, take and return JSON and are
rate-limited per client IP (`429` with `Retry-After`). Without sign-in
(`AUTH_PROVIDER=none`, the default) they need no authentication: the link
is the permission. With sign-in, creating may need a signed-in user, and a
secret with recipients opens only for one of them: `401 login_required`
without a session or bearer token, `403 not_recipient` for anybody else,
on `GET /v1/secrets/{id}`, `/reveal` and `/v1/open`; neither uses a view
([CONFIG.md](CONFIG.md#sign-in-and-recipients)). Switched
off parts (`*_ENABLE`, see [CONFIG.md](CONFIG.md#switches-_enable)) answer
`404` with `"error": "endpoint_disabled"` (a wrong path: `not_found`; a known path with another method: `405
method_not_allowed` with an `Allow` header); `GET /api/v1/config` lists them under `features`. Errors look like
`{"error": "not_found", "message": "..."}`. With `CONFIRM_CHECKBOX_ENABLE=true`
a create (`/v1/secrets`, `/v1/share`) needs `"confirmed": true` (the JSON
value, not a string); otherwise `400 confirmation_required`, whose `message`
and `rule` give the rule of the form's checkbox in the language of the request:
`{"error": "confirmation_required", "message": "I confirm that this secret contains only one password: ... Send \"confirmed\": true to confirm.", "rule": "I confirm that ..."}`.

| Method and path | Purpose |
|---|---|
| `GET /api`, `GET /api/v1` | index: name, version, `api: "v1"`, docs and OpenAPI links and the endpoints switched on; a browser gets the API reference on `/api` and is sent there from `/api/v1` |
| `GET /api/v1/config` | limits and options of this server (`API_CONFIG_ENABLE`) |
| `POST /api/v1/secrets` | store a secret encrypted by the client |
| `POST /api/v1/share` | encrypt on the server and store (for scripts; off by default, `API_SERVER_CREATE_ENABLE`) |
| `POST /api/v1/open` | open a secret link, with its passphrase, on the server (for scripts; off by default, `API_SERVER_OPEN_ENABLE`) |
| `GET /api/v1/secrets/{id}` | check a secret without using a view; passphrase parameters (`API_SECRET_META_ENABLE`) |
| `POST /api/v1/secrets/{id}/reveal` | take one view, get the ciphertext |
| `GET /api/v1/receipts/{id}` | status for the sender (token scope `status`; `RECEIPT_ACCESS=signed-in`: creator, responsible, openers after sign-in; `API_RECEIPT_ENABLE`) |
| `POST /api/v1/receipts/{id}/burn` | destroy the secret now (token scope `burn`; `RECEIPT_ACCESS=signed-in`: creator and responsible only) |
| `GET /api/v1/downloads` | the command line clients of `/downloads`: `version`, per file `name`, `os`, `arch`, `platform`, `size`, `url` and `checksums` (`sha256`, `sha512`, `sha3_256`, `sha3_512`, `blake2b_512`), `checksumFiles` (their URLs), `signatures` (`repository`, `release`, `verify` command), `minVersion` and `recommendedVersion` (`DOWNLOADS_ENABLE`) |
| `GET /api/v1/me` | who is signed in (sign-in on; `API_ME_ENABLE`) |
| `GET /api/v1/me/secrets?status=&from=&to=&limit=&offset=` | the signed-in user's secrets (created by them, or for them or one of their groups, and with a session those of service accounts they own with the owner right `secrets`) from the audit stream, metadata only, same shape as `/admin/secrets` without the `ip` and `userAgent` of the views (`MY_SECRETS_ENABLE`, `AUDIT_LOG_REDIS_ENABLE`; a session or an API token of the user with the scope `status`) |
| `GET /api/v1/me/secrets/{ref}` | the status of a secret the signed-in user (or, owner right `secrets`, session only, their service account; audit `details.service`) created, by its ref from `/me/secrets`: the answer of `GET /api/v1/receipts/{id}` for its creator, without `secretPath`, and for an owner `service`, the name of the service account (`MY_SECRETS_DETAILS_ENABLE`, `MY_SECRETS_ENABLE`, `RECEIPT_ENABLE`; a session or a token with the scope `status`) |
| `POST /api/v1/me/secrets/{ref}/burn` | burns it (same rules, `BURN_ENABLE`; a token needs the scope `burn`); `409 gone` when already gone |
| `GET /api/v1/admin/secrets/{ref}` | admins: the status of any secret by its ref from `/admin/secrets`, as its creator sees it, without `secretPath`; `mayBurn` with `ADMIN_BURN_ENABLE` (burn: `POST /api/v1/admin/secrets/{ref}/burn`) (`MY_SECRETS_DETAILS_ENABLE`, `AUDIT_LOG_REDIS_ENABLE`, `RECEIPT_ENABLE`) |
| `GET /api/v1/groups?q=` | search groups for recipients (`RECIPIENTS_GROUPS`: the listed groups, with `*` the directory); `&for=responsible` for the responsible field (`RESPONSIBLE_GROUPS_FILTER`), `&for=owners` for the owners of a service account (`API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER`) |
| `GET /api/v1/people?q=` | search people for recipients (`RECIPIENTS_USER_GROUPS`, in the provider's directory): `{ people: [{ name, user, mail }] }`, put `user` into `recipients`; `&for=owners`: only addresses `API_SERVICE_ACCOUNT_OWNER_USERS_FILTER` matches |
| `GET/POST /api/v1/tokens`, `POST /api/v1/tokens/{id}/revoke` | personal API tokens (`API_TOKEN_ENABLE`; session only), see [API tokens](#api-tokens-and-admin-api) |
| `GET /api/v1/admin/audit`, `/admin/audit/verify`, `/admin/tokens` | audit log and all tokens for admins (`ADMIN_USERS`, `ADMIN_GROUPS`) |

With `AUDIT_LOG_ENABLE` every answer carries `X-Run-Id` and `X-Request-Id` (the
caller's own or a new UUID) and each action is an audit event
([Audit log](#audit-log)). With `API_TOKEN_ENABLE` scripts authenticate with
`Authorization: Bearer vnly_...`; with `API_TOKEN_REQUIRED=true` only so
(`401 token_required`). Refusals: `401 invalid_token` / `token_expired`,
`403 ip_not_allowed` / `insufficient_scope`; `403 ip_denied` when the
client IP may not create, read or use the admin area
([`*_ALLOWED_IPS` / `*_DENIED_IPS`](CONFIG.md#ip-access)); with `AUDIT_LOG_FAIL=closed`
`503 audit_unavailable` when the log cannot be written.

**Client versions.** The [clients](CLIENTS.md) send
`X-Vanishly-Client: <name>/<version>`. Below `CLIENT_MIN_VERSION`, or below
the minimum built into the release for that client name (raised for a CVE,
`CLIENT_MIN_VERSION_BUILTIN_ENABLE`), every API call answers `426 {"error": "client_outdated", "minVersion": "3.1.0",
"downloadUrl": "<BASE_URL>/downloads", ...}`; below
`CLIENT_RECOMMENDED_VERSION` the answer has
`X-Vanishly-Client-Recommended: <version>`
([CONFIG.md](CONFIG.md#client-versions)). Without the header nothing
applies, except that with `API_CREATE_ENABLE=vanishly` (the default)
`POST /api/v1/secrets` answers `403 client_required` to requests without it
that do not come from the server's own form.

Download pages (not part of the API, `DOWNLOADS_ENABLE`): `GET /downloads`
(the page), `GET /downloads/<file>` (a binary as attachment), and the
checksum files `GET /downloads/SHA256SUMS`, `SHA512SUMS`, `SHA3-256SUMS`,
`SHA3-512SUMS`, `B2SUMS` (`text/plain`, format of `sha256sum -c`).

Pages of the sign-in (not part of the API): `GET /auth/login?return=/s/<id>`,
`GET /auth/callback` (the provider's redirect), `POST /auth/logout`,
`POST /auth/alive` (`AUTH_SESSION_IDLE`: the page reports use without a
request; `204` signed in, `401` not). With
`AUTH_PROVIDER=local`: `GET /auth/login` shows the form, `POST /auth/login`
(form fields `user`, `password`, `return`), `GET`/`POST /settings/password`
(`current`, `password`, `repeat`); both posts only from this origin.

### Examples

The [clients](CLIENTS.md) do the encryption themselves. With curl only,
the server has to encrypt: `/v1/share` and `/v1/open` need
`API_SERVER_CREATE_ENABLE=true` and `API_SERVER_OPEN_ENABLE=true`.

```bash
# Server-side encryption: returns shareUrl with the key and receiptUrl
# (with the key only when RECEIPT_SHARE_LINK_ENABLE=true).
curl -s -X POST https://ots.example.com/api/v1/share \
  -H 'Content-Type: application/json' \
  -d '{"secret":"s3cret","passphrase":"optional","ttl":86400,"views":1}'

# Open a link from a script (also one made in the web form), with its passphrase.
# Uses one view; the server decrypts and forgets link and passphrase.
curl -s -X POST https://ots.example.com/api/v1/open \
  -H 'Content-Type: application/json' \
  -d '{"link":"https://ots.example.com/s/<id>#<key>","passphrase":"optional"}'
# -> {"secret":"s3cret","viewsLeft":0}

# With sign-in and AUTH_API_AUDIENCE: a token of your provider, and recipients.
curl -s -X POST https://ots.example.com/api/v1/share \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"secret":"s3cret","recipients":["bob@example.com"],"recipientGroups":["<group id>"]}'

# The same with responsible people (RESPONSIBLE_MODE): they may see the status
# and burn it (RECEIPT_ACCESS=signed-in).
curl -s -X POST https://ots.example.com/api/v1/share \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"secret":"s3cret","recipients":["bob@example.com"],"responsibleGroups":["<group id>"]}'

# Status and burn with the receipt id from the answer (with
# RECEIPT_ACCESS=signed-in also with the token of an allowed person)
curl -s https://ots.example.com/api/v1/receipts/<receiptId>
curl -s -X POST https://ots.example.com/api/v1/receipts/<receiptId>/burn
```

For end-to-end encryption from your own code use the functions of
`public/js/vanishly-crypto.js` (works in browsers and Node.js 20+):

```js
import { encryptSecret, decryptSecret, unlockKey, verifierFor } from './public/js/vanishly-crypto.js';

const { key, payload } = await encryptSecret('s3cret', 'optional passphrase');
const res = await fetch('https://ots.example.com/api/v1/secrets', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ...payload, ttl: 3600, views: 1 }),
}).then((r) => r.json());
const link = `https://ots.example.com${res.secretPath}#${key}`;
```

### Versioning

The API has one version, `v1` (the `/api/v1` prefix, `"api": "v1"` in the
index). Within `v1` changes are only additive: new endpoints, new optional
request fields, new answer fields and new error codes. Clients ignore
fields they do not know and must not depend on the order of fields.
A breaking change (an endpoint or field removed or renamed, a type or
meaning changed, an optional field made required) comes only with a new
prefix, `/api/v2`; `v1` is then still served for at least one more major
release. An operation that is going away is marked `deprecated` in the
OpenAPI document and answers with a `Deprecation` header (RFC 9745), and
with `Sunset` (RFC 8594) once the date is set; the release notes
(`CHANGELOG.md`, GitHub releases) say so. The endpoints available on one
server also depend on its switches (`*_ENABLE`); `/api/v1` and
`/api/openapi.json` list exactly those.

## MCP and OAuth endpoints

Outside `/api` and not in the OpenAPI document; what they do and how to
set them up: [CONFIG.md](CONFIG.md#mcp-server). The `/.well-known/oauth-*`
and `/oauth/*` endpoints exist only with `MCP_OAUTH_ENABLE`; `/oauth/*` has its
own rate limit (`RATE_LIMIT_READ`, bucket `oauth`).

| Method and path | Purpose |
|---|---|
| `POST /mcp` | MCP server (`MCP_ENABLE`): one JSON-RPC message per request, answered as JSON (Streamable HTTP without sessions); tools `create_secret` (`MCP_SERVER_CREATE_ENABLE`), `open_secret` (`MCP_SERVER_OPEN_ENABLE`), `list_my_secrets` (comments as `creatorComment`) and `burn_my_secret` (sign-in, `MY_SECRETS_ENABLE`, `MY_SECRETS_DETAILS_ENABLE`), `get_secret_status`, `burn_secret`. `burn_secret` and `burn_my_secret` always ask first in the same way (2026-07-28 only; `message`: the burn question with the ref or receipt id), and so does `open_secret` since 6.0 (`message`: the open question with the id of the secret that `/v1/open` takes, never its key; a link that is no full secret link gets the tool error `invalid_link` before the question). With `CONFIRM_CHECKBOX_ENABLE=true` `create_secret` (2026-07-28 only) answers first with `resultType: "input_required"` and `inputRequests.confirm`, an `elicitation/create` in form mode (`message`: warnings by kind and the rule; schema `{"confirm": boolean}`); the client retries with `params.inputResponses.confirm` = `{"action": "accept", "content": {"confirm": true}}`, then the server sends `"confirmed": true` to the API. The tool has no `confirmed` argument; tool errors `confirmation_declined` (decline, cancel) and `confirmation_unavailable` (older protocol or no elicitation in form mode). Switched off: `404` with a JSON-RPC error. With `MCP_OAUTH_ENABLE` and no valid token: `401` with `WWW-Authenticate: Bearer resource_metadata="<BASE_URL>/.well-known/oauth-protected-resource/mcp", scope="create status"`; a tool without the token's scope: `403` with `error="insufficient_scope"` and JSON-RPC `-32001`. Versions `MCP_PROTOCOL_VERSIONS`; errors: `-32020` missing or differing `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` header, `-32022` unsupported version (`data.supported`, `data.requested`), `-32602` bad params or missing `_meta` (2026-07-28), `-32600` bad message or an `id` that is not a string or integer, all with `400`; `-32601` unknown method (`404` with 2026-07-28); `GET`/`DELETE` `405`. Own rate limit counter (bucket `mcp`) |
| `GET /.well-known/oauth-protected-resource`, `.../oauth-protected-resource/mcp` | protected resource metadata (RFC 9728): `resource` `<BASE_URL>/mcp`, this server as authorization server, the scopes |
| `GET /.well-known/oauth-authorization-server` | authorization server metadata (RFC 8414): the endpoints below, `code` with PKCE `S256`, public clients only (`none`) |
| `POST /oauth/register` | dynamic client registration (RFC 7591): `redirect_uris` (1 to 5 loopback URIs), `client_name`, `application_type` only `native` (or left out) → `201` with a signed `client_id` (nothing is stored) |
| `GET /oauth/authorize` | starts the sign-in: `client_id`, `redirect_uri`, `response_type=code`, `code_challenge` + `code_challenge_method=S256`, `state`, `scope`, optional `resource`; sends the browser to `/oauth/<id>` |
| `GET/POST /oauth/<id>` | sign-in if needed, the consent page "Allow access"; allow or deny, then back to the client's `redirect_uri` with `code` (or `error`), `state` and `iss` |
| `POST /oauth/token` | `grant_type=authorization_code`, `code`, `client_id`, `redirect_uri`, `code_verifier` (form-encoded), optional `resource` (must be `<BASE_URL>/mcp`, else `invalid_target`) → `{access_token, token_type: "Bearer", expires_in, scope}`; the access token is a personal API token (`vnly_...`) valid only at `/mcp` (audience `mcp`), lifetime `MCP_OAUTH_TOKEN_EXPIRY`, scopes `create`/`status` at most, no refresh token |

## Crypto format v1

| Part | Definition |
|---|---|
| key | 32 random bytes, base64url (43 characters), only in the URL fragment |
| salt | 16 random bytes |
| pk | without passphrase: empty; with passphrase: PBKDF2-HMAC-SHA256(passphrase, salt, iterations = 600000, 32 bytes) |
| encryption key | HKDF-SHA256(ikm = key ‖ pk, salt, info = `vanishly v1 enc`), AES-256 |
| verifier | HKDF-SHA256(ikm = pk, salt, info = `vanishly v1 auth`, 32 bytes); the server stores SHA-256(verifier) |
| ciphertext | AES-256-GCM(encryption key, iv = 12 random bytes, aad = `vanishly v1`), with the 16-byte tag |

All binary values are base64url without padding. The server has the
ciphertext and the verifier hash but never the key; the verifier cannot
decrypt anything without the key. `clients/testvectors.json` has test
vectors (made from `public/js/vanishly-crypto.js`) that every client
library checks.

## Redis keys

All keys start with `REDIS_PREFIX` (default `vanishly:`).

| Key | Type | Content | Lifetime |
|---|---|---|---|
| `s:<id>` | hash | `ct`, `iv`, `salt`, `it`, `vh` (verifier hash), `views` left, `attempts`, `rid`, `created`, `expires`, `to` (recipients as HMAC-SHA256 with `AUTH_SECRET`, only when restricted) | until expiry, last view or burn |
| `r:<rid>` | hash | `sid`, `created`, `expires`, `maxViews`, `viewsLeft`, `state`, `pass`, `burned`, `rc` (number of recipients), `cm` (the comment, `AUDIT_COMMENT_MODE`), with `RECEIPT_ACCESS=signed-in` `cr` (creator), `rs` (responsible, HMAC-SHA256 like `to`) and `who` (names and addresses of creator, responsible and recipients, to show; the full names of responsible people and recipients only as far as the people search knows them) | expiry + `RECEIPT_KEEP` |
| `r:<rid>:o` | set | HMACs of who opened the secret signed in (`RECEIPT_ACCESS=signed-in`: they may see the status) | like `r:<rid>` |
| `r:<rid>:v` | list | view times (ms); with `RECEIPT_SHOW_VIEWER` and `RECEIPT_ACCESS=signed-in` `time<TAB>name<TAB>address` of the signed-in viewer (only the chosen fields) | like the receipt |
| `sess:<hash>` | hash | a sign-in: `name`, `user`, `mail` (only with `ENTRA_SHOW_ADDRESS=mail` and a mail address other than `user`), `ids` (the recipient hashes of the user's addresses and groups), `sub`/`gr` (the provider's subject and the user's groups as JSON, for API tokens), `created`, with `AUTH_SESSION_IDLE` `seen` (the last request; the key then expires 5 minutes after the idle limit, at the latest with `AUTH_SESSION_TTL`), with `AUTH_LOGOUT=provider` `it` (the ID token, only sent back to the provider as `id_token_hint` at sign-out); the key is the SHA-256 of the cookie | `AUTH_SESSION_TTL` |
| `mail:<user>` | string | `ENTRA_SHOW_ADDRESS=mail`: the mail address of the sign-in name `<user>` from its last sign-in, so lists that keep sign-in names (token owners, secret creators and openers, service account creators) show it | 400 days, renewed at sign-in |
| `oidc:<state>` | hash | a sign-in in progress: PKCE verifier, nonce, return path; the callback also needs the `state` in the cookie `vanishly-login` (`__Secure-vanishly-login` behind HTTPS, then also `__Host-vanishly-login-bind` with an HMAC of it, which a sibling subdomain cannot set) of the browser that started it | 10 minutes, used once |
| `oauth:req:<id>` | hash | an MCP client's sign-in in progress (`MCP_OAUTH_ENABLE`): `c` (client id), `r` (redirect URI), `ch` (PKCE challenge), `st` (state), `sc` (scopes asked) | 10 minutes, used once |
| `oauth:code:<sha256>` | hash | an authorization code (only its SHA-256 as key): `u`, `n`, `ids` (the person), `sub`, `g` (sign-in subject and groups, so the token checks the directory again), `c`, `r`, `ch`, `sc` (scopes granted) | 1 minute, used once |
| `rl:<bucket>:<hash>` | string | request counter per client IP (buckets `create`, `read`, `mcp`, with sign-in `auth`, `all` and `oauth`); the IP is stored only as a truncated HMAC-SHA256 with `RATE_LIMIT_KEY` | `RATE_LIMIT_WINDOW` |
| `rl:tok:<hash>` | string | calls of one API token (`API_TOKEN_RATE_LIMIT`) | `RATE_LIMIT_WINDOW` |
| `tok:<id>` | hash | an API token: `h` (HMAC-SHA256 of the token with a key derived from `AUTH_SECRET`, never the token), `own`/`nm` (owner address and name; `svc:<name>` for a service account), `svc` (the service account), `ids` (the owner's recipient hashes, renewed at each sign-in), `sub`/`uids` (the provider's subject and the hashes without the groups: with a directory the groups are checked again on use), `name`, `created`, `expires`, `ips`, `scopes`, `v` (`2`; without it `status` also means `burn`), `aud` (`mcp`: a token from `MCP_OAUTH_ENABLE`, valid only at `/mcp`; empty: everywhere), `used`, `revoked`, `by` | until 30 days after expiry or revocation; without expiry kept |
| `tokpol:<hash>` | hash | token permissions of a user or group (`API_TOKEN_ADMIN_POLICY_ENABLE`): `type`, `subject` (address or group), `scopes`, `max`, `by`, `at`, `v` (as for `tok:<id>`); the hash is the recipient hash of the address or group | kept |
| `tokpol:all` | set | the hashes of all token permissions | kept |
| `svc:<name>` | hash | a service account: `name`, `desc`, `own` (owners' sign-in addresses, space-separated), `owng` (owner groups, one per line), `orights` (what they may do: `issue`, `rotate`, `revoke`, `edit`, `secrets`; missing on accounts from before 5.1: all), `ips` (default networks), `on`, `max`, `created`, `by` (creator: address, or `svc:<name>`), `byn` (creator's name; missing on accounts from before 5.2), `updated` | kept |
| `svc:all` | set | the names of all service accounts | kept |
| `svc:own:<hash>` | set | the names of the service accounts a person or group owns (`<hash>`: the recipient hash of the address or group) | kept |
| `luser:<address>` | hash | a local account (`AUTH_PROVIDER=local`): `user`, `name`, `pw` (`scrypt$N$r$p$salt$hash`, never the password), `role` (`admin`/`user`), `groups` (one per line), `off`, `created`, `updated`, `sv` (session version: a new password or disabling changes it and ends the sessions) | kept |
| `lock:user:<sha256>` | string | an admin token is changing this local account (`API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false`); key: SHA-256 of the address | 15 seconds, deleted when done |
| `luser:all` | set | the addresses of all local accounts | kept |
| `rl:login:<hash>` | string | failed sign-ins of a local account in this window (HMAC of the address, `LOCAL_LOGIN_ATTEMPTS`) | the window |
| `tok:u:<hash>`, `tok:all` | set | token ids of a user (HMAC of the address) and of all users | as long as the tokens |
| `audit` | stream | `AUDIT_LOG_REDIS_ENABLE`: field `e`, the audit event as written | kept (`AUDIT_LOG_REDIS_MAXLEN` trims) |
| `audit:head:<instance>` | string | `{"seq":n,"hash":"..."}`: the chain head of an instance, to continue after a restart | kept |

A view is taken by one Lua script (`EXISTS`, verifier compare with
`HINCRBY attempts` and `DEL` at the limit, `HINCRBY views -1`, `DEL` at zero,
receipt update), so parallel requests cannot read a one-view secret twice or
guess more often than `PASSPHRASE_ATTEMPTS`.

## Audit log

`AUDIT_LOG_ENABLE=true` (settings: [CONFIG.md](CONFIG.md#audit-log-audit_log-audit_comment)).
One JSON object per event, one per line (`AUDIT_LOG_PRETTY=true`: indented),
in UTF-8, keys in a fixed order, empty values left out, times in ISO 8601
UTC with milliseconds.

### Events

| Type | When | Outcome |
|---|---|---|
| `system.startup`, `system.shutdown` | start (with the settings that shape the log), stop | success |
| `audit.checkpoint` | every `AUDIT_LOG_CHECKPOINT` events: `details.head_seq`, `head_hash` | success |
| `secret.created` | a secret was stored: creator, recipients (addresses, groups), responsible, comment, `details` (`encrypted` browser/server, `ttl_s`, `expires`, `max_views`, `passphrase` yes/no, `restricted`, `size` bucket) | success |
| `secret.revealed` | a view was handed out (`details.via` browser/server, `views_left`) | success |
| `secret.reveal_denied` | `login_required`, `not_recipient`, `bad_passphrase` (`attempts_left`), `not_found` | denied |
| `secret.burned` | `reason`: `manual` (status page), `admin` (an admin, `details.admin`; `ADMIN_BURN_ENABLE`) or `passphrase_attempts` | success |
| `secret.burn_denied`, `receipt.viewed`, `receipt.denied` | the status page | success / denied |
| `auth.login`, `auth.logout`, `auth.failed` | sign-in; with `AUTH_PROVIDER=local` `auth.failed` has `reason` `bad_credentials`, `disabled`, `locked` or `wrong_password` (and `details.user` only when the account exists) | success / denied |
| `auth.password_changed` | a local account changed its own password | success |
| `admin.user_created`, `admin.user_changed` (old, new), `admin.user_disabled`, `admin.user_enabled`, `admin.user_password_reset`, `admin.user_deleted` | local accounts (`AUTH_PROVIDER=local`); the first admin as `admin.user_created` by `system` with `reason` `bootstrap`. Never a password | success |
| `api.token_created`, `api.token_revoked`, `api.token_create_denied` | the API token page (`details.token` id and name, `expires`, `networks`, `scopes`); denied with `reason` `not_enabled` (API_TOKEN_USERS/GROUPS) or `limit_reached` (`details.active`, `details.max`); a token an MCP client got by signing in (`MCP_OAUTH_ENABLE`) has `details.via` `oauth` and `details.client` (its name), with the person as actor | success / denied |
| `api.token_used` | every call with a token, with `http.response.status_code` and the error `reason` | success / denied / error |
| `api.token_audience_denied` | a token bound to `/mcp` (`MCP_OAUTH_ENABLE`) used on the API; `details.audience` | denied |
| `mcp.tool_called` | every MCP `tools/call`: `details.tool`, `scope`, `method`, `request_id`, `protocol_version`, `client` (name, version from `clientInfo`); `reason` on refusals (`unknown_tool`, `invalid_arguments`, `invalid_receipt`, `insufficient_scope`, `confirmation_declined`, `confirmation_unavailable`, the API's error code), route `/mcp`; with `CONFIRM_CHECKBOX_ENABLE` and on every burn `details.confirmation` `requested` (for `create_secret` with `details.warned`: whether the question warned about access data; not which, nothing of the content) or `accepted`. The API call it makes has its own events | success / denied / error |
| `mcp.request`, `mcp.request_denied` | any other MCP method (`initialize`, `server/discover`, `tools/list`, ...); refused messages with `reason` `origin_not_allowed`, `header_mismatch`, `unsupported_protocol_version`, `invalid_params`, `invalid_request`, `invalid_request_id` and the HTTP status; `mcp.request` with `reason` `unknown_method` | success / denied |
| `api.token_denied`, `api.token_expired`, `api.ip_denied` | refused token (`reason`: unknown, revoked, malformed; expired; other address, with the allowed networks) | denied |
| `api.scope_denied` | a token call outside its scopes; `reason` `not_granted` (the token lacks it) or `policy` (the owner's policy took it away), `details.scope` | denied |
| `admin.token_policy_changed`, `admin.token_policy_deleted` | token permissions of a user or group (`details.subject_type`, `subject`, `old`, `new`) | success |
| `api.denied`, `api.request_denied` | `API_TOKEN_REQUIRED` without a token; any other 401/403/429 of the API | denied |
| `admin.audit_viewed`, `admin.audit_exported`, `admin.audit_verified`, `admin.secrets_viewed`, `admin.tokens_listed`, `admin.token_revoked`, `admin.denied` | the admin interface and API | success / denied |
| `admin.service_created`, `admin.service_changed` (old, new), `admin.service_deleted`, `admin.service_token_issued`, `admin.service_token_rotated` | service accounts | success |
| `owner.service_changed` (old, new), `owner.service_token_issued`, `owner.service_token_rotated`, `owner.token_revoked` | an owner manages their service account ("My service accounts") | success |
| `owner.denied` | not an owner of that service account (or no such one), or owners may not do that | denied (`not_owner`, `right_not_granted`) |

Not logged: a secret that expires unopened (Redis drops it; its receipt
shows `expired`).

### Formats

| Content | `ecs` (default) | `otel` | `plain` |
|---|---|---|---|
| time | `@timestamp` | `Timestamp`, `ObservedTimestamp` | `ts` |
| event | `event.action`, `event.id`, `event.category`, `event.type`, `event.outcome` (success/failure), `event.reason`, `vanishly.event.outcome` (success/denied/error) | `Attributes["event.name"]` = `vanishly.<type>`, `vanishly.event.*` | `type`, `id`, `outcome`, `reason` |
| level | `log.level` (info, warn, error) | `SeverityText`, `SeverityNumber` (9, 13, 17) | from `outcome` |
| text | `message` | `Body` | `message` |
| actor | `user.id`/`user.name` (sign-in address), `user.email` (Entra: the mail address where it differs, else the sign-in address), `user.full_name`, `vanishly.actor.type`, `.token`, `.on_behalf_of`, `labels.token_name` | `user.*`, `vanishly.actor.*` | `actor` |
| for whom | `vanishly.recipients`, `vanishly.responsible` (`users`, `groups`, `names`: the full name of each of `users`, "" unknown, only when one is known), `related.user` | `vanishly.recipients.*`, `vanishly.responsible.*` | `recipients`, `responsible` |
| secret | `vanishly.secret.ref`, `.receipt_ref` (HMACs) | `vanishly.secret.*` | `secret` |
| request | `source.ip`, `user_agent.original`, `http.request.method`, `http.request.id` (run id), `url.path` (route, no ids), `http.response.status_code`, `trace.id`, `labels.run_id` | `client.address`, `user_agent.original`, `http.request.method`, `http.route`, `http.response.status_code`, `TraceId`, `SpanId`, `vanishly.run_id` | `source`, `http`, `run_id`, `trace_id` |
| service | `service.name`, `.version`, `.node.name` | `Resource["service.*"]` | `service` |
| chain | `vanishly.audit.{schema,seq,instance,prev_hash,hash,sig}` | `Attributes["vanishly.audit.*"]` | `audit.*` |

The OTLP exporter (`AUDIT_LOG_OTLP_URL`) sends the same events as OTLP/JSON
`resourceLogs` (attributes flattened, `traceId` from `traceparent`); syslog
(`AUDIT_LOG_SYSLOG`) as RFC 5424 with the event JSON as message, MSGID the
event type; the webhook the event (Splunk: `{"time", "host", "source",
"sourcetype": "_json", "event"}`).

### Hash chain and verify

```
hash = SHA-256( canonical JSON of the event without hash and sig )   # keys sorted, no spaces
sig  = HMAC-SHA256( AUDIT_LOG_HMAC_KEY, hash )                         # optional
prev_hash of the first event of an instance = 64 × "0", seq = 1
```

```sh
npm run audit:verify -- /var/log/vanishly/audit.jsonl [--key-file key] [--json] [--expect-head vanishly-0=<hash>]
# /var/log/vanishly/audit.jsonl: OK - 1532 events, signatures checked
#   instance vanishly-0: seq 1..1532 (1532 events, 1532 signed), head 3c1e...
```

Exit 0: intact; 1: changed, missing, inserted or moved events (line and
reason listed); 2: usage or read error. The check works for every format
and for files with several instances. The admin page runs the same check
("Check the hash chain") on `AUDIT_LOG_FILE`.

What it proves and what not: without the HMAC key an attacker with write
access could rewrite the whole file from the changed event on; with
`AUDIT_LOG_HMAC_KEY` (kept away from where the log is stored) that fails
the signature check. Removing events at the end is only visible against a
copy elsewhere (stdout shipping, syslog, OTLP, Redis, a checkpoint) and
`--expect-head`.

## API tokens and admin API

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/tokens` | session | own tokens, `active` (how many count against the limit), the choices (lifetimes, scopes, IP binding, `maxPerUser`), `yourIp` |
| `POST /api/v1/tokens` | session | `{name, expires, ips, scopes}` → `201 {token, ...}` (token shown once) |
| `POST /api/v1/tokens/{id}/revoke` | session | revoke an own token |
| `GET /api/v1/service-accounts` | session | "My service accounts" (`API_SERVICE_ACCOUNT_OWNERS_ENABLE`): the service accounts you own (by address in `owners` or as a member of one of its `ownerGroups`, set by an admin), each with `rights` (what you may do: its `ownerRights` within `API_SERVICE_ACCOUNT_OWNER_RIGHTS`) |
| `POST /api/v1/service-accounts/{name}` | owner session | change `{note, ips}` (`note`: a note on the service account; `description`, its name before 5.2, is still read and returned); owners, limit, state and deletion stay with admins |
| `GET/POST /api/v1/service-accounts/{name}/tokens` | owner session | its tokens; issue `{name, scopes, expires, ips}` (never the scope `admin`) |
| `POST /api/v1/service-accounts/{name}/tokens/{id}/rotate`, `.../{id}/revoke` | owner session | rotate (`graceSeconds`) or revoke one of its tokens; others (also for a name that does not exist) get `403 not_owner`, admins may use any; without the right (`issue`, `rotate`, `revoke`, `edit`) `403 right_not_granted` |
| `GET /api/v1/admin/tokens`, `POST /api/v1/admin/tokens/{id}/revoke` | admin session | all tokens |
| `GET/POST /api/v1/admin/token-policies` | admin session | token permissions per user and group (`API_TOKEN_ADMIN_POLICY_ENABLE`) |
| `GET /api/v1/admin/audit?type=&outcome=&actor=&recipient=&runId=&q=&from=&to=&limit=&offset=&format=json\|csv\|jsonl` | admin session | the audit log, newest first, one page (`offset`, `limit`; the answer has `total`, all that match); CSV cells that start with `= + - @` are prefixed with `'`; the last CSV column is `user_agent` |
| `GET /api/v1/admin/audit/verify` | admin session | the chain check of `AUDIT_LOG_FILE` |

A token never manages tokens. Calls with a token:
`Authorization: Bearer vnly_<id>_<secret>`; optional headers `X-Run-Id`
(or `X-Request-Id`), `X-Audit-Comment` (UTF-8 percent-encoded or ASCII),
`X-On-Behalf-Of`, `traceparent`.

## Admin API

Every admin function is also an API (`/api/v1/admin/...`, in
[openapi.json](../openapi/openapi.json), tag `admin`). Callers: a signed-in
admin (session), or a service account's token with the scope `admin`
(`API_ADMIN_TOKEN_ENABLE=true`; from its networks, with `X-Audit-Comment` unless
`API_ADMIN_COMMENT=optional`). Personal tokens, service accounts without
`admin` and other sessions get `403` on every admin route (logged as
`api.scope_denied`). Every call is in the audit log with the admin or the
service account and token, the comment and the run id.

**Scope `services`** (for pipelines that create service accounts): a token
with it reaches only the service accounts part, `GET/POST /admin/service-accounts`,
`POST /admin/service-accounts/{name}`, `GET/POST .../{name}/tokens`,
`.../tokens/{id}/rotate` and `POST /admin/tokens/{id}/revoke` for service
accounts' tokens. It issues only `create`, `read`, `status` and `burn`
(`admin` or `services`: `403 admin_scope_not_allowed`), cannot delete, and
never touches a service account that holds an active `admin` or `services`
token, itself included (`403 privileged_service`, logged as
`api.scope_denied`). Every other admin route: `403 insufficient_scope`. Only a
signed-in admin gives it (also not an admin token); like `admin` it needs
`API_ADMIN_TOKEN_ENABLE`, networks (`API_ADMIN_TOKEN_REQUIRE_IP`), a comment and
lives at most `API_ADMIN_TOKEN_MAX_EXPIRY`; it is renewed by an admin, as it
cannot rotate itself.

| Endpoint | What |
|---|---|
| `GET /admin/status` | what is on, Redis persistence, warnings |
| `GET /admin/audit`, `GET /admin/audit/verify` | audit log (filter, `format=csv\|jsonl`), chain check |
| `GET /admin/secrets?creator=&recipient=&status=&from=&to=&limit=&offset=` | secrets overview from the audit stream (metadata only; `AUDIT_LOG_REDIS_ENABLE`), one page (`offset`, `limit`; `count` on this page, `total` all that match); each view with `at`, `by`, `name`, `via` (browser, api, token), `ip` and `userAgent` (as `AUDIT_LOG_IP`/`AUDIT_LOG_USER_AGENT` record them) |
| `POST /admin/secrets/{ref}/burn` | burn a secret by its `ref` from the overview (`ADMIN_BURN_ENABLE`, `BURN_ENABLE`): `200 {state: "burned"}`, `409 gone` (already opened, expired or burned), `404` unknown |
| `GET /admin/tokens`, `POST /admin/tokens/{id}/revoke` | all tokens |
| `GET /admin/users`, `POST /admin/users` | `AUTH_PROVIDER=local`: the accounts (no hashes), `me` (the caller's own address), `minPasswordLength`; create `{user, password, name, role, groups, disabled}` |
| `POST /admin/users/{user}`, `POST /admin/users/{user}/password`, `POST /admin/users/{user}/delete` | change `{name, role, groups, disabled}` (disabling ends the sessions and revokes the tokens), reset the password `{password}`, delete; `409 last_admin` for the last active admin, `409 self` for your own account |
| `GET /admin/service-accounts`, `POST /admin/service-accounts` | service accounts; create `{name, note, owners, ownerGroups, ownerRights, ips, enabled, max}` (`note`: a note on the service account, at most 200 characters; `description`, its name before 5.2, is still read and returned, `note` wins; `owners`: sign-in addresses; `ownerGroups`: groups whose members are owners; which of the two `API_SERVICE_ACCOUNT_OWNER_TYPES` allows, else `400 owner_type_not_allowed`; addresses or groups outside `API_SERVICE_ACCOUNT_OWNER_USERS_FILTER` / `API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER`: `400 owner_not_allowed`; `ownerRights`: what they may do, `issue`, `rotate`, `revoke`, `edit`, `secrets`, default `API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS`; with `API_SERVICE_ACCOUNT_OWNERS_ENABLE=false` ignored; `max`: how many of its tokens may be active, that is neither revoked nor expired, at the same time, checked when one is issued, `0` no limit, `null` the server default `API_TOKEN_MAX_PER_USER`, which the list returns as `maxPerUser`; `enabled: false` revokes its tokens, they do not come back when it is enabled again) |
| `POST /admin/service-accounts/{name}`, `POST /admin/service-accounts/{name}/delete` | change (also `enabled: false`: revokes its tokens), delete |
| `GET/POST /admin/service-accounts/{name}/tokens` | its tokens; issue `{name, scopes, expires, ips}` (scopes `create`, `read`, `status`, `burn`, `admin`, `services`) |
| `POST /admin/service-accounts/{name}/tokens/{id}/rotate` | new token with the same settings; `graceSeconds` (0 to 604800) keeps the old one that long |
| `GET/POST /admin/token-policies` | token permissions per user and group |

```sh
curl -s https://ots.example.com/api/v1/admin/secrets?status=opened \
  -H "Authorization: Bearer vnly_..." -H "X-Audit-Comment: weekly review" -H "X-Run-Id: review-42"
```
