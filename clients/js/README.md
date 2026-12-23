# vanishly (JavaScript / TypeScript)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets, for browsers, Node.js 20+, Deno and Bun (Web Crypto, `fetch`, no
dependencies; types included).

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

```bash
npm install vanishly
```

```js
import { Client } from 'vanishly';

const c = new Client('https://ots.example.com', { token: undefined }); // vnly_... with sign-in
const res = await c.create('s3cret', '', { ttl: 3600, views: 1 });
console.log(res.shareUrl, res.receiptUrl);
const { secret, viewsLeft } = await c.open(res.shareUrl);
```

## The client

```js
new Client(baseUrl, { token, runId, comment, onBehalfOf, clientName, fetch })
```

- `baseUrl`: the server, `https://...` or `http://...`.
- `token`: a personal API token (`vnly_...`) or a token of the sign-in
  provider; sent as `Authorization: Bearer`.
- `runId`, `comment`, `onBehalfOf`: go with every request as `X-Run-Id`,
  `X-Audit-Comment`, `X-On-Behalf-Of` into the audit log.
- `fetch`: your own `fetch` (for timeouts, proxies or tests); the global
  one otherwise.
- `c.recommendedVersion`: set when the server recommends a newer client.

All methods are `async`.

## Encrypt here, open here

- `create(secret, passphrase = '', options)`: encrypts here and stores the
  secret (`POST /api/v1/secrets`). Returns the server's answer (`id`,
  `receiptId`, `secretPath`, `receiptPath`, `expires`, `views`, ...) plus
  `shareUrl` (for the recipient) and `receiptUrl` (status link without the
  key, `null` when receipts are off). Options: `ttl` (seconds), `views`,
  `confirmed`, `recipients`, `recipientGroups`,
  `recipientServiceAccounts`, `responsible`, `responsibleGroups`,
  `responsibleServiceAccounts`, `comment`; an unknown option throws a
  `TypeError`.
- `open(link, passphrase = '')`: takes one view and decrypts here. Returns
  `{ secret, viewsLeft }`. The link must belong to this client's server.
- `parseLink(link)`: splits `https://host/s/<id>#<key>` into
  `{ base, id, key }`.

## One method per endpoint

All return the JSON answer; paths are below `/api`.

| Method | Endpoint |
|---|---|
| `index()`, `config()`, `downloads()` | `GET /v1`, `/v1/config`, `/v1/downloads` |
| `createSecret(payload)` | `POST /v1/secrets` (payload from `encryptSecret` plus options) |
| `share(secret, passphrase, options)` | `POST /v1/share`: the server encrypts and sees the secret |
| `openOnServer(link, passphrase)` | `POST /v1/open`: the server decrypts and sees the secret |
| `secretMeta(id)` | `GET /v1/secrets/{id}`: state without using a view |
| `reveal(id, verifier)` | `POST /v1/secrets/{id}/reveal`: takes one view, returns the ciphertext |
| `receipt(id)`, `burn(id)` | `GET /v1/receipts/{id}`, `POST .../burn` |
| `me()` | `GET /v1/me` |
| `mySecrets(filters)`, `mySecret(ref)`, `burnMySecret(ref)` | `/v1/me/secrets` (filters `status`, `from`, `to`, `limit`) |
| `groups(q)`, `people(q)` | search for recipients |
| `tokens()`, `createToken(body)`, `revokeToken(id)` | `/v1/tokens` (`name`, `expires`, `ips`, `scopes`) |

For admins (or service accounts' tokens with the scope `admin`):

| Method | Endpoint |
|---|---|
| `adminStatus()` | `GET /v1/admin/status` |
| `adminTokens()`, `adminRevokeToken(id)` | `/v1/admin/tokens` |
| `audit(filters)` | `GET /v1/admin/audit`; `format: 'csv'` or `'jsonl'` returns text |
| `auditVerify()` | `GET /v1/admin/audit/verify` |
| `tokenPolicies()`, `setTokenPolicy(body)` | `/v1/admin/token-policies` |
| `adminSecrets(filters)`, `adminSecret(ref)`, `adminBurn(ref)` | `/v1/admin/secrets` |
| `serviceAccounts()`, `createServiceAccount(body)`, `changeServiceAccount(name, body)`, `deleteServiceAccount(name)` | service accounts |
| `serviceAccountTokens(name)`, `issueServiceAccountToken(name, body)`, `rotateServiceAccountToken(name, id, body)` | their tokens |
| `users()`, `createUser(body)`, `changeUser(user, body)`, `resetUserPassword(user, body)`, `deleteUser(user)` | local users |

The fields of every body and filter are in the
[library reference](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#fields-and-filters).

`request(method, path, body, query, { raw })` calls any other endpoint,
e.g. `c.request('GET', '/v1/config')`; `raw: true` returns the text.

## Errors

- `ApiError`: an answer other than 2xx, with `status` (HTTP status),
  `error` (the API's code, e.g. `not_found`) and `body` (the whole JSON
  answer); `message` is `<status> <error>: <message>`.
- Decrypting with a wrong key or passphrase throws the Web Crypto error
  (`OperationError`).
- `Error`: not a secret link, a link of another server, or a wrong server
  URL.

## The crypto alone

```js
import { encryptSecret, decryptSecret, unlockKey, verifierFor } from 'vanishly/crypto';

const { key, payload } = await encryptSecret('s3cret', 'passphrase'); // key for the link's #, payload for createSecret
const pk = await unlockKey('passphrase', payload);
console.log(await decryptSecret(payload, key, pk));
```

`unlockKey(passphrase, { salt, iterations })` and `verifierFor(pk, { salt })`
take the secret's metadata; `toB64url`, `fromB64url` and `randomBytes`
are exported too. The format is the same in every Vanishly client
(crypto format v1).
