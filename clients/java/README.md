# vanishly (Java)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets, for Java 17+, without dependencies (`java.net.http`, JCE).

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

```xml
<dependency>
  <groupId>io.github.dennispohlmann</groupId>
  <artifactId>vanishly</artifactId>
  <version>6.0.0</version>
</dependency>
```

```java
import io.github.dennispohlmann.vanishly.Client;
import java.util.Map;

var c = new Client("https://ots.example.com", null); // token vnly_... with sign-in
var res = c.create("s3cret", "", Map.of("ttl", 3600, "views", 1));
System.out.println(res.get("shareUrl") + " " + res.get("receiptUrl"));
var opened = c.open((String) res.get("shareUrl"), "");
```

## The client

`new Client(baseUrl, token)` checks that the URL starts with `https://` or
`http://`; `token` is a personal API token (`vnly_...`), a token of the
sign-in provider (`Authorization: Bearer`) or `null`. Public fields:

- `runId`, `comment`, `onBehalfOf`: go with every request as `X-Run-Id`,
  `X-Audit-Comment`, `X-On-Behalf-Of` into the audit log (`null` leaves
  them out).
- `clientName`: sent in `X-Vanishly-Client` (default `java`).
- `recommendedVersion`: set when the server recommends a newer client.
- `baseUrl`, and `Client.VERSION`.

Requests time out after 30 seconds and do not follow redirects. Methods
throw `IOException`, `InterruptedException` and `ApiException`.

## Encrypt here, open here

- `create(secret, passphrase, options)`: encrypts here and stores the
  secret (`POST /api/v1/secrets`). Returns the server's answer (`id`,
  `receiptId`, `secretPath`, `receiptPath`, `expires`, `views`, ...) plus
  `shareUrl` (for the recipient) and `receiptUrl` (status link without the
  key, `null` when receipts are off). Options (a `Map`, or `null`): `ttl`
  (seconds), `views`, `confirmed`, `recipients`, `recipientGroups`,
  `recipientServiceAccounts`, `responsible`, `responsibleGroups`,
  `responsibleServiceAccounts`, `comment`. Also throws
  `GeneralSecurityException`.
- `open(link, passphrase)`: takes one view and decrypts here. Returns a
  map with `secret` and `viewsLeft`. The link must belong to this client's
  server. Also throws `Crypto.DecryptException`.
- `Client.parseLink(link)`: splits `https://host/s/<id>#<key>` into a
  `Link` record (`base()`, `id()`, `key()`).

## One method per endpoint

All return `Map<String, Object>` (JSON objects as maps, arrays as lists,
numbers as `Long` or `Double`); bodies and filters are maps. Paths are
below `/api`.

| Method | Endpoint |
|---|---|
| `index()`, `config()`, `downloads()` | `GET /v1`, `/v1/config`, `/v1/downloads` |
| `createSecret(payload)` | `POST /v1/secrets` (payload from `Crypto.encryptSecret` plus options) |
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
| `audit(filters)` | `GET /v1/admin/audit`, returns the text (`format` `json`, `csv` or `jsonl`) |
| `auditVerify()` | `GET /v1/admin/audit/verify` |
| `tokenPolicies()`, `setTokenPolicy(body)` | `/v1/admin/token-policies` |
| `adminSecrets(filters)`, `adminSecret(ref)`, `adminBurn(ref)` | `/v1/admin/secrets` |
| `serviceAccounts()`, `createServiceAccount(body)`, `changeServiceAccount(name, body)`, `deleteServiceAccount(name)` | service accounts |
| `serviceAccountTokens(name)`, `issueServiceAccountToken(name, body)`, `rotateServiceAccountToken(name, id, body)` | their tokens |
| `users()`, `createUser(body)`, `changeUser(user, body)`, `resetUserPassword(user, body)`, `deleteUser(user)` | local users |

The fields of every body and filter are in the
[library reference](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#fields-and-filters).

`request(method, path, body, query)` calls any other endpoint and returns
the JSON object; `requestText(...)` returns the body as text.

## Errors

- `ApiException`: an answer other than 2xx, with `status` (HTTP status),
  `error` (the API's code, e.g. `not_found`) and `body` (the whole JSON
  answer); the message is `<status> <error>: <message>`.
- `Crypto.DecryptException`: wrong key or passphrase, or damaged data.
- `IllegalArgumentException`: not a secret link, a link of another server,
  or a wrong server URL.

## The crypto alone

```java
import io.github.dennispohlmann.vanishly.Crypto;

Crypto.Encrypted e = Crypto.encryptSecret("s3cret", "passphrase"); // e.key() for the link's #, e.payload() for createSecret
byte[] pk = Crypto.unlockKey("passphrase", (String) e.payload().get("salt"), (Integer) e.payload().get("iterations"));
String text = Crypto.decryptSecret(e.payload(), e.key(), pk);
```

`Crypto.verifierFor(pk, salt)` gives the verifier the reveal API checks;
`Crypto.toB64url` and `Crypto.fromB64url` encode without padding. The
format is the same in every Vanishly client (crypto format v1).
