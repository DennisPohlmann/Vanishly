# vanishly (Ruby)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets, for Ruby 3.1+, without dependencies besides OpenSSL.

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

```bash
gem install vanishly
```

```ruby
require "vanishly"

c = Vanishly::Client.new("https://ots.example.com") # token: "vnly_..." with sign-in
res = c.create("s3cret", "", ttl: 3600, views: 1)
puts res["shareUrl"], res["receiptUrl"]
puts c.open(res["shareUrl"])["secret"]
```

## The client

```ruby
Vanishly::Client.new(base_url, token: nil, run_id: nil, comment: nil,
                     on_behalf_of: nil, timeout: 30)
```

- `base_url`: the server, `https://...` or `http://...`.
- `token`: a personal API token (`vnly_...`) or a token of the sign-in
  provider; sent as `Authorization: Bearer`.
- `run_id`, `comment`, `on_behalf_of`: go with every request as
  `X-Run-Id`, `X-Audit-Comment`, `X-On-Behalf-Of` into the audit log;
  they can also be changed later (`c.run_id = "..."`).
- `timeout`: seconds for connecting and reading.
- `c.recommended_version`: set when the server recommends a newer client.

## Encrypt here, open here

- `c.create(secret, passphrase = "", **options)`: encrypts here and stores
  the secret (`POST /api/v1/secrets`). Returns the server's answer (`id`,
  `receiptId`, `secretPath`, `receiptPath`, `expires`, `views`, ...) plus
  `"shareUrl"` (for the recipient) and `"receiptUrl"` (status link without the
  key, `nil` when receipts are off). Options: `ttl:` (seconds), `views:`,
  `confirmed:`, `recipients:`, `recipientGroups:`,
  `recipientServiceAccounts:`, `responsible:`, `responsibleGroups:`,
  `responsibleServiceAccounts:`, `comment:`; an unknown option raises
  `ArgumentError`.
- `c.open(link, passphrase = "")`: takes one view and decrypts here.
  Returns `{"secret" => ..., "viewsLeft" => ...}`. The link must belong to
  this client's server.
- `Vanishly.parse_link(link)`: splits `https://host/s/<id>#<key>` into
  `[base_url, id, key]`.

## One method per endpoint

All return the parsed JSON answer (a `Hash` with string keys); paths are
below `/api`.

| Method | Endpoint |
|---|---|
| `index`, `config`, `downloads` | `GET /v1`, `/v1/config`, `/v1/downloads` |
| `create_secret(payload)` | `POST /v1/secrets` (payload from `encrypt_secret` plus options) |
| `share(secret, passphrase = "", **options)` | `POST /v1/share`: the server encrypts and sees the secret |
| `open_on_server(link, passphrase = "")` | `POST /v1/open`: the server decrypts and sees the secret |
| `secret_meta(id)` | `GET /v1/secrets/{id}`: state without using a view |
| `reveal(id, verifier = nil)` | `POST /v1/secrets/{id}/reveal`: takes one view, returns the ciphertext |
| `receipt(id)`, `burn(id)` | `GET /v1/receipts/{id}`, `POST .../burn` |
| `me` | `GET /v1/me` |
| `my_secrets(**filters)`, `my_secret(ref)`, `burn_my_secret(ref)` | `/v1/me/secrets` (filters `status:`, `from:`, `to:`, `limit:`) |
| `groups(q = "")`, `people(q = "")` | search for recipients |
| `tokens`, `create_token(**body)`, `revoke_token(id)` | `/v1/tokens` (`name:`, `expires:`, `ips:`, `scopes:`) |

For admins (or service accounts' tokens with the scope `admin`):

| Method | Endpoint |
|---|---|
| `admin_status` | `GET /v1/admin/status` |
| `admin_tokens`, `admin_revoke_token(id)` | `/v1/admin/tokens` |
| `audit(**filters)` | `GET /v1/admin/audit`; `format: "csv"` or `"jsonl"` returns text |
| `audit_verify` | `GET /v1/admin/audit/verify` |
| `token_policies`, `set_token_policy(**body)` | `/v1/admin/token-policies` |
| `admin_secrets(**filters)`, `admin_secret(ref)`, `admin_burn(ref)` | `/v1/admin/secrets` |
| `service_accounts`, `create_service_account(**body)`, `change_service_account(name, **body)`, `delete_service_account(name)` | service accounts |
| `service_account_tokens(name)`, `issue_service_account_token(name, **body)`, `rotate_service_account_token(name, id, **body)` | their tokens |
| `users`, `create_user(**body)`, `change_user(user, **body)`, `reset_user_password(user, **body)`, `delete_user(user)` | local users |

The fields of every body and filter are in the
[library reference](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#fields-and-filters).

`c.request(method, path, body = nil, query = nil, raw: false)` calls any
other endpoint, e.g. `c.request("GET", "/v1/config")`; `raw: true` returns
the text.

## Errors

- `Vanishly::ApiError`: an answer other than 2xx, with `status` (HTTP
  status), `error` (the API's code, e.g. `not_found`) and `body` (the whole
  JSON answer); the message is `<status> <error>: <message>`.
- `Vanishly::Crypto::DecryptError`: wrong key or passphrase, or damaged
  data.
- `ArgumentError`: not a secret link, a link of another server, or a wrong
  server URL.

## The crypto alone

```ruby
key, payload = Vanishly::Crypto.encrypt_secret("s3cret", "passphrase") # key for the link's #, payload for create_secret
pk = Vanishly::Crypto.unlock_key("passphrase", payload["salt"], payload["iterations"])
puts Vanishly::Crypto.decrypt_secret(payload, key, pk)
```

`Vanishly::Crypto.verifier_for(pk, salt)` gives the verifier the reveal
API checks; `to_b64url` and `from_b64url` encode without padding. The
format is the same in every Vanishly client (crypto format v1).
