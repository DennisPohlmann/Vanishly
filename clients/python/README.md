# vanishly (Python)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets: the whole API as a library and the command line tool `vanishly`.

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

Needs Python 3.9+ and `cryptography`.

## Command line

```bash
pip install vanishly
vanishly share 's3cret' --url https://ots.example.com --ttl 3600
vanishly share --url https://ots.example.com --ttl 3600   # asks for the secret, prints the link
vanishly open 'https://ots.example.com/s/<id>#<key>'
vanishly help
```

The commands and flags are the same as the Go binary's:
[command line](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#command-line).

## Library

```python
from vanishly import Client

c = Client("https://ots.example.com", token=None)  # token: vnly_... with sign-in
res = c.create("s3cret", passphrase="", ttl=3600, views=1)
print(res["shareUrl"], res["receiptUrl"])
print(c.open(res["shareUrl"])["secret"])
```

### The client

```python
Client(base_url, token=None, *, timeout=30, run_id=None, comment=None,
       on_behalf_of=None, client_name="python")
```

- `base_url`: the server, `https://...` or `http://...`.
- `token`: a personal API token (`vnly_...`) or a token of the sign-in
  provider; sent as `Authorization: Bearer`.
- `timeout`: seconds per request.
- `run_id`, `comment`, `on_behalf_of`: go with every request as
  `X-Run-Id`, `X-Audit-Comment`, `X-On-Behalf-Of` into the audit log.
- `c.recommended_version`: set when the server recommends a newer client.

### Encrypt here, open here

- `c.create(secret, passphrase="", **options)`: encrypts here and stores the
  secret (`POST /api/v1/secrets`). Returns the server's answer (`id`,
  `receiptId`, `secretPath`, `receiptPath`, `expires`, `views`, ...) plus
  `shareUrl` (for the recipient) and `receiptUrl` (status link without the
  key, `None` when receipts are off). Options: `ttl` (seconds), `views`,
  `confirmed`, `recipients`, `recipientGroups`,
  `recipientServiceAccounts`, `responsible`, `responsibleGroups`,
  `responsibleServiceAccounts`, `comment`; an unknown option raises
  `TypeError`.
- `c.open(link, passphrase="")`: takes one view and decrypts here.
  Returns `{"secret": ..., "viewsLeft": ...}`. The link must belong to this
  client's server.
- `parse_link(link)`: splits `https://host/s/<id>#<key>` into
  `(base_url, id, key)`.

### One method per endpoint

All return the decoded JSON answer (a `dict`); paths are below `/api`.

| Method | Endpoint |
|---|---|
| `index()` | `GET /v1` |
| `config()` | `GET /v1/config` |
| `downloads()` | `GET /v1/downloads` |
| `create_secret(payload)` | `POST /v1/secrets` (payload from `encrypt_secret` plus options) |
| `share(secret, passphrase="", **options)` | `POST /v1/share`: the server encrypts and sees the secret |
| `open_on_server(link, passphrase="")` | `POST /v1/open`: the server decrypts and sees the secret |
| `secret_meta(id)` | `GET /v1/secrets/{id}`: state without using a view |
| `reveal(id, verifier=None)` | `POST /v1/secrets/{id}/reveal`: takes one view, returns the ciphertext |
| `receipt(id)` | `GET /v1/receipts/{id}`: status for the sender |
| `burn(id)` | `POST /v1/receipts/{id}/burn` |
| `me()` | `GET /v1/me` |
| `my_secrets(**filters)` | `GET /v1/me/secrets` (`status`, `from`, `to`, `limit`) |
| `my_secret(ref)` | `GET /v1/me/secrets/{ref}` |
| `burn_my_secret(ref)` | `POST /v1/me/secrets/{ref}/burn` |
| `groups(q="")`, `people(q="")` | `GET /v1/groups`, `GET /v1/people`: search for recipients |
| `tokens()` | `GET /v1/tokens` |
| `create_token(**body)` | `POST /v1/tokens` (`name`, `expires`, `ips`, `scopes`) |
| `revoke_token(id)` | `POST /v1/tokens/{id}/revoke` |

For admins (or service accounts' tokens with the scope `admin`):

| Method | Endpoint |
|---|---|
| `admin_status()` | `GET /v1/admin/status` |
| `admin_tokens()`, `admin_revoke_token(id)` | `GET /v1/admin/tokens`, `POST /v1/admin/tokens/{id}/revoke` |
| `audit(**filters)` | `GET /v1/admin/audit` (`type`, `outcome`, `actor`, `recipient`, `runId`, `q`, `from`, `to`, `limit`, `format`); `format="csv"` or `"jsonl"` returns text |
| `audit_verify()` | `GET /v1/admin/audit/verify` |
| `token_policies()`, `set_token_policy(**body)` | `GET`, `POST /v1/admin/token-policies` (`type`, `subject`, `scopes`, `max`, `remove`, `revokeExceeding`) |
| `admin_secrets(**filters)` | `GET /v1/admin/secrets` (`creator`, `recipient`, `status`, `from`, `to`, `limit`) |
| `admin_secret(ref)`, `admin_burn(ref)` | `GET /v1/admin/secrets/{ref}`, `POST .../burn` |
| `service_accounts()` | `GET /v1/admin/service-accounts` |
| `create_service_account(**body)`, `change_service_account(name, **body)`, `delete_service_account(name)` | service accounts (`name`, `description`, `owners`, `ownerGroups`, `ownerRights`, `ips`, `enabled`, `max`) |
| `service_account_tokens(name)`, `issue_service_account_token(name, **body)`, `rotate_service_account_token(name, id, **body)` | their tokens (`name`, `scopes`, `expires`, `ips`; rotate: `graceSeconds`, `expires`) |
| `users()`, `create_user(**body)`, `change_user(user, **body)`, `reset_user_password(user, **body)`, `delete_user(user)` | local users (`user`, `password`, `name`, `role`, `groups`, `disabled`, `comment`) |

`c.request(method, path, body=None, query=None, raw=False)` calls any other
endpoint, e.g. `c.request("GET", "/v1/config")`; `raw=True` returns the
text.

### Errors

- `vanishly.ApiError`: an answer other than 2xx, with `status` (HTTP
  status), `error` (the API's code, e.g. `not_found`), `message` and `body`
  (the whole JSON answer).
- `vanishly.DecryptError`: wrong key or passphrase, or damaged data.
- `ValueError`: not a secret link, a link of another server, or a wrong
  server URL.

### The crypto alone

```python
from vanishly import encrypt_secret, decrypt_secret, unlock_key, verifier_for

key, payload = encrypt_secret("s3cret", "passphrase")  # key for the link's #, payload for create_secret
pk = unlock_key("passphrase", payload["salt"], payload["iterations"])
print(decrypt_secret(payload, key, pk))
```

`verifier_for(pk, salt)` gives the verifier the reveal API checks for a
secret with a passphrase. The format is the same in every Vanishly client
(crypto format v1).
