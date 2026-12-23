# vanishly (Go)

Go library and command line client for
[Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time secrets.

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

Standard library only (and `golang.org/x/term` for the command line).

## Command line

```bash
go install github.com/DennisPohlmann/vanishly/clients/go/v6/cmd/vanishly@latest
# or a ready binary for Windows, macOS, Linux, FreeBSD: <your server>/downloads
vanishly share 's3cret' --url https://ots.example.com --ttl 3600 --views 1
vanishly help
```

All commands and flags:
[command line](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#command-line).
`build.sh` builds the binaries for all 14 platforms reproducibly.

## Library

```go
import vanishly "github.com/DennisPohlmann/vanishly/clients/go/v6"

c, err := vanishly.New("https://ots.example.com", "") // token vnly_... with sign-in
res, err := c.Create(ctx, "s3cret", "", vanishly.Options{TTL: 3600, Views: 1})
fmt.Println(res["shareUrl"], res["receiptUrl"])
secret, viewsLeft, err := c.Open(ctx, res["shareUrl"].(string), "")
```

### The client

`vanishly.New(baseURL, token string) (*Client, error)` checks that the URL
starts with `https://` or `http://`. The fields of `*Client`:

- `BaseURL`, `Token`: the server and a personal API token (`vnly_...`) or a
  token of the sign-in provider (`Authorization: Bearer`).
- `RunID`, `Comment`, `OnBehalfOf`: go with every request as `X-Run-Id`,
  `X-Audit-Comment`, `X-On-Behalf-Of` into the audit log.
- `HTTP`: the `*http.Client` (30 s timeout); replace it for proxies or
  other timeouts.
- `ClientName`: sent in `X-Vanishly-Client` (default `go`).
- `RecommendedVersion`: set when the server recommends a newer client.

Every method takes a `context.Context` first.

### Encrypt here, open here

- `Create(ctx, secret, passphrase string, o Options) (Map, error)`:
  encrypts here and stores the secret (`POST /api/v1/secrets`). The answer
  (`id`, `receiptId`, `secretPath`, `receiptPath`, `expires`, `views`, ...)
  gets `shareUrl` (for the recipient) and `receiptUrl` (status link without
  the key, `nil` when receipts are off).
- `Open(ctx, link, passphrase string) (secret string, viewsLeft int, err error)`:
  takes one view and decrypts here. The link must belong to this client's
  server.
- `ParseLink(link) (base, id, key string, err error)` splits
  `https://host/s/<id>#<key>`.

`Options` (zero values are left out):

```go
type Options struct {
	TTL                        int      // seconds until it expires
	Views                      int      // how often it can be opened
	Confirmed                  bool     // CONFIRM_CHECKBOX_ENABLE
	Recipients                 []string // who may open it (with sign-in)
	RecipientGroups            []string
	RecipientServiceAccounts   []string // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE
	Responsible                []string // who else sees its status
	ResponsibleGroups          []string
	ResponsibleServiceAccounts []string // API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE
	Comment                    string
}
```

### One method per endpoint

Answers are `vanishly.Map` (`map[string]any`); `body` is a `Map`, filters
are `url.Values`. Paths are below `/api`.

| Method | Endpoint |
|---|---|
| `Index`, `Config`, `Downloads` | `GET /v1`, `/v1/config`, `/v1/downloads` |
| `CreateSecret(ctx, payload Map)` | `POST /v1/secrets` |
| `Share(ctx, secret, passphrase, Options)` | `POST /v1/share`: the server encrypts and sees the secret |
| `OpenOnServer(ctx, link, passphrase)` | `POST /v1/open`: the server decrypts and sees the secret |
| `SecretMeta(ctx, id)` | `GET /v1/secrets/{id}`: state without using a view |
| `Reveal(ctx, id, verifier)` | `POST /v1/secrets/{id}/reveal`: takes one view, returns the ciphertext |
| `Receipt(ctx, id)`, `Burn(ctx, id)` | `GET /v1/receipts/{id}`, `POST .../burn` |
| `Me(ctx)` | `GET /v1/me` |
| `MySecrets(ctx, q)`, `MySecret(ctx, ref)`, `BurnMySecret(ctx, ref)` | `/v1/me/secrets` (filters `status`, `from`, `to`, `limit`) |
| `Groups(ctx, q)`, `People(ctx, q)` | search for recipients |
| `Tokens(ctx)`, `CreateToken(ctx, body)`, `RevokeToken(ctx, id)` | `/v1/tokens` (`name`, `expires`, `ips`, `scopes`) |

For admins (or service accounts' tokens with the scope `admin`):

| Method | Endpoint |
|---|---|
| `AdminStatus(ctx)` | `GET /v1/admin/status` |
| `AdminTokens(ctx)`, `AdminRevokeToken(ctx, id)` | `/v1/admin/tokens` |
| `Audit(ctx, q) (string, error)` | `GET /v1/admin/audit` as text (`format` `json`, `csv` or `jsonl` in `q`) |
| `AuditVerify(ctx)` | `GET /v1/admin/audit/verify` |
| `TokenPolicies(ctx)`, `SetTokenPolicy(ctx, body)` | `/v1/admin/token-policies` |
| `AdminSecrets(ctx, q)`, `AdminSecret(ctx, ref)`, `AdminBurn(ctx, ref)` | `/v1/admin/secrets` |
| `ServiceAccounts`, `CreateServiceAccount`, `ChangeServiceAccount`, `DeleteServiceAccount` | service accounts |
| `ServiceAccountTokens`, `IssueServiceAccountToken`, `RotateServiceAccountToken` | their tokens |
| `Users`, `CreateUser`, `ChangeUser`, `ResetUserPassword`, `DeleteUser` | local users |

The fields of every body are in the
[library reference](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md#fields-and-filters).

`Request(ctx, method, path string, body any, query url.Values, out any) (string, error)`
calls any other endpoint: with `out` the JSON answer is decoded into it,
with `out == nil` the body comes back as text.

### Errors

- `*vanishly.APIError`: an answer other than 2xx, with `Status`, `Code`
  (the API's error code, e.g. `not_found`), `Message` and `Body`. Check
  with `errors.As(err, &apiErr)`.
- `vanishly.ErrDecrypt`: wrong key or passphrase, or damaged data.

### The crypto alone

```go
key, payload, err := vanishly.EncryptSecret("s3cret", "passphrase")
pk, err := vanishly.UnlockKey("passphrase", payload.Salt, payload.Iterations)
text, err := vanishly.DecryptSecret(payload, key, pk)
```

`VerifierFor(pk, salt)` gives the verifier the reveal API checks;
`ToB64url` and `FromB64url` encode without padding. `Payload` is what
`POST /v1/secrets` takes and the reveal API returns.
