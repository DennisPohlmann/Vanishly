# Clients

Vanishly has a command line client and client libraries. All of them
encrypt and decrypt on the user's machine, like the web pages: the
secret, the key and the passphrase never reach the server (crypto format
v1, [INTERFACE.md](INTERFACE.md#crypto-format-v1)). The key is only in
the part of the link after `#`, which browsers and clients do not send.

So the clients need neither `POST /api/v1/share` nor `POST /api/v1/open`,
which are off by default because there the server sees the plaintext
([CONFIG.md](CONFIG.md#switches-_enable)). Each client can still use them
(`--server-side`, `share()`, `open_on_server()`, ...) when the server
switches them on.

| Language | Package | Install | Source |
|---|---|---|---|
| Command line (Go) | binaries for 14 platforms | `<your server>/downloads` or the GitHub release | [clients/go/cmd/vanishly](../clients/go/cmd/vanishly) |
| Python 3.9+ | `vanishly` (PyPI), with the command line tool | `pip install vanishly` | [clients/python](../clients/python) |
| Go | `github.com/DennisPohlmann/vanishly/clients/go/v6` | `go get github.com/DennisPohlmann/vanishly/clients/go/v6` | [clients/go](../clients/go) |
| JavaScript / TypeScript | `vanishly` (npm), browsers, Node.js 20+, Deno, Bun | `npm install vanishly` | [clients/js](../clients/js) |
| Ruby 3.1+ | `vanishly` (RubyGems) | `gem install vanishly` | [clients/ruby](../clients/ruby) |
| Java 17+ | `io.github.dennispohlmann:vanishly` (Maven Central) | Maven/Gradle dependency | [clients/java](../clients/java) |

Every release publishes them to these registries ([Publishing](#publishing)).
Before a package's first release, install it from the source folder (see
the README of each package).

Every library has the same parts:

- `create(secret, passphrase, options)`: encrypts here and stores the
  ciphertext (`POST /api/v1/secrets`); returns the server's answer plus
  `shareUrl` (for the recipient) and `receiptUrl` (status page, without key).
  Options: `ttl`, `views`, `confirmed`, `recipients`, `recipientGroups`,
  `recipientServiceAccounts`, `responsible`, `responsibleGroups`,
  `responsibleServiceAccounts`, `comment`.
- `open(link, passphrase)`: takes one view and decrypts here; returns the
  secret and `viewsLeft`. With a passphrase it first reads salt and
  iterations (`GET /api/v1/secrets/{id}`, `API_SECRET_META_ENABLE`).
- One method per endpoint of the [API](INTERFACE.md#rest-api) (receipts,
  burn, me, my secrets, groups, people, tokens, admin, audit, service
  accounts, users, downloads) and a generic `request(method, path, body,
  query)` for any other.
- The crypto alone (`encrypt_secret` / `decrypt_secret` and friends).
- An API token (`vnly_...`) as second argument, and the audit headers
  `X-Run-Id`, `X-Audit-Comment`, `X-On-Behalf-Of`.
- Errors with the API's `status`, `error` and `message`.

Each package has a README with an example and its whole API in that
language; the [library reference](#library-reference) below compares them.
All libraries check themselves against the same test vectors,
`clients/testvectors.json`, made from the web pages'
`public/js/vanishly-crypto.js` (`node clients/testvectors.mjs`).

## Library reference

The five libraries have the same functions under the names usual in each
language. What every endpoint answers, which fields it takes and which
switch or token scope it needs is in the [API](INTERFACE.md#rest-api) and in
the OpenAPI document of every server (`/api/openapi.json`).

### The client

| | Python | Go | JavaScript | Ruby | Java |
|---|---|---|---|---|---|
| Create | `Client(url, token=None)` | `vanishly.New(url, token)` | `new Client(url, { token })` | `Vanishly::Client.new(url, token: nil)` | `new Client(url, token)` |
| Audit headers | `run_id=`, `comment=`, `on_behalf_of=` | fields `RunID`, `Comment`, `OnBehalfOf` | options `runId`, `comment`, `onBehalfOf` | `run_id:`, `comment:`, `on_behalf_of:` | fields `runId`, `comment`, `onBehalfOf` |
| Timeout | `timeout=` (30 s) | field `HTTP` (`*http.Client`, 30 s) | option `fetch` (own `fetch`) | `timeout:` (30 s) | 30 s |
| Newer client recommended | `recommended_version` | `RecommendedVersion` | `recommendedVersion` | `recommended_version` | `recommendedVersion` |

The server URL must start with `https://` or `http://`; a slash at the end
is dropped. The token is a personal API token (`vnly_...`) or a token of
the sign-in provider and goes as `Authorization: Bearer`. The audit headers
`X-Run-Id`, `X-Audit-Comment` and `X-On-Behalf-Of` go with every request
and end up in the [audit log](INTERFACE.md#audit-log). Every request also sends
`X-Vanishly-Client` ([Client versions](#client-versions)). A redirect to
another host or port does not get the token.

### End-to-end encryption

| | Python | Go | JavaScript | Ruby | Java |
|---|---|---|---|---|---|
| Encrypt here and store | `create(secret, passphrase="", **options)` | `Create(ctx, secret, passphrase, Options{})` | `create(secret, passphrase, options)` | `create(secret, passphrase = "", **options)` | `create(secret, passphrase, options)` |
| Take one view and decrypt here | `open(link, passphrase="")` | `Open(ctx, link, passphrase)` | `open(link, passphrase)` | `open(link, passphrase = "")` | `open(link, passphrase)` |
| Split a link | `parse_link(link)` | `ParseLink(link)` | `parseLink(link)` | `Vanishly.parse_link(link)` | `Client.parseLink(link)` |

`create` returns the answer of `POST /api/v1/secrets` (among others
`id`, `receiptId`, `secretPath`, `receiptPath`, `expires`) plus `shareUrl`, the link
for the recipient, and `receiptUrl`, the status link without the key (`null`
when receipts are switched off). Options:

| Option | Meaning |
|---|---|
| `ttl` | seconds until the secret expires (the server's `TTL_DEFAULT` without it) |
| `views` | how often it can be opened |
| `confirmed` | the person confirmed the content may be shared (`CONFIRM_CHECKBOX_ENABLE`) |
| `recipients`, `recipientGroups` | who may open it (with sign-in) |
| `responsible`, `responsibleGroups` | who else sees its status |
| `recipientServiceAccounts`, `responsibleServiceAccounts` | service accounts by name as recipients or responsible (`API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE`) |
| `comment` | a note, shown on the status page |

`open` takes the link `https://host/s/<id>#<key>`, refuses links of another
server and returns the secret and `viewsLeft`. With a passphrase it first
reads salt and iterations (`GET /api/v1/secrets/{id}`,
`API_SECRET_META_ENABLE`) and sends the verifier along; a wrong passphrase
uses no view (after `PASSPHRASE_ATTEMPTS` wrong tries the secret is
destroyed). `share` and `open_on_server` (below) do the same on the
server, which then sees the secret.

### One method per endpoint

| What | Endpoint | Python, Ruby | Go | JavaScript, Java |
|---|---|---|---|---|
| API index | `GET /v1` | `index()` | `Index` | `index()` |
| Limits and options of the server | `GET /v1/config` | `config()` | `Config` | `config()` |
| Command line clients with checksums | `GET /v1/downloads` | `downloads()` | `Downloads` | `downloads()` |
| Store a client-encrypted secret | `POST /v1/secrets` | `create_secret(payload)` | `CreateSecret` | `createSecret(payload)` |
| Encrypt on the server and store | `POST /v1/share` | `share(secret, passphrase, options)` | `Share` | `share(secret, passphrase, options)` |
| Open on the server | `POST /v1/open` | `open_on_server(link, passphrase)` | `OpenOnServer` | `openOnServer(link, passphrase)` |
| State of a secret without a view | `GET /v1/secrets/{id}` | `secret_meta(id)` | `SecretMeta` | `secretMeta(id)` |
| Take one view (ciphertext) | `POST /v1/secrets/{id}/reveal` | `reveal(id, verifier)` | `Reveal` | `reveal(id, verifier)` |
| Status for the sender | `GET /v1/receipts/{id}` | `receipt(id)` | `Receipt` | `receipt(id)` |
| Destroy the secret now | `POST /v1/receipts/{id}/burn` | `burn(id)` | `Burn` | `burn(id)` |
| Who is signed in | `GET /v1/me` | `me()` | `Me` | `me()` |
| My secrets | `GET /v1/me/secrets` | `my_secrets(filters)` | `MySecrets` | `mySecrets(filters)` |
| One of my secrets | `GET /v1/me/secrets/{ref}` | `my_secret(ref)` | `MySecret` | `mySecret(ref)` |
| Destroy one of my secrets | `POST /v1/me/secrets/{ref}/burn` | `burn_my_secret(ref)` | `BurnMySecret` | `burnMySecret(ref)` |
| Search groups for recipients | `GET /v1/groups?q=` | `groups(q)` | `Groups` | `groups(q)` |
| Search people for recipients | `GET /v1/people?q=` | `people(q)` | `People` | `people(q)` |
| My API tokens | `GET /v1/tokens` | `tokens()` | `Tokens` | `tokens()` |
| Make an API token | `POST /v1/tokens` | `create_token(body)` | `CreateToken` | `createToken(body)` |
| Revoke one of my tokens | `POST /v1/tokens/{id}/revoke` | `revoke_token(id)` | `RevokeToken` | `revokeToken(id)` |
| What the admin interface has | `GET /v1/admin/status` | `admin_status()` | `AdminStatus` | `adminStatus()` |
| All API tokens | `GET /v1/admin/tokens` | `admin_tokens()` | `AdminTokens` | `adminTokens()` |
| Revoke any token | `POST /v1/admin/tokens/{id}/revoke` | `admin_revoke_token(id)` | `AdminRevokeToken` | `adminRevokeToken(id)` |
| Read and export the audit log | `GET /v1/admin/audit` | `audit(filters)` | `Audit` | `audit(filters)` |
| Check the audit log's hash chain | `GET /v1/admin/audit/verify` | `audit_verify()` | `AuditVerify` | `auditVerify()` |
| Token permissions per user and group | `GET /v1/admin/token-policies` | `token_policies()` | `TokenPolicies` | `tokenPolicies()` |
| Set or remove such permissions | `POST /v1/admin/token-policies` | `set_token_policy(body)` | `SetTokenPolicy` | `setTokenPolicy(body)` |
| Secrets overview (metadata) | `GET /v1/admin/secrets` | `admin_secrets(filters)` | `AdminSecrets` | `adminSecrets(filters)` |
| Status of any secret | `GET /v1/admin/secrets/{ref}` | `admin_secret(ref)` | `AdminSecret` | `adminSecret(ref)` |
| Burn any secret | `POST /v1/admin/secrets/{ref}/burn` | `admin_burn(ref)` | `AdminBurn` | `adminBurn(ref)` |
| Service accounts | `GET /v1/admin/service-accounts` | `service_accounts()` | `ServiceAccounts` | `serviceAccounts()` |
| Create a service account | `POST /v1/admin/service-accounts` | `create_service_account(body)` | `CreateServiceAccount` | `createServiceAccount(body)` |
| Change a service account | `POST /v1/admin/service-accounts/{name}` | `change_service_account(name, body)` | `ChangeServiceAccount` | `changeServiceAccount(name, body)` |
| Delete a service account | `POST /v1/admin/service-accounts/{name}/delete` | `delete_service_account(name)` | `DeleteServiceAccount` | `deleteServiceAccount(name)` |
| Tokens of a service account | `GET /v1/admin/service-accounts/{name}/tokens` | `service_account_tokens(name)` | `ServiceAccountTokens` | `serviceAccountTokens(name)` |
| Issue a token for it | `POST /v1/admin/service-accounts/{name}/tokens` | `issue_service_account_token(name, body)` | `IssueServiceAccountToken` | `issueServiceAccountToken(name, body)` |
| Rotate such a token | `POST /v1/admin/service-accounts/{name}/tokens/{id}/rotate` | `rotate_service_account_token(name, id, body)` | `RotateServiceAccountToken` | `rotateServiceAccountToken(name, id, body)` |
| Local users | `GET /v1/admin/users` | `users()` | `Users` | `users()` |
| Create a local user | `POST /v1/admin/users` | `create_user(body)` | `CreateUser` | `createUser(body)` |
| Change a local user | `POST /v1/admin/users/{user}` | `change_user(user, body)` | `ChangeUser` | `changeUser(user, body)` |
| Reset a local user's password | `POST /v1/admin/users/{user}/password` | `reset_user_password(user, body)` | `ResetUserPassword` | `resetUserPassword(user, body)` |
| Delete a local user | `POST /v1/admin/users/{user}/delete` | `delete_user(user)` | `DeleteUser` | `deleteUser(user)` |
| Any other call | any | `request(method, path, body, query)` | `Request` | `request(method, path, body, query)` |

Paths are below `/api`. Ids, names and refs are URL-encoded by the
libraries. `body` and `filters` are keyword arguments in Python and Ruby
(`create_token(name="ci", scopes=["create"])`), a `Map` in Go and Java,
an object in JavaScript. Go methods take a `context.Context` first; filters
are `url.Values`.
The endpoints of "My service accounts" (`/v1/service-accounts/...`) take
only a browser session, never a token, so they have no method of their own.
A pipeline that only creates service accounts uses a token with the scope
`services`: then the service accounts methods work (not delete, and not for a
service account that holds an `admin` or `services` token), `admin_revoke_token`
only for service accounts' tokens, everything else answers `403`
([INTERFACE.md](INTERFACE.md#admin-api)).

### Fields and filters

| Method | Fields (`*` required) |
|---|---|
| `create_token` | `name*`, `expires`, `ips`, `scopes` |
| `my_secrets` (filters) | `status`, `from`, `to`, `limit` |
| `admin_secrets` (filters) | `creator`, `recipient`, `status`, `from`, `to`, `limit` |
| `audit` (filters) | `type`, `outcome`, `actor`, `recipient`, `runId`, `q`, `from`, `to`, `limit`, `format` (`json`, `csv`, `jsonl`) |
| `set_token_policy` | `type*`, `subject*`, `scopes`, `max`, `remove`, `revokeExceeding` |
| `create_service_account`, `change_service_account` | `name`, `note` (or the older `description`), `owners`, `ownerGroups`, `ownerRights`, `ips`, `enabled`, `max` |
| `issue_service_account_token` | `name`, `scopes`, `expires`, `ips` |
| `rotate_service_account_token` | `graceSeconds`, `expires` |
| `create_user` | `user*`, `password*`, `name`, `role`, `groups`, `disabled`, `comment` |
| `change_user` | `name`, `role`, `groups`, `disabled`, `comment` |
| `reset_user_password` | `password*`, `comment` |

Token scopes are `create`, `read`, `status`, `burn` and, for service
accounts, `admin`; durations such as `expires` use the
[duration format](CONFIG.md#durations).

### Answers and errors

| | Python | Go | JavaScript | Ruby | Java |
|---|---|---|---|---|---|
| Answer | `dict` | `vanishly.Map` (`map[string]any`) | object | `Hash` | `Map<String, Object>` |
| Audit as CSV or JSON lines | text with `format="csv"` or `"jsonl"` | `Audit` always returns text | text with `format: 'csv'` or `'jsonl'` | text with `format: "csv"` or `"jsonl"` | `audit` always returns text |
| API error | `vanishly.ApiError` | `*vanishly.APIError` | `ApiError` | `Vanishly::ApiError` | `ApiException` |
| Its fields | `status`, `error`, `message`, `body` | `Status`, `Code`, `Message`, `Body` | `status`, `error`, `body` | `status`, `error`, `body` | `status`, `error`, `body` |
| Wrong key or passphrase | `vanishly.DecryptError` | `vanishly.ErrDecrypt` | the Web Crypto error (`OperationError`) | `Vanishly::Crypto::DecryptError` | `Crypto.DecryptException` |

`status` is the HTTP status, `error` the API's error code (for example
`not_found`, `client_outdated`) and `body` the whole JSON answer; the
exception message is `<status> <error>: <message>`.

### The crypto alone

| | Python (`vanishly`) | Go (`vanishly`) | JavaScript (`vanishly/crypto`) | Ruby (`Vanishly::Crypto`) | Java (`Crypto`) |
|---|---|---|---|---|---|
| Encrypt: key and payload | `encrypt_secret(text, passphrase)` | `EncryptSecret` | `encryptSecret` | `encrypt_secret` | `encryptSecret` |
| Decrypt a revealed payload | `decrypt_secret(payload, key, pk)` | `DecryptSecret` | `decryptSecret` | `decrypt_secret` | `decryptSecret` |
| Stretch a passphrase (pk) | `unlock_key(passphrase, salt, iterations)` | `UnlockKey` | `unlockKey(passphrase, meta)` | `unlock_key` | `unlockKey` |
| Verifier for the reveal API | `verifier_for(pk, salt)` | `VerifierFor` | `verifierFor(pk, meta)` | `verifier_for` | `verifierFor` |

The key goes into the link's `#` part and the payload to `create_secret`.
The format is in [INTERFACE.md](INTERFACE.md#crypto-format-v1). Stretching
a passphrase takes only the server's own range of iterations, 100,000 to
2,000,000 (others are an error): a server cannot make a client stretch it
too little or hang it.

## Command line

The command line client `vanishly` is a single binary without
dependencies (Go, [download](#download-page)):

Every call is `vanishly <command> [arguments] [flags]`: first the command,
then its arguments, then the flags. The global flags (`--url`, `--token`,
`--json`, `--run-id`, `--audit-comment`, `--on-behalf-of`) work with every
command; they are also accepted before it.

```bash
vanishly share 's3cret' --url https://ots.example.com --ttl 3600 --views 1
vanishly open 'https://ots.example.com/s/<id>#<key>' --ask

export VANISHLY_URL=https://ots.example.com   # instead of --url
export VANISHLY_TOKEN=vnly_...                # with sign-in, instead of --token

vanishly share --ttl 3600 --views 1   # asks for the secret, prints the link
vanishly share --secret-file secret.txt --passphrase-file pw.txt --recipient alice@example.com
vanishly open 'https://ots.example.com/s/<id>#<key>' --passphrase-file pw.txt
vanishly open 'https://ots.example.com/s/<id>#<key>'
vanishly status 'https://ots.example.com/r/<receipt id>'
vanishly burn   'https://ots.example.com/r/<receipt id>'
vanishly meta <id>            # state without using a view
vanishly config               # limits and options of the server
vanishly me                   # who is signed in
vanishly downloads            # the clients the server offers, with checksums
vanishly api GET /v1/me/secrets --query limit=10
vanishly api POST /v1/tokens --data '{"name":"ci","scopes":["create"]}'
vanishly share ... --json     # the whole answer as JSON
vanishly help
```

The Python package (`pip install vanishly`) installs the same `vanishly` command.

| Command | What it does |
|---|---|
| `share [SECRET\|-]` | encrypts here, stores the secret, prints the link (standard output) and the status link (standard error) |
| `open LINK` | takes one view and decrypts here, prints the secret |
| `meta LINK\|ID` | state of a secret without using a view |
| `status LINK\|ID` | status of a secret for its sender (status link) |
| `burn LINK\|ID` | destroys a secret now (status link) |
| `config` | limits and options of the server |
| `me` | who is signed in |
| `downloads` | the clients the server offers, with checksums |
| `api METHOD PATH` | any API call below `/api`, e.g. `api GET /v1/tokens` |
| `version` | prints the version |
| `help` | prints the help |

| Flag | For | Meaning |
|---|---|---|
| `--url URL` | all | the server (`VANISHLY_URL`) |
| `--token TOKEN` | all | API token `vnly_...` (`VANISHLY_TOKEN`); sent only to the `--url` server: a link to another server is refused while a token is set |
| `--json` | all | prints the whole answer as JSON |
| `--run-id ID`, `--audit-comment TEXT`, `--on-behalf-of WHO` | all | headers for the audit log |
| `--secret-file FILE` | `share` | reads the secret from a file |
| `--ttl SECONDS`, `--views N` | `share` | expiry and number of views |
| `--recipient X`, `--recipient-group G` | `share` | who may open it (repeatable) |
| `--responsible X`, `--responsible-group G` | `share` | who else sees the status (repeatable) |
| `--recipient-service-account N`, `--responsible-service-account N` | `share` | a service account as recipient or responsible (repeatable, `API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE`) |
| `--comment TEXT` | `share` | a note on the status page |
| `--confirm` | `share` | confirms the content may be shared (`CONFIRM_CHECKBOX_ENABLE`) |
| `--passphrase P`, `--passphrase-file F`, `--ask` | `share`, `open` | the passphrase (or `VANISHLY_PASSPHRASE`) |
| `--server-side` | `share`, `open` | uses `/api/v1/share` and `/api/v1/open`: the server sees the secret |
| `--data JSON\|@file\|-`, `--query key=value` | `api` | body and query (`--query` repeatable) |

The secret comes from the argument (visible in the process list and the
shell history) or, without one, from `--secret-file FILE` (without the
line ending at the end), else from the environment variable
`VANISHLY_SECRET`, else it is asked for on a terminal (`Secret:`, without
echo) or read from standard input (`< secret.txt`, a pipe; also with the
argument `-`). The passphrase: `--ask` (asked without echo), `--passphrase-file
FILE`, the environment variable `VANISHLY_PASSPHRASE`, or `--passphrase`
(visible in the process list). `--server-side` uses `/api/v1/share` and
`/api/v1/open` instead. The status link goes to standard error, the
secret link to standard output. Exit codes: `0` done, `1` refused or
failed, `2` wrong usage.

## Download page

`<BASE_URL>/downloads` lists the binaries in the image's `/app/downloads`
(`DOWNLOADS_ENABLE`, on by default), each with its size and five checksums:
SHA-256, SHA-512, SHA3-256, SHA3-512 and BLAKE2b-512 (MD5 and SHA-1 are
broken and left out). The checksum files are next to them in the format of
`sha256sum`: `SHA256SUMS`, `SHA512SUMS`, `SHA3-256SUMS`, `SHA3-512SUMS`,
`B2SUMS`. The page groups them by operating system (Windows, macOS, Linux,
FreeBSD); each checksum has a copy button. How to use the clients is on
`<BASE_URL>/docs/clients`, linked at the bottom of the page. `GET /api/v1/downloads` gives the same as JSON
([INTERFACE.md](INTERFACE.md#rest-api)).

| File | Platform |
|---|---|
| `vanishly-windows-amd64.exe`, `-386.exe`, `-arm64.exe` | Windows x86-64, x86 (32-bit), ARM64 |
| `vanishly-macos-amd64`, `-arm64` | macOS Intel, Apple silicon |
| `vanishly-linux-amd64`, `-386`, `-arm64`, `-armv7`, `-armv6` | Linux x86-64, x86 (32-bit), ARM64, ARMv7, ARMv6 (Raspberry Pi 1/Zero) |
| `vanishly-freebsd-amd64`, `-386`, `-arm64`, `-armv7` | FreeBSD x86-64, x86 (32-bit), ARM64, ARMv7 |

The binaries are not signed for Windows (Authenticode) or notarized for
macOS: Windows SmartScreen may warn, and macOS needs
`xattr -d com.apple.quarantine vanishly-macos-arm64` (or right-click, Open)
the first time.

## Checking a binary

A checksum from the same server only shows that the download is complete.
That it is the genuine binary built from this repository shows the
signature, which does not depend on the server:

- **Reproducible build.** The binaries are built with
  `clients/go/build.sh` (`CGO_ENABLED=0`, `-trimpath`, no build id, no VCS
  stamp), in the Dockerfile's stage `clients` with a fixed Go image. The
  same source, version and Go release give the same bytes, so the binary
  in the image has the checksum of the one in the GitHub release; the
  release run checks this for every file.
- **Sigstore.** The release run signs every binary and checksum file
  keyless with [cosign](https://docs.sigstore.dev): the signature
  (`<file>.sigstore.json` in the GitHub release) is bound to this
  repository's workflow `build.yml` and logged in the public transparency
  log Rekor.
- **GitHub artifact attestations.** The release run also records a
  build provenance (SLSA) for every file.

```bash
# The checksums (from the server or the release):
sha256sum -c --ignore-missing SHA256SUMS
b2sum -c --ignore-missing B2SUMS

# Built by this repository's release workflow on main (needs the GitHub CLI):
gh attestation verify vanishly-linux-amd64 --repo DennisPohlmann/Vanishly \
  --signer-workflow DennisPohlmann/Vanishly/.github/workflows/build.yml \
  --source-ref refs/heads/main

# Or with cosign and the bundle from the GitHub release:
cosign verify-blob vanishly-linux-amd64 \
  --bundle vanishly-linux-amd64.sigstore.json \
  --certificate-identity https://github.com/DennisPohlmann/Vanishly/.github/workflows/build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Both pin the signer to `build.yml` run on `main`, where every release is
made: a file signed by a run of another branch or pull request does not pass.

Both work for a binary from any server, as long as it has not been
changed: verify the file you downloaded, not the server.

The tar.gz archive has no binaries. `make clients` (needs Go) builds them
into `downloads/`; copy that folder to `/opt/vanishly/downloads`, or the
signed ones from the GitHub release. Without them the page says so and the
footer link is hidden.

## Client versions

Every client sends `X-Vanishly-Client: <name>/<version>`, e.g.
`cli/3.2.0` or `go/3.2.0`. The server can then
([CONFIG.md](CONFIG.md#client-versions)):

- recommend a newer one (`CLIENT_RECOMMENDED_VERSION`): the request works,
  the answer has `X-Vanishly-Client-Recommended`, the command line client
  prints `a newer client is recommended (...)` with the link to
  `/downloads` on standard error, and the libraries keep it (Go:
  `RecommendedVersion`, see the README of each package);
- refuse older ones (`CLIENT_MIN_VERSION`): `426 client_outdated` with
  `minVersion` and `downloadUrl`; the command line client prints the link.

When a client version has a known vulnerability (CVE), a release raises that
client's built-in minimum and the server refuses the older ones the same way,
unless the operator sets `CLIENT_MIN_VERSION_BUILTIN_ENABLE=false`.

Requests without the header (curl, own code) are not affected: this keeps
the clients current, it is no access control.

The header also lets them create secrets with `API_CREATE_ENABLE=vanishly`,
the default: `POST /api/v1/secrets` then takes only the server's form and
requests with `X-Vanishly-Client: <name>/<version>`, so curl and own code get
`403 client_required` ([CONFIG.md](CONFIG.md#client-versions)). An own client
name (`ClientName`, `clientName`, `client_name`) keeps working. The version of every client
is the version of the app.

## Development

```bash
cd clients/go && go test ./... && ./build.sh /tmp/out    # all 14 binaries
cd clients/python && pip install -e . && python -m unittest discover -s tests
cd clients/js && npm test
cd clients/ruby && ruby test/test_vectors.rb
cd clients/java && mvn test
```

`tools/check-all.sh` runs those whose toolchain is installed; the CI (job
`clients`) runs all of them. The server's tests check that the test
vectors and the versions are current. A release (semantic-release) sets the version
of every package with `clients/set-version.sh`, including the Go module's
major version suffix (`/v3`), and tags the Go module (`clients/go/vX.Y.Z`).

## Publishing

A release publishes the Go module (its tag) and the binaries (GitHub
release) itself.
The Python package goes to PyPI (job `pypi`), the JavaScript package to
npm (job `npm`) and the Ruby gem to RubyGems (job `rubygems`) in the same
run, all without a stored token (trusted publishing: the registry checks the
run's OIDC identity). The Java library goes to Maven Central (job `maven`),
the only registry that needs stored secrets: a portal token and a GPG key.
What each registry needs:

| Registry | Once | Per release |
|---|---|---|
| PyPI | A [trusted publisher](https://docs.pypi.org/trusted-publishers/) for project `vanishly`: owner `DennisPohlmann`, repository `Vanishly`, workflow `build.yml`, environment `pypi` | automatic: job `pypi` of the release run |
| npm | A [trusted publisher](https://docs.npmjs.com/trusted-publishers) for package `vanishly`: GitHub Actions, user `DennisPohlmann`, repository `Vanishly`, workflow `build.yml`, environment `npm` (npm accepts one only for a package that exists: the first release used a short-lived token) | automatic: job `npm` of the release run (with provenance) |
| RubyGems | A [pending trusted publisher](https://guides.rubygems.org/trusted-publishing/#pushing-a-new-gem-with-a-trusted-publisher) for gem `vanishly`: repository owner `DennisPohlmann`, repository `Vanishly`, workflow `build.yml`, environment `rubygems`; for the first push also the repository variable `RUBYGEMS_OWNER_ID` (the account ID shown on that page) | automatic: job `rubygems` of the release run |
| Maven Central | No trusted publishing there. An account at [central.sonatype.com](https://central.sonatype.com) with the namespace `io.github.dennispohlmann` (verified by signing in with GitHub), a portal user token and a GPG key whose public key is on a public keyserver (`keys.openpgp.org` or `keyserver.ubuntu.com`). The environment `maven` (branch `main` only) holds the secrets `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `MAVEN_GPG_PRIVATE_KEY` (`gpg --armor --export-secret-keys`) and `MAVEN_GPG_PASSPHRASE` | automatic: job `maven` of the release run |
| Go | nothing | the release run pushes `clients/go/vX.Y.Z`; `proxy.golang.org` fetches it on the first `go get` |

The names are not reserved: check each before the first upload.
