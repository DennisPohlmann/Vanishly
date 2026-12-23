# Configuration

All settings are environment variables. With Compose they are in `.env` next
to `docker-compose.yml`, loaded with `env_file:`, and the Compose file sets
none itself. The `.env.example` of every Compose example
(`docker-compose/standalone`, one per sign-in provider: `keycloak`, `entra`,
`okta`, `auth0`, `google`, `ping`, `jumpcloud`, `cognito`, `oidc`, and
`local`) lists all of them, each with what it does, its values and its
default, to copy to `.env` (required): first what the example sets (its
README.md, "How it is set up"), then the others commented out as
`#NAME=<default>` (an example value where there is no default): remove the `#`
to set one. The `.env.example` at the top lists
all of them too and is the template for `/etc/vanishly/vanishly.env` (systemd).
An empty value means the default. The examples keep everything in `.env`; in
your own `docker-compose.override.yml` you can add `environment:`, which wins
per variable ([details](INSTALLATION.md#where-settings-can-come-from)).

**Checked at start:** a value that is not valid (`PORT=abc`, `HSTS_ENABLE=maybe`,
`LANG_DEFAULT=fr`, an unknown template, contradicting settings) or a name a
letter or two off a real one (`VEIWS_ENABLE`) stops Vanishly with exit code
78 and a message naming the variable, e.g.
`Vanishly: invalid setting: VEIWS_ENABLE: unknown setting, did you mean VIEWS_ENABLE?`.
The container then does not come up (`docker compose logs vanishly`).

**Time spans** are written like `30m`, `8h`, `7d`, `6mo`, `1y` (`m` minutes,
`mo` months; a plain number is seconds), see [Durations](#durations).

| Variable | Default | Meaning |
|---|---|---|
| `BASE_URL` | (from the request) | Public address, e.g. `https://ots.example.com`; used for the links that `POST /api/v1/share` returns |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection, any host: with password `redis://:change-me@host:6379`, with an ACL user `redis://app:change-me@host:6379`, database 2 `redis://host:6379/2`, TLS `rediss://host:6380` (certificate checked against the system CAs). The Compose examples' own Redis takes its password from here (letters, digits and `. _ ~ -`) and does not start without one |
| `REDIS_URL_FILE` | (none) | File with the URL (first line) instead of `REDIS_URL`, e.g. a Docker secret, so the password is not in the environment. The Redis of the Compose examples reads only `REDIS_URL`: with `REDIS_URL_FILE` give it its password yourself (`requirepass`) or use an external Redis |
| `REDIS_TLS_CA_FILE` | (none) | PEM file of an own CA for `rediss://` (e.g. a company CA); the certificate is always checked |
| `REDIS_PREFIX` | `vanishly:` | Prefix of all keys, to share one Redis with other apps |
| `HOST` | `0.0.0.0` | Listen address (`127.0.0.1` in the systemd unit) |
| `PORT` | `3000` | Listen port |
| `TLS_CERT_FILE` | (none) | HTTPS in the container (proxy to container, or no proxy): PEM file of the certificate, with its chain; set together with `TLS_KEY_FILE`, both empty = plain HTTP. See [HTTPS in the container](#https-in-the-container) |
| `TLS_KEY_FILE` | (none) | PEM file of the private key of `TLS_CERT_FILE` |
| `TLS_KEY_PASSPHRASE_FILE` | (none) | File with the passphrase of an encrypted `TLS_KEY_FILE` (first line); never logged |
| `TLS_CA_FILE` | (none) | PEM CA bundle for client certificates (mutual TLS, e.g. only the reverse proxy may connect): clients without a certificate of it are refused |
| `TLS_DH_PARAM_FILE` | (none) | PEM DH parameters; only for DHE suites added to `TLS_CIPHERS` (the default has none; ECDHE and TLS 1.3 do not use them) |
| `TLS_MIN_VERSION` | `TLSv1.2` | Oldest TLS version accepted: `TLSv1.2` (1.2 and 1.3) or `TLSv1.3` (1.3 only) |
| `TLS_CIPHERS` | ECDHE with AES-GCM or ChaCha20-Poly1305, see [below](#https-in-the-container) | OpenSSL cipher list for TLS 1.2; a list OpenSSL cannot use stops the start |
| `TLS_GROUPS` | `X25519MLKEM768:X25519:secp256r1:secp384r1` | Key exchange groups, preferred first: hybrid post-quantum ML-KEM, then classic ones for older clients; a group OpenSSL does not know stops the start |
| `TRUST_PROXY` | `false` | Reverse proxies in front: a number of hops (`1`), `loopback`, or address ranges; needed for correct client IPs in the rate limits |
| `HSTS_ENABLE` | `false` | Send `Strict-Transport-Security` (only if served via HTTPS) |
| `SITE_NAME` | (the template's `siteName`, otherwise `Vanishly`) | Name in the header and in the browser tab title (`<page> - <name>`), e.g. `ACME Secrets`; at most 80 characters. Wins over `siteName` in `template.json` |
| `TEMPLATE` | `default` | Design template, see [templates/README.md](../templates/README.md) |
| `THEME_DEFAULT_MODE` | (the template's `defaultMode`, usually `auto`) | Light or dark at the first visit: `auto` (the visitor's system setting), `light` or `dark`. A visitor's own choice with the button wins (unless `THEME_TOGGLE_ENABLE=false`) |
| `TEMPLATE_DIR` | `/var/lib/vanishly/templates` | Folder with own templates; searched before the built-in `templates/` |
| `DOCS_URL` | (none: the built-in `/docs`) | Own user documentation, e.g. `https://wiki.example.com/vanishly` (`http://` or `https://`): the "Docs" link in the footer points there instead of `/docs`. `/docs` and `/docs/clients` stay unless `DOCS_ENABLE=false`; then the download page's link to the client documentation also points to `DOCS_URL` |
| `VANISHLY_VERSION` | (the `VERSION` file) | Version shown in the footer. The image sets it; leave it out |
| `LANG_AVAILABLE` | (all translations: `en,de,es,fr,it,nl,pl,pt`) | Languages served, comma-separated. Only these count for `?lang=`, the `lang` cookie and `Accept-Language`. One language (`LANG_AVAILABLE=en`) serves every page in it and hides the language link; two show a link to the other one, more a language menu. A code without a translation stops the start |
| `LANG_DEFAULT` | `en` (or the first of `LANG_AVAILABLE` without `en`) | Language when the browser names none of `LANG_AVAILABLE` (and no `?lang=` or cookie decides); must be one of `LANG_AVAILABLE` |
| `LANG_TRANSLATIONS_DIR` | `/var/lib/vanishly/translations` | Folder with own translations: `<code>.json` (e.g. `fr.json`) adds a language, `de.json` replaces single German texts; missing keys come from English. Plain JSON files (`"key": "text"`) up to 512 KB, no symbolic links |
| `TTL_OPTIONS` | (built-in steps) | Entries of the expiry dropdown, comma-separated: `15m,1h,1d,3d,7d` ([durations](#durations), 1 minute to 1 year). Without it the form offers 5m, 1h, 1d, 3d, 7d, 14d, 30d, 90d up to `TTL_MAX` |
| `TTL_DEFAULT` | 1 day, or the option closest to it | Preselected expiry, also used by the API without `ttl`; with `TTL_OPTIONS` it must be one of them, e.g. `1d` ([durations](#durations)) |
| `TTL_MAX` | `7d`, or the largest of `TTL_OPTIONS` | Longest expiry the API accepts, `5m` to `1y` ([durations](#durations)) |
| `VIEWS_MAX` | `10` | Most views a secret can have (1 to 100) |
| `SECRET_MAX_CHARS` | `10000` | Longest secret in characters |
| `SECRET_MIN_CHARS` | `1` | Shortest secret in characters, e.g. `12` to refuse short passwords ([details](#minimum-lengths-and-passphrase-rules)) |
| `PASSPHRASE_MIN_LENGTH` | `0` | Shortest passphrase in characters; `0` = any ([details](#minimum-lengths-and-passphrase-rules)) |
| `PASSPHRASE_COMPLEXITY` | (none) | Character classes the passphrase must contain, comma-separated: `upper`, `lower`, `digit`, `symbol`, or `all` ([details](#minimum-lengths-and-passphrase-rules)) |
| `PASSPHRASE_REQUIRED` | `false` | `true`: every secret needs a passphrase. `unless-recipients`: every secret without recipients needs one; with recipients (sign-in) it is optional. The form shows the field as required until a recipient is chosen; the API answers `passphrase_required` ("A passphrase is required when no recipients are given"). Without sign-in this means: always |
| `CONFIRM_CHECKBOX_ENABLE` | `false` | `true`: the sender must tick a confirmation before creating the link; the API then needs `"confirmed": true` and otherwise answers `confirmation_required` with the same text as the checkbox. Over MCP the person confirms each secret in the AI client, never the model ([details](#confirmation-over-mcp-confirm_checkbox_enable)) |
| `CONFIRM_TEXT_<CODE>`, e.g. `CONFIRM_TEXT_EN`, `CONFIRM_TEXT_DE`, `CONFIRM_TEXT_PL` | (built-in text) | Own text of the confirmation in one language. Works for every language code, also for one added in `LANG_TRANSLATIONS_DIR` (`sv.json` → `CONFIRM_TEXT_SV`); a code without a translation stops the start. `CONFIRM_TEXT` is the text for all languages without their own. Default: "I confirm that this secret contains only one password: not several passwords, no user name and no links that together give access to a whole system." |
| `PASSPHRASE_ATTEMPTS` | `5` | Wrong passphrases before the secret is destroyed |
| `GENERATOR_LENGTH` | `20` | Length of the password of the "Generate" button (8 to 128); also the starting length in "Generate specific password" unless `GENERATOR_EXTENDED_LENGTH` is set |
| `GENERATOR_COMPLEXITY` | `all` | Character classes of the generated password: `upper`, `lower`, `digit`, `symbol` or `all`; each chosen class appears at least once. Look-alikes (0/O, 1/l/I) are left out. Also the starting choice of capitals, numbers and symbols in "Generate specific password" unless `GENERATOR_EXTENDED_COMPLEXITY` is set |
| `GENERATOR_EXTENDED_LENGTH` | (`GENERATOR_LENGTH`) | Starting length in "Generate specific password" (`GENERATOR_EXTENDED_ENABLE`), 1 to 128. All `GENERATOR_EXTENDED_*` are only where the dialog starts: every option can still be changed there, within 1 to 128 characters and 1 to 50 passwords. Unset, each follows the "Generate" button. Values that cannot make a password stop the start |
| `GENERATOR_EXTENDED_COUNT` | `1` | Starting number of passwords (one per line), 1 to 50 |
| `GENERATOR_EXTENDED_COMPLEXITY` | (`GENERATOR_COMPLEXITY`) | Starting character classes: `upper`, `lower`, `digit`, `symbol` or `all`; ticks "at least one capital / number / symbol" (small letters are always used) |
| `GENERATOR_EXTENDED_PRONOUNCEABLE` | `false` | `true`: starts with "easier to pronounce" instead of "completely random" (the "Generate" button is completely random) |
| `GENERATOR_EXTENDED_NO_AMBIGUOUS` | `true` | Starts with "no ambiguous characters" ticked, like the "Generate" button, which leaves out look-alikes |
| `GENERATOR_EXTENDED_NO_VOWELS` | `false` | `true`: starts with "no vowels" ticked |
| `GENERATOR_EXTENDED_EXCLUDE` | (none) | Starting "leave out these characters", at most 200 characters |
| `RECEIPT_KEEP` | `7d` | How long a receipt (the status page) stays after its secret expired, `0` to `1y`, e.g. `1m`, `30d`, `6mo`, `1y` ([durations](#durations)); `0`: it goes with the secret |
| `RATE_LIMIT_CREATE` | `30` | New secrets per client IP (IPv6: per /56) and window; `0` = off |
| `RATE_LIMIT_READ` | `120` | Reads, reveals, receipts and burns per client IP and window; with sign-in also `/auth/login` and `/auth/callback` (own counter), with `MCP_OAUTH_ENABLE` also `/oauth/*` (own counter), with MCP also `/mcp` (own counter). With sign-in, all requests of one client IP together (not static files, `/healthz`) may reach 10 × the larger of `RATE_LIMIT_READ` and `RATE_LIMIT_CREATE` per window. `0` = off |
| `RATE_LIMIT_WINDOW` | `10m` | Window of the rate limits, `1s` to `1d` ([durations](#durations)) |
| `RATE_LIMIT_KEY` (`_FILE`) | (random per process) | At least 32 characters, no whitespace (`openssl rand -base64 48`): keys the IP hashes of the rate limits. Use the same value on all replicas so they share the limits. Unset: a random key per process, so limits are per process and reset on restart, with a warning at start (fine for one replica). Changing it starts the counters over. The Helm chart generates one |
| `CREATE_ALLOWED_IPS`, `CREATE_DENIED_IPS` | (none: everybody) | Client IPs that may / may not create: the form, `POST /api/v1/secrets` and `/share`, people and group search, status page and burn ([details](#ip-access)) |
| `READ_ALLOWED_IPS`, `READ_DENIED_IPS` | (none: everybody) | Client IPs that may / may not open secrets: `/s/<id>`, `GET /api/v1/secrets/{id}`, reveal, `/api/v1/open` ([details](#ip-access)) |
| `ADMIN_ALLOWED_IPS`, `ADMIN_DENIED_IPS` | (none: everybody) | Client IPs that may / may not use the admin area: `/admin` and `/api/v1/admin/*` ([details](#ip-access)) |
| `MCP_PROTOCOL_VERSIONS` | `2026-07-28,2025-11-25,2025-06-18` | MCP protocol versions `/mcp` speaks, any of these three. Others (e.g. `2025-03-26`) are refused with error `-32022` and logged as `mcp.request_denied`. `2026-07-28` alone is the strictest choice; older clients then fail ([details](#mcp-server)) |
| `CLIENT_MIN_VERSION` | (none) | Oldest Vanishly client allowed, e.g. `3.1.0`: an older one (by its `X-Vanishly-Client` header) gets `426 client_outdated` with a link to `/downloads` ([details](#client-versions)) |
| `CLIENT_RECOMMENDED_VERSION` | (none) | Clients below it keep working but print a notice to update, e.g. `3.2.0`; not below `CLIENT_MIN_VERSION` ([details](#client-versions)) |
| `ACCESS_LOG_ENABLE` | `true` | One line per request to stdout, in `ACCESS_LOG_FORMAT`. Ids of secrets and receipts in the path and referer are replaced by `:id`, query strings are left out |
| `ACCESS_LOG_FORMAT` | `combined` | `combined`: the combined log format of nginx and httpd, for any log tool that reads it: client IP (as `TRUST_PROXY` gives it), time (time zone from [`TZ`](#time-zone), else UTC), request, status, bytes, referer, user agent, e.g. `198.51.100.7 - - [22/Dec/2026:11:45:01 +0100] "GET /s/:id HTTP/1.1" 200 27747 "-" "Mozilla/5.0 ..."`. `short`: method, path, status and time, without IP and user agent, e.g. `GET /s/:id 200 3.1ms` |
| `TZ` | `UTC` | Time zone of the server as an IANA name, e.g. `Europe/Berlin` (summer time included); an unknown name stops the start. Only the time in the `combined` access log follows it ([details](#time-zone)) |

### Time zone

Vanishly keeps and sends every time in UTC: API answers (`2026-12-23T08:15:00.000Z`), the audit log and its JSON lines on stdout. `TZ` does not change them, so logs of all replicas and time zones fit together and the switch to summer time leaves no gap or double hour.

The web pages convert each time to the time zone of the browser, whatever `TZ` says, and name that zone behind every time and date, e.g. `Dec 23, 2026, 9:15 AM (Europe/Berlin)` (German: `23.12.2026, 09:15 (Europe/Berlin)`): on the form (when the secret would expire), after creating, on the status page and its history, in "My secrets" and in all lists of the admin area. The date filters name the zone their input is read in.

`TZ` (an IANA name such as `Europe/Berlin`, `America/New_York` or `UTC`) only sets the time in the `combined` access log, e.g. `[23/Dec/2026:09:15:01 +0100]` instead of `[23/Dec/2026:08:15:01 +0000]`. The image needs nothing else: Node brings its own time zone data. In Compose set it in `.env`, in the Helm chart as `config.TZ`.

### Durations

Every setting that takes a time span (`TTL_OPTIONS`, `TTL_DEFAULT`,
`TTL_MAX`, `RECEIPT_KEEP`, `RATE_LIMIT_WINDOW`, `AUTH_SESSION_TTL`,
`AUTH_SESSION_IDLE` and the
token lifetimes `API_TOKEN_EXPIRY_OPTIONS`, `API_TOKEN_DEFAULT_EXPIRY`,
`API_TOKEN_MAX_EXPIRY`, `MCP_OAUTH_TOKEN_EXPIRY`,
`API_ADMIN_TOKEN_MAX_EXPIRY`) reads the same format: a whole number and a
unit, with or without a space, upper or lower case.

| Unit | Short | Long | Example |
|---|---|---|---|
| seconds | `s` or no unit | `second`, `seconds` | `30s`, `600` |
| minutes | `m`, `min` | `minute`, `minutes` | `1m`, `30m`, `30 minutes` |
| hours | `h` | `hour`, `hours` | `8h` |
| days | `d` | `day`, `days` | `30d`, `30 days` |
| weeks | `w` | `week`, `weeks` | `2w` |
| months | `mo` | `month`, `months` | `3mo`, `6 months` |
| years | `y` | `year`, `years` | `1y` |

`m` is always minutes, months are always `mo`: `3m` is 3 minutes, `3mo` is
3 months. A plain number is seconds, so older values such as
`RECEIPT_KEEP=604800` keep working. Lists are comma-separated:
`TTL_OPTIONS=15m,1h,1d,7d` or `TTL_OPTIONS=30 minutes, 1 day`. For settings
kept in seconds (all but the token lifetimes) a month counts as 30 days and
a year as 365 days; token lifetimes use calendar months and years. `never`
exists only for token lifetimes. A value out of the allowed range stops the
start, e.g. `RECEIPT_KEEP: "2y" is out of range (0s to 1y)`.

Token lifetimes are at least one day (`d`, `w`, `mo`, `y` or `never`). Older
versions read `m` there as months: `API_TOKEN_MAX_EXPIRY=6m` now stops the
start with `m means minutes; write 6mo for 6 months`, so a lifetime never
turns into minutes unnoticed.

### Switches (`*_ENABLE`)

Everything is on by default, except the four that let the server see a
plaintext secret: `API_SERVER_CREATE_ENABLE` and `API_SERVER_OPEN_ENABLE`
(for scripts over the API), `MCP_SERVER_CREATE_ENABLE` and
`MCP_SERVER_OPEN_ENABLE` (for AI clients over MCP) are off and need `true`.
API and MCP have their own switches because over MCP the secret also
passes the AI client and its provider. With a passphrase these four make
the server stretch it (PBKDF2, about a second each): at most two run at
once, more answer `503 busy` with `Retry-After: 1`. `false` (or `0`, `no`, `off`)
switches the others off. `API_CREATE_ENABLE` has a third value,
`vanishly` (the default): creating only from the form and the Vanishly
clients. Up to version 3 the API's two were on and were
called `ENABLE_SHARE_API` and `ENABLE_OPEN_API` (and also gave the MCP
tools); the old names now stop the start. When you upgrade and scripts use
`POST /api/v1/share` or `POST /api/v1/open`, set the `API_SERVER_*_ENABLE`
switches to `true`; when AI clients create or open secrets over `/mcp`, the
`MCP_SERVER_*_ENABLE` ones
([INSTALLATION.md](INSTALLATION.md#7-update)).

| Variable | Off means |
|---|---|
| `API_ENABLE` | No public API: every API endpoint and `/api/openapi.json` answer 404, except the calls of this server's own pages; also switches off `API_DOCS_ENABLE`, `API_SERVER_CREATE_ENABLE`, `API_SERVER_OPEN_ENABLE`, `MCP_ENABLE` and the footer link ([details](#api-access)) |
| `MCP_ENABLE` | The MCP server at `/mcp` (on by default, off with `API_ENABLE=false`); `false`: it answers 404, the API stays. `MCP_ENABLE=true` with `API_ENABLE=false` stops the start. Its tools `create_secret` and `open_secret` need `MCP_SERVER_CREATE_ENABLE` / `MCP_SERVER_OPEN_ENABLE`; without them it lists, shows and burns secrets only ([details](#mcp-server)) |
| `MCP_OAUTH_ENABLE` | No browser sign-in for MCP clients: they need an API token made by hand, and `/mcp` works without one as far as the API does. On by default with sign-in, `API_TOKEN_ENABLE=true` and MCP; `MCP_OAUTH_ENABLE=true` without them stops the start ([details](#sign-in-of-mcp-clients-mcp_oauth_enable)) |
| `API_DOCS_ENABLE` | No API reference page at `/api` (browsers then get the JSON index there; up to version 3 also `API_DOCS`, which now stops the start) |
| `API_LINK_ENABLE` | No "API" link in the footer; the API itself stays |
| `API_SERVER_CREATE_ENABLE` | **Off by default.** `true`: `POST /api/v1/share` (the server encrypts, for scripts that cannot, e.g. curl); off it answers 404. The [clients](CLIENTS.md) encrypt themselves and do not need it |
| `API_SERVER_OPEN_ENABLE` | **Off by default.** `true`: `POST /api/v1/open` (the server opens a link with its key and passphrase); off it answers 404. The clients decrypt themselves |
| `MCP_SERVER_CREATE_ENABLE` | **Off by default.** `true`: the MCP tool `create_secret` (the server encrypts; the secret passes the AI client); off the tool is gone. Apart from `API_SERVER_CREATE_ENABLE` |
| `MCP_SERVER_OPEN_ENABLE` | **Off by default.** `true`: the MCP tool `open_secret` (the server decrypts; the secret passes the AI client; the person confirms every open by elicitation, see [Confirmation over MCP](#confirmation-over-mcp-confirm_checkbox_enable)); off the tool is gone. Apart from `API_SERVER_OPEN_ENABLE` |
| `DOWNLOADS_LINK_ENABLE` | No "Downloads" link in the footer (next to "API"); `/downloads` stays. The link is shown only when the server has binaries |
| `CLIENT_MIN_VERSION_BUILTIN_ENABLE` | Clients below the minimum versions built into this release (raised when a client version has a known vulnerability, CVE) are no longer refused; only `CLIENT_MIN_VERSION` counts ([details](#client-versions)) |
| `DOWNLOADS_ENABLE` | No download page `/downloads` and no `GET /api/v1/downloads`; also no footer link. Without binaries in the app's `downloads/` folder (only the image has them) the page says so and the link is hidden ([details](#clients)) |
| `API_SECRET_META_ENABLE` | `GET /api/v1/secrets/{id}` (a secret's state and passphrase parameters without using a view) answers 404; the reveal page gets what it needs with the page itself |
| `API_CONFIG_ENABLE` | `GET /api/v1/config` (limits and options) answers 404; the pages do not use it |
| `API_ME_ENABLE` | `GET /api/v1/me` (who is signed in) answers 404; the pages do not use it |
| `API_CREATE_ENABLE` | Three values, default `vanishly`: `POST /api/v1/secrets` only for this server's form and the [Vanishly clients](CLIENTS.md) (their `X-Vanishly-Client` header), other scripts get `403 client_required`. `false`: only the form, scripts get 404. `true`: everyone, also curl and own code ([details](#client-versions)) |
| `API_REVEAL_ENABLE` | `POST /api/v1/secrets/{id}/reveal` only for this server's reveal page: scripts get 404 |
| `API_RECEIPT_ENABLE` | `GET /api/v1/receipts/{id}` and `.../burn` only for this server's status page: scripts get 404 |
| `API_INDEX_ENABLE` | `GET /api` and `GET /api/v1` (the index) answer 404 |
| `PASSPHRASE_ENABLE` | No passphrase field; the API refuses passphrases (`passphrase_disabled`). Cannot be combined with `PASSPHRASE_REQUIRED`, `PASSPHRASE_MIN_LENGTH` or `PASSPHRASE_COMPLEXITY` |
| `VIEWS_ENABLE` | No views dropdown: every secret can be opened once (`VIEWS_MAX` becomes 1) |
| `RECEIPT_ENABLE` | No status page for the sender: no receipt is stored, `/r/...` and the receipt endpoints answer 404, `receiptId` is `null`. Also switches off the next three |
| `BURN_ENABLE` | No "Burn now" button; the burn endpoint answers 404 |
| `RECEIPT_VIEW_LOG_ENABLE` | The status page shows no view times, and none are stored |
| `RECEIPT_SHARE_LINK_ENABLE` | **Off by default:** the status link has no key; whoever has it sees the status and may burn the secret, but cannot open it, and the status page does not offer the share link again. `true`: after creating a secret the page also shows a second status link with the key (keep it as private as the share link); the status page opened with it offers the share link again, and `POST /api/v1/share` returns `receiptUrl` with the key |
| `GENERATOR_ENABLE` | No "Generate" button. "Generate specific password" has its own switch, `GENERATOR_EXTENDED_ENABLE` |
| `GENERATOR_EXTENDED_ENABLE` | No "Generate specific password" (the dialog with length, how many and which characters). On its own, apart from `GENERATOR_ENABLE`; its starting values are the `GENERATOR_EXTENDED_*` settings |
| `LANG_SWITCH_ENABLE` | No language link in the header; `?lang=` and the `lang` cookie no longer count, the browser language and `LANG_DEFAULT` still decide. To serve one language only, use `LANG_AVAILABLE` |
| `THEME_TOGGLE_ENABLE` | No light/dark button; the template's `defaultMode` or the system setting decides |
| `GITHUB_LINK_ENABLE` | No "Powered by Vanishly" link to GitHub in the footer |
| `DOCS_ENABLE` | No user documentation: `/docs` and `/docs/clients` answer 404, and neither the footer nor the download page links to them (with `DOCS_URL` both link there instead) |
| `DEMO_MODE_ENABLE` | **Off by default.** `true`: demo mode for a test system, so nobody stores real data there. Every new secret is replaced by the test secret `DEMO_MODE_SECRET` (default `Vanishly demo: this is a test secret.`; setting it without demo mode stops the start): the form starts with it and says next to the field that anything typed in by hand is overwritten when saving; `POST /api/v1/share` and the MCP tool `create_secret` store it whatever was sent (their answer has `"demo": true`). The server cannot see what a client encrypted, so `POST /api/v1/secrets` is then only for this server's form (the browser's `Sec-Fetch-Site` header, no access control): scripts and the [clients](CLIENTS.md) get `403 demo_mode`. The length of `DEMO_MODE_SECRET` must lie between `SECRET_MIN_CHARS` and `SECRET_MAX_CHARS`, or the start stops |

**Every API endpoint and its switch.** All are on by default, except
`/api/v1/share`, `/api/v1/open` and `/mcp`. A switched-off
endpoint answers `404 {"error": "endpoint_disabled", ...}` (a wrong path:
`not_found`); the answer does not name the variable. The served
`/api/openapi.json`, the API reference and the index (both `/api`)
list only the endpoints that are on. Endpoints the web pages need are, when
switched off, still answered for this server's own pages (the browser's
`Sec-Fetch-Site` header; a guard against casual use, no access control).

| Endpoint | Switch | Off |
|---|---|---|
| `GET /api`, `GET /api/v1` | `API_INDEX_ENABLE` (JSON index; a browser still gets the API reference on `/api`) | 404 |
| `GET /api/openapi.json`, `/api` (browser) | `API_DOCS_ENABLE` (docs page), `API_ENABLE` (everything) | 404 |
| `GET /api/v1/config` | `API_CONFIG_ENABLE` | 404 |
| `POST /api/v1/secrets` | `API_CREATE_ENABLE` (default `vanishly`: form and Vanishly clients, others 403 `client_required`) | 404 for scripts, the form keeps working (`DEMO_MODE_ENABLE=true`: 403 `demo_mode` for scripts) |
| `POST /api/v1/share` | `API_SERVER_CREATE_ENABLE` (off by default) | 404 |
| `GET /api/v1/secrets/{id}` | `API_SECRET_META_ENABLE` | 404 (the reveal page does not need it) |
| `POST /api/v1/secrets/{id}/reveal` | `API_REVEAL_ENABLE` | 404 for scripts, the reveal page keeps working |
| `POST /api/v1/open` | `API_SERVER_OPEN_ENABLE` (off by default) | 404 |
| `GET /api/v1/receipts/{id}` | `API_RECEIPT_ENABLE` (`RECEIPT_ENABLE` also removes the status page) | 404 for scripts, the status page keeps working |
| `POST /api/v1/receipts/{id}/burn` | `API_RECEIPT_ENABLE`, `BURN_ENABLE` | as above; `BURN_ENABLE=false` removes it for all |
| `GET /api/v1/me` | `API_ME_ENABLE` (only with sign-in) | 404 |
| `GET /api/v1/groups` | `RECIPIENTS_GROUPS` (only then) | 404 |
| `GET /api/v1/people` | `RECIPIENTS_USER_GROUPS` (only then) | 404 |
| `GET /api/v1/downloads` | `DOWNLOADS_ENABLE` | 404 |
| `POST /mcp` (MCP server) | `MCP_ENABLE`, `API_ENABLE` | 404 |

**Create and reveal only.** To offer nothing but creating a secret and
revealing it, in the form and for scripts:

```bash
API_SERVER_CREATE_ENABLE=false # no server-side encryption for scripts (the default)
API_SERVER_OPEN_ENABLE=false   # no server-side reveal for scripts (the default)
API_SECRET_META_ENABLE=false  # no state lookup of a secret
API_CONFIG_ENABLE=false       # no limits and options
API_ME_ENABLE=false           # no "who is signed in"
API_RECEIPT_ENABLE=false      # status page only in the browser
API_INDEX_ENABLE=false        # no index under /api
```

For the web form only, without any scripts, also set
`API_CREATE_ENABLE=false` and `API_REVEAL_ENABLE=false`, or `API_ENABLE=false`
for the whole API.

### Sign-in and recipients (`AUTH_*`, `ENTRA_*`, `OIDC_*`, `DIRECTORY_*`, `LOCAL_*`, `RECIPIENT*`)

Off by default (`AUTH_PROVIDER=none`): no login anywhere, and setting any
of the others then stops the start. With a provider, senders sign in and
can name the people who may open a secret; see
[Sign-in and recipients](#sign-in-and-recipients) below. Setup per
provider (app registration, groups claim, directory access, the settings
only that provider has) and what each supports:
[providers/README.md](providers/README.md).

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_PROVIDER` | `none` | `none`, `entra` (Microsoft Entra ID), a preset (`keycloak`, `okta`, `auth0`, `google`, `ping`, `jumpcloud`, `cognito`) or `oidc` (any other OpenID Connect provider), or `local` (Vanishly's own user accounts in Redis, no provider; [local.md](providers/local.md)). The presets use the `OIDC_*` settings and know the provider's issuer format, groups claim and directory ([providers](providers/README.md)). Needs `BASE_URL`: the redirect URI is `<BASE_URL>/auth/callback` (with `local`: the origin the sign-in form must come from) |
| `LOCAL_ADMIN_USERNAME`, `LOCAL_ADMIN_PASSWORD` (`_FILE`) | | `local` only: the first admin (an e-mail address and its password), created at the start only while Redis holds no users; afterwards ignored, so a changed password stays. Without users and without them the start fails. Both or neither |
| `LOCAL_PASSWORD_MIN_LENGTH` | `12` | `local` only: minimum password length, 8 to 128 (at most 1024 characters); also checked for `LOCAL_ADMIN_PASSWORD` |
| `LOCAL_LOGIN_ATTEMPTS` | `5` | `local` only: sign-ins (and checks of the current password) per account and `RATE_LIMIT_WINDOW`; over it the account is locked until the window ends, a success clears the count. Comes on top of the per-IP limit of `/auth/*` |
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` (`_FILE`), `ENTRA_CLIENT_CERTIFICATE_FILE`, `ENTRA_CLIENT_KEY_FILE`, `ENTRA_AUTHORITY`, `ENTRA_GRAPH_ENABLE`, `ENTRA_GRAPH_URL`, `ENTRA_SHOW_ADDRESS` | | `entra` only: tenant, app registration (client secret or certificate), national clouds, Microsoft Graph for the group and people search, the address shown for a person (UPN or mail address) ([entra.md](providers/entra.md#settings)) |
| `OIDC_ISSUER` | (required for `oidc` and the presets) | Issuer URL, e.g. `https://sso.example.com/realms/main`; its `/.well-known/openid-configuration` must be reachable. Auth0 and JumpCloud keep their trailing `/` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | (required for `oidc` and the presets) | The confidential client; `OIDC_CLIENT_SECRET_FILE` instead of the secret |
| `OIDC_SCOPES` | `openid profile email` | Scopes to ask for (must include `openid`); add the scope that puts the groups into the ID token if your provider needs one |
| `OIDC_GROUPS_CLAIM` | `groups` (`cognito:groups` for `cognito`, none for `auth0` and `google`) | The ID token claim with the user's groups, e.g. a namespaced claim of an Auth0 Action |
| `AUTH_ALLOWED_DOMAINS` | (any) | Only accounts with an address of these domains sign in, e.g. `example.com`. Required for `google` (also checks the Workspace domain, `hd`) |
| `DIRECTORY_ENABLE` | `false` | `true`: use the provider's directory for the people search, the group search and (Google) the groups of a user. Presets only; Entra uses `ENTRA_GRAPH_ENABLE`. Access per provider: [providers](providers/README.md) |
| `DIRECTORY_CLIENT_ID`, `DIRECTORY_CLIENT_SECRET` | the sign-in client | `keycloak`, `auth0`, `ping`: a client of its own for the directory (service account, machine-to-machine app, worker); `DIRECTORY_CLIENT_SECRET_FILE` instead of the secret |
| `DIRECTORY_API_TOKEN` (`_FILE`), `DIRECTORY_GOOGLE_CREDENTIALS_FILE`, `DIRECTORY_GOOGLE_ADMIN`, `AWS_*` | | The directory access of `okta` and `jumpcloud` (API token), `google` (service account) and `cognito` (AWS credentials); see their pages in [providers](providers/README.md) |
| `DIRECTORY_URL` | from the issuer | The directory API's address, where it differs (Auth0 with a custom domain, JumpCloud EU, an internal Keycloak admin address) |
| `AUTH_SECRET` | (required) | At least 32 random characters (`openssl rand -base64 48`); or `AUTH_SECRET_FILE`. Keys the hashes of the recipients: changing it locks every open restricted secret |
| `AUTH_SESSION_TTL` | `8h` | Lifetime of a sign-in, `5m` to `7d` ([durations](#durations)) |
| `AUTH_SESSION_IDLE` | `10m` | Sign-out after this long without use, `1m` to `7d` ([durations](#durations)): the server ends a session that sent no request for that long, and the page signs out and goes to the start page when nobody typed, clicked or scrolled in any tab of Vanishly (a page with an opened secret, a new link or token or typed text stays open and signs out in the background). `0` or `never`: only `AUTH_SESSION_TTL` counts |
| `AUTH_LOGOUT` | `provider` (Entra: `local`) | `provider`: "Sign out" also ends the session at the provider, which then asks again at the next sign-in; needs `<BASE_URL>/auth/logged-out` as post logout redirect URI there. `local`: only Vanishly signs out (with Entra the default, as the Microsoft session is shared with Microsoft 365) |
| `AUTH_AUTO_LOGIN_ENABLE` | `false` | `true`: a visitor who is not signed in is signed in automatically when the provider still knows them (silent sign-in, `prompt=none`, once per browser tab); otherwise the page stays as it is. A sign-out in that tab is not undone |
| `AUTH_CREATE` | `signed-in` | Who may create secrets: `signed-in` or `anyone` (restricting a secret always needs a sign-in) |
| `RECIPIENTS_MODE` | `optional` | `off` (no recipients field), `optional`, or `required` (every secret must name someone) |
| `RECIPIENTS_OPEN_ENABLE` | `false` | `true`: the form shows "Only for these people" unfolded, also when recipients are optional (`required`: always unfolded). Needs `RECIPIENTS_MODE=optional` or `required` |

**`AUTH_PROVIDER=local` and the other settings.** These stop the start
with `<NAME> does not apply to AUTH_PROVIDER=local`: every `ENTRA_*`,
`OIDC_*` and `DIRECTORY_*`, `AUTH_ALLOWED_DOMAINS`, `AUTH_LOGOUT` (the
sign-out is always local), `AUTH_AUTO_LOGIN_ENABLE` (no provider session),
`AUTH_API_AUDIENCE` (no provider tokens; use `API_TOKEN_ENABLE`),
`RECIPIENTS_USER_GROUPS`, `RECIPIENTS_DIRECTORY_ONLY` and `RESPONSIBLE_DIRECTORY_ONLY` (no directory);
`RECIPIENTS_GROUPS=*` stops it too (no group search; list the groups). Required as
with every provider: `BASE_URL`, `AUTH_SECRET`, and Redis with
persistence (the accounts have no expiry; `/admin` warns without it).
Groups come from the accounts, so `RECIPIENTS_GROUPS=Name=<group>`,
`ADMIN_GROUPS` and `API_TOKEN_GROUPS` need no groups claim. The other way
round, a `LOCAL_*` setting with any other `AUTH_PROVIDER` (or `none`) stops
the start.
| `RECIPIENTS_MAX` | `10` | Most recipients (addresses and groups) per secret, 1 to 50 |
| `RECIPIENTS_GROUPS` | (none) | Groups a sender may search for and pick in the form: `Name=<id>,...` (Entra: the group's object id; otherwise the value in the groups claim), or `*` for a search over all groups in the directory (Entra with `ENTRA_GRAPH_ENABLE=true`; `keycloak`, `okta`, `google`, `cognito` with `DIRECTORY_ENABLE=true`) |
| `RECIPIENTS_GROUPS_FILTER` | (all) | With `RECIPIENTS_GROUPS=*`: a regular expression on the group name as the search shows it (Entra: display name; Keycloak: the path; Google: `Name (address)`; Okta, Cognito: the name). Only matching groups are offered; case-insensitive, not anchored, e.g. `^(team\|dept)-`. A group sent with a secret (also by API) must match too, else `400 recipient_group_not_allowed`; not with Entra and Google, whose search shows another name than the group value (there it only filters the search). Checked at startup |
| `RECIPIENTS_USER_GROUPS` | (none) | People search in the form: the groups whose members the form suggests while typing a name, comma-separated, at most 20 (Entra: object id; Keycloak: path or id; Okta, PingOne, JumpCloud: group id; Auth0: role id; Google: group address; Cognito: group name; e.g. `/staff,/interns`). Needs `ENTRA_GRAPH_ENABLE=true` or `DIRECTORY_ENABLE=true` ([details](#people-search)). Up to 5.3 called `RECIPIENTS_USER_GROUP` (one group) |
| `RECIPIENTS_DOMAINS` | (any) | Allowed e-mail domains of recipients, e.g. `example.com,example.de` |
| `RECIPIENTS_DIRECTORY_ONLY` | `false` | `true`: every recipient and responsible person must be a user in the directory (responsible people: unless `RESPONSIBLE_DIRECTORY_ONLY=false`). Entra with `ENTRA_GRAPH_ENABLE=true` (`User.Read.All`): looked up by UPN or mail when the secret is created; the UPN and the mail both count afterwards. Unknown addresses: `400 unknown_recipient` (`unknown_responsible`); Graph not reachable: `502 directory_unavailable`. With the people search (`RECIPIENTS_USER_GROUPS`) the form has no "Add" button: people are picked like groups, a full address still works with Enter ([entra.md](providers/entra.md#who-is-who)) |
| `AUTH_API_AUDIENCE` | (none) | Accept bearer tokens on the API with this audience, e.g. `api://<client id>` ([details](#api-with-sign-in)). Not with `API_TOKEN_REQUIRED=true` (the start stops) |
| `RECEIPT_SHOW_VIEWER` | `true` (with receipts) | What the creator and the responsible people see on the status page of each signed-in person who opened the secret: `name`, `email`, both (`name,email` or `true`) or `false` (nothing). Kept with the view time, only with `RECEIPT_ACCESS=signed-in`; never shown to who only has the link or opened it. IP address and browser are only in the admins' Secrets tab (from the audit log). Set, it needs `RECEIPT_ENABLE=true` (the start stops otherwise) |
| `RESPONSIBLE_MODE` | `off` | People or groups who look after a secret: `off`, `optional` or `required` (every secret must name one). In the form a folded "Responsible" section with the same picker as the recipients; on the API `responsible` and `responsibleGroups`. Checked like recipients, stored as keyed hashes |
| `RESPONSIBLE_OPEN_ENABLE` | `false` | `true`: the form shows the "Responsible" section unfolded, also when it is optional (`required`: always unfolded). Needs `RESPONSIBLE_MODE=optional` or `required` |
| `RESPONSIBLE_USERS_FILTER` | (any) | Only addresses that match this regular expression (case-insensitive, not anchored) can be responsible, e.g. `@example\.com$` for internal addresses only. Others are refused (`400 responsible_not_allowed`), in the form and on the API. Needs `RESPONSIBLE_MODE=optional` or `required`. Checked at startup |
| `RESPONSIBLE_GROUPS_FILTER` | (`RECIPIENTS_GROUPS_FILTER`) | Like `RECIPIENTS_GROUPS_FILTER`, for the group search of the "Responsible" section: with `RECIPIENTS_GROUPS=*` only groups whose name matches are offered. Unset, that section uses `RECIPIENTS_GROUPS_FILTER`. Groups sent as responsible must match too (`400 responsible_group_not_allowed`; not with Entra and Google). Needs `RESPONSIBLE_MODE=optional` or `required`. Checked at startup |
| `RESPONSIBLE_DIRECTORY_ONLY` | (`RECIPIENTS_DIRECTORY_ONLY`) | Like `RECIPIENTS_DIRECTORY_ONLY`, for the "Responsible" section alone: `true` checks only responsible people against the directory (`400 unknown_responsible`) and, with the people search, hides the "Add" button there; `false` takes any address there while recipients stay checked. Unset, it follows `RECIPIENTS_DIRECTORY_ONLY`. Needs `RESPONSIBLE_MODE=optional` or `required`, and Entra with `ENTRA_GRAPH_ENABLE=true` when `true` |
| `RECEIPT_ACCESS` | `signed-in` with sign-in, else `link` | Who may see the status page: `link` (whoever has the status link, as before) or `signed-in` (the creator, the responsible people and who opened the secret, after sign-in; only creator and responsible may burn it). See [Status page](#status-page) |

### Audit log (`AUDIT_LOG*`, `AUDIT_COMMENT*`)

Off by default (nothing changes for existing setups). Details, event list
and format: [Audit log](#audit-log) below and
[INTERFACE.md](INTERFACE.md#audit-log); shipping to Loki, Elastic, Splunk
or an OpenTelemetry Collector: [INSTALLATION.md](INSTALLATION.md#11-audit-log-shipping).

| Variable | Default | Meaning |
|---|---|---|
| `AUDIT_LOG_ENABLE` | `false` | `true`: write an audit event for every action (who, what, when, for whom, comment, run id, source address), tamper-evident (hash chain). Works with and without sign-in |
| `AUDIT_LOG_FORMAT` | `ecs` | `ecs` (Elastic Common Schema: `@timestamp`, `event.action`, `user.name`, `source.ip`, `trace.id`, ...), `otel` (OpenTelemetry log data model: `Timestamp`, `SeverityText`, `Body`, `Attributes` with semantic conventions) or `plain` (Vanishly's own, short keys) |
| `AUDIT_LOG_PRETTY` | `false` | `true`: pretty-printed JSON over several lines (for development; log shippers want one event per line). The verify command reads both |
| `AUDIT_LOG_FILE` | (none) | Append-only file, one event per line, e.g. `/var/log/vanishly/audit.jsonl` (created with mode 0640). The chain continues there after a restart |
| `AUDIT_LOG_FSYNC` | `true` | Flush every event to disk before the action goes on |
| `AUDIT_LOG_STDOUT_ENABLE` | `true` when no file and no Redis, else `false` | Events on stdout too (Kubernetes / Docker log shipping) |
| `AUDIT_LOG_REDIS_ENABLE` | `false` | Also into the Redis stream `<prefix>audit`; feeds the admin view across all replicas |
| `AUDIT_LOG_REDIS_MAXLEN` | `0` | Keep about this many events in the stream (`0`: all; nothing is ever deleted unless set). The secrets overviews ("My secrets", the admin Secrets tab) read the newest 200 000 events of it; one read at a time per replica, which serves all requests for up to 3 seconds after it ends, until this replica logs a secret event (other replicas' events and refused reveals show after those seconds). Each read costs about 1 s per 40 000 events: with a large stream set this |
| `AUDIT_LOG_HMAC_KEY` (`_FILE`) | (none) | At least 32 characters: every event also gets an HMAC signature (`sig`), so a changed log cannot be re-chained without the key. Also keys the secret references and IP hashes (else `AUTH_SECRET`, else a random key per start) |
| `AUDIT_LOG_FAIL` | `closed` | `closed`: an action whose event cannot be written (file, Redis) is refused or undone (503 `audit_unavailable`; a new secret is deleted again, a secret is not handed out, a sign-in is not completed). `open`: go on, report on stderr |
| `AUDIT_LOG_IP` | `full` | Source address in events: `full`, `hash` (HMAC) or `off` |
| `AUDIT_LOG_USER_AGENT` | `true` | Browser / client name in events |
| `AUDIT_LOG_INSTANCE` | (host name) | Name of this instance in the chain (one chain per instance); set a stable one per replica (StatefulSet name, systemd host) so a restart continues the same chain |
| `AUDIT_LOG_CHECKPOINT` | `100` | Every n events an `audit.checkpoint` event with the current head hash, an anchor in the external copies (`0`: off) |
| `AUDIT_LOG_SYSLOG` | (none) | Forward to syslog (RFC 5424, facility authpriv): `udp://host:514`, `tcp://host:514` or `tls://host:6514`; best effort with retries |
| `AUDIT_LOG_SYSLOG_CA_FILE` | (system CAs) | PEM file of the CA for `tls://` |
| `AUDIT_LOG_OTLP_URL` | (none) | Send to an OTLP/HTTP logs endpoint (JSON), e.g. `http://otel-collector:4318/v1/logs` |
| `AUDIT_LOG_OTLP_HEADERS` (`_FILE`) | (none) | Extra headers, `name=value,name=value` (e.g. `authorization=Bearer change-me`) |
| `AUDIT_LOG_WEBHOOK_URL` | (none) | POST every event as JSON to this address |
| `AUDIT_LOG_WEBHOOK_AUTH` (`_FILE`) | (none) | `Authorization` header of the webhook, e.g. `Bearer change-me` or `Splunk change-me` |
| `AUDIT_LOG_WEBHOOK_FORMAT` | `json` | `json` (the event) or `splunk` (HTTP Event Collector envelope, batches) |
| `AUDIT_COMMENT_MODE` | `off` | Comment field per secret (form and API, `comment` / `X-Audit-Comment`): `off`, `optional` or `required`. Needs `AUDIT_LOG_ENABLE`. It goes into the audit log and onto the status page, never into the secret |
| `AUDIT_COMMENT_MAX` | `500` | Most characters of a comment (10 to 2000) |

### API tokens and admins (`API_TOKEN*`, `ADMIN_*`)

Need sign-in. See [API tokens](#api-tokens) below.

| Variable | Default | Meaning |
|---|---|---|
| `API_TOKEN_ENABLE` | `false` | `true`: signed-in users make personal API tokens on the page "API tokens" (user menu). A token acts as its owner, is shown once and stored only as an HMAC |
| `API_TOKEN_REQUIRED` | `false` | `true`: outside this server's own pages the API takes only these tokens: no anonymous calls, no session cookies from scripts, no other bearer tokens (`AUTH_API_AUDIENCE`) |
| `API_TOKEN_USERS`, `API_TOKEN_GROUPS` | (everyone signed in) | Only these addresses / groups (as in the groups claim; Entra: object ids) may make tokens: the "activation" by the admins. Taken off the list, a user's tokens stop working too (groups as of the last sign-in) |
| `API_TOKEN_IP_BINDING` | `optional` | `required`: every token must name the IP addresses or networks (IPv4/IPv6 CIDR) it works from; any other address is refused (403) and logged, which stops passing tokens on |
| `API_TOKEN_EXPIRY_OPTIONS` | `30d,60d,90d,never` | Lifetimes a user may pick: `d` days, `w` weeks, `mo` calendar months, `y` calendar years, `never` ([durations](#durations); `m` is minutes, too short for a token) |
| `API_TOKEN_DEFAULT_EXPIRY` | `90d` (or the longest choice) | Preselected lifetime; added to the choices if missing |
| `API_TOKEN_MAX_EXPIRY` | `never` (no cap) | Longest lifetime allowed, e.g. `1y`: longer choices and `never` disappear, the server refuses them. Counts for existing tokens too, from their creation: a lowered limit ends older tokens |
| `MCP_OAUTH_TOKEN_EXPIRY` | `1d` | Lifetime of the token an MCP client gets by signing in (`MCP_OAUTH_ENABLE`): `d`, `w`, `mo` (months), `y` or `never` ([durations](#durations)), at most `API_TOKEN_MAX_EXPIRY`; not limited to `API_TOKEN_EXPIRY_OPTIONS`. No refresh tokens: the client signs in again when it expires |
| `API_TOKEN_MAX_PER_USER` | `10` | Active tokens per user, 0 to 1000 (`0`: no limit). Only active tokens count; revoked and expired ones do not. At the limit the API tokens page shows "10 of 10 active tokens" and a notice instead of the form, and the API refuses with `400 too_many_tokens` (logged as `api.token_create_denied`, reason `limit_reached`) |
| `API_TOKEN_RATE_LIMIT` | `0` (off) | Calls per token per `RATE_LIMIT_WINDOW` |
| `API_TOKEN_PREFIX` | `vnly_` | The start of new tokens (`<prefix><id>_<secret>`), what secret scanners look for: a letter, then up to 31 letters, digits or `_`. Tokens made before a change keep their prefix and keep working; the token list shows each token with its own prefix |
| `API_TOKEN_COMMENT` | `optional` | `required`: every POST with a token needs a comment (`X-Audit-Comment` or `comment`); needs `AUDIT_LOG_ENABLE` |
| `API_TOKEN_ALLOWED_SCOPES` | `create,read,status,burn` | What users may give their tokens: `create` (create secrets), `read` (retrieve/open them), `status` (status page), `burn` (destroy a secret by its receipt), or `none`. The form then offers only "only create", "only retrieve", "both" and the status and burn boxes as far as allowed. Tokens and admin policies made while `status` still included burn keep both; a value set here or in `API_TOKEN_SCOPES_BY_GROUP` with `status` but without `burn` no longer allows burn |
| `API_TOKEN_DEFAULT_SCOPES` | `create,status,burn` (within the allowed ones) | Preselected in the form and used when the API call names no `scopes`; must be within `API_TOKEN_ALLOWED_SCOPES` |
| `API_TOKEN_SCOPES_BY_GROUP` | (none) | Other scopes for the members of groups, wins over `API_TOKEN_ALLOWED_SCOPES` (several groups add up): `<group>=<scopes>;...`, e.g. `/support=read;/it=create,read,status,burn` (Entra: object ids). For GitOps |
| `API_TOKEN_ADMIN_POLICY_ENABLE` | `true` (with admins) | Admins set the scopes and the token limit per user and per group on `/admin` ("Token permissions", stored in Redis). Order: user > group > `API_TOKEN_SCOPES_BY_GROUP` > `API_TOKEN_ALLOWED_SCOPES` / `API_TOKEN_MAX_PER_USER`. Needs `ADMIN_USERS` or `ADMIN_GROUPS` and `ADMIN_ENABLE`: unset it is off without them, an explicit `true` is an error |
| `ADMIN_USERS`, `ADMIN_GROUPS` | (none) | Admins get the whole admin interface (`/admin`, "Administration" in the user menu) and the admin API. `ADMIN_GROUPS` as in the groups claim, like `RECIPIENTS_GROUPS` (Keycloak: `/vanishly-admins`; Entra: the object id); see [Admin interface](#admin-interface) |
| `ADMIN_ENABLE` | `true` | The admin interface and the admin API at all (`false`: neither) |
| `ADMIN_AUDIT_VIEW_ENABLE` | `true` | The "Audit log" tab; needs `AUDIT_LOG_ENABLE` with `AUDIT_LOG_FILE` or `AUDIT_LOG_REDIS_ENABLE=true` |
| `MY_SECRETS_ENABLE` | `true` (with `AUDIT_LOG_REDIS_ENABLE=true`) | "My secrets" in the user menu (`/secrets`, `GET /api/v1/me/secrets`): every signed-in user sees the secrets they created and those for them or one of their groups, as the audit log knows them (metadata only, like the admins' Secrets tab). Only with sign-in; `false`: no entry, page and endpoint answer 404. `true` without `AUDIT_LOG_REDIS_ENABLE=true` is an error |
| `MY_SECRETS_DETAILS_ENABLE` | `true` | The refs on "My secrets" open the status page of the user's own secrets (`/secrets/<ref>`, `GET /api/v1/me/secrets/{ref}`, `POST .../burn`): state, views and who opened them (`RECEIPT_SHOW_VIEWER`) as with the receipt link, but without the link, and the burn button (`BURN_ENABLE`). Only for the creator, not for recipients; with the `CREATE_ALLOWED_IPS` like the receipt page. Admins get the same for every secret from the Secrets tab (`/admin/secrets/<ref>`, `GET /api/v1/admin/secrets/{ref}`; burn with `ADMIN_BURN_ENABLE`). Needs `RECEIPT_ENABLE` (a receipt kept for `RECEIPT_KEEP`) and `AUDIT_LOG_REDIS_ENABLE=true`, "My secrets" also `MY_SECRETS_ENABLE`; `false`: plain refs, pages and endpoints answer 404 |
| `ADMIN_BURN_ENABLE` | `true` | Admins may burn any secret that is not yet opened, expired or burned ("Burn" in the Secrets tab, `POST /api/v1/admin/secrets/{ref}/burn`); needs `ADMIN_ENABLE`, admins, `BURN_ENABLE` and `AUDIT_LOG_REDIS_ENABLE=true`: left empty it switches itself off without them, set to `true` without them the start stops |
| `API_SERVICE_ACCOUNT_ENABLE` | `true` | Service accounts: API-only accounts (e.g. `api_aap`) that admins make on `/admin` and issue tokens for; they cannot sign in. Their owners, named by an admin, manage them under "My service accounts" (`/settings/service-accounts`) |
| `API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE` | `false` | Service accounts can be chosen as recipients ("Only for these people") and as responsible: both fields get a search for the enabled service accounts by name (badge "Service account"), the API takes their names in `recipientServiceAccounts` and `responsibleServiceAccounts`. They are checked against Vanishly's own list, not the directory, also with `RECIPIENTS_DIRECTORY_ONLY` / `RESPONSIBLE_DIRECTORY_ONLY`; unknown or disabled ones are refused (`400 unknown_service_account`). As recipient only a token of that service account with `read` opens the secret (next to the other recipients); it still needs the full link, the key is only there. As responsible its token sees the status (`status`) and burns it (`burn`). A disabled service account has no working tokens; deleted and made again under the same name it is a new account and gets none of the old one's secrets. Every signed-in sender sees the names of the enabled service accounts in the search (`GET /api/v1/people/service-accounts`). Needs `API_SERVICE_ACCOUNT_ENABLE`: an explicit `true` without it is an error |
| `API_SERVICE_ACCOUNT_OWNERS_ENABLE` | `true` | Owners of service accounts: people an admin names in the service account's form manage it under "My service accounts" in the user menu (`/settings/service-accounts`, `/api/v1/service-accounts`). Off: no menu entry, page or API, the owners fields are hidden and stored owners stay. Needs `API_SERVICE_ACCOUNT_ENABLE`: unset it is off without it, an explicit `true` is an error |
| `API_SERVICE_ACCOUNT_OWNER_RIGHTS` | `issue,rotate,revoke,edit,secrets` | What owners may do at most; within this, the admin ticks per service account what its owners may do: `issue`, `rotate`, `revoke` (the service account's tokens), `edit` (note, default networks), `secrets` (under "My secrets": the status of the secrets the service account created, and burning them), or `none`. Disabling, deleting, owners, the token limit and the scope `admin` always stay with admins |
| `API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS` | `issue,rotate,revoke,secrets` | What is ticked for the owners of a new service account: in the form, and over the API when `ownerRights` is left out (an explicit list, also an empty one, wins). The same values as `API_SERVICE_ACCOUNT_OWNER_RIGHTS`, or `none`; only what that allows takes effect. Existing service accounts keep their rights |
| `API_SERVICE_ACCOUNT_OWNER_TYPES` | `users,groups` | Who can be an owner: `users` (sign-in addresses), `groups` (every member of the group, as the groups claim, the directory or local groups give it; with Entra ID the object id), or `users,groups`. Entries of a type switched off are refused when saving and do not count; stored ones stay. Without groups from the sign-in `groups` is left out (an explicit setting with `groups` is an error) |
| `API_SERVICE_ACCOUNT_OWNER_USERS_FILTER` | (any) | Only addresses that match this regular expression (case-insensitive, not anchored) can be owners, e.g. `@example\.com$`. Others are refused when saving (`400 owner_not_allowed`), left out of the form's people search and stored ones that no longer match do not count. Checked at startup |
| `API_SERVICE_ACCOUNT_OWNER_GROUPS_FILTER` | (any) | The same for owner groups, on the group as entered (name, Keycloak: the path; the form's group search, `RECIPIENTS_GROUPS`, shows only matching names), e.g. `^(team\|dept)-`. Not available with Entra ID (owner groups are object ids there; the start stops) |
| `API_ADMIN_TOKEN_ENABLE` | `true` (with admins) | The scope `admin` for service accounts' tokens: every admin function over the API; and `services`: only service accounts (for pipelines, never `admin`). Only a signed-in admin can give them. Needs `API_SERVICE_ACCOUNT_ENABLE`, admins and `ADMIN_ENABLE`: unset it is off without them, an explicit `true` is an error |
| `API_ADMIN_TOKEN_REQUIRE_IP` | `true` | Admin tokens (`admin`, `services`) must name the IP networks they work from, in the request itself: the service account's networks (which its owners may edit) are not taken over |
| `API_ADMIN_TOKEN_MAX_EXPIRY` | `90d` | Longest lifetime of an admin token (`admin`, `services`) (`d`, `w`, `mo`, `y`; [durations](#durations)); like `API_TOKEN_MAX_EXPIRY` also for existing tokens |
| `API_ADMIN_TOKEN_CAN_ISSUE_ADMIN` | `true` | An admin token may issue further admin tokens and, with `AUTH_PROVIDER=local`, create or promote admin accounts and set their passwords (`false`: only a signed-in admin; an admin token then changes one account at a time, a parallel change of the same account gets `409 busy`) |
| `API_ADMIN_COMMENT` | `required` | Every admin API call with a token needs `X-Audit-Comment` (`optional`: not) |

The container sets `NODE_ENV=production`, `HOST=0.0.0.0`, `PORT=3000` and
`TEMPLATE_DIR=/var/lib/vanishly/templates`.

## Redis

Vanishly needs Redis 7 or newer (Valkey works too). Every key expires on its
own, so no cleanup job is needed.

The Compose file runs Redis **without persistence** (`--save ""
--appendonly no`): secrets never touch the disk, and a Redis restart drops
the open ones. To keep secrets across restarts, accept that the ciphertext
lands on disk and change the command to `redis-server --appendonly yes`
with a volume for `/data`. The ciphertext alone is useless without the key
in the link.

`--maxmemory-policy volatile-ttl` lets Redis drop the secrets closest to
expiry first if memory runs out; raise `--maxmemory` for heavy use.

**External Redis** (a managed service, a shared cluster): point `REDIS_URL`
(or `REDIS_URL_FILE`) at it, e.g.
`rediss://app:change-me@redis.example.com:6380/0`, with `REDIS_TLS_CA_FILE`
for an own CA and `REDIS_PREFIX` to share it with other apps. With Docker
Compose, remove the `redis` service and the `depends_on: [redis]` line of
`vanishly` from your copy of `docker-compose/standalone/docker-compose.yml` and set `REDIS_URL` in
`.env`. With Helm: `redis.enabled=false` and `redis.external.url` or
`redis.external.existingSecret` (see the chart README). The Redis user needs
the commands `GET`, `SET`, `HSET`, `HGETALL`, `HMGET`, `EXPIRE`/`PEXPIREAT`,
`DEL`, `EVAL`/`EVALSHA` (the view script) and `PING` on keys with the prefix;
`+@all ~vanishly:*` is the simple ACL.

## HTTPS in the container

By default Vanishly speaks plain HTTP on `PORT` and TLS ends at the reverse
proxy. With `TLS_CERT_FILE` and `TLS_KEY_FILE` it speaks HTTPS itself, on
the same `HOST` and `PORT`: to encrypt the hop from the proxy to the
container, or to run without a proxy. Both must be set (or neither); a file
that cannot be read, holds no PEM certificate or key, or a key that does not
match the certificate stops the start with exit code 78. The certificate
file may hold the chain (server certificate first). The key must be
readable by the container user (`node`, uid 1000); an encrypted key needs
`TLS_KEY_PASSPHRASE_FILE`.

The other `TLS_*` settings need `TLS_CERT_FILE` and `TLS_KEY_FILE` and are
checked at start as well (exit code 78, the message names the setting and
the file, never key material):

- **`TLS_CA_FILE`** (mutual TLS): Vanishly asks every client for a
  certificate and refuses the connection without one of this CA. Give the
  reverse proxy a client certificate of it (nginx: `proxy_ssl_certificate`
  and `proxy_ssl_certificate_key`), so only the proxy can reach the
  container. The container's health check then shows `TLS_CERT_FILE` as its
  client certificate: that works when the same CA signed the server
  certificate and the certificate allows client use (no extended key usage,
  or `clientAuth` next to `serverAuth`).
- **Defaults:** TLS 1.2 and 1.3 (no older versions), the server's order
  of suites wins. TLS 1.3 uses its three AEAD suites (`TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`). TLS 1.2 uses a
  "high" list of only ECDHE key exchange (forward secrecy) with AEAD
  ciphers: `ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256`.
  Not OpenSSL's `HIGH` keyword: that still has CBC suites and RSA key
  exchange without forward secrecy. The key exchange offers the hybrid
  post-quantum group `X25519MLKEM768` first (current browsers, curl and
  OpenSSL 3.5 use it), then `X25519`, `secp256r1`, `secp384r1`; it
  protects recorded traffic against later decryption by a quantum
  computer ([SECURITY.md](SECURITY.md#quantum-computers)). The container
  image (Node.js 26, OpenSSL 3.5) has it; with an older OpenSSL (a
  distribution's Node.js) the default leaves it out.
- **`TLS_DH_PARAM_FILE`**: only for DHE suites you add to `TLS_CIPHERS`
  (the default has none); ECDHE and TLS 1.3 do not use it. A standard
  group is enough: `openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out dhparam.pem`.
- **`TLS_MIN_VERSION=TLSv1.3`** refuses TLS 1.2 clients; then
  `TLS_CIPHERS` and `TLS_DH_PARAM_FILE` have no effect.
- **`TLS_CIPHERS`**: an OpenSSL cipher list for TLS 1.2 instead of the
  default (TLS 1.3 suite names such as `TLS_AES_256_GCM_SHA384` may be
  added).
- **`TLS_GROUPS`**: the key exchange groups instead of the default, e.g.
  `X25519:secp256r1` without post-quantum.

There is no host name setting: the client checks its host name against the
certificate, and the server has nothing to choose with it (SNI picks a
certificate only where there are several).

A renewed certificate (cert-manager, certbot, an own script) is picked up
within a minute, without a restart: Vanishly checks the certificate, key,
passphrase, CA and DH files every 60 seconds. If the new files do not fit together (e.g. only one written yet),
it keeps the old certificate, logs a warning and tries again at the next
change. The container's health check speaks HTTPS too and accepts a
self-signed certificate.

With Docker Compose, mount a folder with the two files read-only in your
`docker-compose.override.yml` and set the paths in `.env`:

```yaml
services:
  vanishly:
    volumes:
      - ./tls:/etc/vanishly/tls:ro
```

```dotenv
TLS_CERT_FILE=/etc/vanishly/tls/tls.crt
TLS_KEY_FILE=/etc/vanishly/tls/tls.key
```

Then point the proxy at `https://` (see
[INSTALLATION.md](INSTALLATION.md#https-in-the-container)). Without a
proxy, publish the port and set `BASE_URL=https://...` and
`HSTS_ENABLE=true`; leave `TRUST_PROXY=false`, as nobody in front reports
the client address. With Helm, `tls.secretName` mounts an existing TLS
Secret (see the [chart README](../charts/vanishly/README.md#https-in-the-container)).

## Outgoing proxy

With sign-in, Vanishly calls the provider (discovery, token, keys) and,
with a directory, its API. Behind an outgoing HTTP(S) proxy set the
standard variables; Node.js uses them only with `NODE_USE_ENV_PROXY=1`:

```sh
NODE_USE_ENV_PROXY=1
HTTPS_PROXY=http://proxy.example.com:3128
HTTP_PROXY=http://proxy.example.com:3128
NO_PROXY=localhost,127.0.0.1,redis
```

Compose passes them from `.env`; with Helm put them into `extraEnv`. Redis
is reached directly (not through the proxy). A reverse proxy in front of
Vanishly is a different matter: `TRUST_PROXY` and `BASE_URL`, see
[INSTALLATION.md](INSTALLATION.md).

## Minimum lengths and passphrase rules

`SECRET_MIN_CHARS`, `PASSPHRASE_MIN_LENGTH`, `PASSPHRASE_COMPLEXITY` and
`PASSPHRASE_REQUIRED` show on the form ("At least 12 characters. Must contain
an upper-case letter, a digit.", "Passphrase (required)") and the browser
refuses input that breaks them, with a message. The classes are
Unicode-aware (`Ä` counts as upper case); a space is not a symbol.

The server enforces them as far as it can see the data:

- `POST /api/v1/share` (plaintext from scripts): all rules.
- `POST /api/v1/secrets` (encrypted in the browser): the secret length is
  judged from the size of the ciphertext (UTF-8 bytes; a secret with enough
  characters is never refused, a very short one with many multi-byte
  characters can pass), a missing passphrase is refused with
  `PASSPHRASE_REQUIRED`. The passphrase length and complexity cannot be checked: the
  passphrase never leaves the browser, which is the point of the end-to-end
  encryption.

## IP access

Off by default; set only in the environment (`.env`, Helm `config`), never
in the UI. Each list holds IP addresses or networks (IPv4/IPv6 CIDR such as
`203.0.113.0/24, 2001:db8::/32`), comma-separated, at most 100; an invalid
entry stops the start (exit code 78).

- `*_ALLOWED_IPS` set: only these networks may do it. Empty: everybody.
- `*_DENIED_IPS`: these never may, also when they are in the allowed list.
- The client IP is the one the rate limits see: behind a reverse proxy set
  `TRUST_PROXY`, or every visitor has the proxy's address.
- Refused: pages answer 403 "This is not available from your network.",
  the API `403 ip_denied` (in the audit log as `api.request_denied`). A
  refused read uses no view.
- Sign-in (`/auth/*`), "My secrets", API token pages and static files are
  never restricted.

Example: only the office creates, a partner network may not read, the
admin area only from the admin VPN:

```sh
CREATE_ALLOWED_IPS=198.51.100.0/24
READ_DENIED_IPS=203.0.113.0/24
ADMIN_ALLOWED_IPS=192.0.2.0/28
```

**Lockout:** a wrong `ADMIN_ALLOWED_IPS` (or your own address in
`ADMIN_DENIED_IPS`) locks you out of `/admin`. Fix the setting and restart;
nothing else is changed.

## API access

- **Default:** the API is open like the web form; whoever can reach the
  site can create secrets with it, from a browser or a script.
- **`API_ENABLE=false`:** the API answers only the pages of this server.

The server recognises its own pages by the
`Sec-Fetch-Site: same-origin` header that browsers send. A script can fake
it, so `API_ENABLE=false` keeps honest scripts and casual
users out, but it does not lock the site: anyone who can open the form can
create secrets with it. To limit who may create secrets, use the built-in
[sign-in](#sign-in-and-recipients) (`AUTH_PROVIDER`), or put a login in
front of `/` and `/api/v1/secrets` in the reverse proxy (or keep the site in
your VPN) and leave `/s/`, `/api/v1/secrets/{id}` and the static files open
for the recipients.

## MCP server

AI clients that speak the [Model Context Protocol](https://modelcontextprotocol.io)
(Claude, VS Code/Copilot, Cursor, ...) use Vanishly at `<BASE_URL>/mcp`
(Streamable HTTP, one JSON answer per request, no sessions). On by default
(`MCP_ENABLE`, with `API_ENABLE`). Its tools that hand the plaintext to the
server, `create_secret` and `open_secret`, are only there with
`MCP_SERVER_CREATE_ENABLE=true` / `MCP_SERVER_OPEN_ENABLE=true` (both off by default).

Protocol versions (`MCP_PROTOCOL_VERSIONS`, all three by default):
`2026-07-28` (stateless: no `initialize`, `server/discover`, the version and
client capabilities in each request's `_meta`) and `2025-11-25` /
`2025-06-18` (with `initialize`). After `initialize`, every request needs
the `MCP-Protocol-Version` header; with `2026-07-28` also `Mcp-Method`
and, for `tools/call`, `Mcp-Name`, matching the body. A missing or
differing header is refused (`400`, `-32020`), an unknown version too
(`400`, `-32022`, with the supported ones). `GET` and `DELETE` answer
`405`; answers carry `Cache-Control: no-store`; `/mcp` has its own rate
limit counter (`RATE_LIMIT_READ`). Tool arguments are checked against the
tool's input schema (unknown fields too) before the API is called.

| Tool | Runs | Needs |
|---|---|---|
| `create_secret` | `POST /api/v1/share`: the secret is encrypted on the server, the answer has `shareUrl` (for the recipient) and `receiptUrl` | `MCP_SERVER_CREATE_ENABLE` |
| `open_secret` | `POST /api/v1/open`: opens a link (uses up a view), the server decrypts, the answer has the secret | `MCP_SERVER_OPEN_ENABLE` |
| `list_my_secrets` | `GET /api/v1/me/secrets`: the person's secrets (created by them or for them), metadata only, each with its `ref`; optional `status`, `limit`. A secret's comment comes as `creatorComment`: text of its creator, possibly someone else, for the model to treat as data | sign-in, `MY_SECRETS_ENABLE` |
| `burn_my_secret` | `POST /api/v1/me/secrets/{ref}/burn`: burns a secret the person created, by its `ref`, after the person's yes ([below](#confirmation-of-burns-over-mcp)) | also `MY_SECRETS_DETAILS_ENABLE`, `BURN_ENABLE` |
| `get_secret_status` | `GET /api/v1/receipts/{id}`, by receipt id or link | `RECEIPT_ENABLE`, `API_RECEIPT_ENABLE` |
| `burn_secret` | `POST /api/v1/receipts/{id}/burn`, after the person's yes ([below](#confirmation-of-burns-over-mcp)) | also `BURN_ENABLE` |

Creating and opening secrets over MCP have their own switches, apart from
the API's: `MCP_SERVER_CREATE_ENABLE` and `MCP_SERVER_OPEN_ENABLE` (both off
by default). So scripts can use `POST /api/v1/share` while AI clients
cannot create, or the other way round. With them off, MCP can only list the person's secrets, show their status and burn
them. Each tool is the API call itself: the
same limits, switches, rate limits and audit events (route `/api/v1/...`);
a refusal comes back as a tool error with the API's `error` code.

- **Without sign-in** (`AUTH_PROVIDER=none`) MCP can do what the open API
  can: anyone who reaches `/mcp` can create secrets and, with a receipt,
  see or (after the person's yes) burn them.
- **With sign-in** the client sends `Authorization: Bearer vnly_...` (an
  [API token](#api-tokens)) and acts as its owner, with the token's scopes
  (`create`, `read` for `open_secret`, `status`, `burn`); `API_TOKEN_REQUIRED` applies as on the API. With
  `API_TOKEN_ENABLE=true` the client gets that token itself by a sign-in in the
  browser ([below](#sign-in-of-mcp-clients-mcp_oauth_enable)).
- A browser `Origin` other than this server is refused (403).
- With `AUDIT_LOG_ENABLE=true` every call is logged: `mcp.tool_called` (tool,
  client name and version, protocol version, outcome), `mcp.request`
  (other methods) and `mcp.request_denied` (reason, e.g.
  `origin_not_allowed`, `header_mismatch`, `unsupported_protocol_version`),
  besides the API's own events.
- The plaintext of `create_secret` and `open_secret` passes through the AI
  client and its provider. Keep that in mind for what you let an assistant
  share or open.

### Confirmation over MCP (`CONFIRM_CHECKBOX_ENABLE`)

With `CONFIRM_CHECKBOX_ENABLE=true`, `create_secret` asks the person every time,
through the AI client (MCP [elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation),
form mode): a yes/no question with the rule of the form's checkbox
(`CONFIRM_TEXT...`), in the language of the request. Before it Vanishly
looks at the secret and warns when it seems to hold more than one
password: a link, an email address, a user name (`user:`, `login=`, ...),
a `name:password` pair, a host name or IP address, or several lines. The
warning names only the kind, never the text. Only after the person's yes
does the server create the secret with `"confirmed": true`; the tool has
no `confirmed` argument, so the model cannot confirm. No yes (declined,
cancelled): tool error `confirmation_declined`, nothing stored.

This needs protocol `2026-07-28` and a client that declares elicitation
(form mode); the question goes as an `input_required` result and the
client retries with the answer (multi round-trip, no session). Older
protocol versions and clients without elicitation cannot be asked: the
tool refuses with `confirmation_unavailable` and stores nothing (fail
closed). `get_secret_status` is not affected; burns always ask (below).

### Confirmation of burns over MCP

`burn_secret` and `burn_my_secret` always ask the person the same way,
whatever `CONFIRM_CHECKBOX_ENABLE` says: burning cannot be undone, and the
comments `list_my_secrets` shows come from the secrets' creators, so a
comment could ask the model to burn something. The question names the
secret (`ref` or receipt id), in the language of the request; only the
person's yes burns it. Declined or cancelled: `confirmation_declined`;
an older protocol or a client without elicitation (form mode):
`confirmation_unavailable`, nothing burned (fail closed). Such clients
can still burn on the status page or over the API.

`open_secret` (`MCP_SERVER_OPEN_ENABLE`) asks the same way before every
open (since 6.0): it uses up a view and hands the text to the model, and a
link in a document or mail could ask the model to open it. The question
names the secret's id, never its key; without the person's yes nothing is
opened (`confirmation_declined`, `confirmation_unavailable`).

```json
{ "mcpServers": { "vanishly": { "type": "http", "url": "https://ots.example.com/mcp",
  "headers": { "Authorization": "Bearer vnly_..." } } } }
```

### Sign-in of MCP clients (`MCP_OAUTH_ENABLE`)

With sign-in and `API_TOKEN_ENABLE=true` an MCP client needs no token made by
hand. Add only the URL; on the first call the client opens the browser,
the person signs in with this server's sign-in (any `AUTH_PROVIDER`: Entra
ID, Keycloak and the other OIDC providers, local accounts) and confirms on
the page "Allow access", and the browser goes back to the client on its
local port. This is the [MCP authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization):
OAuth 2.1 with the authorization code flow and PKCE (S256), a loopback
redirect (RFC 8252), protected resource metadata (RFC 9728), authorization
server metadata (RFC 8414) and dynamic client registration (RFC 7591).
Vanishly is the authorization server itself; the sign-in provider needs no
change (no new redirect URI, no app registration).

```sh
claude mcp add --transport http vanishly https://ots.example.com/mcp
```

```json
{ "mcpServers": { "vanishly": { "type": "http", "url": "https://ots.example.com/mcp" } } }
```

- `/mcp` then needs a signed-in person: without a token (or with an
  unknown, revoked or expired one) it answers `401` with
  `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp", scope="create status burn"`,
  which starts the sign-in.
- The client gets a normal [API token](#api-tokens) of the person, named
  `MCP: <client name>`: on the "API tokens" page, revocable there and on
  `/admin`, counting towards `API_TOKEN_MAX_PER_USER`, with the scopes the
  client asks for within the person's policy (else the default scopes),
  the lifetime `MCP_OAUTH_TOKEN_EXPIRY` (default `1d`) and no refresh
  token: when it expires, the client signs in again. The token is bound to
  `/mcp` (audience, RFC 8707): on `/api/v1/*` it is refused (`401
  invalid_token`, logged as `api.token_audience_denied`). Its scopes are
  only those the tools need (`create`, `status`, `burn`; never `read`); a tool
  call without the needed scope answers `403` with
  `WWW-Authenticate: Bearer error="insufficient_scope"`. With
  `API_TOKEN_IP_BINDING=required` it is bound to the address the client
  fetched it from. `API_TOKEN_USERS` / `API_TOKEN_GROUPS` decide who may.
  The audit log has it as `api.token_created` with `details.via: oauth`
  and `details.client`.
- Only redirect URIs on a loopback address (`http://127.0.0.1:<port>`,
  `http://localhost:<port>`, `http://[::1]:<port>`) are accepted, so
  desktop and command line clients work; web clients (e.g. connectors in
  claude.ai) do not.
- With `BASE_URL` on a path (`https://example.com/ots`) clients look for
  `/.well-known/oauth-authorization-server/ots` at the host's root; route
  that to Vanishly's `/.well-known/oauth-authorization-server` in the
  reverse proxy.
- `MCP_OAUTH_ENABLE=false`: no OAuth endpoints, `/mcp` as without it.

## Clients

Vanishly has client libraries and a command line client `vanishly`
([CLIENTS.md](CLIENTS.md)). They encrypt and decrypt on the user's machine
like the web pages, so they need none of the `*_SERVER_*_ENABLE`
switches.

The image has the command line client for 14 platforms in
`/app/downloads`; `/downloads` offers them with five checksums each
(SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512), the checksum files
(`/downloads/SHA256SUMS`, ...) and how to check the signature of the GitHub
release. `GET /api/v1/downloads` gives the same as JSON. `DOWNLOADS_ENABLE=false`
switches both off. The archive (`make package`) has no binaries; put them
into `/opt/vanishly/downloads` yourself (`make clients` builds them) or
leave the page off.

### Client versions

Each client sends `X-Vanishly-Client: <name>/<version>` (e.g. `cli/3.2.0`,
`go/3.2.0`). With these two settings the server can steer old clients:

| Setting | Client below it |
|---|---|
| `CLIENT_RECOMMENDED_VERSION` | works; the answer has `X-Vanishly-Client-Recommended: <version>` and the command line client prints a notice with the link to `/downloads` |
| `CLIENT_MIN_VERSION` | gets `426 {"error": "client_outdated", "minVersion": ..., "downloadUrl": ...}` for every API call |

Both take `x.y.z` and are empty by default (no rule). Requests without the
header (curl, own code) and development builds (no `x.y.z` version) are not
affected: this keeps clients current, it is no access control.

Each release also has minimum versions built in, per client name
(`CLIENT_MIN_VERSIONS` in `src/downloads.js`). They are empty, so every
version works, until a client version has a known vulnerability (CVE): then a
release raises the minimum of that client, and the server refuses the older
ones like `CLIENT_MIN_VERSION` (`426 client_outdated`, `minVersion` is the
higher of both). `CLIENT_MIN_VERSION_BUILTIN_ENABLE=false` (default `true`)
turns the built-in minimums off, e.g. to keep an old client working for a
while; `CLIENT_MIN_VERSION` still applies.

```bash
CLIENT_RECOMMENDED_VERSION=3.2.0   # 3.1.x still works, with a notice
CLIENT_MIN_VERSION=3.0.0           # 2.x is refused
```

**Creating only with Vanishly clients.** With `API_CREATE_ENABLE=vanishly`
(the default) `POST /api/v1/secrets` takes, besides this server's
form, only requests whose `X-Vanishly-Client` has the form `<name>/<version>`.
Every Vanishly client sends it, also with an own client name and in
development builds. curl and own code get `403 {"error": "client_required",
...}`; to let them create again, set `API_CREATE_ENABLE=true`, or send the
header yourself. Anyone can set the header, so this is a guard against
hand-made scripts that might encrypt wrongly, no access control: to decide
who may create, use sign-in with `AUTH_CREATE` and API tokens
(`API_TOKEN_REQUIRED`, `API_TOKEN_ALLOWED_SCOPES`).

## Sign-in and recipients

With any `AUTH_PROVIDER`:

- **Senders** sign in with the "Sign in" link (`AUTH_CREATE=signed-in`, the
  default), then see the field "Only for these people". They add e-mail
  addresses (the user name, UPN or e-mail of the account) and, with
  `RECIPIENTS_GROUPS`, groups. Without anybody listed, the secret works as
  before: anyone with the link.
- **Recipients** of a restricted secret see "Sign in to show it". After the
  sign-in they come back to the same link (the key after `#` is kept in
  the browser tab meanwhile) and can open it if one of their addresses or
  groups is on the list. Anybody else gets "not shared with your account"
  and the API answers `401 login_required` or `403 not_recipient`; neither
  uses a view or a passphrase attempt.
- The key stays in the link: the server still cannot read a secret, the
  sign-in is a second lock on top.
- The server compares the addresses case-insensitively with names the
  account cannot pick itself: the verified `email` (Entra: the sign-in
  name). A sign-in without such an address is refused. The groups come
  from the groups claim of the ID token or, for Google, from the
  directory. What each provider sends and how to set it up:
  [providers](providers/README.md).
- `AUTH_ALLOWED_DOMAINS` limits who may sign in at all, by the domain of
  the address (Google: and the Workspace domain).
- With `RECIPIENTS_GROUPS` the form has a group search (type at least 2
  letters, pick a suggestion): over the listed groups, or with `*` over
  the groups of the directory. Every signed-in sender can see the group
  names.
- With `RECIPIENTS_USER_GROUPS` the address field also searches people, see
  [People search](#people-search).
- Redis stores the recipients only as keyed hashes (HMAC with
  `AUTH_SECRET`), the sessions under a hash of the cookie, with the name,
  the user name and these hashes, with `AUTH_LOGOUT=provider` also the ID
  token (for the sign-out at the provider). No access or refresh tokens are kept.
- **Sign out** ends the session in Vanishly and, with `AUTH_LOGOUT=provider`,
  at the provider (OpenID Connect RP-initiated logout), so the next sign-in
  asks for the account again. Register `<BASE_URL>/auth/logged-out` as post
  logout redirect URI at the provider. "Sign in with another account" always
  asks the provider again (`prompt=login`; Entra and Google: the account
  picker). Providers without a logout endpoint (Google, Cognito,
  JumpCloud): there only Vanishly signs out. The user menu offers "another
  account" only where "Sign out" leaves the provider's session open
  (`AUTH_LOGOUT=local`, a provider without a logout endpoint); with local
  accounts and a provider sign-out "Sign out" is enough. The page of a
  secret for somebody else always offers it.
- **Automatic sign-in** (`AUTH_AUTO_LOGIN_ENABLE=true`): on the first page in a
  browser tab the page asks the provider without showing anything
  (`prompt=none`). Whoever is signed in there (e.g. in Microsoft 365 or the
  company Keycloak) is signed in to Vanishly and lands on the same page, a
  secret link keeps its key; everybody else sees the page as before and
  can use "Sign in".
- While nobody is signed in and creating needs a sign-in
  (`AUTH_CREATE=signed-in`), the header shows no "New secret" link.

### People search

With `RECIPIENTS_USER_GROUPS` and a directory (Entra with `ENTRA_GRAPH_ENABLE=true`,
a preset with `DIRECTORY_ENABLE=true`) the field "Name or e-mail address"
suggests people while the sender types (from 2 letters on): the members of
these groups whose name, e-mail or user name starts with the text (several
groups comma-separated; a person in more than one shows once). Arrow
keys and Enter or a click add a person; several people can be added, and a
full e-mail address still works. A group with the whole company makes the
whole company searchable.

- The person is added with the address they sign in with, so it matches
  their sign-in (Entra with `ENTRA_SHOW_ADDRESS=mail`: their mail address,
  which then matches too).
- When a secret is created, each recipient and responsible person is looked
  up the same way: their full name is shown next to the address on the
  status page, "My secrets" and in the administration ("Bob Example ·
  bob@example.com"). Without the people search, or for an address it does
  not find, only the address is shown.
- At most 10 hits per search, only for signed-in users; nothing goes to
  Redis ([how the search works](providers/README.md#how-the-search-works)).
- The directory access is read-only and differs per provider: see
  [providers](providers/README.md).
- Privacy: every signed-in sender can look up names and addresses of that
  group's members. Pick a group that may be visible to all senders.
- The API keeps taking e-mail addresses in `recipients`; the search
  (`GET /api/v1/people?q=`) is meant for the form.
- Generic `oidc` has no people search; senders type the address.

### Status page

With `RECEIPT_ACCESS=link` (without sign-in the only choice) the status link
is the key: whoever has it sees the state and may burn the secret.

With `RECEIPT_ACCESS=signed-in` (the default when sign-in is on) the status
page asks for a sign-in and shows the status only to:

| Who | Sees the status | May burn |
|---|---|---|
| the creator (the signed-in sender) | yes | yes |
| the responsible people and groups (`RESPONSIBLE_MODE`) | yes | yes |
| who opened the secret (signed in) | yes | no |
| anybody else | no (`403 not_allowed`) | no |
| not signed in | no (`401 login_required`, the page shows "Sign in") | no |

The page then also shows who created it, who is responsible and the
recipients: each person as "Name · address" (the name from the directory
search, or the sign-in name for your own address; else the address alone)
and each group by name. Only the
creator and the responsible people also see who opened it, with the fields
of `RECEIPT_SHOW_VIEWER` (default: name and address), as a history; those
who opened it see only the times. From where (IP address) and with what
(browser, API, token) it was opened, admins see in the Secrets tab. These names and addresses are kept with the receipt
(until `RECEIPT_KEEP` ends), the access rules as keyed hashes. A secret
created without a sign-in (`AUTH_CREATE=anyone`) and without responsible
people, or before this setting existed, keeps the link access.

**Our case: only named people open it, named people look after it.**

```bash
AUTH_PROVIDER=entra            # or keycloak, oidc, ...
RECIPIENTS_MODE=required            # every secret names who may open it
RESPONSIBLE_MODE=required           # and who looks after it
RECEIPT_ACCESS=signed-in        # status only for creator, responsible, openers
RECEIPT_SHOW_VIEWER=name,email # creator and responsible see who opened it
# The API only creates and reveals; the pages keep working:
API_SERVER_CREATE_ENABLE=false
API_SERVER_OPEN_ENABLE=false
API_SECRET_META_ENABLE=false
API_CONFIG_ENABLE=false
API_ME_ENABLE=false
API_INDEX_ENABLE=false
```

### API with sign-in

Pages use the session cookie. For scripts, set `AUTH_API_AUDIENCE`: the API
then accepts an access token of your provider as `Authorization: Bearer
<token>`, checked against the provider's keys, issuer, audience, expiry
and (Entra) tenant. Per provider: [Entra](providers/entra.md#api-tokens)
(expose an API, `api://<client id>`), [Cognito](providers/cognito.md#api-tokens)
(no audience: the app client id). A token for a user can create restricted secrets and open those meant for
that user; a token of an app (client credentials) can create secrets, but
has no user and so cannot open restricted ones; the log and the pages
name it by its display name where the token carries one (Entra:
`app_displayname`), otherwise by its client id. A provider token is no
session: it cannot use the admin API, make API tokens or act as owner of a
service account (403 `session_required`). Without
`AUTH_API_AUDIENCE`, scripts can only create secrets with
`AUTH_CREATE=anyone` and cannot open restricted ones.

## Audit log

`AUDIT_LOG_ENABLE=true` writes one JSON event per action, for example (format
`plain`, pretty-printed; the default `ecs` carries the same content under
ECS names):

```json
{
  "ts": "2026-10-29T21:40:12.418Z",
  "id": "4f0a8f0e-6f52-4b8e-9a8a-1d3c9f0b7a21",
  "type": "secret.created",
  "outcome": "success",
  "actor": { "type": "api_token", "user": "alice@example.com", "name": "Alice Example", "token": { "id": "3f9c0d2a7b1e4c55", "name": "api_aap" } },
  "secret": { "ref": "qL1o0b8c2mJm9wKQe1xXrA", "receipt_ref": "Jx8h1d0a0uQyW3n5cV2pTg" },
  "recipients": { "users": ["bob@example.com"] },
  "details": { "encrypted": "server", "ttl_s": 3600, "expires": "2026-10-29T22:40:12.418Z", "max_views": 1, "passphrase": false, "restricted": true, "size": "<=64B" },
  "comment": "reset a user pw",
  "run_id": "run-4711",
  "source": { "ip": "203.0.113.10", "user_agent": "curl/8.5.0" },
  "http": { "method": "POST", "route": "/api/v1/share" },
  "service": { "name": "vanishly", "version": "1.3.0" },
  "message": "secret.created success by alice@example.com via token api_aap for bob@example.com",
  "audit": { "schema": 1, "seq": 42, "instance": "vanishly-0", "prev_hash": "9b1f...", "hash": "c07a...", "sig": "5e2d..." }
}
```

- **Never in the log:** the secret, its ciphertext, key, passphrase,
  verifier, the URL fragment, a full API token, or a secret/receipt id.
  Secrets are referred to by `ref`, an HMAC of the id: the `secret.created`
  and the later `secret.revealed` of the same secret carry the same `ref`.
- **Tamper evidence:** each event holds its place in the chain of its
  instance (`seq`, `prev_hash`) and `hash` = SHA-256 over the event in
  canonical JSON (keys sorted) without `hash` and `sig`; with
  `AUDIT_LOG_HMAC_KEY` also `sig` = HMAC-SHA256 of the hash. `npm run
  audit:verify -- <file>` (or `node src/audit-verify.js`, in the image
  `docker compose exec vanishly node src/audit-verify.js /path`) reports any
  changed, removed, added or moved event. A cut-off end is found with the
  external copies (checkpoints) and `--expect-head <instance>=<hash>`.
- **Fail closed:** with `AUDIT_LOG_FAIL=closed` (the default) nothing
  happens without its event: see the table above.
- **Run id:** callers send `X-Run-Id` (or `X-Request-Id`); it is in every
  event of the call and comes back in both headers. A W3C `traceparent`
  gives the trace id (`trace.id` / `TraceId`).
- **Several replicas:** each instance keeps its own chain
  (`AUDIT_LOG_INSTANCE`); one file per replica, or the Redis stream /
  stdout for all. A new instance name starts a new chain.
- **Retention:** Vanishly deletes no audit events (unless
  `AUDIT_LOG_REDIS_MAXLEN` trims the Redis stream). Rotate the file with
  `logrotate` (`copytruncate`; the writes continue in the emptied file, so
  it starts mid-chain: verify the rotated files together in order, e.g.
  `cat audit.jsonl.2 audit.jsonl.1 audit.jsonl | node src/audit-verify.js /dev/stdin`)
  and keep them as your rules require; the events hold personal data
  (names, addresses, IPs).

```sh
AUDIT_LOG_ENABLE=true
AUDIT_LOG_FILE=/var/log/vanishly/audit.jsonl
AUDIT_LOG_REDIS_ENABLE=true                      # admin view across replicas
AUDIT_LOG_HMAC_KEY_FILE=/run/secrets/audit_hmac_key
AUDIT_COMMENT_MODE=required
ADMIN_GROUPS=/vanishly-admins
```

## API tokens

With `API_TOKEN_ENABLE=true` every signed-in user (or only `API_TOKEN_USERS` /
`API_TOKEN_GROUPS`) opens "API tokens" in the user menu and makes a token:
name (e.g. `api_aap`), lifetime, allowed addresses, scopes (create secrets,
open secrets, see the status, burn). The token (`vnly_<id>_<secret>`, prefix
`API_TOKEN_PREFIX`) is shown once; Redis keeps only an HMAC of it. The list shows each token with its
expiry, last use, addresses and state; a click revokes it. A user may have
`API_TOKEN_MAX_PER_USER` active tokens (default 10; revoked and expired ones
do not count); the page shows how many are in use.

**What a token may do** is chosen per token: "only create" (secrets),
"only retrieve" (open/pull secrets), "both", plus "see the status" and
"burn" (each on its own: a burn-only token learns only whether the secret
was still there, never its status). Which
of these a user may pick: `API_TOKEN_ALLOWED_SCOPES` for everyone,
`API_TOKEN_SCOPES_BY_GROUP` per group, and with `API_TOKEN_ADMIN_POLICY_ENABLE=true`
per user or group on `/admin` (also the token limit), in this order: user,
group (several add up), `API_TOKEN_SCOPES_BY_GROUP`, the defaults. The
policy of today counts at every call: when an admin takes a scope away,
existing tokens lose it at once (the list marks it "no longer allowed",
calls get `403 insufficient_scope` and `api.scope_denied`); "Also revoke
existing tokens" revokes them instead. Every change is logged
(`admin.token_policy_changed` / `_deleted` with old and new). Admins see and
revoke all tokens on `/admin`.

```sh
curl -s -X POST https://ots.example.com/api/v1/share \
  -H "Authorization: Bearer vnly_..." \
  -H "X-Run-Id: run-4711" -H "X-Audit-Comment: reset a user pw" \
  -H "Content-Type: application/json" \
  -d '{"secret":"s3cret","ttl":3600,"recipients":["bob@example.com"]}'
```

- The audit log shows the owner as actor, with the token's name and id
  (`actor.type: api_token`), the comment, the run id and the address; every
  call also as `api.token_used` with its answer.
- Refused and logged: an unknown or revoked token (`api.token_denied`), an
  expired one (`api.token_expired`), a call from another address
  (`api.ip_denied`, 403 `ip_not_allowed`), a missing scope
  (`insufficient_scope`).
- Strict setup: `API_TOKEN_REQUIRED=true`, `API_TOKEN_GROUPS=<api group>`,
  `API_TOKEN_IP_BINDING=required`, `API_TOKEN_MAX_EXPIRY=1y`,
  `API_TOKEN_COMMENT=required`. Behind a reverse proxy set `TRUST_PROXY`
  right, or the proxy's address is checked instead of the caller's.
- A token picks up the owner's groups at each sign-in of the owner. With a
  directory that knows the groups (`ENTRA_GRAPH_ENABLE=true`, Google with
  `DIRECTORY_ENABLE=true`) it asks it again when used (kept 5 minutes): a group
  left at the provider counts no more, and a user the directory no longer has
  (`404`) has no working tokens; when the directory cannot answer, the groups
  of the last sign-in count. Without such a directory the token keeps the old
  groups until the next sign-in: for a leaver revoke the tokens in "Admin", or
  set `API_TOKEN_MAX_EXPIRY`.

## Admin interface

Admins (`ADMIN_USERS`, or members of `ADMIN_GROUPS`) find "Administration"
in the user menu (`/admin`), with tabs, each at its own address
(`/admin/audit-log`, `/admin/secrets`, `/admin/api-tokens`,
`/admin/service-accounts`, `/admin/token-permissions`, `/admin/users`; old
`/admin?tab=…` links lead there):

| Tab | What | Needs |
|---|---|---|
| Audit log | filter, export (CSV, JSON lines), hash chain check | `AUDIT_LOG_ENABLE` with a file or `AUDIT_LOG_REDIS_ENABLE` |
| Secrets | every secret with creator, recipients, comment, expiry, state (not opened, opened, expired, burned) and who opened it when and how (web page, API, token, IP address and browser as far as `AUDIT_LOG_IP` and `AUDIT_LOG_USER_AGENT` record them); never content or keys; burn a secret that is not opened yet (`ADMIN_BURN_ENABLE`) | `AUDIT_LOG_REDIS_ENABLE=true` |
| API tokens | all tokens of all users and service accounts: owner, scopes, created, last used, expiry, networks, state; revoke | `API_TOKEN_ENABLE` |
| Service accounts | API-only accounts: create, change, disable, delete (revokes their tokens), name their owners (who then manage them and their tokens under "My service accounts"); issue, rotate (with a grace period) and revoke their tokens | `API_SERVICE_ACCOUNT_ENABLE` |
| Token permissions | scopes and token limit per user and group | `API_TOKEN_ADMIN_POLICY_ENABLE` |

Everything there is in the audit log with the admin's name, and also
available over the API (`/api/v1/admin/...`, [INTERFACE.md](INTERFACE.md#admin-api)).

**Admin group with Keycloak:** put the admins into a group (e.g.
`vanishly-admins`), make sure the client's groups mapper puts it into the
`groups` claim (as for `RECIPIENTS_GROUPS`), and set
`ADMIN_GROUPS=/vanishly-admins` (a name without path counts with `/` in
front). Members are admins from their next sign-in; someone taken out of
the group stays admin until their session ends (`AUTH_SESSION_TTL`, default
8 hours) unless "Sign out" or a session end comes first. The same holds for
group owners of service accounts.

**Redis must keep its data.** The secrets tab, the tokens, service accounts
and token permissions live in Redis. Without persistence they are gone
after a Redis restart; `/admin` then shows a warning. Use Redis with an
append-only file (`--appendonly yes`) or snapshots: an external Redis, the
Compose file with a volume, or the Helm chart's `redis.persistence.enabled`.
Note that the (encrypted) secrets are then on disk too.

**Admin tokens** (`API_ADMIN_TOKEN_ENABLE`, on by default with admins): a
signed-in admin issues a service account a token with the scope `admin`
(bound to networks, at most 90 days by default). It can do every admin
function over the API, each call with `X-Audit-Comment`, and by default
issue further admin tokens (`API_ADMIN_TOKEN_CAN_ISSUE_ADMIN=false`: it
cannot, and with local accounts it can neither create or promote an admin
nor set an admin's password, which would be a way to sign in as one).
Personal tokens never get `admin`. For a pipeline that only creates
service accounts and their tokens, an admin gives the scope `services`
instead (same switch, networks, comment and lifetime): it never issues
`admin` or `services` and never touches a service account that holds them
([INTERFACE.md](INTERFACE.md#admin-api)).

**Burning as admin** (`ADMIN_BURN_ENABLE`): the Secrets tab shows "Burn" for every
secret that is not opened, expired or burned yet; after a confirmation the
secret is deleted at once. The audit log gets `secret.burned` with
`reason: admin`, the admin and the comment.

## Languages

Built in (`translations/`): English (`en`), German (`de`), Spanish (`es`),
French (`fr`), Italian (`it`), Dutch (`nl`), Polish (`pl`) and Portuguese
(`pt`). Which one a visitor gets:

1. the language link or menu in the header (`?lang=de`, remembered in the
   `lang` cookie), while it is on (`LANG_SWITCH_ENABLE`, more than one
   language);
2. otherwise the browser (`Accept-Language`), if it names one of the
   served languages (a French browser gets French);
3. otherwise `LANG_DEFAULT` (`en`).

Only the languages in `LANG_AVAILABLE` are served (default: all translations).
`LANG_AVAILABLE=en` makes every page English: `?lang=`, the cookie and the
browser are ignored and the language link disappears. With two languages
the header shows a link to the other one, with more a menu of all of them
(e.g. `LANG_AVAILABLE=en,de` for the old two-language header).

Own translations go into `LANG_TRANSLATIONS_DIR` (with Docker Compose a mounted
folder, e.g. `./custom-translations:/var/lib/vanishly/translations:ro`):
`sv.json` adds Swedish, `de.json` replaces single German texts. Each file is
a JSON object of texts with the keys of `translations/en.json`; missing keys
come from English, `lang.name` is the name shown in the language link. The
files are checked at start (plain files up to 512 KB, valid JSON, a
language code as name); an error stops the start. A template can still
override single texts per language in its `template.json` (`strings`).

## Upgrading to 5.0: renamed settings

Version 5.0 gives the settings one scheme: the area comes first, and every
switch that turns a feature, page, output or endpoint on or off ends in
`_ENABLE` (like `DEMO_MODE_ENABLE`). Settings with a value keep area and name
(`TTL_MAX`, `LANG_DEFAULT`); the three with `off`/`optional`/`required` end in
`_MODE`. Values and defaults did not change. An old name that is still set
(even empty) stops the start with exit code 78 and names the new one, e.g.
`Vanishly: invalid setting: ENABLE_GENERATOR_EXTENDED is now called GENERATOR_EXTENDED_ENABLE`;
there are no aliases.

Rename them in `.env`, `/etc/vanishly/vanishly.env`, a
`docker-compose.override.yml` and the Helm values (the keys of the chart's
`config` block are the same names). For an env file, this rewrites every old
name and keeps a copy as `.env.bak`:

```sh
sed -i.bak -E \
  -e 's/^(export +)?HSTS=/\1HSTS_ENABLE=/' \
  -e 's/^(export +)?ACCESS_LOG=/\1ACCESS_LOG_ENABLE=/' \
  -e 's/^(export +)?TEMPLATES_DIR=/\1TEMPLATE_DIR=/' \
  -e 's/^(export +)?DEFAULT_MODE=/\1THEME_DEFAULT_MODE=/' \
  -e 's/^(export +)?ENABLE_THEME_TOGGLE=/\1THEME_TOGGLE_ENABLE=/' \
  -e 's/^(export +)?LANGUAGES=/\1LANG_AVAILABLE=/' \
  -e 's/^(export +)?DEFAULT_LANG=/\1LANG_DEFAULT=/' \
  -e 's/^(export +)?TRANSLATIONS_DIR=/\1LANG_TRANSLATIONS_DIR=/' \
  -e 's/^(export +)?ENABLE_LANG_SWITCH=/\1LANG_SWITCH_ENABLE=/' \
  -e 's/^(export +)?ENABLE_DOCS=/\1DOCS_ENABLE=/' \
  -e 's/^(export +)?ENABLE_GITHUB_LINK=/\1GITHUB_LINK_ENABLE=/' \
  -e 's/^(export +)?DEFAULT_TTL=/\1TTL_DEFAULT=/' \
  -e 's/^(export +)?MAX_TTL=/\1TTL_MAX=/' \
  -e 's/^(export +)?MAX_VIEWS=/\1VIEWS_MAX=/' \
  -e 's/^(export +)?ENABLE_VIEWS=/\1VIEWS_ENABLE=/' \
  -e 's/^(export +)?MAX_SECRET_CHARS=/\1SECRET_MAX_CHARS=/' \
  -e 's/^(export +)?MIN_SECRET_CHARS=/\1SECRET_MIN_CHARS=/' \
  -e 's/^(export +)?ENABLE_PASSPHRASE=/\1PASSPHRASE_ENABLE=/' \
  -e 's/^(export +)?REQUIRE_PASSPHRASE=/\1PASSPHRASE_REQUIRED=/' \
  -e 's/^(export +)?MIN_PASSPHRASE_LENGTH=/\1PASSPHRASE_MIN_LENGTH=/' \
  -e 's/^(export +)?CONFIRM_CHECKBOX=/\1CONFIRM_CHECKBOX_ENABLE=/' \
  -e 's/^(export +)?ENABLE_GENERATOR=/\1GENERATOR_ENABLE=/' \
  -e 's/^(export +)?ENABLE_GENERATOR_EXTENDED=/\1GENERATOR_EXTENDED_ENABLE=/' \
  -e 's/^(export +)?ENABLE_RECEIPTS=/\1RECEIPT_ENABLE=/' \
  -e 's/^(export +)?ENABLE_RECEIPT_SHARE_LINK=/\1RECEIPT_SHARE_LINK_ENABLE=/' \
  -e 's/^(export +)?ENABLE_VIEW_LOG=/\1RECEIPT_VIEW_LOG_ENABLE=/' \
  -e 's/^(export +)?STATUS_ACCESS=/\1RECEIPT_ACCESS=/' \
  -e 's/^(export +)?ENABLE_BURN=/\1BURN_ENABLE=/' \
  -e 's/^(export +)?ENABLE_API=/\1API_ENABLE=/' \
  -e 's/^(export +)?ENABLE_API_DOCS=/\1API_DOCS_ENABLE=/' \
  -e 's/^(export +)?ENABLE_API_LINK=/\1API_LINK_ENABLE=/' \
  -e 's/^(export +)?ENABLE_API_INDEX=/\1API_INDEX_ENABLE=/' \
  -e 's/^(export +)?ENABLE_CREATE_API=/\1API_CREATE_ENABLE=/' \
  -e 's/^(export +)?ENABLE_REVEAL_API=/\1API_REVEAL_ENABLE=/' \
  -e 's/^(export +)?ENABLE_RECEIPT_API=/\1API_RECEIPT_ENABLE=/' \
  -e 's/^(export +)?ENABLE_SECRET_META_API=/\1API_SECRET_META_ENABLE=/' \
  -e 's/^(export +)?ENABLE_CONFIG_API=/\1API_CONFIG_ENABLE=/' \
  -e 's/^(export +)?ENABLE_ME_API=/\1API_ME_ENABLE=/' \
  -e 's/^(export +)?ENABLE_SERVER_CREATE_API=/\1API_SERVER_CREATE_ENABLE=/' \
  -e 's/^(export +)?ENABLE_SERVER_OPEN_API=/\1API_SERVER_OPEN_ENABLE=/' \
  -e 's/^(export +)?ENABLE_MCP=/\1MCP_ENABLE=/' \
  -e 's/^(export +)?ENABLE_SERVER_CREATE_MCP=/\1MCP_SERVER_CREATE_ENABLE=/' \
  -e 's/^(export +)?ENABLE_SERVER_OPEN_MCP=/\1MCP_SERVER_OPEN_ENABLE=/' \
  -e 's/^(export +)?MCP_OAUTH=/\1MCP_OAUTH_ENABLE=/' \
  -e 's/^(export +)?ENABLE_DOWNLOADS=/\1DOWNLOADS_ENABLE=/' \
  -e 's/^(export +)?ENABLE_DOWNLOADS_LINK=/\1DOWNLOADS_LINK_ENABLE=/' \
  -e 's/^(export +)?AUTH_AUTO_LOGIN=/\1AUTH_AUTO_LOGIN_ENABLE=/' \
  -e 's/^(export +)?DIRECTORY_API=/\1DIRECTORY_ENABLE=/' \
  -e 's/^(export +)?ENTRA_GRAPH=/\1ENTRA_GRAPH_ENABLE=/' \
  -e 's/^(export +)?RECIPIENT_GROUPS=/\1RECIPIENTS_GROUPS=/' \
  -e 's/^(export +)?RECIPIENT_USER_GROUP=/\1RECIPIENTS_USER_GROUPS=/' \
  -e 's/^(export +)?RECIPIENT_DOMAINS=/\1RECIPIENTS_DOMAINS=/' \
  -e 's/^(export +)?AUDIT_LOG=/\1AUDIT_LOG_ENABLE=/' \
  -e 's/^(export +)?AUDIT_LOG_STDOUT=/\1AUDIT_LOG_STDOUT_ENABLE=/' \
  -e 's/^(export +)?AUDIT_LOG_REDIS=/\1AUDIT_LOG_REDIS_ENABLE=/' \
  -e 's/^(export +)?API_TOKENS=/\1API_TOKEN_ENABLE=/' \
  -e 's/^(export +)?API_TOKEN_ADMIN_POLICY=/\1API_TOKEN_ADMIN_POLICY_ENABLE=/' \
  -e 's/^(export +)?API_SERVICE_ACCOUNTS=/\1API_SERVICE_ACCOUNT_ENABLE=/' \
  -e 's/^(export +)?API_ADMIN_TOKENS=/\1API_ADMIN_TOKEN_ENABLE=/' \
  -e 's/^(export +)?ADMIN_UI=/\1ADMIN_ENABLE=/' \
  -e 's/^(export +)?ADMIN_BURN=/\1ADMIN_BURN_ENABLE=/' \
  -e 's/^(export +)?AUDIT_ADMIN_VIEW=/\1ADMIN_AUDIT_VIEW_ENABLE=/' \
  -e 's/^(export +)?MY_SECRETS=/\1MY_SECRETS_ENABLE=/' \
  -e 's/^(export +)?SECRET_DETAILS=/\1MY_SECRETS_DETAILS_ENABLE=/' \
  -e 's/^(export +)?RECIPIENTS=/\1RECIPIENTS_MODE=/' \
  -e 's/^(export +)?RESPONSIBLE=/\1RESPONSIBLE_MODE=/' \
  -e 's/^(export +)?AUDIT_COMMENT=/\1AUDIT_COMMENT_MODE=/' \
  .env
```

| Old name (up to 4.x) | New name (5.0) |
|---|---|
| `HSTS` | `HSTS_ENABLE` |
| `ACCESS_LOG` | `ACCESS_LOG_ENABLE` |
| `TEMPLATES_DIR` | `TEMPLATE_DIR` |
| `DEFAULT_MODE` | `THEME_DEFAULT_MODE` |
| `ENABLE_THEME_TOGGLE` | `THEME_TOGGLE_ENABLE` |
| `LANGUAGES` | `LANG_AVAILABLE` |
| `DEFAULT_LANG` | `LANG_DEFAULT` |
| `TRANSLATIONS_DIR` | `LANG_TRANSLATIONS_DIR` |
| `ENABLE_LANG_SWITCH` | `LANG_SWITCH_ENABLE` |
| `ENABLE_DOCS` | `DOCS_ENABLE` |
| `ENABLE_GITHUB_LINK` | `GITHUB_LINK_ENABLE` |
| `DEFAULT_TTL` | `TTL_DEFAULT` |
| `MAX_TTL` | `TTL_MAX` |
| `MAX_VIEWS` | `VIEWS_MAX` |
| `ENABLE_VIEWS` | `VIEWS_ENABLE` |
| `MAX_SECRET_CHARS` | `SECRET_MAX_CHARS` |
| `MIN_SECRET_CHARS` | `SECRET_MIN_CHARS` |
| `ENABLE_PASSPHRASE` | `PASSPHRASE_ENABLE` |
| `REQUIRE_PASSPHRASE` | `PASSPHRASE_REQUIRED` |
| `MIN_PASSPHRASE_LENGTH` | `PASSPHRASE_MIN_LENGTH` |
| `CONFIRM_CHECKBOX` | `CONFIRM_CHECKBOX_ENABLE` |
| `ENABLE_GENERATOR` | `GENERATOR_ENABLE` |
| `ENABLE_GENERATOR_EXTENDED` | `GENERATOR_EXTENDED_ENABLE` |
| `ENABLE_RECEIPTS` | `RECEIPT_ENABLE` |
| `ENABLE_RECEIPT_SHARE_LINK` | `RECEIPT_SHARE_LINK_ENABLE` |
| `ENABLE_VIEW_LOG` | `RECEIPT_VIEW_LOG_ENABLE` |
| `STATUS_ACCESS` | `RECEIPT_ACCESS` |
| `ENABLE_BURN` | `BURN_ENABLE` |
| `ENABLE_API` | `API_ENABLE` |
| `ENABLE_API_DOCS` | `API_DOCS_ENABLE` |
| `ENABLE_API_LINK` | `API_LINK_ENABLE` |
| `ENABLE_API_INDEX` | `API_INDEX_ENABLE` |
| `ENABLE_CREATE_API` | `API_CREATE_ENABLE` |
| `ENABLE_REVEAL_API` | `API_REVEAL_ENABLE` |
| `ENABLE_RECEIPT_API` | `API_RECEIPT_ENABLE` |
| `ENABLE_SECRET_META_API` | `API_SECRET_META_ENABLE` |
| `ENABLE_CONFIG_API` | `API_CONFIG_ENABLE` |
| `ENABLE_ME_API` | `API_ME_ENABLE` |
| `ENABLE_SERVER_CREATE_API` | `API_SERVER_CREATE_ENABLE` |
| `ENABLE_SERVER_OPEN_API` | `API_SERVER_OPEN_ENABLE` |
| `ENABLE_MCP` | `MCP_ENABLE` |
| `ENABLE_SERVER_CREATE_MCP` | `MCP_SERVER_CREATE_ENABLE` |
| `ENABLE_SERVER_OPEN_MCP` | `MCP_SERVER_OPEN_ENABLE` |
| `MCP_OAUTH` | `MCP_OAUTH_ENABLE` |
| `ENABLE_DOWNLOADS` | `DOWNLOADS_ENABLE` |
| `ENABLE_DOWNLOADS_LINK` | `DOWNLOADS_LINK_ENABLE` |
| `AUTH_AUTO_LOGIN` | `AUTH_AUTO_LOGIN_ENABLE` |
| `DIRECTORY_API` | `DIRECTORY_ENABLE` |
| `ENTRA_GRAPH` | `ENTRA_GRAPH_ENABLE` |
| `RECIPIENT_GROUPS` | `RECIPIENTS_GROUPS` |
| `RECIPIENT_USER_GROUP` | `RECIPIENTS_USER_GROUPS` |
| `RECIPIENT_DOMAINS` | `RECIPIENTS_DOMAINS` |
| `AUDIT_LOG` | `AUDIT_LOG_ENABLE` |
| `AUDIT_LOG_STDOUT` | `AUDIT_LOG_STDOUT_ENABLE` |
| `AUDIT_LOG_REDIS` | `AUDIT_LOG_REDIS_ENABLE` |
| `API_TOKENS` | `API_TOKEN_ENABLE` |
| `API_TOKEN_ADMIN_POLICY` | `API_TOKEN_ADMIN_POLICY_ENABLE` |
| `API_SERVICE_ACCOUNTS` | `API_SERVICE_ACCOUNT_ENABLE` |
| `API_ADMIN_TOKENS` | `API_ADMIN_TOKEN_ENABLE` |
| `ADMIN_UI` | `ADMIN_ENABLE` |
| `ADMIN_BURN` | `ADMIN_BURN_ENABLE` |
| `AUDIT_ADMIN_VIEW` | `ADMIN_AUDIT_VIEW_ENABLE` |
| `MY_SECRETS` | `MY_SECRETS_ENABLE` |
| `SECRET_DETAILS` | `MY_SECRETS_DETAILS_ENABLE` |
| `RECIPIENTS` | `RECIPIENTS_MODE` |
| `RESPONSIBLE` | `RESPONSIBLE_MODE` |
| `AUDIT_COMMENT` | `AUDIT_COMMENT_MODE` |

`ENABLE_SHARE_API`, `ENABLE_OPEN_API` and `API_DOCS`, renamed earlier, now
name `API_SERVER_CREATE_ENABLE`, `API_SERVER_OPEN_ENABLE` and `API_DOCS_ENABLE`.

**5.4:** `RECIPIENTS_USER_GROUP` is now called `RECIPIENTS_USER_GROUPS`, as it
takes several groups, comma-separated; a single group is written as before.
The old name stops the start like the ones above:
`sed -i.bak -E 's/^(export +)?RECIPIENTS_USER_GROUP=/\1RECIPIENTS_USER_GROUPS=/' .env`.
