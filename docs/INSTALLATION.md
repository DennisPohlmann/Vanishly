# Installation

1. [Docker Compose (recommended)](#1-docker-compose-recommended)
2. [Container without Compose](#2-container-without-compose)
3. [tar.gz with systemd](#3-targz-with-systemd)
4. [Kubernetes (Helm)](#4-kubernetes-helm)
5. [Reverse proxy](#5-reverse-proxy)
6. [Own templates](#6-own-templates)
7. [Update](#7-update)
8. [Troubleshooting](#8-troubleshooting)
9. [Removal](#9-removal)
10. [Sign-in](#10-sign-in)
11. [Audit log shipping](#11-audit-log-shipping)
12. [Redis with persistence (admin interface)](#12-redis-with-persistence-admin-interface)

## 1. Docker Compose (recommended)

`docker-compose/standalone/docker-compose.yml` starts Vanishly and Redis
(until 1.2.1 the file was at the top of the repository). Redis is reachable
only inside the Compose network and keeps secrets in memory only.

```bash
mkdir -p /opt/vanishly && cd /opt/vanishly
curl -fsSLO https://raw.githubusercontent.com/DennisPohlmann/Vanishly/main/docker-compose/standalone/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/DennisPohlmann/Vanishly/main/docker-compose/standalone/.env.example -o .env
```

Edit `.env`: at least `BASE_URL` (your public address), the Redis password in
`REDIS_URL` (replace `change-me`, e.g. with `openssl rand -hex 32`; the bundled
Redis does not start without one) and, behind a reverse proxy on the same
host, `TRUST_PROXY=1` and `HSTS_ENABLE=true`. In a checkout:
`cd docker-compose/standalone && cp .env.example .env`. `.env` is required and
git-ignored, keep real secrets only there. `docker-compose.yml` loads it with
`env_file:` and sets no settings itself, so a variable set in your shell
reaches Vanishly only through `.env`. All settings:
[CONFIG.md](CONFIG.md). Then:

```bash
docker compose up -d             # pulls ghcr.io/dennispohlmann/vanishly
docker compose ps                # vanishly "healthy", redis "running"
```

`docker-compose.yml` only pulls images, so with its `.env` it works in any
folder, and with `podman-compose` too. To build the image from a checkout
instead, add the build override in `docker-compose/standalone/`:

```bash
cd docker-compose/standalone
cp .env.example .env
sed -i "s|:change-me@redis|:$(openssl rand -hex 32)@redis|" .env   # Redis password
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

### Where settings can come from

The shipped examples keep everything in `.env` (`env_file:`). In your own setup
you can mix it with `environment:` in a `docker-compose.override.yml`:

- **Per variable, `environment:` wins** over `.env`.
- **The override file** lies next to `docker-compose.yml`, and Compose reads it
  by itself. That keeps your copy of `docker-compose.yml` easy to update.
- **A variable set in your shell** arrives only through `.env` or as
  `NAME: ${NAME}` under `environment:`.
- **`NAME` and `NAME_FILE` must never both have a value**, whichever source they
  come from: the start stops with a message.

```yaml
# docker-compose.override.yml
services:
  vanishly:
    environment:
      TEMPLATE: aurora
      BASE_URL: ${BASE_URL}   # from your shell
```

An example with sign-in through Keycloak and demo users is in
[docker-compose/keycloak](../docker-compose/keycloak/README.md), one with
Microsoft Entra ID in [docker-compose/entra](../docker-compose/entra/README.md),
one with Vanishly's own user accounts (no identity provider, Redis with
persistence) in [docker-compose/local](../docker-compose/local/README.md), and
one for each other provider: [okta](../docker-compose/okta/README.md),
[auth0](../docker-compose/auth0/README.md),
[google](../docker-compose/google/README.md),
[ping](../docker-compose/ping/README.md),
[jumpcloud](../docker-compose/jumpcloud/README.md),
[cognito](../docker-compose/cognito/README.md) and
[oidc](../docker-compose/oidc/README.md) (any other OpenID Connect provider).

The app listens on `127.0.0.1:3000`.

## 2. Container without Compose

```bash
docker network create vanishly
docker run -d --name vanishly-redis --network vanishly --restart unless-stopped \
  redis:8-alpine redis-server --save "" --appendonly no
docker run -d --name vanishly --network vanishly --restart unless-stopped \
  -p 127.0.0.1:3000:3000 --read-only --tmpfs /tmp \
  -e REDIS_URL=redis://vanishly-redis:6379 -e BASE_URL=https://ots.example.com \
  -e TRUST_PROXY=1 ghcr.io/dennispohlmann/vanishly:latest
```

**Server-side encryption is off by default** since the release with the
clients ([CLIENTS.md](CLIENTS.md)): up to version 3 `ENABLE_SHARE_API` and
`ENABLE_OPEN_API` were on and covered the API and MCP. They are now four
switches, all off by default, and the old names stop the start:
`API_SERVER_CREATE_ENABLE` / `API_SERVER_OPEN_ENABLE` for `POST /api/v1/share`
and `POST /api/v1/open`, `MCP_SERVER_CREATE_ENABLE` / `MCP_SERVER_OPEN_ENABLE`
for the MCP tools `create_secret` and `open_secret` (the MCP server, `/mcp`,
stays on). If scripts (curl) or AI clients create secrets that way, set the
matching ones to `true` in `.env`; better, move the scripts to a client,
which encrypts on its own machine. The web pages are not affected.

The older name `API_DOCS` (for `API_DOCS_ENABLE`) stops the start too: rename
it in `.env`.

Image tags: `latest` (newest release), `<major>.<minor>`, `<version>`,
`edge` (`main` at the last release run).

## 3. tar.gz with systemd

Needs Node.js 24 or newer (26 LTS recommended) and a Redis server on the
host (`apt install redis-server`).

```bash
sudo useradd --system --home /opt/vanishly --shell /usr/sbin/nologin vanishly
sudo tar -C / -xzf vanishly-<version>.tar.gz     # /opt/vanishly, unit, /etc/vanishly/vanishly.env
sudo nano /etc/vanishly/vanishly.env              # BASE_URL, REDIS_URL, TRUST_PROXY=1
sudo chmod 640 /etc/vanishly/vanishly.env && sudo chgrp vanishly /etc/vanishly/vanishly.env
sudo mkdir -p /var/lib/vanishly/templates
sudo systemctl daemon-reload && sudo systemctl enable --now vanishly
```

The unit binds to `127.0.0.1` and runs hardened as user `vanishly`.
Release archives come with a `.sha256` file: `sha256sum -c vanishly-<version>.tar.gz.sha256`.
That the archive was built by this repository's release workflow shows its
signature (from 5.4, as for the [command line clients](CLIENTS.md#checking-a-binary)):

```bash
gh attestation verify vanishly-<version>.tar.gz --repo DennisPohlmann/Vanishly \
  --signer-workflow DennisPohlmann/Vanishly/.github/workflows/build.yml --source-ref refs/heads/main
# or: cosign verify-blob vanishly-<version>.tar.gz --bundle vanishly-<version>.tar.gz.sigstore.json \
#   --certificate-identity https://github.com/DennisPohlmann/Vanishly/.github/workflows/build.yml@refs/heads/main \
#   --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The archive has no command line clients for `/downloads`: `make clients`
in a checkout (needs Go) builds them into `downloads/`, copy that folder to
`/opt/vanishly/downloads`, or take the signed ones from the GitHub release
([CLIENTS.md](CLIENTS.md#checking-a-binary)).

For a Redis on the host used only by Vanishly, disable persistence in
`/etc/redis/redis.conf` (`save ""`, `appendonly no`) so no secret is
written to disk.

## 4. Kubernetes (Helm)

The chart `charts/vanishly` runs Vanishly and, unless you point it to an
external Redis, a Redis that keeps secrets in memory only, both without
root and with read-only file systems. Each release publishes it with the
same version as an OCI package:

```bash
helm install vanishly oci://ghcr.io/dennispohlmann/charts/vanishly \
  --namespace vanishly --create-namespace -f my-values.yaml
helm test vanishly -n vanishly       # /healthz and the start page through the Service
```

`my-values.yaml`, for an ingress controller with cert-manager:

```yaml
config:
  TRUST_PROXY: "10.0.0.0/8"   # the network of the ingress controller pods, as narrow as you can
  HSTS_ENABLE: true
networkPolicy:                # with TRUST_PROXY: only the ingress controller may reach Vanishly
  enabled: true
  ingress:
    from:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: ingress-nginx
        podSelector:
          matchLabels:
            app.kubernetes.io/name: ingress-nginx
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
  hosts:
    - host: ots.example.com
      paths:
        - path: /
  tls:
    - secretName: ots-example-com-tls
      hosts: [ots.example.com]
```

`TRUST_PROXY` believes `X-Forwarded-For` from every address in its range.
Without the network policy any pod of the cluster in that range could
send its own client address past the ingress controller and dodge rate
limits, IP-bound API tokens and the admin IP lists. So whenever
`TRUST_PROXY` is set, also set `networkPolicy.enabled=true` with
`networkPolicy.ingress.from` limited to the ingress controller (its
namespace and pod labels, as above), and keep `TRUST_PROXY` to the
narrowest range of the controller pods.

Every setting of [CONFIG.md](CONFIG.md) is a key of `config`; `BASE_URL`
follows the first ingress host. An external Redis:
`redis.enabled=false` and `redis.external.existingSecret` (a Secret with
the key `redis-url`). Own templates go into `templates.files`; Gateway API,
autoscaling, PodDisruptionBudget, NetworkPolicies, labels, annotations
and overrides of every object: [charts/vanishly/README.md](../charts/vanishly/README.md).

Update: `helm upgrade vanishly oci://ghcr.io/dennispohlmann/charts/vanishly -n vanishly --reuse-values`
(open secrets survive as long as the Redis pod keeps running).
Removal: `helm uninstall vanishly -n vanishly`.

## 5. Reverse proxy

TLS is required: the secret key travels in the link. Example for nginx:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name ots.example.com;
    # ssl_certificate ... ; ssl_certificate_key ... ;

    client_max_body_size 1m;
    access_log off;   # Vanishly logs requests itself, ids masked as :id

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, do not append
    }
}
```

Caddy: `ots.example.com { reverse_proxy 127.0.0.1:3000 }`.

**Post-quantum TLS.** Proxies built with OpenSSL 3.5 or newer (nginx) or
Go 1.24 or newer (Caddy 2.10 and later, current Traefik) offer the hybrid
key exchange `X25519MLKEM768` on their own; current browsers use it. It
protects recorded traffic against later decryption by a quantum computer,
see [SECURITY.md](SECURITY.md#quantum-computers). Check it with OpenSSL
3.5 or newer:

```bash
openssl s_client -connect ots.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep 'group'
# Negotiated TLS1.3 group: X25519MLKEM768
```

No output or a handshake error means the proxy cannot do it yet.

Set `TRUST_PROXY=1` (one proxy) so the rate limits see the client address;
with `TRUST_PROXY=false` behind a proxy all clients share one limit.
With several replicas also set the same `RATE_LIMIT_KEY` on all of them,
otherwise each replica counts on its own (the Helm chart generates one).

### HTTPS in the container

By default the hop from the proxy to Vanishly is plain HTTP on port 3000.
If that hop crosses a network you do not trust (another host, a shared
cluster), let the container speak HTTPS too: set `TLS_CERT_FILE` and
`TLS_KEY_FILE` and mount the files
([CONFIG.md](CONFIG.md#https-in-the-container)). The port stays the same;
the proxy then talks `https://` to it. nginx:

```nginx
    location / {
        proxy_pass https://vanishly.internal.example.com:3000;
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/nginx/vanishly-ca.pem;   # CA of the container's certificate
        # ... the proxy_set_header lines as above
    }
```

Caddy: `reverse_proxy https://vanishly.internal.example.com:3000`
(`tls_trusted_ca_certs` in a `transport http` block for an own CA).

To let only the proxy in, set `TLS_CA_FILE` (mutual TLS) and give the proxy
a client certificate of that CA: nginx `proxy_ssl_certificate` and
`proxy_ssl_certificate_key`, Caddy `tls_client_auth` in the `transport http`
block. `TLS_MIN_VERSION`, `TLS_CIPHERS`, `TLS_GROUPS`, `TLS_DH_PARAM_FILE`
and `TLS_KEY_PASSPHRASE_FILE` are described in
[CONFIG.md](CONFIG.md#https-in-the-container).

**Without a proxy**, Vanishly faces the clients itself: publish the port
(e.g. `-p 443:3000`), use a certificate the browsers trust, set
`BASE_URL=https://ots.example.com`, `HSTS_ENABLE=true` and keep
`TRUST_PROXY=false`. There is no HTTP-to-HTTPS redirect then. The
defaults allow TLS 1.2 and 1.3 with strong suites only and offer the
post-quantum key exchange `X25519MLKEM768` first
([CONFIG.md](CONFIG.md#https-in-the-container),
[SECURITY.md](SECURITY.md#quantum-computers)); the `openssl s_client` check
above works against the container too.

## 6. Own templates

With Compose, next to `docker-compose.yml` (in `docker-compose/standalone/`
of a checkout that is the folder `custom-templates` already there):

```bash
mkdir -p custom-templates && cp -r /path/to/my-brand custom-templates/
chmod -R a+rX custom-templates   # the container reads as uid 1000
echo TEMPLATE=my-brand >> .env
docker compose up -d             # or: podman-compose up -d
```

The container reads the files as uid 1000; under rootless Podman that is a
different user than yours, so the files must be readable for others
(`a+rX`). Check the log (`docker compose logs vanishly`) for
`template "my-brand"`. A wrong name or an unreadable folder makes the
container exit with code 78 (Compose restarts it again and again); the reason
is in the log. With SELinux (Fedora, RHEL)
mount the folder with `:ro,Z` instead of `:ro` in `docker-compose.yml`.
Without Compose the folder is `/var/lib/vanishly/templates`
(`TEMPLATE_DIR`). After a restart browsers load a changed `theme.css` at
once (its URL carries a hash of its content). How to build one:
[templates/README.md](../templates/README.md).

Own translations work the same way: put `fr.json` (adds French) or
`de.json` (replaces single German texts) into a folder, mount it with
`- ./custom-translations:/var/lib/vanishly/translations:ro` and restart; the
file format is in [CONFIG.md](CONFIG.md#languages). To serve English only,
set `LANG_AVAILABLE=en`.

## 7. Update

A current `docker-compose.yml` sets no settings itself: when you take a newer
copy or `git pull` a checkout, `.env` is required and must hold
`REDIS_URL=redis://:<password>@redis:6379` (since 6.0 with a password, see
"Update to 6.0" below), otherwise Vanishly looks for Redis on localhost and
exits with code 69. All settings: `docker-compose/standalone/.env.example`.

Compose: `docker compose pull && docker compose up -d` (built from a
checkout: `git pull` and the build command from section 1). Redis uses the tag `redis:8-alpine`, the latest
Redis 8: `docker compose pull redis && docker compose up -d redis` brings its
updates (open secrets are lost, as Redis keeps them in memory only).
Container: pull the new tag and recreate. tar.gz:
unpack the new archive over `/opt/vanishly` (your `/etc/vanishly/vanishly.env`
is replaced by the example, so back it up first, or unpack without `etc/`:
`tar -C / -xzf vanishly-<version>.tar.gz ./opt`) and `systemctl restart vanishly`.

**Update to 5.0:** most settings have new names (area first, switches end
in `_ENABLE`), and an old name still set stops the start and names the new
one. Rename them in `.env` (or `vanishly.env`, the Helm values) before you
update: the table and a `sed` command that does it are in
[CONFIG.md](CONFIG.md#upgrading-to-50-renamed-settings).

**Update to 5.2:** service accounts have no responsible person any more:
the admin and owner APIs ignore `responsible` and no longer return it, and a
stored address is dropped the next time the service account is saved; name
owners (`owners`, `ownerGroups`) instead. A service account created by API
without `ownerRights` now gives its owners no rights (before: all); existing
service accounts keep theirs. Pipelines that create service accounts with
owners send `ownerRights` from now on.

**Update to 5.4:** check these before you update:
- `RECIPIENTS_USER_GROUP` is now `RECIPIENTS_USER_GROUPS` (several groups,
  comma-separated); the old name stops the start. Rename it in `.env` (or
  the Helm values), see [CONFIG.md](CONFIG.md#upgrading-to-50-renamed-settings).
- The status link no longer carries the key, so it cannot open the secret
  (also `receiptUrl` of `POST /api/v1/share` and the clients);
  `RECEIPT_SHARE_LINK_ENABLE=true` brings back the link with the key.
- A new service account created without `ownerRights` gives its owners
  `API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS` (default
  `issue,rotate,revoke,secrets`; in 5.2 and 5.3: none). Set it to `none` to
  keep the 5.3 behaviour; existing service accounts keep their rights.
- The access log is in the combined format of nginx and httpd, with the
  client IP and user agent: personal data, so give the logs a retention
  period. `ACCESS_LOG_FORMAT=short` brings back the old short line,
  `ACCESS_LOG_ENABLE=false` turns it off.
- Local accounts: a new password (changed by the user or reset by an
  admin) also revokes the user's API tokens.
- `API_TOKEN_MAX_EXPIRY` and `API_ADMIN_TOKEN_MAX_EXPIRY` count for existing
  tokens too: a token older than the limit (also one made with `never`
  before the limit was set) no longer works.
- API tokens need the scope `create` for the people and group search
  (`/api/v1/people`, `/api/v1/groups`); `admin` and `services` tokens keep it.
- Admin tokens of a service account (`API_ADMIN_TOKEN_REQUIRE_IP`) name
  their networks in the request; the service account's default networks
  are no longer taken over.

Open secrets survive an app update; a restart of Redis without persistence
drops them (see [CONFIG.md](CONFIG.md#redis)).

Settings that contradict each other stop the start (exit code 78, the
message names both) instead of being ignored. After an update check
`docker compose logs vanishly` for these, which older versions accepted:
`AUTH_API_AUDIENCE` with `API_TOKEN_REQUIRED=true` (set one of them),
`ADMIN_BURN_ENABLE=true` without `BURN_ENABLE`, `ADMIN_ENABLE`, admins or
`AUDIT_LOG_REDIS_ENABLE=true` (remove it or add what it needs), and
`RECEIPT_SHOW_VIEWER` set with `RECEIPT_ENABLE=false` (remove it or turn
receipts on).

**Update to 6.0:** check these before you update:
- A request with the session cookie but neither `Sec-Fetch-Site` nor
  `Origin` no longer counts as signed in, and sign-out from it is refused
  (CSRF; every browser since 2020 sends one of them). A script that calls
  the API with a copied session cookie gets `401`: give it an API token
  (`Authorization: Bearer …`), or send `Origin` with this server's address.
- Helm: `networkPolicy.enabled` is `true` by default, so only the Vanishly
  pods reach the bundled Redis, and `networkPolicy.egress.enabled` is
  `false` by default. If you had set `networkPolicy.enabled=true` and want
  to keep Vanishly's egress limited to DNS and Redis, set
  `networkPolicy.egress.enabled=true` (and allow the identity provider with
  `networkPolicy.egress.extraRules`). To keep no NetworkPolicy at all, set
  `networkPolicy.enabled=false`.
- Compose: the bundled Redis takes its password from `REDIS_URL` in `.env`
  and does not start without one (or with `change-me`). Before you take the
  new `docker-compose.yml`, set one:
  `sed -i "s|redis://redis:6379|redis://:$(openssl rand -hex 32)@redis:6379|" .env`.
  Letters, digits and `. _ ~ -` only. Open secrets are lost with the Redis
  restart.
- MCP (`MCP_SERVER_OPEN_ENABLE=true` only): `open_secret` asks the person
  before every open, by elicitation. Clients without elicitation (form mode)
  or with a protocol older than `2026-07-28` get `confirmation_unavailable`
  and open nothing; they can still open the link in the browser.
- `POST /api/v1/secrets` takes only the form and the Vanishly clients
  (`API_CREATE_ENABLE=vanishly`, the new default): curl and own code that
  encrypt themselves get `403 client_required`. Set
  `API_CREATE_ENABLE=true` to keep them working
  ([CONFIG.md](CONFIG.md#client-versions)).

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `/healthz` answers 503 | Redis not reachable, read-only or out of memory: check `REDIS_URL`, `docker compose logs redis` |
| Vanishly stops with exit code 69 | At start Redis was not reachable within 10 s or refused writes; the message names the reason. Docker restarts the container until Redis is ready |
| Start fails with `template "x" not found` | the folder is missing in `TEMPLATE_DIR` and `templates/`, or has no `theme.css` |
| Podman: `unknown mount option "uid=999"`, or `podman-compose up` hangs | an older `docker-compose.yml`: Podman refuses `uid=` on the Redis tmpfs; with `mode=0700` alone Redis (uid 999) cannot read `/data` and exits ("Permission denied"), and the old `condition: service_healthy` then waits for it forever. Use the current file (`/data:mode=1777`, plain `depends_on`) |
| Redis exits with `can't open the RDB file ... Permission denied` | `/data` is not readable for uid 999; use `/data:mode=1777` as in the current `docker-compose.yml` |
| Start fails with `invalid number` | a numeric setting is out of range ([CONFIG.md](CONFIG.md)) |
| "The link is incomplete" | the part after `#` was cut off by the mail or chat program; send the whole link |
| Everyone gets "Too many requests" | behind a proxy without `TRUST_PROXY`, all clients share one address |
| Links of `/api/v1/share` point to `http://` | set `BASE_URL` |
| Page without JavaScript shows nothing | the encryption needs JavaScript; this is on purpose |
| "The sign-in did not work" | the log says why (`auth: sign-in failed: ...`): wrong client secret, redirect URI not registered as `<BASE_URL>/auth/callback`, token of another tenant, or an account without an e-mail address / user name |
| "The sign-in service is not reachable" | Vanishly cannot fetch `<issuer>/.well-known/openid-configuration`: check `ENTRA_TENANT_ID` / `OIDC_ISSUER` and outgoing HTTPS |
| A recipient in a group gets "not shared with your account" | no `groups` claim in the token: add "Group claims" in the app registration, or `ENTRA_GRAPH_ENABLE=true` for users in more than 200 groups |

Logs: `docker compose logs -f vanishly` or `journalctl -u vanishly -f`.

## 9. Removal

Compose: `docker compose down` (removes the containers; the in-memory secrets
are gone). tar.gz: `systemctl disable --now vanishly`, then remove
`/opt/vanishly`, `/etc/vanishly`, `/etc/systemd/system/vanishly.service`,
`/var/lib/vanishly` and the user `vanishly`.

## 10. Sign-in

Optional and off by default ([no sign-in](providers/none.md)). Vanishly
must be served via HTTPS with `BASE_URL` set; the provider gets the
redirect URI `<BASE_URL>/auth/callback`.

1. Pick the provider and follow its page: [Entra ID](providers/entra.md),
   [Keycloak](providers/keycloak.md), [Okta](providers/okta.md),
   [Auth0](providers/auth0.md), [Google Workspace](providers/google.md),
   [PingOne](providers/ping.md), [JumpCloud](providers/jumpcloud.md),
   [Cognito](providers/cognito.md), [any other OpenID Connect
   provider](providers/oidc.md), or no provider at all with Vanishly's
   [own user accounts](providers/local.md) (`AUTH_PROVIDER=local`, no
   redirect URI; Redis needs [persistence](#12-redis-with-persistence-admin-interface)).
   The [overview](providers/README.md) shows what each one supports.
2. Put the settings from that page into `.env` (Compose), the Helm values
   (`config`, secrets in `secretConfig` or `existingSecret`) or
   `/etc/vanishly/vanishly.env` (systemd) and restart. A wrong or missing
   value stops the start with a message.
3. Pick what sign-in should do: who may create, recipients, responsible
   people, the status page ([CONFIG.md](CONFIG.md#sign-in-and-recipients)).

To try it on your own machine: [docker-compose/keycloak](../docker-compose/keycloak/README.md)
(Keycloak with demo users alice, bob and carol), the
[test login server](providers/oidc.md#try-it-locally) or
[docker-compose/local](../docker-compose/local/README.md) (own user accounts).

## 11. Audit log shipping

The audit log (`AUDIT_LOG_ENABLE=true`, see [CONFIG.md](CONFIG.md#audit-log)) is
one JSON object per line, on stdout and/or in `AUDIT_LOG_FILE`; the format
(`AUDIT_LOG_FORMAT`) decides the field names: `ecs` for Elastic and most
others, `otel` for OpenTelemetry pipelines. The chain fields stay inside
every event, so a shipped copy can be checked with `audit:verify` too.
Keep the file on a volume (the container's root file system is read-only):

```yaml
# docker-compose.override.yml
services:
  vanishly:
    environment:
      AUDIT_LOG_ENABLE: "true"
      AUDIT_LOG_FILE: /var/log/vanishly/audit.jsonl
      AUDIT_LOG_STDOUT_ENABLE: "true"
      AUDIT_LOG_HMAC_KEY_FILE: /run/secrets/audit_hmac_key
    volumes:
      - audit:/var/log/vanishly
volumes:
  audit:
```

(The image runs as user `node`, uid 1000: the volume must be writable for it.)

**Grafana Loki (Promtail)**, from the file:

```yaml
scrape_configs:
  - job_name: vanishly-audit
    static_configs:
      - targets: [localhost]
        labels: { job: vanishly-audit, __path__: /var/log/vanishly/audit.jsonl }
    pipeline_stages:
      - json:
          expressions: { ts: '"@timestamp"', action: event.action, outcome: event.outcome, user: user.name }
      - labels: { action: , outcome: }
      - timestamp: { source: ts, format: RFC3339Nano }
```

In Kubernetes see [below](#kubernetes): the pod logs are enough.

**Elastic (Filebeat)** with `AUDIT_LOG_FORMAT=ecs`:

```yaml
filebeat.inputs:
  - type: filestream
    id: vanishly-audit
    paths: [/var/log/vanishly/audit.jsonl]
    parsers:
      - ndjson: { target: "", overwrite_keys: true, expand_keys: true }
output.elasticsearch:
  hosts: ["https://elastic.example.com:9200"]
  index: "logs-vanishly.audit-default"
```

**Splunk (HTTP Event Collector)**, straight from Vanishly:

```sh
AUDIT_LOG_WEBHOOK_URL=https://splunk.example.com:8088/services/collector/event
AUDIT_LOG_WEBHOOK_AUTH_FILE=/run/secrets/splunk_hec   # file content: Splunk <HEC token>
AUDIT_LOG_WEBHOOK_FORMAT=splunk
```

(or the universal forwarder on the file with `sourcetype = _json`).

**OpenTelemetry Collector**, OTLP/HTTP from Vanishly:

```sh
AUDIT_LOG_FORMAT=otel
AUDIT_LOG_OTLP_URL=http://otel-collector:4318/v1/logs
```

```yaml
# collector
receivers:
  otlp:
    protocols: { http: { endpoint: 0.0.0.0:4318 } }
  filelog:                      # or read the file instead
    include: [/var/log/vanishly/audit.jsonl]
    operators: [{ type: json_parser }]
exporters:
  otlphttp/loki: { endpoint: http://loki:3100/otlp }
service:
  pipelines:
    logs: { receivers: [otlp], exporters: [otlphttp/loki] }
```

**Syslog** (rsyslog, syslog-ng, a SIEM): `AUDIT_LOG_SYSLOG=tls://siem.example.com:6514`
(RFC 5424, facility authpriv, the event JSON as message).

The exporters (syslog, OTLP, webhook) are best effort: they retry for
about two minutes and keep up to 10 000 events in memory; the file, stdout
and Redis copies are written before the action goes on.

### Kubernetes

In a cluster with a log collector (Fluent Bit, Promtail / Grafana Alloy,
Filebeat, the OpenTelemetry Collector's `filelog` receiver) no exporter is
needed: with `AUDIT_LOG_STDOUT_ENABLE=true` every pod writes one JSON line per
event to stdout and the collector ships it like any other pod log.
Settings for the chart (`helm upgrade --install vanishly ... -f audit.yaml`):

```yaml
# audit.yaml
config:
  AUDIT_LOG_ENABLE: "true"
  AUDIT_LOG_FORMAT: ecs          # field names for Elastic, Loki, Splunk
  AUDIT_LOG_STDOUT_ENABLE: "true"       # the copy the cluster's collector ships
  AUDIT_LOG_REDIS_ENABLE: "true"        # the durable copy: fail-closed, admin view across all pods
  AUDIT_COMMENT_MODE: optional
  ADMIN_GROUPS: /vanishly-admins
secretConfig:
  AUDIT_LOG_HMAC_KEY: change-me  # at least 32 random characters, e.g. openssl rand -base64 48
```

(Or put `AUDIT_LOG_HMAC_KEY` into the Secret named by `existingSecret`.)

- **Pick the audit events.** stdout also carries the access log
  (`198.51.100.7 - - [...] "GET / HTTP/1.1" 200 ...`, or `GET / 200 3.1ms`
  with `ACCESS_LOG_FORMAT=short`) and error messages. Treat only JSON lines with
  `event.dataset = vanishly.audit` (ECS; `Attributes["event.name"]`
  starting with `vanishly.` for `otel`) as audit events, e.g. in Loki
  `{app="vanishly"} | json | event_dataset="vanishly.audit"`, or switch the
  access log off (`ACCESS_LOG_ENABLE=false`).
- **stdout alone is not fail-closed.** Vanishly cannot tell whether the
  collector got a line: when it lags or is down while the kubelet rotates
  the container logs (by default about 10 MiB × 5 files per container),
  events are lost unnoticed. Hence `AUDIT_LOG_REDIS_ENABLE=true` (written before
  the action goes on; with `AUDIT_LOG_FAIL=closed` the action is refused
  when that fails) and the HMAC key: a gap in the shipped copy then shows
  as a broken chain, and the `audit.checkpoint` events and the Redis copy
  tell what is missing. The chart's own Redis keeps everything in memory
  only (no volume; `maxmemory` 200 MB): its audit copy is gone after a
  Redis restart, and a full memory makes every write fail, which with
  `AUDIT_LOG_FAIL=closed` stops all actions. For audit use either an
  external Redis with persistence (`redis.enabled=false`,
  `redis.external.url`) or bound the stream with `AUDIT_LOG_REDIS_MAXLEN`
  (e.g. `200000`) and treat the collector's copy as the archive.
- **One chain per pod.** The instance name defaults to the host name, in
  Kubernetes the pod name, so every new pod (rollout, rescheduling) starts
  a chain of its own (`seq` 1). That is expected: `audit:verify` checks
  several chains in one file. For chains that survive restarts use stable
  names (`AUDIT_LOG_INSTANCE` from a StatefulSet pod name).
- **Keep the line as written.** Only the unchanged JSON can be verified
  later. Loki stores the line as it came (export with
  `logcli query --output=raw ... > audit.jsonl`). Elasticsearch builds a
  new document from it: keep the original line too, as `event.original`
  (e.g. an ingest pipeline that copies `message` to `event.original`
  before its `json` processor, instead of Filebeat's `ndjson` parser with
  `expand_keys`). Verify an export per instance in `seq` order:

  ```sh
  jq -c -s 'sort_by(.vanishly.audit.instance, .vanishly.audit.seq)[]' export.jsonl > sorted.jsonl
  npm run audit:verify -- sorted.jsonl --key-file hmac.key
  ```

## 12. Redis with persistence (admin interface)

Vanishly's Redis keeps everything in memory by default: a restart loses the
secrets, which is often wanted. The admin interface keeps more there: the
audit log stream (`AUDIT_LOG_REDIS_ENABLE`), API tokens, service accounts and token
permissions. For them Redis needs persistence; `/admin` warns without it.
The (encrypted) secrets are then on disk as well; their keys still never
reach the server.

**Compose:** a volume and the append-only file for the Redis service:

```yaml
# docker-compose.override.yml
services:
  redis:
    command: ["redis-server", "--save", "", "--appendonly", "yes", "--appendfsync", "everysec",
              "--maxmemory", "256mb", "--maxmemory-policy", "volatile-ttl"]
    volumes:
      - redis-data:/data
volumes:
  redis-data:
```

Keep `maxmemory-policy volatile-ttl`: tokens, service accounts and the audit
stream have no expiry and are never evicted; size `maxmemory` for the
stream or bound it with `AUDIT_LOG_REDIS_MAXLEN`.

**Helm:** `redis.persistence.enabled=true` (a PersistentVolumeClaim,
`redis.persistence.size`, `storageClass`, or `existingClaim`), or an
external Redis with persistence (`redis.enabled=false`,
`redis.external.url`).
