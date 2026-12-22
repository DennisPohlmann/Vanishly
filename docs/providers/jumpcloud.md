# JumpCloud

`AUTH_PROVIDER=jumpcloud`. Issuer: `https://oauth.id.jumpcloud.com/`.

## Sign-in application

1. **SSO Applications → Add New Application → Custom Application**, with
   **Manage Single Sign-On (SSO)** → **OIDC**.
2. **Redirect URIs**: `https://ots.example.com/auth/callback` (JumpCloud
   lists no logout endpoint: "Sign out" ends only the Vanishly session,
   "another account" still asks again); client
   authentication **Client Secret Basic**; scopes `openid profile email`.
3. **User Groups**: the groups who may use Vanishly.
4. Copy client id and secret (shown once).

## Groups

In the application's SSO settings, **Include group attribute** with the
name `groups`: the claim then holds the names of the user's groups.
`RECIPIENTS_GROUPS=Finance=Finance,IT=IT`. There is no group search with
JumpCloud.

## Directory (search)

An API key (**Settings → API key**, or a service account with read-only
access) as `DIRECTORY_API_TOKEN` (better `DIRECTORY_API_TOKEN_FILE`).

`RECIPIENTS_USER_GROUPS` is the id of the user group (several: comma-separated) whose members the form
suggests (24 hex characters, in the URL of the group); members of nested
groups count. Organizations in the EU region:
`DIRECTORY_URL=https://console.eu.jumpcloud.com`.

## Example (`.env` or Compose)

Required: `AUTH_PROVIDER`, `BASE_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`,
`OIDC_CLIENT_SECRET` (or `_FILE`) and `AUTH_SECRET` (or `_FILE`). The
same lines go into `.env` next to `docker-compose.yml`
([docker-compose/jumpcloud](../../docker-compose/jumpcloud/README.md), which has
all settings in its `.env.example`), or into an `environment:` block of your
`docker-compose.override.yml`.

```bash
AUTH_PROVIDER=jumpcloud
BASE_URL=https://ots.example.com
OIDC_ISSUER=https://oauth.id.jumpcloud.com/
OIDC_CLIENT_ID=change-me
OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
AUTH_SECRET_FILE=/run/secrets/auth_secret
RECIPIENTS_GROUPS=Finance=Finance,IT=IT
DIRECTORY_ENABLE=true
DIRECTORY_API_TOKEN_FILE=/run/secrets/jumpcloud_api_key
RECIPIENTS_USER_GROUPS=0123456789abcdef01234567
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| A group member gets "not shared with your account" | **Include group attribute** is off, or its name is not `groups` |
| Log `auth: people search failed: JumpCloud answered 401` | The API key is wrong or was regenerated |
| People search fails in the EU region | Set `DIRECTORY_URL=https://console.eu.jumpcloud.com` |

General problems: [providers/README.md](README.md#troubleshooting).
