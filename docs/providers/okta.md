# Okta

`AUTH_PROVIDER=okta`. Issuer: a custom authorization server
(`https://<org>.okta.com/oauth2/default`) or the org server
(`https://<org>.okta.com`).

## Sign-in app

1. **Applications → Create App Integration**: OIDC, **Web Application**.
2. Grant type **Authorization Code**; **Sign-in redirect URI**
   `https://ots.example.com/auth/callback`; **Sign-out redirect URI**
   `https://ots.example.com/auth/logged-out`.
3. **Assignments**: the people or groups who may use Vanishly.
4. Copy client id and client secret. Okta requires PKCE for this flow only
   if you switch it on; Vanishly always sends it.

## Groups

Put the group names into the ID token as `groups`:

- Org server: in the app, **Sign On → OpenID Connect ID Token → Groups
  claim filter**: `groups`, matches regex `.*` (or a narrower filter).
- Custom authorization server (**Security → API → Authorization Servers →
  default → Claims → Add Claim**): name `groups`, include in **ID Token**,
  value type **Groups**, filter as above.

`RECIPIENTS_GROUPS=IT=IT Admins,Finance=Finance` (the group names; spaces
are fine).

## Directory (search)

An API token (**Security → API → Tokens → Create token**) of an admin with
the **Read-only Administrator** role. The token acts with that admin's
rights; keep it in a secret file.

`RECIPIENTS_USER_GROUPS` is the id of the group (several: comma-separated) whose members the form
suggests (`00g...`, in the URL of the group in the admin console).
`RECIPIENTS_GROUPS=*` searches groups by name.

## Example (`.env` or Compose)

Required: `AUTH_PROVIDER`, `BASE_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`,
`OIDC_CLIENT_SECRET` (or `_FILE`) and `AUTH_SECRET` (or `_FILE`). The
same lines go into `.env` next to `docker-compose.yml`
([docker-compose/okta](../../docker-compose/okta/README.md), which has
all settings in its `.env.example`), or into an `environment:` block of your
`docker-compose.override.yml`.

```bash
AUTH_PROVIDER=okta
BASE_URL=https://ots.example.com
OIDC_ISSUER=https://example.okta.com/oauth2/default
OIDC_CLIENT_ID=0oa1example
OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
AUTH_SECRET_FILE=/run/secrets/auth_secret
RECIPIENTS_GROUPS=*
DIRECTORY_ENABLE=true
DIRECTORY_API_TOKEN_FILE=/run/secrets/okta_api_token
RECIPIENTS_USER_GROUPS=00g1abcdefghijklmnop
```

The Management API is called at the issuer's host; `DIRECTORY_URL`
overrides it.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| A group member gets "not shared with your account" | No groups claim in the ID token, or the filter leaves the group out; the values are the group names, spelt exactly |
| Log `auth: people search failed: Okta answered 401` | The API token is wrong or expired (tokens unused for 30 days expire) |
| Log `auth: people search failed: Okta answered 403` | The admin who made the token lacks the **Read-only Administrator** role |
| Start stops at `RECIPIENTS_USER_GROUPS` | Use the group id (`00g...`), not its name |

General problems: [providers/README.md](README.md#troubleshooting).
