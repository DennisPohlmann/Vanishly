# Vanishly with Keycloak (example)

Try sign-in, recipients, responsible groups, the protected status page and
the people search on your own machine: Vanishly, Redis and Keycloak 26 with
a ready realm and three demo users. Plain http and demo users: **not for a
server**. For a real setup see [docs/INSTALLATION.md](../../docs/INSTALLATION.md)
and [docs/providers](../../docs/providers/).

## Start

```bash
cd docker-compose/keycloak
cp .env.example .env
sed -i "s|:change-me@redis|:$(openssl rand -hex 32)@redis|" .env   # Redis password
cp keycloak.env.example keycloak.env
# random secrets instead of the change-me values:
for k in OIDC_CLIENT_SECRET DIRECTORY_CLIENT_SECRET AUTH_SECRET RATE_LIMIT_KEY; do
  sed -i "s|^#\?$k=.*|$k=$(openssl rand -hex 24)|" .env; done
sed -i "s|^KC_BOOTSTRAP_ADMIN_PASSWORD=.*|KC_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 24)|" keycloak.env
docker compose up -d        # or: podman-compose up -d
```

Keycloak needs about 30 seconds the first time. Stop with
`docker compose down`; the realm is imported again on the next start, so
changes made in the admin console are lost.

| What | Address |
|---|---|
| Vanishly | http://localhost:3000 (`PORT`, with `BASE_URL`) |
| Keycloak admin console | http://localhost:8080/admin, user `admin`, password `KC_BOOTSTRAP_ADMIN_PASSWORD` in `keycloak.env` |
| Realm (issuer) | http://localhost:8080/realms/vanishly (`KEYCLOAK_PORT`, with `OIDC_ISSUER`) |

## Demo users

All with the password `DEMO_PASSWORD` from `keycloak.env` (demo only).

| User | E-mail | Groups |
|---|---|---|
| `alice` | alice@example.com | finance, staff |
| `bob` | bob@example.com | it, staff |
| `carol` | carol@example.com | finance, staff |

## What to try

1. Sign in as **alice**. In "Only for these people" type `bo`: the people
   search (members of `/staff`) offers Bob. Or pick the group **IT**.
2. Open "Responsible" and pick the group **Finance**, tick the confirmation
   and create the link.
3. Open the link in a private window and sign in as **bob**: the secret
   opens. As **carol** it says "not shared with your account".
4. Open the status link: not signed in, it asks for a sign-in. **bob** (opened
   it) sees the status and who opened it, but may not burn it; **carol**
   (Finance, responsible) and **alice** (creator) see it and may burn it.
5. "Sign out" signs out at Keycloak too and comes back to Vanishly.

## How it is set up

- `docker-compose.yml`: Keycloak (`start-dev`, realm import), Redis (memory
  only) and Vanishly. Vanishly runs in Keycloak's network, so the browser and
  Vanishly reach Keycloak under the same address. Ports only on 127.0.0.1.
- `.env` (from `.env.example`, git-ignored): every setting of Vanishly, also
  its addresses and client secrets, plus `KEYCLOAK_PORT`. The demo sets
  `AUTH_PROVIDER=keycloak`, `RECIPIENTS_GROUPS`, `DIRECTORY_ENABLE` with
  `RECIPIENTS_USER_GROUPS=/staff`, `RESPONSIBLE_MODE=optional`,
  `RECEIPT_ACCESS=signed-in` and `RECEIPT_SHOW_VIEWER=true`. Vanishly gets the
  whole file. Keycloak gets only `BASE_URL` and the client secrets from it,
  through the `${...}` values in `docker-compose.yml`, so both sides use the
  same secret.
- `keycloak.env` (from `keycloak.env.example`, git-ignored): Keycloak's admin
  and demo passwords, for the Keycloak service only.
- `realm-vanishly.json`: realm `vanishly` with the login client `vanishly`
  (redirect `<VANISHLY_URL>/auth/callback`, PKCE, sign-out redirect
  `/auth/logged-out`, a mapper for the `groups` claim), the service-account
  client `vanishly-directory` (reads users and groups for the people
  search), the groups `finance`, `it`, `staff` and the demo users. Keycloak
  fills the `${...}` values from the environment on import.
- `VANISHLY_IMAGE` in `.env` runs another image, e.g. one built locally.
