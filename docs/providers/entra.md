# Microsoft Entra ID

`AUTH_PROVIDER=entra`. Vanishly signs in at
`https://login.microsoftonline.com/<tenant id>/v2.0` and refuses tokens of
other tenants. Entra uses its own settings (`ENTRA_*`), not `OIDC_*`.

## App registration

1. Entra admin center → **App registrations** → **New registration**:
   name `Vanishly`, "Accounts in this organizational directory only",
   redirect URI **Web** `https://ots.example.com/auth/callback`.
2. **Certificates & secrets** → new client secret; note its value. Or,
   instead of a secret, upload a certificate (**Certificates** tab, see
   [Certificate instead of a client secret](#certificate-instead-of-a-client-secret)).
3. Optional, to sign out of Microsoft too (`AUTH_LOGOUT=provider`): add
   `https://ots.example.com/auth/logged-out` as a second **Web** redirect
   URI (Authentication). By default (`local`) only Vanishly signs out, as
   the Microsoft session is shared with Microsoft 365.
4. Optional: in **Enterprise applications** → Vanishly → Properties, set
   "Assignment required" to limit who can sign in at all.

The whole site behind **Entra Application Proxy** (pre-authentication)
works as well, alone or together with this: the proxy keeps everybody
outside the tenant away, the built-in sign-in decides per secret.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ENTRA_TENANT_ID` | (required) | Directory (tenant) id, a GUID; tokens of other tenants are refused |
| `ENTRA_CLIENT_ID` | (required) | Application (client) id of the app registration |
| `ENTRA_CLIENT_SECRET` | (required) | Client secret; or `ENTRA_CLIENT_SECRET_FILE` with a file that holds it (Docker secrets). Not needed with a certificate |
| `ENTRA_CLIENT_CERTIFICATE_FILE` | | Instead of the client secret: PEM file with the certificate uploaded to the app registration ([below](#certificate-instead-of-a-client-secret)) |
| `ENTRA_CLIENT_KEY_FILE` | | The unencrypted RSA private key of that certificate (PEM; may be the same file) |
| `ENTRA_AUTHORITY` | `https://login.microsoftonline.com` | Only for national clouds, e.g. `https://login.microsoftonline.us` |
| `ENTRA_GRAPH_ENABLE` | `false` | `true`: use Microsoft Graph for the group and people search and for users in more than 200 groups (see below) |
| `ENTRA_GRAPH_URL` | `https://graph.microsoft.com` | Only for national clouds |
| `ENTRA_SHOW_ADDRESS` | `upn` | The address shown for a person on every page (header, pickers, status page, view log, My secrets, administration lists): `upn` (the sign-in name, e.g. `jdoe@example.com`) or `mail` (the mail address, e.g. `john.doe@example.com`; see [Who is who](#who-is-who)) |

Plus `BASE_URL` and `AUTH_SECRET`, and the general sign-in settings in
[CONFIG.md](../CONFIG.md#sign-in-and-recipients-auth_-entra_-oidc_-directory_-local_-recipient).
`DIRECTORY_*` does not apply to Entra; it uses `ENTRA_GRAPH_ENABLE`.

## Certificate instead of a client secret

Vanishly can sign in to Entra with a certificate instead of a client
secret (a client assertion, `private_key_jwt`): the key never leaves the
server, and no secret value has to be copied around. The sign-in and
Microsoft Graph both use it.

```bash
openssl req -x509 -newkey rsa:3072 -nodes -days 730 -subj "/CN=Vanishly" \
  -keyout entra-key.pem -out entra-cert.pem
```

Upload `entra-cert.pem` in the app registration (**Certificates &
secrets** → **Certificates** → **Upload certificate**), then:

```bash
ENTRA_CLIENT_SECRET=
ENTRA_CLIENT_CERTIFICATE_FILE=/run/secrets/entra-cert.pem
ENTRA_CLIENT_KEY_FILE=/run/secrets/entra-key.pem
```

The key must be RSA and unencrypted (Vanishly reads it at the start and
stops when it does not fit the certificate); keep the file readable only
by Vanishly. A certificate and a client secret at the same time stop the
start. Before the certificate expires, upload the next one, switch the
files and restart.

## Who is who

Vanishly matches recipients by names the account cannot pick itself: the
`preferred_username` / `upn` (the sign-in name), and `email` only when
Entra verified its domain (optional claim `xms_edov`). Guests are matched
by their e-mail address.

The UPN often differs from the mail address (`jdoe@example.com` and
`john.doe@example.com`). The UPN stays the key (API tokens, `ADMIN_USERS`,
the audit log); `ENTRA_SHOW_ADDRESS=mail` only changes the address shown,
and the people search then adds a person with their mail address. It is shown
everywhere a person appears: the header, the default responsible entry (the
creator), the pickers, the status page and view log, "My secrets" and the
administration lists (creator and openers of secrets, token owners, creators
of service accounts, who set a token permission). Lists that keep the UPN
show the mail address of the person's last sign-in here (kept 400 days);
the audit log itself keeps both as before. Vanishly
takes it from Microsoft Graph (`ENTRA_GRAPH_ENABLE=true` with `User.Read.All`,
the user's `mail`, kept 5 minutes), otherwise from the `email` claim when
`xms_edov` is set; without one it shows the UPN.

UPN and mail address both work as recipient, in the form and on the API,
whatever `ENTRA_SHOW_ADDRESS` says: with `ENTRA_GRAPH_ENABLE=true` Vanishly adds
the user's mail from Graph to the names they match at sign-in, so a secret
for `john.doe@example.com` opens for the account `jdoe@example.com`
(without Graph only when the `email` claim is verified).

`RECIPIENTS_DIRECTORY_ONLY=true` (needs `ENTRA_GRAPH_ENABLE=true` and
`User.Read.All`) refuses addresses that are no user of the tenant: each
recipient and responsible person is looked up in Graph (`userPrincipalName`
or `mail`) when the secret is created, and both the UPN and the mail of the
user found are stored. Mail aliases (`proxyAddresses`) are not matched.
`RESPONSIBLE_DIRECTORY_ONLY` sets this for responsible people on its own
(unset, it follows `RECIPIENTS_DIRECTORY_ONLY`).

## Groups

**Token configuration** → **Add groups claim** → "Security groups" (ID
token: "Group ID"). The values are the groups' object ids:
`RECIPIENTS_GROUPS=IT Admins=<group object id>,HR=<group object id>`.
The form searches these groups by name (no Graph needed); with
`RECIPIENTS_GROUPS=*` and `ENTRA_GRAPH_ENABLE=true` it searches all groups of the
tenant instead. Such a group is kept by its object id; with
`ENTRA_GRAPH_ENABLE=true` "My secrets" and the administration show it by name and
mail address from Graph instead (looked up once in ten minutes).

Users in more than 200 groups get no `groups` claim. Vanishly then asks
Microsoft Graph when `ENTRA_GRAPH_ENABLE=true`; otherwise such a user cannot open
secrets for a group.

## Group and people search (Graph)

**API permissions** → Microsoft Graph → **Application permissions** →
`GroupMember.Read.All` (group search with `RECIPIENTS_GROUPS=*`, users in
more than 200 groups) and `User.Read.All` (people search) → **Grant admin
consent**, then `ENTRA_GRAPH_ENABLE=true`.

`RECIPIENTS_USER_GROUPS` is the object id of the group (several: comma-separated) whose members the form
suggests. Entra searches the directory for each query; a person is added
with their UPN (guests: their e-mail; with `ENTRA_SHOW_ADDRESS=mail` their
mail address).

## API tokens

**Expose an API** → Application ID URI `api://<client id>`, add a scope
(e.g. `Secrets.Use`), set "accessTokenAcceptedVersion" to 2 in the
manifest, and `AUTH_API_AUDIENCE=api://<client id>`. Vanishly checks
issuer, audience, expiry and tenant. Details:
[CONFIG.md](../CONFIG.md#api-with-sign-in).

## Example (`.env` or Compose)

A ready Compose example with every setting is
[docker-compose/entra](../../docker-compose/entra/README.md). The same lines go
into `.env` next to its `docker-compose.yml` (or that of
[docker-compose/standalone](../../docker-compose/standalone/docker-compose.yml))
or into an `environment:` block.

```bash
AUTH_PROVIDER=entra
BASE_URL=https://ots.example.com
ENTRA_TENANT_ID=00000000-0000-0000-0000-000000000000
ENTRA_CLIENT_ID=00000000-0000-0000-0000-000000000000
ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra_client_secret
AUTH_SECRET_FILE=/run/secrets/auth_secret
# RECIPIENTS_GROUPS=IT Admins=<group object id>,HR=<group object id>
# ENTRA_GRAPH_ENABLE=true
# RECIPIENTS_USER_GROUPS=<object id of the group whose members are suggested>
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Microsoft shows `AADSTS50011` (redirect URI mismatch) | The redirect URI is not exactly `<BASE_URL>/auth/callback`; check `BASE_URL` and the **Web** platform (not SPA) |
| Microsoft shows `AADSTS7000215` (invalid client secret) | The value of the secret, not its id, belongs into `ENTRA_CLIENT_SECRET`; or it expired |
| Microsoft shows `AADSTS700027` (client assertion failed) | The certificate of `ENTRA_CLIENT_CERTIFICATE_FILE` is not uploaded to this app registration, or it expired |
| Log `auth: sign-in failed: token from another tenant` | `ENTRA_TENANT_ID` is not the tenant the account belongs to |
| A group member gets "not shared with your account" | No groups claim (step "Groups"), or the user is in more than 200 groups and `ENTRA_GRAPH_ENABLE` is off |
| Log `auth: people search failed: Graph answered 403` | Admin consent for `User.Read.All` / `GroupMember.Read.All` missing |

General problems: [providers/README.md](README.md#troubleshooting).
