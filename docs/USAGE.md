# Usage

## Pages

| Path | Page |
|---|---|
| `/` | Create a secret: text, optional passphrase, expiry, number of views, password generator |
| `/s/<id>#<key>` | The recipient's link: shows a button; the secret is fetched and decrypted only after the click |
| `/r/<id>` | The status page (receipt): state, created, expires, views left, the history (created, opened, burned), burn button; opened as `/r/<id>#<key>` (`RECEIPT_SHARE_LINK_ENABLE=true`) also the share link. With `RECEIPT_ACCESS=signed-in` only after a sign-in, see below |
| `/downloads` | The command line clients for every platform, with their checksums and how to check the signature (`DOWNLOADS_ENABLE`, [CLIENTS.md](CLIENTS.md)); linked in the footer when the server has binaries; links to `/docs/clients` at the bottom |
| `/docs` | The user documentation, linked as "Docs" in the footer: creating, sharing and opening a secret, passphrase, status page and its states, and, only where the server has them, sign-in and recipients, "My secrets" and API tokens. Served by the app in every language, without external links (works air-gapped); `DOCS_ENABLE=false` switches it off, `DOCS_URL` points the link to your own documentation |
| `/docs/clients` | How to use the command line client (with this server's address filled in) and the client libraries; the link to `/downloads` only when the server offers binaries |
| `/api` | API documentation (Scalar API reference) in a browser; the JSON index for API clients |
| `/api/openapi.json` | OpenAPI 3.1 document |
| `/healthz` | `ok` (200) when Redis answers and accepts writes, otherwise 503 |
| `/auth/login`, `/auth/logout`, `/auth/logged-out` | Sign in and out; `/auth/logged-out` is where the provider returns after a sign-out (only with `AUTH_PROVIDER`). With `AUTH_PROVIDER=local` `/auth/login` is a form for e-mail address and password |
| `/settings/password` | "Change password" (user menu, `AUTH_PROVIDER=local`): the current password and the new one twice; your other sessions end |
| `/settings/tokens` | "API tokens" (user menu, `API_TOKEN_ENABLE=true`): make a personal API token (name, lifetime, allowed addresses, and what it may do: "only create", "only retrieve", "both" or "no secrets", plus "see the status" and "burn secrets", as far as allowed, at least one of them; shown once), list your tokens with expiry, last use and state, revoke them; shows "2 of 3 active tokens" (`API_TOKEN_MAX_PER_USER`) and, at the limit, a notice instead of the form |
| `/secrets` | "My secrets" (user menu, sign-in with `AUDIT_LOG_REDIS_ENABLE=true`, `MY_SECRETS_ENABLE`): the secrets you created and those for you or one of your groups, and the ones created by a service account you own (owner right `secrets`; "From" shows its name with a "Service account" badge): for whom, comment, expiry, state and who opened them, filter by state and time; never content or keys. Each secret is one entry with every value under its name, so nothing needs sideways scrolling (the same for the lists in the administration and on the API tokens page) |
| `/secrets/<ref>` | The status page of one of your own secrets, opened from its ref on "My secrets" (`MY_SECRETS_DETAILS_ENABLE`): the same as with the receipt link (state, views, who opened it as far as `RECEIPT_SHOW_VIEWER` shows) and the burn button, without needing the link. Only for the creator and the owners of the service account that created it (owner right `secrets`; for them "Created by" names the service account with a "Service account" badge) |
| `/admin/secrets/<ref>` | The same status page for admins, for every secret, opened in a new tab from its ref in the Secrets tab of `/admin` (`MY_SECRETS_DETAILS_ENABLE`); burn with `ADMIN_BURN_ENABLE` |
| `/oauth/<id>` | "Allow access" (`MCP_OAUTH_ENABLE`): an MCP client's sign-in sends the browser here; after the sign-in it names the client, the account, what the token may do and the local address the browser returns to, with "Allow" and "Deny" ([CONFIG.md](CONFIG.md#sign-in-of-mcp-clients-mcp_oauth_enable)) |
| `/mcp` | The MCP server for AI clients (`MCP_ENABLE`), no page: JSON-RPC over HTTP POST ([CONFIG.md](CONFIG.md#mcp-server)) |
| `/settings/service-accounts` | "My service accounts" (user menu, only for people an admin named as owners of a service account, by address or by group, `API_SERVICE_ACCOUNT_OWNERS_ENABLE`): the service accounts you own, their tokens ("Tokens" opens them on a page of their own, `?account=<name>`, with "Back to the service accounts" and pages of 10, 50 or 100; issue, rotate, revoke; never the scope `admin`; "No secrets" with only "see the status" and/or "burn secrets" is fine, at least one is needed), see who created it ("Created by"), change the note (`note`) and default networks, see and burn the secrets it created (under "My secrets"), as far as the admin allowed it for that service account (within `API_SERVICE_ACCOUNT_OWNER_RIGHTS`; a new one gets `API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS`); owners, token limit, disabling and deleting stay with admins |
| `/admin` | "Administration" (user menu, admins only, `ADMIN_USERS` / `ADMIN_GROUPS`, with `AUTH_PROVIDER=local` also the role admin), tabs: audit log (filter, export, hash chain check), secrets (metadata of every secret: who for whom, comment, state, who opened it; filter by creator, for whom, state, a search over comment, reference and who opened it, and creation time from and to), API tokens (all, revoke; a service account's token shows the account's name with a "Service account" badge; filter by a search over owner, name, token start and networks, by last use as for service accounts, state, permission and kind, person or service account), service accounts (API-only accounts with their owners and what those may do, and their tokens, on a page of their own as on "My service accounts": issue, rotate, revoke; owners and the creator are shown with their full name and address, as the people search knows them; "Created by" shows who created it and when: an admin's name and address (for accounts from before 5.2 the name comes from the people search), or a service account's name with a "Service account" badge when a pipeline created it with an admin API token ("unknown" if not recorded); "Last used" is the latest use of any of their tokens, and the list filters by a search over name, note, owners, owner groups, creator and networks, by that last use (in the last day, 7 or 30 days, not in the last 30 days, never) and by state, enabled or disabled; "New service account" above the list, and new, change and "Issue a token" open in a window over the page; "Rotate" asks in a window how long the old token keeps working: at once, 5 minutes, 1 hour, 1 day or 7 days; the scope `services` for pipelines that only create service accounts; "No secrets" gives a token only the rights below it (`status`, `burn`, `admin`, `services`, at least one), where `admin` and `services` exclude each other in the window (`admin` already holds `services`), and with one of them the lifetime offers only values up to `API_ADMIN_TOKEN_MAX_EXPIRY` and the addresses become required with `API_ADMIN_TOKEN_REQUIRE_IP`), token permissions per user and group (new and change in a window; filter by a search over user, group and who changed it, by kind and by permission), users (`AUTH_PROVIDER=local`: create, change role and groups, disable, reset the password, delete; filter by a search over address, name and groups, by role and by state; [local.md](providers/local.md#users)); each tab has its own address, named after its label (`/admin/audit-log`, `/admin/secrets`, `/admin/api-tokens`, `/admin/service-accounts`, `/admin/token-permissions`, `/admin/users`; `/admin` opens the first tab, and the old addresses `/admin?tab=…`, also with the old `audit`, `tokens`, `services` and `policies`, lead there); warns when Redis has no persistence ([CONFIG.md](CONFIG.md#admin-interface)) |

The header has the language switch and the light/dark switch (remembered in
the browser) and, with sign-in, "Sign in", or the full name with the
e-mail address below it and "Sign out". "Sign out" also signs out at the
provider (`AUTH_LOGOUT=provider`, the default except with Entra ID).
With `AUDIT_COMMENT_MODE=optional` or `required` the form has a "Comment" field
(what the secret is for, e.g. a ticket number): it goes into the audit log
and onto the status page, not into the secret.

Every list (audit log, secrets, "My secrets", API tokens, service accounts
and their tokens, users, policies) shows 10 entries per page: "Showing 1
to 10 of N entries", page buttons (first, previous, numbers, next, last),
a "Page [n] of N" box to jump to a page and "Entries per page" to switch
to 50 or 100 (kept in the browser for every list). The audit log and the secrets
lists are paged by the server (`offset`, `limit`), so a long log stays fast.

Screenshots of these pages, in English and in both built-in templates, are
in the [README](../README.md#screenshots) and in [screenshots/](screenshots/):
the API tokens page (`desktop-light-7-api-tokens.png`) and the admin tabs
for the audit log and all API tokens (`desktop-light-8-admin-audit.png`,
`desktop-light-9-admin-tokens.png`), the secret in the large window with
line numbers (`desktop-light-10-secret-large.png`) and the password
generator with its pwgen options (`desktop-light-11-pwgen.png`).

## How sharing works

1. The browser creates a random 256-bit key, encrypts the secret with
   AES-256-GCM and sends only the ciphertext to the server.
2. The server stores it in Redis with the expiry and the number of views
   and returns two ids.
3. The browser shows two links: the **share link** `/s/<id>#<key>` for the
   recipient and the **receipt link** `/r/<receipt id>` for you (status and
   burn only, it cannot open the secret). With
   `RECEIPT_SHARE_LINK_ENABLE=true` it also shows the receipt link with the
   key, `/r/<receipt id>#<key>`, whose status page offers the share link
   again. The key after `#` never reaches the server.
4. The recipient opens the link and clicks "Show the secret". The server
   hands out the ciphertext once and counts the view; at the last view it
   deletes it. The browser decrypts and removes the key from the address
   bar.

A long secret (a config file, a key) is easier to read **large**: the button
in the corner of the secret's field, on the create and on the reveal page,
opens the text in a dialog over the page, without wrapping and with line
numbers. On the create page your edits go back to the field and "Generate
password" works there too, as does "Generate specific password": a small
dialog with the options of `pwgen` (length, how many passwords, one per line,
at least one capital, number or symbol or none, completely random or easier to
pronounce, no ambiguous characters, no vowels, characters to leave out). Every
option can be changed freely there (holding the arrow buttons of a number
keeps counting); the server's settings
(`GENERATOR_EXTENDED_*`) only set the starting values. Each button has its own switch (`GENERATOR_ENABLE`,
`GENERATOR_EXTENDED_ENABLE`). On the reveal page the dialog is read-only. A
**copy button** takes the text to the clipboard, e.g. a generated password: in
the large view, and on the create page also in the field itself (above the
button that opens it large; off while the field is empty).

With a **passphrase** the key is mixed with a PBKDF2 hash of the
passphrase, so the link alone is not enough. Send the passphrase on another
channel (phone, other messenger). The server checks a verifier derived from
it before it hands out anything: a wrong passphrase uses no view, and after
`PASSPHRASE_ATTEMPTS` wrong ones the secret is destroyed.

With **sign-in** on (`AUTH_PROVIDER`), you may have to sign in first, and
you can add people (e-mail addresses) and groups under "Only for these
people". With the people search (`RECIPIENTS_USER_GROUPS`) type part of a
name, pick the person from the suggestions (arrow keys and Enter, or a
click) and repeat for more people. Then the recipient has to sign in, and only the listed people
can open the secret; for anybody else it stays closed and no view is used.
The link with its key is still needed, as before.

When recipients are optional, "Only for these people" is a folded section
(required: always open; `RECIPIENTS_OPEN_ENABLE=true`: open but still
optional); an error in a folded section opens it.

With `RESPONSIBLE_MODE`, the folded section **"Responsible"** names the people
or groups who look after the secret, with the same picker
(`RESPONSIBLE_MODE=required`: at least one; `RESPONSIBLE_OPEN_ENABLE=true`
shows it unfolded while it stays optional). It starts with you, the
signed-in creator (when the server would accept your address); remove
yourself or add others.

With `API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE=true` both sections also have
"Search for a service account": pick a service account (e.g. `api_aap`,
shown with a "Service account" badge) as a recipient, so a pipeline with
its token (scope `read`) and the full link can open the secret, or as
responsible, so its token sees the status and burns it. A service account
deleted and made again under the same name gets none of the old one's
secrets ([CONFIG.md](CONFIG.md#api-tokens-and-admins-api_token-admin_)).

**Who sees the status page.** With `RECEIPT_ACCESS=link` (without sign-in
the only choice) whoever has the receipt link: it can burn the secret, so
**keep it private**; the one with the key (`RECEIPT_SHARE_LINK_ENABLE=true`)
can also open the secret. With
`RECEIPT_ACCESS=signed-in` (the default with sign-in) the page asks for a
sign-in and shows the status only to you (the creator), the responsible
people and those who opened the secret; only you and the responsible
people may burn it. It then also shows who created it, who is
responsible and the recipients, each person as "Name · address" (the
name as far as the people search knows it, otherwise only the address), and to you and the responsible people the name and address
of each person who opened it (`RECEIPT_SHOW_VIEWER`). Details: [CONFIG.md](CONFIG.md#status-page).

## Receipt states

| State | Meaning |
|---|---|
| Not viewed yet | open, no view yet |
| Viewed, still available | at least one view, views left |
| Viewed, deleted | all views used, the secret is gone |
| Burned | you burned it, or too many wrong passphrases |
| Expired | the expiry passed before all views were used |

Receipts stay for `RECEIPT_KEEP` (default `7d`) after the expiry, then they are gone
too. They hold times, no IPs or browsers; with sign-in the names and
addresses shown on the status page (`RECEIPT_SHOW_VIEWER`,
`RECEIPT_ACCESS=signed-in`).

## Operation

- Health check: `GET /healthz` (Docker `HEALTHCHECK` uses it).
- Logs: one line per request, by default in the combined format of nginx
  and httpd (client IP, time, request, status, bytes, referer, user agent);
  `ACCESS_LOG_FORMAT=short` gives `POST /api/v1/secrets 201 4.1ms` without IP
  and user agent, `ACCESS_LOG_ENABLE=false` none. Ids appear as `:id`, query
  strings are left out. With IPs the log holds personal data: set a
  retention period ([SECURITY.md](SECURITY.md#the-web-pages)).
- Nothing to back up: secrets are meant to disappear. Back up your `.env`
  and your own templates.
