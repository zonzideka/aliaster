# Gmail MailTransport driver (live)

Gmail is an **internal MailTransport driver** under the Identity Layer, not
the product. The normative product definition is
[ARCHITECTURE.md](./ARCHITECTURE.md): Agents speak Identity-level intent;
AliasProvider, Mailbox, and MailTransport stay behind the Policy Gateway.

`GmailAdapter` is the first concrete MailTransport (M3). This document covers
the live Gmail API client behind that adapter (`LiveGmailClient`). Identity
`transport:` selectors resolve through the Registry catalog; Himalaya is an
optional bounded-spike driver and does not replace this driver or become the
default. See [HIMALAYA.md](./HIMALAYA.md).

Product / MCP entrypoints use that live client unless
`ALIASTER_GMAIL_FAKE=1`. There is **no silent Fake fallback** when
credentials are missing.

Agent redaction, SEND policy, and the frozen four `mail.*` tools are unchanged.
OAuth client secrets and refresh tokens must never be committed.

## Install

```bash
python -m pip install -e ".[gmail]"
# tests:
python -m pip install -e ".[dev]"
```

`[gmail]` is optional so default CI stays light. Unit tests inject mock
services and OAuth flows; the real-library compatibility test skips when
Google libraries are not installed.

## Credentials (runtime only)

Pick **one** of:

| Source | Env | File shape |
|--------|-----|------------|
| User OAuth token | `GMAIL_OAUTH_TOKEN_PATH` | authorized-user JSON with `refresh_token` |
| Same JSON via Google env | `GOOGLE_APPLICATION_CREDENTIALS` | same authorized-user JSON |
| Application-default credentials | (none) | `gcloud auth application-default login` (or equivalent) |

`mailboxes.<name>.account` in YAML is a non-secret selector. Tokens never belong
in `identities.yaml`.

Authorized-user JSON looks like this (placeholder values only):

```json
{
  "type": "authorized_user",
  "client_id": "<oauth-client-id>",
  "client_secret": "<oauth-client-secret>",
  "refresh_token": "<refresh-token>"
}
```

Service-account JSON (`type: service_account`) is **rejected**, whether it
comes from an explicit token file or is resolved implicitly through
application-default credentials (for example a GCE/GKE attached service
account). Domain-wide delegation is leftover, not implemented.

Required OAuth scopes:

- `https://www.googleapis.com/auth/gmail.send`
- `https://www.googleapis.com/auth/gmail.readonly`

## First authorization (local Desktop app)

In your own Google Cloud project, enable the Gmail API, configure the OAuth consent screen,
and create an OAuth client of type **Desktop app**. Keep the downloaded client JSON and the final
token in a private directory outside the project. Do not commit them to Git or write them into YAML.

On a macOS / Linux machine that has a system browser:

```bash
mkdir -p "$HOME/.config/aliaster/gmail"
chmod 700 "$HOME/.config/aliaster/gmail"
# Save the downloaded Desktop app client JSON as client.json in that directory.
chmod 600 "$HOME/.config/aliaster/gmail/client.json"
aliaster gmail authorize \
  --client-secrets "$HOME/.config/aliaster/gmail/client.json" \
  --token "$HOME/.config/aliaster/gmail/token.json"
```

A keychain workspace uses `--workspace` instead (do not pass `--token` at the same time). An undeclared workspace refuses
a `--workspace` write. A `--token` path without `--workspace` still writes the file as above, and it neither reads
nor writes the declaration. If the current directory is already a keychain workspace, that file write only prints a notice and is ignored at runtime.

```bash
aliaster gmail authorize \
  --client-secrets "$HOME/.config/aliaster/gmail/client.json" \
  --workspace "$W"
```

Only that explicit command opens the system browser. It uses a loopback
callback on a random `127.0.0.1` port, PKCE, a state check, and offline consent. It waits 180 seconds by default.
`--timeout` may be set from 1 to 600 seconds. If authorization is refused, the wait times out, or the required scope or refresh
token is missing, no new token is saved. The command does not print the authorization URL, the callback code, or secret values.
An existing token can be replaced only when `--overwrite` is passed explicitly. After replacing an authorization, re-verify
the template binding and activation state. It does not start a device flow, an OOB copy-the-code flow, or a public callback.

The output directory must be owned by the current user and be mode `0700`. The output token is `0600`. The write uses a temporary file in the same directory,
fsync, and an atomic publish. Symlinks, hard links, non-regular files, and output locations inside a Git project
are rejected. A failed write keeps the original file and does not print credentials from a third-party exception.
A single-file read of the client JSON, the runtime seed, or the cache is capped at 1 MiB. After the seed is opened, the same file descriptor confirms it is a regular file. Special files such as a FIFO are rejected immediately and do not wait for a writer.

This implementation follows Google's [installed-app OAuth documentation](https://developers.google.com/identity/protocols/oauth2/native-app)
and the [Desktop loopback support note](https://developers.google.com/identity/protocols/oauth2/resources/loopback-migration).
The Google OAuth library owns the [PKCE / local-server flow](https://google-auth-oauthlib.readthedocs.io/en/latest/reference/google_auth_oauthlib.flow.html).
This repository's mock tests only verify the code contract. They do not mean that the Google consent screen, real-user authorization,
or importing into the host has passed on-site acceptance.

## Refresh persistence and read-only host injection

After authorization, configure the immutable authorization seed and the writable refresh cache separately:

```bash
export GMAIL_OAUTH_TOKEN_PATH="$HOME/.config/aliaster/gmail/token.json"
export GMAIL_OAUTH_REFRESH_CACHE_PATH="$HOME/.config/aliaster/gmail/refresh.json"
```

`GMAIL_OAUTH_REFRESH_CACHE_PATH` is an optional local runtime setting. It must be an absolute path, different from the seed,
in a private directory outside the project. Once it is set, a refresh that the Google SDK
triggers automatically, both at startup and during a long run, securely saves the new access token, expiry, and refresh token to
that file. The cache is bound to the seed by SHA-256. After the seed changes, the old cache is no longer used. The cache is
a secret file. It uses the same `0600`, link checks, and atomic write, and it should not be committed or included in a health
fingerprint. Serialize and restore with Google's [Credentials.to_json / from_authorized_user_info](https://google-auth.readthedocs.io/en/latest/reference/google.oauth2.credentials.html).

A keychain workspace does not use that file variable. A refresh is written back to the
`gmail-oauth-refresh-cache` entry under the same `store_id` as the seed. A non-empty `GMAIL_OAUTH_REFRESH_CACHE_PATH`
is treated as a conflicting source. If the refresh succeeds but the keychain write fails, this call keeps using the in-memory
credentials and writes one warning to stderr that contains no key. The next refresh tries again. That is not a file fallback.

The runtime never modifies the seed pointed at by `GMAIL_OAUTH_TOKEN_PATH` or `GOOGLE_APPLICATION_CREDENTIALS`.
The host may inject the seed read-only and mount a private writable cache separately. A normal refresh
does not change the seed fingerprint used for binding / activation. With no cache configured, in-memory refresh behavior remains. ADC does not use
this cache. Configuring the cache requires an explicit token file at the same time. The host must inject that cache variable explicitly.
That does not mean the template already provides a new host file control.

If the cache is not writable, is corrupt, or hits a concurrent write conflict, the operation fails explicitly and does not quietly drop the renewed result. Several
processes sharing the cache are stopped from overwriting each other by a file lock and an old-version check. On `cache changed`,
reload the client so it uses the credentials saved most recently. When authorization is revoked or refresh fails, run
`aliaster gmail authorize ... --overwrite` again, then re-verify the binding. Browser authorization and the cache
both belong to the operator / host entry point. They are not exposed as Agent MCP tools.

## Selection

| Env | Effect |
|-----|--------|
| `ALIASTER_GMAIL_FAKE=1` | in-memory `FakeGmailClient` (tests / local doubles only) |
| unset / `0` | `LiveGmailClient` required; missing creds fail closed |
| `ALIASTER_GMAIL_LIVE=1` | opt-in **pytest** network tests; also needs an explicit token **file** |

`ALIASTER_GMAIL_LIVE` is **not** required to run MCP against live Gmail.
MCP uses the factory: Fake only when `ALIASTER_GMAIL_FAKE=1`.

Optional runtime label map (not a secret):

```bash
export ALIASTER_GMAIL_ACCOUNT_MAP=personal-primary=personal
```

The live client still calls the Gmail API as `userId=me` (single signed-in
user). The `account` argument is accepted for adapter compatibility and unused.

## Leftovers

- **Hosted consent UX remains separate.** The local command above acquires
  an authorized-user token. The Grok Bot template still imports that token
  through its host credential control; a vendor-owned consent callback,
  encrypted refresh-cache mount, and clean-instance flow require separate
  host implementation and validation.
- **Single Gmail user `me`.** Multi-account / multiple OAuth profiles are leftover.
- **Service-account domain-wide delegation** is not supported.
- HTTP host and non-template Cursor connectors remain later
  slices. Spark remains rejected.

## Integration tests

Default `pytest` skips live network tests. To run search-only integration
(never sends mail):

```bash
export ALIASTER_GMAIL_LIVE=1
export GMAIL_OAUTH_TOKEN_PATH=/absolute/path/to/gmail-token.json
pytest tests/test_gmail_live.py -k search_inbox
```
