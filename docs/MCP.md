# MCP `mail.*` server

MCP is an **optional Agent ingress**, not the product. The normative Identity
Layer is [ARCHITECTURE.md](./ARCHITECTURE.md). Each Identity's one `transport`
selector is resolved through the catalog at process start. Gmail is the
reference driver (credentials: [GMAIL.md](./GMAIL.md)). addy.io, Cloudflare
Email Routing, Graph, IMAP+SMTP, and Himalaya are experimental and may be
selected only in their honest bounded modes
([HIMALAYA.md](./HIMALAYA.md)); construction failure never falls back to Gmail.

Agent-facing MCP exposure for Mail Identity. Catalog is **exactly** four tools:

- `mail.send_mail`
- `mail.reply_thread`
- `mail.search_mail`
- `mail.get_thread`

`prepare_send`, `contact`, `sl_*`, mailbox override, `allow_unusable_case`, and
`policy=` are **not** Agent tools or tool arguments. SEND/REPLY still use
`identities.yaml` `policy:` (four-mode `new_send_recipients` + per-Agent UTC
quota). READ is checked at this ingress. Reverse aliases, vendor IDs, mailbox
selectors, and Transport credentials never cross the Agent boundary.

The first-party **Aliaster Bot** Grok Bot template
([`integrations/grokbot`](../integrations/grokbot)) deploys a **venv-local**
`aliaster-mcp` command and keeps the connector disabled until audited
`CREATED → ACTIVE`. Cursor / other MCP clients remain **out of band**.

## Runbook

Python 3.11+. Live credentials for the Identity's selected Transport are
required unless you explicitly opt into that driver's Fake flag.
Copy the identity template (never auto-loaded), set a trusted principal, inject
SimpleLogin and the selected Transport credentials at the process boundary, then
serve stdio.

```bash
python -m pip install -e ".[dev,gmail,keyring]"
cp identities.example.yaml identities.yaml   # template is never auto-loaded
# edit identities.yaml: identities, mailboxes.<name>.account, policy:

export ALIASTER_CONFIG=./identities.yaml
export ALIASTER_AGENT=grok-bot          # must match policy.grants
export ALIASTER_CASES=./cases.db        # optional; default is XDG data dir

# SimpleLogin (SlctlSession.from_env / local .env — never an Agent argument)
export SIMPLELOGIN_API_KEY=...               # required for mail.send_mail
export ALIASTER_DOMAIN_ALLOWLIST=...            # alias domain(s); unset/empty = deny-all

# Live Gmail (see docs/GMAIL.md). Do not commit these files.
export GMAIL_OAUTH_TOKEN_PATH=/absolute/path/to/gmail-token.json
# or: export GOOGLE_APPLICATION_CREDENTIALS=/absolute/path/to/gmail-token.json
# or: application-default credentials for the same user OAuth
# Keychain workspaces (W/.aliaster-secrets.json backend=keychain) read the
# Gmail seed from the system keychain instead. Leave TOKEN_PATH unset.
# An empty TOKEN_PATH= is deny. GAC is never a Gmail fallback there.
# SimpleLogin is still injected into this process environ (same as file mode).

python -m aliaster.mcp
# or: aliaster-mcp
```

Local doubles / tests only:

```bash
export ALIASTER_GMAIL_FAKE=1
```

If `ALIASTER_GMAIL_FAKE` is unset, missing Gmail credentials fail closed when an
Identity selects Gmail. There is no silent Fake fallback and no silent Gmail
fallback for Graph, IMAP+SMTP, or Himalaya.

The process speaks MCP JSON-RPC on stdio (newline-delimited). Logs go to
stderr. Startup **fails closed** when:

- `identities.yaml` is missing (`identities.example.yaml` is never a fallback)
- `policy:` is missing or unconfigured
- `ALIASTER_AGENT` is unset
- an Identity's `transport` selector is missing (when `transports:` is
  configured) or unknown
- the selected driver's credentials cannot be resolved and its Fake flag is
  not set
- adapter construction fails for a bound Identity (Gmail is not substituted)

`.env` in the working directory is read when a name is not already in the
process environment (`load_dotenv` does not override `os.environ`). Keep
secrets in `.env` (gitignored) or the MCP client `env` map — never in YAML,
tool arguments, or this repository.

## Cursor MCP registration (host-installable, secret-free)

This repository does **not** ship a home-directory `~/.cursor/mcp.json` and
does not put secrets in git. After template deploy, the workspace writes
`.aliaster/cursor-mcp.json` — the Cursor-shaped file the host actually
installs. Finalize refreshes it; `disabled` is `true` until audited `ACTIVE`.

```json
{
  "mcpServers": {
    "aliaster-bot": {
      "command": "/absolute/path/to/checkout/.venv/bin/aliaster-mcp",
      "args": [],
      "cwd": "/absolute/path/to/checkout",
      "env": {
        "ALIASTER_CONFIG": "/absolute/path/to/checkout/identities.yaml",
        "ALIASTER_CASES": "/absolute/path/to/checkout/cases.db",
        "ALIASTER_AGENT": "grok-bot"
      },
      "disabled": true
    }
  }
}
```

Secret values stay in the process environment / vault bindings / credential
files. `cwd` is the template workspace so AliasProvider config (including the
generated domain allowlist in `.env`) loads even when Cursor's process cwd is
elsewhere. `aliaster-mcp` also reads `.env` next to `ALIASTER_CONFIG` and
refuses to start when a Grok Bot template workspace is not ACTIVE with final
verification. Cursor's `mcp.json` entry does not receive secret values or
`${secret:}` placeholders. Install with:

```text
aliaster template install-mcp --workspace /path/to/bot --target /path/to/mcp.json
```

The command merges `mcpServers.aliaster-bot` and leaves other servers intact.
It does not default to `~/.cursor/mcp.json`.

## Local stdio credential files

Vault hosts expand `${secret:ENV}` / `${secret_file:ENV}` at process launch.
Cursor and other local stdio hosts do not. For those launches, `aliaster-mcp`,
`reprove-binding`, `preflight`, `finalize`, and `aliaster doctor` resolve
credentials from **file paths** (never from secret values in `mcp.json`)
using one shared resolver. Precedence (first match wins; conflicting
paths fail closed):

1. Explicit process environment values, including an empty value (deny /
   do not fill from files). Process env wins over `.env`.
2. Workspace `.env` non-empty values. Empty `KEY=` / `KEY=""` are omitted
   and do not mask process env.
3. Path env vars: `SIMPLELOGIN_API_KEY_FILE`, `GMAIL_OAUTH_TOKEN_PATH`, and
   the other `*_FILE` / path names already used by vault file controls.
4. Template `state.json` `selections.credential_files` and workspace
   `.aliaster/mcp-registration.json` `credential_files`. Conflicting paths
   for the same env name fail closed. Matching paths are accepted.
   Placeholders such as `${secret_file:GMAIL_OAUTH_TOKEN_PATH}` are ignored.
   Bind/probe/preflight/finalize/reprove capture **workspace** paths from the
   operator environment. The global well-known `gmail-token.json` path is
   never persisted into state or registration.
5. Well-known files under `$XDG_CONFIG_HOME/aliaster` (or
   `~/.config/aliaster`), **only** for Transport *path* credentials this
   workspace actually configures (`gmail-token.json`, Himalaya config).
   AliasProvider secret-value files such as `simplelogin-api-key` are not
   read from the well-known directory — they are not bound to an account.
   Point at them with `SIMPLELOGIN_API_KEY_FILE` or a per-workspace
   registration path instead. An unused well-known file is ignored so it
   cannot abort another deployment.

Every credential file (including a `GMAIL_OAUTH_TOKEN_PATH` already in the
process environment) must be owned by the current user, mode **0600 or
stricter**, with a non-symlink parent directory that is not group- or
world-writable. Ancestor directories must not be world-writable unless
the sticky bit is set. Well-known and fallback files must be regular
files — those paths reject symlinks. An explicit operator-set
`GMAIL_OAUTH_TOKEN_PATH` may be a host-injected symlink; Aliaster
resolves it, then applies the same owner, mode, and ancestor checks on
the target and reads that file via its fd. Errors name the environment
variable and never include file contents or the path.

Running MCP re-reads file-backed credentials on each live workspace sync.
Standalone (non-template) MCP picks up in-place key rotation and a
late-added file without restart. On a Grok Bot template workspace,
rotating proved AliasProvider or Gmail secret *contents* closes the
template runtime gate until `reprove-binding` / preflight / finalize —
file re-read alone does not keep that gate open. Digests in the session
key and health fingerprint are hashes, never raw secrets (AliasProvider
key digests are included). MCP startup does **not** call Gmail
`users.getProfile`; the account is proved at `reprove-binding` /
`finalize` and cached as a token digest + address. A later in-place
token change that does not match the cached digest fails closed at
startup: credentials changed, and `reprove-binding` (or preflight /
finalize) is required. Live workspace sync still re-checks a rotated
token against the bound mailbox. A well-known Gmail token without that
cached binding fails closed. `GOOGLE_APPLICATION_CREDENTIALS` is only
a Gmail-token fallback when the workspace is known and an identity’s
effective transport is Gmail (absent selector + no `transports:` catalog
defaults to Gmail; `imap_smtp` does not; template `mode=skipped` /
`fresh_skip` derives no transport creds), `GMAIL_OAUTH_TOKEN_PATH` is
absent from the process/`.env` *and* registration/state (a present empty
value is an explicit deny; an unexpanded `${secret:…}` /
`${secret_file:…}` placeholder is absent, not a deny), and the well-known
`gmail-token.json` does not exist. Live mapping reads never invent the well-known path.
Standalone MailService never reads GAC as a secret path. Ambient ADC is
ignored.

Existing Grok Bot deployments that already have a SimpleLogin API key only in
the interactive shell should export `SIMPLELOGIN_API_KEY_FILE` during
`reprove-binding` / `preflight` / `finalize` so the registration records
the per-workspace path. The Gmail authorized-user JSON path is recorded
the same way from `GMAIL_OAUTH_TOKEN_PATH` when it is not the global
well-known file. Then `install-mcp` output works as-is.

First-time local Gmail authorization uses `aliaster gmail authorize`. The refresh cache is
enabled separately through `GMAIL_OAUTH_REFRESH_CACHE_PATH`. See [GMAIL.md](GMAIL.md).
The template host still receives an already-authorized file through encrypted input. The host's own authorization callback and cache mount still need acceptance.

## Agent inputs

A template workspace has an additional runtime gate: final ACTIVE, enabled registration, and the health, configuration,
credential, and binding fingerprints, plus the SQLite activation audit, must agree. A failed startup does not construct a mail adapter.
If a proof becomes invalid while the process is running, `tools/list` returns an empty catalog, and tool calls are rejected before business dispatch.
When the gate is valid, the four fixed tool names remain. An operation that has not been proved is still rejected.

After the same principal passes re-acceptance, a running MCP reloads policy and rebuilds
adapters when the binding or credentials change. If the principal changes, restart with the new principal. If session rebuild fails, requests stay rejected until rebuild succeeds.
File-injected credentials are read again. An explicit process-environment override still wins.
Non-template configuration keeps the existing entry point. First-time Gmail authorization is in [GMAIL.md](GMAIL.md). Template
policy changes and failure recovery are in the [template notes](../integrations/grokbot/README.md#re-gating).

Trusted ingress binds `agent` from `ALIASTER_AGENT`. `send_mail` and
`reply_thread` require `request_id` (1–128 characters); the server does not
generate one. Tool schemas accept only product fields
(`identity`, `recipient`, `thread_id`, `case_id`, `request_id`, `subject`,
`body`, `query`, `max_results`) with `additionalProperties: false`.
`thread_id` is a service-owned opaque ref from `search_mail`, `get_thread`,
or a prior send/reply — not a Gmail thread id.

Send/reply success:

```json
{"message_id": "mid_…", "thread_id": "tid_…", "case_id": "case_…"}
```

Values are Identity-layer refs, never Gmail message/thread ids or RFC
Message-IDs. Unknown or malformed refs fail closed.

Read success is a sanitized summary limited to that identity: the public
alias matches an original addr-spec (an address that appears only in a
display name or comment does not count), or the provider thread is already
known for that identity. Reading a thread records that identity on the
existing opaque ref. Other identities on the same mailbox, and personal
mail outside that scope, are omitted. A thread the identity cannot see is
reported as not found. `search_mail` filters before applying `max_results`,
so a response can contain fewer items than the cap. Policy deny is a tool
error (`error: policy_denied`) with no reverse alias, token, or mailbox
credential.

## Out of band

Pointing Cursor or any other MCP client at this command is an operator choice.
This repository does not check in `~/.cursor/mcp.json`. The first-party Grok
Bot template writes a secret-free workspace Cursor registration and exposes
`aliaster template install-mcp --target` so the host can merge it. Secrets are
collected via encrypted inputs, kept in the host vault, and injected at
process launch. They are never copied into generated `.env`, tool arguments,
or prompts. First-time local Gmail authorization and a separate refresh cache are already provided. Real authorization and host wiring
still have to be accepted separately. See [GMAIL.md](./GMAIL.md).
