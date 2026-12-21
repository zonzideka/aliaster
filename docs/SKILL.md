# Aliaster standalone mail skill

The Aliaster skill calls the local execution layer directly. It provides four operations: search mail, read a thread summary, send a new message, and
reply. It does not need GrokBot, an MCP server, or the template activation flow. Identity, Policy,
redaction, and the persistent outbox are still enforced by Aliaster. The model cannot override the principal or the mailbox binding through parameters.

## Install

Python 3.11+ is required. Create a long-lived runtime in this repository directory and install it as a normal install:

```bash
python3 -m venv "$HOME/.local/share/aliaster/runtime"
"$HOME/.local/share/aliaster/runtime/bin/python" -m pip install '.[gmail]'
"$HOME/.local/share/aliaster/runtime/bin/aliaster" skill install
```

A built wheel can be installed instead. Skill resources ship with the Python package, and the runtime does not depend on a Git checkout.
The commands below assume that environment's `bin` directory is on `PATH`. Omit `[gmail]` when Gmail is not used.

The default install location is `${CODEX_HOME:-~/.codex}/skills/aliaster`. Another Agent
host that supports local scripts can pass `aliaster skill install --target /absolute/path/to/skills` to choose the skills
parent directory. The launcher binds the Python environment of the install command and keeps the venv path. It does not copy credentials or mail.
Installing the same contents and environment again returns `unchanged`. Different contents, a local modification, or a link refuses to overwrite.
Before upgrading, back up and move the old skill, then install and configure the new version. After the bound venv is removed, install again.

## Create a standalone configuration

Create the configuration directory outside the repository. Run `aliaster init --out-dir <directory>` for the interactive wizard
(when the keychain is available it declares keychain by default; when it is not, `--secret-backend file` is required),
or copy and edit [`examples/standalone/answers.json`](../examples/standalone/answers.json):
replace the example alias, mailbox address, and logical identity with real values, keep the principal and permissions you confirmed, then generate the configuration.

```bash
mkdir -p "$HOME/.config/aliaster/standalone"
chmod 700 "$HOME/.config/aliaster/standalone"
cp examples/standalone/answers.json "$HOME/.config/aliaster/standalone/answers.json"
# Edit the answers.json you just copied, replace the example identity and mailbox address, then run:
aliaster init \
  --from-answers "$HOME/.config/aliaster/standalone/answers.json" \
  --out-dir "$HOME/.config/aliaster/standalone"
# When the keychain is unavailable, add --secret-backend file. Otherwise the command errors and writes no files.
```

The example grants only READ to `aliaster-user`, uses Gmail, and does not require AliasProvider credentials.
`secrets_in_vault: true` allows secrets to be supplied later from a local private file or a secret manager. It does not require
a particular host secret store. Missing credentials at generation time produce a warning. A successful configuration does not mean the mailbox can connect.

To reply, a trusted operator confirms a `reply-only` or `allow` identity mode and the REPLY
grant. A new send also needs an AliasProvider that can start a thread (currently SimpleLogin), a SEND
grant, a policy that allows the target recipient, and a quota. These conditions do not substitute for one another. Use
`aliaster init --print-manifest --json` to see every configuration field, edit the answers to match the actual grants, and generate again.

Skill binding refuses a template-managed workspace so the template gate cannot be bypassed. `aliaster mail call`
in that kind of workspace uses the same template gate and shares the outbox with MCP. When the gate is not open it returns
`template_gate_closed` (exit code 2) and does not echo a path or internal detail. To move to a standalone configuration, run `init` in a new directory,
confirm the principal, identities, and permissions again, and do not delete template state to force the skill on.
The template gate stays an optional entry point. It is not a prerequisite for installing the skill.

## Credentials

Gmail can use local Desktop app OAuth. Prepare a Desktop app client
JSON from Google Cloud, put it in a private directory outside the Git repository, and run:

```bash
mkdir -p "$HOME/.config/aliaster"
chmod 700 "$HOME/.config/aliaster"
chmod 600 "$HOME/.config/aliaster/client.json"
aliaster gmail authorize \
  --client-secrets "$HOME/.config/aliaster/client.json" \
  --token "$HOME/.config/aliaster/gmail-token.json"
```

Only that explicit authorization command opens the system browser. A `gmail-token.json` in the default location can be discovered by the standalone runtime.
For any other location, set an absolute
`GMAIL_OAUTH_TOKEN_PATH` in the `.env` next to `identities.yaml`. `GMAIL_OAUTH_REFRESH_CACHE_PATH` can be set separately to store refresh results.
Permissions, scopes, and refresh limits are in the [Gmail guide](GMAIL.md).

A fresh standalone directory declares keychain by default when the keychain is available (or explicitly with
`aliaster init --out-dir W --secret-backend keychain`): SimpleLogin is written to the keychain,
`.env` does not keep the original value or a `*_KEYCHAIN` pointer, and `W/.aliaster/` is not created (so
`configure_skill` still treats it as a standalone directory). When the keychain is unavailable, `--secret-backend file` is required.
Otherwise the command stops with an error and does not silently write a file. An existing undeclared deployment
behaves at runtime as before. An existing file deployment uses
`aliaster secrets migrate --workspace W --to keychain`. The original value in `.env` is not
a migration source. `identities.example.yaml` is never treated as runtime configuration.

Other drivers, and SimpleLogin, can be injected from a secret manager, or can use a non-secret path in `.env`:
`SIMPLELOGIN_API_KEY_FILE`, `ADDY_API_KEY_FILE`, `CLOUDFLARE_API_TOKEN_FILE`,
`ALIASTER_GRAPH_TOKEN_FILE`, and `ALIASTER_IMAP_SMTP_PASSWORD_FILE`. Those files should be regular files the current user
can read, mode `0600`, and the paths should be absolute. The runtime also supports
the conventional files under `$XDG_CONFIG_HOME/aliaster` (default `~/.config/aliaster`):
`simplelogin-api-key`, `addy-api-key`, `cloudflare-api-token`, `graph-token`, and
`imap-smtp-password`. The operator obtains the Graph token. IMAP/SMTP also needs non-secret
host and account configuration. See `.env.example`.

Do not write secrets into the answers file, `identities.yaml`, skill files, or chat. The process environment takes priority over
the configuration directory's `.env`. The standalone skill does not read GrokBot registration files, and it does not log in, change policy,
or enable fake mode on its own.

## Bind and check

```bash
aliaster skill configure \
  --config "$HOME/.config/aliaster/standalone/identities.yaml" \
  --cases "$HOME/.local/share/aliaster/cases.db" \
  --agent aliaster-user
python3 -I "$HOME/.codex/skills/aliaster/scripts/mail.py" tools
python3 -I "$HOME/.codex/skills/aliaster/scripts/mail.py" status
```

For a custom install directory, `configure` uses the same `--target`, and the launcher path changes. Adjust it when
`CODEX_HOME` is set as well. `configure` saves only the absolute paths of the configuration and the case/outbox, plus the principal,
to `scripts/config.json`. The Python path is saved in `scripts/runtime.json`. Start with `python3 -I` so a same-named module in the current directory or on `PYTHONPATH` is not imported. The bound configuration works from any working
directory. Explicit `ALIASTER_CONFIG` / `ALIASTER_CASES` /
`ALIASTER_AGENT` environment variables take priority. Do not clear the outbox to retry a send. An operator handles a stuck row explicitly: `aliaster outbox list`, `show`, `recover`, `reconcile`, `resubmit`, and `abandon`. The lease only decides whether `preparing` / `sending` is already stuck. Expiry does not resend automatically.

`tools` prints the schema of the four operations offline. `status` checks configuration readiness offline. It returns trusted logical
identity names, principal permissions, and missing items. It does not connect to a mailbox, and it does not prove that credentials are valid. A template-managed workspace
also returns `template_managed: true`, and the directory itself is no longer recorded as `invalid_configuration`.
That field does not mean the gate is open, and it does not read credentials. If configuration is missing, finish the trusted configuration flow first. Do not let
an Agent guess the principal or raise permissions.

## Mail calls

```bash
python3 -I "$HOME/.codex/skills/aliaster/scripts/mail.py" call mail.search_mail <<'JSON'
{"identity":"personal","query":"order","max_results":10}
JSON
```

Inside a process that already has a runtime, `aliaster mail tools`, `aliaster mail status`,
and `aliaster mail call <operation name>` can be used instead. `call` reads one JSON object from standard input, at most
1,000,000 characters. Unknown fields, policy/agent/mailbox overrides, and non-object input are rejected before the runtime is constructed.
Standard output is redacted product JSON. Exit code 0 is success, 1 is an operation failure or a policy denial, and 2 is bad input
or a runtime that is not ready. `runtime_unavailable` and `template_gate_closed` are both exit code
2, and neither echoes internal configuration, a path, or credential detail. The former means the runtime itself is unavailable. The latter says only that
the template workspace gate is not open.

A new send needs `identity`, `recipient`, `subject`, `body`, and `request_id`. A reply needs
the `thread_id` Aliaster returned, `body`, and `request_id`. Each new send intent uses a new UUID.
Retrying the same intent keeps the original ID and every original parameter. On timeout or an unclear result, a trusted operator first checks with
`aliaster outbox list` / `show`, then runs `recover`, `reconcile`,
`resubmit`, or `abandon` according to the state. `recover` handles only `preparing` past its lease (marked failed;
the mail service had not been called yet, and this `request_id` cannot be sent again) and `sending` (changed to
`reconcile_required`). `reconcile` reads the state and attempt number from the same snapshot first, then searches outside the database lock: a miss is recorded only when the attempt that had already finished before the search is still `reconcile_required` and the attempt number is unchanged. A miss while a send is in progress cannot be resent. `resubmit` accepts only a miss for the current attempt number, consumes it and takes the right to send in the same write transaction, and does not happen automatically. `list` / `show` strip email addresses from free text. Do not change the ID and resend blindly when a send may already have been submitted. `get_thread` returns a summary. It does not currently provide the full body or attachment download.

Do not send when the user only asked for a draft. Call a write operation only when the user has explicitly authorized the send or reply and policy allows it.
Report install, the offline check, mock regression, and real-mailbox acceptance separately. Real send and receive acceptance needs a configured target
identity, a test recipient, and the matching operation grant.
