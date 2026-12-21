# Upgrading from 0.x

The package version is still 0.20.0. This document is about moving an older 0.x workspace onto the current tree.
1.0 in this document means this compatibility baseline, not a version number that has already been changed. 1.1 means a future release that raises the schema again. The version number itself is left to a later release.

Install still follows the pipx instructions in the [README](../README.md). Do not put a token in a URL.
Details of changing a pin on a template workspace are also in
[GROKBOT_TEMPLATE.md](GROKBOT_TEMPLATE.md#pin-upgrade-and-rollback).
Agent fields and error codes are in [CONTRACT.md](CONTRACT.md).

## Changing a pin

A pin has only two forms:

| `--pin-kind` | `--pin-ref` |
| --- | --- |
| `commit` | A full commit SHA: 40 or 64 hex digits |
| `tag` | A release tag. The agreed shape is `master_YYYYMMDD_HHMM`. A ref that is exactly `master` is rejected. A tag that carries a date can pass |

Both kinds reject the following names, case-insensitively: `main`, `master`, `head`, `develop`, `origin/main`, `origin/master`, `origin/develop`, and the empty string.
The code does not check the date format of a tag. It only rejects the moving refs above. When there is no tag, use a commit SHA.
Prefer a commit SHA. A tag can be moved.

Authenticate to a private repository before deploying. `--pin-source` may be omitted. The default is
`https://github.com/zonzideka/aliaster`. SSH example:

```bash
aliaster template deploy \
  --workspace "$W" \
  --pin-kind commit \
  --pin-ref "$SHA" \
  --pin-source 'git@github.com:zonzideka/aliaster.git'
```

For a tag, switch in `--pin-kind tag` and `--pin-ref master_YYYYMMDD_HHMM`.
`confirm-and-deploy` uses the same `--pin-kind`, `--pin-ref`, and `--pin-source`.
These parameters are not on `aliaster init`.

`deploy` replaces the checkout in `workspace/.aliaster/src` and reinstalls the workspace venv.
It does not overwrite `identities.yaml`, `.env`, `answers.json`, or `cases.db`.
It does not re-prove the mailbox binding, and it does not open MCP early.

A standalone install has no template pin. When changing the distribution, force-reinstall the same package name:

```bash
pipx install --force 'aliaster[full] @ git+https://github.com/zonzideka/aliaster.git@'"$SHA"
```

Replace `$SHA` with a 40- or 64-digit commit, or with a tag such as `master_YYYYMMDD_HHMM`.
`full` equals `gmail` plus `keyring`. Then back up and reinstall the skill as in the [skill guide](SKILL.md).

## Each ACTIVE workspace

After changing the pin, run this sequence once for every template workspace that is already ACTIVE.
Do not skip a step, and do not run only one of them. MCP stays closed until `finalize` succeeds.

```bash
aliaster template reprove-binding    --workspace "$W"
aliaster template preflight          --workspace "$W"
aliaster template activate-identity  --workspace "$W"
aliaster template finalize           --workspace "$W"
```

Command names and parameters follow the CLI:

| Command | Parameters |
| --- | --- |
| `reprove-binding` | `--workspace` (default `.`), optional `--json` |
| `preflight` | `--workspace`, optional `--json`. Does not activate an identity |
| `activate-identity` | `--workspace`. `--actor` may be omitted; when omitted, the selected principal is used, and if both are empty the command fails. `--reason` defaults to `template-onboarding CREATED→ACTIVE`. Optional `--json`. Does not open MCP |
| `finalize` | `--workspace`, optional `--json`. Enables the proved MCP subset only after the persisted ACTIVE state and fingerprint check out |

All four commands enter `reprove-binding` from `CONFIGURED`, `PREFLIGHT_PASSED`, `IDENTITY_ACTIVATED`, or `ACTIVE`.
It moves intermediate gate states back to `CONFIGURED`, so an old health record is not still treated as a preflight that already passed. User choices are not asked again. If the alias, forwarding destination, Transport
account, or recipient policy does not match the live probe, the command fails and stays closed. Run a full reconfiguration then.
Do not hand-edit `state.json` and continue.

A change in credential bytes (same path, new contents) is also this sequence. Do not run only `preflight`.
The first connection that has no credential proof yet may establish a baseline from the first successful `preflight`.
On a workspace that already has a proof, `preflight` rejects credentials that do not match.

The production path does not accept `ALIASTER_GMAIL_FAKE`.

Cursor registration is a separate step after `finalize`:
`aliaster template install-mcp --workspace "$W" --target <mcp.json>`.
That step does not replace the four steps above.

When only recipient policy, quota, or the principal changes, do not run this sequence. Use
`aliaster template edit-policy`.

## Breaking changes

Behavior callers need to change:

- `send_mail` and `reply_thread` must supply their own `request_id` (1 to 128 characters).
  When retrying the same message, reuse the original id and the original parameters, including whitespace in the subject and body.
  Reusing an old id with different content returns `request_id_conflict` and does not send.
- Reading mail is isolated by identity. When several identities share one mailbox, `search_mail` must include `identity`.
  The count after filtering can be less than `max_results`. A thread that cannot be seen is treated as if it does not exist.
- The success body for send and reply contains only `message_id`, `thread_id`, and `case_id`. It does not contain a reverse alias. Explicit transport fields do not enter the Agent payload. The read path filters only by static relay domain and keyword. A custom-domain reverse alias is not yet guaranteed to stay out of read-path plaintext. Full three-layer filtering is in PR-04 (TBD).

Unauthenticated workflow export has been removed from the repository. There is no built-in replacement. For automation, use MCP or
`aliaster mail call`.

## Schema cannot be downgraded

The `PRAGMA user_version` the current case database supports is 2. This version migrates an old database in place to 2,
including adding `mail_ref_identities`, then writes `user_version = 2`.

If 1.1 raises `user_version` above 2, opening that database with 1.0 fails with error code
`case_store_schema_too_new`. 1.0 does not write that number back, and it does not alter new tables in the database.
A database that 1.1 has already raised therefore cannot be handed back to 1.0. Keep a copy from before the raise before switching back to the old program.

The top-level `schema_version` in `identities.yaml` is supported through 1. A missing field is treated as 1.
This version does not rewrite an existing file just to fill in the field. A value greater than 1 is refused, and the file is left unchanged.
After 1.1 writes a higher `schema_version`, 1.0 likewise cannot open that configuration.

## Self-hosted SimpleLogin

A self-hosted instance sets `SIMPLELOGIN_BASE_URL`. It must be https.
Only `http://127.0.0.1` and `http://localhost` (a port is allowed) may use http. Those are for a local mock.
There is no `ALIASTER_TRANSPORT_DOMAINS` variable.

The read path currently drops addresses only on the static relay domains: `simplelogin.co`, `simplelogin.net`,
`simplelogin.io`, `simplelogin.com`, and `slmails.com`. A subject or summary is omitted in full only when it contains one of those domains,
or a keyword such as `reverse_alias`. A custom-domain reverse alias is not yet guaranteed to stay out of
participants, the subject, or the summary. Full three-layer filtering is in PR-04 (TBD).
An operator who needs transport plaintext can add `--include-transport` only on a trusted machine.
