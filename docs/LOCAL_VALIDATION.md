# Historical local development validation record (2026-09-10)

This page keeps validation facts from an old branch. The development-handoff record from that time is archived at
[archive/DEVELOPMENT_STATUS.md](archive/DEVELOPMENT_STATUS.md).
Current behavior follows the [README](../README.md), the [contract](CONTRACT.md), and the
[upgrade notes](UPGRADE.md).

The worktree baseline for this round was `aedffce`. The notes below record the local implementation and validation scope of the fix. Commit,
branch, and deploy status follow the actual Git record. They do not mean real-host acceptance was finished.

## What this round implemented

Template MCP checks final ACTIVE, the registration switch, the health proof,
the current configuration, the credential seed, the runtime account or service address, the binding, the principal, and the SQLite audit at startup, when listing tools, and on every call.
It refuses service when activation is not final, a proof is invalid, a file is missing, or a policy transaction is still unfinished. Dynamic registration
includes `ALIASTER_AGENT` and `ALIASTER_TEMPLATE_WORKSPACE`. After policy re-acceptance completes,
the old process refuses further calls, and a new process loads the new configuration.

The default account probe uses Gmail `users.getProfile`. Graph maps the actual mailbox account
and reads the server `mail` profile, then checks permission to read messages in that same mailbox. doctor no longer substitutes a stored
address for a failed live probe. IMAP/Himalaya has no reliable default address-proof entry point and still cannot
pass the template gate.

`aliaster template edit-policy` writes a candidate configuration in a separate directory, disables tools, then runs a strict local re-check with an unchanged
account proof. On success it syncs YAML, answers, the principal, the health proof,
and the policy audit, and it keeps the original CREATED→ACTIVE record. If doctor, file install, or the audit write fails,
the previous version is restored. A concurrent modification is not overwritten by an old snapshot. After a temporary finalize failure, state can still be
reloaded, and verification can run again after the same configuration and credentials are restored.

`aliaster gmail authorize` provides explicit Desktop loopback OAuth. Refresh persistence is enabled separately by
`GMAIL_OAUTH_REFRESH_CACHE_PATH`. The runtime does not modify the authorization seed the host injected.
Private storage uses permission checks, a file lock, and atomic writes. Credential reads are limited to regular files and 1 MiB,
and they reject inputs that can block, such as a FIFO. See the [Gmail operator notes](GMAIL.md).

## Validation evidence

Baseline tests: `846 passed, 1 skipped`.

Final full tests: `974 passed, 1 skipped in 6.56s`. Used the worktree's own `.venv`
(Python 3.14.2, dev/gmail optional dependencies), cleared the inherited environment, and isolated the data directory:

```bash
env -i HOME="$HOME" PATH="$PATH" PYTHONPATH=src \
  XDG_DATA_HOME=/tmp/aliaster-local-final-data \
  .venv/bin/python -m pytest -q -p no:cacheprovider
```

Unit tests forbid external TCP connections by default. Real-mailbox tests still require an explicit switch and credentials.
New tests cover the full default-probe CLI flow, MCP startup and failure while running, policy rollback and concurrency,
switching between old and new processes, OAuth refusal, timeout, and permissions, the refresh cache, and reads of special files.
The real CLI was also run for `template edit-policy --help` and `gmail authorize --help`.
`git diff --check` passed.

## Acceptance not done in this round

This round did not include real Google authorization, real mailbox read or write, importing a new Grok Bot instance, or deployment.
OAuth and mailbox calls used test doubles. Real service permissions, sending and receiving mail, and the host's
encrypted input, refresh-cache mount, and process start and stop must be accepted separately. Native Graph reply, multiple Gmail
accounts, and service-account impersonation were still outside this round's implementation.

If a policy transaction's process dies abnormally, `policy-edit.pending` is kept and service is refused. There is no
automatic crash-recovery command. Recovery requires checking the files and the SQLite audit. The marker must not be deleted on its own.
