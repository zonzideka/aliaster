# Aliaster standalone skill development and acceptance record

Checked on 2026-10-03. Per the user's latest requirement, Aliaster is a standalone mail skill. It keeps the local execution layer
and does not depend on a GrokBot or MCP host. The development candidate is `codex/aliaster-skill`, corresponding to
[PR #59](https://github.com/zonzideka/aliaster/pull/59).

This document is the acceptance record from that time, and it is archived. Current behavior follows the repository README, the [contract](../CONTRACT.md),
and the [upgrade notes](../UPGRADE.md). The default branch is now `master`.

## Code baseline and the old development line

This record was written before the default branch was renamed. After `git fetch origin --prune` at that time, the local and remote
default branches matched, at commit `2b1850631f43fdc2780aa71d1fbe58fd46bb0b29`.
Untracked validation directories in the main repository were left as they were. Development was done in a separate worktree.

The file-credential capability from [PR #58](https://github.com/zonzideka/aliaster/pull/58) was brought into the candidate branch through
`034dc93`. The original PR was not merged. OAuth, account probe, runtime gate, and policy-edit fixes from the old `codex/grokbot-acceptance-fixes`
branch were integrated at `48e3f0d`. The original worktree was kept.
The cloud environment in PR #32 and the Himalaya research in PR #16 do not affect delivery of the standalone skill.

## Standalone use loop

`aliaster skill install` installs the skill from a Python wheel and binds a Python environment that is kept long term.
`aliaster init` can generate an identity configuration from a standalone example or an interactive wizard. The default example grants only READ.
`aliaster skill configure` persists only the configuration path, the case/outbox path, and the trusted principal.
It does not store secret values, and it does not change permissions. A failed atomic write keeps the old configuration. A repeated install keeps the configuration.

`python3 -I <skill>/scripts/mail.py status` returns logical identities, lifecycle, permissions, and configuration problems.
It applies the same SQLite lifecycle overlay as the execution layer. The check handles only local configuration and the database, and it explicitly returns
`credentials_verified=false` and `mailbox_verified=false`.
`tools` returns the four-operation contract. `call` accepts JSON and runs search, summary read, a new send, or a reply.

On a standalone configuration, `mail call` uses `MailService`. In a template-managed workspace it lazily loads the gated runtime. The contract, four-operation dispatch, policy, result redaction, and outbox
are shared with the MCP adapter. A process with a standalone configuration does not load template modules. The runtime requires an explicit
absolute configuration path and database path. It does not look for configuration or `.env` from the working directory. Standalone credentials come from a trusted environment,
the configuration directory's `.env`, and private files. They are not read from host registration. `MailService` and skill binding still refuse
a template-managed workspace. `mail call` goes through the gate and cannot bypass it by deleting template state.

New sends and replies require an explicit `request_id`. A retry keeps the original id and the original parameters, and reuses the persistent
outbox across processes. Body and subject keep their original whitespace. The user's send authorization, the separation of READ/REPLY/SEND,
recipient policy, quota, and identity lifecycle are still enforced by the execution layer.

## Review fixes

Startup guidance uses `python3 -I`, and the script starts the bound environment with `-I` again, isolating cwd, PYTHONPATH,
and the user site. Regression coverage includes both the phase-one malicious `json.py` / `sitecustomize.py` and the phase-two
same-named `aliaster` package. runtime/config files check type, permissions, and size on the descriptor after it is opened,
and they reject symlinks, FIFOs, and replacement races.

The MCP-compatible IMAP password fingerprint was filled in. The client is rebuilt after the process environment or a private file at the same path is rotated.
The existing template gate, atomic policy edit, Gmail Desktop OAuth, and the separate refresh cache stay compatible.
None of them is a prerequisite for installing the skill or running it standalone.

## Validation results

Full regression on both Python 3.11 and Python 3.12 was `1155 passed, 1 skipped`.
The only skip is the real Gmail search test, which requires an explicit opt-in. An independent re-review also verified the principal,
explicit paths, template-managed recognition, persisted disabled state, body preservation, and send/reply idempotency across running instances.

Wheel build, install, configuration, offline status, and fake search passed. The four operations
and cross-instance retry were completed with the installed package, without loading MCP or template modules. The 71 Python files after install matched the source byte for byte.
Tests ran under an isolated home directory, XDG directories, test credentials, and an explicit Fake. They did not connect to a real mailbox.

The local skill install at that time was checked for source consistency, the four-tool catalog, and the skill validator.
The old install is kept under `skill-backups/` in the data directory. That install was not bound to a production mailbox.
The configuration used to validate the wheel existed only in an isolated temporary directory.

## Scope that was finished

Install, initialization, configuration, diagnosis, the four mail operations, and the permission and idempotency regressions for the standalone skill were finished.
Real mailbox login and send/receive acceptance, merging the PR, release, and production deployment were not part of this development acceptance result.
A real send still needs an explicit target identity, recipient, and operation authorization. Taking over development does not grant send authorization.

HTTP, multi-provider OAuth, a full Himalaya client, and full body or attachment download were outside this first version's scope.
Later source changes require rebuilding the wheel and updating the installed environment. The local runtime at that time was not an editable install.
