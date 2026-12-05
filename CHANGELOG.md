# Changelog

## Unreleased

- `aliaster update --rollback` leaves the current links in place unless `aliaster.prev` resolves to an executable regular file. `aliaster update --auto --json` prints one JSON object for a skip, a notification, or an install. A relative `aliaster` symlink is still recognized as the previous version. A release tag may include SemVer build metadata (`v1.2.0+build.1`); comparison ignores it.
- Pre-release identifiers use SemVer precedence, so `1.0.0-dev` is older than `v1.0.0-rc.1`. Install checks `aliaster` and `aliaster-mcp` before switching either link. Downloads stay on `github.com` even when `GH_HOST` names another host. After a switch, rerun `aliaster mcp install` with the new binary and restart the client.
- `aliaster update --check` reads the latest GitHub release and does not download the binary or take `workspace.lock`. `aliaster update --install --tag <tag>` refuses a downgrade, requires a SHA-256 match before extraction, and atomically switches `~/.local/bin/aliaster` and `aliaster-mcp`, recording the previous binary at `aliaster.prev`. `aliaster update --rollback` restores that binary. `--auto` notifies at most once a day and installs only when `--auto-install true` is set. A held `workspace.lock` queues the install and is never stolen. The command does not run at startup, open `cases.db`, or change the workspace gate. `aliaster rollback` remains the database rollback. The design is `docs/UPDATE.md`. Binary self-update is a 1.0 release blocker (owner decision 2026-12-01).
- `aliaster doctor` and `aliaster mail status` open `cases.db` read-only (`mode=ro`, `immutable` off) and do not take `workspace.lock`. They do not migrate the database, write credentials, or persist a token refresh.
- When another process holds the lock, doctor reports that the workspace is in use and still runs its read-only checks. `doctor --live` runs its probe when that probe does not write state. A probe that would write state is skipped, and the report says why.
- Writers still take the exclusive lock. A second writer fails with `workspace_locked`.

## 1.0.0-dev

Rust workspace milestone on `develop`. This is not a release tag. Master decision 2026-11-26 07:20 HKT: a release tag is not approved.

Cutover on 2026-11-26 from `develop` `797aa1f` (`797aa1fe6482024981288305065b29509c41c385`). The operator binary was `1.0.0-dev+797aa1f`. `cases.db` is schema `user_version` 3. `verify` reported `VERIFIED_OPEN`. `doctor` and `doctor --live` passed. The Rust MCP server was registered and the Python MCP server was unregistered.

GATE-14 S1 and S4 are accepted. S2, S3, S5, S6, and the rollback drill stay open or deferred. The record is `docs/ACCEPTANCE-1.0.md`.

### M0–M6

- **M0.** Cargo workspace, build provenance, and the core domain: identities, policy YAML, the error catalog, and agent-payload redaction.
- **M1.** SQLite `cases.db` (a Python `user_version` 2 database upgrades to 3 on verify), outbox compare-and-swap, the exclusive `workspace.lock`, and credential files including `credential_files`.
- **M2.** SimpleLogin session facade and the Gmail transport, including loopback authorization and a refresh cache. Doctor does not persist that cache.
- **M3.** Policy gateway, mail service, outbox recovery, the workspace gate (`UNVERIFIED`, `STALE_DRIFT`, `VERIFIED_OPEN`), and doctor.
- **M4.** MCP stdio and streamable HTTP, and the operator CLI. The registered tools, in order, are `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, and `mail.get_thread`.
- **M5.** Release packaging (`scripts/package-release.sh` writes a stripped binary under 15 MB and a sha256 manifest; it does not create a git tag or a GitHub Release) and rollback rehearsal.
- **M6.** Live cutover and GATE-14. S1 and S4 passed. A release tag was not created.

## Python history (retained)

These notes record Python changes since 0.20.0 that were not released on their own. The package version in that history is 0.20.0. Entries correspond to #68–#78 on develop, plus packaging changes that had not been merged when they were written. The Python tree under `src/aliaster` is frozen for reference.

### Breaking changes

- `request_id` is now required on the Agent tools `send_mail` and `reply_thread` (#73). The server no longer generates an id. A missing or blank value is rejected and no mail is sent. The `mail call` error code is `request_id_required`, exit code 2. The same id with the same content is sent only once. If any stored field differs, including another agent reusing the same id, the result is `request_id_conflict`: no mail is sent, and the original text is not echoed. Subject and body keep their original whitespace and take part in the comparison.
- Reading mail is isolated by identity (#75). `search_mail` and `get_thread` return only mail that matches that identity's public alias, or a thread that identity already knows. When several identities are bound to the same account, omitting `identity` fails. It is no longer inferred as the first identity. Results are filtered before `max_results` truncates them, so a page can be shorter than requested. A thread the caller cannot see is treated as not found. The read path strips addresses only by static relay domain and keyword, or omits an entire subject or summary. A custom-domain reverse alias can still appear in participants, the subject, or the summary. Full three-layer filtering is in PR-04 (TBD).
- The default branch was renamed from `main` to `master` (#68). CI runs on `master` and `develop`. A template pin still rejects `main`, `master`, `head`, `develop`, and the matching `origin/` refs.
- Unauthenticated n8n workflow export was removed (#69). `integrations/n8n` and its tests are gone. The repository has no replacement webhook.
- `import aliaster` exports only `__version__`, the identity-layer exception types, and `list_mail_tools` (#78). `prepare_send`, `prepare_send_transport`, test doubles, and internal policy types are no longer exported from the package root. Send orchestration keeps a single name, `aliaster.outbound.prepare_send_transport`, and it is not an Agent tool.
- `aliaster mail call` in a template workspace now uses the same gate as MCP (#76). When the gate is closed the error code is `template_gate_closed`, exit code 2, and the response does not echo a path or an internal cause. `runtime_unavailable` means only that the runtime itself is unavailable. `mail status` returns `template_managed: true` for this kind of workspace. A process with a standalone configuration still does not load template modules.
- Opening the case database raises the SQLite `user_version` to 2 (#71 introduced the version, #75 raised it to 2). A database above 2 is refused and is not written back down. Newly generated `identities.yaml` files write `schema_version: 1`. An existing file that lacks the field is read as 1 and is not rewritten. A value above 1 is refused and the file is left unchanged.

### Other changes

- When credentials do not match the saved credential proof, `preflight` rejects them outright. `reprove-binding` must run first (#70). The first successful `preflight` for a workspace that has no proof yet establishes the baseline. It does not require a prior reprove. `preflight` no longer rewrites an existing proof.
- Taking one identity offline no longer closes the gate for the whole workspace. At least one audited ACTIVE identity is required (#74). Added `aliaster template remove-identity` and `aliaster template restore-identity`. Inside a template workspace, `identity transition` cannot move an identity back to ACTIVE, and `identity provision` or `--new-identity` cannot be used there. Restoring a COMPROMISED identity warns in the output to confirm the alias first.
- Operator outbox recovery (#72): `aliaster outbox list`, `show`, `recover`, `reconcile`, `resubmit`, and `abandon`. The default lease is 15 minutes. `--older-than` has a minimum of 60 seconds. Lease expiry does not resend automatically. `list` / `show` do not print the body or the reverse alias, and they strip email addresses from free text.
- Core modules no longer load the template orchestrator on import (#77). This is a dependency-direction change. It does not change external behavior.
- Packaging (this branch, not yet numbered on its own): the optional `full` extra equals `gmail` plus `keyring`; authors and the repository URL were added; when no distribution is installed, `__version__` falls back to `0+unknown`, and the version number lives only in `pyproject.toml`. The install instructions now use pipx from an immutable tag or commit, and they document private-repository authentication and `--pin-source`. Using the keychain requires the `keyring` extra on every platform. CI adds Python 3.13 and a check that builds a wheel and installs it with pipx.
