# Aliaster 1.1 plan

Date: 2026-12-01. Grounded in `develop` at `90a330a`. Master's decisions are recorded in `docs/ROADMAP.md` §5. This note is the milestone plan for those decisions. It is not a release announcement, a live-run approval, or a tag approval.

Dates in §7 are proposals. They are not commitments, and they do not schedule a live run, a tag, or the keychain switch.

The plan has three tracks.

- **P0.** Reply-recipient enforcement, lock-free read-only doctor and status, and this docs change. Two of those are already in flight on other branches. This plan does not restate their diffs.
- **Keychain.** Construct `MacOsKeychain` behind the existing resolver, then port `secrets migrate`, then a live switch that still needs approval.
- **GUI.** Start from the five-screen Paper prototype. Read-only surfaces first. Compose and reply wait until reply enforcement is on `develop`.

No fifth MCP tool is part of any track. The catalog in `crates/aliaster-mcp/src/contract.rs` stays `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`.

Binary self-update is a new 1.0 release blocker (owner decision 2026-12-01). The design is [docs/UPDATE.md](UPDATE.md). This plan does not implement that command and does not approve a tag.

## 1. What the tree already does

The workspace crates are `aliaster-core`, `aliaster-store`, `aliaster-secrets`, `aliaster-provider-sl`, `aliaster-transport-gmail`, `aliaster-engine`, `aliaster-mcp`, and `aliaster-cli`. There is no GUI crate.

### Policy and reply

`PolicyGateway::authorize_send` applies `PolicyConfig::new_send_decision` (deny-new-send, allow-all, allowlist, or denylist). `authorize_reply` checks the identity, a configured policy, and a REPLY or SEND grant. It does not take a recipient and does not call `new_send_decision`. The service consumes the UTC quota after either call allows the operation.

`aliaster-transport-gmail` selects the reply address in `reply_recipient`. An inbound latest message uses its From addr-spec. An outbound latest message uses the prepared transport hop when that value contains `@`, otherwise the latest To addr-spec, otherwise an earlier inbound From. `mail.get_thread` is not that address. Agent payloads go through `assert_agent_payload`. Forbidden keys include `reverse_alias` and `reverse_alias_address`.

`prepare_send_transport` and contact binding stay inside the engine. They are not MCP tools, and the CLI has no `prepare-send` or `contact` command. `forbidden_agent_args` also rejects `confirm`, `approval`, and the other confirmation names. There is no hold state.

### Credentials

Resolution order in `aliaster-secrets` is fixed: an explicit process value (including an empty deny) wins, then the declared keychain when `Declaration::is_keychain_read` is true, then a dotenv `op://` reference, then a strict `0600` file. File precedence is the env var, then dotenv, then workspace `credential_files` (`.aliaster/mcp-registration.json` merged with `.aliaster/state.json`), then nothing.

The keychain account is service `"aliaster"` (`KEYRING_SERVICE`) and account `"<store_id>/<name>"`. The names are `simplelogin-api-key`, `gmail-oauth-token`, and `gmail-oauth-refresh-cache`. `SecretKey::McpHttpBearerToken` has no keychain name.

`MacOsKeychain` is `cfg(target_os = "macos")`. It calls `security_framework::passwords` (generic password get, set, and delete). It does not shell out to the `security` CLI. The type is `pub` inside the private `keychain` module and is not re-exported. `native_keychain_compiled` is true only on macOS. Tests use `MemoryKeychain`. `KeychainSecretSource` debug output names the service and the store id and omits secret bytes.

`boot.rs` builds a `RankedSecretSource` in four places (`secret_source`, `credential_seeds`, `credential_seeds_lenient`, `build_facades_view`). Each one sets `keychain: None` and `op: None`. `Loaded` does not own a backend. When the declaration is a keychain read and the backend is missing, `resolve_secret` returns `SECRET_BACKEND_KEYCHAIN_UNAVAILABLE`. `init --secret-backend` defaults to `file`. On macOS, `--secret-backend keychain` still writes a declaration with a store id.

`put_keychain_secret` refuses a pending migration, an undeclared workspace, and a file backend. Declaration version 1 already stores `pending` (`to`, `store_id`, `prior_backend`, `sources`) and `migrated_from`. Python uses `prior_backend` codes `U`, `F`, and `K`. `is_keychain_read` is true when the backend is `keychain`, or when a pending migration has `prior_backend == "K"`.

The Rust CLI `secrets` command is `status` and `verify`. Both print `backend <name>` and `configured` or `missing`. They never print values. There is no Rust `migrate`, `describe`, or `set`. The Python CLI already has `secrets migrate --to keychain|file`, `--abort`, and `--overwrite`. It copies recorded credential files. A raw `.env` value is not a migration source. `--to file` writes back only to paths already in `migrated_from`. A keychain-origin workspace with an empty `migrated_from` cannot move back to files. Python migrate has no dry-run. `migrate_to_keychain` does not delete the source files.

`doctor` checks identities YAML, policy mode and quota, identity count, `user_version` 3, declaration mode `0600`, stale outbox rows (15 minutes), and the gate. It does not name the secret backend. `CaseStore::open` takes the exclusive `workspace.lock` for every purpose, including `StartupPurpose::Doctor`. `GET /healthz` on MCP HTTP returns the gate and nothing else.

### MCP and operator reads

`aliaster mcp stdio` is the Cursor registration. `aliaster mcp http` defaults to `127.0.0.1:8787`, refuses an unspecified bind without `--allow-public-bind`, and requires a bearer of at least 32 bytes plus Origin and Host checks. The registration env is `ALIASTER_CONFIG`, `ALIASTER_CASES`, and `ALIASTER_AGENT`.

Operator reads that are not tools:

- `identity list` prints name, lifecycle state, and send mode. `identity resolve` also prints the mailbox selector. There is no add-identity command.
- `policy show` prints mode, the default daily quota, `configured`, and grants. Nothing in the CLI prints `agent_daily_quota.used`.
- `doctor` prints the checks above. `doctor --live` probes an inbox search on the first identity.

Search and get-thread return sanitized summaries with opaque service refs. The CLI and the MCP crates do not open vendor HTTP themselves. `aliaster-provider-sl` and `aliaster-transport-gmail` do.

CI (`.github/workflows/ci.yml`) runs on the self-hosted `aliaster` runner: Python `test` and `package`, and a `rust` job (`cargo fmt`, `clippy -D warnings`, `cargo test --workspace`, a package build). That runner is Linux. `package-darwin.yml` is manual and is not a macOS test job. There is no macOS CI runner.

## 2. P0 track

Owners, by branch. This document does not implement them.

| Work | Branch | Already in that branch |
| --- | --- | --- |
| `authorize_reply` applies the send allowlist to the address the transport would use | `feat/reply-recipient-enforcement` | Release blocker. S3 stays omitted until it lands. |
| Lock-free read-only doctor and status, plus that branch's CHANGELOG and README | `feat/readonly-status-doctor` | `doctor` can run while Cursor holds `workspace.lock`. Writers stay exclusive. |
| Record §5 and this plan | `docs/plan-1.1` | Docs only. |

The enforcement branch owns that reply-path change. This plan does not add a `reply_recipients` policy key and does not describe the patch. The read-only branch owns the lock-free open. This plan does not describe a second locking design.

### P0 gate

1. The enforcement branch and the read-only branch are on `develop`.
2. CI on those PRs is green: the `test`, `package`, and `rust` jobs in `.github/workflows/ci.yml`.
3. Codex review on those PRs is addressed.
4. Only then may someone schedule the live GATE-14 runs. S3 is the reply run. S5 is the allowlist run. Each run needs its own approval. This plan does not give that approval.
5. The live workspace stays allow-all until the scheduled S5 run, then allowlist for that run. Restoring the previous policy takes a new instruction (decision 2).
6. A 1.0 tag is considered only after reply enforcement is on `develop`. The 2026-11-26 decision stands until then. A tag or a release still needs Master's approval. This branch does not tag.
7. Binary self-update is a new 1.0 release blocker (owner decision 2026-12-01). The design is [docs/UPDATE.md](UPDATE.md). A tag is still not approved. This plan does not implement the updater and does not tag.

`scripts/gate14-send-once.sh` runs one send, a same-request replay, and a read-only Sent check. It does not call `mail.reply_thread` and it does not set an allowlist. An S3 or S5 run needs its own approved steps. Those steps are not written here.

S2, S6, and R1-f stay as they are in `docs/ROADMAP.md` §3. R1-f stays off the live workspace (decision 5).

## 3. Keychain track

Decision 6. Code and tests until a separate approval for the live switch. `credential_files` stay the live backend until that switch. The resolution order in §1 does not change: an explicit process value still wins over the keychain.

`MacOsKeychain` is the backend. K1 uses the Security framework crate that the type already calls. It does not shell out to the `security` CLI, and it does not add a `keyring` dependency to the Rust workspace. `OpCli` stays unwired.

Secret bytes stay out of logs, errors, doctor lines, MCP payloads, and migrate stdout. Digests and the words `configured` / `missing` are the status surface that `secrets status` already uses.

### K1 — construct and resolve

Pass a `MacOsKeychain` into the four `RankedSecretSource` builders in `boot.rs` when `declaration.is_keychain_read()` is true and the target is macOS. `RankedSecretSource` borrows the backend, and `Loaded` does not own one today, so the backend has to live on `Loaded` (or another owner that outlives the borrow).

On any other target a keychain declaration still fails closed with `SECRET_BACKEND_KEYCHAIN_UNAVAILABLE`. Tests inject `MemoryKeychain` and do not need the Security framework.

`MacOsKeychain` is not reachable from `aliaster-cli` today. On macOS, export a constructor the CLI can call. On every other target the CLI keeps a `None` backend so the Security framework type is not named in a Linux build.

Service and account stay `aliaster` and `"<store_id>/<name>"` for the three names in §1. The MCP HTTP bearer stays on env or file.

**Gate.** `cargo test --workspace` is green on the Linux CI runner using `MemoryKeychain`. A `cfg(target_os = "macos")` test constructs `MacOsKeychain` and reads back a value it wrote under service `aliaster`. That test is not compiled on Linux, so the Linux job does not fail it. Debug and `Display` of the error path contain no secret bytes. A keychain declaration with `keychain: None` still fails closed. Explicit empty env still denies before the keychain is consulted.

### K2 — `secrets migrate`

Port the Python `aliaster secrets migrate` command onto the Rust CLI. One subcommand, `migrate`. A second `import` command would duplicate it. The source is the recorded `credential_files` paths (and the same env-name map `credential_paths` already uses), not a raw process value and not a `.env` inline value.

Flags match Python, plus dry-run:

- `--to keychain` copies those files into the keychain and commits `backend: keychain` with `migrated_from` set to the source paths and their digests.
- `--to file` writes back only to paths already in `migrated_from`.
- `--abort` rolls back a pending journal the way Python `migrate_abort` does. Code `U` removes the declaration. Code `F` restores the file backend. Any other code, including `K`, restores the keychain backend. Aborting a migration whose `to` is `keychain` also deletes that store's keychain items.
- `--overwrite` has the same meaning as Python on the file target.
- `--dry-run` prints secret names and the env-name labels of the source paths. It writes no declaration and no keychain item. It does not print bytes or path contents.

`put_keychain_secret` returns `SECRET_BACKEND_MIGRATION_PENDING` while `pending` is set. The migrator writes through `KeychainBackend::set_password` during the journal, the way the Python adapter does, and leaves `put_keychain_secret` as the guard for later writes. The journal shape stays declaration version 1.

Source files stay on disk. Python migrate does not delete them, and K3 rollback needs them.

`doctor` gains a check that names the backend (`file`, `keychain`, or undeclared) and whether a migration is pending. The line does not include secret bytes or the store id. `secrets status` keeps printing `configured` or `missing` and, after K1, can actually resolve a keychain declaration.

**Gate.** Dry-run changes no file and no keychain entry. A migrate to keychain, then `--to file`, round-trips on `MemoryKeychain` and leaves the declaration on `file` with the source paths intact. `--abort` from a pending journal restores the prior backend. A pending declaration still refuses `put_keychain_secret`. Doctor output for a keychain fixture names `keychain` and contains none of the fixture bytes. The macOS-only test from K1 still covers `MacOsKeychain`. Linux CI stays on `MemoryKeychain`.

### K3 — live switch on the operator Mac

Requires a separate approval. Until that approval, nobody points the live workspace at the keychain.

The switch is `secrets migrate --to keychain` on the operator Mac, after K1 and K2 have met their gates. Because an explicit process value wins, the switch includes clearing any process or dotenv value that would mask the keychain. Status output still does not print the value. `secrets status` then reports the three keychain names as configured, and doctor names the keychain backend.

Rollback is `secrets migrate --to file`, which works only when `migrated_from` still names the credential files and those files are still present. K2 leaves them in place so this rollback exists. Deleting the source files is not part of K3.

**Gate.** The approval exists. `secrets status` and `doctor` on that Mac report the keychain backend and do not print secret bytes. A rehearsed `--to file` on a copy, or an approved rollback, returns the declaration to `file` and the files still resolve. The Linux CI run for the K3 PR is green. K3 does not add a tag.

## 4. GUI track

Decision 4. The design source is the Paper file "Aliaster GUI · A2UI prototype v1", <https://app.paper.design/file/01M8AG2ZMHNQNVEM1Q39ET6806>. Five A2UI surfaces, 1440×900 artboards:

| Screen | Surface id | 1.1 milestone |
| --- | --- | --- |
| 01 Identities | `aliaster_identities` | G1, read-only |
| 02 Compose & reply | `aliaster_compose` | G3, after reply enforcement |
| 03 Threads | `aliaster_threads` | G1, read-only |
| 04 Policy & quota | `aliaster_policy` | G2, view |
| 05 Doctor/health | `aliaster_health` | G1, read-only |

Palette tokens: bg `#F5F0E8`, primary `#C96442`. Fonts: Source Serif 4, Inter, JetBrains Mono.

The GUI talks to the engine through a local API or MCP. It does not open SimpleLogin or Gmail, and it does not depend on `aliaster-provider-sl` or `aliaster-transport-gmail`. Credentials never reach the UI. Reverse-alias plaintext never reaches the UI. Prepare-send and contact stay inside the engine.

The four MCP tools cannot draw doctor, identities, or policy. `GET /healthz` returns the gate only. `identity list`, `policy show`, and `doctor` are CLI commands, and today each of them takes `workspace.lock`. G0 picks a read path that is not a fifth tool.

### G0 — architecture decision record

Write `docs/adr/0001-gui-host.md`. It chooses the renderer host and the read path. Options that exist next to this tree:

- A local web app, using the loopback listener `aliaster mcp http` already has (bearer, Origin, Host, default `127.0.0.1:8787`).
- A desktop shell. Nothing in the workspace is a desktop shell today.

The recommendation is in §6. G0 records the choice. It does not add a crate yet.

The read path has to serve the fields the CLI already prints, still inside the engine process, so the GUI does not open a second `CaseStore` while MCP holds the lock. Those reads are not MCP tools. Tool results and the new read payloads both pass `assert_agent_payload`.

**Gate.** The ADR is merged. It names the host, the loopback bind, and the statement that the catalog stays four tools. It names the security invariants in this section.

### G1 — read-only surfaces

`aliaster_health`, `aliaster_threads`, and `aliaster_identities`.

- Doctor shows the checks `run_doctor` already returns, including the gate. After K2 it also shows the backend check. It does not run `doctor --live` by default.
- Threads calls `mail.search_mail` and `mail.get_thread` and renders the sanitized summary. Refs stay opaque.
- Identities shows the `identity list` fields: name, lifecycle state, and send mode. It does not show the mailbox selector, bindings, or credentials. It does not call `identity transition` and it does not add an identity.

The lock-free CLI doctor remains `feat/readonly-status-doctor`. G1 does not redesign it. If the GUI and the MCP server are one process, the doctor view is an in-process read and does not take a second writer lock.

**Gate.** Design parity against the three Paper artboards at 1440×900: the surface ids, the two palette tokens, and the three fonts. Keyboard reach of each surface, visible focus, and a text label on every control. Fixture payloads pass `assert_agent_payload`. A test proves the GUI crate (or module) does not depend on the provider or transport crates. No send, reply, policy-set, or identity-transition call exists in this milestone.

### G2 — policy view

`aliaster_policy` shows what `policy show` prints: recipient mode, the default daily quota, `configured`, and grants. It does not call `policy set`. It does not read `agent_daily_quota.used`. That column has no operator read command today.

**Gate.** The same parity, accessibility, and payload checks as G1, for this artboard. A test proves the view has no `policy set` call.

### G3 — compose and reply with confirmation

`aliaster_compose` calls `mail.send_mail` and `mail.reply_thread` with the fields those tools already require (`identity`, `recipient`, `subject`, `body`, and `request_id` on send; `thread_id` and `request_id` on reply). The operator confirms in the client before the call. The call does not send `confirm`, `approval`, or any other `forbidden_agent_args` name. That client confirm is not the P1 hold in `docs/ROADMAP.md` §4. A caller that skips the GUI is still admitted when grants, recipient mode, and quota pass.

This milestone starts only after `feat/reply-recipient-enforcement` is on `develop`. Before that, the tree has no compose or reply surface.

**Gate.** Reply enforcement is on `develop`. Parity and accessibility checks cover this artboard, including a label on identity, recipient, subject, and body, and a confirm control that is not pre-selected. A test proves confirmation fields are still rejected by `validate_tool_arguments`. A test proves a policy-denied reply is shown from the existing tool error and does not send. Fixture payloads pass `assert_agent_payload`.

## 5. Sequencing

```text
feat/reply-recipient-enforcement ──► P0 gate ──► scheduled S3 and S5 (each needs approval)
feat/readonly-status-doctor     ──► P0 gate     └──► 1.0 tag considered (still needs approval)
docs/plan-1.1                   ──► this PR

K1 construct MacOsKeychain ──► K2 secrets migrate ──► K3 live switch (needs approval)
G0 ADR ──► G1 read-only ──► G2 policy view ──► G3 compose (after reply enforcement is on develop)
```

P0, K1, and G0 can proceed at the same time. They touch different files. K2 waits on K1. K3 waits on K2 and on an approval. G1 waits on G0. G2 waits on G1. G3 waits on G1 and on reply enforcement. G3 does not wait on the keychain track. The keychain track does not wait on the GUI.

G1's doctor view should follow the read-only doctor branch when the view is a second process. When the view is in-process, it follows G0's read path and the CLI lock work stays on `feat/readonly-status-doctor`.

Writers stay exclusive. A GUI session does not open `CaseStore` for `StartupPurpose::Business` while the MCP server holds `workspace.lock`.

## 6. Open decisions for Master

Each item has one recommendation. None of these is decided by this plan.

1. **Local web app or a desktop shell?** **Recommend:** a local web app on the existing loopback `aliaster mcp http` listener. The bearer, Origin, and Host checks already exist. A desktop shell is not in the tree.
2. **How does the GUI read doctor, identities, and policy?** **Recommend:** loopback operator reads in the engine process, returning the fields `doctor`, `identity list`, and `policy show` already print. They are not a fifth MCP tool, and the GUI does not parse CLI stdout.
3. **Is the G3 confirm a server hold?** **Recommend:** no. Keep it a client confirm that cannot be expressed as an agent argument. The operator approval record in §4 of the roadmap stays P1 and is not pulled into 1.1.
4. **Should `aliaster init --secret-backend` default to keychain on macOS?** **Recommend:** no. Keep the Rust default `file` until K3. The live switch is an explicit `secrets migrate`, not a new init default. `default_secret_backend()` already returns `keychain` on macOS and the CLI does not use it.
5. **Add a macOS CI runner for `MacOsKeychain`?** **Recommend:** no. Linux CI keeps `MemoryKeychain`. Security-framework tests stay `cfg(target_os = "macos")` and are not compiled on the current runner. K3 is the macOS proof, and it needs its own approval. `package-darwin.yml` is not that runner.
6. **Should the policy surface show quota used?** **Recommend:** no. Show the configured cap from `policy show`. `agent_daily_quota.used` has no operator read command.
7. **Should Identities show the public alias?** **Recommend:** show it when the Paper artboard shows that public address. Architecture already allows the public address on an agent-visible surface. Do not show the mailbox selector, account, or bindings. If the artboard does not show the address, stay with the three `identity list` fields.

## 7. Proposed dates

Proposals only. A missed date does not change a gate. Live runs, the tag, and K3 stay unscheduled until their approvals exist.

| Milestone | Proposed date |
| --- | --- |
| G0 ADR merged | 2026-12-08 |
| P0 branches reviewed and on `develop` | 2026-12-15 |
| K1 on `develop` | 2026-12-15 |
| K2 on `develop` | 2026-12-22 |
| G1 on `develop` | 2026-12-22 |
| G2 on `develop` | 2027-01-12 |
| G3 on `develop` | 2027-01-26 |
| GATE-14 S3, GATE-14 S5, 1.0 tag, K3 | not proposed |

## 8. Risks

- An explicit process value masks the keychain after K3. `secrets status` would still say `configured` and would be reading the env, not the keychain. K3 has to clear that mask without printing the value.
- `put_keychain_secret` refuses a pending declaration. A migrate that calls it during the journal will fail closed. K2 uses the backend directly during the journal.
- Linux CI cannot construct `MacOsKeychain`. A test that is not `cfg`'d to macOS will not compile on the self-hosted runner, because `security-framework` is a macOS-only dependency.
- `init --secret-backend keychain` can write a declaration today that does not resolve. K1 is what makes that declaration resolve. Until K1, operators keep `credential_files`.
- A GUI that imports `aliaster-provider-sl` or `aliaster-transport-gmail`, or that renders a thread payload before `assert_agent_payload`, can show a reverse alias or a credential. G1's dependency test and the payload test are the check.
- A compose surface merged before `feat/reply-recipient-enforcement` reopens the S3 gap. G3's gate is that the enforcement branch is on `develop`.
- The client confirm does not bind the gateway. Anything that calls `mail.send_mail` or `mail.reply_thread` directly still sends when policy allows it.
- `identity list` and `doctor` take the writer lock today. A GUI that shells those commands while Cursor holds the lock will get `workspace_locked`. The in-process read path in G0 avoids a second open. The CLI fix stays on `feat/readonly-status-doctor`.
- `--to file` cannot invent a destination. If K2 omits `migrated_from`, or if someone deletes the credential files, K3 has no rollback to `credential_files`.
- This plan, the P0 branches, K3, S3, S5, and a tag are separate approvals. Merging this document does not approve any of them.
