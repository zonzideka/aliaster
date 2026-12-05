# Aliaster roadmap

Date: 2026-11-26. This note describes the Rust tree on `develop` at `e21b98f`. The acceptance record is `docs/ACCEPTANCE-1.0.md`. It is not a release announcement.

Core 1.0 acceptance is accepted. Master decision 2026-11-26 07:20 HKT: a release tag is not approved. Binary self-update is a new 1.0 release blocker (owner decision 2026-12-01). The design is [docs/UPDATE.md](UPDATE.md).

Status words:

- **Accepted** — recorded as passed on 2026-11-26 (M6, S1, or S4).
- **Implemented-unverified** — present in this tree, with tests where noted, and not a recorded live pass.
- **Gap** — missing, stubbed, or not enforced. A claim that is still uncertain says **unverified**.

## 1. Positioning and boundaries

Aliaster is the Agent Mail Identity Layer for one agent principal. The agent names a logical identity and a read, reply, or send intent. SimpleLogin and Gmail stay behind that identity. The agent does not choose a mailbox, a provider account, or a transport hop.

The product does:

- Register exactly four MCP tools, in this order: `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread` (`crates/aliaster-mcp/src/contract.rs`). Underscore aliases of those names are accepted on call. No fifth tool is registered.
- Apply grants, recipient mode, a UTC daily quota, and caller-supplied `request_id` idempotency in `aliaster-engine` before a provider write.
- Resolve SimpleLogin and Gmail credentials from strict credential files, including workspace `credential_files`, and keep those bytes out of tool results.

The product does not:

- Return reverse-alias plaintext on the agent-facing API. Success and error payloads pass `assert_agent_payload`. Forbidden keys include `reverse_alias` and `reverse_alias_address`.
- Expose prepare-send or contact as LLM tools. `prepare_send_transport` runs inside the engine on the send path and calls `bind_correspondent` on the session-backed provider. The CLI has no `prepare-send` or `contact` command.
- Place credentials in chat, in MCP tool results, or in the Cursor registration written by `mcp install`. That registration env is `ALIASTER_CONFIG`, `ALIASTER_CASES`, and `ALIASTER_AGENT`. The resolver still honors an explicit process-environment value before files. A secret in the environment is outside the operating rule.
- Load `identities.example.yaml` when `identities.yaml` is missing. The missing-file error says the example is a template only. Tests may open that path as an explicit fixture.
- Send SimpleLogin writes except through `SlctlSession`. `SimpleLoginProvider::connect` opens that session before any HTTP. The CLI and MCP crates do not open vendor HTTP themselves.

`request_id` is required on send and reply (1 to 128 characters). The server does not generate one.

## 2. 1.0 feature inventory

Live facts from `docs/ACCEPTANCE-1.0.md`. A row is Accepted only when one of these covers it.

- 2026-11-26 07:01 HKT, M6: real cutover from `develop` `797aa1f`. Binary `1.0.0-dev+797aa1f`. Schema v3. `verify` reported `VERIFIED_OPEN`. `doctor` and `doctor --live` passed. Rust MCP registered. Python MCP unregistered.
- 2026-11-26 07:16 HKT, S1 PASS: one new send from the paper identity. Exactly one message in Sent. The send created the SimpleLogin contact.
- S4 PASS: the same `request_id` replay returned the same message, thread, and case. No new operation. No re-send.

| Feature | Status | Grounding |
| --- | --- | --- |
| `mail.send_mail` | Accepted | Catalog entry. S1 is the live pass. The agent result is the service message, thread, and case refs. |
| `mail.reply_thread` | Implemented-unverified | Registered. Reply-recipient authorization is Implemented-unverified. S3 can now be scheduled. No live reply is in the acceptance record. |
| `mail.search_mail` | Implemented-unverified | Registered. No recorded live tool call. Omitting `identity` succeeds only when exactly one usable identity exists. The error text says this is required when more than one identity shares a mailbox; the check is the usable-identity count. |
| `mail.get_thread` | Implemented-unverified | Registered. A thread outside the identity is reported as not available. No recorded live tool call. In-client confirmation that Cursor lists the four tools is still open in `docs/ACCEPTANCE-1.0.md`. |
| Closed-gate tool list | Implemented-unverified | `list_tools` is empty unless the gate is `VERIFIED_OPEN`. Calls then fail closed. |
| Add identity | Gap | `identity` subcommands are `list`, `resolve`, and `transition`. `init` writes a starter `identities.yaml`. There is no add-identity command. |
| Alias creation | Implemented-unverified | `SlctlSession::create_alias` checks the domain allowlist and writes the audit log. Provider tests call it. `MailService` does not. No operator command. |
| Identity activation | Implemented-unverified | `identity transition` implements six states and nine edges, including `CREATED` to `ACTIVE`. Entering `COMPROMISED` or `DISABLED` disables the provider alias. Not in the acceptance record. |
| Binding / reprove | Accepted | `template reprove-binding`, `preflight`, `activate-identity`, and `finalize` call `verify`. M6 reported `VERIFIED_OPEN`. |
| New-send recipient authorization | Implemented-unverified | `authorize_send` applies deny-new-send, allow-all, allowlist, or denylist, then the UTC quota. The live policy during acceptance is allow-all. Allowlist mode has no live pass. |
| Reply recipient authorization | Implemented-unverified | `authorize_reply` applies `new_send_decision` to the real counterpart of the address the transport would use. An inbound latest message uses its From addr-spec. An outbound latest message uses the stored reverse-alias hop, resolved to the case recipient before the check. Allow-all is unchanged. An allowlist denial matches send denial, consumes no quota, and records no operation. No live reply is in the acceptance record. |
| UTC daily quota | Implemented-unverified | Send and reply call `consume_quota` on `agent_daily_quota`. A miss is `deny_quota`. Engine tests cover the denial. The live cap was not exhausted. A matching replay returns before that insert. |
| Idempotent send (`request_id` replay) | Accepted | S4. A matching stored send returns the stored receipt and does not insert another operation. |
| `doctor` | Accepted | M6. Offline checks include identities YAML, policy, `user_version` 3, the secret-declaration mode, stale outbox rows (15 minutes), and the gate. A non-open gate is a warning. The command opens `cases.db` read-only and does not take `workspace.lock`. |
| `doctor --live` | Accepted | M6. In this tree the live probe is an inbox search on the first identity. The check detail says the provider and transport probe passed; that sentence is wider than the probe. The probe does not persist a token refresh. When the lock is held, a probe that would write state is skipped and the report says why. |
| `verify` to `VERIFIED_OPEN` | Accepted | M6. A SEND grant whose SimpleLogin credential does not resolve stays off `VERIFIED_OPEN`. |
| Gate `UNVERIFIED` and `STALE_DRIFT` | Implemented-unverified | `GateState` has all three names. `verify` accepts each current state and writes the new one. Only `VERIFIED_OPEN` has a live pass. |
| `credential_files` | Accepted | `797aa1f` reads registration and state `credential_files` before opening the gate. S1 required that resolution. The file must be `0600` or stricter, owned by the current user, and opened with `O_NOFOLLOW`. The immediate parent must be mode `0700`. |
| `MacOsKeychain` | Gap | The type is compiled only for macOS and is never constructed. `boot::secret_source` passes no keychain backend. A keychain declaration fails closed. `init --secret-backend keychain` can still write that declaration on macOS. Decision 6 (§5) wires it in 1.1. The live switch is a separate approval. |
| `workspace.lock` | Implemented-unverified | Exclusive non-blocking flock on `<workspace>/.aliaster/workspace.lock`, mode `0600`, for every writer. A second writer gets `workspace_locked`. `aliaster doctor` and `aliaster mail status` do not take the lock: they open `cases.db` read-only (`mode=ro`, immutable off) and do not migrate, write credentials, or persist a token refresh. When the lock is held, doctor reports that the workspace is in use and still runs those checks. |
| `cases.db` schema v3 | Accepted | M6. Opening a Python `user_version` 2 database copies a pre-Rust bundle and upgrades in place. v3 adds `transport_addresses` and `workspace_meta`. `workspace_compat_version` is the separate pin `1`. Rollback to `user_version` 2 keeps rows. A full snapshot is refused after the pre-cutover outbox digest changes. |
| Packaging | Implemented-unverified | `scripts/package-release.sh` on `develop` at `e21b98f` uses `strip -x` when the host is Darwin or the target is `*-apple-darwin`. Other targets use `strip --strip-unneeded`, then plain `strip`. The script refuses a binary that is not under 15 MB and does not create a git tag or a GitHub Release. The Darwin flag is fixed on `develop` and has not been exercised by a macOS release build. The package version is `1.0.0-dev`. |

## 3. 1.1 follow-ups

These stay ahead of section 4. Outcomes are from `docs/ACCEPTANCE-1.0.md` unless the line cites code. Future GATE-14 runs use `scripts/gate14-send-once.sh`.

- **S2.** Open. Needs a human reply, then `mail.search_mail` and `mail.get_thread` on that thread, with no reverse-alias plaintext in the agent payload.
- **S3.** Can be scheduled. Reply authorization now sees the counterpart of the address the transport would use. No live `mail.reply_thread` pass is recorded yet. A scrubbed `mail.get_thread` still does not show that address. The historical record was `omitted-until-reply-enforcement`.
- **S5.** Deferred. Needs an allowlist policy. The current policy is allow-all, so a recipient outside a list is not a recorded denial.
- **S6.** Deferred. A second identity send. The accepted send used the paper identity.
- **R1-f.** Deferred. Rollback-to-Python drill that replays a cutover `request_id`. It temporarily undoes the cutover. The M6 runbook says CI accepted a synthetic proof. The live drill has not been run.
- **`reply_thread` allowlist.** Implemented-unverified. The new-recipient rule runs on the resolved counterpart before the provider write. Allow-all behavior is unchanged. S3 can now be scheduled. The branch that carries this is `feat/reply-recipient-enforcement`. This note does not claim a live pass.
- **Darwin packaging strip.** Fixed on `develop` at `e21b98f`. Darwin and `*-apple-darwin` use `strip -x`. The plain `strip` fallback and the 15 MB check remain. The flag has not been exercised by a macOS release build.
- **CLI and `workspace.lock`.** Done for the read-only commands. `doctor` and `mail status` run while Cursor holds the lock. Writers still fail with `workspace_locked`. `verify`, `mail call`, MCP, identity transition, policy edits, and outbox recovery still take the exclusive lock.
- **`MacOsKeychain`.** Decision 6 wires the backend on the macOS read path. On this tree the type is still never constructed. The live switch needs a separate approval. See §4 and `docs/PLAN-1.1.md`.
- **Cursor tool list.** Open in `docs/ACCEPTANCE-1.0.md`. Manual confirmation that Cursor shows the four mail tools.

## 4. Later roadmap

Section 3 is the near work. Each item here has a priority. Reply-recipient enforcement is Implemented-unverified in section 3, so this section has no P0 item. The GUI and the keychain read path start in 1.1. They are not that gap.

### Human approval for sends and replies — P1

The tool schema rejects confirmation fields (`confirm`, `approval`, and the rest of `forbidden_agent_args`). There is no hold state. A send that passes grants, recipient mode, and quota is delivered. Rationale: S1 went out with no human confirm step. A second identity, or a wider recipient policy, should wait on an operator approval record that is not an agent argument. The 1.1 GUI confirm in `docs/PLAN-1.1.md` is an operator step in the client. It is not this hold.

### Multi-identity management — P1

S6 is still deferred. The CLI can list, resolve, and transition an identity that is already in `identities.yaml`. It cannot add one. Search and get-thread require an explicit identity when more than one usable identity exists. Rationale: the live pass covers one identity. Per-identity read isolation is implemented and unverified for a second identity.

### GUI client — 1.1

Decision 4 (2026-12-01) starts GUI development in 1.1. It is not the release blocker. The design source is the Paper file "Aliaster GUI · A2UI prototype v1", <https://app.paper.design/file/01M8AG2ZMHNQNVEM1Q39ET6806>. The screens are A2UI surfaces on 1440×900 artboards: 01 Identities (`aliaster_identities`), 02 Compose & reply (`aliaster_compose`), 03 Threads (`aliaster_threads`), 04 Policy & quota (`aliaster_policy`), 05 Doctor/health (`aliaster_health`). Palette tokens are bg `#F5F0E8` and primary `#C96442`. Fonts are Source Serif 4, Inter, and JetBrains Mono. Milestones and gates are in `docs/PLAN-1.1.md`. A compose or reply surface waits until reply-recipient enforcement is on `develop`.

### macOS Keychain — 1.1 code, live switch gated

Decision 6 (2026-12-01) moves the operator Mac's credentials to the macOS Keychain and requires `MacOsKeychain` to be constructed. On this tree the type is compiled only for macOS, it is never constructed, and every `RankedSecretSource` in `boot.rs` passes `keychain: None`. A keychain declaration fails closed. Until a separate live-switch approval, the work is code and tests. `credential_files` stay the live backend. Milestones are in `docs/PLAN-1.1.md`.

### Alias-creation policy — P2

`policy.provisioning` and `policy.lifecycle` (rotation, retention, provider delete) parse, and `policy set` preserves them. The engine does not provision an identity from that policy and does not call `create_alias` on the send path. `DeleteAlias` is not in the SimpleLogin capability set, and `delete_alias` does not call HTTP. Rationale: operators still add identities by editing YAML. Automatic alias creation needs an explicit policy decision before it runs.

### 1Password CLI references — P2

`OpCli` can read an `op://` reference. `boot::secret_source` passes no `OpReader`, so the product path does not call it. Tests inject a reader and do not spawn `op`. Rationale: `credential_files` stay the live path until the keychain switch in this section is approved. Wiring `op` stays optional and is not part of the 1.1 keychain work.

### Audit log export — P3

SimpleLogin writes append a mode `0600` JSONL record (action, public alias, external contact, status). The record does not store the API key, a reverse alias, or a message body. There is no export command. Rationale: the log is enough for local diagnosis. Export matters when someone other than the operator reviews it.

### Other mail providers — P3

The Rust workspace ships SimpleLogin (`aliaster-provider-sl`) and Gmail (`aliaster-transport-gmail`). The experimental Python adapters are not Rust drivers. Rationale: the accepted path is one provider and one transport. Another driver waits until the section 3 live reply and allowlist passes are recorded.

## 5. Decisions from Master

Recorded 2026-12-01. Master decided each item. Decisions 1, 2, 3, 5, and 7 follow the recommendation that was in this section. Decisions 4 and 6 are changed. The 1.1 milestones are `docs/PLAN-1.1.md`.

1. **When should 1.0 be tagged?** **Decided, as recommended.** Core acceptance is accepted. The 2026-11-26 07:20 HKT decision stands: a tag is not approved. Reply-recipient enforcement is Implemented-unverified in this tree. A tag or a release still needs Master's approval. Do not tag from this change.
2. **When should the live policy leave allow-all?** **Decided, as recommended.** Leave the live workspace on allow-all until a scheduled S5 run, then set allowlist for that run. Restore the previous policy only with a new instruction.
3. **Should reply enforcement land before or after a release tag?** **Decided, as recommended.** Before any tag. Reply authorization in this tree sees the counterpart of the address the transport would use, as Implemented-unverified. S3 can now be scheduled. The historical record was `omitted-until-reply-enforcement`. Do not treat this change as a release tag. A live S3 pass is still a separate record.
4. **What is the GUI scope?** **Changed.** GUI development starts in 1.1. The design source is the five-screen Paper prototype "Aliaster GUI · A2UI prototype v1", <https://app.paper.design/file/01M8AG2ZMHNQNVEM1Q39ET6806>. The screens are A2UI surfaces: 01 Identities (`aliaster_identities`), 02 Compose & reply (`aliaster_compose`), 03 Threads (`aliaster_threads`), 04 Policy & quota (`aliaster_policy`), 05 Doctor/health (`aliaster_health`). Artboards are 1440×900. Palette tokens are bg `#F5F0E8` and primary `#C96442`. Fonts are Source Serif 4, Inter, and JetBrains Mono. This decision does not open a send or reply surface before reply-recipient enforcement lands.
5. **Should R1-f run on the live workspace?** **Decided, as recommended.** No. The drill temporarily undoes the cutover. Keep the Rust MCP registration. Use the synthetic CI proof until a maintenance window is explicitly approved.
6. **Should the operator Mac switch to the keychain?** **Changed.** The operator Mac's credentials move to the macOS Keychain, so `MacOsKeychain` must be wired up. It is currently never constructed, and a keychain declaration fails closed. The live switch on the operator Mac needs a separate approval. Until that approval, the work is code and tests only. `credential_files` stay the live backend until the switch.
7. **Should the CLI share the workspace with Cursor's MCP server?** **Decided, as recommended.** Keep the exclusive lock for every writer. `doctor` and `mail status` are lock-free and read-only, so they run while Cursor holds the lock. A live probe runs only when it does not write state.
8. **Is binary self-update a 1.0 release blocker?** **Decided.** Yes. Owner decision 2026-12-01. The design is [docs/UPDATE.md](UPDATE.md). `aliaster update --check` is a lock-free read. Install and binary rollback wait or queue while `workspace.lock` is held and never steal it. A tag is still not approved (decision 1). Do not tag from this change.
