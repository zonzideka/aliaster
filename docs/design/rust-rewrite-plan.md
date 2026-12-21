# Aliaster Rust Rewrite & MCP Service Architecture Plan

- **Document Status:** Architectural Proposal (Read-Only Planning Phase — No Code Changes)
- **Baseline Commit:** `develop` @ `e2ae143` (includes PR-00 through PR-13; PR-04, GATE-14, PR-15 pending)
- **Date:** 2026-11-25
- **Target Platforms:** `aarch64-apple-darwin` (macOS Apple Silicon), `x86_64-unknown-linux-gnu` (Linux x86_64)
- **Language Policy:** All repository documentation, code comments, commit messages, and PRs are strictly English per Master directive (2026-11-25).
- **Review Log:** Reviewed by Codex (read-only) in 2 rounds (`/workspace/aliaster-rustplan-review-r1.txt`, `/workspace/aliaster-rustplan-review-r2.txt`); Round-2 residuals (#3 and #14) fixed afterwards and verified by the coordinator (no third review round).

---

## 0. Executive Summary & Postmortem Context

Aliaster is an identity-aware email infrastructure layer for AI Agents (`src/aliaster/**`: **82 tracked files** via `git ls-files src/aliaster | wc -l`, containing **43,501 lines of Python** across 78 `.py` files via `git ls-files 'src/aliaster/*.py' -z | xargs -0 wc -l | tail -1`, plus 220 lines across 4 embedded JSON/YAML/Markdown data files; `docs/**`: **4,407 lines** across 12 tracked Markdown files via `git ls-files 'docs/*.md' -z | xargs -0 wc -l | tail -1`). It is designed to enforce a strict security boundary between AI Agents and underlying email/alias providers (SimpleLogin + Gmail):
1. **Agents only see logical identities, public aliases, and opaque service references** (`mid_<32hex>`, `tid_<32hex>`, `case_<32hex>`).
2. **Reverse aliases (`To:` routing addresses), provider IDs, OAuth tokens, and API keys must never cross the Agent boundary** (`src/aliaster/agent.py:21-76`, `src/aliaster/refs.py:18-41`). *(Known Python `e2ae143` baseline limitation: while send/reply payloads never include reverse aliases, the Python read path in `src/aliaster/gmail.py:335-386` only strips hardcoded static relay domains in `SIMPLELOGIN_RELAY_DOMAINS` and `_LEAK_NEEDLES`; as documented in `CHANGELOG.md:13` and `docs/UPGRADE.md:102,126-129`, custom-domain reverse aliases can still leak in `participants`, `subject`, or `snippet` until PR-04 is implemented.)*
3. **Internal primitives (`prepare-send`, `contact`, `sl_*`) are never exposed as LLM tools**; the MCP catalog is frozen at exactly four tools: `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, and `mail.get_thread` (`src/aliaster/mail_contract.py:163-222`).

### 0.1 Why Rewrite in Rust Now: The 2026-11-25 Paper Deadlock Postmortem

On 2026-11-25 HKT (`/workspace/aliaster-paper-deadlock-progress.md`), an operational incident occurred on macOS while attempting to send an email via the `paper` identity (`paper@example.edu` -> `team@paper.design`):

1. **Multi-Runtime Version Split (Same Version Label `0.20.0`, Different Code):**
   - The host machine had two Python environments:
     - `~/.local/share/aliaster/skill-runtime`: A wheel built from commit `f0c45b2` (pre-#58/#65/#66), labeled `0.20.0` (`pyproject.toml:3`).
     - `~/.config/aliaster/grokbot/.venv`: The workspace virtualenv pinned at commit `274c44c` (containing PR #66), also labeled `0.20.0`.
   - Because `aliaster` in PATH resolved to `skill-runtime` (`f0c45b2`), running operator commands executed stale gate logic against a newer workspace state.

2. **Mutual-Waiting Gate Deadlock (`finalize` <-> `edit-policy`):**
   - Running `aliaster template finalize` with the older runtime checked `verify_persisted_active` (`src/aliaster/template/activation.py:445-537`, `f0c45b2` lines `359-384`) against a stale `activation_config_fingerprint` (`6e3f51..`) and aborted with:
     `"policy update requires a matching revalidation audit"` (`src/aliaster/template/activation.py:533`).
   - Attempting to recover via `aliaster template edit-policy` checked `orch._health_valid_for_enablement()` (`src/aliaster/template/policy_edit.py:75-76`, `src/aliaster/template/orchestrator.py:652-660`), which returns `False` whenever `state == TemplateState.ACTIVE` and `final_verification == False`. It aborted with:
     `"policy-only re-gate requires current health proof; full gate required"`.
   - Meanwhile, running `aliaster mail call` or `aliaster mail status` on the older runtime failed with:
     `"legacy managed configuration requires a separate standalone setup"` because `MailService._settings()` (`src/aliaster/mail_service.py:58-61`) rejected template workspaces before PR-09 (#76) routed `mail_cli._open_runtime()` (`src/aliaster/mail_cli.py:77-92`) through `MailMcpServer.from_env()`.
   - Once the operator invoked `~/.config/aliaster/grokbot/.venv/bin/aliaster` (`274c44c`, where `activate_identity` resets `activation_config_fingerprint` at `src/aliaster/template/orchestrator.py:3941-3943`), `preflight -> activate-identity -> finalize -> install-mcp` succeeded in a single pass and `mail.send_mail` delivered `request_id=paper-refund-extra-seat-20261125-v1` (`mid_511f11d50f717d563d5425f2c31c1ba5`).

### 0.2 Core Goals of the Rust Rewrite

1. **Single Static Binary (`aliaster`):** Eliminate Python virtualenvs, `pipx`, `skill-runtime` wheels, and `.aliaster/src` git clones. One binary serves both operator CLI subcommands and the MCP server (`aliaster mcp stdio` / `aliaster mcp http`, plus `aliaster-mcp` symlink compatibility).
2. **Compile-Time Git SHA & Workspace Compatibility Pinning:** Bake the exact package version, 40-character git commit SHA, dirty-tree digest, and monotonic `WORKSPACE_COMPAT_VERSION` into the binary via `build.rs`. Stamp `workspace_compat_version`, `verified_binary_build_id`, `written_by_git_sha`, and `written_by_version` into `cases.db` (`workspace_meta`) and workspace metadata. Refuse to run if an incompatible or unverified binary build touches the workspace, printing the exact upgrade or re-verification command.
3. **Deadlock-Free Gate Simplification:** Replace the 14-state `TemplateState` (`src/aliaster/template/states.py:54-93`) and 5 interlocking fingerprints (`config_fingerprint`, `activation_config_fingerprint`, `binding_proof_fingerprint`, `credential_proof_fingerprint`, `vault_fingerprint`) with a 3-state explicit workspace readiness model (`UNVERIFIED`, `STALE_DRIFT`, `VERIFIED_OPEN`) and re-entrant, idempotent operator commands (`aliaster verify`, `aliaster policy set`).
4. **First-Class MCP Service (stdio + Streamable HTTP):** Expose the frozen 4-tool catalog (`mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`) over both local `stdio` (for Cursor and box-local agents) and authenticated `Streamable HTTP` (for remote agent connectors if approved by Master), closing Python's custom-domain reverse-alias gap across all Agent-visible fields (`participants`, `subject`, `snippet`, `labels`, and error payloads).

---

## 1. Existing Python Feature Inventory & Disposition

All descriptions below are verified against `develop` (`e2ae143`). Every feature is classified as **Retain** (port 1:1 in behavior/contract), **Simplify** (preserve security invariant while collapsing accidental complexity), or **Drop** (remove dead, experimental, or Python-packaging-specific machinery).

| # | Subsystem / Feature | Python Code Location & Symbols | Current Behavior in `e2ae143` | Disposition | Rationale |
|---|---|---|---|---|---|
| 1.1 | **`slctl` Control Plane & Session Facade** | `src/aliaster/slctl/cli.py:35-96,1648-1835` (`whoami`, `stats`, `alias list/get/toggle`, `contact list/create`); `src/aliaster/slctl/session.py:228-645` (`SlctlSession`); `src/aliaster/slctl/_client.py:1-243`; `src/aliaster/slctl/audit.py:1-143` | All SimpleLogin reads/writes go through `SlctlSession._call` (`session.py:294`), enforcing `ALIASTER_READONLY`, `ALIASTER_DOMAIN_ALLOWLIST`, and writing local JSONL audit logs (`0600`) without secrets. Bare vendor clients are never called directly (`tests/test_import_hygiene.py`). | **Retain** | Core architectural invariant: every AliasProvider mutation must traverse an audited, policy-checked session facade. |
| 1.2 | **Identity Registry & Lifecycle State Machine** | `src/aliaster/lifecycle.py:19-113` (`LIFECYCLE_STATES`, `ALLOWED_LIFECYCLE_TRANSITIONS` at `:41-53`, `STATES_REQUIRING_ALIAS_DISABLE` at `:64-69`, `OFFLINE_STATES`, `RESTORABLE_STATES`); `src/aliaster/registry.py:101-1006` (`IdentityRegistry`, `RegisteredIdentity`, `default_identity_id`); `src/aliaster/identities.py:48-638` (`IDENTITIES_SCHEMA_VERSION = 1`, `load_identities`) | 6 states (`CREATED`, `ACTIVE`, `COMPROMISED`, `DISABLED`, `ROTATED`, `RETIRED`) with 9 allowed transition edges (`lifecycle.py:41-53`): `CREATED -> ACTIVE`, `CREATED -> RETIRED`, `ACTIVE -> COMPROMISED`, `ACTIVE -> DISABLED`, `COMPROMISED -> ACTIVE`, `COMPROMISED -> DISABLED`, `DISABLED -> ACTIVE`, `DISABLED -> ROTATED`, and `ROTATED -> RETIRED` (terminal). YAML (`identities.yaml`) provides bootstrap definitions; runtime state overlay and `identity_events` live in `cases.db`. Entering `COMPROMISED` or `DISABLED` disables the bound provider alias when the driver advertises `DISABLE_ALIAS` (`lifecycle.py:64-69`); `RETIRED` does not delete the provider alias. | **Retain** | The 6-state, 9-edge identity lifecycle and SQLite overlay proved sound in PR-05 (#74). An audited offline identity (`COMPROMISED`/`DISABLED`/`ROTATED`/`RETIRED`) no longer shuts down the workspace gate as long as >= 1 `ACTIVE` identity remains. |
| 1.3 | **Identity Mutation Commands (`add` / `transition` / `remove-identity` / `restore-identity`)** | `src/aliaster/slctl/cli.py:1398-1467,2013-2335` (`template add-identity`, `set-identity-send-mode`, `identity transition/provision/delete-alias`); `src/aliaster/slctl/lifecycle_cli.py:20-143` (`remove-identity`, `restore-identity`); `src/aliaster/template/orchestrator.py:2348-2945` | `identity transition` handles emergency offline transitions (`ACTIVE -> COMPROMISED\|DISABLED`) immediately without re-gating. `remove-identity` removes `CREATED` or offline identities from YAML/selections. `restore-identity` returns `DISABLED`/`COMPROMISED` to `ACTIVE`, re-enables the alias, and requires re-verification. Disallows reusing retired identity names (`idn:<name>`). | **Simplify** | Retain all lifecycle transitions and safety rules (no name reuse, emergency disable without killing sibling identities), but merge standalone `identity` and `template` identity commands into a unified `aliaster identity <subcmd>` surface. |
| 1.4 | **Template Onboarding & Runtime Gate** | `src/aliaster/template/states.py:54-149` (`TemplateState` 14 states); `src/aliaster/template/orchestrator.py:155-4139` (`TemplateOrchestrator`, `_health_valid_for_enablement` at `:652`, `reprove_binding` at `:3525`, `run_preflight` at `:3708`, `activate_identity` at `:3850`, `finalize_activation` at `:3950`, `edit_policy` at `:1873`, `install_mcp` at `:2946`); `src/aliaster/template/activation.py:317-537` (`activate_created_identities`, `verify_persisted_active`); `src/aliaster/template/runtime_gate.py:42-357` (`TemplateRuntimeGate`); `src/aliaster/template/fingerprint.py:162-495`; `src/aliaster/template/policy_edit.py:54-260` | 4,139-line orchestrator + 5 separate SHA-256 fingerprints (`config_fingerprint`, `activation_config_fingerprint`, `binding_proof_fingerprint`, `credential_proof_fingerprint`, `vault_fingerprint`) + `final_verification` boolean + `policy-edit.pending` file lock + `.aliaster/src` git checkout (`deploy.py:1-154`). Requires rigid 4-step sequence (`reprove-binding -> preflight -> activate-identity -> finalize`) after any pin or credential change. | **Simplify** | **Primary source of tonight's deadlock.** Collapse the 14 onboarding states + 4-step re-gate ceremony + 5 fingerprints into a single atomic, idempotent `aliaster verify` command and a 3-state workspace gate (`UNVERIFIED`, `STALE_DRIFT`, `VERIFIED_OPEN`). Eliminate `.aliaster/src` git clone and workspace `.venv` entirely (single Rust binary). |
| 1.5 | **Policy Gateway, Grants, Recipient Modes & Quota** | `src/aliaster/policy.py:40-1196` (`PolicyConfig`, `GRANT_READ`/`REPLY`/`SEND`, `MODE_DENY_NEW_SEND`/`ALLOW_ALL`/`ALLOWLIST`/`DENYLIST`, `ProvisioningConfig`, `LifecycleConfig`); `src/aliaster/gateway.py:1-611` (`PolicyGateway`) | Enforces separate `READ`, `REPLY`, `SEND` grants per principal (`ALIASTER_AGENT`). Checks `new_send_recipients` mode on `send_mail` (not on `reply_thread`). Enforces per-agent UTC daily quota in `agent_daily_quota` (`cases.py:131-138`). Unknown YAML policy keys fail closed (`policy.py:72-82`). | **Simplify** | Per Master directive, default all identities to `send_mode: allow` (no per-identity `send_mode` restriction needed in normal operation), while retaining `PolicyGateway` structure (`grants`, `new_send_recipients` allowlist/allow-all, UTC `daily_quota`) in `identities.yaml` so recipient allowlists (e.g. GATE-14) and quotas remain enforced. |
| 1.6 | **SQLite Case Store (`cases.db` Schema v2)** | `src/aliaster/cases.py:61-348` (`CASES_SCHEMA_VERSION = 2`, `_migrate_schema`, `CaseStore`, `Case`, `CaseEvent`, `IdentityEvent`); `src/aliaster/refs.py:18-169` (`MessageRef`, `ThreadRef`, `MailRefBinding`) | 9 tables in SQLite (`PRAGMA user_version = 2`): `cases`, `operations`, `case_events`, `agent_daily_quota`, `identity_state`, `identity_events`, `identity_records`, `mail_refs`, and `mail_ref_identities` (added in #75 / PR-08 so one opaque `mid_`/`tid_` ref records every identity that has read it). Fail-closed with `case_store_schema_too_new` (`cases.py:273-289`) if `user_version > 2`. | **Retain** | Maintain 100% SQLite compatibility with existing `cases.db` files (`user_version = 2`), upgrading in place to `user_version = 3` by adding `transport_addresses` (PR-04) and `workspace_meta` (compatibility version & build-pin tracking). |
| 1.7 | **Durable Outbox & Operator Recovery** | `src/aliaster/outbox.py:14-161` (`Operation`, `ALLOWED_TRANSITIONS`, `CLAIMED_STATES` at `:34`, `outbound_rfc822_message_id`); `src/aliaster/outbox_ops.py:50-749` (`DEFAULT_LEASE = 15m`, `MIN_LEASE = 60s`, `parse_older_than`, `recover_stale`, `reconcile`, `resubmit`, `abandon`, `_attempt_predicate_sql`); `src/aliaster/slctl/outbox_cli.py:78-267`; `src/aliaster/transaction.py:258-955` | States: `pending -> preparing -> sending -> sent \| failed \| reconcile_required`. Deterministic RFC 5322 Message-ID `<mi-{sha256[:32]}@aliaster.invalid>` (`outbox.py:61-73`). The 15m lease (`--older-than`, floor 60s) determines when an operator may run `recover_stale` to classify a stuck `preparing` (`-> failed`) or `sending` (`-> reconcile_required`) row (`outbox_ops.py:190-243`; D5). `reconcile` searches Message-ID outside the DB lock and uses attempt-versioned CAS (`outbox_attempt_changed` at `outbox_ops.py:473-546`) as a concurrency control so a recorded miss for attempt $N$ can be consumed by at most one explicit operator `resubmit` (`outbox_ops.py:321-359`) without double-charging quota. `list`/`show` redact body, reverse alias, and free-text emails (`outbox_ops.py:132-148,585-587`). | **Retain** | PR-06 (#72) outbox state machine, 15m staleness threshold, and attempt-versioned CAS concurrency guard solve B2 cleanly. Note: if a provider search returns a false negative for an already-delivered message, an operator-invoked `resubmit` can still produce a duplicate send (documented in §7 `RISK-3`). |
| 1.8 | **MCP Server & Frozen 4-Tool Catalog** | `src/aliaster/mcp.py:54-406` (`SERVER_NAME = "aliaster"`, `PROTOCOL_VERSIONS`, `MailMcpServer`); `src/aliaster/mail_contract.py:75-310` (`TOOL_SCHEMAS`, `FORBIDDEN_AGENT_ARGS`, `validate_tool_arguments`, `ToolCallResult`); `src/aliaster/agent.py:21-95` (`MAIL_MCP_TOOLS`, `AGENT_FORBIDDEN_FIELDS`, `assert_agent_payload`) | Registers exactly 4 tools in fixed order: `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`. No 5th tool. Rejects 52 `FORBIDDEN_AGENT_ARGS` (including confirmation args reserved for 1.1). Every response passes `assert_agent_payload` and `assert_agent_ref_values` before serialization. | **Retain** (Extend transport) | Freeze the exact 4-tool JSON schema contract and output shapes. Extend MCP transport from stdio-only to support both **stdio** and **Streamable HTTP** (with Bearer authentication, Origin checks, and protocol negotiation). |
| 1.9 | **`request_id` Required & `request_id_conflict`** | `src/aliaster/mail_contract.py:90-98,118-126,174,188`; `src/aliaster/transaction.py:706-765,956-1109` (`_identity_for_compare`, `_case_matches`, `_same_stored_intent`, `_replay_or_reject`, `reject_if_request_conflicts`); `src/aliaster/exceptions.py:242-261` (`RequestIdConflictError`) | `request_id` (1..=128 chars) is mandatory on `send_mail` and `reply_thread`. Server never auto-generates `request_id`. Re-submitting an existing `request_id` checks equivalence before transport resolution (`mail_service.py:227,254`): omitted `case_id` matches stored `existing.case_id` (`transaction.py:984-994`); omitted `reply_thread` `identity` matches stored `existing.identity` (`:1016-1018`); explicit `identity` resolves to canonical logical name without usability check so alias and logical name match (`:956-969`); opaque reply `tid_` ref resolves locally to provider thread ID (`:425-440,1062-1080`); `subject` and `body` preserve exact raw whitespace (`:1021-1025`). Mismatch raises `request_id_conflict` without echoing stored content. Matching intent branches on `existing.state` (`sent`, `CLAIMED_STATES`, `pending`, `reconcile_required`, `failed[policy_denied]`, `failed[other]`; see §3.4). | **Retain** | Solves timeout-retry duplication and content-swap confusion (PR-07 / #73). All equivalence rules and per-state replay outcomes are ported 1:1 to Rust (§3.4). |
| 1.10 | **Per-Identity Read Isolation (Message-Level Search vs. Thread-Level Get)** | `src/aliaster/read.py:116-153,247-329` (`_thread_in_scope`, `_return_visible_thread`, `get_thread`, `search_mail`); `src/aliaster/gmail.py:404-470` (`_addr_spec`, `_scope_addresses`, `identity_can_see`); `src/aliaster/cases.py:196-204,1320-1370` (`mail_ref_identities`, `provider_threads_for_identity`) | Two distinct authorization scopes:<br>1. **Message-level (`search_mail` at `read.py:304-314`):** Filters individual message hits via `identity_can_see` (true header `addr-spec` in `From`/`To`/`Cc`/`sender` matching the identity's public alias — ignoring display names/comments — OR `message.thread_id in known_thread_ids` from `operations` and `mail_ref_identities`) before applying `max_results`.<br>2. **Thread-level (`get_thread` at `read.py:116-153`):** `_thread_in_scope` authorizes the whole thread when `view.thread_id in known_thread_ids` OR **any** message in `view.messages` passes `identity_can_see`; once authorized, **all messages in `view.messages` are returned together** (`read.py:124-125,399-408`), even if an individual message in that thread lacks the alias in its own headers. Invisible threads raise thread-not-found (`read.py:109-113`). Multi-identity accounts require explicit `identity` on `search_mail`. | **Retain** | Critical privacy boundary (D2 / PR-08 / #75) preventing an Agent from reading personal mail or another identity's mail on a shared Gmail account while keeping full thread context intact once a thread is in scope. |
| 1.11 | **Reverse-Alias Scrubbing (Static + Custom Domains)** | `src/aliaster/agent.py:56-76` (`SIMPLELOGIN_RELAY_DOMAINS`, `_LEAK_NEEDLES`); `src/aliaster/gmail.py:331-387` (`_is_transport_address`, `_safe_text`); `/workspace/aliaster-1.0-release-plan.md:146-190` (PR-04 `TransportAddressFilter` & `transport_addresses` table) | In `e2ae143`, read-path filtering only strips `SIMPLELOGIN_RELAY_DOMAINS` (`simplelogin.co/.net/.io/.com`, `slmails.com`) and `_LEAK_NEEDLES`. PR-04 (not yet merged in Python) specifies 3-layer filtering: (1) static relay domains, (2) learned domains from `bind_correspondent` + `ALIASTER_TRANSPORT_DOMAINS` (D9), (3) SHA-256 digests of observed reverse aliases in `transport_addresses` backfilled from `cases.reverse_alias`. | **Retain & Complete** | Implement the full 3-layer `TransportAddressFilter` (PR-04 + D9) directly in Rust so custom-domain reverse aliases never leak in `participants`, `subject`, or `snippet`. |
| 1.12 | **SimpleLogin + Gmail Transport & OAuth** | `src/aliaster/outbound.py:29-122` (`prepare_send_transport`); `src/aliaster/gmail.py:1-1201` (`GmailAdapter`); `src/aliaster/gmail_live.py:1-577` (`LiveGmailClient`); `src/aliaster/gmail_oauth.py:1-373` (`authorize_gmail`, `GMAIL_OAUTH_REFRESH_CACHE_PATH`); `src/aliaster/slctl/gmail_cli.py:14-39` | `send_mail` calls `provider.bind_correspondent` via `SlctlSession` to obtain/create the reverse alias, then sends via Gmail REST API with deterministic `Message-ID`. `reply_thread` uses native Gmail thread reply (`threadId` + `In-Reply-To`/`References`) without creating a SimpleLogin contact. Desktop OAuth loopback flow writes `0600` token seed; optional refresh cache avoids mutating the seed digest. | **Retain** | Primary production path validated in tonight's Paper send. Port to Rust using `reqwest` + pure-Rust MIME builder (`mail-builder` / `lettre` or canonical RFC 5322 serializer) + loopback OAuth helper. |
| 1.13 | **SecretStore, Keychain & `0600` Credential Files** | `src/aliaster/secret_store.py:160-1979` (`Declaration`, `KeychainAdapter`, `secrets_init/set/migrate/describe`); `src/aliaster/credential_files.py:1-1579` (`resolve_credential_environ`, `read_credential_file`); `src/aliaster/slctl/secrets_cli.py:50-133` | Supports `file` (`0600`, owner UID check, `O_NOFOLLOW`, non-world-writable ancestors outside `.git`) and `keychain` (`.aliaster-secrets.json` with `store_id`, macOS Keychain via `keyring`). Fixed 5-level credential precedence (`docs/MCP.md:139-160`). | **Simplify** | Retain `0600` file verification (`O_NOFOLLOW`, UID/mode checks) and macOS Keychain (`store_id` compatibility), and add first-class `1Password CLI (op)` secret resolution. Simplify the 3,558 lines across `secret_store.py` + `credential_files.py` into a clean `SecretSource` trait hierarchy (~600 lines Rust). |
| 1.14 | **`doctor` Health & Configuration Verifier** | `src/aliaster/doctor.py:717-1901` (`run_doctor`, `PROFILE_OFFLINE`/`LIVE`/`GROKBOT`); `src/aliaster/slctl/cli.py:1596-1646` | Validates YAML syntax, schema version, policy completeness, secret backend permissions, identity bindings, stale outbox rows (`_note_stale_outbox` at `doctor.py:656`), and optional live provider/transport connectivity probes. | **Simplify** | Retain `aliaster doctor [--live] [--json]` as the unified preflight & health engine, merging `doctor`, `template preflight`, and `mail status` checks into one consistent checker. |
| 1.15 | **Onboarding & Alias Provider Discovery** | `src/aliaster/onboarding.py:217-1059` (`build_manifest`, `generate_config`); `src/aliaster/discovery.py:226-855` (`discover_alias_provider`); `src/aliaster/slctl/cli.py:624-685,1497-1594` (`aliaster init`, `aliaster discover alias-provider`) | `discover` enumerates domains, public aliases, and verified destinations from SimpleLogin without exposing vendor IDs. `aliaster init` generates `identities.yaml` (`schema_version: 1`) and `.env`. | **Simplify** | Retain `aliaster init` and `aliaster discover` for SimpleLogin + Gmail. Drop multi-step interactive JSON prompt state files (`prompt.py`, `host_schema.py`, `connector.json`) that existed only for the legacy 14-state template wizard. |
| 1.16 | **Skill Wrapper & `aliaster mail` CLI** | `src/aliaster/mail_cli.py:102-178` (`mail tools/call/status`); `src/aliaster/mail_status.py:30-76`; `src/aliaster/skill_install.py:20-164`; `src/aliaster/skills/aliaster/**` | `aliaster mail call <tool>` reads JSON from stdin and invokes the 4 mail tools through the same gate and outbox as MCP. `aliaster skill install/configure` copies Python wrapper scripts (`scripts/mail.py`, `runtime.json`) into `~/.codex/skills/aliaster`. | **Simplify** | Retain `aliaster mail tools\|call\|status` (identical exit codes `0`/`1`/`2`/`3` and JSON contract). Simplify `skill install`: no `runtime.json` pointing to a Python interpreter (`sys.executable`); point directly to the single `aliaster` binary. |
| 1.17 | **Experimental Adapters (`addy`, `Cloudflare`, `Graph`, `IMAP/SMTP`, `Himalaya`)** | `src/aliaster/_addy_client.py` (266L), `addy_session.py` (638L), `_cloudflare_email_client.py` (293L), `cloudflare_email_session.py` (839L), `graph.py` (1,161L), `imap_smtp.py` (802L), `himalaya.py` (883L) — **4,882 lines total** | Bounded or spike implementations marked experimental in `pyproject.toml:4` and D10 (`/workspace/aliaster-1.0-release-plan.md:460`). Never live-accepted; `addy` and `cloudflare` cannot initiate new threads (`alias_provider.py:97-125`); `himalaya` lacks deterministic Message-ID and native thread reply (`transport.py:70-91`). | **Drop** (Keep trait boundary) | **Saves ~4,900 lines of Python (~15% of codebase) and its test matrix.** Retain the capability-modeled `AliasProvider` and `MailTransport` Rust traits so future drivers can be added cleanly in 1.x+, but ship Rust 1.0 with **SimpleLogin + Gmail only** (plus in-memory `Fake` doubles for deterministic testing). Escalated as Decision Point R3. |
| 1.18 | **Legacy unauthenticated webhook export** | Deleted in PR-01 (#69, `CHANGELOG.md:15`) | Previously exposed `slctl prepare-send` via an unauthenticated webhook (`B5` in `/workspace/aliaster-arch-review-20261102.md:17`). Already deleted from `develop`. | **Drop** | Already removed in Python `e2ae143`; must never be reintroduced in Rust. |

---

## 2. Rust Architecture

### 2.1 Cargo Workspace Layout & Dependency DAG

The Rust workspace is organized into 8 focused crates with a strict directed acyclic dependency graph (no circular dependencies between core domain types and CLI/template orchestration, fixing the Python `discovery.py`/`doctor.py -> template/orchestrator.py` reverse-dependency noted in `/workspace/aliaster-arch-review-20261102.md:60`):

```mermaid
flowchart TD
    CLI["aliaster-cli (bin: aliaster)"] --> MCP["aliaster-mcp (stdio + Streamable HTTP)"]
    CLI --> ENG["aliaster-engine (gateway, outbox, doctor, verify)"]
    MCP --> ENG
    ENG --> SL["aliaster-provider-sl (SimpleLogin Session + Client)"]
    ENG --> GM["aliaster-transport-gmail (Gmail REST + OAuth)"]
    ENG --> STORE["aliaster-store (SQLite cases.db v2/v3 + flock)"]
    ENG --> SEC["aliaster-secrets (Keychain, 1Password op, 0600 files)"]
    SL --> CORE["aliaster-core (types, traits, errors, redaction)"]
    GM --> CORE
     GM --> SEC
    SL --> SEC
    STORE --> CORE
    SEC --> CORE
```

| Crate | Responsibility | Allowed Internal Dependencies |
|---|---|---|
| ` crates/aliaster-core` | Pure domain types (`Identity`, `IdentityState`, `Case`, `Operation`, `OperationState`, `MailRef`, `PolicyConfig`), traits (`MailTransport`, `AliasProvider`, `SecretSource`), `ErrorCode` enum, `TransportAddressFilter`, and `assert_agent_payload` redaction guards. Zero I/O, zero network, zero SQLite. | None |
| `crates/aliaster-secrets` | `SecretSource` implementations: macOS Keychain (`store_id` compatible), 1Password CLI (`op read` / `op run`), strict `0600` file reader (`O_NOFOLLOW`, UID/mode/ancestor validation), and 5-level credential precedence resolver. | `aliaster-core` |
| `crates/aliaster-store` | Synchronous SQLite persistence (`rusqlite`) for `cases.db` (`PRAGMA user_version = 2` -> `3`), `BEGIN IMMEDIATE` transactions, `mail_refs` + `mail_ref_identities`, outbox CAS predicates, `workspace_meta` version check, and `<workspace>/.aliaster/workspace.lock` (`flock`). | `aliaster-core` |
| `crates/aliaster-provider-sl` | SimpleLogin HTTP client (`reqwest`), `SlctlSession` policy/audit facade (`ALIASTER_READONLY`, `ALIASTER_DOMAIN_ALLOWLIST`, JSONL audit log), `SimpleLoginProvider` implementing `AliasProvider`, and provider discovery. | `aliaster-core`, `aliaster-secrets` |
| `crates/aliaster-transport-gmail` | Gmail REST API v1 client (`reqwest`), RFC 5322 MIME message builder with deterministic `Message-ID`, native thread reply, header `addr-spec` parser for read isolation (`identity_can_see`), desktop loopback OAuth flow, and refresh cache. | `aliaster-core`, `aliaster-secrets` |
| `crates/aliaster-engine` | `PolicyGateway`, `MailService` (the 4 product operations + `prepare_send_transport` internal orchestration), outbox recovery (`recover_stale`, `reconcile`, `resubmit`, `abandon`), simplified workspace gate (`WorkspaceVerifier`), and `doctor`. | `aliaster-core`, `aliaster-store`, `aliaster-secrets`, `aliaster-provider-sl`, `aliaster-transport-gmail` |
| `crates/aliaster-mcp` | MCP protocol server (`2024-11-05`, `2025-03-26`, `2025-06-18`) exposing the frozen 4 tools over newline-delimited `stdio` and `Streamable HTTP` (`axum`, Bearer auth, live workspace reload). | `aliaster-core`, `aliaster-engine`, `aliaster-store`, `aliaster-secrets` |
| `crates/aliaster-cli` | Single binary entrypoint (`aliaster`, plus `argv[0] == "aliaster-mcp"` detection) using `clap`. Dispatches operator commands (`init`, `verify`, `doctor`, `identity`, `policy`, `outbox`, `secrets`, `gmail`, `mail`, `mcp`, `discover`, `alias`, `contact`, `case`). | All workspace crates |

---

### 2.2 Core Rust Types, State Machines & Trait Signatures

Below is the normative Rust signature sketch for `aliaster-core` and `aliaster-engine`:

```rust
// crates/aliaster-core/src/lib.rs
use std::collections::BTreeSet;
use std::fmt;
use serde::{Deserialize, Serialize};

/// Service-owned logical identity ID (`idn:<lowercase_name>`).
/// Derived via `default_identity_id` (src/aliaster/registry.py:101-106).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdentityId(String);

/// Identity lifecycle state machine (src/aliaster/lifecycle.py:19-80).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityState {
    Created,
    Active,
    Compromised,
    Disabled,
    Rotated,
    Retired,
}

impl IdentityState {
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_offline(self) -> bool {
        matches!(
            self,
            Self::Compromised | Self::Disabled | Self::Rotated | Self::Retired
        )
    }

    pub fn is_restorable(self) -> bool {
        matches!(self, Self::Compromised | Self::Disabled)
    }

    pub fn requires_alias_disable(self) -> bool {
        matches!(self, Self::Compromised | Self::Disabled)
    }

    /// Validates transitions per ALLOWED_LIFECYCLE_TRANSITIONS (lifecycle.py:41-53).
    pub fn can_transition_to(self, target: Self) -> bool {
        use IdentityState::*;
        matches!(
            (self, target),
            (Created, Active)
                | (Created, Retired)
                | (Active, Compromised)
                | (Active, Disabled)
                | (Compromised, Active)
                | (Compromised, Disabled)
                | (Disabled, Active)
                | (Disabled, Rotated)
                | (Rotated, Retired)
        )
    }
}

/// Per-identity send mode (src/aliaster/registry.py:57-68).
/// Master directive: defaults to `Allow` for all identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SendMode {
    #[default]
    Allow,
    NewThread,
    ReplyOnly,
    ReadOnly,
}

/// Registered Identity aggregate (src/aliaster/registry.py:210-310).
/// Internal selectors and bindings are private to the operator/engine layer
/// and never serialized into Agent payloads.
#[derive(Debug, Clone)]
pub struct Identity {
    pub id: IdentityId,
    pub name: String,
    pub public_alias: String,
    pub mailbox_selector: String,
    pub alias_provider_selector: Option<String>,
    pub transport_selector: Option<String>,
    pub send_mode: SendMode,
    pub state: IdentityState,
    pub version: u32,
    pub linked_identity_id: Option<IdentityId>,
    pub bindings: InternalIdentityBindings,
}

/// Private provider bindings (never Agent-visible; omitted from Debug/Display).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct InternalIdentityBindings {
    pub alias_id: Option<String>,
    pub provider_ref: Option<String>,
    pub provider_account: Option<String>,
}

/// Outbox operation kind (src/aliaster/outbox.py:13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    SendMail,
    ReplyThread,
}

/// Durable outbox state machine (src/aliaster/outbox.py:14-58).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Pending,
    Preparing,
    Sending,
    Sent,
    Failed,
    ReconcileRequired,
}

impl OperationState {
    pub fn is_in_flight(self) -> bool {
        matches!(self, Self::Pending | Self::Preparing | Self::Sending)
    }

    pub fn is_claimed(self) -> bool {
        matches!(self, Self::Preparing | Self::Sending)
    }

    pub fn can_transition_to(self, target: Self) -> bool {
        use OperationState::*;
        matches!(
            (self, target),
            (Pending, Preparing)
                | (Preparing, Sending)
                | (Sending, Sent)
                | (Pending, Failed)
                | (Preparing, Failed)
                | (Sending, Failed)
                | (Sending, ReconcileRequired)
                | (Failed, ReconcileRequired)
                | (ReconcileRequired, Sent)
                | (ReconcileRequired, Sending)
                | (ReconcileRequired, Failed)
        )
    }
}

/// One durable outbox row in `operations` (src/aliaster/outbox.py:83-111).
#[derive(Debug, Clone)]
pub struct OutboxEntry {
    pub request_id: String,
    pub case_id: String,
    pub kind: OperationKind,
    pub state: OperationState,
    pub agent: String,
    pub outbound_message_id: String, // `<mi-{sha256[:32]}@aliaster.invalid>`
    pub identity: Option<String>,
    pub identity_id: Option<IdentityId>,
    pub mailbox: Option<String>,
    pub mailbox_account: Option<String>,
    pub recipient: Option<String>,
    pub source_thread_id: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    /// In-memory only reverse-alias `To:` hop; never persisted to `operations`, never Agent-visible.
    pub transport_to: Option<HiddenTransportAddress>,
    pub provider_message_id: Option<String>,
    pub provider_thread_id: Option<String>,
    pub service_message_id: Option<MessageRef>,
    pub service_thread_id: Option<ThreadRef>,
    pub policy_decision: Option<String>,
    pub error_code: Option<String>,
    pub error_class: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Wrapper that redacts reverse-alias plaintext in Debug/Display and forbids Serialize.
#[derive(Clone, PartialEq, Eq)]
pub struct HiddenTransportAddress(String);

impl fmt::Debug for HiddenTransportAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_REVERSE_ALIAS]")
    }
}

/// Cross-Agent Case summary (src/aliaster/cases.py:49-71, 351-408).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Waiting,
    Resolved,
    Archived,
}

impl CaseStatus {
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Open | Self::Waiting)
    }
}

#[derive(Debug, Clone)]
pub struct Case {
    pub case_id: String,
    pub provider: Option<String>,
    pub identity: Option<String>,
    pub identity_id: Option<IdentityId>,
    pub recipient: Option<String>,
    pub gmail_thread_id: Option<String>,
    pub reverse_alias: Option<HiddenTransportAddress>,
    pub simplelogin_contact_id: Option<i64>,
    pub status: CaseStatus,
    pub agent: Option<String>,
    pub external_ticket: Option<String>,
    pub updated_at: String,
    pub last_message_at: Option<String>,
    pub next_action: Option<String>,
}

/// Opaque service-owned references (`mid_<32hex>`, `tid_<32hex>`) (src/aliaster/refs.py:18-106).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageRef(String); // Validated against `^mid_[0-9a-f]{32}$`

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ThreadRef(String);  // Validated against `^tid_[0-9a-f]{32}$`

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailRefKind {
    Message,
    Thread,
}

#[derive(Debug, Clone)]
pub struct MailRef {
    pub service_ref: String,
    pub kind: MailRefKind,
    pub provider: String,
    pub provider_id: String,
    pub mailbox_account: Option<String>,
    pub primary_identity_id: Option<IdentityId>,
    pub visible_to_identities: BTreeSet<IdentityId>, // Backed by `mail_ref_identities`
}
```

#### Traits (`MailTransport`, `AliasProvider`, `SecretSource`) and `ErrorCode`

```rust
// crates/aliaster-core/src/traits.rs
use crate::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportCapability {
    ReadMessages,
    SearchMessages,
    SendMessage,
    ReplyThread,
    NativeThreadRef,
    SetMessageId,
    ReconcileMessageId,
    Attachments,
}

#[derive(Debug, Clone)]
pub struct ProviderReceipt {
    pub provider_message_id: String,
    pub provider_thread_id: String,
}

#[derive(Debug, Clone)]
pub struct RawMessageView {
    pub provider_message_id: String,
    pub provider_thread_id: String,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    /// All participants extracted from headers before 3-layer reverse-alias scrubbing.
    pub raw_participants: Vec<String>,
    /// True header addr-specs (excluding display names and RFC 5322 comments) for read isolation.
    pub scope_addresses: Vec<String>,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RawThreadView {
    pub provider_thread_id: String,
    pub subject: Option<String>,
    pub snippet: Option<String>,
    pub raw_participants: Vec<String>,
    pub labels: Vec<String>,
    pub messages: Vec<RawMessageView>,
}

/// Capability-modeled mail transport (src/aliaster/transport.py:208-250).
#[async_trait::async_trait]
pub trait MailTransport: Send + Sync {
    fn driver(&self) -> &'static str;
    fn capabilities(&self) -> BTreeSet<TransportCapability>;

    /// Proactive new mail; sends to `entry.transport_to` (reverse alias) with `entry.outbound_message_id`.
    async fn send(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError>;

    /// Native thread reply on `entry.source_thread_id`. Must NOT create a SimpleLogin contact.
    async fn reply(&self, entry: &OutboxEntry) -> Result<ProviderReceipt, AliasterError>;

    /// Search Sent/All Mail for deterministic RFC 5322 `Message-ID` before any retry.
    async fn find_by_rfc_message_id(
        &self,
        rfc_message_id: &str,
    ) -> Result<Option<ProviderReceipt>, AliasterError>;

    async fn get_thread(
        &self,
        provider_thread_id: &str,
        identity: &Identity,
    ) -> Result<RawThreadView, AliasterError>;

    async fn search(
        &self,
        query: &str,
        identity: &Identity,
    ) -> Result<Vec<RawMessageView>, AliasterError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasCapability {
    CreateAlias,
    DeleteAlias,
    DisableAlias,
    CustomDomain,
    ForwardInbound,
    ReplyAsAlias,
    InitiateAsAlias,
    ContactIsolation,
    CorrespondentAddress,
}

#[derive(Debug, Clone)]
pub struct AliasSpec {
    pub local_part: Option<String>,
    pub domain: String,
    pub note: Option<String>,
    pub mailbox_email: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InternalAliasRef {
    pub public_address: String,
    pub provider_alias_id: Option<String>,
    pub provider_selector: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InternalRoute {
    pub correspondent_address: String,
    pub transport_address: HiddenTransportAddress,
    pub existed: bool,
    pub provider_contact_id: Option<String>,
}

/// Capability-modeled alias provider (src/aliaster/alias_provider.py:226-246).
/// All mutations must execute through an audited Session facade (`SlctlSession`).
#[async_trait::async_trait]
pub trait AliasProvider: Send + Sync {
    fn driver(&self) -> &'static str;
    fn capabilities(&self) -> BTreeSet<AliasCapability>;

    async fn create_alias(&self, spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError>;
    async fn disable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;
    async fn enable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;
    async fn delete_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError>;

    /// Create or reuse the Identity x Correspondent reverse-alias route.
    async fn bind_correspondent(
        &self,
        alias_ref: &InternalAliasRef,
        correspondent_email: &str,
    ) -> Result<InternalRoute, AliasterError>;
}

/// Secret resolution source (Keychain, 1Password CLI, or 0600 file).
pub trait SecretSource: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn resolve_secret(&self, key: SecretKey) -> Result<zeroize::Zeroizing<Vec<u8>>, AliasterError>;
    fn secret_digest(&self, key: SecretKey) -> Result<String, AliasterError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKey {
    SimpleLoginApiKey,
    GmailOAuthSeed,
    GmailOAuthRefreshCache,
    McpHttpBearerToken,
}

/// Frozen 1.0 + reserved 1.1 error codes (docs/CONTRACT.md:74-129, src/aliaster/exceptions.py).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    // CLI / Runtime ingress codes (exit code 2 on `mail call`)
    InvalidArguments,
    RequestIdRequired,
    RuntimeUnavailable,
    TemplateGateClosed,
    WorkspaceVersionMismatch,
    WorkspaceLocked,
    // Operation & Identity error codes (exit code 1 on `mail call`)
    OperationFailed,
    IdentityError,
    IdentityNotFound,
    IdentityAmbiguous,
    IdentityUnusable,
    IdentityMismatch,
    IdentityConfigError,
    InvalidLifecycleTransition,
    PolicyDenied,
    ProvisionDenied,
    ProviderDeleteDenied,
    InFlight,
    RequestIdConflict,
    ReconcileRequired,
    AmbiguousProviderResult,
    CaseError,
    CaseNotFound,
    CaseNotUsable,
    CaseStatusError,
    CaseStoreSchemaTooNew,
    OperationNotFound,
    InvalidOperationState,
    OutboxRecoveryRejected,
    OutboxLeaseTooShort,
    OutboxLeaseActive,
    OutboxState,
    OutboxReconcileRequired,
    OutboxAttemptChanged,
    InvalidMailRef,
    MailRefNotFound,
    MailRefAmbiguous,
    MailRefError,
    UnsupportedAliasCapability,
    AliasProviderError,
    UnsupportedTransportCapability,
    MailTransportError,
    GmailAdapterError,
    InternalError,
    // Reserved for 1.1 (never emitted in 1.0; mapped to exit code 1 if encountered in 1.0)
    NeedsConfirmation,
    ConfirmationDenied,
    ConfirmationExpired,
    ConfirmationIntentMismatch,
    AliasUnavailable,
    ProviderCapabilityUnavailable,
}

impl ErrorCode {
    pub fn process_exit_code(self) -> i32 {
        match self {
            Self::InvalidArguments
            | Self::RequestIdRequired
            | Self::RuntimeUnavailable
            | Self::TemplateGateClosed
            | Self::WorkspaceVersionMismatch
            | Self::WorkspaceLocked
            | Self::OutboxLeaseTooShort => 2, // EXIT_INPUT_OR_RUNTIME
            _ => 1,                           // EXIT_OPERATION_FAILED (exit 3 reserved for 1.1)
        }
    }
}
```

---

### 2.3 Recommended Dependencies, Rationale & Risks

| Dependency | Recommended Crate & Version | Rationale | Risk & Mitigation |
|---|---|---|---|
| **Async Runtime** | `tokio` (`1.x`, `rt-multi-thread`, `macros`, `net`, `io-std`, `signal`, `sync`, `time`) | Industry standard for async HTTP clients (`reqwest`), stdio stream handling, and Streamable HTTP (`axum`). | *Risk:* Mixing blocking SQLite/file locks on async worker threads. *Mitigation:* Wrap SQLite transactions only around local microsecond state transitions (never hold DB locks across network calls, matching `outbox_ops.py:259-270`). |
| **SQLite Driver** | `rusqlite` (`0.32+`, `bundled`) **over** `sqlx` | `cases.db` is a single-node embedded SQLite database with explicit `BEGIN IMMEDIATE` transactions and `PRAGMA user_version` inspection (`src/aliaster/cases.py:286-348`). `rusqlite` with `bundled` compiles modern SQLite 3.46+ statically into the binary (zero system `libsqlite3` mismatch across macOS/Linux) and gives deterministic control over `BEGIN IMMEDIATE` and lock lifetimes without `sqlx`'s async connection pool overhead. | *Risk:* `bundled` adds ~15s to clean compile time. *Mitigation:* Cached by Cargo in workspace builds; guarantees identical SQLite behavior on macOS and Linux. |
| **MCP Protocol & HTTP** | Custom typed JSON-RPC 2.0 handler + `axum` (`0.8`) **or** `rmcp` (`0.1+`) | In Python, the entire MCP JSON-RPC dispatcher (`initialize`, `ping`, `tools/list`, `tools/call`) is 80 lines of code (`src/aliaster/mcp.py:327-405`). A custom typed JSON-RPC 2.0 router over `tokio::io::{stdin, stdout}` and `axum` (`POST /mcp`) guarantees **100% byte-for-byte schema and error fidelity** with `docs/CONTRACT.md` (`additionalProperties: false`, exact `protocolVersion` negotiation for `2024-11-05`/`2025-03-26`/`2025-06-18`, dynamic empty `tools/list` when gate is closed). | *Risk:* `rmcp` proc-macros generate permissive JSON schemas by default and complicate dynamic `tools/list` gating and `FORBIDDEN_AGENT_ARGS` rejection. *Mitigation:* Use a 150-line typed JSON-RPC router in `aliaster-mcp` backed by `serde_json` and `axum`. |
| **HTTP Client** | `reqwest` (`0.12+`, `rustls-tls`, `json`) | Pure-Rust TLS (`rustls`) eliminates OpenSSL dynamic linking issues on Linux `x86_64` and macOS `arm64`. Eliminates Python's heavy `google-api-python-client` / `httplib2` dependency tree (`pyproject.toml:19-24`) by calling Gmail REST v1 endpoints directly (`users.messages.send`, `users.messages.list`, `users.messages.get`, `users.threads.get`, `users.getProfile`). | *Risk:* OAuth token refresh logic must be implemented directly against `https://oauth2.googleapis.com/token`. *Mitigation:* Standard OAuth2 refresh POST is ~60 lines of Rust and integrates directly with `GMAIL_OAUTH_REFRESH_CACHE_PATH` (`src/aliaster/gmail_oauth.py:22`). |
| **CLI & Serialization** | `clap` (`4.5`, `derive`), `serde` (`1.0`), `serde_json` (`1.0`), `serde_yaml_ng` (`0.10`) | `clap` provides subcommands and hidden local state on error; `serde_yaml_ng` is the maintained successor to `serde_yaml` for strict `identities.yaml` parsing (`#[serde(deny_unknown_fields)]`). | *Risk:* YAML float/bool coercion differences from PyYAML. *Mitigation:* Enforce explicit typed deserialization and test against existing `identities.yaml` fixtures. |
| **Secrets & OS Locks** | `security-framework` (macOS) / `keyring` (`3.x`), `zeroize` (`1.8`), `fs4` or `nix` (`flock`) | `security-framework` accesses macOS Keychain natively without Python's `keyring` extra (`B6` packaging friction in `/workspace/aliaster-arch-review-20261102.md:133`). `zeroize` scrubs secrets from RAM on drop. `nix::fcntl::flock` provides cross-process workspace file locking. | *Risk:* Headless Linux boxes lack a desktop keyring daemon. *Mitigation:* On Linux, fail closed if `backend=keychain` is requested without SecretService, and recommend `0600` file or `1Password op` (see §3.5). |

---

### 2.4 Gate Simplification Design & Deadlock-Freedom Proof

#### Root Cause of the Python Template Gate Complexity

In Python (`src/aliaster/template/**`, 12,184 lines), the template gate accumulated:
- **14 linear onboarding states** (`UNINITIALIZED` -> ... -> `CONFIGURED` -> `PREFLIGHT_PASSED` -> `IDENTITY_ACTIVATED` -> `ACTIVE` in `states.py:54-93`).
- **5 separate SHA-256 digests** (`config_fingerprint`, `activation_config_fingerprint`, `binding_proof_fingerprint`, `credential_proof_fingerprint`, `vault_fingerprint`) spread across `.aliaster/state.json`, `.aliaster/mcp-registration.json`, and SQLite `identity_events.reason` strings (`config_fingerprint=...; vault_fingerprint=...; activation_config_fingerprint=...` in `activation.py:48-80, 520-534`).
- **Non-idempotent step preconditions:**
  - `finalize` requires either a `CREATED->ACTIVE` event matching the *current* `config_fingerprint`, or an original `activation_config_fingerprint` plus a `policy_revalidation` audit matching the current `config_fingerprint` (`activation.py:495-534`).
  - `edit-policy` requires `_health_valid_for_enablement()` to be `True` (`policy_edit.py:75-76`), which requires `state == ACTIVE` **and** `final_verification == True` (`orchestrator.py:652-660`).
  - If `identities.yaml` or policyselections drift while `final_verification == False` (or if an older runtime fails to rebind `activation_config_fingerprint`), **`finalize` demands a `policy_revalidation` audit that only `edit-policy` writes, while `edit-policy` demands `final_verification == True` that only `finalize` writes — a classic circular wait deadlock.**

#### The Rust Gate Design: Single Explicit State Machine + Re-entrant Idempotent Commands

In Rust, we replace the 14 onboarding states, 5 fingerprints, and 4-step re-gate ceremony (`reprove-binding -> preflight -> activate-identity -> finalize`) with:

1. **One Computed Workspace Snapshot Digest (`workspace_digest`):**
   A single deterministic SHA-256 over the canonical tuple:
   $$\text{workspace\_digest} = \text{SHA256}\bigl(\text{binary\_major\_minor},\ \text{canonical\_identities\_yaml},\ \text{active\_identity\_states},\ \text{credential\_seed\_digests}\bigr)$$
   *(Note: OAuth refresh cache renewals in `GMAIL_OAUTH_REFRESH_CACHE_PATH` remain excluded from `credential_seed_digests` so automatic token refresh never invalidates the gate.)*

2. **One Persisted Verification Record (`workspace_verification` table in `cases.db` + `.aliaster/gate.json`):**
   Contains `{ verified_digest, verified_at, verified_by_actor, verified_by_git_sha, proved_capabilities, enabled_tools }`.

3. **Three Explicit Effective Gate States (Computed Purely from Current Disk/DB State vs `verified_digest`):**
   - `UNVERIFIED`: No verification record exists yet, or every identity is still `CREATED` / offline. MCP `tools/list` returns `[]`; `mail call` returns `template_gate_closed` (exit 2).
   - `STALE_DRIFT`: A verification record exists, but the current live `workspace_digest` differs from `verified_digest` (e.g., after editing `identities.yaml`, rotating credentials, adding/restoring an identity, or upgrading the binary). MCP fails closed with `template_gate_closed` until `aliaster verify` is run.
   - `VERIFIED_OPEN`: Current live `workspace_digest == verified_digest`, at least one identity is `ACTIVE` in `cases.db` with an audited transition, and no `.aliaster/workspace.lock` write transaction is broken. MCP serves `enabled_tools`.

4. **Two Re-entrant, Idempotent Operator Commands (Callable from ANY Gate State):**
   - `aliaster verify [--workspace W] [--actor A] [--offline-policy-only]`:
     1. Acquires `<workspace>/.aliaster/workspace.lock`.
     2. Loads and validates `identities.yaml`, `.env`, and `SecretSource` credentials.
     3. Unless `--offline-policy-only` is passed (which requires that binding & credential digests match the last live proof), probes SimpleLogin alias ownership/forwarding and Gmail `users.getProfile` account match.
     4. Within a single SQLite `BEGIN IMMEDIATE` transaction:
        - Transitions any `CREATED` identities to `ACTIVE` (recording `lifecycle_transition` audit rows).
        - For already-`ACTIVE` identities, records an `activation_verified` audit row with the new `workspace_digest`.
        - Verifies that any offline identities (`COMPROMISED`, `DISABLED`, `ROTATED`, `RETIRED`) have a valid `lifecycle_transition` audit row, and that `>= 1` identity is `ACTIVE`.
        - Writes the new `workspace_verification` record (`verified_digest = current_workspace_digest`) and updates `.aliaster/cursor-mcp.json` (`disabled: false`).
   - `aliaster policy set [--workspace W] [--mode ...] [--quota ...]`:
     1. Stages and validates the updated `policy:` section in memory.
     2. If existing binding and credential digests match the last verified proof, atomically writes `identities.yaml` and runs the offline verification step in the same transaction, leaving the workspace in `VERIFIED_OPEN` immediately.
     3. Even if called when the workspace is in `UNVERIFIED` or `STALE_DRIFT`, `aliaster policy set` **never rejects the edit** — it updates `identities.yaml` atomically and leaves the gate in `STALE_DRIFT` (or `VERIFIED_OPEN` if `--verify` is passed), instructing the operator to run `aliaster verify`.

#### Workspace Gate State Transition Table

| Current Effective State | Operator Command / Event | Precondition | Next Effective State | Side Effects |
|---|---|---|---|---|
| `UNVERIFIED` | `aliaster verify` | Valid config + live provider/transport probe passes + >=1 identity becomes `ACTIVE` | `VERIFIED_OPEN` | Transitions `CREATED -> ACTIVE`, writes `verified_digest`, enables MCP registration |
| `UNVERIFIED` | `aliaster policy set` | Valid policy syntax | `UNVERIFIED` | Updates `identities.yaml` `policy:` atomically; prints `"Run aliaster verify to open gate"` |
| `VERIFIED_OPEN` | `aliaster verify` | Valid config + probe passes | `VERIFIED_OPEN` | **Idempotent no-op / refresh** (updates `verified_at` and `verified_digest`) |
| `VERIFIED_OPEN` | `aliaster policy set` | Valid policy syntax + binding/credential digests unchanged | `VERIFIED_OPEN` | Updates `identities.yaml` + re-stamps `verified_digest` + writes `policy_revalidation` audit in 1 transaction |
| `VERIFIED_OPEN` | `aliaster identity transition <id> COMPROMISED\|DISABLED` | `>= 1` other identity remains `ACTIVE` | `VERIFIED_OPEN` | Disables alias at SimpleLogin, marks `<id>` offline in `cases.db`; sibling identities stay usable |
| `VERIFIED_OPEN` | `aliaster identity transition <last_id> COMPROMISED\|DISABLED` | `0` identities remain `ACTIVE` | `UNVERIFIED` | Disables alias, marks `<last_id>` offline; gate closes (`active_identity_required`) |
| `VERIFIED_OPEN` | Credential rotated / YAML edited / binary upgraded / `add-identity` / `restore-identity` | Live `workspace_digest != verified_digest` | `STALE_DRIFT` | MCP immediately refuses tool calls with `template_gate_closed` |
| `STALE_DRIFT` | `aliaster policy set` | Valid policy syntax | `STALE_DRIFT` | **Allowed without health proof!** Updates `identities.yaml`; does not deadlock |
| `STALE_DRIFT` | `aliaster verify` | Valid config + live probe passes | `VERIFIED_OPEN` | **Converges in 1 command** from any drift state (`policy`, `credential`, `binding`, or `binary`) |

#### Proof of Deadlock-Freedom

1. **No Circular Preconditions:** Every mutating configuration command (`policy set`, `identity add`, `identity remove`, `identity restore`) depends **only** on syntactic/schema validity of the target configuration, never on `state == VERIFIED_OPEN` or `final_verification == true`.
2. **Universal Single-Step Convergence (`aliaster verify`):** `aliaster verify` accepts **any** workspace state (`UNVERIFIED`, `STALE_DRIFT`, or `VERIFIED_OPEN`) as input. It computes the target digest from current disk+secret state, executes the live probes, and commits the new root proof in one SQLite transaction. There is no historical `activation_config_fingerprint` chain that can become un-rebindable.
3. **Monotonic Terminating Graph:** Since config mutations require $0$ prior gate proofs and `aliaster verify` transitions any valid configuration directly to `VERIFIED_OPEN` in $1$ step, the wait-for graph between commands has depth $1$ and contains zero cycles. Mutual waiting (`finalize` <-> `edit-policy`) is structurally impossible.

---

### 2.5 Storage: `cases.db` In-Place Compatibility vs. Migration

| Dimension | Option A: In-Place SQLite Compatibility (`user_version` 2 -> 3) **[Recommended]** | Option B: New Schema / Export-Import Migration |
|---|---|---|
| **Operator Friction** | Zero. Rust opens existing `cases.db` directly and runs an idempotent `BEGIN IMMEDIATE` migration from `user_version = 2` to `3`. | High. Requires exporting Python SQLite rows to JSON and importing into a new DB file. |
| **Opaque Ref Continuity (`mid_`, `tid_`, `case_`)** | 100% preserved. Existing agent conversations can reply to `tid_...` threads created under Python (`e2ae143`). | High risk of breaking `mail_refs` and `mail_ref_identities` bindings if any column is dropped. |
| **Outbox & Quota Continuity** | In-flight or `reconcile_required` operations and UTC `agent_daily_quota` counters carry over seamlessly. | Requires draining all operations before migration. |
| **Rollback Safety** | Before migrating `user_version` 2 -> 3, Rust creates a single complete workspace backup bundle at `<workspace>/.aliaster/backups/pre-rust-<utc_ts>/` and supports both full snapshot restore (if no post-cutover sends occurred) and in-place schema downgrade (`aliaster rollback --to-python-v2`, preserving post-cutover `operations` and `cases`). | Separate files, but state diverges immediately if Python is invoked again. |

**Recommendation:** **Option A (In-Place Compatibility with Canonical Pre-Cutover Workspace Backup Bundle).**
In Rust (`aliaster-store`), `cases.db` retains all 9 existing v2 tables (`cases`, `operations`, `case_events`, `agent_daily_quota`, `identity_state`, `identity_events`, `identity_records`, `mail_refs`, `mail_ref_identities` — see `src/aliaster/cases.py:72-204`) and adds two tables at `PRAGMA user_version = 3`:

```sql
-- Added in PRAGMA user_version = 3 (Rust 1.0 + PR-04 completion)
CREATE TABLE IF NOT EXISTS transport_addresses (
    digest TEXT PRIMARY KEY,       -- sha256(lower(trim(reverse_alias)))
    domain TEXT NOT NULL,          -- lower(domain_part)
    first_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,          -- 'workspace_compat_version', 'verified_binary_build_id', 'written_by_version', 'written_by_git_sha', 'cutover_timestamp', etc.
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
```

When opening a `user_version == 2` database for cutover, `aliaster-store`:
1. Creates the canonical pre-cutover backup directory `<workspace>/.aliaster/backups/pre-rust-<utc_ts>/` (`0700`) and atomically copies the full workspace state bundle (`cases.db`, `identities.yaml`, `.env`, `answers.json`, `.aliaster-secrets.json`, `.aliaster/state.json`, `.aliaster/discovery.json`, `.aliaster/mcp-registration.json`, `.aliaster/cursor-mcp.json` — mode `0600`).
2. Runs `BEGIN IMMEDIATE`, creates `transport_addresses` and `workspace_meta`, backfills `transport_addresses` from `SELECT reverse_alias FROM cases WHERE reverse_alias IS NOT NULL AND reverse_alias != ''`, records `cutover_timestamp`, `workspace_compat_version = "3"`, and `verified_binary_build_id`, sets `PRAGMA user_version = 3`, and commits.
3. If `found_user_version > 3`, fails closed immediately with `ErrorCode::CaseStoreSchemaTooNew`. *(Note: `CaseStoreSchemaTooNew` in Python `src/aliaster/cases.py:484` only guards database opens; see §4.2 for non-DB workspace mutation fencing.)*

---

### 2.6 Single-Binary Distribution, Version Self-Check & Upgrade

#### 1. Single Executable (`aliaster` + `aliaster-mcp` Multi-Call Binary)
- Compiling `aliaster-cli` produces a single static-friendly binary named `aliaster`.
- Subcommands include `aliaster mcp stdio` and `aliaster mcp http`.
- For backward compatibility with existing `.cursor/mcp.json` and workspace registrations that invoke `aliaster-mcp`, the installer creates a symlink `aliaster-mcp -> aliaster`, and `main()` inspects `std::env::args_os().next()`: if the executable basename is `aliaster-mcp`, it automatically dispatches to `aliaster mcp stdio`.

#### 2. Compile-Time Provenance & Startup Compatibility / Build-Pin Self-Check (Preventing the 11-25 Split)
A `build.rs` script in `aliaster-cli` injects compile-time constants:
- `ALIASTER_VERSION` (from `Cargo.toml`, e.g., `1.0.0`)
- `ALIASTER_GIT_SHA` (full 40-char `git rev-parse HEAD`, e.g., `e2ae143...`)
- `ALIASTER_TREE_DIRTY_DIGEST` (empty string on clean checkout, or `+dirty.<sha256_of_git_diff>` on dirty builds)
- `ALIASTER_BUILD_ID` (`"<ALIASTER_VERSION>+<ALIASTER_GIT_SHA><ALIASTER_TREE_DIRTY_DIGEST>"`)
- `ALIASTER_BUILD_TIMESTAMP` (UTC ISO-8601 provenance metadata)
- `ALIASTER_WORKSPACE_COMPAT_VERSION` (monotonic integer `1` for Rust 1.0, paired with `ALIASTER_SCHEMA_VERSION = 3`)

Commit timestamps alone cannot establish compatibility (divergent branches, cherry-picks, dirty builds, or commits with equal timestamps can pass a naive timestamp comparison while running incompatible code). Therefore, on **every** CLI or MCP startup that touches a workspace or `cases.db`, `aliaster` enforces two deterministic checks against `workspace_meta`:

1. **Monotonic Compatibility Version Check (`workspace_compat_version` & `PRAGMA user_version`):**
   - If `cases.db` `PRAGMA user_version > 3` or `workspace_meta.workspace_compat_version > ALIASTER_WORKSPACE_COMPAT_VERSION`, startup fails closed immediately (`ErrorCode::CaseStoreSchemaTooNew` / `ErrorCode::WorkspaceVersionMismatch`, exit code 2).
2. **Exact Verified Build-Pin Check (`verified_binary_build_id`):**
   - `aliaster verify` stamps `verified_binary_build_id = ALIASTER_BUILD_ID` (plus `written_by_version`, `written_by_git_sha`, and `written_by_build_timestamp` as human-readable provenance) into `workspace_meta` and `.aliaster/gate.json`.
   - At runtime (`mcp stdio`, `mcp http`, `mail call`, or any operator command other than `aliaster verify` / `aliaster doctor` / `aliaster rollback`), if `workspace_meta.verified_binary_build_id != ALIASTER_BUILD_ID` — including when two binaries share the same version label (`0.20.0` or `1.0.0`) or equal commit timestamps but have different git SHAs (`f0c45b2` vs `274c44c`) or dirty trees — startup **refuses to execute business logic** (`ErrorCode::WorkspaceVersionMismatch`, exit code 2):
     ```text
     ERROR [workspace_version_mismatch]: Workspace /Users/operator/.config/aliaster/grokbot is pinned to build '1.0.0+274c44c...' (verified 2026-12-01T10:00:00Z), but the running binary is /Users/operator/.local/share/aliaster/skill-runtime/bin/aliaster (build '1.0.0+f0c45b2...').
     Remediation:
       1. Invoke the canonical binary on PATH: ~/.local/bin/aliaster
       2. Or if you intentionally upgraded/switched binaries, re-verify the workspace to advance its build pin:
          ~/.local/bin/aliaster verify --workspace ~/.config/aliaster/grokbot
     ```
3. **Launcher Path & Shadow Binary Audit:**
   `aliaster verify` records the canonical executable path (`std::env::current_exe()`) and its SHA-256 file digest in `workspace_meta`. If `aliaster doctor` or `aliaster verify` detects shadow `aliaster` / `aliaster-mcp` binaries on `PATH` or in `~/.local/share/aliaster/skill-runtime` or `<workspace>/.venv/bin/aliaster`, it emits a blocking check in strict mode with the exact `rm` / `mcp install` command to eliminate the stale runtime.

#### 3. Installation, Upgrade & Rollback (`macOS arm64` + `Linux x86_64`)
- **Release Artifacts:** GitHub Releases publish prebuilt archives for `aarch64-apple-darwin` and `x86_64-unknown-linux-gnu`:
  - `aliaster-<tag>-aarch64-apple-darwin.tar.gz` + `.sha256`
  - `aliaster-<tag>-x86_64-unknown-linux-gnu.tar.gz` + `.sha256`
- **Canonical Install Layout (No `.venv`, No `pipx`):**
  - Versioned immutable directory: `~/.local/share/aliaster/versions/<tag_or_sha>/aliaster`
  - Active atomic symlinks in `~/.local/bin/aliaster` and `~/.local/bin/aliaster-mcp`
  - Previous version symlink retained at `~/.local/share/aliaster/versions/previous`
- **Do We Need `self-update`?**
  - **Recommendation:** Do **not** include background/automatic self-updating (which introduces network mutation and code-signing complexity inside a security-critical binary). Instead, provide `aliaster upgrade --tag <tag> [--verify-sha256 <hex>]` (or a 30-line POSIX `install.sh` script) that downloads the release tarball, verifies the SHA-256 checksum before extraction, places the binary in `~/.local/share/aliaster/versions/<tag>/`, and atomically flips the `~/.local/bin/aliaster` symlink.
  - **Rollback:** `aliaster rollback` (or `ln -sfn ~/.local/share/aliaster/versions/<old>/aliaster ~/.local/bin/aliaster`) restores the previous binary in <1 second, paired with restoring `<workspace>/.aliaster/backups/` if a schema upgrade occurred.

---

## 3. MCP Service Architecture

### 3.1 Frozen Four-Tool Catalog & Schema Specification

Per `src/aliaster/mail_contract.py:163-222` and `docs/CONTRACT.md:7-50`, the MCP server exposes **exactly four tools** in fixed catalog order. Every tool schema sets `"additionalProperties": false` and rejects all 52 `FORBIDDEN_AGENT_ARGS` (`src/aliaster/mail_contract.py:15-54`, including confirmation arguments reserved for 1.1: `confirm`, `confirmed`, `confirmation`, `confirmation_id`, `approve`, `approval`, `approval_code`, `approved_by`, `human_confirmed`, `user_confirmed`).

| Tool Name | Input Schema (`properties` & `required`) | Success Output Payload (`structuredContent` & `content[0].text`) | Key Error Codes (`isError: true`) |
|---|---|---|---|
| `mail.send_mail` | **Required:** `identity` (`string`), `recipient` (`string`), `request_id` (`string`, `minLength: 1`, `maxLength: 128`)<br>**Optional:** `subject` (`string`), `body` (`string`), `case_id` (`string`)<br>`additionalProperties: false` | `{"message_id": "mid_<32hex>", "thread_id": "tid_<32hex>", "case_id": "case_<32hex>"}` | `request_id_conflict`, `in_flight`, `policy_denied`, `identity_not_found`, `identity_unusable`, `case_not_found`, `case_not_usable`, `reconcile_required`, `ambiguous_provider_result`, `alias_provider_error`, `gmail_adapter_error`, `template_gate_closed` |
| `mail.reply_thread` | **Required:** `thread_id` (`string`, opaque `tid_<32hex>`), `request_id` (`string`, `minLength: 1`, `maxLength: 128`)<br>**Optional:** `body` (`string`), `case_id` (`string`), `identity` (`string`, inferred from thread/case if omitted)<br>`additionalProperties: false` | `{"message_id": "mid_<32hex>", "thread_id": "tid_<32hex>", "case_id": "case_<32hex>"}` | `request_id_conflict`, `in_flight`, `policy_denied`, `invalid_mail_ref`, `mail_ref_not_found`, `identity_mismatch`, `identity_not_found`, `identity_unusable`, `case_not_usable`, `reconcile_required`, `gmail_adapter_error`, `template_gate_closed` |
| `mail.search_mail` | **Required:** `query` (`string`)<br>**Optional:** `identity` (`string`, required when multiple identities share a mailbox account; inferred only if single identity), `max_results` (`integer`, `minimum: 0`, applied *after* **message-level** per-identity isolation filter `identity_can_see` at `src/aliaster/read.py:304-314`)<br>`additionalProperties: false` | `{"identity": "<name>", "results": [{"message_id": "mid_<32hex>", "thread_id": "tid_<32hex>", "subject": "...\|null", "snippet": "...\|null", "participants": ["..."], "labels": ["..."]}]}` | `policy_denied`, `identity_not_found`, `identity_unusable`, `identity_config_error` (when `identity` omitted on multi-identity mailbox), `gmail_adapter_error`, `template_gate_closed` |
| `mail.get_thread` | **Required:** `thread_id` (`string`, opaque `tid_<32hex>`)<br>**Optional:** `identity` (`string`, inferred from thread when unique)<br>**Scope:** Authorizes at the **thread level** (`_thread_in_scope` at `src/aliaster/read.py:116-153`): if `view.thread_id in known_thread_ids` OR any message in the thread matches `identity_can_see`, **all messages in the thread are returned together** (`read.py:124-125,399-408`)<br>`additionalProperties: false` | `{"thread_id": "tid_<32hex>", "identity": "<name>", "subject": "...\|null", "snippet": "...\|null", "participants": ["..."], "labels": ["..."], "messages": [{"message_id": "mid_<32hex>", "thread_id": "tid_<32hex>", "subject": "...\|null", "snippet": "...\|null", "participants": ["..."], "labels": ["..."]}]}` | `policy_denied`, `invalid_mail_ref`, `mail_ref_not_found`, `gmail_adapter_error` (also returned when thread exists in Gmail but fails thread-level read isolation, preventing existence oracle), `template_gate_closed` |

---

### 3.2 Permission Model & Three-Layer Reverse-Alias Scrubbing (Completing PR-04 & D9)

1. **Identity Permission Model (`send_mode = allow`):**
   - Per Master's directive, all configured identities default to `send_mode: allow` (supporting `READ`, `REPLY`, and proactive `SEND` without per-identity mode restrictions).
   - The `PolicyGateway` (`crates/aliaster-engine/src/gateway.rs`) retains support for `policy.grants` (attributing requests to `ALIASTER_AGENT`), `policy.new_send_recipients` (`allow-all`, `allowlist`, `denylist`, `deny-new-send`), and `policy.daily_quota` (UTC calendar-day counter in `agent_daily_quota`), so Master can run controlled acceptance (such as GATE-14 with `daily_quota: 5` and an `allowlist`) or normal operation (`allow-all` with `allow_all_confirmed: true`) via config without code changes.

2. **Three-Layer Reverse-Alias Scrubbing Across All Agent-Visible Fields (`TransportAddressFilter`):**
   Even when `send_mode = allow` and `new_send_recipients.mode = allow-all` are active, **no reverse-alias plaintext may ever enter an Agent response (`participants`, `subject`, `snippet`, `labels`, or error messages)**.
   - **Explicit Python `e2ae143` Baseline Limitation:** In Python `e2ae143`, `src/aliaster/gmail.py:335-386` only filters hardcoded `SIMPLELOGIN_RELAY_DOMAINS` (`simplelogin.co`, `simplelogin.net`, `simplelogin.io`, `simplelogin.com`, `slmails.com`) and `_LEAK_NEEDLES` (`src/aliaster/agent.py:64-75`). As explicitly noted in `CHANGELOG.md:13` and `docs/UPGRADE.md:102,126-129`, custom-domain reverse aliases can still appear in `participants`, `subject`, or `snippet` on the Python read surface (Blocker B4 / unfinished PR-04). Moreover, PR-04's original draft in `/workspace/aliaster-1.0-release-plan.md:181` excluded `learned_domains` from free-text `scrub_text`, which would allow a **first-seen inbound reverse alias** on a custom/learned domain (never previously recorded in `cases.reverse_alias` or `transport_addresses`) to leak if quoted in `subject` or `snippet`.
   - **The Rust Rule for All Agent-Visible Fields (Including First-Seen Inbound Routing Addresses):**
     In Rust (`crates/aliaster-core/src/scrub.rs`), `TransportAddressFilter` closes both the Python baseline gap and the first-seen inbound free-text gap while preserving registered public aliases:

     ```rust
     pub struct TransportAddressFilter {
         /// Layer 1: Static relay domains (`simplelogin.co/.net/.io/.com`, `slmails.com`).
         pub relay_domains: BTreeSet<String>,
         /// Layer 2: Domains learned from `bind_correspondent`, `transport_addresses.domain`,
         /// discovered alias domains, and `ALIASTER_TRANSPORT_DOMAINS` (D9).
         pub learned_domains: BTreeSet<String>,
         /// Layer 3: Exact SHA-256 digests (`sha256(lower(trim(addr)))`) from `transport_addresses`.
         pub address_digests: BTreeSet<[u8; 32]>,
         /// Registered public identity aliases from `IdentityRegistry` — always whitelisted!
         pub identity_aliases: BTreeSet<String>,
     }
     ```
     - **Recording on Send (`bind_correspondent`) & Migration Backfill:** Whenever `SimpleLoginProvider::bind_correspondent` returns an `InternalRoute`, the engine inserts `sha256(lower(transport_address))` and its domain into `transport_addresses` before submitting to Gmail. Opening `cases.db` backfills `transport_addresses` from all non-empty `cases.reverse_alias` rows.
     - **Unified Email-Token Classification (`is_transport_address(addr)`):**
       For any email address token `local@domain` (lowercased, trimmed):
       1. **Public Alias Whitelist First:** If `local@domain` is in `identity_aliases`, `is_transport_address` returns **`false`** (registered public aliases are always preserved in `participants`, `subject`, `snippet`, and `labels`, even when they share a custom domain in `learned_domains`).
       2. **Three-Layer Transport Match:** Otherwise, if `sha256("local@domain")` is in `address_digests` (Layer 3), **or** `domain` matches `relay_domains` or a subdomain thereof (Layer 1), **or** `domain` matches `learned_domains` or a subdomain thereof (Layer 2 — catching first-seen inbound reverse aliases on custom/self-hosted domains before they ever enter `cases`), **or** `local@domain` contains any `_LEAK_NEEDLES` substring, `is_transport_address` returns **`true`**.
     - **Scrubbing Rules Applied Uniformly to All Agent-Visible Fields (With Whitelist Masking Before Raw-Text Scan):**
       - **`participants` list:** Every address where `is_transport_address(addr) == true` is stripped (or replaced with the known external `cases.recipient` when bound to that case/thread); registered public aliases (`identity_aliases`, including a public alias hosted on a static relay domain such as `alias@simplelogin.co` or `alias@slmails.com`) are kept.
       - **`subject`, `snippet`, `labels`, and any free-text field (`scrub_text`):**
         1. **Step 1 — Email-Token Check:** Extract all email tokens (`_EMAIL_RE`) from the text. If **any extracted email token** has `is_transport_address(token) == true` (which returns `false` for `identity_aliases` and `true` for any non-whitelisted address matching Layer 3 `address_digests`, Layer 1 `relay_domains`, or Layer 2 `learned_domains`), the field is immediately scrubbed to `None` (`null`, or omitted from `labels`).
         2. **Step 2 — Mask Whitelisted Public Aliases:** Construct a scratch copy of the text in which every extracted email token belonging to `identity_aliases` is replaced with a neutral placeholder (`"[WHITELISTED_ALIAS]"`). This strips the `@simplelogin.co` / `@slmails.com` domain suffix that belonged to a legitimately whitelisted public alias while leaving any standalone domain mentions or non-email text intact.
         3. **Step 3 — Raw-Text Needle & Bare Relay-Domain Scan on Masked Text:** Scan the masked scratch text (lowercased) for any non-domain keyword in `_LEAK_NEEDLES` (`refresh_token`, `access_token`, `oauth`, `ya29.`, `reverse_alias`, `reverse-alias`, `prepare_send`, `alias_id`, `client_secret`, `begin private`) and any standalone static relay domain in `relay_domains` (`simplelogin.co/.net/.io/.com`, `slmails.com`). If a match is found in the masked text, the field is scrubbed to `None` (`null`); otherwise the original unmasked text (with the whitelisted public alias intact) is returned!
         - *Why this works across all cases:* (a) A first-seen inbound reverse alias on a custom domain (`ra+alice@example.edu`) is caught in Step 1 (`is_transport_address == true`); (b) a subject mentioning a bare custom domain (`"Invoice from example.edu"`) or a custom-domain public alias (`"Mail to paper@example.edu"`) passes Steps 1–3 untouched; (c) a registered public alias residing on a static relay domain (`"Mail to mybot@simplelogin.co"`) passes Step 1 (whitelisted), is masked in Step 2, and passes Step 3 untouched, whereas a standalone relay-domain leak (`"Sent via simplelogin.co relay"`) or a reverse alias on a static relay domain (`"ra+bob@simplelogin.co"`) is scrubbed!
     - **Final Output Assertion (`assert_agent_payload`):** Before any MCP response or `mail call` stdout payload is serialized, `assert_agent_payload` recursively scans every dict key and string value using the exact same two-phase masked check: (a) zero `AGENT_FORBIDDEN_FIELDS` keys (`src/aliaster/agent.py:21-50`), (b) zero raw provider message/thread IDs (`src/aliaster/refs.py:108-124`), (c) zero extracted email tokens where `filter.is_transport_address(token) == true`, and (d) after masking extracted `identity_aliases` tokens to `"[WHITELISTED_ALIAS]"`, zero `_LEAK_NEEDLES` or bare `relay_domains` in the remaining text.

---

### 3.3 Internal Orchestration (`prepare-send` / `contact`) & Session Facade

- `prepare_send_transport` (`src/aliaster/outbound.py:71-122`) and SimpleLogin contact creation (`create_contact` in `src/aliaster/slctl/session.py:417-433`) are **strictly internal orchestration steps** inside `MailService::send_mail`.
- Neither `prepare-send`, `contact`, nor any `sl_*` primitive is ever registered in `TOOL_SCHEMAS`.
- All SimpleLogin writes (`create_contact`, `create_alias`, `toggle_alias`) must go through `SlctlSession` (`crates/aliaster-provider-sl/src/session.rs`), which enforces:
  1. `ALIASTER_READONLY=1` refusal prior to any HTTP POST/PUT/DELETE.
  2. `ALIASTER_DOMAIN_ALLOWLIST` domain validation.
  3. Local `0600` JSONL audit logging (`~/.local/share/aliaster/audit.jsonl`) recording timestamp, action, status, and non-secret metadata.

---

### 3.4 `request_id` Idempotency, Equivalence Rules & Per-State Outcomes

Per `docs/CONTRACT.md:18-50`, `src/aliaster/outbox.py:33-35`, and `src/aliaster/transaction.py:706-765, 956-1109`:

1. **Mandatory Input Constraint:**
   - `request_id` is required on `mail.send_mail` and `mail.reply_thread` (`1..=128` characters checked on the raw string before trimming; missing or whitespace-only fails with `request_id_required` on `mail call` / tool validation error on MCP, exit code 2). The server never generates a `request_id`.

2. **Intent Equivalence Rules (`_same_stored_intent` at `src/aliaster/transaction.py:956-1030, 1062-1109`):**
   When an incoming request matches an existing `operations` row by `request_id`, equivalence is evaluated **before** `MailTransport` selection (`src/aliaster/mail_service.py:227,254`):
   - **`agent` & `kind`:** `intent.agent.trim() == existing.agent` and `kind` (`send_mail` vs `reply_thread`) must match `existing.kind`. (A different agent reusing the same `request_id` immediately raises `request_id_conflict`.)
   - **`identity` canonicalization & inference (`_identity_for_compare` at `transaction.py:956-969, 1016-1018`):**
     - On `reply_thread`, if the retry **omits** `identity` (`None` or empty), it is treated as reusing `existing.identity` (matches automatically).
     - When `identity` is explicitly provided (on `send_mail` or `reply_thread`), it is resolved via `resolve_identity(raw, mapping, require_usable=False)` to its canonical logical name: passing the logical name vs. the public alias of the same identity is **equivalent**, and an identity disabled *after* the original send still resolves to its canonical name so a replay can return the prior receipt. If the provided `identity` is unknown in the registry, it stays raw text and fails comparison against `existing.identity` with `request_id_conflict` (not `identity_not_found`).
   - **`case_id` omission equivalence (`_case_matches` at `transaction.py:984-994`):**
     - If the retry **omits** `case_id` (`None` or empty), it matches whatever `existing.case_id` was generated or bound when the operation was first recorded (`return true`).
     - If `case_id` is explicitly provided, `provided.trim() == existing.case_id`.
   - **`recipient` (`_recipient_matches` at `transaction.py:996-1003`):**
     - For `send_mail`: `intent.recipient.trim() == existing.recipient`.
     - For `reply_thread`: the recipient is owned by the case, not a separate request field, so `_recipient_matches` delegates to `_case_matches`.
   - **`source_thread_id` local ref resolution (`_intent_for_content_compare` / `_replay_thread_intent` at `transaction.py:425-440, 1062-1080`):**
     - For `send_mail`: always `None`.
     - For `reply_thread`: an opaque service thread ref (`tid_<32hex>`) passed by the Agent is resolved **locally** via `store.resolve_thread_ref(ref).provider_id` (without reading the mailbox) and compared (after `.trim()`) against `existing.source_thread_id`. If the `tid_` ref is not found in `mail_refs`, it remains unresolved and fails comparison with `request_id_conflict`.
   - **`subject` & `body` whitespace preservation (`transaction.py:978-982, 1021-1025`):**
     - Compared as exact raw strings (`_subject_key(intent) == existing.subject` and `intent.body == existing.body`) with **all leading, trailing, and internal whitespace and newlines preserved**.
   - **Conflict Outcome:** If any equivalence check above fails, return `ErrorCode::RequestIdConflict` (`"request_id was already used with different content"`) without echoing any stored subject, body, recipient, or case detail.

3. **Per-State Outcomes When Intent Matches (`_replay_or_reject` at `transaction.py:1032-1059` & `execute_outbound` at `:706-765`):**

   | Stored `existing.state` | Condition / Sub-State | Exact Behavior in Python `e2ae143` & Rust 1.0 |
   |---|---|---|
   | `sent` | `service_message_id` & `service_thread_id` present | Replay cached `AgentSendResult` (`{"message_id": ..., "thread_id": ..., "case_id": ...}`) immediately; zero provider calls (`transaction.py:706-707`). |
   | `preparing` or `sending` | `existing.state in CLAIMED_STATES` (`src/aliaster/outbox.py:34`) | Return `ErrorCode::InFlight` (`RequestInFlightError`, `error: "in_flight"`, `state: existing.state`) (`transaction.py:712-713, 1046-1047`). |
   | `pending` | Row inserted by `begin_send_mail` / `begin_reply_thread`, not yet in `CLAIMED_STATES` | Re-verify that the identity is currently usable (`ACTIVE`) and passes `PolicyGateway.assert_identity_policy` (transitioning `pending -> failed` if now unusable or denied), then CAS-claim `pending -> preparing -> sending` (`store.claim_operation`) and submit to transport (`transaction.py:715-765`). If a concurrent caller wins the CAS claim first, `claim_operation` returns `None` and raises `ErrorCode::InFlight` (`:755`). |
   | `reconcile_required` | Ambiguous prior transport submit or operator `recover_stale` | Return `ErrorCode::ReconcileRequired` (`ReconcileRequiredError`, `error: "reconcile_required"`); never auto-resend (`transaction.py:708-709`). |
   | `failed` | `existing.error_code == "policy_denied"` | Reconstruct `(reason, policy_code)` from `existing.policy_decision` JSON and return `ErrorCode::PolicyDenied` (`SendPolicyDenied`, `error: "policy_denied"`) (`transaction.py:1048-1058`). |
   | `failed` | Any `error_code` other than `"policy_denied"` (e.g., `stale_preparing`, `operator_abandoned`, `identity_unusable`, transport failure) | `_replay_or_reject` returns `existing`, and `execute_outbound` rejects transitioning `failed -> sending` with `ErrorCode::InvalidOperationState` (`InvalidOperationStateError("failed", "sending")`, `error: "invalid_operation_state"`) (`transaction.py:710-711`). |

---

### 3.5 Secret Sources (Ranked) & Zero-Context-Leak Guarantee

Secrets must **never** appear in `identities.yaml`, `mcp.json`, CLI arguments, or Agent tool arguments/outputs. We rank the three supported `SecretSource` backends in `aliaster-secrets` from most secure to fallback:

| Rank | Secret Source Backend | Target Environment | How It Works & Security Properties |
|---|---|---|---|
| **1 (Best for macOS Local)** | **macOS Keychain** (`backend = "keychain"` in `.aliaster-secrets.json`) | Cursor on macOS (`aarch64-apple-darwin`) | Uses native macOS Security Framework (`security-framework` crate) with exact Python-compatible Keychain service `"aliaster"` (`KEYRING_SERVICE = "aliaster"` at `src/aliaster/secret_store.py:36`) and account `"<store_id>/<name>"` (`keychain_username` at `src/aliaster/secret_store.py:665-666`, where `<name>` is `"simplelogin-api-key"`, `"gmail-oauth-token"`, or `"gmail-oauth-refresh-cache"` at `:40-46`). Zero plaintext secret files on disk; survives Cursor restarts without env injection in `~/.cursor/mcp.json`. |
| **2 (Best for Operator CLI & Team Vaults)** | **1Password CLI (`op run` / `op://` references)** | Operator CLI sessions & 1Password-enabled hosts | Supports `op://vault/item/field` references or `op run -- aliaster ...`. Secrets live in hardware-backed 1Password vaults and are fetched into locked `Zeroizing<Vec<u8>>` memory on startup without writing token files to disk. |
| **3 (Best for Headless Linux Box)** | **Strict `0600` Credential Files** (`backend = "file"`) | Grok Bot Linux `x86_64` box & headless servers | Reads `SIMPLELOGIN_API_KEY_FILE`, `GMAIL_OAUTH_TOKEN_PATH`, and `GMAIL_OAUTH_REFRESH_CACHE_PATH` via `openat` with `O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK` (`src/aliaster/gmail_oauth.py:37-47`, `src/aliaster/secret_store.py:485-520`). Verifies regular file, size <= 1 MiB, `st_uid == geteuid()`, mode `0600`, parent directory `0700` owned by current user, and no `.git` ancestor. |

**Precedence Rule:** Process environment overrides (including explicit empty value `KEY=""` acting as fail-closed deny) -> Declared workspace backend (`keychain` or `1password`) -> Workspace `.env` / `*_FILE` paths -> Workspace registration `credential_files` -> Scoped XDG well-known transport files (`~/.config/aliaster/gmail-token.json` only when bound to the cached account digest, matching `docs/MCP.md:139-196`). Conflicting paths for the same credential fail closed.

---

### 3.6 MCP Transports (`stdio` & `Streamable HTTP`) and Client Integration (Cursor vs. Grok Bot)

#### 1. `stdio` Transport (`aliaster mcp stdio` / `aliaster-mcp`)
- Newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`.
- `stdout` is exclusively reserved for JSON-RPC frames; all diagnostic logs go to `stderr` with secret redaction.
- Hot-reloads `identities.yaml`, `cases.db` lifecycle overlay, and rotated `0600` credential files on each request (`_sync_live_workspace` in `src/aliaster/mcp.py:407-487`).

#### 2. `Streamable HTTP` Transport Profile (`aliaster mcp http`)
- Implements a **Stateless MCP Streamable HTTP** profile (`2025-03-26` / `2025-06-18` specification) on `/mcp` (plus local read-only `GET /healthz` returning non-secret gate status) using `axum`:
  - **Bind Address & DNS-Rebinding Protection:** Defaults strictly to `127.0.0.1:8787` (or an explicit Tailscale interface IP via `--bind`). Refuses `--bind 0.0.0.0` unless `--allow-public-bind` is explicitly passed. Validates the `Host` header against configured bind/tunnel hostnames.
  - **`Origin` Header Validation:** Every request to `/mcp` inspects the `Origin` header. If an `Origin` header is present, it must match an explicit `--allowed-origin` allowlist (defaulting to empty/deny for browser origins on loopback to prevent browser-based CSRF/DNS-rebinding attacks); non-allowlisted `Origin` requests immediately receive `403 Forbidden` before authentication or JSON-RPC parsing.
  - **Mandatory Bearer Authentication:** Every request (`POST`, `GET`, `DELETE`) to `/mcp` must carry `Authorization: Bearer <token>`, compared in constant time (`subtle::ConstantTimeEq`) against a >= 32-byte secret loaded via `SecretSource` (`SecretKey::McpHttpBearerToken` / `ALIASTER_MCP_HTTP_TOKEN_FILE`). Missing or invalid tokens return `401 Unauthorized` with `WWW-Authenticate: Bearer`. Unauthenticated HTTP mode is impossible (startup fails closed if no token is configured). Each token maps deterministically to an `ALIASTER_AGENT` principal in `identities.yaml` `policy.grants`.
  - **Protocol Version Negotiation (`initialize` & `MCP-Protocol-Version` Header):** Supports `PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")` (`src/aliaster/mcp.py:56`). On `initialize`, if `params.protocolVersion` is in `PROTOCOL_VERSIONS`, the server echoes that version; otherwise it responds with `DEFAULT_PROTOCOL = "2024-11-05"` (`src/aliaster/mcp.py:341-342`). On any HTTP request carrying the `MCP-Protocol-Version` header (`2025-06-18` spec), the server verifies that the header value is in `PROTOCOL_VERSIONS`, returning `400 Bad Request` if unsupported.
  - **`POST /mcp` Execution Semantics:** Requires `Content-Type: application/json` and `Accept` containing `application/json` (or `*/*` / `text/event-stream`).
    - For JSON-RPC notifications (`id: null`, e.g., `notifications/initialized`) or responses, returns `202 Accepted` with an empty body.
    - For JSON-RPC requests (`initialize`, `ping`, `tools/list`, `tools/call`), executes synchronously through `MailMcpServer::handle_rpc` and returns `200 OK` with `Content-Type: application/json` containing the single JSON-RPC response object (stateless request/response; no `Mcp-Session-Id` state is required because all state lives durably in `cases.db` and `capabilities.tools.listChanged` is `false` per `src/aliaster/mcp.py:348`).
  - **`GET /mcp` and `DELETE /mcp` Behavior:** Because Aliaster does not emit unsolicited server-to-client notifications (`listChanged: false`) and uses stateless per-request Bearer authentication rather than stateful `Mcp-Session-Id` sessions, `GET /mcp` (standalone SSE stream open) and `DELETE /mcp` (session termination) — after passing `Origin` and Bearer auth checks — deterministically return `405 Method Not Allowed` with header `Allow: POST`, in full compliance with the MCP Streamable HTTP specification (`2025-03-26` §2.2 / `2025-06-18`).

#### 3. How Cursor and Grok Bot Connect

| Client | Supported MCP Transport | Recommended Integration Architecture | Configuration Command / Mechanism |
|---|---|---|---|
| **Cursor** (macOS / Linux local IDE) | **Local `stdio`** | Cursor spawns `/Users/<user>/.local/bin/aliaster` (`mcp stdio`) locally with `ALIASTER_CONFIG`, `ALIASTER_CASES`, and `ALIASTER_AGENT` in `env`. Credentials resolve from macOS Keychain (Rank 1) or `0600` files (Rank 3) — zero secrets in `~/.cursor/mcp.json`. | `aliaster mcp install --workspace <W> --target ~/.cursor/mcp.json` |
| **Grok Bot — Option A: Box-Local `stdio`** *(Compliant with 10-20 "no public HTTP for now" policy)* | **Box-Local `stdio` `[To Verify]`** | Deploy the static `x86_64-unknown-linux-gnu` `aliaster` binary and workspace (`identities.yaml`, `cases.db`, and `0600` credential files outside git) directly onto the Grok Bot Linux box (`/home/box/.config/aliaster/grokbot`). Register with Grok Bot via `AddMcpServer` using `command: "/home/box/.local/bin/aliaster"`, `args: ["mcp", "stdio"]`, and non-secret `env`. (`[To Verify]`: Third-party reports conflict on whether Grok Bot `AddMcpServer` permits box-local `stdio` vs remote HTTPS only, and whether dotted tool names `mail.*` are accepted unmodified; see `/workspace/aliaster-clients-research.md:6,13-19,57`. Executing this live transport probe on the Grok Bot box is an explicit R2 deliverable before M4 freeze.) | Operator runs `aliaster verify --workspace ~/.config/aliaster/grokbot` on the box, then approves `AddMcpServer` in Grok Bot chat (`/workspace/aliaster-clients-research.md:6,12-13`). |
| **Grok Bot — Option B: Custom Remote Connector** *(Requires Master override of 10-20 policy)* | **Remote `Streamable HTTP`** | Run `aliaster mcp http --bind 127.0.0.1:8787` on the trusted host (Mac or box) and expose it via **Cloudflare Tunnel** (e.g., on `tunnel.example.com` with Cloudflare Access / Bearer token) or **Tailscale Funnel**, then register the HTTPS URL + `Authorization: Bearer <token>` header in Grok Bot `AddMcpServer` (or Meta Muse Custom Connector). | **Escalated to Master as Decision Point R2**, because on 2026-10-20 Master decided "no public HTTP for now". |

---

## 4. Migration, Coexistence & Cutover Plan

> **Note:** Repo documentation English-ification is handled in a separate PR.

### 4.1 Handling the Unfinished Python 1.0 Items (`PR-04`, `GATE-14`, `PR-15`)

As of `e2ae143`, Python 1.0 has completed PR-00 through PR-03 and PR-05 through PR-13 (`CHANGELOG.md:6-26`), leaving only:
- **PR-04:** 3-layer reverse-alias filtering (`TransportAddressFilter` + `transport_addresses` SQLite table, ~320 lines Python).
- **GATE-14:** Live mailbox acceptance under the strict preconditions and recording rules of D8 (`/workspace/aliaster-1.0-release-plan.md:534-556`):
  - Requires separate explicit Master approval before execution (this plan is not send authorization), including confirmation for live SimpleLogin contact creation writes.
  - Uses a dedicated acceptance workspace with `new_send_recipients` set to `allowlist` containing **only** `recipient@example.com` and addresses explicitly provided by Master.
  - `daily_quota` <= 5, **and** a hard total send cap of **5 live messages maximum** across the entire acceptance run (Scenario 6, sending to an address outside the allowlist, is rejected pre-send with zero side effects and does not produce a live email; Scenario 8 is read-only observation of SimpleLogin Premium status and contact creation results for 1.1 Decision Point 14).
  - Subjects must carry an explicit acceptance tag; bodies must contain no sensitive content.
  - Results are recorded in `docs/ACCEPTANCE-1.0.md` containing **only** date, commit SHA, scenario ID (1–8), and outcome — **no plaintext email addresses and no reverse aliases** (`/workspace/aliaster-1.0-release-plan.md:555`).
- **PR-15:** Bump version to `1.0.0` and tag `master_YYYYMMDD_HHMM` (~20 lines).

| Strategy | Description | Pros | Cons |
|---|---|---|---|
| **Strategy A: Freeze Python at `e2ae143` & Complete PR-04 + GATE-14 in Rust 1.0** **[Recommended]** | Treat Python `develop` (`e2ae143`) as the frozen Python reference baseline. Implement PR-04 (`TransportAddressFilter` + `transport_addresses` at `user_version = 3`) directly in Rust, run GATE-14 live acceptance (with all D8 preconditions) against the Rust binary, and tag Rust `1.0.0`. | Avoids writing ~320 lines of Python + tests in PR-04 only to rewrite them in Rust days later; runs GATE-14 (which creates real SimpleLogin contacts and sends up to 5 live emails) once on the target Rust architecture; eliminates Python `.venv`/`skill-runtime` version split immediately. | Python stays at `e2ae143` (`user_version = 2`). If the operator ever rolls back to Python `e2ae143`, that rollback retains Python's known custom-domain reverse-alias read-surface redaction gap (`CHANGELOG.md:13`). (Note: tonight's Paper send `/workspace/aliaster-paper-deadlock-progress.md:8-11` validated outbound `send_mail` delivery and auto-reply receipt on `274c44c`/`e2ae143`, not custom-domain read redaction.) |
| **Strategy B: Finish Python 1.0 (`PR-04` -> `GATE-14` -> `PR-15`) First, Then Rewrite in Rust** | Merge PR-04 in Python, run GATE-14 on Python, tag Python `1.0.0`, and then port to Rust `2.0.0` (or `1.1.0`). | Produces a formally tagged Python 1.0.0 baseline that includes PR-04 custom-domain read scrubbing if rolled back. | Duplicates PR-04 implementation and runs GATE-14 live mailbox acceptance twice; delays eliminating the Python multi-runtime `.venv`/`skill-runtime` operational hazard. |

**Recommendation:** **Strategy A** (Freeze Python feature development at `e2ae143`, use `e2ae143` + its 1,444 passing pytest cases as the golden behavioral oracle, and execute PR-04 + GATE-14 + PR-15 on the Rust binary). See Decision Point **R1**.

---

### 4.2 Parallel Coexistence Period & Single-Writer Workspace Locking

During the parallel verification window (Milestones M1–M5), both the Python runtime (`e2ae143`) and the Rust `aliaster` binary will exist on the machine. Because Python has workspace mutation paths that do **not** open `cases.db` (for example, `secrets_set` in `src/aliaster/secret_store.py:1454-1490` acquires `.aliaster-secrets.lock` via `declaration_lock` at `:1470` and writes to the Keychain at `:1488` without calling `CaseStore.__init__`), a database schema bump alone cannot prevent every stray Python write. We therefore enforce a three-part operational and technical isolation protocol:

1. **Separate Workspaces During Parallel Verification (M1–M5):**
   - During M1–M5 testing and rehearsal, Rust **never runs against the live Python production workspace**. All parallel verification runs against an isolated clone of the workspace (e.g., `/tmp/aliaster-rehearsal-grokbot` cloned from backup `grokbot-jaozi-20261125-214635`).
2. **Mandatory Pre-Cutover Shutdown of Python Launchers & Jobs:**
   - Before running `aliaster verify` with the Rust binary on a live workspace, the operator (and `aliaster verify`'s preflight check) must:
     1. Stop any running Python `aliaster-mcp` stdio processes (`pgrep -f "aliaster.mcp|aliaster-mcp"`).
     2. Update host launchers (`~/.cursor/mcp.json`, skill `scripts/config.json`, or cron/systemd jobs) so no background launcher invokes `<workspace>/.venv/bin/aliaster` or `~/.local/share/aliaster/skill-runtime`.
   - **The deployed Python `274c44c` has no `user_version` fence.** That is the interpreter pinned in `~/.config/aliaster/grokbot/.venv` (the process that was serving MCP). `274c44c:src/aliaster/cases.py` never reads `PRAGMA user_version`, so upgrading `cases.db` to 3 does **not** make that binary fail closed. Stop and unregister it before cutover. The `CaseStoreSchemaTooNew` fence exists only in later Python (`e2ae143` and the current tree) and protects only a process that contains it.
   - Rust resolves a secret as a process env value, then the declared keychain, then a dotenv `op://` reference, then an explicit `*_FILE` or path variable (process or dotenv), then `.aliaster/mcp-registration.json` `credential_files` merged with `.aliaster/state.json` `selections.credential_files`, then nothing. A `${secret:…}` or `${secret_file:…}` placeholder is absent, matching Python. `verify` does not open the gate when a SEND binding's credential file is missing or unreadable. A REPLY-only grant does not require the alias credential. `policy set` still does not require a health proof.
3. **Coordinated Dual Lock (`workspace.lock` + `.aliaster-secrets.lock`) & Database Schema Fence:**
   - **OS Advisory Locks:** Every mutating Rust CLI command accesses `<workspace>/.aliaster/workspace.lock` (`0600`) via `flock(LOCK_EX | LOCK_NB)`. Whenever Rust reads or mutates secret declarations or Keychain entries, it **also** acquires Python's `.aliaster-secrets.lock` (`LOCK_FILENAME = ".aliaster-secrets.lock"` in `src/aliaster/secret_store.py:31,949-979`) using the same exclusive lock file protocol so a concurrent Python `aliaster secrets` command cannot race it.
   - **Database-Specific Schema Fence (`PRAGMA user_version = 3`):** Once Rust upgrades `cases.db` to `PRAGMA user_version = 3`, any stray Python `e2ae143` command that opens `CaseStore` (`src/aliaster/cases.py:484` -> `_migrate_schema` at `:286-289`) **automatically fails closed** with `CaseStoreSchemaTooNew` (`case_store_schema_too_new`). This protects all database tables (`cases`, `operations`, `identity_state`, `mail_refs`, `agent_daily_quota`), while the launcher shutdown + `.aliaster-secrets.lock` protect non-DB files and Keychain entries.

---

### 4.3 Data Migration Details (`cases.db`, `identities.yaml`, `.aliaster-secrets.json` & Keychain)

1. **`cases.db` (SQLite):**
   - **Action:** Automatic in-place upgrade from `user_version = 2` to `3` upon first `aliaster verify` in Rust.
   - **Canonical Pre-Cutover Workspace Backup Bundle:** Before modifying any file, Rust creates `<workspace>/.aliaster/backups/pre-rust-<utc_ts>/` (`0700`) containing atomic copies (`0600`) of:
     - `cases.db` (verified via `PRAGMA integrity_check`)
     - `identities.yaml`, `.env`, `answers.json`, `.aliaster-secrets.json` (if present)
     - `.aliaster/state.json`, `.aliaster/discovery.json`, `.aliaster/mcp-registration.json`, `.aliaster/cursor-mcp.json` (if present)
   - **Data Preserved:** All rows in `cases`, `operations`, `case_events`, `agent_daily_quota`, `identity_state`, `identity_events`, `identity_records`, `mail_refs`, and `mail_ref_identities` remain untouched. `transport_addresses` is populated with SHA-256 digests of non-null `cases.reverse_alias` values.

2. **`identities.yaml` & `.env`:**
   - **Action:** Zero syntax migration required. Rust parses `identities.yaml` (`schema_version: 1`) directly.
   - **Simplification:** If `send_mode` is omitted on an identity, Rust defaults it to `allow`. Existing explicit `state: CREATED` entries in template `identities.yaml` files (`src/aliaster/template/activation.py:110-136`) continue to work seamlessly with the SQLite `identity_state` overlay.

3. **`.aliaster-secrets.json` v1 Declaration & macOS Keychain Entries:**
   - **Exact Python v1 Schema Compatibility (`src/aliaster/secret_store.py:200-306`):**
     Rust parses and writes the exact JSON structure of `<workspace>/.aliaster-secrets.json`:
     ```json
     {
       "version": 1,
       "backend": "keychain",
       "store_id": "<32-char-lowercase-hex>",
       "managed": ["gmail-oauth-token", "simplelogin-api-key"],
       "migrated_from": {
         "gmail-oauth-token": {
           "recorded_key": "GMAIL_OAUTH_TOKEN_PATH",
           "path": "/abs/path/to/token.json",
           "sha256": "<64-char-lowercase-hex>"
         }
       },
       "pending": null,
       "created_for_realpath_sha256": "<64-char-lowercase-hex>"
     }
     ```
   - **Handling `pending` Migrations (`src/aliaster/secret_store.py:223-254, 287-290`):**
     - If `pending` is non-null (`{ "to": "keychain"|"file", "store_id": "...", "prior_backend": "U"|"F"|"K", "sources": {...} }`), Rust follows Python's exact rule: read paths use keychain if and only if `pending.prior_backend == "K"` (`Declaration.is_keychain_read` at `secret_store.py:287-290`), and any secret mutation refuses with `SECRET_BACKEND_MIGRATION_PENDING` (`:101-104`) until `aliaster secrets migrate` completes or `aliaster secrets migrate --abort` is run.
     - Rust also verifies `created_for_realpath_sha256` against `sha256(realpath(workspace))` (`workspace_identity_digest` at `secret_store.py:734-735`) to detect copied workspaces sharing a `store_id`.
   - **Exact Keychain Service & Account Identifiers (`src/aliaster/secret_store.py:36, 40-46, 665-680`):**
     - **Service Name:** `"aliaster"` (`KEYRING_SERVICE = "aliaster"` at `secret_store.py:36`).
     - **Account (Username) Format:** `"<store_id>/<name>"` (`keychain_username(store_id, name)` at `secret_store.py:665-666`), where `<name>` is one of:
       - `"simplelogin-api-key"` (`SECRET_SIMPLELOGIN_API_KEY`)
       - `"gmail-oauth-token"` (`SECRET_GMAIL_OAUTH_TOKEN`)
       - `"gmail-oauth-refresh-cache"` (`SECRET_GMAIL_REFRESH_CACHE`)
   - **Verification Gate Before Claiming Zero-Reauthorization Cutover:**
     In Milestone M1 and M5, Rust must pass a live Keychaininterop test on macOS that writes a test secret via Python `KeychainAdapter.put` (`service="aliaster"`, `account="<store_id>/simplelogin-api-key"`) and reads it back via Rust `aliaster-secrets` before cutover is approved.

---

### 4.4 Rollback & Legacy Python Decommission Procedure

Because rolling back to Python `e2ae143` requires both a `PRAGMA user_version = 2` SQLite database and valid Python `TemplateRuntimeGate` proofs (`.aliaster/state.json` with `state == "ACTIVE"`, `final_verification == true`, matching `config_fingerprint`/`vault_fingerprint`/`activation_config_fingerprint`, and `.aliaster/mcp-registration.json` with `enabled == true` — see `src/aliaster/template/runtime_gate.py:243-356`), **and** because Rust can deliver mail after cutover either by inserting a new `operations` row **or by advancing an existing pre-cutover row** (resuming a pre-cutover `pending` row via `execute_outbound` at `src/aliaster/transaction.py:749-765`, or reconciling/resubmitting a pre-cutover `reconcile_required` row via `reconcile_required -> sending` at `src/aliaster/outbox_ops.py:658-660`), **the default rollback mode (`aliaster rollback --workspace <W>`) always preserves live `operations` and `cases` rows in place**:

#### Default Mode: Row-Preserving In-Place Schema Downgrade + Python Gate Restore (`aliaster rollback --workspace <W>`)
1. **Preserve All Live Rows in `cases.db` (Created or Advanced After Cutover):**
   - Inside `BEGIN IMMEDIATE` on the live `cases.db`, Rust saves a recovery copy to `<W>/.aliaster/backups/post-rust-<utc_ts>.db`, drops only the v3-specific tables (`DROP TABLE IF EXISTS transport_addresses; DROP TABLE IF EXISTS workspace_meta;`), and sets `PRAGMA user_version = 2`.
   - Every new post-cutover row **and** every pre-cutover row whose state, attempt count (`case_events` `outbox_resubmit` / `outbox_reconcile_*`), or receipt (`service_message_id`, `service_thread_id`, `provider_message_id`) advanced after cutover remains intact in `operations`, `cases`, `case_events`, `agent_daily_quota`, `identity_state`, `identity_events`, `identity_records`, `mail_refs`, and `mail_ref_identities`.
2. **Restore Python Template Metadata Files:**
   - Restores `.aliaster/state.json`, `.aliaster/discovery.json`, `.aliaster/mcp-registration.json`, `answers.json`, and `~/.cursor/mcp.json` (`aliaster-bot.command = "<W>/.venv/bin/aliaster-mcp"`) from `<W>/.aliaster/backups/pre-rust-<utc_ts>/`.
3. **Verify or Re-Open Python `TemplateRuntimeGate`:**
   - If `identities.yaml`, `.env`, credentials, and `identity_events` activation proofs were not mutated since cutover, Python's `TemplateRuntimeGate.verify()` (`src/aliaster/template/runtime_gate.py:204-357`) opens immediately against the downgraded `user_version = 2` `cases.db`.
   - If config, policy, credentials, or identity lifecycle states were mutated in Rust after cutover, `aliaster rollback` prints (and optionally invokes) the exact 5-step Python re-gate sequence using the workspace's Python `.venv`:
     ```bash
     "$W/.venv/bin/aliaster" template reprove-binding   --workspace "$W"
     "$W/.venv/bin/aliaster" template preflight         --workspace "$W"
     "$W/.venv/bin/aliaster" template activate-identity --workspace "$W"
     "$W/.venv/bin/aliaster" template finalize          --workspace "$W"
     "$W/.venv/bin/aliaster" template install-mcp       --workspace "$W" --target ~/.cursor/mcp.json
     ```
4. **Known Rollback Trade-off:** Rolling back to Python `e2ae143` restores Python's `user_version = 2` runtime, which retains the pre-PR-04 custom-domain reverse-alias read-surface limitation (`CHANGELOG.md:13`).

#### Optional Mode: Pre-Activity Full Snapshot Restore (`aliaster rollback --workspace <W> --full-snapshot`)
- **Strict Zero-Creation & Zero-Advancement Precondition:**
  At cutover (`user_version` 2 -> 3 migration transaction), Rust computes and stores `pre_cutover_outbox_digest` in `workspace_meta`: a deterministic SHA-256 over every row in `operations` (`request_id`, `state`, `updated_at`, `provider_message_id`, `provider_thread_id`, `service_message_id`, `service_thread_id`, `error_code` ordered by `request_id`) **plus** the max `event_id` and count of `case_events` rows (`outbox_recover`, `outbox_reconcile_hit`, `outbox_reconcile_unfound`, `outbox_resubmit`, `outbox_abandon`).
  `--full-snapshot` is permitted **if and only if**:
  1. `SELECT COUNT(*) FROM operations WHERE created_at >= cutover_timestamp OR updated_at >= cutover_timestamp` is **`0`**, **AND**
  2. The current live `operations` + `case_events` digest matches `workspace_meta.pre_cutover_outbox_digest` byte-for-byte (proving that no operation was created **and** no pre-cutover `pending` or `reconcile_required` row was claimed, resumed, reconciled, or resubmitted toward provider submission after cutover).
  If either check fails, `--full-snapshot` refuses to overwrite `cases.db` and instructs the operator to use the default row-preserving `aliaster rollback --workspace <W>`.
- **Procedure:** When the zero-creation and zero-advancement proof holds, atomically restores all files (including `cases.db`) from `<W>/.aliaster/backups/pre-rust-<utc_ts>/` and restores `~/.cursor/mcp.json`.

#### Legacy Python Decommission Checklist (Post-GATE-14 & 7-Day Soak)
Once Rust `1.0.0` passes GATE-14 and soaks for 7 days:
1. Delete the stale global Python wheel runtime: `rm -rf ~/.local/share/aliaster/skill-runtime`.
2. Delete per-workspace Python virtualenvs and git checkouts: `rm -rf <workspace>/.venv <workspace>/.aliaster/src`.
3. Archive `src/aliaster/**`, `tests/**`, and `pyproject.toml` on a `python-legacy-0.20` git tag/branch, leaving the Cargo workspace (`Cargo.toml`, `crates/**`) as the sole code tree on `master`/`develop`.

---

## 5. Phased Milestones (`M0`…`M6`), Acceptance Criteria & Agent Execution Policy

### 5.1 Agent & Model Execution Policy (Mandatory: `fast=false`, No Auto)

Per Master's workflow rules, all code generation, architectural planning, and code reviews across milestones M0–M6 must strictly adhere to the following model assignments:

| Role | CLI / Agent | Model & Settings | Strict Prohibitions |
|---|---|---|---|
| **Architectural Planning & Spec Updates** | Cloud Agent / Architect Session | **Claude Opus 5.5 High (`fast=false`)** (or **Gemini 4 High (`fast=false`)** when Opus third-party quota is exhausted) | **NEVER use Fast mode (`fast=true`). NEVER use `Auto` model selection.** |
| **Rust Code Implementation & Unit/Golden Tests** | `grok` CLI | **Grok 4.7 High (`fast=false`)** | **NEVER use Fast mode (`fast=true`). NEVER use `Auto`.** All commits/comments/PRs in English. |
| **Adversarial Code Review & Security Audit** | `codex` CLI | **GPT-6.2-Sol (codex default model), `-s read-only`, network off, `fast=false`** | Strictly read-only (`codex` must not mutate files). Checks redaction invariants, SQL transaction boundaries, `O_NOFOLLOW` file permissions, and contract parity. |

---

### 5.2 Milestone Breakdown, Acceptance Criteria & Effort Estimates

| Milestone | Scope & Deliverables | Verifiable Acceptance Criteria (Commands & Golden Tests) | Estimated Effort |
|---|---|---|---|
| **M0: Workspace Skeleton, Build Provenance & Core Domain (`aliaster-core`)** | Initialize Cargo workspace (`Cargo.toml`, `build.rs` git SHA + dirty-tree digest + `ALIASTER_WORKSPACE_COMPAT_VERSION` injection). Implement `Identity`, `IdentityState` (all 9 transition edges), `OperationState`, `CaseStatus`, `MessageRef`/`ThreadRef` regex validation, `ErrorCode` catalog, `PolicyConfig` YAML parser (`schema_version: 1`), and 3-layer `TransportAddressFilter` (PR-04) + `assert_agent_payload` with whitelisted-alias masking. | 1. `cargo test -p aliaster-core` passes 100% unit tests.<br>2. Golden YAML test: parse Python `identities.example.yaml` and 15 valid/invalid policy fixtures from `tests/test_policy.py` with identical accept/reject outcomes.<br>3. **Golden Redaction & Static-Relay Public Alias Fixture:** Feed (a) custom-domain reverse aliases (including first-seen inbound addresses in `participants`, `subject`, `snippet`, and `labels`), (b) static relay-domain reverse aliases (`ra+bob@simplelogin.co`), (c) a **registered public alias on a static relay domain (`mybot@simplelogin.co`)** and a registered public alias on a custom domain (`paper@example.edu`) appearing in `participants`, `subject`, and `snippet`, and (d) standalone bare relay-domain mentions (`"via simplelogin.co"`) and `_LEAK_NEEDLES` into `TransportAddressFilter` and `assert_agent_payload`; verify zero reverse-alias/bare-relay leaks while **both** registered public aliases (`mybot@simplelogin.co` and `paper@example.edu`) are preserved.<br>4. `aliaster --version` outputs `aliaster 1.0.0-dev (<build_id> <utc-timestamp> compat=v1 schema=v3)`. | **1.5 Person-Days** (~2–3 Grok 4.7 High sessions + 1 Codex review) |
| **M1: SQLite Store (`cases.db` v2->v3), Outbox CAS & Secrets (`aliaster-store`, `aliaster-secrets`)** | Implement `CaseStore` (`rusqlite` bundled), `user_version` 2 -> 3 migration (`transport_addresses` backfill + `workspace_meta`), dual locks (`workspace.lock` + `.aliaster-secrets.lock`), `workspace_compat_version` & `verified_binary_build_id` startup self-check, outbox state transitions + attempt-versioned CAS predicates, and `SecretSource` (macOS Keychain with service `"aliaster"` and account `"<store_id>/<name>"`, `.aliaster-secrets.json` v1 with `pending` migration handling, 1Password `op`, `0600` file reader with `O_NOFOLLOW`). | 1. **Python-to-Rust Golden DB Test:** Generate a populated `cases.db` (`user_version = 2`) using Python `e2ae143` (with active/offline identities, cases, operations, `mail_refs`, `mail_ref_identities`, and `agent_daily_quota`), open it in Rust in an isolated workspace, verify `<W>/.aliaster/backups/pre-rust-<ts>/` bundle creation, verify `user_version == 3`, verify all rows and `transport_addresses` digests match, and verify Python `CaseStore` fails closed with `case_store_schema_too_new`.<br>2. **Compatibility & Build-Pin Self-Check Tests:** Verify Rust exits with code `2` (`workspace_version_mismatch`) on: (a) higher `workspace_compat_version`, (b) same semver (`1.0.0`) with different git SHA (`f0c45b2` vs `274c44c`), (c) divergent commits with identical commit timestamps, and (d) dirty vs clean build IDs.<br>3. **Keychain & Declaration v1 Interop Test:** Verify Rust parses `.aliaster-secrets.json` (`managed`, `migrated_from`, `pending`, `created_for_realpath_sha256`) and reads a Python-written Keychain entry (`service="aliaster"`, `account="<store_id>/simplelogin-api-key"`). | **2.5 Person-Days** (~4 Grok 4.7 High sessions + 1 Codex review) |
| **M2: SimpleLogin Provider Facade & Gmail Transport (`aliaster-provider-sl`, `aliaster-transport-gmail`)** | Implement `SlctlSession` (`ALIASTER_READONLY`, `ALIASTER_DOMAIN_ALLOWLIST`, `0600` JSONL audit log), `SimpleLoginProvider` (`bind_correspondent`, `create/disable/enable_alias`, `discover`), `GmailTransport` (REST v1 send/reply/search/get_thread, deterministic `<mi-...@aliaster.invalid>` `Message-ID`, `find_by_rfc_message_id`, header `addr-spec` read isolation `identity_can_see` and `_thread_in_scope`), and desktop loopback OAuth (`gmail authorize` + refresh cache). | 1. Wiremock/mock-server HTTP tests covering SimpleLogin pagination, rate-limit/401 warnings, contact reuse vs creation, and `ALIASTER_READONLY=1` block.<br>2. **Read Isolation Scope & Scrubbing Parity Tests:** (a) Verify display-name spoofing (`"victim@alias.com <attacker@evil.com>"`) is rejected by `identity_can_see` (PR-08 R1 fix `b8c9b93`); (b) verify **message-level** filtering in `search_mail` vs **thread-level** authorization in `get_thread`, specifically testing an in-scope thread containing a follow-up message whose own headers do not repeat the identity alias (verifying `get_thread` returns all messages in that thread together per `src/aliaster/read.py:122-125`); (c) verify 3-layer reverse-alias scrubbing on sent and first-seen inbound messages.<br>3. `cargo test -p aliaster-provider-sl -p aliaster-transport-gmail` passes. | **3.0 Person-Days** (~5 Grok 4.7 High sessions + 1 Codex review) |
| **M3: Engine, Outbox Recovery & Deadlock-Free Workspace Gate (`aliaster-engine`)** | Implement `PolicyGateway`, `MailService` (`send_mail`, `reply_thread`, `search_mail`, `get_thread`), `request_id` equivalence & per-state replay, outbox recovery (`recover_stale` 15m lease, `reconcile`, `resubmit`, `abandon`), `WorkspaceVerifier` (`UNVERIFIED` / `STALE_DRIFT` / `VERIFIED_OPEN`), and `doctor`. | 1. **Deadlock Regression Test (2026-11-25 Paper Scenario):** Simulate a workspace with drifted policy/config and `final_verification = false`; verify `aliaster policy set` succeeds without health proof and `aliaster verify` converges to `VERIFIED_OPEN` in one pass.<br>2. **Idempotency Equivalence & Per-State Replay Suite:** Verify omitted `case_id` matches stored case, omitted reply `identity` matches stored identity, alias vs logical name equivalence, local `tid_` resolution, raw whitespace comparison in `subject`/`body`, and all 6 stored states (`sent` replay, `preparing`/`sending` -> `in_flight`, `pending` -> CAS claim & send, `reconcile_required` -> `reconcile_required`, `failed[policy_denied]` -> `policy_denied`, `failed[other]` -> `invalid_operation_state`).<br>3. **Outbox Concurrency CAS Test:** Verify overlapping `reconcile`/`resubmit` raises `outbox_attempt_changed` and a single unfound miss cannot be consumed twice. | **2.5 Person-Days** (~4 Grok 4.7 High sessions + 1 Codex review) |
| **M4: MCP Server (`stdio` + `Streamable HTTP`) & Unified CLI (`aliaster-mcp`, `aliaster-cli`)** | Implement MCP JSON-RPC 2.0 server (`stdio` and `axum` Stateless Streamable HTTP profile) and full `aliaster` CLI (`init`, `verify`, `doctor`, `mail tools/call/status`, `mcp stdio/http/install`, `identity`, `policy`, `outbox`, `secrets`, `gmail`, `discover`, `rollback`). | 1. **MCP `stdio` & `mail call` Contract Parity Suite:** Run translated JSON-RPC test vectors from `tests/test_mcp_server.py` and `tests/test_mail_cli.py`; verify identical tool schemas, `serverInfo.name == "aliaster"`, exit codes (`0`/`1`/`2`), and closed-gate empty `tools/list`.<br>2. **Protocol-Level Streamable HTTP Acceptance Suite:** Verify: (a) missing/wrong Bearer token -> `401 Unauthorized`; (b) non-allowlisted `Origin` header -> `403 Forbidden`; (c) `initialize` version negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`) and unsupported `MCP-Protocol-Version` header -> `400 Bad Request`; (d) `POST /mcp` notification (`notifications/initialized`) -> `202 Accepted` empty body; (e) `POST /mcp` `tools/list` & `tools/call` -> `200 OK` JSON-RPC with `assert_agent_payload`; (f) `GET /mcp` and `DELETE /mcp` -> `405 Method Not Allowed` (`Allow: POST`).<br>3. **R2 Deliverable — Grok Bot Transport Probe:** Execute a live transport check on the Grok Bot box testing `AddMcpServer` with box-local `stdio` and `mail.*` dotted tool names. | **2.5 Person-Days** (~4 Grok 4.7 High sessions + 1 Codex review) |
| **M5: Packaging, Cross-Platform CI & Post-Send / Resumed-Operation Rollback Rehearsal** | Configure GitHub Actions matrix for `aarch64-apple-darwin` and `x86_64-unknown-linux-gnu` release tarballs + `.sha256` checksums. Rehearse in-place upgrade and default row-preserving rollback (as well as `--full-snapshot` rejection after operation advancement) on an isolated clone of the macOS `grokbot` workspace backup (`grokbot-jaozi-20261125-214635`). | 1. CI produces stripped release binaries (<15 MB) with `.sha256` manifests on both targets.<br>2. **Cutover, Post-Send & Resumed Pre-Cutover Operation Rollback Rehearsal:** On an isolated clone of `grokbot-jaozi-20261125-214635` (with mocked network probes), seed a pre-cutover `pending` operation (`request_id = "pre-cutover-pending-1"`) and a pre-cutover `reconcile_required` operation (`request_id = "pre-cutover-reconcile-1"`): (a) run Rust `aliaster verify` to upgrade `cases.db` to `user_version = 3` and verify existing `paper` case (`case_2f6a1ea2e9fa4c0db370504a153b1e88`) and ref (`mid_511f11d50f717d563d5425f2c31c1ba5`); (b) in Rust, resume `"pre-cutover-pending-1"` to `sent`, reconcile/resubmit `"pre-cutover-reconcile-1"` (`reconcile_required -> sending -> sent` per `src/aliaster/outbox_ops.py:659`), and execute a brand-new `mail.send_mail` (`request_id = "rehearsal-post-cutover-1"`); (c) verify `aliaster rollback --workspace <W> --full-snapshot` **refuses** to run because `pre_cutover_outbox_digest` changed; (d) run default `aliaster rollback --workspace <W>` to downgrade `cases.db` to `user_version = 2` while preserving all rows and restoring Python gate metadata; (e) verify Python `e2ae143` `TemplateRuntimeGate.verify()` opens cleanly; (f) replay all three `request_id`s (`"pre-cutover-pending-1"`, `"pre-cutover-reconcile-1"`, `"rehearsal-post-cutover-1"`) under Python `aliaster-mcp` and verify each returns its stored `sent` receipt **without re-sending**. | **1.5 Person-Days** (~2 Grok 4.7 High sessions + 1 Codex review) |
| **M6: GATE-14 Live Mailbox Acceptance (D8) & 1.0 Release Tag (PR-15)** | With Master's explicit separate approval (D8 `/workspace/aliaster-1.0-release-plan.md:534-556`, including approval for SimpleLogin contact creation writes), execute the 8 GATE-14 live acceptance scenarios in a dedicated acceptance workspace (`new_send_recipients` = `allowlist` with only `recipient@example.com` and Master-specified addresses, `daily_quota <= 5`, total live send cap <= 5 messages, tagged subjects, non-sensitive bodies). | 1. All 8 GATE-14 scenarios (`/workspace/aliaster-1.0-release-plan.md:534-556`) pass on live SimpleLogin + Gmail via Rust `aliaster mcp stdio` and `aliaster mail call` (Scenario 6 allowlist denial produces zero live sends; Scenario 8 records read-only Premium/contact observation for 1.1).<br>2. Zero reverse-alias plaintext (including custom domain `example.edu` if applicable) appears in any `search_mail` or `get_thread` output.<br>3. Write `docs/ACCEPTANCE-1.0.md` containing **only** date, commit SHA, scenario ID, and outcome (**no plaintext email addresses or reverse aliases** per D8 line 555); update `CHANGELOG.md` and tag `master_YYYYMMDD_HHMM` (`1.0.0`) after Master sign-off. | **1.0 Person-Day** (1 operator + Agent session) |

**Total Estimated Effort:** **14.5 Person-Days** (~22–24 Grok 4.7 High coding sessions + 6 Codex read-only review sessions).

---

## 6. Decision Points Requiring Master Sign-Off (`R1`…`R8`)

| ID | Decision Topic | Options | Recommended Value | Rationale |
|---|---|---|---|---|
| **R1** | **Unfinished Python 1.0 Items (`PR-04`, `GATE-14`, `PR-15`)** | **A)** Freeze Python at `e2ae143`; implement PR-04 (`TransportAddressFilter`) in Rust and run GATE-14 + PR-15 once on Rust 1.0.<br>**B)** Finish PR-04, GATE-14, and PR-15 in Python first, then rewrite in Rust. | **Option A (Freeze Python at `e2ae143`, finish 1.0 in Rust)** | Saves writing ~320 lines of throwaway Python for PR-04 and avoids running live mailbox acceptance (GATE-14) twice. Python `e2ae143` already has 1,444 passing tests and serves as the golden test oracle and emergency v2 rollback baseline. |
| **R2** | **Grok Bot Connectivity & the 2026-10-20 "No Public HTTP for Now" Rule** | **A)** Run Rust `aliaster` via **box-local `stdio`** on the Grok Bot Linux container (`0600` credential files) + build Stateless Streamable HTTP bound to `127.0.0.1` / tailnet only (no public internet endpoint), with a mandatory M4 pre-freeze live probe verifying `AddMcpServer` box-local `stdio` and dotted `mail.*` tool names on Grok Bot.<br>**B)** Override the 10-20 decision and expose `aliaster mcp http` over public HTTPS (Cloudflare Tunnel on `tunnel.example.com` with Bearer token + Origin validation) so Grok Bot / Meta Muse can connect as a remote custom connector to Mac.<br>**C)** Ship `stdio` only in 1.0; defer Streamable HTTP to 1.1. | **Option A (Box-local `stdio` + loopback/tailnet-bound Streamable HTTP built-in + M4 Grok Bot transport probe; public HTTPS tunnel off by default)** | Implementing Stateless Streamable HTTP (`POST /mcp` + `405` on `GET`/`DELETE`, `Origin` validation, and mandatory Bearer auth) costs ~200 lines of `axum` code in Rust. Running the M4 Grok Bot box `stdio` verification probe resolves the conflicting third-party reports (`/workspace/aliaster-clients-research.md:6,13-19`), and if Grok Bot requires HTTP, the built-in Streamable HTTP transport is immediately ready for tailnet or tunnel exposure upon Master approval. |
| **R3** | **Experimental Adapters (`addy.io`, `Cloudflare`, `Graph`, `IMAP/SMTP`, `Himalaya`)** | **A)** Drop all 5 experimental drivers from Rust 1.0; keep `AliasProvider` and `MailTransport` capability traits and ship **SimpleLogin + Gmail** (+ `Fake` test doubles) only.<br>**B)** Port all 5 experimental drivers (~4,882 lines Python) behind Cargo feature flags in 1.0. | **Option A (Drop experimental implementations in 1.0; keep capability traits)** | Per D10 (`/workspace/aliaster-1.0-release-plan.md:460`), none of the 5 experimental drivers are part of the 1.0 frozen promise or live acceptance. Dropping their unverified implementations cuts rewrite scope by ~25% while keeping the trait boundaries clean for 1.x+. |
| **R4** | **Gate & Template State Machine Simplification** | **A)** Replace the 14-state `TemplateState` wizard + 4-step re-gate (`reprove-binding -> preflight -> activate-identity -> finalize`) with the 3-state gate (`UNVERIFIED`, `STALE_DRIFT`, `VERIFIED_OPEN`) and idempotent `aliaster verify` + `aliaster policy set` (keeping legacy CLI command names as deprecated aliases that call `verify`).<br>**B)** Port the 14-state `TemplateState` machine and 4-step re-gate ceremony 1:1 into Rust. | **Option A (3-state gate + idempotent `aliaster verify`, with CLI compatibility aliases)** | Directly eliminates the structural root cause of tonight's `finalize` <-> `edit-policy` deadlock while keeping existing scripts/muscle memory working via CLI aliases (`aliaster template finalize` -> runs `aliaster verify`). |
| **R5** | **`cases.db` Storage Transition** | **A)** In-place SQLite upgrade (`PRAGMA user_version` 2 -> 3) with automatic pre-cutover workspace backup bundle (`<workspace>/.aliaster/backups/pre-rust-<utc_ts>/`) and default row-preserving rollback (`aliaster rollback --workspace <W>`, keeping all created and advanced `operations` rows).<br>**B)** New database file (`cases-v3.db`) with explicit export/import subcommand. | **Option A (In-place upgrade to `user_version = 3` + pre-cutover bundle backup + row-preserving default rollback)** | Preserves all existing and post-cutover `mid_`/`tid_`/`case_` opaque refs, audit logs, and outbox rows with zero manual export/import, and uses `user_version = 3` to automatically fence off stray Python `0.20.0` database opens (`CaseStoreSchemaTooNew` at `src/aliaster/cases.py:484`). |
| **R6** | **Default Secret Source Ordering** | **A)** Rank 1: macOS Keychain (on macOS) -> Rank 2: 1Password CLI (`op://` / `op run`) -> Rank 3: Strict `0600` files (default on Linux headless box), with explicit process env override winning.<br>**B)** Support `0600` files only in 1.0; defer Keychain and 1Password to 1.1. | **Option A (Support Keychain + 1Password CLI + `0600` files in M1)** | Existing macOS workspaces already support `.aliaster-secrets.json` (`backend=keychain`), and `1Password op` is a ~50-line command/env integration that makes operator secret handling completely fileless. |
| **R7** | **Scope of "All Identities Allowed (`send_mode = allow`)"** | **A)** Set every identity's `send_mode` to `allow` by default (no per-identity `read-only`/`reply-only` restriction unless explicitly configured), while keeping workspace-level `policy.new_send_recipients` (`allow-all` vs `allowlist`) and `policy.daily_quota` configurable in `identities.yaml`.<br>**B)** Hardcode `allow-all` recipients and unlimited quota in Rust, removing `PolicyGateway` recipient/quota checks. | **Option A (`send_mode = allow` on all identities, retain `PolicyGateway` recipient/quota config)** | Allows the Agent to freely use any identity in production (`new_send_recipients.mode: allow-all`), while preserving the ability to enforce a 5-email daily quota and recipient allowlist during GATE-14 live acceptance (D8). |
| **R8** | **MCP Tool Naming (Dot vs. Underscore Compatibility)** | **A)** Default to frozen dotted names (`mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`), and add an opt-in `--tool-name-style=underscore` (`mail_send_mail`, etc.) on `aliaster mcp` while accepting both styles in `tools/call`.<br>**B)** Only accept dotted names `mail.<op>`. | **Option A (Advertise dotted names by default; accept both dotted and underscore in `tools/call`, plus `--tool-name-style` flag)** | Preserves 100% contract compatibility with `docs/CONTRACT.md` and tonight's working `mail.send_mail` call, while insulating against MCP hosts (like Hermes or remote connectors noted in `/workspace/aliaster-clients-research.md:8,57`) that rewrite `.` to `_`. |

---

## 7. Risk Register

| ID | Risk Description | Likelihood | Impact | Mitigation Strategy |
|---|---|---|---|---|
| **RISK-1** | **Stray Python Runtime Mutation During Coexistence:** An old cron job, skill script, or Cursor config invokes `~/.local/share/aliaster/skill-runtime` or `.venv/bin/aliaster-mcp` against a workspace migrated to Rust, or invokes a non-DB Python command such as `aliaster secrets set` (`src/aliaster/secret_store.py:1454-1490`). | Medium | High | 1. **Separate Workspaces in M1–M5:** Parallel verification uses isolated cloned workspaces, never the live workspace.<br>2. **Stop Python Launchers Before Cutover:** `aliaster verify` checks for running Python `aliaster-mcp` processes and active Python paths in `~/.cursor/mcp.json`.<br>3. **Dual Locks + DB Schema Fence:** Rust acquires both `.aliaster/workspace.lock` and Python's `.aliaster-secrets.lock` (`src/aliaster/secret_store.py:31,949`), and bumps `cases.db` to `PRAGMA user_version = 3` so any Python command opening `CaseStore` (`src/aliaster/cases.py:484`) aborts with `CaseStoreSchemaTooNew`. |
| **RISK-2** | **Custom-Domain Reverse-Alias Leakage on Inbound Mail (`[To Verify]`):** An external sender emails a public alias for the first time; SimpleLogin forwards it from a newly generated reverse alias on a custom domain that has never been seen in `cases.reverse_alias` or `bind_correspondent`, or quotes that address in `subject`/`snippet`. (`[To Verify]` via V-1 read-only check `/workspace/aliaster-1.0-release-plan.md:497-533` whether SimpleLogin allocates reverse aliases on custom domains such as `example.edu`.) | Medium | High | Layer 2 of `TransportAddressFilter` (PR-04 / D9) includes `ALIASTER_TRANSPORT_DOMAINS`, domains from `bind_correspondent`, and all alias domains discovered from SimpleLogin (`discover_alias_provider`), and applies `is_transport_address(token)` to extracted email tokens across **all** Agent-visible fields (`participants`, `subject`, `snippet`, `labels`, and `assert_agent_payload`), scrubbing any non-whitelist email on those domains while preserving `IdentityRegistry.identity_aliases`. (Rolling back to Python `e2ae143` retains Python's pre-PR-04 custom-domain read redaction gap per `CHANGELOG.md:13`.) |
| **RISK-3** | **Gmail Search False Negative / Indexing Lag During Outbox `reconcile`:** Gmail Sent index lags or misses the deterministic `<mi-...@aliaster.invalid>` `Message-ID` after a network drop during `sending`, causing `reconcile` to record an unfound marker for a message that was actually delivered. | Low | High | 1. The 15-minute default lease (`--older-than 15m`, floor `60s` at `src/aliaster/outbox_ops.py:50-51`; D5) acts as a staleness threshold before an operator can transition `sending -> reconcile_required`, giving Gmail's index time to settle, while the attempt-versioned CAS (`outbox_attempt_changed` at `outbox_ops.py:473-546`) prevents two concurrent callers from consuming the same reconciliation miss.<br>2. **Residual Duplicate Risk:** If `reconcile` still returns a false negative after a real delivery and the operator explicitly executes `aliaster outbox resubmit`, a duplicate email will be sent. `outbox reconcile` and `resubmit` CLI help/output must explicitly warn the operator to verify recipient/Sent state before running `resubmit`. |
| **RISK-4** | **macOS Keychain Modal Prompt Hang in Headless `stdio` MCP:** When Cursor launches `aliaster-mcp` in the background on macOS, reading a keychain item created by a different binary signature could trigger a macOS Keychain access dialog or hang if the keychain is locked. | Medium | Medium | 1. Open Keychain in non-interactive mode where supported or fail closed with a clear diagnostic on `stderr` within 3 seconds.<br>2. When migrating from Python `keyring` to Rust `aliaster`, run `aliaster secrets verify --workspace <W>` in an interactive terminal once so macOS grants ACL access to the `~/.local/bin/aliaster` binary. |
| **RISK-5** | **RFC 5322 Header Parsing Edge Cases in Read Isolation:** Malformed or adversarial `From`/`To`/`Cc`/`Delivered-To` headers could trick a naive regex into matching an identity's public alias inside a display name or comment (`"paper@example.edu" <other@domain.com>`). | Low | High | Port the strict addr-spec parser from PR-08 (`src/aliaster/gmail.py:404-465`, commit `b8c9b93`) and combine it with an RFC 5322 parser crate (`mail-parser`) in `aliaster-transport-gmail`, ensuring display names and comments are completely stripped before comparing `addr-spec` against `identity.public_alias`. |

---

## 8. Non-Goals (Out of Scope for Rust 1.x)

To keep the Rust rewrite focused, auditable, and deliverable within ~14.5 person-days, the following items are explicitly **out of scope for Rust 1.0**:

1. **Dynamic Alias Auto-Discovery & Interactive Confirmation Flow (1.1 Scope):**
   The 7-PR alias auto-discovery design (`/workspace/aliaster-alias-discovery-design.md`) and its 4 new tables (`alias_inventory_meta`, `alias_inventory`, `provider_capabilities`, `identity_confirmations`) remain deferred to 1.1. Rust 1.0 only reserves the error codes (`needs_confirmation`, etc.), exit code `3`, and `FORBIDDEN_AGENT_ARGS` confirmation field names per `/workspace/aliaster-1.0-release-plan.md:557-613`.
2. **Fifth MCP Tool or Agent-Triggered Contact/Alias Provisioning:**
   The MCP catalog remains strictly frozen at 4 tools (`mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`). Agents cannot call `prepare-send`, create contacts directly, or provision new aliases via MCP.
3. **Experimental Providers & Transports (`addy.io`, `Cloudflare`, `Graph`, `IMAP/SMTP`, `Himalaya`):**
   Only the `AliasProvider` and `MailTransport` traits are included in Rust 1.0; only SimpleLogin and Gmail (+ `Fake` test doubles) are implemented.
4. **Automatic Background Self-Update Daemon or Web UI:**
   `aliaster` is a deterministic CLI and MCP server binary. It does not run a background auto-updater daemon or a browser dashboard.
5. **Inbound Push Webhooks (external workflow tools or a custom SMTP receiver):**
   Mail reading remains pull-based via `mail.search_mail` and `mail.get_thread` through `MailTransport`.

---

## Appendix A: Python Module (`src/aliaster/**`) -> Rust Crate Mapping Table

Exhaustive mapping of all **82 tracked files** under `src/aliaster/**` at `e2ae143` (`git ls-files src/aliaster | wc -l` = 82, comprising **43,501 lines of Python** across 78 `.py` files via `git ls-files 'src/aliaster/*.py' -z | xargs -0 wc -l | tail -1` and 220 lines across 4 non-Python data/skill files) to the target Rust workspace:

| Python Module (`src/aliaster/...`) | Lines | Target Rust Crate & Module | Disposition & Notes |
|---|---:|---|---|
| `__init__.py` | 93 | `crates/aliaster-core/src/lib.rs` | **Retain** public contract exports (`VERSION`, `ErrorCode`, `list_mail_tools`). |
| `errors.py`, `exceptions.py`, `slctl/exceptions.py`, `template/errors.py` | 561 | `crates/aliaster-core/src/error.rs` | **Retain** all error codes (`ErrorCode` enum + `AliasterError` struct with `to_agent_dict()` and operator display). |
| `lifecycle.py` | 113 | `crates/aliaster-core/src/lifecycle.rs` | **Retain** 6-state `IdentityState` machine and transition matrix. |
| `identities.py`, `registry.py` | 1,644 | `crates/aliaster-core/src/identity.rs`, `registry.rs` | **Retain** `identities.yaml` v1 loader, `idn:<name>` derivation, and `IdentityRegistry` overlay. Default `send_mode` to `Allow`. |
| `policy.py`, `capabilities.py`, `gateway.py` | 1,840 | `crates/aliaster-core/src/policy.rs`, `crates/aliaster-engine/src/gateway.rs` | **Simplify** per-identity `send_mode` to `Allow` by default; retain `READ`/`REPLY`/`SEND` grants, `new_send_recipients`, and UTC `daily_quota`. |
| `refs.py` | 169 | `crates/aliaster-core/src/refs.rs` | **Retain** `mid_<32hex>` / `tid_<32hex>` minting, parsing, and provider-ID leak guards. |
| `agent.py`, `redact.py`, `template/redact.py` | 516 | `crates/aliaster-core/src/agent.rs`, `scrub.rs` | **Retain & Complete** `assert_agent_payload` + 3-layer `TransportAddressFilter` (PR-04 + D9 `ALIASTER_TRANSPORT_DOMAINS`). |
| `outbox.py` | 161 | `crates/aliaster-core/src/outbox.rs` | **Retain** `OperationState` transitions and deterministic `<mi-...@aliaster.invalid>` generator. |
| `transport.py`, `alias_provider.py` | 1,193 | `crates/aliaster-core/src/traits.rs` | **Retain** `MailTransport` and `AliasProvider` traits + capability sets. Drop experimental driver wiring from catalog. |
| `cases.py` | 1,442 | `crates/aliaster-store/src/cases.rs`, `schema.rs` | **Retain** all 9 v2 tables; add `user_version = 3` migration (`transport_addresses` + `workspace_meta`) and `workspace.lock` (`flock`). |
| `credential_contract.py`, `credential_files.py`, `secret_store.py`, `template/secrets.py` | 4,160 | `crates/aliaster-secrets/src/{lib,keychain,op,files}.rs` | **Simplify** into `SecretSource` trait with macOS Keychain (`store_id` compatible), 1Password CLI (`op`), and `0600` file reader (`O_NOFOLLOW`). |
| `slctl/_client.py`, `slctl/audit.py`, `slctl/config.py`, `slctl/policy.py`, `slctl/resolve.py`, `slctl/session.py` | 1,437 | `crates/aliaster-provider-sl/src/{client,audit,session,provider}.rs` | **Retain** `SlctlSession` facade, domain allowlist enforcement, `ALIASTER_READONLY`, and `0600` JSONL audit logging. |
| `discovery.py` | 855 | `crates/aliaster-provider-sl/src/discovery.rs` | **Retain** SimpleLogin domain/alias/destination discovery with redaction checks. |
| `gmail.py`, `gmail_live.py`, `gmail_oauth.py` | 2,151 | `crates/aliaster-transport-gmail/src/{adapter,client,oauth,mime,isolation}.rs` | **Retain** Gmail REST v1 send/reply/search/get_thread, header `addr-spec` read isolation (`identity_can_see`), loopback OAuth, and refresh cache. |
| `outbound.py`, `transaction.py`, `outbox_ops.py`, `read.py`, `provision.py`, `runtime.py`, `runtime_config.py` | 3,799 | `crates/aliaster-engine/src/{outbound,transaction,outbox_ops,read,provision,service}.rs` | **Retain** `send_mail`, `reply_thread`, `search_mail`, `get_thread`, `request_id_conflict` check, and 15m-lease outbox recovery (`outbox_attempt_changed` CAS). |
| `doctor.py`, `onboarding.py` | 2,960 | `crates/aliaster-engine/src/{doctor,onboarding,verify}.rs` | **Simplify** into unified `doctor` health verifier, `init` config generator, and deadlock-free `WorkspaceVerifier` (`aliaster verify`). |
| `template/__init__.py`, `template/activation.py`, `template/connector.py`, `template/definition.py`, `template/deploy.py`, `template/fingerprint.py`, `template/host_schema.py`, `template/machine.py`, `template/mail_binding.py`, `template/orchestrator.py`, `template/policy_edit.py`, `template/prompt.py`, `template/runtime_gate.py`, `template/selection.py`, `template/states.py`, `template/data/grokbot/*.json` | 11,833 | `crates/aliaster-engine/src/verify.rs`, `crates/aliaster-mcp/src/gate.rs` | **Simplify (~11.8k lines -> ~700 lines Rust):** Replace 14-state `TemplateOrchestrator`, 5 fingerprints, and `.aliaster/src` git clone with 3-state `WorkspaceGate` (`UNVERIFIED`/`STALE_DRIFT`/`VERIFIED_OPEN`), single `workspace_digest`, and idempotent `aliaster verify` + `aliaster policy set`. |
| `mail_contract.py`, `mail_service.py`, `mail_status.py`, `mcp.py` | 1,424 | `crates/aliaster-mcp/src/{contract,stdio,http,server}.rs` | **Retain** frozen 4-tool catalog and `stdio` JSON-RPC 2.0 server; **add** `Streamable HTTP` (`axum` + Bearer auth). |
| `slctl/__init__.py`, `slctl/__main__.py`, `slctl/cli.py`, `slctl/gmail_cli.py`, `slctl/lifecycle_cli.py`, `slctl/outbox_cli.py`, `slctl/secrets_cli.py`, `mail_cli.py`, `skill_install.py`, `skills/aliaster/**` | 3,504 | `crates/aliaster-cli/src/{main,commands/*}.rs` | **Simplify** into single `aliaster` binary (`clap`) with `aliaster-mcp` argv[0] dispatch and compatibility aliases for `template` subcommands. |
| `_addy_client.py`, `addy_session.py`, `_cloudflare_email_client.py`, `cloudflare_email_session.py`, `graph.py`, `imap_smtp.py`, `himalaya.py` | 4,882 | *(Not ported in 1.0)* | **Drop** per D10 / R3 (experimental, unverified in live mailbox testing; trait interfaces preserved in `aliaster-core`). |
