# Aliaster Bot — Grok Bot template onboarding

Aliaster ships with a first-party **Aliaster Bot** Grok Bot template.
Initialization is the template flow: one confirmation deploys Aliaster,
collects secrets through host-encrypted controls, discovers the selected
AliasProvider account, generates configuration, proves effective
capabilities, and only then activates proven `mail.*` behavior.

This packaging does not make Grok Bot or MCP the product boundary. The
normative product remains the Identity Layer in
[`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md). Agents see only
Identity-level operations. Reverse aliases, vendor IDs, mailbox selectors,
OAuth profiles, tokens, and raw provider payloads never cross the Agent
boundary.

The frozen MCP catalog is still exactly four tools:
`mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, and
`mail.get_thread`. Discovery, doctor, and lifecycle activation are operator
commands, not Agent tools.

## Trust boundary (read before wiring)

- **Secrets never go in this repo, in tool arguments, or in prompts.** They
  are collected via encrypted inputs, stored in the host vault, and injected
  into discovery, strict doctor, and MCP process environments at launch only.
  They are never copied into generated `.env` or `identities.yaml`.
- `connector.json` is the **validated Aliaster-side host schema** (Slice 6).
  The Grok Bot vendor schema is not checked in; this file is the contract
  Aliaster implements: a **venv-local** `${WORKDIR}/.venv/bin/aliaster-mcp`
  command, `${secret:ENV}` / `${secret_file:ENV}` vault substitution, and no
  hardcoded operator domain or account. The connector ships **disabled**
  until audited Identity activation reaches `ACTIVE`.
- `onboarding.answers.example.json` is the versioned, secret-free answers
  shape: discovery selections, four-mode recipient policy, one Transport
  binding, and `state: CREATED`. Vault bindings store revisions, not secrets.
- Empty AliasProvider domain allowlists remain deny-all. The allowlist is
  derived only from confirmed discovery selections, never from this directory.

## Target template flow

The order is a product contract:

```text
confirm -> deploy -> provider -> encrypted key -> discover
        -> domain + alias + forwarding destination + Identity
        -> principal -> recipient mode
        -> match-forwarding | dedicated-outbound | skip
        -> generate (CREATED) -> strict doctor -> audited CREATED→ACTIVE
        -> enable only proven mail.* behavior
```

1. User confirms initialization. Nothing happens before confirmation.
2. The host fetches a **pinned** Aliaster ref (never `master`, `develop` or `main`), creates `.venv`,
   installs full-send extras, and writes a **disabled** venv-local MCP
   registration.
3. User chooses AliasProvider first (SimpleLogin recommended for full send).
4. The host collects that provider's API key/token through an **encrypted
   text** control and injects only that named env var.
5. `aliaster discover alias-provider --json` enumerates domains, public
   aliases, and forwarding destinations behind session facades. The user
   never retypes API-known values.
6. User selects domain, existing alias, forwarding destination, and stable
   Identity name from those lists. Free-text destination entry and silent
   provider-side rebinding are not fallback paths.
7. Principal, then **new-send recipient policy**, then the one Identity
   Transport. Recipient modes: `deny-new-send` (recommended default),
   confirmed `allow-all`, user-entered `allowlist`, user-entered `denylist`.
8. Transport choice (exactly one Mailbox/Transport per Identity):
   - **match-forwarding** — the Transport account proves it operates the
     selected provider forwarding destination.
   - **dedicated-outbound** — **replace** that one Transport with a separately
     proved sending account. Read/reply are available only if this same
     Transport can prove them. v1 never keeps a second inbound driver.
   - **Skip** — fresh setup stays `CREATED` with no tools; reconfiguration may
     retain one verified binding after a confirmed `deny-new-send` downgrade.
   Gmail is the reference default. Email domain never selects a Transport.
   Existing authorized-user JSON is an **encrypted file** control, injected as
   `GMAIL_OAUTH_TOKEN_PATH`.
9. Generation writes secret-free `identities.yaml` with `state: CREATED` plus
   non-secret runtime config. Secrets stay in the vault.
10. Strict `aliaster doctor --profile grokbot --json` runs in the exact launch
    environment. Only a non-blocking result may begin activation.
11. Trusted onboarding calls `IdentityRegistry.transition(CREATED, ACTIVE)`
    with actor, reason, and config fingerprint. Hand-editing YAML to `ACTIVE`
    is not the template path.
12. Final verification then enables only the proved READ/REPLY/SEND subset.

SimpleLogin + Gmail is the default full-send composition. addy.io is
`read-only`/`reply-only`; Cloudflare Email Routing is inbound-only. Neither
is a full-send alternative.

A provider **forwarding destination** is not a MailTransport. Match,
dedicated replacement, and skip all persist **one** Identity Transport.
Dual-Transport dispatch is deferred post-v1.

## Policy model

Architecture/Policy review (2026-09-06) **approves** named `allow-all` and
`denylist`, the existing-thread reply exception, activation/decision audit,
and fail-closed migration from legacy `policy.allowlist`. See
[`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) §5.1 and
[`docs/PLAN_REVIEW.md`](../../docs/PLAN_REVIEW.md).

| Mode | Operator meaning |
|---|---|
| `deny-new-send` | Default. Receive/reply; every proactive `send_mail` is denied. |
| `allow-all` | High-risk opt-in. Requires a **separate** confirmation. Not `*`. |
| `allowlist` | User-entered emails/domains only. Empty is invalid. |
| `denylist` | User-entered block list; every unlisted recipient is allowed. Empty is invalid. |

`mail.reply_thread` to the verified existing counterpart is outside this
new-send filter. Future CC/BCC addresses are not. Agents never see list
contents, reverse aliases, or which private rule matched.

## Files

- `connector.json` — deployable Aliaster-side host schema: venv-local MCP
  command, encrypted-text and encrypted-file vault syntax, disabled until
  `ACTIVE`, no hardcoded operator domain/account.
- `onboarding.answers.example.json` — versioned secret-free answers for
  `aliaster init --from-answers` / template generation. Documentation
  fixtures only (`aliases.example`, `shop@aliases.example`,
  `owner@example.net`). Identities are `CREATED`.

Host CLI (venv-local after deploy):

```text
aliaster template definition --json
aliaster template confirm
aliaster template deploy --pin-kind commit --pin-ref <40-or-64-hex-sha>
aliaster template confirm-and-deploy --pin-kind tag --pin-ref <release-tag>
aliaster template select-provider …
aliaster template bind-provider-secret   # secret from process env, never --api-key
aliaster discover alias-provider --provider simplelogin --json
aliaster template select-binding / select-principal / select-recipient-policy
aliaster template select-mail-binding
aliaster template generate-config
aliaster template add-identity --name personal --alias personal@aliases.example
aliaster template apply-policy --mode allow-all --allow-all-confirmed
aliaster doctor --profile grokbot --target-state ACTIVE --json
aliaster template reprove-binding
aliaster template preflight / activate-identity / finalize
aliaster template install-mcp --target /path/to/mcp.json
```

`confirm-and-deploy` / `deploy` require a reviewed commit SHA or tag. `main`,
`master`, and `HEAD` are rejected. Match-forwarding persists only after the
Transport probe proves `users.getProfile` equals the forwarding destination
(`GMAIL_OAUTH_TOKEN_PATH` is an uploaded authorized-user token file, obtainable
through the local `aliaster gmail authorize` command). After ACTIVE, adding
another Identity, rotating the Transport credential, or changing a pin is a
**full re-gate**, not `edit-policy`. The sanctioned sequence is:

```text
aliaster template reprove-binding   # required after pin or credential change;
                                    # optional after add-identity alone
aliaster template preflight
aliaster template activate-identity
aliaster template finalize
```

`add-identity` and `apply-policy` rewrite `identities.yaml` (YAML stays
`CREATED`). `activate-identity` records a new CREATED→ACTIVE whose config
fingerprint becomes the finalize/runtime reference; a prior
`policy_revalidation` from `edit-policy` does not block that path. See
[`docs/GROKBOT_TEMPLATE.md`](../../docs/GROKBOT_TEMPLATE.md) re-gate.
`install-mcp` merges the workspace Cursor registration (venv-local
`aliaster-mcp`, no secrets, `disabled` until ACTIVE) into a target file. It
does not write `~/.cursor/mcp.json` unless that path is the target. Cursor
launches with only `ALIASTER_*`; `aliaster-mcp` resolves SimpleLogin/Gmail
credentials from registration `credential_files` or, for Transport path
credentials only, scoped well-known mode-0600 files under
`$XDG_CONFIG_HOME/aliaster` (see [`docs/MCP.md`](../../docs/MCP.md)).
SimpleLogin keys must be pointed at per workspace (`SIMPLELOGIN_API_KEY_FILE`
or registration). Gmail account proof is cached at reprove/finalize so MCP
startup does not call the network.

## Troubleshooting and re-gating

Repair is always explicit. The template must not silently compensate for a
failed step.

### Secrets

**Never paste** a token, API key, OAuth JSON, or refresh token into chat,
answers JSON, YAML, command arguments, or logs. Re-submit the credential
through the host encrypted control. The same named vault binding is injected
into discovery, strict doctor, and MCP; do not copy it into `.env`.

If doctor reports a missing or unreadable Gmail token, replace the encrypted
file. First-time local authorization uses `aliaster gmail authorize`. Details are in
[`docs/GMAIL.md`](../../docs/GMAIL.md). The host's encrypted upload receives an already-authorized file.
The host's own authorization callback and refresh-cache mount still need to be implemented and accepted separately.

### Discovery and destinations

**Never type** an API-known domain, alias, or forwarding destination as
free text. Re-run `aliaster discover alias-provider`. If the destination is
missing, disabled, or unverified, configure it in the AliasProvider and
rediscover. Setup stops when no usable destination exists; it does not fall
back to a typed email.

Do not silently rebind an existing alias to a different destination.

### Policy

**Never silently** weaken recipient policy, grants, or Identity `send_mode`.
`allow-all` requires a dedicated confirmation and a durable audit event.
Empty allowlist/denylist is a configuration error, not allow-all. Skip or
capability loss that removes SEND requires an explicit confirmed downgrade
to `deny-new-send`.

### Transport and mailbox binding

**Never select a Transport that cannot prove the mailbox binding.** Email
domain does not imply Gmail. Match-forwarding must prove the account operates
the selected forwarding destination. Dedicated-outbound must prove the
separately selected sending address **and** AliasProvider sender
compatibility. If the preferred path lacks credentials, offer repair first;
an already-configured dedicated profile is a warned, acknowledged
replacement of the **one** Transport, never a copied token and never a
second driver.

The default Graph proof queries the actual runtime account's
[`mail` profile](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0)
and reads a [minimal message list](https://learn.microsoft.com/en-us/graph/api/user-list-messages?view=graph-rest-1.0)
from the same mailbox. In addition to the
intended mail permissions, the token needs permission to read that user's
profile (`User.Read` for its own delegated account; application access needs
`User.Read.All`). Configure `ALIASTER_GRAPH_ACCOUNT_MAP` when the template's
selector differs from the Graph user ID or principal name; `me` requires a
delegated token. Generic IMAP+SMTP and Himalaya remain usable as bounded
drivers, but their default template probes cannot establish a server-proved
public account address, so the production template gate rejects those
bindings without an explicit verified integration probe. A configured
address, successful login, or fake flag does not supply that proof.

### Re-gating

There are two supported repair paths. Do not mix them, and do not
hand-edit `state.json` or `cases.db`.

**Full re-gate** — required after `add-identity`, Transport credential
rotation (same path, new file bytes), pin/version change, or any of those
together. Exact sequence:

```text
aliaster template reprove-binding --workspace <bot>
aliaster template preflight --workspace <bot>
aliaster template activate-identity --workspace <bot>
aliaster template finalize --workspace <bot>
aliaster template install-mcp --workspace <bot> --target ~/.cursor/mcp.json
```

`reprove-binding` is required after a pin/version change or a Transport
credential rotation. After `add-identity` alone (same mailbox, account, and
recipient policy) it is optional; if you run it, sanctioned extra Identities
already stored in selections are accepted. YAML or Registry extras that are
not in stored selections still fail closed. MCP stays disabled until
`finalize`. `activate-identity` is a new activation root: finalize and the
runtime gate accept its current config fingerprint even when an older
`activation_config_fingerprint` / `policy_revalidation` from `edit-policy`
is still on disk.

**Policy-only re-gate** (`aliaster template edit-policy`) applies when only
principal grants, `new_send_recipients` mode/lists, or quota change, and the
provider, alias, forwarding destination, vault revisions, one Transport
binding, deployed version, and proof fingerprints are unchanged. Stage the
candidate, confirm `allow-all` or Skip-induced downgrade, disable affected
tools, re-run strict doctor, then atomically install or restore the last
valid policy. It is not a recovery path after add-identity or credential
rotation.

Local command example (the operator chooses the domain and the workspace path):

```bash
aliaster template edit-policy --workspace /absolute/path/to/bot \
  --mode allowlist --domains example.org --daily-quota 3 --json
```

Use the same vault-injection environment as preflight. `--principal` can change the authorized principal.
`--daily-quota 0` explicitly forbids sending. Omitting that parameter keeps the previous quota. Switching to `allow-all`
requires `--allow-all-confirmed` as well. The policy transaction reuses an account proof that is still valid. It does not ask the
mailbox or the AliasProvider again. On success it writes a separate `policy_revalidation` audit and keeps the most recent
full `activate-identity` CREATED→ACTIVE fingerprint. MCP for the same principal re-checks and loads the new configuration before a call. A principal change
requires a restart. `apply-policy` keeps its staged-update behavior. After a change, preflight, activation, and finalize are still required.

If doctor, file install, or the audit write fails, the previous configuration is restored. A `.aliaster/policy-edit.pending` left by an abnormal process exit
blocks MCP startup and calls. Check the configuration and the SQLite
audit and finish recovery. Do not delete only the marker and keep using it.

Changing provider, alias, destination, matched/dedicated/skip choice,
Transport selector/credential, deployed version, or lifecycle is **not**
policy-only. Re-run discovery and/or the Transport account probe and the
full gate. Changing a binding on an ACTIVE Identity requires an audited
disable / reconfigure / reactivate path; it is never mutated in place while
Agent-usable.

A config-fingerprint change invalidates a prior health result. MCP stays
disabled until the gate passes again.

### Pin upgrade (ACTIVE)

A pin change is not policy-only. After

```text
aliaster template deploy --workspace <bot> --pin-kind commit --pin-ref <sha>
```

the state stays ACTIVE, MCP is disabled, and doctor/preflight fail on
`binding.probe_fingerprint` / `stale_probe_fingerprint`. Re-prove the same
binding, then re-gate:

```text
aliaster template reprove-binding --workspace <bot>
aliaster template preflight --workspace <bot>
aliaster template activate-identity --workspace <bot>
aliaster template finalize --workspace <bot>
aliaster template install-mcp --workspace <bot> --target ~/.cursor/mcp.json
```

If the live alias, forwarding destination, Transport account, or recipient
policy changed, `reprove-binding` fails closed. Do not hand-edit
`state.json`. Rollback is the same sequence with the previous commit/tag.
Template MCP reads the final ACTIVE state, the registration switch, the health
and configuration fingerprints, the credential seed, the binding, and the activation audit at startup, when listing tools, and on every call. Dynamic registration carries the selected `ALIASTER_AGENT`
and `ALIASTER_TEMPLATE_WORKSPACE`. Turning an Identity ACTIVE by itself, hand-editing the registration switch,
or replacing the token cannot bypass acceptance. After a temporary final-verification failure it stays disabled. After the
same credentials and configuration are restored, `aliaster template finalize` can be run again.

## Current substrate (Slices 1–6)

- Slice 1: confirmation-triggered pinned deploy, `.venv`, disabled
  venv-local MCP registration, ordered phases, fingerprint invalidation.
- Slice 2: provider-first encrypted secret handoff; process-env injection;
  secret-free `answers.json`.
- Slice 3: provider discovery behind session facades; token-only Cloudflare
  bootstrap; no free-text destination fallback.
- Slice 4a: discovery selection, four-mode recipient Policy, fail-closed
  legacy migration, policy-only re-gate.
- Slice 4b: match-forwarding / dedicated replacement / Skip; one Transport;
  `CREATED` generation.
- Slice 4c: catalog-driven MCP/runtime Transport wiring.
- Slice 5a: strict `doctor --profile grokbot`.
- Slice 5b: audited Registry `CREATED → ACTIVE`, provenance, final
  verification.
- Slice 6: this host schema, answers example, operator docs.

Local doubles: `ALIASTER_GMAIL_FAKE=1` is tests/local only and is never set
by the production template.
