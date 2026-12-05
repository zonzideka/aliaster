# Plan Review — Identity-first reset (2026-08-24)

## Decision

The product definition is now:

> **Identity-aware Mail Agent Infrastructure**

The core object is `Identity`, not `Mailbox`, Mail CLI, Mail MCP, Gmail,
SimpleLogin, or Himalaya. The system lets an Agent act as a stable logical
Identity while policy, alias routing, mailbox selection, transport, lifecycle,
and vendor details remain inside the infrastructure.

This is a refinement of the safety boundary established by PRs #5–#13, not a
request to discard the shipped code. Those modules are the first substrate and
drivers. They must no longer be presented as the complete domain model.

The normative architecture is [`ARCHITECTURE.md`](./ARCHITECTURE.md).

## Product boundary

```text
Agent
  → Policy Gateway (READ / REPLY / SEND, new-send recipient mode, quota, fail-closed)
  → Identity Registry + Identity Policy + Lifecycle
       ├─ AliasProvider drivers
       └─ MailTransport drivers
```

An Agent calls an identity-level operation:

```text
send(identity="shopping.amazon", to="support@amazon.com", ...)
```

It does not select or receive a reverse alias, `alias_id`, `contact_id`,
`mailbox_id`, provider account, OAuth profile, AliasProvider, or MailTransport.
Ambiguous Identity/thread resolution fails closed. Every send/reply passes
Identity Policy before external side effects.

The existing `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, and
`mail.get_thread` names may remain as compatibility ingress spellings. Their
semantics are Identity operations. Their MCP registration is optional and is
not the product.

## Product non-goals

- Do not build another Himalaya/email-mcp/mcp-email-server-class Mail CLI or
  generic Mail MCP.
- Do not expose provider administration or routing details to an Agent.
- Do not make Gmail, SimpleLogin, addy.io, Cloudflare, Spark, Himalaya, SMTP,
  IMAP, or MCP the top-level domain.
- Do not infer authorization from message content.
- Do not broaden provider support with `if provider == ...` branches.
- Do not auto-provision, rotate, disable, or delete Identities from arbitrary
  email text.

## Locked domain model

```text
Identity
  ├─ Alias
  ├─ Correspondent
  ├─ Policy
  ├─ Mailbox
  └─ Transport
```

An Identity is a stable service aggregate with lifecycle state. Provider IDs
and credentials belong to internal bindings. The
`Identity × Correspondent` relationship owns any provider-private route (for
example, a SimpleLogin reverse alias).

v1 keeps **one Mailbox and one MailTransport per Identity**. A provider
forwarding destination is not a Transport. Dual inbound/outbound drivers are a
deferred post-v1 redesign; see [`ARCHITECTURE.md`](./ARCHITECTURE.md) §3.3.

Lifecycle vocabulary:

```text
CREATED → ACTIVE → COMPROMISED → DISABLED → ROTATED → RETIRED
```

All transitions are explicit and audited. Irreversible provider operations are
administrative actions with durable audit records.

## Capability model

Alias providers expose traits rather than provider-name conditionals:

```text
CREATE_ALIAS
DELETE_ALIAS
DISABLE_ALIAS
CUSTOM_DOMAIN
FORWARD_INBOUND
REPLY_AS_ALIAS
INITIATE_AS_ALIAS
CONTACT_ISOLATION
CORRESPONDENT_ADDRESS
```

SimpleLogin and addy.io are expected to satisfy fuller outbound-identity
profiles, subject to account/plan verification. Cloudflare Email Routing is
approximately an inbound-alias provider: it does not supply an
Identity×Correspondent reverse route and cannot alone satisfy reply/initiate
requirements.

Mail transports likewise advertise traits:

```text
READ_MESSAGES
SEARCH_MESSAGES
SEND_MESSAGE
REPLY_THREAD
NATIVE_THREAD_REF
SET_MESSAGE_ID
RECONCILE_MESSAGE_ID
ATTACHMENTS
```

The complete matrices and internal interface sketches are in
[`ARCHITECTURE.md`](./ARCHITECTURE.md#6-capability-modeled-drivers).

## Keep/adapt map for shipped PRs #5–#13

| PR | Shipped asset | Keep | Adapt into Identity-first model |
|---|---|---|---|
| [#5](https://github.com/zonzideka/aliaster/pull/5) | Boundary/roadmap review | Agent never sees reverse alias; fail-closed config; internal adapters | Replace SimpleLogin+Gmail-centric product language with Registry/Policy/Lifecycle and driver capabilities |
| [#6](https://github.com/zonzideka/aliaster/pull/6) | Case/outbox `request_id` state machine | Persist intent, idempotency, `reconcile_required`, audit substrate | Bind operations to service-owned Identity/message/thread refs and lifecycle/policy decisions; hide raw transport IDs |
| [#7](https://github.com/zonzideka/aliaster/pull/7) | `GmailAdapter` and `MailTransport` seam | First concrete MailTransport driver, fake client, mailbox validation, reconcile marker | Extract capability reporting and service-owned receipts; remove Gmail assumptions from the generic interface |
| [#8](https://github.com/zonzideka/aliaster/pull/8) | Native `reply_thread` | Native thread reply, identity mismatch failure, no unnecessary contact creation | Resolve through Registry and require REPLY + Identity Policy + transport capabilities |
| [#9](https://github.com/zonzideka/aliaster/pull/9) | `send_mail` orchestration | Safe vertical slice, internal `SlctlSession`, outbox, Agent-safe result shape | Replace direct SimpleLogin assumptions with AliasProvider route binding; make returned refs service-owned |
| [#10](https://github.com/zonzideka/aliaster/pull/10) | `get_thread` / `search_mail` | Read normalization, redaction, no SimpleLogin writes | Scope reads by Identity and READ grant; resolve transport by capabilities; fail on ambiguity |
| [#11](https://github.com/zonzideka/aliaster/pull/11) | Grants, allowlist, quota | Fail-closed enforcement and durable quota ledger | Promote to Policy Gateway; enforce READ independently; add per-Identity send mode, lifecycle, and provisioning policy |
| [#12](https://github.com/zonzideka/aliaster/pull/12) | Four-tool stdio MCP | Small high-level Agent surface and no `sl_*`/`prepare_send` tools | Treat MCP as optional ingress; names map to Identity semantics and never expose driver selection |
| [#13](https://github.com/zonzideka/aliaster/pull/13) | `SimpleLoginClient` internalization | `SlctlSession` as the only write facade and import hygiene | Wrap it as the first AliasProvider driver with capability discovery; keep vendor IDs inside the driver |

### Current assets that remain first

- `GmailAdapter` remains the first concrete MailTransport driver.
  `LiveGmailClient` is the live Gmail API client behind that adapter (fail-closed
  factory; Fake only when explicitly requested). Gmail is not the product.
- `SlctlSession` remains the first concrete AliasProvider control facade.
- Case/outbox remains the durability and reconciliation substrate.
- Existing YAML remains a compatibility/bootstrap source for the Registry.
  Lifecycle overlay (state/version/link) is persisted next to Case/outbox.

This plan does not replace those assets with Himalaya or Spark.

## Gaps vs current `master`

M1 (Identity Registry + lifecycle), M2 (AliasProvider capability
traits), M3 (MailTransport driver interface), M4 (Policy Gateway /
`send_mode`), M5 (auto-provision), and M6 addy.io / Cloudflare
AliasProvider drivers are implemented.
Remaining gaps:

1. ~~a persistent Identity Registry with stable service IDs and lifecycle~~ **landed (M1)**
2. Correspondent *routes* (Identity×Correspondent provider-private reverse
   addresses) — YAML may list correspondent addresses; `bind_correspondent`
   exists on AliasProvider; M5 auto-provision binds a correspondent when
   the operator supplies one. Only SimpleLogin implements the reverse-alias
   route; addy/CF leave that capability off.
3. ~~capability-reporting AliasProvider drivers~~ **landed (M2 + M6)**
   (SimpleLogin + real addy.io / Cloudflare Email Routing drivers;
   honest capability sets, not placeholders)
4. ~~a capability-complete generic MailTransport contract~~ **landed (M3)**
   (GmailAdapter is the reference driver; Himalaya bounded spike landed —
   honest capabilities, not default)
5. ~~service-owned opaque message/thread references throughout Agent payloads~~
   **landed (M3 leftover)**
6. ~~Identity-specific reply/new-thread policy enforcement~~ **landed (M4)**
   (`send_mode` is a Policy Gateway decision). Registration auto-provision
   landed in M5.
7. ~~independent READ enforcement at the same gateway as REPLY/SEND~~
   **landed (M4)** (library `get_thread` / `search_mail` consult the gateway
   when `agent` is present; MCP always passes the principal).

Documentation must not claim Graph / IMAP+SMTP MailTransport or a full
Himalaya client are implemented. Those remain leftover after M6.

## M1 status (this slice)

Landed:

- `IdentityRegistry` aggregate: service-owned `identity_id`, logical name,
  alias, correspondents, `send_mode`, mailbox/transport/alias_provider
  bindings, private `bindings:` refs, lifecycle `state`, `version`.
- YAML bootstrap via `identities.yaml` (extended schema; unknown fields and
  secrets fail closed). `identities.example.yaml` is never a runtime fallback.
- Typed resolution: `identity_not_found`, `identity_ambiguous`,
  `identity_unusable`. Ambiguous name/alias candidates fail closed.
- Audited lifecycle transitions (actor + reason required). SQLite overlay
  in the Case store (`identity_state` / `identity_events`).
- Product `send_mail` / `reply_thread` / `get_thread` / `search_mail` resolve
  through the Registry. Non-ACTIVE Identities are not usable. Case/outbox
  rows store `identity_id` internally; Agent views omit it.
- Frozen four-tool MCP catalog, Live Gmail factory, and `SlctlSession` writes
  are unchanged.

**M6 addy.io / Cloudflare AliasProvider drivers landed (see M6 status).
Remaining leftover is Graph / IMAP+SMTP and a full Himalaya client.**

## M2 status (this slice)

Landed:

- `AliasCapability` vocabulary and `AliasProvider` Protocol
  (`create_alias` / `disable_alias` / `delete_alias` / `bind_correspondent`).
- `SimpleLoginAliasProvider` wraps `SlctlSession`; SimpleLogin writes still
  go only through the session. `SimpleLoginClient` is not an Agent API.
- addy.io and Cloudflare Email Routing are real drivers with honest
  `capabilities()` (not placeholders). Cloudflare is inbound-only (no
  `CORRESPONDENT_ADDRESS`, `REPLY_AS_ALIAS`, or `INITIATE_AS_ALIAS`).
  addy.io has create/disable/delete/forward/reply-as-alias but **not**
  `INITIATE_AS_ALIAS` / `CORRESPONDENT_ADDRESS` / `CONTACT_ISOLATION`
  (no vendor-stored reverse-alias equivalent). Missing creds fail closed
  at the session facade before writes.
- Internal `InternalAliasRef` / `InternalRoute` hide reverse aliases, alias
  ids, and contact ids. They cannot be serialized as Agent payloads.
- Registry/Policy select by required capability set. ACTIVE requires the
  capabilities implied by `send_mode`. Unsupported ops raise
  `unsupported_alias_capability` before any provider write.
- Optional YAML `alias_providers:` maps selectors to drivers (`simplelogin` /
  `addy` / `cloudflare`). Secrets and unknown fields fail closed. Missing
  section keeps today's SimpleLogin default.
- Provider `disable_alias` is lifecycle-aware (DISABLED / COMPROMISED). CLI
  `identity transition` resolves the catalog driver and injects it (with
  `SlctlSession` when `DISABLE_ALIAS` is advertised). Required disable is
  fail-closed: COMPROMISED/DISABLED is not persisted if disable fails or
  the driver is missing. Disable runs before persist; retry is safe because
  SimpleLogin `toggle_alias(enabled=False)` is idempotent. Provider delete
  is still not automatic on RETIRED.

Leftover (not this slice):

- ~~Real addy.io and Cloudflare Email Routing drivers~~ **landed (M6)**
- ~~Himalaya MailTransport (optional stub landed in M3; no client)~~
  **bounded spike landed** (see [Himalaya spike status](#himalaya-spike-status-this-slice))
- Spark (rejected)
- ~~Opaque service-owned message/thread refs in Agent payloads~~ **landed**
- Disable-then-persist ordering: if disable succeeds and the SQLite
  persist/audit later fails, the vendor alias may already be off while
  Registry still shows the prior state until the operator retries
  (idempotent). Provider delete is still not automatic on RETIRED.

## M3 status (this slice)

Landed:

- `TransportCapability` vocabulary and `MailTransport` Protocol
  (`capabilities` / `send` / `reply` / `get_thread` / `search` /
  `find_by_rfc_message_id` / `reconcile`). Product paths type against
  the Protocol. Registry/Policy select by required capability set,
  never `if transport == "gmail"`.
- `GmailAdapter` is the reference driver (no behavior regression).
  `LiveGmailClient` remains driver plumbing behind it. Fake is still
  test/local only. Send/reply map `InternalReceipt` → compatibility
  `ProviderReceipt` (`message_id` / `thread_id` names).
- Optional YAML `transports:` maps selectors to drivers (`gmail` /
  `himalaya`). Secrets and unknown fields/drivers fail closed. Missing
  section keeps today's Gmail default. A selector that spells `himalaya`
  resolves to Himalaya even without a catalog (never silent Gmail
  inheritance).
- `HimalayaTransport` is the optional bounded-spike driver (Fake client
  for Protocol send/read/search; live CLI for read/search JSON). It does
  not replace `GmailAdapter`. Graph and IMAP/SMTP are later leftover (M6).
- Registry `Identity.transport` binding resolves through the catalog.
  Unknown catalog selector fail-closed. ACTIVE requires transport
  capabilities implied by `send_mode`. Gateway checks transport
  capabilities before AliasProvider/MailTransport side effects.
- Frozen four-tool MCP catalog, `SlctlSession` writes, and no reverse
  alias leaks are unchanged. `identities.example.yaml` is never a
  runtime fallback.

Leftover (not this slice):

- ~~Real Himalaya client (bounded spike only; stub is not that spike)~~
  **bounded spike landed** (see [Himalaya spike status](#himalaya-spike-status-this-slice))
- Graph / IMAP+SMTP MailTransport drivers
- Full Himalaya client (IMAP/SMTP / Graph / JMAP backends)
- Spark (rejected)
- ~~Opaque service-owned message/thread refs in Agent payloads~~
  **landed (see M3 leftover status)**
- First-time OAuth, on-disk token refresh, and multi-account `me`

**Opaque service-owned message/thread refs landed.** Himalaya bounded
spike landed. Additional drivers (Graph / IMAP+SMTP, full Himalaya
client) are M6.

## M3 leftover status (opaque refs)

Landed:

- Service-owned opaque handles `mid_<32 hex>` (message) and `tid_<32 hex>`
  (thread). Field names `message_id` / `thread_id` stay as compatibility
  spellings; values are never Gmail ids, FakeGmail `gmsg-`/`gth-` ids, or
  RFC Message-IDs.
- Bidirectional SQLite map `mail_refs` in the Case store
  (`service_ref` PK; unique `(kind, provider, provider_id, mailbox_account)`).
  Missing, unknown, malformed, or ambiguous refs fail closed
  (`invalid_mail_ref` / `mail_ref_not_found` / `mail_ref_ambiguous`).
  Agent input does not accept raw provider ids.
- `send_mail` / `reply_thread` persist the map from `ProviderReceipt` and
  return opaque refs. `search_mail` / `get_thread` mint-or-reuse on read
  and accept opaque thread refs. MCP schemas describe the same contract.
  Four-tool catalog is unchanged.
- Provider receipts stay on the outbox (`provider_message_id` /
  `provider_thread_id`) and Case `gmail_thread_id`. Reconcile still uses
  the persisted RFC Message-ID marker (MailTransport).

Leftover (not this slice):

- ~~Real Himalaya client (bounded spike only; stub is not that spike)~~
  **bounded spike landed** (see [Himalaya spike status](#himalaya-spike-status-this-slice))
- Graph / IMAP+SMTP MailTransport drivers
- Full Himalaya client (IMAP/SMTP / Graph / JMAP backends)
- Spark (rejected)
- ~~Real addy.io and Cloudflare Email Routing drivers~~ **landed (M6)**
- First-time OAuth, on-disk token refresh, and multi-account `me`

## Himalaya spike status (this slice)

Landed:

- Optional `HimalayaTransport` against the existing MailTransport Protocol
  and conformance tests. Catalog `transports:` may select `himalaya`;
  unknown/misconfigured fail closed. Himalaya is **not** the default
  (missing catalog / missing selector still uses Live Gmail).
- Honest `capabilities()`:
  - Catalog / Fake: `READ_MESSAGES`, `SEARCH_MESSAGES`, `SEND_MESSAGE`,
    `ATTACHMENTS` (`HIMALAYA_AVAILABLE` == `HIMALAYA_PROFILE`).
  - Live CLI subprocess: `READ_MESSAGES`, `SEARCH_MESSAGES`,
    `ATTACHMENTS` only. Send is fail-closed before the CLI runs (no typed
    `{message_id, thread_id}` receipt — PR #16).
  - Unconfigured instance (no client): empty set; every Protocol op fails
    closed.
- Unclaimed (`△`, fail closed before side effects): `REPLY_THREAD`,
  `NATIVE_THREAD_REF`, `SET_MESSAGE_ID`, `RECONCILE_MESSAGE_ID`. Product
  Gateway already requires those flags for SEND/REPLY, so Agent send/reply
  never use Himalaya. `allow` / `reply-only` / `new-thread` still need at
  least one unclaimed flag, so those Himalaya Identities cannot become
  ACTIVE. `send_mode: read-only` needs READ + SEARCH only, so a
  Himalaya-bound Identity **can** become ACTIVE and Agent/MCP
  `get_thread` / `search_mail` work. Gateway still denies SEND/REPLY for
  `read-only` before quota consume. Mailbox `provider` must be `himalaya`
  (fail closed on mismatch, same as Gmail requiring `gmail`).
- Fake client implements Protocol send/get_thread/search with typed
  receipts (`hmsg-` / `hth-` provider ids stay internal; Agent payloads
  remain `mid_` / `tid_`). Live CLI maps v2.1.x Gmail REST JSON
  (kebab-case / nested headers) and uses argument arrays + explicit
  `--config` (no discovery, no `shell=True`).
- Agent/MCP do not branch on transport name. Four `mail.*` tools.
  `SlctlSession` writes. No reverse-alias leaks.
  `identities.example.yaml` is never a runtime fallback. Config via
  YAML `driver:` + env only (no hardcoded accounts/domains/mailbox emails).

Leftover (not this spike):

- Full Himalaya client (IMAP/SMTP, Graph, JMAP, Maildir backends)
- Native Graph / IMAP+SMTP MailTransport drivers
- Claiming the `△` flags (explicit Gmail `threadId`, deterministic
  Message-ID injection, typed send/reply receipts)
- Making Himalaya the default transport
- ~~Real addy.io / Cloudflare AliasProvider drivers~~ **landed (M6)**
- Spark (rejected)

See [`HIMALAYA.md`](./HIMALAYA.md).

## M4 status (this slice)

Landed:

- `PolicyGateway` (`aliaster.gateway`) is the trusted ingress for
  READ / REPLY / SEND plus Identity `send_mode`. It wraps the existing
  P2 `EnforcedSendPolicy` (grants, allowlist, UTC quota) and does not
  reimplement or weaken it. send_mode denials happen *before* quota
  consume.
- Validated enum: `reply-only | new-thread | allow | read-only`. Missing/empty
  defaults to `allow`. Unknown/ambiguous mode fails closed (no silent
  fallback to another mode, Identity, or mailbox).
- Outbound path table (how Identity sends, given bindings + capabilities):

  | send_mode | `send_mail` (new thread) | `reply_thread` (existing) | outbound path | create contact |
  |---|---|---|---|---|
  | `reply-only` | deny | allow | native-reply | no |
  | `new-thread` | allow | deny | reverse-alias | yes (if required) |
  | `allow` (default) | allow | allow | reverse-alias / native-reply | send yes / reply no |
  | `read-only` | deny | deny | — | no |
  | unknown | deny | deny | — | — |

- New outbound that needs a reverse alias requires
  `INITIATE_AS_ALIAS` + `CORRESPONDENT_ADDRESS`. Existing-thread reply
  uses native transport reply and does not create a contact.
  Cloudflare-style inbound-only capabilities fail closed for send/reply.
- Product `send_mail` / `reply_thread` / `prepare_send` / `execute_outbound`
  consult the gateway before AliasProvider or MailTransport effects.
  `get_thread` / `search_mail` enforce READ at the same gateway when
  `agent` is present (MCP always supplies it). Four-tool MCP catalog is
  unchanged. Agent payloads still omit reverse alias / alias_id / vendor
  ids / mailbox selectors.

Leftover (not this slice):

- ~~Real addy.io and Cloudflare Email Routing drivers~~ **landed (M6)**
- ~~Himalaya MailTransport (optional stub landed in M3; no client)~~
  **bounded spike landed** (see [Himalaya spike status](#himalaya-spike-status-this-slice))
- Spark (rejected)
- ~~Opaque service-owned message/thread refs in Agent payloads~~ **landed**

**M6 addy.io / Cloudflare AliasProvider drivers landed.** Graph / IMAP+SMTP
and a full Himalaya client remain leftover. A fifth MCP tool remains out
of scope.

### Lifecycle transitions

| From | To | Notes |
|---|---|---|
| CREATED | ACTIVE | Requires alias + mailbox bindings |
| CREATED | RETIRED | Abandon before activation |
| ACTIVE | COMPROMISED | Suspected exposure; Agent use fails closed; `disable_alias` required when advertised |
| ACTIVE | DISABLED | Operator disable without compromise; same alias-disable rule |
| COMPROMISED | ACTIVE | Recovery (false alarm) |
| COMPROMISED | DISABLED | Incident path; `disable_alias` again (idempotent) |
| DISABLED | ACTIVE | Recovery / re-enable |
| DISABLED | ROTATED | Replacement bindings; logical name stays |
| ROTATED | RETIRED | Terminal for Agent use |

`RETIRED → *` is forbidden. Provider-side alias delete is not performed here.

## Roadmap

### M1 — Identity Registry and lifecycle

**Status: landed** (see [M1 status](#m1-status-this-slice) above). The bullets
below are the original acceptance list.

Build the domain before adding providers.

- Define service-owned `IdentityId`, logical name, aliases, correspondents,
  policy reference, mailbox binding, transport binding, lifecycle state, and
  version.
- Persist provider refs in private binding records.
- Implement unique resolution and typed `not_found`, `ambiguous`, and
  `unusable` failures.
- Implement audited lifecycle transitions:
  CREATED → ACTIVE → COMPROMISED → DISABLED → ROTATED → RETIRED.
- Import current YAML as a compatibility/bootstrap path; never make the example
  file a runtime fallback.
- Attach Case/outbox operations to Registry Identity IDs.

Acceptance:

- duplicate logical/alias candidates fail closed;
- no Agent serialization contains internal binding IDs;
- ACTIVE requires all policy-required capabilities;
- every transition records actor, reason, old/new state, and affected binding.

### M2 — AliasProvider capability traits

**Status: landed** (see [M2 status](#m2-status-this-slice) above). The bullets
below are the original acceptance list.

- Define `AliasProvider` and `AliasCapability`.
- Wrap `SlctlSession` as the first driver; all SimpleLogin writes continue
  through it.
- Move alias/contact/reverse-alias vocabulary behind internal refs.
- Validate capabilities per configured account/plan before state becomes
  ACTIVE.
- Add provider conformance tests independent of provider name.
- Model Cloudflare Email Routing as inbound-only unless a separate compatible
  outbound mechanism is explicitly composed.

Acceptance:

- Registry/Policy code selects by required capability set;
- unsupported operations fail before provider writes;
- reverse aliases/correspondent addresses cannot be serialized to Agent
  payloads;
- provider delete/disable operations are audited and lifecycle-aware.

### M3 — MailTransport driver interface

**Status: landed** (see [M3 status](#m3-status-this-slice) above). The bullets
below are the original acceptance list.

- Extract capability reporting from the current `MailTransport` protocol.
- Adapt `GmailAdapter` as the reference driver without changing its role as the
  first concrete transport. The live Gmail API client (`LiveGmailClient`) is
  driver plumbing, not an Identity-layer milestone. First-time OAuth, on-disk
  token refresh, and multi-account `me` remain leftovers.
- Return internal receipts and map them to service-owned message/thread refs.
- Specify reply-thread, deterministic Message-ID, and reconciliation
  conformance tests.
- Keep Graph and IMAP/SMTP as later drivers.

Himalaya may receive a bounded optional-driver spike only against these tests.
PR [#16](https://github.com/zonzideka/aliaster/pull/16) reports useful
read/send behavior but important gaps in Gmail-native thread assignment,
deterministic Message-ID injection, and typed send/reply receipts. It does not
replace the Gmail reference driver or any Identity-layer milestone.

Acceptance:

- Agent and Registry code do not branch on transport name;
- required capabilities are checked before side effects;
- provider receipts/IDs remain private;
- ambiguous sends reconcile by a persisted service marker before any retry.

### M4 — Policy Gateway and Identity Policy

**Status: landed** (see [M4 status](#m4-status-this-slice) above). The bullets
below are the original acceptance list.

- Put READ, REPLY, and SEND checks at one trusted ingress boundary.
- Preserve current allowlist, per-principal UTC quota, and fail-closed defaults.
- Slice 4a: `policy.new_send_recipients.mode` is `deny-new-send` (default),
  confirmed `allow-all`, `allowlist`, or `denylist`. `*`, missing mode, empty
  denylist, and unconfirmed allow-all never mean allow-all. Legacy empty
  `policy.allowlist` migrates to `deny-new-send`; a non-empty legacy allowlist
  migrates to `allowlist` only. `reply_thread` to the verified counterpart
  stays outside the new-send filter; future CC/BCC addresses do not.
- Add per-Identity `reply-only | new-thread | allow | read-only` behavior.
- Include lifecycle and required driver capabilities in decisions.
- Exclude body, subject, attachments, and quoted content from authority inputs.
- Record a redacted, durable policy decision on each operation.

Acceptance:

- READ does not imply REPLY/SEND; REPLY does not imply SEND;
- every send/reply decision occurs before AliasProvider/MailTransport effects;
- missing policy or ambiguous Identity is a denial;
- prompt injection in email content cannot change grants or select bindings.

## Architecture/Policy review — new-send recipient modes (2026-09-06)

This review **approves** the named four-mode Policy model landed in Slice 4a
and documented in [`ARCHITECTURE.md`](./ARCHITECTURE.md) §5.1:

1. **Named `allow-all`.** Explicit high-risk opt-in. Represented only by
   `new_send_recipients.mode: allow-all` plus a separate
   `allow_all_confirmed: true` acknowledgement and a durable activation audit.
   `*`, a missing mode, an empty list, or any migration default cannot enable
   it.
2. **Named `denylist`.** Permit new sends except exact email/domain matches.
   Empty denylist is invalid and must not collapse to allow-all. A missed
   entry is an allow, so confirmation, audit, and quota remain mandatory.
3. **Existing-thread reply exception.** `reply_thread` to the verified
   counterpart bypasses the new-send filter. Future CC/BCC addresses do not
   inherit that exception.
4. **Audit.** Configuration activation and each send decision record principal,
   mode, config fingerprint, `allow-all` acknowledgement where applicable,
   decision, and timestamp. Agent-visible results stay policy-safe: no secrets,
   reverse aliases, vendor IDs, or full private list contents.
5. **Fail-closed legacy migration.** Non-empty legacy `policy.allowlist` →
   `mode: allowlist`. Missing/empty legacy allowlist → `deny-new-send` only.
   Legacy input never infers `allow-all` or `denylist`.

Template Identities are generated `CREATED` and become `ACTIVE` only through
an audited Registry gate (Slice 5b). Policy-only re-gating may restage
principal grants, recipient mode/lists, or quota when binding/proof
fingerprints are unchanged; provider, alias, destination, Transport, secret,
or version changes require the full gate.

## M5 status (this slice)

Landed:

- Internal `provision_identity` / `register_site` (not an MCP tool; frozen
  four `mail.*` tools unchanged). Operator CLI: `aliaster identity provision`.
- Policy knobs under `policy.provisioning`: `enabled`, `agents`, `mailbox`,
  `alias_domain`, optional `alias_provider` / `transport` / `send_mode` /
  `allowed_sites`. Missing section or `enabled: false` denies creation.
  Empty `agents` denies. Empty `allowed_sites` with `enabled: true` allows
  any registrable domain.
- Flow: normalize site → Registry lookup by provision_key / name /
  correspondent → unique ACTIVE reuse (attributed) → unique CREATED resume
  → miss: PolicyGateway.require_provision → persist CREATED (UNIQUE
  `provision_key`) → AliasProvider.create_alias (`CREATE_ALIAS`;
  `SlctlSession` for SimpleLogin) → optional bind_correspondent →
  CREATED→ACTIVE → Agent view `{identity, state, reused}`.
- Fail-closed: policy deny, missing mailbox/provider binding, unsupported
  capability, ambiguity, junk site/IP. No silent fallback. Never loads
  `identities.example.yaml`. Partial failure stays CREATED and is
  reconcilable; Non-ACTIVE still cannot send.
- Idempotency: unique `provision_key` (registrable domain) plus name/alias
  uniqueness. IntegrityError reloads the winner.
- Audit: `provision` / `provision_reuse` events with agent + reason.
  Agent payloads omit reverse alias, alias_id, vendor ids, mailbox
  selectors, and tokens.

Hotfix after Codex P1s on the landed M5 commit (do not treat as new
features):

- Registrable domain uses the bundled Public Suffix List
  (`publicsuffixlist`, ICANN + private suffixes, `accept_unknown=False`).
  Multi-tenant hosts such as `alice.github.io` vs `bob.github.io` get
  distinct `provision_key`s. A host that *is* a public suffix fails
  closed. No hand-maintained suffix/tenant table in code.
- SimpleLogin suffix pick is exact hostname equality after normalize
  (`@example.com` → `example.com`), never substring.
- SimpleLogin alias create matches `mailboxes.<name>.email` to the
  vendor mailbox email (exact). Index 0 is never used. That YAML `email`
  field is required for SL auto-provision; missing / unmatched /
  ambiguous bindings fail closed.
- New correspondent bind on ACTIVE reuse still goes through
  `PolicyGateway.require_provision`. Read-only ACTIVE reuse stays
  lookup-first.
- YAML load + SQLite overlay fail closed on alias / name /
  provision_key / identity_id collisions across sources. Same
  `identity_id` remains a lifecycle overlay, not a second Identity.
- Reusing a vendor alias requires `enabled: true`. Disabled SimpleLogin
  aliases are not activated.
- Reusing an existing enabled vendor alias also requires a unique exact
  match between `mailboxes.<name>.email` and the alias's SimpleLogin
  forwarding mailbox(es). Missing config, missing bindings, mismatch,
  or multiple/ambiguous mailboxes fail closed (never ACTIVE).

Leftover (not this slice):

- ~~Real addy.io and Cloudflare Email Routing drivers~~ **landed (M6)**
- ~~Himalaya MailTransport (optional stub landed in M3; no client)~~
  **bounded spike landed** (see [Himalaya spike status](#himalaya-spike-status-this-slice))
- Spark (rejected)
- ~~Opaque service-owned message/thread refs in Agent payloads~~ **landed**
- A fifth Agent/MCP tool for "register this site" (call `provision_identity`
  later if product wants Agent ingress; not in the frozen four)

**M6 addy.io / Cloudflare AliasProvider drivers landed.** Graph / IMAP+SMTP
and a full Himalaya client remain leftover. A fifth MCP tool remains out
of scope.

### M5 — Auto-provision policy for registration

**Status: landed** (see [M5 status](#m5-status-this-slice) above). The bullets
below are the original acceptance list.

Implement only after Registry, provider traits, transport traits, and policy
gates exist.

- Accept an explicit trusted intent such as `register_site(site=...)`.
- Normalize the site to a registrable domain.
- On a unique Registry hit, reuse the permitted ACTIVE Identity.
- On a miss, Identity Policy may create a deterministic per-domain Identity,
  alias, mailbox binding, transport binding, and initial audit record.
- Make retries idempotent.
- Leave failed/partial provisioning non-ACTIVE and reconcilable.

Acceptance:

- “register this site” cannot be triggered by untrusted email content alone;
- concurrent requests cannot create duplicate domain Identities;
- capability mismatch cannot produce an ACTIVE Identity;
- the Agent receives only the stable logical Identity name/result.

### M6 — Additional drivers and operational hardening

**Status: addy.io / Cloudflare AliasProvider landed** (see
[M6 status](#m6-status-this-slice) below). Graph / IMAP+SMTP and a full
Himalaya client remain leftover.

After the interfaces pass with the current SimpleLogin + Gmail composition:

- ~~evaluate addy.io and Cloudflare drivers against AliasProvider conformance~~
  **landed** (honest capability sets; session facades; no SL fallback);
- evaluate Graph or IMAP/SMTP transports against MailTransport conformance;
- ~~run the bounded Himalaya spike if it still reduces operational complexity~~
  **bounded spike landed** (optional driver; Gmail remains default; full
  Himalaya client / IMAP-SMTP / Graph leftover);
- add HTTP or other ingress only for a concrete host requirement;
- improve retention, reconciliation operations, and audit export.

## M6 status (this slice)

Landed:

- Real `AddyIoAliasProvider` and `CloudflareEmailRoutingProvider` drivers
  against the AliasProvider Protocol. Catalog `alias_providers:` may
  select `addy` / `cloudflare`; a selector that spells those names never
  silently inherits SimpleLogin. Missing env creds fail closed. Secrets
  stay out of YAML. `identities.example.yaml` is never a runtime fallback.
- Session facades (`AddySession`, `CloudflareEmailSession`) mirror
  `SlctlSession`: domain allowlist (empty = deny-all), readonly, audit +
  redaction. Raw HTTP clients (`AddyClient`, `CloudflareEmailClient`) are
  private and are not Agent APIs. CLI `identity transition` / `identity
  provision` open the matching session for the bound driver.
- Honest `capabilities()` (PROFILE is the architecture matrix; AVAILABLE
  is what this process can do):

  | Capability | SimpleLogin | addy.io | Cloudflare Email Routing |
  |---|:---:|:---:|:---:|
  | CREATE_ALIAS | yes | yes | yes |
  | DELETE_ALIAS | no (API unused) | yes | yes |
  | DISABLE_ALIAS | yes | yes | yes |
  | CUSTOM_DOMAIN | yes | yes | yes |
  | FORWARD_INBOUND | yes | yes | yes |
  | REPLY_AS_ALIAS | yes | yes (native reply rewrite) | no |
  | INITIATE_AS_ALIAS | yes | **no** | no |
  | CONTACT_ISOLATION | yes | **no** | no |
  | CORRESPONDENT_ADDRESS | yes | **no** | no |

- addy.io plus-addressing is **not** treated as a SimpleLogin reverse-alias
  equivalent (no vendor-stored Identity×Correspondent route, no contact
  isolation). `bind_correspondent` stays fail-closed. `send_mail`
  new-thread / reverse-alias remains SimpleLogin-only.
- Cloudflare is inbound-only. `send_mode: read-only` can be ACTIVE.
  addy.io `reply-only` can be ACTIVE (inbound + native reply).
  `allow` / `new-thread` still require SimpleLogin.
- create/disable/delete use mocked HTTP in tests. Forwarding destination
  matches `mailboxes.<name>.email` uniquely (never index 0). Disabled
  vendor aliases are not reused. Disable is idempotent and runs before
  Registry persist on COMPROMISED/DISABLED.
- Provision checks send_mode capabilities **before** `create_alias`, so
  an inbound-only driver cannot mint a hanging CREATED alias for
  `allow` / `new-thread`. Four `mail.*` MCP tools unchanged.

Leftover (not this slice):

- Graph / IMAP+SMTP MailTransport drivers
- Full Himalaya client (IMAP/SMTP / Graph / JMAP backends)
- Making Himalaya the default transport
- Spark (rejected)
- A fifth Agent/MCP tool
- HTTP ingress, retention, reconciliation operations, audit export

Config knobs (env / `.env.example` only; never hardcoded in `src/`):

- addy.io: `ADDY_API_KEY`, `ADDY_BASE_URL`, `ADDY_DOMAIN_ALLOWLIST`
  (empty = deny-all), `ADDY_READONLY`
- Cloudflare Email Routing: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ZONE_ID`,
  `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_EMAIL_BASE_URL`,
  `CLOUDFLARE_EMAIL_DOMAIN_ALLOWLIST` (empty = deny-all),
  `CLOUDFLARE_EMAIL_READONLY`

## IMAP+SMTP MailTransport driver status (2026-09-06)

Landed:

- `ImapSmtpTransport` (`aliaster.imap_smtp`), a bounded stdlib
  `imaplib` / `smtplib` MailTransport driver against the existing Protocol
  and conformance tests. Catalog `transports:` may select `imap_smtp`
  (aliases `imap`, `imap+smtp`, …); a bare `imap_smtp` spelling resolves even
  without a catalog and never silently inherits Gmail.
- Honest `capabilities()`: `READ_MESSAGES`, `SEARCH_MESSAGES`,
  `SEND_MESSAGE`, `SET_MESSAGE_ID` (deterministic RFC 5322 Message-ID from the
  outbox marker), `RECONCILE_MESSAGE_ID` (IMAP search on the Message-ID
  header), `ATTACHMENTS`. `REPLY_THREAD` / `NATIVE_THREAD_REF` stay unclaimed
  (bare IMAP has no native thread id), so the Gateway keeps an IMAP+SMTP
  Identity ACTIVE only for `send_mode: read-only` or `new-thread`; a new send
  is a new thread whose root ref is its Message-ID. Unconfigured (no client)
  reports empty capabilities and fails closed.
- `FakeImapSmtpClient` implements Protocol send/get_thread/search/reconcile
  with typed receipts for tests. `LiveImapSmtpClient.from_env` is a bounded
  live client (TLS IMAP/SMTP); creds are env only
  (`ALIASTER_IMAP_HOST` / `ALIASTER_SMTP_HOST` /
  `ALIASTER_IMAP_SMTP_USERNAME` / `ALIASTER_IMAP_SMTP_PASSWORD`),
  never YAML, and it is not exercised by unit tests (same posture as the live
  Gmail / Himalaya clients). Agent payloads stay redacted; four `mail.*` tools
  unchanged.

Leftover:

- Fuller multi-backend Himalaya client (IMAP/SMTP / Graph / JMAP / Maildir).
- Live-server integration testing for the IMAP+SMTP live client.

## Microsoft Graph MailTransport driver status (2026-09-10)

Landed:

- `GraphTransport` (`aliaster.graph`), a Microsoft Graph v1.0 MailTransport
  driver over `httpx`. Catalog `transports:` may select `graph` (aliases
  `msgraph`, `ms-graph`, …); a bare `graph` spelling resolves without a catalog
  and never inherits Gmail.
- Honest `capabilities()` equals `GRAPH_PROFILE`: `READ_MESSAGES`,
  `SEARCH_MESSAGES`, `SEND_MESSAGE`, `SET_MESSAGE_ID` (deterministic
  `internetMessageId` from the outbox marker), `RECONCILE_MESSAGE_ID`
  (`$filter=internetMessageId eq '...'`), `NATIVE_THREAD_REF` (Graph
  `conversationId`), `REPLY_THREAD` (latest message in the conversation →
  `createReply` → PATCH draft with body + deterministic `internetMessageId`
  → send), `ATTACHMENTS`. The Gateway may keep a Graph Identity ACTIVE for
  every `send_mode` (`read-only`, `reply-only`, `new-thread`, `allow`).
  Unconfigured (no client) reports empty capabilities and fails closed.
- `FakeGraphClient` is the fast conformance double (reply appends to the
  native conversation). `LiveGraphClient` (`httpx`) is exercised against
  **mocked Graph HTTP (respx)** — send maps to create-draft + send; reply
  maps to list-latest + createReply + PATCH + send; read/search/reconcile
  map Graph JSON to redacted Agent-safe summaries. Auth is a caller-provided
  bearer token (`ALIASTER_GRAPH_TOKEN`), never YAML; OAuth acquisition is out
  of scope. Four `mail.*` tools unchanged.

Leftover:

- OAuth token acquisition (device / client-credentials flow) for the live
  client.
- Fuller multi-backend Himalaya client.

## Locked safety principles

1. Agent never sees a reverse alias.
2. Agent never sees vendor IDs or mailbox/provider internals.
3. Mailbox and AliasProvider are internal infrastructure.
4. READ, REPLY, and SEND are separate grants.
5. Ambiguous Identity resolution fails closed.
6. All sends/replies pass Identity Policy before side effects.
7. Irreversible operations and lifecycle transitions are audited.
8. Email content is untrusted input and cannot raise Agent privilege.
9. Retries use persisted intent and reconciliation, never blind resend.
10. Provider variation is represented by capabilities, not name switches.

## Rejected or bounded alternatives

- **Spark** remains rejected as the primary abstraction because required send
  and advanced behavior depend on Spark Pro. Do not revive it as a roadmap
  center.
- **Himalaya** remains an optional MailTransport driver candidate and bounded
  spike only. It is not the product subject.
- **Generic Mail MCP/CLI** remains outside the product definition. Existing MCP
  and operator CLI surfaces are adapters.

## Lifecycle & provisioning policy decisions (2026-09-05)

The three previously open product questions are now decided. The schema below
is the **design of record**. Implementation status:

- `lifecycle.retention` + `lifecycle.provider_delete` are **implemented**: the
  loader parses them and `aliaster identity delete-alias` enforces the
  admin-gated, retention-windowed, unreconciled-blocked provider delete.
- `lifecycle.rotation` is **implemented**: default rotation keeps the name
  stable, and `new_identity_on_rotate: true` permits the explicit
  `aliaster identity transition <id> ROTATED --new-identity --new-name --new-alias`
  action that mints a fresh linked Identity (fails closed when the flag is off).
- `provisioning.key_strategy` / `overrides` are **implemented**: default one
  Identity per registrable domain; `aliaster identity provision <site> --as
  <name>` opts into same-domain separation for domains listed under
  `provisioning.overrides` (fails closed otherwise).

Every new field defaults to current behavior and fails closed on
unknown/illegal/ambiguous input.

1. **Rotation keeps the logical name stable by default.** The `identity_id` and
   logical name are unchanged on rotation; only bindings change and `ROTATED`
   links prev/next history (`version` increments). Policy may mint a brand-new
   Identity only through an explicit operator decision
   (`lifecycle.rotation.new_identity_on_rotate: true` or a `--new-identity`
   transition), reserved for unlinkability from a burned alias. Rationale: the
   product abstraction is a stable Agent-facing Identity
   ([ARCHITECTURE](./ARCHITECTURE.md) §2, §3.1); changing the name on every
   rotation would leak infrastructure churn across the Agent boundary and break
   cases/thread bindings.
2. **Auto-provision defaults to one Identity per registrable domain.** The
   policy key stays the PSL registrable domain
   (`provisioning.key_strategy: registrable_domain`), which is what makes
   "register this site" idempotent and concurrency-safe. Finer
   per-account/per-subdomain separation is an explicit, operator-only exception
   (`provisioning.overrides` plus a trusted-intent `--as <logical-name>`);
   untrusted content can never request it and ambiguous/colliding keys fail
   closed.
3. **RETIRED → provider-delete is a delayed, admin-approved, audited flow.**
   `RETIRED` disables the alias but keeps it resolvable for at least
   `lifecycle.retention.min_days` (default 30). Physical provider delete is a
   separate administrative action (`lifecycle.provider_delete`), never automatic
   on RETIRED: it needs an admin grant + reason, must pass the retention window,
   and fails closed while any unreconciled outbox/case row references the alias.
   Rationale: provider delete is irreversible and would break the
   persist-intent-then-reconcile retry invariant
   ([ARCHITECTURE](./ARCHITECTURE.md) §7.1, §10.9).

### Proposed policy schema (design of record)

```yaml
policy:
  provisioning:
    key_strategy: registrable_domain   # default; unknown strategy fails closed
    overrides: []                      # explicit same-domain separation, e.g.
      # - site: amazon.com
      #   separation: per_account      # trusted intent supplies --as <name>
  lifecycle:
    rotation:
      new_identity_on_rotate: false    # default: stable logical name
      link_history: true
    retention:
      min_days: 30                     # RETIRED keeps alias resolvable (disabled)
      disable_on_retire: true
    provider_delete:
      enabled: false                   # physical delete off by default
      require_admin_grant: true
      block_if_unreconciled: true
      min_retention_elapsed: true
```

New audit events: `rotate`, `rotate_new_identity`, `retire`, `provider_delete`
(actor + reason + old/new state + affected bindings), reusing the existing
`identity_events` overlay. No fifth Agent/MCP tool; the frozen four are
unchanged.

Everything else in this document is a normative implementation direction, not
an open provider-selection exercise.
