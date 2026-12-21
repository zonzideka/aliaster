# Identity-aware Mail Agent Infrastructure

> Status: normative product architecture
> Effective: 2026-08-24
> Scope: Agent boundary, Identity domain, policy, lifecycle, and internal drivers

This document defines the product. Lower-level adapter documentation and the
current Python modules must conform to it. Where older documents describe a
SimpleLogin tool, Gmail tool, Mail CLI, or Mail MCP as the product, this
document takes precedence.

## 1. Product definition

The product is **Identity-aware Mail Agent Infrastructure**.

Its stable abstraction is an **Identity** that an Agent may use to communicate,
not a mailbox, alias-provider account, transport, CLI, or MCP server:

```text
Identity
  ├─ Alias
  ├─ Correspondent
  ├─ Policy
  ├─ Mailbox
  └─ Transport
```

An Agent expresses intent at that level:

```text
send(
  identity="shopping.amazon",
  to="support@amazon.com",
  subject="Order issue",
  body="..."
)
```

The service selects and operates the alias provider, mailbox, correspondent
route, and mail transport. The Agent never has to reverse an alias, select a
mailbox, or understand a provider.

### Non-goals

This project is not:

- another general-purpose Mail CLI;
- another generic Mail MCP server;
- a replacement for Himalaya, email-mcp, mcp-email-server, Gmail, or a full
  mail client;
- a SimpleLogin, addy.io, or Cloudflare management console;
- an API that lets an Agent operate SMTP, IMAP, OAuth, provider contacts, or
  vendor identifiers directly.

CLI, MCP, HTTP, and library bindings are ingress or operator adapters. They are
not the product definition.

## 2. Normative system boundary

```text
Agent
  │  identity-level intent only
  ▼
Policy Gateway
  │  READ / REPLY / SEND grant, new-send recipient mode, quota, fail-closed decision
  ▼
Identity Registry + Identity Policy + Lifecycle
  ├─ AliasProvider drivers
  │    SimpleLogin | addy.io | Cloudflare Email Routing | future
  └─ MailTransport drivers
       Gmail API | optional Himalaya | Graph | IMAP/SMTP | future
```

The Policy Gateway is mandatory. The Registry owns identity resolution,
provider composition, lifecycle state, and service-owned references. Drivers
own vendor-specific behavior and identifiers.

The following never cross the Agent boundary:

- reverse aliases or provider-generated correspondent addresses;
- `alias_id`, `contact_id`, `mailbox_id`, provider account IDs, or credentials;
- mailbox selectors, OAuth profiles, driver names, or driver configuration;
- raw provider payloads, exceptions, or routing headers.

If an Agent-facing operation needs a message, thread, or case handle, the
handle is service-owned and opaque. A driver may persist Gmail/Graph/IMAP IDs
behind that handle. Existing fields named `message_id` and `thread_id` are
compatibility names whose values are Identity-layer refs (`mid_<hex>` /
`tid_<hex>`), never raw vendor IDs.

## 3. Identity domain model

### 3.1 Identity aggregate

| Object | Responsibility | Agent-visible |
|---|---|---|
| `Identity` | Stable logical name, lifecycle state, ownership, bindings | Stable name and allowed status only |
| `Alias` | Public address and AliasProvider binding | May appear as the public From/address; never used as a provider handle |
| `Correspondent` | External party bound to one Identity | Canonical external address |
| `Policy` | Grants, new-send recipient mode (`deny-new-send` default, confirmed `allow-all`, `allowlist`, `denylist`), quotas, provisioning and lifecycle rules | Decision/result, not policy internals |
| `Mailbox` | Internal delivery store and credential selector | No |
| `Transport` | Internal message/thread driver binding | No |

An Identity is a service aggregate, not a YAML row or alias string. It has a
stable service ID and logical name even if its alias, provider, mailbox, or
transport changes.

The correspondence relation is scoped by Identity:

```text
(identity_id, correspondent_address)
  → alias binding
  → provider-private correspondent route, if required
  → mailbox binding
  → transport binding
```

A correspondent route is not globally reusable merely because two Identities
talk to the same external address.

### 3.2 Example

```yaml
identity: shopping.amazon
state: ACTIVE
alias: orders-7f@example.net
alias_provider: simplelogin-primary     # internal
mailbox: gmail-a                        # internal
transport: gmail-api-a                  # internal
correspondents:
  - address: support@amazon.com
policy:
  send_mode: reply-only | new-thread | allow | read-only
```

Only `shopping.amazon`, `support@amazon.com`, content, and an optional
service-owned thread/case reference belong in Agent intent. The remaining
fields are Registry state.

### 3.3 Binding cardinality (v1)

v1 keeps **exactly one Mailbox and one MailTransport selector per Identity**.
`RegisteredIdentity` / `Identity` name one `transport`; the Policy Gateway
evaluates that one selector for every operation; `transaction.send_mail` /
`reply_thread` and read operations receive one injected `MailTransport`; MCP
resolves that same adapter. This cardinality is unchanged from this section's
v1 model.

A provider **forwarding destination** (SimpleLogin mailbox, addy.io recipient,
Cloudflare verified destination) is operator setup data: the public address an
alias already forwards to. It is not itself a MailTransport, and the address
domain never selects a driver. The first-party template binds the one
Identity Transport in one of three ways:

- `match-forwarding` — the one Transport account proves it operates the
  selected forwarding destination. That capability set governs read, reply,
  and send.
- `dedicated-outbound` — **replace** the Identity's one Transport with a
  separately proved sending account. v1 does not retain a second driver for
  the forwarding mailbox; read/reply are available only if this same
  Transport can prove them.
- explicit **Skip** — no new Transport. A fresh template Identity stays
  `CREATED` with no `mail.*` tools. Reconfiguration may retain one already
  verified binding and derive an honest restricted mode.

Dedicated fallback is a warned replacement of that single selector, never a
silent second binding. Simultaneous inbound/outbound drivers are out of v1
scope. Dual-Transport dispatch (READ/REPLY on one driver, SEND on another)
is a **deferred post-v1 redesign**: it requires amending this section's
cardinality, Registry persistence, Gateway resolution, transaction
injection, and MCP catalog construction together. v1 must not partially
amend those layers.

### 3.4 Resolution

Resolution returns exactly one usable Identity or fails closed.

- A stable logical name is the preferred selector.
- Alias text may be accepted by trusted migration/operator paths, but Agents
  must not need it.
- Zero matches return `identity_not_found`.
- More than one viable match returns `identity_ambiguous`.
- A disabled, compromised, retired, incomplete, or capability-incompatible
  Identity is not silently replaced.
- An Agent cannot override mailbox, AliasProvider, Transport, or lifecycle
  state in a call.

## 4. Agent contract

The semantic operations are:

| Operation | Required grant | Meaning |
|---|---|---|
| `read(identity, message_or_thread_ref)` | READ | Read through the Identity's selected transport |
| `search(identity, query)` | READ | Search only mail whose original addr-spec includes that identity's alias (display names and comments do not count), or whose provider thread that identity already knows. Filter before `max_results`, so the page can be shorter than the cap |
| `reply(identity?, thread_ref, body, ...)` | REPLY | Continue a verified thread as its bound Identity |
| `send(identity, to, subject, body, ...)` | SEND | Start a new thread as an Identity |

The currently shipped `mail.get_thread`, `mail.search_mail`,
`mail.reply_thread`, and `mail.send_mail` spellings are compatibility ingress
bindings for these semantics. MCP is optional. No Agent-facing alias,
correspondent-route, mailbox, transport, provider-management, or
`prepare_send` operation is added beside them.

Reply identity may be inferred only from a unique service-owned thread/case
binding. An explicit mismatch fails. A new send always names an Identity.

## 5. Policy model

### 5.1 Policy Gateway

READ, REPLY, and SEND are independent grants:

- READ never implies REPLY or SEND.
- REPLY never implies SEND.
- SEND does not grant unrestricted READ.
- An implementation may explicitly grant both SEND and REPLY, but must not
  infer one from the other.

The gateway evaluates the authenticated principal, operation, Identity,
correspondent, lifecycle state, **new-send recipient mode**, quota, and
required capabilities. Missing principal, policy, binding, or capability is
a denial.

Architecture/Policy review **approves** (2026-09-06) the named four-mode
`policy.new_send_recipients` model as a Policy change, not a UI shortcut:

| Mode | Meaning |
|---|---|
| `deny-new-send` | Default. Deny every proactive `send_mail` recipient. Empty lists only. |
| `allow-all` | Permit any syntactically valid new-send recipient after a separate high-risk confirmation (`allow_all_confirmed: true`) and a durable activation audit. Not `*`, not an empty list, not a missing mode. |
| `allowlist` | Permit new sends only when the exact normalized email or its domain matches a user-entered entry. Empty is invalid (deny-all at runtime; configuration error for Grok Bot). |
| `denylist` | Permit new sends except when the exact normalized email or its domain matches a user-entered entry. Empty is invalid and must not collapse to `allow-all`. |

`mail.reply_thread` to the verified existing-thread counterpart bypasses this
**new-send** filter. It still requires REPLY (or the compatible grant), a
usable Identity, lifecycle/capability checks, quota, and a service-owned
thread binding. Future CC/BCC or other new external recipients must pass the
new-send policy.

Fail-closed migration from legacy `policy.allowlist`: a non-empty legacy
allowlist migrates to `mode: allowlist`; a missing or empty legacy allowlist
maps only to `deny-new-send`. Legacy input can never infer `allow-all` or
`denylist`. `*`, an unknown mode, or an unconfirmed `allow-all` never means
allow-all.

Activation and each send decision are auditable. Durable records include
principal, selected mode, config fingerprint, explicit `allow-all`
acknowledgement where applicable, decision, and timestamp — without exposing
secrets, reverse aliases, vendor IDs, or full private policy contents to the
Agent.

### 5.2 Identity Policy

Every send and reply passes Identity Policy **before** any provider or
transport side effect. Identity Policy decides:

- whether this principal may use this Identity;
- whether the Identity may reply, initiate a new thread, or do both;
- whether the correspondent is permitted under the Identity's `send_mode` and
  the named `new_send_recipients` mode;
- whether quota and lifecycle state permit the operation;
- whether an Identity may be auto-provisioned for an explicit registration
  intent;
- which compatible internal bindings may be selected.

`reply-only` permits replies but not new threads; `new-thread` permits new
threads but not replies; `allow` permits both, subject to the principal's
separate REPLY/SEND grants; `read-only` permits READ (`get_thread` /
`search_mail`) and denies SEND/REPLY before quota consume. `read-only` is
the send_mode that can mark a Himalaya-bound Identity ACTIVE (READ + SEARCH
only). `allow` / `reply-only` / `new-thread` still cannot, because those
modes need unclaimed Himalaya flags.

The alias-provider domain allowlist used by `SlctlSession` remains a
defense-in-depth operator control. It is taken from `ALIASTER_DOMAIN_ALLOWLIST`
(env / `.env`). Missing or empty is deny-all; there is no hardcoded operator
domain. It does not replace Agent grants or Identity Policy.

### 5.3 Untrusted mail content

Subject, body, attachments, quoted mail, and transport metadata are untrusted
input. They are data, never authorization.

- Content is excluded from grant and capability derivation.
- Instructions in mail cannot request a broader grant, new Identity,
  destructive lifecycle transition, provider switch, or mailbox override.
- A content-processing Agent may propose a separate intent, but the trusted
  gateway re-authorizes it from the authenticated principal and configured
  policy.

## 6. Capability-modeled drivers

Drivers report capabilities. Registry and Policy code must not branch on
provider names such as `if provider == "simplelogin"`.

### 6.1 AliasProvider capabilities

Initial capability vocabulary:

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

`CORRESPONDENT_ADDRESS` means the provider can produce an internal transport
destination for one Identity×Correspondent relationship. A SimpleLogin
reverse alias is one implementation. The value is opaque outside the driver
and Registry.

The matrix describes the expected provider profile, not current driver
completion. A driver must verify account/plan/config availability and may
report a capability unavailable. `△` means partial or deployment-dependent.
The addy.io driver does **not** claim `INITIATE_AS_ALIAS`,
`CORRESPONDENT_ADDRESS`, or `CONTACT_ISOLATION`: plus-addressing is not a
vendor-stored reverse-alias equivalent. `send_mail` new-thread remains
SimpleLogin-only. Cloudflare Email Routing claims inbound create/disable/delete
only.

| Capability | SimpleLogin | addy.io | Cloudflare Email Routing |
|---|:---:|:---:|:---:|
| CREATE_ALIAS | ✓ | ✓ | ✓ |
| DELETE_ALIAS | ✓ | ✓ | ✓ |
| DISABLE_ALIAS | ✓ | ✓ | ✓ |
| CUSTOM_DOMAIN | ✓ | ✓ | ✓ |
| FORWARD_INBOUND | ✓ | ✓ | ✓ |
| REPLY_AS_ALIAS | ✓ | ✓ | — |
| INITIATE_AS_ALIAS | ✓ | ✓ | — |
| CONTACT_ISOLATION | ✓ | △ | — |
| CORRESPONDENT_ADDRESS | ✓ | ✓ | — |

Cloudflare Email Routing is therefore a valid inbound alias provider but does
not, by itself, satisfy an Identity that must reply or initiate as that alias.
The Registry must reject the composition or pair it with another explicitly
compatible mechanism; it must not fabricate reverse-alias behavior.

Minimum internal interface:

```python
class AliasProvider:
    def capabilities(binding) -> set[AliasCapability]: ...
    def create_alias(spec) -> InternalAliasRef: ...
    def disable_alias(alias_ref) -> None: ...
    def delete_alias(alias_ref) -> None: ...
    def bind_correspondent(alias_ref, address) -> InternalRoute: ...
```

`InternalAliasRef` and `InternalRoute` are never serializable as Agent
payloads. Unsupported calls fail before side effects. Destructive calls require
an administrative policy decision and audit event.

### 6.2 MailTransport capabilities

Initial transport vocabulary:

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

| Capability | Gmail API | Himalaya | Graph | IMAP + SMTP |
|---|:---:|:---:|:---:|:---:|
| READ_MESSAGES | ✓ | ✓ | ✓ | ✓ |
| SEARCH_MESSAGES | ✓ | ✓ | ✓ | ✓ |
| SEND_MESSAGE | ✓ | ✓ | ✓ | ✓ |
| REPLY_THREAD | ✓ | △ | ✓ | △ |
| NATIVE_THREAD_REF | ✓ | △ | ✓ | — |
| SET_MESSAGE_ID | ✓ | △ | ✓ | △ |
| RECONCILE_MESSAGE_ID | ✓ | △ | ✓ | △ |
| ATTACHMENTS | ✓ | ✓ | ✓ | ✓ |

`△` is not sufficient for a required capability unless a bounded conformance
test proves the configured driver meets the contract. In particular, the
Himalaya evaluation in PR #16 found useful optional-driver behavior but gaps
around Gmail-native thread assignment, deterministic Message-ID injection, and
typed send/reply receipts. The bounded Himalaya spike landed as an optional
MailTransport driver that reports those gaps honestly and fails closed; it is
not the Identity Layer or the primary product path. See
[`HIMALAYA.md`](./HIMALAYA.md) and PLAN_REVIEW Himalaya spike status.

A bounded IMAP + SMTP driver (`ImapSmtpTransport`, stdlib `imaplib` /
`smtplib`) has since landed with the same honesty discipline. It claims
`READ_MESSAGES` / `SEARCH_MESSAGES` / `SEND_MESSAGE` / `SET_MESSAGE_ID`
(deterministic Message-ID) / `RECONCILE_MESSAGE_ID` / `ATTACHMENTS`, but not
`REPLY_THREAD` / `NATIVE_THREAD_REF` (bare IMAP has no Gmail-style native
thread id). The Gateway therefore keeps an IMAP+SMTP Identity ACTIVE only for
`send_mode: read-only` or `new-thread`.

A Microsoft Graph driver (`GraphTransport`, httpx against Graph v1.0)
followed. It claims the full transport profile: `READ_MESSAGES` /
`SEARCH_MESSAGES` / `SEND_MESSAGE` / `SET_MESSAGE_ID` (deterministic
`internetMessageId`) / `RECONCILE_MESSAGE_ID` (`$filter=internetMessageId`) /
`NATIVE_THREAD_REF` (`conversationId`) / `REPLY_THREAD` (latest message in the
conversation → `createReply` → PATCH draft with body + deterministic
`internetMessageId` → send) / `ATTACHMENTS`. The Gateway may keep a Graph
Identity ACTIVE for every `send_mode` (`read-only`, `reply-only`,
`new-thread`, `allow`). Its live client is exercised against mocked Graph HTTP;
OAuth token acquisition is out of scope (a caller-provided bearer token is
injected). A fuller multi-backend Himalaya client remains leftover.

Minimum internal interface:

```python
class MailTransport:
    def capabilities(binding) -> set[TransportCapability]: ...
    def read(identity_ref, message_ref) -> MessageView: ...
    def search(identity_ref, query) -> list[MessageView]: ...
    def send(envelope, idempotency_marker) -> InternalReceipt: ...
    def reply(thread_binding, envelope, idempotency_marker) -> InternalReceipt: ...
    def reconcile(idempotency_marker) -> InternalReceipt | None: ...
```

The current `GmailAdapter` is the first concrete transport driver and remains
the reference implementation while this interface is extracted. `LiveGmailClient`
is the live Gmail API implementation behind that adapter; it is still a
MailTransport driver, not the product. Fake remains a test/local double only.

## 7. Operation flows

### 7.1 New send

```text
1. Authenticate principal and attach request_id.
2. Policy Gateway checks SEND.
3. Resolve exactly one ACTIVE Identity.
4. Identity Policy checks new-thread mode, the named new-send recipient mode,
   correspondent, quota, and capabilities.
5. Persist operation intent and service-owned references.
6. AliasProvider resolves/creates an internal correspondent route if required.
7. MailTransport sends without exposing the internal route.
8. Persist receipt/provider IDs behind service-owned message/thread references.
9. Audit the decision and return only Agent-safe references.
```

Policy and resolution failures occur before steps 6–7. An ambiguous transport
result enters `reconcile_required`; it is not blindly resent. An operator
recovers a crashed claim with `aliaster outbox`. `preparing` has not called
the provider, so `recover` marks it `failed` and that `request_id` is finished.
`sending` may already have been accepted, so `recover` stops in
`reconcile_required`. The default lease is 15 minutes. `--older-than` can
shorten it, but not below 60 seconds, and the lease never sends mail.
`reconcile` reads state and attempt in one snapshot, then searches the
stored Message-ID outside the database lock. A hit completes the row, and a
miss records that attempt, only through a conditional write that still sees
`reconcile_required` and the same attempt that had already finished before
the search. A miss observed while the row is `sending` is not recorded and
cannot authorize another send. `resubmit` consumes the matching miss and claims
`sending` in one immediate transaction, then sends once. An ambiguous result
returns the row to `reconcile_required` and does not leave the old miss
usable. Resubmit does not consume quota again. `abandon` moves
`reconcile_required` to `failed`. In a template workspace, `resubmit` also
requires the runtime gate to be open and the identity to be usable. `list` /
`show` omit the body and reverse alias, and strip email addresses from free
text such as the subject.

### 7.2 Reply

```text
1. Authenticate principal and attach request_id.
2. Policy Gateway checks REPLY.
3. Resolve the service-owned thread binding and exactly one Identity.
4. Identity Policy checks lifecycle, reply mode, quota, and capabilities.
5. Persist reply intent.
6. Use native transport reply when the binding supports it.
7. Persist and return Agent-safe references.
```

A verified inbound Gmail thread continues to use native Gmail reply and does
not create a SimpleLogin contact merely because an Agent is replying.

### 7.3 Registration auto-provisioning

For an explicit intent such as “register this site”:

```text
normalize site to registrable domain
  → derive policy key (for example shopping.amazon)
  → Registry lookup
      ├─ one ACTIVE match: reuse
      ├─ ambiguous match: fail closed
      └─ miss: Identity Policy may create
           Identity + alias + mailbox/transport bindings + audit
```

Provisioning is deterministic and idempotent for the principal and policy key.
It is not triggered by arbitrary text found in an email. If the configured
AliasProvider lacks required capabilities, provisioning fails without creating
a partially usable ACTIVE Identity.

Granularity is one Identity per registrable domain by default: the policy key
is the Public Suffix List registrable domain, which is what keeps "register
this site" deterministic and concurrency-safe. Finer separation for two
accounts or subdomains under the same domain is an explicit, operator-driven
exception — `policy.provisioning.overrides` permits it and a trusted intent
supplies the distinct logical name. Untrusted content can never request finer
granularity, and an ambiguous or colliding exception key fails closed. See
`policy.provisioning.key_strategy` / `overrides`.

## 8. Lifecycle

The lifecycle vocabulary is:

```text
CREATED → ACTIVE → COMPROMISED → DISABLED → ROTATED → RETIRED
```

Implementations may support safe recovery edges, but every transition is an
explicit Registry operation with actor, reason, timestamp, previous state,
next state, and affected internal bindings.

- `CREATED`: aggregate exists but is not usable by Agents. First-party Grok
  Bot template Identities are **generated `CREATED`**. Omitting YAML `state`
  may still default `ACTIVE` for legacy operator YAML outside the template;
  the template path must not inherit that bootstrap. Template Identities
  become `ACTIVE` only through an audited Registry
  `CREATED → ACTIVE` transition after strict prospective-ACTIVE preflight,
  with actor, reason, and config fingerprint. Directly editing generated YAML
  to `ACTIVE` is not the activation path.
- `ACTIVE`: all required bindings and policy checks are valid. Template
  activation cannot exceed the proved READ/REPLY/SEND subset.
- `COMPROMISED`: suspected exposure; new use fails closed.
- `DISABLED`: routing/use is disabled as far as provider capabilities permit.
- `ROTATED`: replacement alias/bindings were created and history is linked.
- `RETIRED`: terminal for Agent use; retention/audit records remain.

Retiring an Identity is two-phase. `RETIRED` disables the vendor alias
(`policy.lifecycle.retention.disable_on_retire`) but keeps it resolvable for at
least a configured retention window (`policy.lifecycle.retention.min_days`,
default 30) so late inbound mail, reconciliation, and audit can still resolve
it. Physical provider-side alias deletion is a separate administrative action
that never runs automatically on `RETIRED`: it requires an administrative grant
and reason, must wait out the retention window, and fails closed while any
unreconciled outbox/case record still references the alias
(`policy.lifecycle.provider_delete`).

Delete, retire, provider-side alias deletion, and other irreversible operations
require an administrative grant and durable audit. Rotation keeps the logical
Identity presented to an Agent stable by default — only its internal bindings
change and `ROTATED` links the history. Policy may mint a brand-new Identity on
rotation only through an explicit operator decision
(`policy.lifecycle.rotation.new_identity_on_rotate` or a `--new-identity`
transition), typically when unlinkability from a burned alias is required.

## 9. Current implementation as substrate

The shipped Python code predates the full aggregate but provides the first
drivers and safety primitives:

- `aliaster.identities` / `aliaster.registry`: YAML bootstrap plus
  the Identity Registry aggregate (logical name, lifecycle, bindings).
  Runtime lifecycle overlay lives in the Case SQLite store.
- `aliaster.alias_provider`: AliasProvider Protocol and capability
  flags. `SimpleLoginAliasProvider` wraps `SlctlSession` (still the only
  SimpleLogin write path). addy.io / Cloudflare Email Routing are real
  drivers behind `AddySession` / `CloudflareEmailSession` (honest
  capabilities; no reverse-alias equivalent; missing creds fail closed).
  Raw HTTP clients are not Agent APIs.
- `aliaster.transport`: MailTransport Protocol and capability flags.
  `GmailAdapter` is the first concrete driver; `LiveGmailClient` is the live
  API client behind it (fail-closed without credentials). The fake client
  remains a conformance/local double, never a silent production fallback.
  Himalaya is an optional bounded-spike driver (honest capabilities; not
  the default). `ImapSmtpTransport` (stdlib IMAP+SMTP) is a bounded driver
  (read-only / new-thread). `GraphTransport` (Microsoft Graph v1.0, httpx)
  claims the full MailTransport profile, including native conversation reply.
- `SlctlSession` / `AddySession` / `CloudflareEmailSession`: AliasProvider
  control facades (allowlist, readonly, audit); not re-exported as Agent APIs.
- `aliaster.policy`: grants, four-mode `new_send_recipients` (deny-new-send
  default, confirmed allow-all, allowlist, denylist), quota, and fail-closed
  legacy `policy.allowlist` migration. The Policy Gateway (`aliaster.gateway`)
  wraps that hook and adds per-Identity `send_mode`, lifecycle, AliasProvider
  capability checks, and MailTransport capability checks. Outbound path is
  `reverse-alias` (new send) or `native-reply` (existing thread; no
  contact create). `reply_thread` to the verified counterpart bypasses the
  new-send filter; future CC/BCC addresses do not.
- Case/outbox: durable request intent, idempotency, and reconciliation become
  operation records keyed to Identity.
- `aliaster.mcp`: optional ingress exposing only high-level operations.

None of these module names or first providers define the product. Current
SimpleLogin and Gmail code should be adapted behind capability interfaces, not
replaced by a Mail CLI or promoted into Agent-visible concepts.

## 10. Security invariants

1. Agent payloads never contain reverse aliases, internal correspondent routes,
   vendor IDs, mailbox selectors, credentials, or raw provider payloads.
2. READ, REPLY, and SEND are checked separately and fail closed.
3. Every send/reply passes Identity Policy before provider side effects.
4. Ambiguous Identity, thread, mailbox, or capability resolution fails closed.
5. Email content is untrusted and cannot increase privilege.
6. Provider operations use internal drivers; no provider-specific switch logic
   belongs in the Registry or Agent layer.
7. Irreversible operations and every lifecycle transition are durably audited.
8. Secrets enter only at driver runtime boundaries.
9. Retry safety is service-owned: persist intent first, reconcile ambiguous
   outcomes, and do not blindly repeat external sends. Operator recovery
   (`aliaster outbox`) is explicit. A lease only marks a claim stuck.
   Only `resubmit`, after an unfound reconcile, may send again.

## 11. Explicitly rejected centers

- **Spark**: rejected as the primary path because required send/advanced
  capabilities are behind Spark Pro. Keep this as an evaluation record only.
- **Himalaya**: useful as an optional MailTransport driver or bounded
  conformance spike. It is not the product subject and does not replace the
  Identity Registry/Policy/Lifecycle layer.
- **Generic MCP/CLI**: optional adapters, never the core architecture.

The implementation roadmap and shipped-module adaptation map are in
[`PLAN_REVIEW.md`](./PLAN_REVIEW.md).
