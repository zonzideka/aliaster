# Aliaster Bot template onboarding plan

> Status: Slices 1–6 implemented (template orchestrator contract, provider-first
> encrypted secret handoff, provider discovery behind session facades, discovery
> selection and four-mode recipient Policy, v1 single-Transport choice / fallback
> / Skip, catalog-driven MCP/runtime Transport wiring, strict Grok Bot doctor
> gate, audited CREATED→ACTIVE lifecycle activation, template docs and examples)
>
> Product decision: 2026-09-06
>
> Scope: first-party Grok Bot template packaging and onboarding. Slice 1 lands
> the versioned template definition, resumable state machine, confirmation-
> triggered deploy, ordered-phase manifest metadata, and config-fingerprint
> invalidation. Slice 2 lands provider-first selection and encrypted secret
> handoff. Slice 3 lands `aliaster discover alias-provider --json` through the
> three guarded session facades (token-only Cloudflare account/zone bootstrap).
> Slice 4a lands discovery selection (domain/alias/destination/Identity name),
> principal/`ALIASTER_AGENT` alignment, answers schema, config generation of
> `new_send_recipients`, and Policy Gateway evaluation of the four-mode enum.
> Slice 4b lands match-forwarding, dedicated-outbound replacement, explicit Skip,
> warned fallback, and CONFIGURED generation under one Transport per Identity.
> Slice 4c lands catalog-driven MCP/runtime Transport wiring. Slice 5a lands the
> strict Grok Bot doctor gate. Slice 5b lands audited CREATED→ACTIVE activation.
> Slice 6 lands the deployable host schema, versioned answers example,
> operator troubleshooting / re-gating, and Architecture/Policy docs.

## Decision

Aliaster will be published **with** an `Aliaster Bot` Grok Bot template.
For a Grok Bot user, initialization is the template flow: one confirmation
deploys Aliaster, collects secrets through host-encrypted controls, discovers
the selected AliasProvider account, generates configuration, proves the
configuration's effective capabilities, and only then activates proven
`mail.*` behavior. The MCP catalog remains the frozen four tools; restricted
profiles hide unsupported tools when the host can, otherwise Aliaster denies
those operations before side effects.

This changes the status of [`integrations/grokbot`](../integrations/grokbot)
from an optional manual wiring sketch to the planned first-party distribution
and onboarding surface. It does **not** change the normative product boundary:
the product remains the Identity Layer described in
[`ARCHITECTURE.md`](./ARCHITECTURE.md), MCP remains an ingress adapter, and the
Agent still sees only Identity-level operations.

The current P1-P3 substrate is useful but not sufficient:

- `aliaster init --print-manifest --json` describes components and fields, but
  its linear field model asks for provider domains before it can discover them.
- `aliaster init --from-answers` safely writes `identities.yaml` and non-secret
  environment values, but the current answers shape assumes the caller already
  knows aliases, domains, and mailbox selectors. It also omits lifecycle state,
  so today's loader defaults generated Identities to ACTIVE without a Registry
  transition audit; the template path must not inherit that behavior.
- manifest `requires`/`rules` are currently presentation metadata rather than a
  complete server-side generator contract. The template cannot be the only
  layer enforcing component dependencies.
- provider raw clients already have several required reads, but discovery is
  not a normalized onboarding API and addy.io/Cloudflare do not expose those
  reads through their guarded session facades.
- `aliaster doctor --profile grokbot` is the strict activation gate; the
  generic offline profile remains a local diagnostic.
- current MCP startup is Gmail-specific and can defer a missing SimpleLogin
  session until `mail.send_mail`. Today only Gmail can be marked template-bound;
  optional Transport drivers must remain visibly unsupported in Grok Bot until
  MCP resolves the selected Transport catalog. The selected provider/transport
  must become startup requirements rather than first-use failures.
- `connector.json` is the validated Aliaster-side Grok Bot host schema
  (Slice 6): venv-local command, vault substitution, no hardcoded operator
  domain or account.

## Locked boundaries

All implementation slices in this plan must preserve these constraints:

1. `Identity`, not Mailbox or provider account, is the Agent-facing object.
2. Discovery is a trusted onboarding/operator operation. It is not an MCP tool
   and does not expand the frozen catalog beyond `mail.send_mail`,
   `mail.reply_thread`, `mail.search_mail`, and `mail.get_thread`.
3. Reverse aliases, internal routes, `alias_id`, mailbox/vendor IDs, tokens,
   raw provider payloads, and credential selectors never cross the Agent
   boundary. `prepare-send` and contact operations remain internal.
4. Provider calls, including onboarding reads, go through provider session
   facades. Raw HTTP clients are not imported by the template, Registry, or
   Agent ingress.
5. Secrets are accepted only by Grok Bot encrypted secret/file controls and
   injected into child-process environments. They never appear in chat,
   answers JSON, YAML, command arguments, logs, or committed files.
6. `identities.example.yaml` remains a template only and is never a runtime
   fallback.
7. Empty AliasProvider domain allowlists remain deny-all. Provider discovery
   may use an explicitly read-only onboarding scope to enumerate choices before
   a runtime domain allowlist exists, but that scope can never perform a write
   or become the runtime policy. No operator domains/accounts are hardcoded.
   New-send recipient filtering follows the explicit mode decision below;
   `allow-all` is a named, confirmed policy mode, never a `*` list entry or an
   accidental empty list.
8. Capability checks remain provider-neutral. SimpleLogin is the default for
   full send; addy.io and Cloudflare must not inherit capabilities they do not
   implement.
9. Gmail is the reference/default Transport. Graph claims the full transport
   profile (including native conversation reply). IMAP+SMTP and Himalaya may
   be offered only with their honest capability limits. Slice 4c resolves the
   configured Transport catalog at MCP/runtime, so those drivers are Grok
   Bot-bindable in the modes they actually implement. None may silently fall
   back to Gmail.

The full-send default component set remains:

```text
core + policy + alias.simplelogin + transport.gmail + mcp
```

addy.io may support `read-only`/`reply-only`; Cloudflare Email Routing is
inbound-only and may support `read-only`. They cannot be presented as
full-send alternatives unless their capability contracts change and pass
conformance tests.

## Recipient policy decision (2026-09-06)

The template must ask for a **new-send recipient policy mode** after provider
discovery. This policy applies to proactive `mail.send_mail` recipients; it is
separate from Identity `send_mode`, principal grants, lifecycle, capabilities,
and quota. Every layer must allow the operation before a send can occur.

The canonical modes are:

| Mode | Template label and behavior | Configuration requirements |
|---|---|---|
| `deny-new-send` | **Default / recommended.** Receive and reply to existing threads, but deny every proactive `send_mail` recipient. | No recipient/domain entries. Template derives least-privilege READ/REPLY grants and a reply-capable Identity mode where supported; the named recipient mode still denies SEND defensively. |
| `allow-all` | **Allow all (fully open).** Permit any syntactically valid new-send recipient. This is a high-risk explicit opt-in. | No wildcard or list entries. Requires a dedicated confirmation that states the Agent can initiate mail to any recipient, plus a durable activation audit event. |
| `allowlist` | **Allowlist (whitelist).** Permit new sends only when the exact normalized email or its domain matches a user-entered entry. | At least one user-entered email/domain. No baked-in vendor preset. Empty remains deny-all at runtime and is a strict-doctor configuration error. |
| `denylist` | **Denylist / blocklist (blacklist).** Permit new sends except when the exact normalized email or its domain matches a user-entered entry. | At least one user-entered email/domain and an explicit notice that every unlisted recipient is allowed. Empty is invalid and must not collapse to `allow-all`. |

`allow-all` is a **confirmed product decision by Quazi (2026-09-06)** and
deliberately reverses the earlier “no allow-all recipient policy” constraint.
It remains in v1 scope. This is a Policy model change, not planning drift or a
UI shortcut. The implementation slice must amend the normative policy language
in `ARCHITECTURE.md` and `PLAN_REVIEW.md`, receive Architecture/Policy review,
and represent the choice as a named enum. `*`, an empty denylist, a missing
mode, or an unknown mode must never mean allow-all.

### Proposed schema and migration

A target root-policy shape is:

```yaml
policy:
  new_send_recipients:
    mode: deny-new-send  # deny-new-send | allow-all | allowlist | denylist
    recipients: []      # exact normalized email addresses
    domains: []         # normalized domains; matching includes subdomains
    allow_all_confirmed: false
```

Mode-specific validation is mandatory:

- `deny-new-send` rejects non-empty lists and `allow_all_confirmed: true`.
- `allow-all` requires `allow_all_confirmed: true` and rejects list entries.
  The template may set this flag only after a separate, unambiguous user
  confirmation; selecting the option and confirming its warning are distinct
  events.
- `allowlist` and `denylist` require at least one valid entry and reject
  `allow_all_confirmed: true`.
- exact emails and domains preserve the current normalization and domain
  matching semantics. Invalid, ambiguous, duplicate, or unsupported values are
  rejected or deterministically normalized before activation.
- missing/unknown modes fail closed. The Grok Bot strict profile requires an
  explicit mode.

For backward compatibility outside the template, a non-empty legacy
`policy.allowlist` can migrate to `mode: allowlist`; a missing/empty legacy
allowlist maps only to `deny-new-send`. Legacy input can never infer
`allow-all` or `denylist`. The new template always writes the explicit schema.

### Gateway and Agent semantics

- `mail.send_mail` keeps its current Agent schema. After SEND grant and
  Identity checks, the Policy Gateway evaluates the normalized recipient
  against the selected mode before quota consumption or provider/transport
  side effects.
- `deny-new-send` returns an Agent-safe policy denial for every proactive send.
- `allow-all` skips only the recipient-list restriction. SEND grant, Identity
  `send_mode`, lifecycle, provider/transport capabilities, quota, address
  validity, idempotency, and audit still apply.
- `allowlist` allows a matching exact recipient/domain and denies all others.
- `denylist` denies a matching exact recipient/domain and allows all others
  only after every other policy check succeeds.
- Agent responses expose only the existing safe policy result/error. They do
  not reveal hidden list contents, provider details, or which private rule
  matched.

`mail.reply_thread` continues to bypass this **new-send** recipient filter for
the verified existing thread counterpart. It still requires REPLY (or the
currently compatible grant rule), a usable Identity, lifecycle/capability
checks, quota, and a service-owned thread binding. If a future reply operation
adds CC/BCC or another new external recipient, that new address must pass the
new-send recipient policy; it must not inherit the existing-counterpart
exception.

Configuration activation and each send decision must be auditable. At minimum,
the durable audit records the principal, selected mode, config fingerprint,
explicit `allow-all` acknowledgement, decision, and timestamp without exposing
secrets, reverse aliases, vendor IDs, or full private policy contents to the
Agent.

## Forwarding mailbox selection decision (2026-09-06)

After the AliasProvider secret is collected, discovery must enumerate the
provider's already-configured forwarding destinations. The primary template
path is selection, not a free-text forwarding email prompt:

| AliasProvider | Discovery source | Selectable destination |
|---|---|---|
| SimpleLogin | Alias options/details and configured mailboxes | Active/usable SimpleLogin mailbox address |
| addy.io | Recipients API, across all pages | Active, verified recipient address |
| Cloudflare Email Routing | Account routing addresses, across all pages | Verified destination address; RFC3339 verification depends on the separate PR #33 fix |

All discovered usable destinations are shown because one operator may route
different Identities to different mailboxes. Disabled, unverified, ambiguous,
or incompletely paginated entries may be shown as unavailable with a sanitized
reason, but cannot be selected. If no usable destination exists, setup stops
with instructions to configure one in the provider and re-run discovery. It
does not silently ask for or accept an unverified free-text fallback.

The selected existing alias and forwarding destination must already form a
valid provider binding. If changing that relationship would mutate provider
state, the template must request a separate explicit, audited rebind/create
operation in a future write slice or reject the pair. Selection alone never
silently rewires forwarding.

### V1 architecture decision: one Transport per Identity

A provider forwarding destination is not itself a MailTransport. An address
such as `owner@example.net` does not prove Gmail, Graph, IMAP+SMTP, or Himalaya,
and the template must not infer a Transport from the address domain.

For shipping v1, Aliaster keeps the existing **single Mailbox and single
MailTransport selector per Identity** from `ARCHITECTURE.md` §3. The template
does not introduce separate inbound and outbound Transport drivers:

- `RegisteredIdentity`/`Identity` keep one `transport`;
- `PolicyGateway` evaluates that one selector for every operation;
- `transaction.send_mail`/`reply_thread` and read operations keep one injected
  `MailTransport`; and
- today's `MailMcpServer` keeps passing one adapter to all handlers. Slice 4c
  may resolve different single adapters for different Identities, but never two
  adapters for different operations on the same Identity.

This is the explicit resolution of the split-binding concern. Dual-Transport
dispatch is deferred to post-v1 and scoped separately below. `ARCHITECTURE.md`
§3 cardinality remains unchanged for v1.

After provider discovery and destination selection, the template offers two
ways to choose that **one** Identity Transport:

1. `match-forwarding` — the single Transport account proves it operates the
   selected AliasProvider forwarding destination. Its one capability set
   governs read, reply, and send.
2. `dedicated-outbound` — replace/rebind the Identity's single Transport with a
   separately configured sending mailbox/address. It need not equal the
   AliasProvider forward target, but v1 does not retain another driver for that
   target. Therefore read/reply are available only if this same single
   Transport can independently prove access to the relevant messages/threads.

There is also an explicit **Skip Transport setup** action. Skip is not a hidden
third sending mode and never means “use Gmail defaults.”

A planning shape compatible with today's cardinality is:

```yaml
# Exact field placement landed in Slice 4b.
mail_binding:
  forwarding_destination: owner@example.net
  mode: match-forwarding          # match-forwarding | dedicated-outbound | skipped
  transport: gmail-a              # one selector; absent when skipped
  account_address: owner@example.net
  fallback_from: null             # match-forwarding when replacement occurred
```

This configuration contains public addresses and non-secret service selectors
only. Credentials remain process-bound; vendor mailbox IDs and OAuth profile
selectors remain internal. A dedicated outbound account never replaces the
Identity's public alias in the Agent contract or becomes an Agent argument.

For either non-skip choice:

1. Derive required AliasProvider and MailTransport capabilities from Identity
   `send_mode` and recipient policy.
2. Query the MailTransport catalog and show every driver as supported or
   unsupported for that complete Identity mode, with a concise reason.
3. Collect only the selected Transport credential through the appropriate
   encrypted host control.
4. Through a trusted read-only Transport probe, verify the authenticated
   account address. For `match-forwarding`, it must operate the selected
   forwarding destination. For `dedicated-outbound`, it must operate the
   separately selected sending address.
5. Verify that the AliasProvider can originate the Identity through that
   account. A dedicated account cannot be assumed to be authorized to use a
   SimpleLogin reverse alias or another provider-private route merely because
   ordinary SMTP/API send works.
6. Persist exactly one Mailbox/Transport binding and activate only the
   operations that this single binding and Identity `send_mode` support.

In v1, choosing a dedicated address that differs from the forward target
normally sacrifices read/reply through Aliaster for that Identity. It may
support a `new-thread` Identity when the single Transport and AliasProvider
prove the required send capabilities. It cannot combine SEND from the
dedicated account with READ/REPLY from a second forwarding-mailbox driver.

### Preferred-path fallback under the single-Transport rule

If `match-forwarding` cannot be bound because the mail provider is unsupported
or its required token/key is absent, the default proposed fallback is an
already-configured `dedicated-outbound` profile, when one exists.

Fallback **replaces** the Identity's one Transport binding; it does not add an
outbound binding beside an inbound one. It is never silent:

1. Validate the dedicated account, complete Identity-mode Transport
   capabilities, AliasProvider sender compatibility, and credential
   availability.
2. Show that the preferred forwarding mailbox cannot be used and identify the
   replacement address/Transport in operator UI only.
3. Show any capability loss—especially READ/REPLY loss when the dedicated
   account cannot access forwarded messages/threads.
4. Require acknowledgement before persisting `fallback_from:
   match-forwarding`; record the replacement and reason in durable setup audit.
5. If the dedicated profile is missing, unsupported, uncredentialed, or
   provider-incompatible, mark proactive send unavailable and offer repair,
   back-navigation, or explicit Skip instead of inventing a Transport.

The template may collect credentials to repair the preferred path before
falling back. It never copies a token between profiles or interprets an empty
credential as consent to replacement.

### Skip semantics

Explicit skip produces no new Transport binding:

- For a fresh template-generated Identity, no single Transport means the
  Identity remains `CREATED`; doctor reports ERROR and no `mail.*` tools are
  activated. AliasProvider forwarding may still deliver to an external
  mailbox, but Aliaster cannot read, reply, or send without a Transport.
- For reconfiguration of an Identity that already has one freshly verified
  Transport, “skip changing Transport” may retain that same single binding.
  Doctor derives an honest `read-only` or `reply-only` mode from it; there is
  still no second driver.
- Proactive `mail.send_mail` is unavailable after skip. The template sets
  `deny-new-send`, removes/does not grant SEND, and uses a non-new-thread
  Identity mode. If the user previously selected
  allow-all/allowlist/denylist, the template asks them to confirm the downgrade
  rather than silently rewriting policy.

For an intentional restricted reconfiguration, doctor reports
`SEND: unavailable (transport skipped)` as a machine-readable warning, not a
false green full-send status. The host may hide unsupported send UI if it
supports per-tool capability filtering; otherwise the frozen four-tool catalog
remains unchanged and `mail.send_mail` deterministically returns an Agent-safe
`send_unavailable` policy error without provider/transport side effects.

### Post-v1 dual-Transport redesign (deferred)

Supporting READ/REPLY on one forwarding-mailbox driver while SEND uses another
driver is not a template-only schema change. A future, separately approved
architecture plan must:

1. amend `ARCHITECTURE.md` §3 to define operation-specific Mailbox/Transport
   binding cardinality and resolution;
2. extend `Identity`/`RegisteredIdentity`, Registry persistence, YAML migration,
   lifecycle validation, and service-owned thread bindings;
3. make `PolicyGateway` resolve capabilities from the Transport selected for
   each operation rather than one `identity.transport`;
4. redesign `transaction.send_mail`, `reply_thread`, `search_mail`, and
   `get_thread` injection/resolution so each receives the correct Transport;
5. redesign `MailMcpServer` to construct/catalog multiple adapters and dispatch
   by Identity plus operation without exposing selectors to Agents; and
6. add cross-driver idempotency, thread ownership, reconciliation, redaction,
   migration, and conformance tests.

That redesign is a post-v1 non-goal for this template plan. No v1 acceptance
criterion may rely on simultaneous inbound/outbound drivers.

Current capability consequences must be visible:

| MailTransport | Honest template status |
|---|---|
| Gmail | Reference driver; supports read/search/send/native reply and is the default full-send/reply-capable binding. |
| Microsoft Graph | Full-profile driver: `read-only`, `reply-only`, `new-thread`, and `allow`; native conversation reply is implemented (`createReply` + send). |
| IMAP+SMTP | Bounded driver: `read-only` or `new-thread`; no native reply/thread capability, so it cannot satisfy receive+reply. |
| Himalaya | Bounded optional driver: `read-only` only. |
| Anything else | Unsupported until a catalog driver and capability/account-binding probe exist. |

Driver availability in the library is not sufficient for template support.
MCP resolves each Identity's one `transport` selector through the catalog
(Slice 4c). Graph may be bound for receive+reply and full send when the
account probe proves the address. IMAP+SMTP and Himalaya may be bound in
their honest bounded modes; they must not pretend to support native reply or
full send. Gmail remains the reference/default.

The default `deny-new-send` recipient mode does not itself grant reply. If the
chosen provider/destination/Transport composition lacks native reply,
the template must say that the effective result is receive-only and require the
user to accept a compatible `read-only` Identity mode; it must not advertise
receive+reply.

The normalized discovery result remains operator-only. It may expose public
destination addresses and sanitized usability/reason fields to the setup UI,
but never vendor destination/mailbox IDs, tokens, transport account selectors,
or raw provider payloads. Agent tools continue to expose only Identity names
and Agent-safe message/thread results.

## Target user journey

The ordering below is part of the contract, not UI guidance.

| Step | User experience | Grok Bot host responsibility | Aliaster CLI/internal API responsibility |
|---|---|---|---|
| 1. Confirm | User confirms “Initialize Aliaster Bot.” | Do nothing before confirmation. Allocate an isolated work directory after confirmation. | None. |
| 2. Deploy | No clone/install checklist is shown. | Fetch a pinned Aliaster release/ref, create `.venv`, install the full-send extras, and prepare a disabled MCP registration in one resumable template action. | Expose installable `aliaster` and `aliaster-mcp` entry points and a versioned onboarding manifest. |
| 3. Choose provider | First configuration question is AliasProvider: SimpleLogin, addy.io, or Cloudflare. SimpleLogin is recommended for full send. | Render provider choices and capability limitations from the manifest. | Return provider-neutral component and capability metadata. |
| 4. Collect provider secret | The next control is an encrypted API-key/token input. It is never a normal chat response. | Store the secret in the host vault and inject only the selected provider's environment variable into the discovery subprocess. Redact stdout/stderr and never write the value to `answers.json` or `.env`. | Read the secret from the process environment; reject missing/empty credentials without echoing them. |
| 5. Discover provider state | The user sees choices populated from the account: usable domains, existing public aliases, and every configured forwarding mailbox/destination. The user does not re-type API-known values. | Run discovery immediately after secret collection, render normalized choices and unavailable reasons, and retain only non-secret selections. Do not expose discovery output to the Agent conversation. | Authenticate through the selected provider session facade, traverse all pages, normalize alias-to-destination relationships, and omit all vendor IDs, reverse aliases, tokens, and raw payloads. |
| 6. Choose provider binding | User selects domain, existing alias, forwarding destination, and stable Identity name from discovered data. | Do not show free-text destination as the primary or fallback path. Do not silently rebind an alias to a different destination. | Validate that the selected alias/destination relationship is usable and unambiguous; persist only public values and internal service selectors, never vendor IDs. |
| 7. Principal | User names or confirms the trusted principal. | Keep the value consistent between generated policy and the MCP process environment. | Validate a non-empty principal and generate matching `policy.grants`/`ALIASTER_AGENT` inputs. |
| 8. New-send recipient policy | User chooses `deny-new-send` (recommended default), explicitly confirmed `allow-all`, user-entered `allowlist`, or user-entered `denylist`, then quota. | Render the four named modes. Collect lists only for allowlist/denylist; require a separate high-risk confirmation for allow-all and never insert presets or `*`. | Generate and validate the explicit mode, compatible grants/Identity `send_mode`, list semantics, and audit metadata. Preserve the existing-thread reply exception. |
| 9. Outbound/Transport choice | User chooses `match-forwarding`, `dedicated-outbound`, or explicitly skips. Gmail is the reference default. Existing authorized-user JSON is supplied through an encrypted file/path control. | Show catalog drivers with supported/unsupported reasons. If the preferred path is unsupported/uncredentialed, propose an existing verified dedicated profile as a clearly warned replacement. Never infer Gmail from an email domain. | Verify account address, complete Identity-mode capabilities, and AliasProvider sender compatibility. Persist exactly one Transport. Dedicated fallback replaces it; fresh skip leaves the Identity `CREATED`, while reconfiguration may retain one existing verified binding. |
| 10. Generate | User sees a non-secret summary. | Write a secret-free answers document and invoke generation in the bot work directory. | Atomically produce `identities.yaml` with explicit `state: CREATED` plus non-secret runtime config; reject secrets in YAML. |
| 11. Gate and activate Identity | User sees an effective capability summary before activation. | Run strict prospective-ACTIVE preflight with the exact launch environment, then request audited lifecycle activation and final verification. Keep requested capabilities disabled on any blocking result. | Check policy, the single Identity Transport, principal, credentials, account proof, fallback/skip state, and target ACTIVE capabilities; perform durable `CREATED → ACTIVE` through Registry only after preflight. |
| 12. Activate | Only proven read/reply/send behavior becomes usable. | Start/register the venv-local MCP command with vault values injected at process launch. Apply per-tool filtering when supported; otherwise rely on deterministic policy denial for unavailable frozen tools. Disable/re-gate after changes. | Fail closed again at MCP startup; expose no tools without a usable MailTransport, and never execute unavailable operations. |

The template owns orchestration and encrypted UI. Aliaster owns validation,
normalization, config generation, health semantics, and the Identity boundary.
Neither side may silently compensate for a failed step.

## Host-to-Aliaster contracts

### Template state machine

The first implementation slice should model explicit, resumable states:

```text
UNINITIALIZED
  -> CONFIRMED
  -> DEPLOYED
  -> PROVIDER_SELECTED
  -> PROVIDER_SECRET_BOUND
  -> DISCOVERED
  -> PROVIDER_BINDING_SELECTED
  -> PRINCIPAL_SELECTED
  -> RECIPIENT_POLICY_SELECTED
  -> MAIL_BINDING_DECIDED       # one matched/replacement Transport | skipped
  -> CONFIGURED
  -> PREFLIGHT_PASSED[target lifecycle/capabilities]
  -> IDENTITY_ACTIVATED[audited CREATED -> ACTIVE]
  -> ACTIVE[the proven READ, REPLY, SEND subset]
```

Each ordered onboarding phase has a distinct successor. Principal and
new-send recipient policy are not sub-steps of `PROVIDER_BINDING_SELECTED`;
a host that advances on phase completion must not retry the same linear
state. Slice 1 proof gates require a non-empty principal and an explicit
recipient-policy mode (`deny-new-send`, confirmed `allow-all`, `allowlist`,
or `denylist`) before mail-binding. Full Policy Gateway evaluation of the
four-mode `new_send_recipients` enum, fail-closed legacy migration, and
policy-only re-gate landed in Slice 4a.

A transition failure leaves the template at the previous non-active state.
Only a strict doctor preflight with no blocking finding for the current config
fingerprint may begin Identity activation; activation cannot exceed the
reported READ/REPLY/SEND subset. A fresh skip cannot pass because it has no
Transport. Reconfiguration skip may pass only as a restricted profile when the
one retained binding proves its remaining operations.
Changing a secret, selected alias/destination, matched/dedicated/skip choice,
Transport binding, policy, generated file, or deployed Aliaster version
invalidates the gate result.

### Template-generated Identity lifecycle

The template does **not** accept today's audit-free YAML bootstrap default of
`ACTIVE`. This is an explicit v1 decision:

1. `aliaster init --from-answers` writes every new template Identity with
   `state: CREATED`.
2. Strict doctor supports a prospective `target_state: ACTIVE` preflight. It
   checks the generated config, single Transport, credentials, policy,
   recipient mode, capabilities, and account proof without making the Identity
   Agent-usable.
3. After preflight passes, a trusted onboarding activation command/API calls
   `IdentityRegistry.transition(CREATED, ACTIVE)` with the authenticated
   principal/template actor, reason, config fingerprint, and durable Case-store
   audit.
4. The template verifies the persisted ACTIVE overlay and reruns/finalizes the
   strict gate before starting MCP. Tools stay disabled if transition or final
   verification fails.

For multiple Identities, activation must be transactional or compensating:
partial success does not enable any tools, and every attempted transition is
auditable. The implementation may reuse the existing Registry transition
primitive, but it must add a template-safe orchestration command/API rather
than editing YAML state to `ACTIVE`.

This makes the lifecycle grant explicit and durable. Test fixtures and legacy
operator YAML may retain their compatibility behavior outside the template;
the first-party template path may not rely on an omitted `state` defaulting to
ACTIVE.

### Reconfiguration decision

The template supports a lightweight **policy-only re-gate**. Changing only
principal grants, `new_send_recipients` mode/lists, or quota does not rerun
AliasProvider discovery or the Transport account probe when the provider,
alias, forwarding destination, secret-vault revisions, one Transport binding,
deployed version, and their proof fingerprints are unchanged.

Policy-only flow:

1. Stage the candidate policy without overwriting the last valid config.
2. Require fresh confirmation for `allow-all` and for any Skip-induced
   downgrade; normalize and validate all lists.
3. Disable affected tool activation while strict doctor re-evaluates policy,
   grants, Identity `send_mode`, and the still-current binding proof.
4. Atomically install and audit the candidate policy on success; otherwise keep
   or restore the last valid policy and capability set.

Changing provider, alias, forwarding destination, matched/dedicated choice,
Transport selector/credential, deployed version, or lifecycle state is not
policy-only. It requires relevant rediscovery/account proof and a full gate.
Changing a binding on an ACTIVE Identity also requires an explicit audited
disable/reconfigure/reactivate lifecycle path; it is never mutated in place
while Agent-usable.

Deployment must be idempotent and pinned. The implementation must choose and
document a release/tag/commit policy; it must not execute an unpinned moving
`master` checkout as an opaque install step.

### Secret handoff

The initial provider secret map is:

| Provider | Host vault input | Injected environment name |
|---|---|---|
| SimpleLogin | encrypted text | `SIMPLELOGIN_API_KEY` |
| addy.io | encrypted text | `ADDY_API_KEY` |
| Cloudflare | encrypted text | `CLOUDFLARE_API_TOKEN` |

Transport credentials are collected later. Gmail uses an encrypted file
materialized by the host and referenced by `GMAIL_OAUTH_TOKEN_PATH` (or a
host-approved equivalent already supported by `docs/GMAIL.md`). Graph bearer
tokens and IMAP/SMTP passwords likewise require encrypted inputs when those
bounded drivers become Grok Bot-bindable; Himalaya config paths must reference
host-managed files. The host injects only the credential set for the selected
Transport into its account-binding probe, strict doctor, and MCP process.

Non-secret provider selectors discovered later may use the existing
environment names, including Cloudflare zone/account selectors. Secret values
must win over `.env` by process-environment precedence. The same vault bindings
must be injected into discovery, strict doctor, and MCP launch; secrets must
not be copied into generated `.env`.

### Proposed discovery command

Add a separate trusted onboarding command rather than overloading Agent tools:

```bash
aliaster discover alias-provider --provider simplelogin --json
```

The exact spelling may be adjusted to fit Typer, but it should remain a
distinct operator/onboarding command. Internally, introduce a small
provider-neutral discovery protocol implemented by `SlctlSession`,
`AddySession`, and `CloudflareEmailSession`. This is a sibling to the
write-oriented `AliasProvider` protocol, not an Agent-facing extension of it.

The normalized JSON should be versioned and limited to data required to render
onboarding choices. A target shape is:

```json
{
  "version": 1,
  "provider": "simplelogin",
  "capabilities": ["FORWARD_INBOUND", "REPLY_AS_ALIAS"],
  "domains": [{"domain": "aliases.example", "usable": true}],
  "aliases": [
    {
      "address": "shopping@aliases.example",
      "enabled": true,
      "destination_addresses": ["owner@example.net"]
    }
  ],
  "destinations": [
    {
      "address": "owner@example.net",
      "usable": true,
      "bound_aliases": ["shopping@aliases.example"],
      "unavailable_reason": null
    }
  ],
  "complete": true,
  "warnings": []
}
```

Values above are documentation-only fixtures. Public addresses may be used as
selection values; opaque vendor destination/mailbox IDs remain inside the
session facade. The contract must not include provider IDs, reverse aliases,
contact records, tokens, signed suffixes, raw responses, or transport
credential/account selectors. If a provider cannot prove pagination
completeness, `complete` is false and the template must not offer a potentially
incomplete choice list as authoritative.

SimpleLogin can build this view from alias options/details and alias listing;
addy.io from aliases and recipients; Cloudflare from authorized
accounts/zones, routing rules, and verified destinations. Because the runtime
domain allowlist is not known yet, session facades need a narrowly scoped,
read-only onboarding policy: it may enumerate and normalize provider state,
but all writes remain denied until the user confirms selections and the normal
runtime allowlist is injected. The current Cloudflare session also requires
zone/account IDs before it can open, so token-only account/zone enumeration is
an implementation gap, not something the template may work around by asking
the user to type IDs before discovery.

Discovery output is safe for the host onboarding UI, but it is still operator
configuration data. It should not be inserted into the Agent prompt or become
a fifth MCP tool.

### Answers and generation

Evolve the answers schema rather than storing a raw discovery snapshot.
Answers should contain:

- selected components;
- trusted principal;
- selected public alias and stable Identity name;
- selected public forwarding destination/mailbox address and its validated
  relationship to the public alias;
- explicit new-send recipient mode, user-entered mode-specific lists,
  confirmation state where required, and quota;
- selected send mode; `match-forwarding`, `dedicated-outbound`, or explicit
  skip; exactly one non-secret Transport selector and verified account address;
  and acknowledged replacement-fallback state/reason where applicable;
- non-secret paths/selectors required at runtime; and
- `secrets_in_vault: true`.

It must not contain any provider/transport secret, vendor ID, reverse alias,
raw OAuth JSON, or raw discovery response. Generation remains the authority
that validates component dependencies and capabilities before writing files.

### Strict health profile

Add a machine-readable profile for template activation, proposed as:

```bash
aliaster doctor --profile grokbot --json
```

The existing generic/offline report may remain useful for local diagnosis, but
the template must use the strict profile. For every selected/bound component,
the strict profile must:

- turn a missing or empty live AliasProvider credential into `ERROR`;
- turn a missing or empty live Transport credential into `ERROR` unless its
  explicit Fake flag is set;
- verify credential files exist, are readable, and have the supported basic
  shape (for Gmail, authorized-user credentials rather than a service account);
- turn missing/unmatched `ALIASTER_AGENT` grants into `ERROR`;
- turn missing policy into `ERROR`;
- require a valid explicit new-send recipient mode for Grok Bot;
- accept empty lists only for `deny-new-send` or confirmed `allow-all`;
- reject empty `allowlist`/`denylist`, wildcard entries, an unconfirmed
  `allow-all`, mode/list mismatches, and recipient modes incompatible with
  grants or Identity `send_mode`;
- require every Identity to reference the selected public forwarding
  destination and an explicit outbound choice;
- for `match-forwarding`/`dedicated-outbound`, reject a Transport that lacks
  required operation capabilities, whose account probe cannot verify its
  selected address, or whose outbound account is incompatible with the
  AliasProvider route;
- for skip, reject SEND grants/new-thread Identity modes and report only the
  READ/REPLY subset proved by the one retained Transport during
  reconfiguration; fresh skip has no usable binding;
- preserve existing Identity lifecycle and capability errors; and
- return non-zero if any required check is not green.

The strict profile has deterministic pass/fail semantics but includes the
fresh read-only Transport account probe required for destination binding;
network/authentication/ambiguous-account failures are errors. It must not claim
that mere credential presence proves access. The immediately preceding
provider discovery proves the AliasProvider credential, the Transport probe
proves the selected mailbox binding, and MCP startup remains a final
fail-closed check.

## Ordered delivery slices

Each numbered or lettered slice is an independently landable/reviewable PR and
keeps the four Agent tools frozen. In particular, 4a/4b/4c and 5a/5b must not
be recombined into one implementation PR.

### Slice 1 — Template orchestrator contract

**Status: done.** Implementation: [`src/aliaster/template/`](../src/aliaster/template/)
(`TemplateOrchestrator`, resumable `TemplateState` machine, pinned deploy,
disabled MCP registration, fingerprint invalidation). Ordered phases live on
the existing [`src/aliaster/onboarding.py`](../src/aliaster/onboarding.py)
manifest (`phases`); each phase has a distinct `target_state` with a matching
proof gate (`PRINCIPAL_SELECTED`, `RECIPIENT_POLICY_SELECTED` are not aliases
of `PROVIDER_BINDING_SELECTED`). Host entry: `aliaster template definition` /
`aliaster template confirm-and-deploy --pin-kind commit|tag --pin-ref <sha-or-tag>`
(never `master`, `develop` or `main`) / `TemplateOrchestrator.confirm_and_deploy()`. Later-slice
helpers fail closed. After `CONFIGURED`/`ACTIVE`, `add-identity` and
`apply-policy` rewrite `identities.yaml`; `reprove-binding` re-proves an
unchanged mailbox binding after a pin change from `ACTIVE`;
`install-mcp --target` merges the secret-free Cursor registration.

Deliver:

- a versioned Grok Bot template definition and resumable state machine;
- confirmation-triggered workspace creation, pinned checkout/install, `.venv`,
  full-send dependencies, and a disabled MCP registration;
- manifest metadata sufficient to render ordered onboarding phases; and
- config-fingerprint invalidation of a prior health result.

Acceptance criteria:

1. Before confirmation, no checkout, install, secret request, config write, or
   MCP registration occurs.
2. One confirmed template action reaches `DEPLOYED` without a manual
   clone/pull/venv/install checklist.
3. Re-running deployment is idempotent and does not overwrite user config or
   secrets.
4. The MCP command resolves from the template's venv, not ambient `PATH`.
5. The connector remains disabled until audited Identity activation and final
   verification reach `ACTIVE`; enabled behavior cannot exceed the reported
   effective capability subset.
6. A host-level test records transition order and proves every failure path
   stops before `ACTIVE`.

### Slice 2 — Provider-first flow and encrypted secret handoff

**Status: done.** Implementation: `TemplateOrchestrator.select_provider` /
`bind_provider_secret`, process-environment vault injection
(`consumer_env` / `launch_spec` for discovery, doctor, and MCP), secret-free
`answers.json`, and redaction helpers in `src/aliaster/template/redact.py`.
Host CLI: `aliaster template select-provider` /
`aliaster template bind-provider-secret` (secret is read from the process
environment; there is no `--api-key` flag). Discovery is Slice 3.

Deliver:

- AliasProvider as the first post-deploy question;
- encrypted provider-specific inputs and process-environment injection;
- a secret-free persisted setup state/answers file; and
- redaction rules for commands, stdout/stderr, errors, and host logs.

Acceptance criteria:

1. No domain, alias, Identity, mailbox, or recipient question is asked before
   provider selection and encrypted secret submission.
2. Only the selected provider's credential is requested and injected.
3. Tests use canary values to prove secrets are absent from argv, generated
   files, logs, JSON output, exceptions, and Git status.
4. Missing/empty secret input fails before any provider API request.
5. Discovery, doctor, and MCP receive the same named vault binding without
   copying it into `.env`.

### Slice 3 — Provider discovery behind session facades

**Status: done.** Implementation: `aliaster.discovery` (versioned document,
pagination completeness, recursive forbidden-field check) plus `discover()`
on `SlctlSession`, `AddySession`, and `CloudflareEmailSession`. Host CLI:
`aliaster discover alias-provider --provider <id> --json`. Orchestrator:
`TemplateOrchestrator.discover_provider` after Slice 2 secret bind. MCP
catalog is unchanged (no discovery tool). Slice 4+ remain fail-closed.

**Cloudflare bootstrap decision (token-only):** Discovery enumerates Cloudflare
accounts and zones with `CLOUDFLARE_API_TOKEN` and never prompts for
account/zone IDs. Those IDs never appear in discovery JSON, answers, or Agent
payloads. If the token cannot list accounts/zones (missing Account/Zone Read),
discovery fails closed (`complete: false`, sanitized `unauthorized`) unless
non-secret `CLOUDFLARE_ACCOUNT_ID` / `CLOUDFLARE_ZONE_ID` are already present
in the process environment from a prior runtime binding. There is no
interactive ID prompt and no free-text destination fallback.

Deliver:

- the versioned `aliaster discover alias-provider ... --json` operator command;
- normalized domain/alias/destination discovery, including existing
  alias-to-destination relationships, through all three guarded session
  facades;
- token-only Cloudflare account/zone bootstrap or a documented fail-closed
  limitation selected by the product decision; and
- complete pagination, normalization, deduplication, audit, and redaction.

Acceptance criteria:

1. Mocked provider tests cover zero, one, many, duplicate, disabled/unverified,
   ambiguous, unauthorized, rate-limited, and multi-page results.
2. The command returns only normalized public addresses/domains, booleans,
   capability names, completeness, and sanitized warnings.
3. A recursive forbidden-field test rejects vendor IDs, reverse aliases,
   contacts, tokens, raw payloads, and credential selectors at every depth of
   the serialized discovery command output before the host receives it. A
   separate assertion applies the same invariant to persisted answers/config.
4. Raw clients are used only inside their session facade modules. Discovery
   runs under an explicit read-only bootstrap policy with audit/redaction;
   writes remain deny-all until confirmed domains are injected into the normal
   runtime policy.
5. Pagination truncation or malformed pagination metadata fails closed with
   `complete: false`; it never silently presents a partial authoritative list.
6. The MCP catalog remains exactly four tools and contains no discovery tool.
7. SimpleLogin mailboxes, all paginated addy recipients, and all paginated
   Cloudflare destinations are normalized with alias-binding and usability
   information; inactive/unverified destinations cannot be selected.
8. Zero usable destinations stops setup with a provider-configuration message
   and rediscovery action, not a free-text email fallback.

### Slice 4a — Discovery selection and recipient Policy

**Status: done.** Implementation: `TemplateOrchestrator.select_provider_binding`
/ `select_principal` / `select_recipient_policy` / `apply_policy_edit`;
`aliaster.template.selection` (complete-discovery, no index, proven
relationships); answers schema + `generate_config` `new_send_recipients`;
`aliaster.policy` four-mode enum with fail-closed legacy migration;
Gateway/`EnforcedSendPolicy` evaluation, audit, and `reply_thread` exception.
Host CLI: `aliaster template select-binding` / `select-principal` /
`select-recipient-policy`. Slice 4b implements mail binding and CONFIGURED
generation. Slice 4c lands catalog-driven MCP/runtime Transport wiring.

Deliver the fixed selection order through principal and
`new_send_recipients`. Update the answers schema and config generator for
discovered domain/alias/destination choices. Extend Policy parsing and Gateway
evaluation with the confirmed four-mode enum, denylist behavior, explicit
allow-all acknowledgement, and fail-closed legacy migration.

Acceptance criteria:

1. Every selected API-known domain, alias, and forwarding destination comes
   from complete discovery rather than being retyped.
2. Every usable destination is offered; multiple destinations are preserved
   and no item is selected by list position.
3. The chosen public alias becomes an explicitly named Identity. Provider IDs
   and raw discovery data are absent from generated config.
4. Alias/domain/destination relationships are accepted only when discovery
   proves them. A provider mutation requires a separate confirmed write or is
   rejected.
5. AliasProvider domain allowlist derives only from confirmed selections;
   empty remains deny-all.
6. Recipient policy visibly defaults to `deny-new-send`.
7. `allow-all` is a confirmed product mode, represented only by its enum plus
   separate acknowledgement. `*`, missing mode, empty denylist, or migration
   defaults cannot enable it.
8. Allowlist/denylist require user-entered normalized values and ship no default
   preset. Existing exact-email and domain/subdomain semantics remain.
9. Gateway tests cover all modes, malformed/empty/mismatched lists,
   grant/send-mode mismatch, quota ordering, and no side effect on denial.
10. `reply_thread` to the verified existing counterpart remains outside the
    new-send filter; future new CC/BCC addresses are filtered.
11. Principal and `ALIASTER_AGENT` cannot diverge. `send_mode` is explicit and
    compatible with recipient policy; missing does not imply `allow`.
12. Config writes are atomic and secret-free; component `requires`/`rules` are
    enforced by generation as well as UI.
13. Policy activation/decision audit records mode, config fingerprint,
    allow-all acknowledgement where applicable, and Agent-safe outcome.
14. Policy-only edits use the lightweight re-gate when provider/binding/proof
    fingerprints are unchanged; tests prove no provider rediscovery or
    Transport probe occurs.
15. Provider, alias, destination, secret, Transport, version, or lifecycle
    changes reject the lightweight path and require the documented full gate.

### Slice 4b — V1 single-Transport choice, fallback, and Skip

**Status: done.** Implementation: `TemplateOrchestrator.select_mail_binding` /
`generate_config`; `aliaster.template.mail_binding` (catalog honesty, account
probe, AliasProvider sender compatibility, warned dedicated fallback, Skip);
answers `mail_binding` schema; config generation of exactly one Identity
Transport selector and template `state: CREATED`. Host CLI:
`aliaster template select-mail-binding` / `generate-config` /
`add-identity` / `apply-policy`. Match-forwarding proves the account via
Gmail `users.getProfile` on `GMAIL_OAUTH_TOKEN_PATH`. Slice 4c lands
catalog-driven MCP/runtime Transport wiring so Graph (full profile, including
native reply), IMAP+SMTP, and Himalaya are Grok Bot-bindable in the modes
they actually implement.

Deliver `match-forwarding`, `dedicated-outbound` replacement, and explicit
Skip using the existing one-Mailbox/one-Transport-per-Identity model.

Acceptance criteria:

1. The schema persists exactly one Identity Transport selector. No v1 config,
   Registry, Gateway, transaction, or MCP path assumes simultaneous
   inbound/outbound drivers.
2. Match-forwarding proves that the one Transport account operates the
   discovered forwarding destination.
3. Dedicated-outbound may use a different address, but replaces the one
   Transport. The template explicitly reports that read/reply are unavailable
   unless that same Transport proves them.
4. The Transport probe verifies account address; the AliasProvider verifies
   sender/reverse-route compatibility. Email domain never selects a driver.
5. Missing preferred credentials first offers repair. A preconfigured
   dedicated profile is proposed only after credential, capability, account,
   and AliasProvider validation.
6. Fallback visibly reports preferred-path failure, replacement binding, and
   capability loss; requires acknowledgement; and writes a durable reason.
   Tokens are never copied between profiles.
7. If neither path supports requested SEND, the template offers repair,
   back-navigation, or explicit Skip and never invents Gmail.
8. Fresh Skip leaves the new Identity `CREATED`, reports no Aliaster mail
   capability, and activates no tools.
9. Reconfiguration Skip may retain one existing freshly verified Transport and
   derive read-only/reply-only honestly; SEND/new-thread are removed after
   confirmed downgrade to `deny-new-send`.
10. Dedicated/matched/skip state and non-secret account address never become
    Agent fields; public Identity alias remains stable.
11. SimpleLogin + Gmail can produce full-send or reply-only configurations.
    addy/Cloudflare and optional transports remain bounded by actual
    capabilities.
12. Unit/e2e tests cover matched success, replacement fallback, capability
    loss, invalid sender route, missing credentials, fresh Skip, retained Skip,
    and zero provider/transport effects on denied operations.

### Slice 4c — Catalog-driven MCP/runtime Transport wiring

**Status: done.** Implementation: `aliaster.runtime.IdentityTransportPool`;
`MailMcpServer.from_env` / tool dispatch resolve each Identity's one catalog
selector and pass that same `MailTransport` into existing `send_mail` /
`reply_thread` / `search_mail` / `get_thread` calls. Template catalog marks
Graph Grok Bot-bindable for every send_mode (native conversation reply
included). IMAP+SMTP and Himalaya remain bindable only in their honest
bounded modes. Missing/unknown selectors and adapter construction failures
fail closed with no Gmail fallback. Frozen four-tool catalog unchanged.

This slice is required before a non-Gmail driver is labeled Grok Bot-bindable.
It remains single-Transport-per-Identity; post-v1 dual dispatch is not included.

Acceptance criteria:

1. Runtime resolves each Identity's one `transport` selector through the
   catalog instead of constructing Gmail unconditionally.
2. MCP resolves the selected Identity's one adapter and passes that same
   `MailTransport` into the existing operation call; transaction function
   signatures do not gain separate inbound/outbound arguments.
3. Reply/thread resolution fails closed on ambiguity and never switches to a
   second driver.
4. Gmail remains the reference. Graph claims the full transport profile
   (including native conversation reply). IMAP+SMTP and Himalaya expose only
   their honest bounded modes.
5. Missing/unknown selectors and adapter construction failures stop startup or
   the affected Identity before any tool side effect; no Gmail fallback.
6. Cross-Identity/catalog tests cover one selector per Identity, mixed
   configured drivers where supported, capability mismatch, redaction, and the
   frozen four-tool catalog.

### Slice 5a — Tighten doctor for the Grok Bot gate

**Status: done.** Implementation: `aliaster doctor --profile grokbot --json`
(strict AliasProvider + selected Transport credentials, forwarding-destination
binding, read-only account-probe, Fake flags only for `local`/offline,
stable check names, effective capability set). Orchestrator:
`TemplateOrchestrator.run_preflight`. MCP startup constructs claimed
AliasProvider/Transport bindings immediately. Slice 5b remains fail-closed.

Acceptance criteria:

1. Empty/unset `SIMPLELOGIN_API_KEY` makes a requested default full-send
   composition report `ok: false` and exit non-zero.
2. A missing/unreadable `gmail-token.json` makes the preferred Gmail binding
   fail even when the path variable is non-empty; equivalent missing
   credentials fail for the selected bounded Transport. A validated,
   acknowledged dedicated fallback may satisfy outbound SEND instead.
3. Provider and transport Fake flags satisfy only explicitly allowed
   test/local profiles; the production template never sets them.
4. Missing policy, principal/grant mismatch, capability mismatch, unknown or
   missing recipient mode, unconfirmed `allow-all`, empty allowlist/denylist,
   mode/list mismatch, and recipient-mode/send-mode mismatch each block
   activation. A valid explicit `deny-new-send` with empty lists is green.
5. JSON check names/statuses are stable enough for the host to render without
   parsing prose.
6. The template does not register/enable `mail.*` after any warning designated
   gate-blocking or any error.
7. Unit tests retain local diagnostic behavior where intentionally supported
   and add end-to-end template-gate cases for the reported false-green setup.
8. MCP startup fails immediately when any binding claimed by the effective
   capability set cannot be constructed; it does not defer failure until the
   first tool call or silently fall back to Gmail.
9. Missing destination address, unknown Transport selector, account/address
   mismatch, stale probe fingerprint, or insufficient Transport capabilities
   each produce a stable machine-readable error for the claimed operation.
   Activation is blocked until the user repairs it or explicitly chooses a
   valid fallback/skip downgrade with a smaller proved capability set.
10. Valid acknowledged dedicated fallback reports the preferred path failure
    as WARN, the replacement single Transport as OK, and only the complete
    Identity capability set that replacement proves.
11. Explicit skip reports `SEND: unavailable (transport skipped)` as WARN and
    can pass only on reconfiguration when the one retained Transport proves the
    restricted Identity mode. It is not a green full-send report.
12. Fresh Skip/no single Transport is ERROR and enables no `mail.*` tools.
    Skip combined with SEND grant, a new-thread Identity mode, or
    allow-all/allowlist/denylist is ERROR until the user confirms the
    fail-closed downgrade.
13. JSON exposes an explicit effective capability set so the host can filter
    unavailable tools when supported; otherwise unavailable operations return
    Agent-safe policy errors with no external side effect.

### Slice 5b — Audited template lifecycle activation

**Status: done.** Implementation: `aliaster.template.activation`
(`activate_created_identities`, YAML CREATED provenance, compensating
multi-Identity Registry transactions) plus
`TemplateOrchestrator.activate_identity` / `finalize_activation`. Host CLI:
`aliaster template activate-identity` / `aliaster template finalize`.
Template YAML stays `CREATED`; ACTIVE is the SQLite overlay from
`IdentityRegistry.transition`. MCP stays disabled until final verification.

Deliver the explicit template lifecycle decision: generate `CREATED`, preflight
for prospective ACTIVE, transition through Registry audit, verify persisted
ACTIVE, then start MCP.

Acceptance criteria:

1. New template answers always generate `state: CREATED`; omission never
   inherits the legacy YAML `ACTIVE` default.
2. CREATED Identities are not Agent-usable and no tool is activated before
   strict preflight.
3. Preflight evaluates the target ACTIVE state, the one Transport binding,
   policy, recipient mode, credentials, and capabilities without changing
   lifecycle.
4. Gate pass invokes a trusted onboarding API/command that calls
   `IdentityRegistry.transition(CREATED, ACTIVE)` with actor, reason, config
   fingerprint, and durable store.
5. Directly editing generated YAML to ACTIVE is not the template activation
   path and fails template provenance/gate validation.
6. Transition failure or partial multi-Identity activation enables no tools;
   all attempts are audited and rollback/compensation behavior is tested.
7. Final verification reads persisted ACTIVE state and the same config/vault
   fingerprints before MCP starts.

### Slice 6 — Template docs and examples

**Status: done.** Host schema:
[`integrations/grokbot/connector.json`](../integrations/grokbot/connector.json)
(venv-local command, `${secret:}` / `${secret_file:}` validated against
`aliaster.template.host_schema`). Answers example:
[`integrations/grokbot/onboarding.answers.example.json`](../integrations/grokbot/onboarding.answers.example.json)
(versioned discovery / recipient policy / single-Transport / CREATED).
Operator troubleshooting and re-gating:
[`integrations/grokbot/README.md`](../integrations/grokbot/README.md).
Normative Policy + Identity/Agent updates:
[`ARCHITECTURE.md`](./ARCHITECTURE.md), [`PLAN_REVIEW.md`](./PLAN_REVIEW.md),
[`MCP.md`](./MCP.md), [`GMAIL.md`](./GMAIL.md).

Deliver:

- replacement of `integrations/grokbot/connector.json` with the validated,
  deployable host schema using the venv-local command and no hardcoded operator
  domain/account;
- replacement of `integrations/grokbot/onboarding.answers.example.json` with
  the versioned, secret-free discovery/recipient/single-Transport/CREATED
  schema;
- operator troubleshooting and re-gating instructions; and
- updates to `ARCHITECTURE.md`, `PLAN_REVIEW.md`, `MCP.md`, `GMAIL.md`, and
  `integrations/grokbot/README.md` that define the new Policy model while
  preserving the Identity/Agent boundary.

Acceptance criteria:

1. A clean-room fixture completes confirm -> deploy -> discover -> choose
   domain/alias/destination -> policy -> bind Transport -> strict doctor ->
   activate without hand-editing `.env`.
2. All examples use obvious documentation domains/accounts and placeholders;
   no real operator value or secret is committed.
3. Both current placeholder artifacts are replaced, not merely syntax-checked
   or annotated. Secret-substitution and encrypted-file syntax is validated
   against the actual Grok Bot template schema.
4. Troubleshooting never recommends pasting a token into chat, manually typing
   an API-known destination, silently weakening policy, or selecting a
   Transport that cannot prove the mailbox binding.
5. The docs distinguish the local `aliaster gmail authorize` command from the host's own authorization UX. The former is implemented.
   The latter, along with real first-time authorization and mounting the refresh cache, still needs on-site acceptance.
6. Architecture/Policy review explicitly approves named `allow-all` and
   denylist semantics, the existing-thread reply exception, audit requirements,
   and fail-closed migration from legacy allowlists.
7. Docs distinguish forwarding destination from the one v1 Identity Transport;
   explain matched, replacement dedicated fallback, and skip semantics without
   implying dual operation bindings.
8. `ARCHITECTURE.md` §3 explicitly remains one Mailbox/Transport per Identity
   for v1. The post-v1 dual-Transport redesign is documented as deferred rather
   than partially amended into v1.
9. Lifecycle docs state that first-party template Identities are generated
   CREATED and become ACTIVE only through an audited gate transition.

## Pin upgrade and rollback

Deploy pins are immutable commits or release tags. `main`, `master`,
`develop`, and `HEAD` are rejected. The 0.x upgrade, including required
`request_id`, read isolation, and schema rollback, is in
[`UPGRADE.md`](./UPGRADE.md). Changing the pin on an already-`ACTIVE` workspace
invalidates `binding_proof_fingerprint` (it includes `pin_ref` and template
version). `deploy` refreshes health and disables MCP; it does **not** re-prove
the mailbox binding. `select-mail-binding` refuses `ACTIVE`. `apply-policy`
refuses because the proof fingerprint changed. Do not hand-edit `state.json`.

### Upgrade an ACTIVE deployment (unchanged binding)

Operator commands (`reprove-binding`, `preflight`, `activate-identity`,
`finalize`, and `aliaster doctor`) read AliasProvider/Transport secrets
from the process environment or from the same credential-file resolver
described in [`MCP.md`](./MCP.md). `ALIASTER_GMAIL_FAKE` is never honored
on this production path. Example workspace `~/.config/aliaster/grokbot`:

```text
aliaster template deploy --workspace ~/.config/aliaster/grokbot \
  --pin-kind commit --pin-ref <40-or-64-hex-sha> --pin-source <reviewed-checkout-or-url>

aliaster template reprove-binding --workspace ~/.config/aliaster/grokbot
aliaster template preflight --workspace ~/.config/aliaster/grokbot
aliaster template activate-identity --workspace ~/.config/aliaster/grokbot
aliaster template finalize --workspace ~/.config/aliaster/grokbot
aliaster template install-mcp --workspace ~/.config/aliaster/grokbot \
  --target ~/.cursor/mcp.json
```

`reprove-binding` re-runs provider discovery and a live Transport probe under
the new pin. It is allowed from `CONFIGURED`, `PREFLIGHT_PASSED`,
`IDENTITY_ACTIVATED`, and `ACTIVE`. Intermediate gate states reset to
`CONFIGURED` before persist so a stale health record cannot linger as a
passed preflight. User choices are not re-asked. The stored alias, forwarding
destination, Transport account, grants, recipient policy, Transport catalog,
mailbox forwarding provider, and `cases.db` Registry rows must still be
what live discovery/probe prove. Extra Identities already present in stored
selections (sanctioned `add-identity`, still CREATED pending re-activation)
are accepted. YAML or Registry extras that are not in selections, or
cleared transport/forwarding/alias_provider, fail closed. On success it
rewrites `binding_proof_fingerprint` and `credential_proof_fingerprint`,
caches the proved Gmail account digest, and appends a `binding_reproved`
setup-audit entry. State is persisted before Cursor `mcp.json` is refreshed.
MCP stays disabled until preflight → activate-identity → finalize. MCP
startup does not perform a live Gmail `users.getProfile`; use that cached
binding.

If alias, forwarding destination, Transport account, or recipient policy
differ, the command fails closed. Use the existing full reconfigure flow
(disable / rediscover / re-bind / re-gate). It will not silently bless a
changed binding.

### Re-gate an ACTIVE deployment (add-identity / credential rotation)

`edit-policy` is policy-only. After ACTIVE, these changes use the same
full sequence as a pin upgrade:

```text
aliaster template reprove-binding --workspace ~/.config/aliaster/grokbot
aliaster template preflight --workspace ~/.config/aliaster/grokbot
aliaster template activate-identity --workspace ~/.config/aliaster/grokbot
aliaster template finalize --workspace ~/.config/aliaster/grokbot
aliaster template install-mcp --workspace ~/.config/aliaster/grokbot \
  --target ~/.cursor/mcp.json
```

| Change on an already-ACTIVE workspace | `reprove-binding` | Then |
|---|---|---|
| `add-identity` only (same mailbox, account, policy) | Optional; succeeds for selections-backed extras | preflight → activate-identity → finalize |
| Transport credential rotation (same path, new bytes) | Required | preflight → activate-identity → finalize |
| Pin / template version change | Required | preflight → activate-identity → finalize |
| Any combination of the above | Required | preflight → activate-identity → finalize |
| Principal / recipient mode / lists / quota only | Do not use this sequence | `edit-policy` (keeps the last full activation fingerprint and writes `policy_revalidation`) |

`activate-identity` is a new activation root. Finalize and the MCP runtime
gate accept a CREATED→ACTIVE event that carries the current config
fingerprint. A leftover `activation_config_fingerprint` from an earlier
`edit-policy` does not require another `policy_revalidation` after that
full activation. `edit-policy` is not a recovery path for add-identity or
credential rotation: it still refuses stale health or a changed credential
digest. YAML extras that were never selected, a Transport account that no
longer matches the probe, unaudited ACTIVE overlays, a hand-edited
`identities.yaml` policy that does not match stored selections, and
policy edits without revalidation still fail closed. Recipient policy
and grants change only through `edit-policy` / `apply-policy`.

### Rollback

Redeploy the previous reviewed commit or tag with the same sequence
(`deploy` → `reprove-binding` → `preflight` → `activate-identity` →
`finalize`). Never pin `master`, `develop` or `main`.

### Cursor MCP after finalize

`install-mcp` writes only `ALIASTER_CONFIG` / `ALIASTER_CASES` /
`ALIASTER_AGENT`. Local stdio hosts resolve credentials at `aliaster-mcp`
startup from file paths, never from secret values in `mcp.json`. See
[`MCP.md`](./MCP.md).

## Cross-slice test matrix

Minimum end-to-end fixtures:

| Provider | Transport | Identity mode | Recipient mode | Expected result |
|---|---|---|---|---|
| SimpleLogin | Gmail | `reply-only` | `deny-new-send` | Recommended default; receive/reply green and every `send_mail` denied |
| SimpleLogin | Gmail | `allow` | `allow-all` confirmed | New send allowed subject to grants, quota, lifecycle, and capabilities |
| SimpleLogin | Gmail | `allow` | `allow-all` unconfirmed or `*` | Configuration rejected |
| SimpleLogin | Gmail | `allow` | non-empty `allowlist` | Matching exact email/domain allowed; others denied |
| SimpleLogin | Gmail | `allow` | non-empty `denylist` | Matching exact email/domain denied; others allowed |
| SimpleLogin | Gmail | `allow` | empty allowlist/denylist | Configuration rejected; never inferred as allow-all |
| SimpleLogin key empty; Gmail token valid | Gmail matched forwarding | `allow` | any send-capable mode | AliasProvider credential ERROR; no provider call or activation |
| SimpleLogin key valid; Gmail token missing, no fallback | Gmail matched forwarding | `allow` | any send-capable mode | Transport credential ERROR; repair/fallback/Skip offered independently |
| addy.io | Gmail | `reply-only` | `deny-new-send` | Green when supported and explicitly selected |
| addy.io | Gmail | `allow` | any | Rejected before config activation |
| Cloudflare | Gmail | `read-only` | `deny-new-send` | Green only with resolvable account/zone and verified destination; receive-only |
| Cloudflare | Gmail | `reply-only` or `allow` | any | Rejected by capabilities |
| Any reply-capable composition | Any | reply-capable | any recipient mode | Existing bound counterpart reply bypasses new-send filter |
| Any | Any | Any | Any | No fifth MCP tool and no forbidden field in Agent-visible output |

Lifecycle/reconfiguration fixtures:

| Case | Expected result |
|---|---|
| Fresh generated Identity | Explicit `state: CREATED`; no Agent tool use before activation |
| Preflight passes | Audited Registry CREATED→ACTIVE with actor, reason, and config fingerprint, followed by final verification |
| Direct YAML ACTIVE or partial multi-Identity transition | Template provenance/gate failure; no tool activation |
| Recipient policy/quota-only edit with unchanged proof fingerprints | Lightweight re-gate; no provider rediscovery or Transport probe |
| Alias/destination/Transport/secret/version change | Full rediscovery/probe/gate and audited lifecycle path where binding changes |
| ACTIVE pin/version change, same alias/destination/account/policy | `reprove-binding` re-proves, records `binding_reproved`, then preflight → activate-identity → finalize; MCP stays disabled until finalize |
| ACTIVE pin/version change, alias/destination/account/policy differ | `reprove-binding` fails closed; full reconfigure required; no fingerprint rewrite |
| ACTIVE `add-identity` (selections + YAML, discovery-proved extra alias) | Optional `reprove-binding` accepts the extra CREATED Identity; then preflight → activate-identity → finalize; new activation is the finalize reference |
| ACTIVE Transport credential rotation (same account, new file bytes) | `reprove-binding` refreshes credential/Gmail proofs, then preflight → activate-identity → finalize |
| ACTIVE add-identity **and** credential rotation (after a prior `edit-policy`) | Same full sequence; must not require a policy-only revalidation workaround or `cases.db` edits |
| YAML/Registry Identity not in stored selections, or previously-ACTIVE row forced CREATED | `reprove-binding` fails closed; full reconfigure required |

Forwarding/Transport binding fixtures:

| Discovery/binding case | Expected result |
|---|---|
| Provider returns multiple usable destinations | All are shown; selecting the second/last works without index assumptions |
| Destination is inactive, unverified, duplicated, or from an incomplete page set | Unselectable or discovery-blocking with a sanitized reason |
| Existing alias is bound to destination A, user selects destination B | Separate confirmed write required or pair rejected; no silent rebind |
| Gmail read-only profile proves the selected destination | Binding may proceed when Identity-mode capabilities also match |
| Address has a Gmail-looking domain but probe does not prove access | Unsupported; domain does not infer Gmail |
| Graph selected for receive+reply | Supported when the account probe proves native reply (`REPLY_THREAD` + `NATIVE_THREAD_REF`) |
| IMAP+SMTP selected for receive+reply | Unsupported because native reply/thread capability is absent |
| Himalaya selected for anything beyond read-only | Unsupported by capability set |
| Optional driver selected with MCP Transport resolution | Honest bounded modes may bind; receive+reply still requires native reply |
| Preferred forwarding provider unsupported; verified dedicated outbound exists | Warn, require acknowledgement, replace the one Transport, and report capability loss |
| Preferred Transport token missing; verified dedicated outbound exists | Repair prompt first, then acknowledged dedicated fallback; never copy credentials |
| Dedicated outbound can send but cannot use the AliasProvider route | Fallback rejected; raw mailbox address never replaces the public Identity alias |
| Dedicated replacement proves new-thread SEND but cannot access forwarding mailbox | Single-Transport `new-thread` may be available; READ/REPLY remain unavailable and no second driver is retained |
| Reconfiguration Skip retains one verified native read/reply Transport | Restricted activation with SEND unavailable warning and deterministic send denial |
| Reconfiguration Skip retains one READ/SEARCH-only Transport | Read-only activation; no claim of reply or send |
| Fresh Skip/no usable single Transport | Identity remains CREATED; doctor ERROR and no `mail.*` activation |
| Explicit Skip while broad recipient mode/SEND grant remains | Configuration ERROR until explicit downgrade to `deny-new-send` |
| Unknown mail provider/no catalog driver and no dedicated fallback | Offer Skip/downgrade; no invented Transport |
| Any v1 fixture proposes two Transport selectors for one Identity | Schema/generation rejection before activation |
| Any successful binding | Generated/Agent-visible data contains no vendor destination IDs or credential selectors |

All network tests should use hermetic HTTP mocks by default. Optional live
smoke tests must be opt-in, read-only, and supplied credentials solely through
the host/runtime environment.

## Non-goals

- A generic mail/provider management console or new Agent-facing discovery,
  alias, contact, OAuth, mailbox, or transport tools.
- Exposing reverse aliases, provider IDs, mailbox selectors, tokens, or raw
  provider responses to Agents.
- Moving `prepare-send` or contact operations into MCP.
- Dual inbound/outbound Transports for one Identity in v1. Dedicated fallback
  replaces the single Transport; the operation-specific transaction/MCP/
  Gateway/Registry redesign is deferred to the post-v1 section.
- Free-text forwarding-mailbox entry as the normal/fallback path, silently
  rebinding an alias, inferring Transport from an email domain, or silently
  substituting Gmail for an unsupported mailbox.
- Wildcard syntax, implicit/unconfirmed allow-all, empty-denylist-as-allow-all,
  baked-in recipient presets, implicit operator domains/accounts, or
  permissive fallback when configuration is incomplete. The explicit,
  confirmed `allow-all` enum is in scope as a reviewed Policy model change.
- Loading `identities.example.yaml` at runtime.
- Replacing session facades with bare vendor clients.
- Expanding addy.io/Cloudflare capabilities to imitate SimpleLogin.
- Implementing first-time OAuth or provider pagination fixes in this
  planning PR.
- Merging this PR or any implementation PR without review; no self-merge.

## Risks and dependencies

1. **Grok Bot host contract is not checked in.** The repository does not define
   the real template manifest, lifecycle hooks, encrypted text/file input
   schema, vault substitution syntax, or disabled-tool activation primitive.
   Those must be confirmed before Slice 1 can be called deployable.
2. **Gmail OAuth host wiring still needs acceptance.** The local command supports first-time Desktop loopback authorization,
   can configure a persistent refresh cache separately, and leaves the injected seed unchanged. The template host still receives an already-authorized file.
   The host's own callback, encrypted cache mount, and clean-instance flow have not been verified on site.
3. **Cloudflare hotfix is parallel and stale.**
   [PR #33](https://github.com/zonzideka/aliaster/pull/33) fixes Cloudflare
   `Address.verified` handling as strict RFC3339. It is still open and its base
   is stale/conflicting after the rebrand. It should be rebased and reviewed
   separately. It is outside this template plan unless Cloudflare destination
   discovery depends on the same verifier, in which case Slice 3 must consume
   the landed fix rather than duplicate it.
4. **Provider discovery pagination needs hardening.** Existing provider reads
   use different pagination conventions. addy.io recipient listing is
   currently unpaginated, and prior review also identified Cloudflare rule
   matching/pagination-adjacent P2s. Partial discovery could cause the wrong
   alias/destination choice; `complete: false` is therefore gate-blocking.
5. **Cloudflare bootstrapping needs more than the current session shape.**
   Current config requires zone/account IDs before constructing the session,
   while the target journey supplies the token first. Account/zone enumeration
   needs appropriate token scopes and a guarded bootstrap path.
6. **Discovery data is sensitive operator metadata.** Even without vendor IDs,
   alias and forwarding addresses must be excluded from Agent prompts and
   redacted from telemetry not intended for setup diagnostics.
7. **Gate/runtime drift.** A doctor process and MCP process can see different
   files or env values. The host must bind both from the same config
   fingerprint and vault revision, then invalidate health on change.
8. **Supply-chain/update policy.** Automatic deployment must pin a reviewed
   artifact/ref. Upgrades and rollback are the host sequence in
   [Pin upgrade and rollback](#pin-upgrade-and-rollback): `deploy` a new
   commit/tag, then `reprove-binding` → preflight → activate-identity →
   finalize. “Clone current master” is not a sufficient production policy.
9. **Broad recipient modes increase blast radius.** `allow-all` and denylist
   intentionally permit recipients that an allowlist would reject. A missed
   denylist entry is an allow, so both modes need unmistakable UX, durable
   activation/decision audit, normal quota enforcement, and re-confirmation
   whenever the principal, mode, lists, or config fingerprint changes.
10. **Legacy policy migration must never broaden access.** Missing/empty legacy
    allowlists map to `deny-new-send`; only a non-empty legacy allowlist maps to
    the new allowlist mode. No legacy state can infer allow-all or denylist.
11. **Forwarding address and Transport account are different facts.** Provider
    discovery proves where aliases forward; it does not prove that the supplied
    Gmail/Graph/IMAP/Himalaya credential can operate that mailbox. A stale or
    guessed mapping could read/send through the wrong account, so activation
    requires a fresh read-only account-binding proof tied to the config
    fingerprint.
12. **Library driver availability now matches Grok Bot runtime wiring.**
    Graph, IMAP+SMTP, and Himalaya exist with bounded capabilities. MCP resolves
    the configured Transport catalog (Slice 4c) and must still distinguish
    “driver exists” from “this Identity mode is supported”.
13. **Dedicated outbound is not automatically alias-authorized.** A Transport
    account may be able to send ordinary mail yet be rejected by a
    provider-private reverse/correspondent route. Fallback must prove that
    composition and must never expose the dedicated address as the public
    Identity by accident.
14. **Fallback can surprise the operator.** Switching from the forwarding
    mailbox to a dedicated sender changes account access and audit context.
    The default candidate is useful, but activation requires a visible warning,
    acknowledgement, reason, and config-fingerprint invalidation.
15. **Dual-Transport pressure must not leak into v1.** Dedicated replacement can
    reduce READ/REPLY, which may tempt implementation to retain the old driver
    privately. Doing so would bypass the v1 schema and current call graph.
    Simultaneous drivers require the complete post-v1 Registry/Gateway/
    transaction/MCP/Architecture redesign above.
16. **Template lifecycle differs from legacy YAML bootstrap.** Existing omitted
    state defaults ACTIVE without a transition event. The template must
    explicitly generate CREATED, preflight, and audit CREATED→ACTIVE; otherwise
    its gate result is not lifecycle provenance.

## Open product/host questions

These cannot be answered from the current repository:

1. What is the authoritative Grok Bot template schema for repository deploy
   hooks, encrypted text inputs, encrypted file inputs, vault references, and
   enabling/disabling MCP tools?
2. Should production templates pin Aliaster release tags, immutable commits, or
   a signed package artifact, and who initiates upgrades?
3. For Gmail v1, does the user upload an already-authorized token JSON, or must
   the template own a first-time OAuth callback/device flow? If it owns OAuth,
   where are refresh tokens persisted after renewal?
4. Should addy.io and Cloudflare appear as selectable limited-mode providers in
   the first published template, or be shown as “coming later” while the
   full-send SimpleLogin path ships first?
5. Is v1 onboarding limited to selecting an existing alias, or must it offer a
   trusted create-alias path when discovery returns none? Creation would need a
   separate explicit confirmation and audited write; it is not discovery.
6. May a Cloudflare token enumerate allowed accounts/zones, and what minimum
   scopes should the template request? If enumeration is forbidden, which
   host-owned secure selection mechanism replaces manual ID typing?
7. Should `doctor --profile grokbot` remain a template-specific strict profile,
   or should missing live credentials become errors for the default doctor
   command as well?
8. For each Transport, which account/profile API and alias metadata constitute
   sufficient proof that the authenticated account can operate a discovered
   forwarding address (especially addresses that are aliases rather than the
   account's primary address)? Until specified and tested, that binding is
   unsupported.
9. Where are reusable dedicated outbound profiles cataloged, and what
   non-secret stable selector can the template use without exposing OAuth
   profile or mailbox IDs to the Agent?
10. Does the Grok Bot host support per-tool capability filtering? If not, the
    template must keep the frozen four-tool catalog and render restricted mode
    clearly while Aliaster deterministically denies unavailable operations.

Until these are resolved, implementation should preserve explicit extension
points and fail closed rather than invent host behavior.
