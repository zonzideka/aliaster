# aliaster / SimpleLogin control plane — design document

> Status: MVP / Phase A adapter is implemented (Python 3.11+); only the deployment host is still open
> Date: 2026-08-22  
> Readers: Quazi / Baozi  
> Related account: SimpleLogin Premium; the custom domain and mailbox are configured by the operator (env / `identities.yaml`) and are not hardcoded

---

## 1. Background and motivation

SimpleLogin **does not provide outbound SMTP**. `mx1.simplelogin.co` is an inbound MX. It cannot be the submission server for Gmail "Send mail as". Therefore:

- **Receiving**: alias → SimpleLogin forward → the bound mailbox (`identities.yaml` `mailboxes`, not a code default)
- **Sending as an alias**: first create a **Contact (reverse alias)** under the alias, then send to `reverse_alias_address`. Only then does the other party see that alias as From

While handling a Cursor support case (ticket T-F4563), reverse aliases were created by hand in the Web UI and then sent through Gmail. The flow is repeatable and easy to get wrong, so it belongs in a tool.

There is **no** official Cursor/MCP connector. The public REST API (`Authentication: <API Key>`) is enough to cover alias and contact management.

---

> **Layer note**: this document describes the **SimpleLogin adapter (slctl)**.  
> The full Agent-facing system is [`ARCHITECTURE.md`](./ARCHITECTURE.md) in this directory (Mail Identity Layer).  
> An Agent must not depend on this API directly. The identity proxy layer calls slctl.  
> The Phase A identity layer lives in `aliaster` (`prepare_send_transport` is **INTERNAL** and writes SimpleLogin only through `SlctlSession`; the default `to_dict()` omits the reverse alias; aliaster does not chain Gmail itself).

---

## 2. One-sentence goal

Build an **alias / forwarding control plane** (`slctl`): it manages "how mail is routed, and which identity it is sent as". It does **not** manage mail bodies. Reading, searching, and sending bodies is the **Gmail adapter** inside the Mail Identity Layer (existing Gmail MCP capability can be reused).

**Internal** place in the product loop:

```
Agent: send_mail(identity, recipient, ...)
    → Mail Identity Layer
        → SlctlSession.create_contact(alias, recipient)
        → reverse_alias_address (in-process only)
        → Gmail adapter.send(to=reverse_alias_address, ...)
    → Agent: opaque `message_id` / `thread_id` / `case_id`
```

`reply_thread` for an existing inbound thread uses the native Gmail reply and does not call
`create_contact`. A human operator can still use the CLI to inspect the adapter, but an Agent does not depend directly on
aliaster commands or their return values.

---

## 3. Non-goals (explicitly not done)

| Not done | Reason |
|------|------|
| Read / search mail bodies | The API has no such capability; the body is in the mailbox |
| Fake SMTP / put a fake password in Gmail Send-as | SimpleLogin does not provide SMTP credentials |
| An API Key appearing in chat, git, or logs | Security floor |
| MVP allowing alias deletion, catch-all changes, or mailbox deletion by default | The blast radius is too large. Leave it for a later stage that requires confirmation |
| Replacing Gmail / becoming a full mail service | Control plane only |

---

## 4. Scope and capability layers

### 4.1 MVP (first stage, must be acceptable)

| Capability | API (summary) | Notes |
|------|------------------|------|
| Check the key / account info | `GET /api/user_info`, `GET /api/stats` | Startup self-check |
| List aliases | `GET /api/v2/aliases` (paginated) | Filter by domain, enabled, and keyword (client-side filter + query) |
| Alias detail | `GET /api/aliases/:id` | An email can be resolved to an id |
| Enable/disable an alias | `POST /api/aliases/:id/toggle` | Stop or resume forwarding immediately |
| List contacts | `GET /api/aliases/:id/contacts` | Paginated |
| Create a contact | `POST /api/aliases/:id/contacts` | **Returns `reverse_alias_address`**. If it already exists, `existed=true` |

**Secure default**: only **allowlist domains** may be operated on (`ALIASTER_DOMAIN_ALLOWLIST`). Unset or empty is deny-all. Alias reads and writes outside the list are rejected. The code has no built-in production domain.

### 4.2 Second stage

- Create a custom alias: `GET /api/v5/alias/options` → `POST /api/v3/alias/custom/new` (requires `signed_suffix`)
- Create a random alias: `POST /api/alias/random/new`
- Update an alias: `PATCH /api/aliases/:id` (name, note, mailbox_ids, pinned, disable_pgp)
- List mailboxes: `GET /api/v2/mailboxes`
- List custom domains: `GET /api/custom_domains`
- contact: block/unblock (`POST /api/contacts/:id/toggle`), delete

### 4.3 Third stage (destructive; explicit confirmation required by default)

- `DELETE /api/aliases/:id`
- Custom-domain catch-all / `mailbox_ids` and similar: `PATCH /api/custom_domains/:id`
- Mailbox create, delete, and update: `POST/DELETE/PUT /api/mailboxes...`
- Export: `GET /api/export/aliases`, `GET /api/export/data`

---

## 5. Architecture (product boundary is fixed; deployment is still open)

aliaster is fixed as an internal adapter of the Mail Identity Layer. **Where the service as a whole is deployed can still be chosen later**.
The in-process / stdio MCP host for Agent-facing `mail.*` is in place
(`python -m aliaster.mcp`). An HTTP service is still waiting on P3.

```
Agent → Mail Identity Layer (`mail.*`)
                    │
                    ├── Gmail adapter (body / thread / send / reply)
                    │
                    └── SlctlSession (identity transport; the only write entry)
                              │
                     SimpleLoginClient (internal HTTP, `slctl._client`)
                              │ HTTPS
                         SimpleLogin API

Operator / trusted script → aliaster CLI → SlctlSession
```

### 5.1 Open items (decide before implementing)

| Item | Options | Effect |
|----|------|------|
| Where it is deployed | Mac / NAS / a documentation-side lab only | Where the key lives, and who can call it around the clock |
| Product host | **stdio MCP is decided** (`aliaster.mcp`); HTTP service is still waiting on P3 | The four `mail.*` tools hang off stdio; Cursor/Grok wiring is out of band |
| Adapter language | **Python 3.11+ (decided and implemented)** | Other languages can only bind outside the product API |

Whichever option is chosen, the `SlctlSession` boundary and the four Agent product actions stay stable. The aliaster CLI is
an operator adapter. It will not grow an aliaster MCP with the same meaning for Agents.

**Locked mailbox contract:** production configuration uses the non-secret
`mailboxes.<name>.account` selector owned by the Identity Layer. The Gmail adapter maps that selector to a runtime
binding (today that can be a Gmail MCP account label). Provider terminology does not enter the schema.

### 5.2 Keys

- Source: SimpleLogin Dashboard → API Key (suggested device name: `slctl` or `baozi-slctl`)
- Injection: environment variable `SIMPLELOGIN_API_KEY` (or an equivalent secret file, not committed)
- Request header: `Authentication: <api_key>` (the official convention, not Bearer)
- Optional: `SIMPLELOGIN_BASE_URL` (defaults to the official production URL, so self-hosted and test instances work; **must be https**; only `http://127.0.0.1` / `http://localhost`[:port] may be cleartext, for a local mock)
- Optional: `ALIASTER_DOMAIN_ALLOWLIST` (comma-separated; unset or empty = deny-all; no hardcoded default domain)
- Optional: `ALIASTER_READONLY=1` (forbid every write)

Gmail tokens and secrets are likewise injected only at the adapter/runtime injection boundary. They are never written into
`identities.yaml`. `mailboxes.<name>.account` is a selector, not a credential.

---

## 6. External interface design

### 6.1 CLI (sketch)

```text
aliaster whoami
aliaster stats

aliaster identity list
aliaster identity resolve <name>
aliaster prepare-send <identity> <recipient> [--json] [--include-transport] [--case-id ID]
  # INTERNAL — operators only; default human + --json omit reverse_alias_address

aliaster alias list [--domain example.edu] [--enabled|--disabled] [--query TEXT]
aliaster alias get <email|id>
aliaster alias toggle <email|id> [--enable|--disable]   # prefer the flag; a bare toggle flips, and a retry is risky

aliaster contact list <alias> [--json] [--include-transport]
aliaster contact create <alias> <contact-email> [--json] [--include-transport]
  # INTERNAL — reverse_alias_address / alias_id are omitted by default
aliaster contact toggle <contact-id>            # second stage
aliaster contact delete <contact-id>            # second stage, requires --yes

aliaster case upsert <case-id> …
aliaster case get <case-id>
aliaster case list
  # INTERNAL — operator case store; redaction is not the Agent authorization boundary and this is not an Agent tool

aliaster alias create ...                       # second stage
aliaster alias update ...                       # second stage
```

Conventions:

- Human-readable output is the default. `--json` is only for trusted operator scripts, not an Agent payload
- After a successful write, echo a change summary (old value → new value)
- Destructive third-stage commands require `--yes`

### 6.2 MCP boundary (locked)

**Do not expose an aliaster MCP to Agents.** The old ideas below are discarded:

| Forbidden Agent tool | Reason |
|-------------------|------|
| `sl_create_contact` / `sl_list_contacts` | Would promote contact / reverse-alias transport into a model concept |
| `sl_get_alias` / `sl_toggle_alias` | Bypasses the Identity Layer and the IDENTITY_ADMIN boundary |
| `prepare_send` | Returns transport halfway. It is not a complete send transaction |

Agent-facing MCP (P2.3, landed) registers only `mail.send_mail`, `mail.reply_thread`,
`mail.search_mail`, and `mail.get_thread`. The stdio entry point is `python -m aliaster.mcp`
(see [`MCP.md`](./MCP.md)). Agent input must not carry `policy=`, a mailbox override,
`allow_unusable_case`, or transport fields. Outside the allowlist the default is deny. v1 has no
human-approval channel. Cursor / Grok Bot wiring is out of band. If an operator
RPC is truly needed later, deploy it on a separate high-trust surface. It still does not return transport by default, and it does not enter any LLM tool
catalog.

### 6.3 Core library responsibilities

- HTTP client (timeouts; 4xx/5xx / network errors map to explicit errors; the key and request headers are **not** written into exceptions)
- Pull every page (aliases/contacts, 20 per page)
- Resolve **email → alias_id** (list/cache; watch same-domain prefixes)
- **`SlctlSession` (external entry)**: allowlist / readonly / audit. The CLI, MCP, and product `send_mail` should go only through here
- `SimpleLoginClient` is the low-level HTTP client and has **no policy**. It is the private module `slctl._client` and is not exported from the package root. Application / product / MCP / CLI code **must not** import it. Writes go only through `SlctlSession`
- Audit log writes (see §8)

---

## 7. Contract with Gmail

| Step | Owner | Output |
|------|--------|------|
| Accept identity / recipient / optional case intent | Mail Identity Layer | `request_id` idempotent operation; a case may be created atomically |
| Resolve the mailbox account selector | Gmail adapter | `mailboxes.<name>.account` → runtime binding |
| Make sure the contact exists when opening a new thread | `SlctlSession` | reverse alias, in-process only |
| Reply on an existing inbound thread | Gmail adapter | identity may be inferred from the thread/case; an explicit mismatch is a hard fail; native reply; no create_contact |
| Send the body of a proactive message | Gmail adapter | message id / thread id |
| Return the result to the Agent | Mail Identity Layer | opaque message_id / thread_id / case_id |
| Disable all forwarding for an alias | operator `aliaster toggle` | enabled=false |

**Failure split**:

- SimpleLogin 403 "upgrade required to create a reverse alias" → tell the user about the plan. Do not retry by faking it
- Gmail result unknown → persist the Case/operation as failed / `reconcile_required`, check the Sent marker first, do not resend blindly, and do not let an automatically created case disappear
- Explicit reply identity does not match the thread/case binding → hard fail `identity_mismatch`, and do not create_contact
- Gmail sent the message but the other party's From is wrong → the operator checks the internal transport. Do not echo the reverse alias to the Agent
- Alias disabled → toggle it on before sending

The full Agent API, Case transaction/outbox, and sequencing are in
[`ARCHITECTURE.md`](./ARCHITECTURE.md) §4 Agent contract, §7 Operation flows, and
§9 Current implementation as substrate.

---

## 8. Security and audit

1. **Keys**: environment / secret store only. Unit tests use a fake key. CI does not hold a production key
2. **Allowlist**: from `ALIASTER_DOMAIN_ALLOWLIST`. Unset or empty = deny-all. Widening it requires a configuration change. A single command cannot "temporarily open everything"
3. **Read-only mode**: for a query bot / routine inspection
4. **Confirmation gate**: deletes, catch-all, and mailbox deletion
5. **Log**: local append-only (for example `~/.local/share/aliaster/audit.log`, or a configured path)
   - Record: time, action, alias, contact, and a short result code (`ok` / `denied` / `noop` / `error:network` / `error:4xx`)
   - **Do not record**: the API Key, the mail body, the full Authorization / Authentication header, or the full `str(exc)`
   - Leaf file `0600`. chmod only directories **this process creates**, or the default leaf `~/.local/share/aliaster` (or `$XDG_DATA_HOME/aliaster`). A custom `ALIASTER_AUDIT_LOG` does not chmod an existing shared parent
   - Redact configured keys and obvious `Authentication:` patterns before writing
   - If the audit fails after a write already succeeded: do **not** turn the command into a failure (warn on stderr), so a retry of `toggle` does not flip it again
6. **Least-privilege mindset**: one API Key is the whole SL account. If it leaks, revoke it in the Dashboard and rotate it
7. **Base URL**: reject non-HTTPS so the API key does not travel in cleartext HTTP. Loopback http is only for a local mock
8. **Idempotent toggle**: `alias toggle --enable` / `--disable`. A bare flip remains, but it is a dangerous default
9. **Product SEND policy (distinct from `ALIASTER_DOMAIN_ALLOWLIST`)**: P1 only reserves a hook.
   Before P2 Agent/MCP exposure, enforce a recipient/domain allowlist plus a per-Agent daily
   quota. Outside the allowlist the default is deny. v1 has no human approval

---

## 9. Repository and engineering layout (proposal)

A separate repository (name still open; candidates `slctl` / `quaciz-mail`). Do **not** fold it into ECAC, vidra, or KeyWorld.

Sketch (language still open; the directory shape can stay the same):

```text
README.md
docs/ARCHITECTURE.md
docs/DESIGN.md
identities.example.yaml
src/slctl/           # SimpleLogin adapter (SlctlSession)
src/aliaster/   # resolve_identity / prepare_send_transport / CaseStore
tests/
```

Versioning: SemVer. aliaster MVP = `0.1.x`. Phase A prepare-send = `0.2.0`. Boundary close-out = `0.2.1`.

---

## 10. Acceptance criteria

### MVP

1. After a real key is configured, `whoami` shows premium / mailbox information that matches the Dashboard
2. `alias list --domain example.edu` can see `x@example.edu`
3. `contact create x@example.edu hi@cursor.com --include-transport` returns a usable `reverse_alias_address` (plaintext is not printed by default)
4. A test message sent to that address through Gmail shows the alias identity to the other party (or in Sent, through the SL receipt logic)
5. After `alias toggle`, mail to that alias can be blocked / forwarding can be restored
6. An alias operation on a domain outside the allowlist returns a clear refusal and has no side effect
7. Neither the log nor the output contains an API Key

### From the second stage on

- A custom alias appears in list after it is created, and its mailbox points at the expected mailbox
- Updating mailbox / note is reversible and can be checked

---

## 11. Implementation status and next steps

1. Core client: `user_info` + `list_aliases` + pagination. ✅
2. Allowlist, HTTPS, readonly, audit, and `SlctlSession`. ✅
3. Idempotent toggle + contacts list/create + CLI MVP. ✅
4. identity / INTERNAL prepare-send / Case SQLite store. ✅
5. Default transport redaction, the `--include-transport` operator gate, and example config that fails closed. ✅
6. Case operation/outbox + Gmail adapter + the `mail.*` product path + SEND policy + stdio MCP. ✅ No aliaster MCP is exposed to Agents.
7. `SimpleLoginClient` internalized: private `slctl._client`. Product/MCP/CLI must not import it. Writes go only through `SlctlSession`. ✅
8. SimpleLogin second- and third-stage management capabilities are evaluated only after a real operator need appears. They do not block `mail.*`.

---

## 12. Risks, locked decisions, and remaining deployment questions

| Risk / question | Notes |
|-------------|------|
| The API has no strong version guarantee | Follow the official `docs/api.md`. Keep the wrapper in one place so paths are easy to change |
| One key has full-account permission | A mistake has a wide blast radius → allowlist + confirmation gate |
| The low-level client is easy to misuse | Product/MCP/CLI must not import `slctl._client`. An AST test guards it. Writes go only through `SlctlSession` |
| SimpleLogin "Sender Address Format" | Affects display-name format only. It does not change this tool's logic |
| Multiple mailboxes | Second-stage `mailbox_ids`. The MVP only reads the existing binding |

**Cross-layer decisions locked (2026-08-22)**

1. `send_mail.case_id` is optional. When omitted, the Identity Layer atomically creates the case and the
   operation. When provided, it validates an existing usable case. The idempotency key is `request_id`.
   failed/ambiguous state is persisted and can be reconciled.
2. The mailbox selector is fixed as the Identity-owned
   `mailboxes.<name>.account`. Mapping a runtime/Gmail MCP account label belongs to the Gmail
   adapter. Tokens and secrets do not enter config.
3. `reply_thread.identity` is optional. When omitted, it is inferred from the thread/case. An explicit mismatch is a
   hard fail `identity_mismatch`. An existing inbound thread uses only the native Gmail
   reply and never create_contact.
4. SEND policy is a fixed recipient/domain allowlist plus a per-Agent daily quota.
   Outside the allowlist the default is deny. v1 has no human approval. READ/REPLY/SEND are separate. After policy and
   redaction tests pass, only the four MCP `mail.*` product tools are registered. Agent input has no `policy=`.

**Deployment questions that can still be chosen later**

1. Deployment: Mac vs NAS vs something else
2. HTTP/service host (stdio MCP has landed; it is not an aliaster MCP). Live Gmail is a **MailTransport driver** under the Identity Layer (`LiveGmailClient`), not the product. The first OAuth device/installed-app flow is still a manual leftover
3. Whether SimpleLogin second-stage management commands have a real operator need

"Whether send orchestration is needed" is decided: Gmail sending is not built into slctl. The Python Mail
Identity Layer composes the Gmail adapter and `SlctlSession`. `prepare_send_transport` remains an
INTERNAL transitional / debug primitive.

---

## 13. References

- SimpleLogin API: https://github.com/simple-login/app/blob/master/docs/api.md
- Authentication header: `Authentication: <api_key>`
- Known fact: the custom domain and mailbox are configured by the operator (see `identities.example.yaml` / `.env.example`). The reverse-alias send path has been verified to work

---

## Revision history

| Date | Change |
|------|------|
| 2026-08-22 | First draft: goals, non-goals, stages, open architecture items, CLI/MCP, security, acceptance |
| 2026-08-22 | Security hardening: HTTPS base URL, SlctlSession facade, audit permissions/redaction, idempotent toggle |
| 2026-08-22 | MVP implementation language fixed as Python 3.11+ (CLI + library) |
| 2026-08-22 | Phase A: `aliaster` + `aliaster prepare-send` / identity / case. Gmail sending is still not in this library |
| 2026-08-22 | Boundary close-out: prepare-send INTERNAL; default JSON omits the reverse alias; example yaml is not auto-loaded; chmod only newly created directories |
| 2026-08-22 | Plan review: discarded Agent-facing `sl_*` MCP; aliaster is fixed as an internal adapter; Gmail/Case/policy sequencing moved to ARCHITECTURE |
| 2026-08-22 | User locked the cross-layer contract: optional case, Identity-owned account selector, reply identity inference/mismatch, SEND allowlist + daily quota |
| 2026-08-23 | P2.3: Agent-facing stdio MCP registers only the four `mail.*` tools; no `policy=`; Cursor/Grok wiring is out of band |
| 2026-08-23 | P3: `SimpleLoginClient` moved into private `slctl._client`. Product/MCP/CLI must not import it. `SlctlSession` is the only write facade |
| 2026-08-24 | P3: live Gmail as a MailTransport driver (`LiveGmailClient`). HTTP host and manual OAuth leftovers are still later work |
| 2026-08-24 | `ALIASTER_DOMAIN_ALLOWLIST` dropped the hardcoded default domain. Missing or empty is deny-all |
| 2026-08-25 | M3: MailTransport Protocol + capability flags. GmailAdapter is the reference driver. Himalaya fail-closed stub. Identity.transport is resolved through the catalog |
| 2026-08-27 | Himalaya bounded spike: optional MailTransport driver (honest capabilities; not the default). Graph / IMAP+SMTP / a full Himalaya client are still leftovers |
| 2026-08-27 | Himalaya `send_mode: read-only`: READ/SEARCH may be ACTIVE. allow/reply-only/new-thread still fail closed. SEND/REPLY are not weakened |
