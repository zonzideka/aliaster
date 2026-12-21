# Himalaya MailTransport driver (optional spike)

Himalaya is an **optional MailTransport driver** under the Identity Layer, not
the product and not the default transport. The normative product definition is
[ARCHITECTURE.md](./ARCHITECTURE.md). Gmail (`GmailAdapter` + `LiveGmailClient`)
remains the reference driver. Identities with no `transport:` selector, and
the missing `transports:` catalog, still resolve to Gmail.

This spike implements the existing `MailTransport` Protocol only as far as
Himalaya can honestly satisfy it (evaluation: PR #16, Himalaya v2.1.x Gmail
REST JSON). It is not a Himalaya product pivot, not Spark, and not a Graph or
IMAP/SMTP driver.

Agent/MCP do not branch on the transport name. MCP resolves the Identity's one
catalog selector and passes that same `MailTransport` into the frozen four
`mail.*` tools. Himalaya remains read-only: send/reply are denied by capability
before side effects. Opaque `mid_` / `tid_` refs and `InternalReceipt`
redaction stay intact. Provider ids never appear in Agent payloads.

## Capabilities

`PROFILE` is the architecture matrix. `capabilities()` is what this process can
do right now. `△` is not claimed.

| Capability | Catalog / Fake client | Live CLI subprocess | Product Gateway |
|---|:---:|:---:|:---:|
| `READ_MESSAGES` | yes | yes | allow when Identity is usable (`send_mode: read-only` can be ACTIVE) |
| `SEARCH_MESSAGES` | yes | yes | allow when Identity is usable (`send_mode: read-only` can be ACTIVE) |
| `SEND_MESSAGE` | yes (Fake typed receipts) | no (CLI has no typed send receipt) | deny (`SET_MESSAGE_ID` + `RECONCILE_MESSAGE_ID` also required; `read-only` denies SEND before quota) |
| `REPLY_THREAD` | no | no | deny (`read-only` denies REPLY before quota) |
| `NATIVE_THREAD_REF` | no | no | deny |
| `SET_MESSAGE_ID` | no | no | deny SEND |
| `RECONCILE_MESSAGE_ID` | no | no | deny SEND |
| `ATTACHMENTS` | claimed (CLI can; Protocol unused) | claimed | unused |

`allow` / `reply-only` / `new-thread` each require at least one unclaimed
flag, so a Himalaya-bound Identity **cannot become ACTIVE** in those modes.
Registry load rejects `state: ACTIVE`. Gateway denies SEND/REPLY before
AliasProvider or MailTransport side effects (capability fail-closed even if
state is forced).

`send_mode: read-only` is the product path that **can** become ACTIVE:
transport needs `READ_MESSAGES` + `SEARCH_MESSAGES` only. Agent/MCP
`mail.get_thread` / `mail.search_mail` then succeed. `mail.send_mail` and
`mail.reply_thread` are denied (`deny_send_mode`) before quota consume.
Himalaya is never a silent Gmail fallback. Gmail Identities are unchanged
(default `allow` still works; `read-only` is available there too).

Mailbox `provider` must match the adapter: Himalaya fails closed unless
`mailboxes.<name>.provider` is `himalaya` (same pattern as Gmail requiring
`gmail`).

## Selection

Optional YAML catalog (non-secret `driver` only):

```yaml
transports:
  gmail-api-a:
    driver: gmail
  himalaya:
    driver: himalaya

identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    transport: himalaya
    send_mode: read-only
    state: ACTIVE
mailboxes:
  personal-gmail:
    provider: himalaya
    account: personal-primary
```

`mailboxes.<name>.account` is the non-secret selector. Map it at runtime:

```bash
export ALIASTER_HIMALAYA_ACCOUNT_MAP=personal-primary=himalaya-account
```

Tokens, OAuth helpers, and the Himalaya TOML path are env-only. Secrets in
`transports:` fail closed. `identities.example.yaml` is never a runtime fallback.

## Live CLI (read/search)

Pin Himalaya v2.1.x yourself; this repository does not vendor the binary.

| Env | Role |
|-----|------|
| `ALIASTER_HIMALAYA_BIN` | binary path; otherwise `himalaya` on PATH |
| `ALIASTER_HIMALAYA_CONFIG` | **required** explicit TOML path (no discovery/prompts on stdio) |
| `ALIASTER_HIMALAYA_ACCOUNT_MAP` | `selector=himalaya-account` |
| `ALIASTER_HIMALAYA_TIMEOUT` | seconds (default 30) |
| `ALIASTER_HIMALAYA_FAKE=1` | in-memory `FakeHimalayaClient` (tests / local doubles) |

The subprocess uses argument arrays (`--json --config --account …`). It never
`shell=True`. Stderr/stdout never appear in raised errors. Live send is
fail-closed before the CLI runs: Himalaya does not return typed
`{message_id, thread_id}` receipts.

`ALIASTER_GMAIL_FAKE` does not select Himalaya. Himalaya Fake does not
select Gmail.

## Leftover (not this spike)

- Full Himalaya client (IMAP/SMTP, Graph, JMAP, Maildir backends)
- Native Graph / IMAP+SMTP MailTransport drivers
- Claiming `REPLY_THREAD` / `NATIVE_THREAD_REF` / `SET_MESSAGE_ID` /
  `RECONCILE_MESSAGE_ID` (needs explicit Gmail `threadId`, deterministic
  Message-ID injection, and typed send/reply receipts)
- Making Himalaya the default transport
- Real addy.io / Cloudflare AliasProvider drivers **landed (M6)**
