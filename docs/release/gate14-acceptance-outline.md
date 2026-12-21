# GATE-14 acceptance workspace config (outline, DRAFT, not applied)

Runs only after the M6 cutover and Master's separate approval. The only allowlisted recipient in this outline is `recipient@example.com`.

## Policy (identities.yaml `policy:`; apply with the CLI, not by hand-editing)

```bash
aliaster policy set --workspace "$W" --mode allowlist --recipient recipient@example.com --quota 5 --verify
aliaster policy show --workspace "$W"
```

Expected policy:

```yaml
policy:
  timezone: UTC
  grants: { <principal>: [READ, REPLY, SEND] }
  new_send_recipients:
    mode: allowlist
    recipients: [recipient@example.com]
    domains: []
    allow_all_confirmed: false
  daily_quota: { <principal>: 5 }     # rehearsal saw the live value 20 -> lower to 5
```

- **Total cap: 5 sends across the whole acceptance run.** The quota is per UTC day, so the scenario list below is the
  hard cap. Before each send, check `agent_daily_quota` plus `operations` (`state=sent`, acceptance request IDs) and
  stop at 5.
- **Tagged subjects:** `[aliaster-1.0 GATE-14 <SCENARIO_ID>] <short text>`. Request IDs:
  `gate14-<SCENARIO_ID>-<YYYYMMDDHHMM>`. Tags are an operator convention; the code does not enforce them.
- **Replies (known policy gap, now Implemented-unverified in Rust):** on 2026-11-26 `reply_thread` was **not** checked against
  `new_send_recipients` in allowlist mode. That Rust gap is closed: `PolicyGateway::authorize_reply` applies the new-send
  decision to the real counterpart of the address the transport would use, before any provider write. Python e2ae143 `policy.py` still says "The new-send
  filter is **not** applied to the existing thread counterpart". `mail.get_thread` still drops reverse-alias transport addresses from visible participants. The recorded GATE-14 run omitted `mail.reply_thread`. The historical record was `omitted-until-reply-enforcement`. S3 can now be scheduled.
- After acceptance, restore the production policy (`allow-all`, quota 20) only on Master's instruction.

## Scenarios (at most 5 sends)

| ID | Action | Sends |
|---|---|---|
| S1 | `mail.send_mail` new mail from `paper` to recipient@example.com | 1 |
| S2 | receive: the allowlisted recipient replies -> `mail.search_mail` / `mail.get_thread` see it, no reverse-alias plaintext | 0 |
| S3 | Can be scheduled. Implemented-unverified. The recorded GATE-14 run did not call `mail.reply_thread`. A scrubbed `mail.get_thread` is still not proof of the raw reply recipient | 0 |
| S4 | replay S1 `request_id` -> stored receipt, no re-send | 0 |
| S5 | recipient outside allowlist -> `deny_allowlist`, no send | 0 |
| S6 | second identity new send to recipient@example.com | 1 |
| R1-f | post-rollback Python replay of a GATE-14 request_id (M6 window) | 0 |
| spare | reserved for one retry | ≤2 |

Each outcome is recorded in `docs/ACCEPTANCE-1.0.md`.
