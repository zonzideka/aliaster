# aliaster 1.0 acceptance (GATE-14)

Known policy gap: closed in this tree as Implemented-unverified. `mail.reply_thread` applies the new-recipient decision to the real counterpart of the address the transport would use: the raw inbound From, or the stored reverse-alias hop when the latest message is outbound. Allow-all behavior is unchanged. An allowlist miss is denied before any provider write, consumes no quota, and records no operation. `mail.get_thread` still drops reverse-alias transport addresses from its participant list; that read is not the authorization check. The historical GATE-14 record was `omitted-until-reply-enforcement`. S3 can now be scheduled.

Core 1.0 acceptance is accepted from the M6 cutover plus S1 and S4. Master decision 2026-11-26 07:20 HKT: no release for now. A release tag is not approved.

## Outcomes

| Date (HKT) | SHA | Scenario ID | Outcome |
|---|---|---|---|
| 2026-11-26 07:01 | 797aa1fe6482024981288305065b29509c41c385 | M6 | Real cutover on the operator Mac completed from develop `797aa1f`. Binary `1.0.0-dev+797aa1f`, schema v3. `verify` reported `VERIFIED_OPEN`. `doctor` and `doctor --live` passed. Python MCP is unregistered. Rust MCP is registered. |
| 2026-11-26 07:16 | 797aa1fe6482024981288305065b29509c41c385 | S1 | PASS. One new send from the paper identity to the allowlisted test recipient. Exactly one message in Gmail Sent. The send created the SimpleLogin contact. |
| 2026-11-26 | 797aa1fe6482024981288305065b29509c41c385 | S4 | PASS. The same-request_id replay of the S1 send returned the same message, thread, and case. No new operation. No re-send. |

## Open and deferred

| Scenario ID | Outcome |
|---|---|
| S2 | Open. Needs a human reply. |
| S3 | Can be scheduled. Implemented-unverified. The historical record was `omitted-until-reply-enforcement`. |
| S5 | Deferred. Requires an allowlist policy. The current policy is allow-all. |
| S6 | Deferred. Second identity send. |
| R1-f | Deferred. Rollback-to-Python drill with replay. It temporarily undoes the cutover. |
| Cursor tools | Open. Manual confirmation that Cursor shows the four mail tools. |

## 1.1 follow-ups

- Reply-recipient enforcement is Implemented-unverified. A reply is checked against the new-recipient decision before any provider write. S3 can now be scheduled.
- The `MacOsKeychain` credential backend is never constructed.
- `scripts/package-release.sh` macOS strip flag is fixed in this change: Darwin and `*-apple-darwin` use `strip -x`. The plain `strip` fallback and the 15 MB check remain.
- Writers are still blocked by `workspace.lock` while Cursor's MCP server is running. `aliaster doctor` and `aliaster mail status` are lock-free and read-only: they do not migrate `cases.db`, write credentials, or persist a token refresh. When the lock is held, doctor reports that the workspace is in use and still runs those checks. A live probe that would write state is skipped.
