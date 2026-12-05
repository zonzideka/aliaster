# Agent contract (1.0)

This document is the Agent boundary for `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, and `mail.get_thread`. The operator CLI (`aliaster identity`) is not that boundary.

## Tools

The Agent-visible MCP tools are exactly four. There is no fifth:

- `mail.send_mail`
- `mail.reply_thread`
- `mail.search_mail`
- `mail.get_thread`

`prepare_send`, `contact`, and `sl_*` are not LLM tools. `inputSchema` has no confirmation fields. Passing any of the following parameters is rejected: `confirm`, `confirmed`, `confirmation`, `confirmation_id`, `approve`, `approval`, `approval_code`, `approved_by`, `human_confirmed`, `user_confirmed`.

The description of `identity` is a logical identity name or a public alias address (schema English: `Logical identity name or public alias address`).

## request_id

`request_id` is required on `send_mail` and `reply_thread`. The type is string, `minLength` is 1, and `maxLength` is 128. `validate_tool_arguments` checks the length of the raw string, then strips leading and trailing whitespace.

The server does not generate `request_id`. A missing or blank value is rejected, and no mail is sent.

- `aliaster mail call`: error code `request_id_required`, exit code 2.
- MCP `call_tool`: returns a tool error when argument validation fails, and does not send mail.
- Longer than 128 characters: `invalid_arguments`, exit code 2.

Reuse the original `request_id` when retrying the same message or the same reply.

## Success response

The success body for send and reply is unchanged. It contains only:

```json
{"message_id": "mid_…", "thread_id": "tid_…", "case_id": "…"}
```

`message_id` and `thread_id` are opaque server references. They are not provider ids, and they are not reverse aliases.

## Idempotency

When the same `request_id` arrives again, it is compared with the fields already stored on `operations`. No column is added. The comparison covers agent, kind, identity, recipient, subject, body, thread, and case. The Agent entry point finishes this comparison after it looks up the existing request by `(agent, request_id)` and before it selects a MailTransport. Changing the identity to a name that does not exist returns `request_id_conflict`. When there is no existing request, an unknown identity is still `identity_not_found`, and names or aliases are not listed.

- Subject and body keep their original whitespace. Spaces and newlines both take part in the comparison.
- When the caller omits `case_id`, that means keep the case already bound to this `request_id`. An explicit `case_id` must match the stored value.
- When `reply_thread` omits `identity`, that means keep the stored identity. An explicit identity is resolved to its logical name before comparison. A logical name and its public alias are the same identity.
- The reply recipient comes from the case. This call's parameters do not rewrite it on their own. Threads are compared by the provider thread id after leading and trailing whitespace is removed. The opaque thread ref an Agent sends on retry is resolved locally to that id first. The mailbox is not read again.
- Same content: return the original result, and send only once. Same content while a send is still in progress: `in_flight`, and do not send a second time.
- Any field differs, including another agent reusing the same id: `request_id_conflict`, and no mail is sent. The message is fixed as `request_id was already used with different content`. The stored subject, body, recipient, or other original text is not echoed.

## Error responses

A tool failure is `ToolCallResult(is_error=True)`. `payload` is an object. It contains at least `error` and `message`, and extra fields are allowed. Extra fields must still pass the Agent payload check: no reverse alias, credentials, or provider id fields.

An unrecognized `error` is a failure, and the process exit code is 1. Callers must not treat an unknown code as success, and must not treat it as a request for confirmation.

### Exit codes

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Operation failed, including an unknown error code |
| 2 | Input does not match the schema, or the runtime is not ready |
| 3 | Reserved for a future "confirmation required". 1.0 does not return it |

`template_gate_closed` and `runtime_unavailable` are both "runtime not ready". `mail call` exits 2. The former means only that the template workspace gate is closed. The response contains no path, credentials, or internal cause of the gate. An unrecognized `error` in a tool result is still an operation failure, exit code 1.

If a response contains a reserved confirmation error code, 1.0 still fails with exit code 1. It does not use exit code 3.

### Error codes 1.0 returns

The set is not closed. The table lists only codes already used on the entry points and product paths. A code that is not in the table is still a failure.

| Error code | When |
| --- | --- |
| `invalid_arguments` | JSON or a field on `mail call` is invalid |
| `request_id_required` | `mail call` send or reply is missing `request_id` |
| `runtime_unavailable` | The `mail call` runtime is not ready |
| `template_gate_closed` | `mail call` while the template workspace gate is closed. Exit code 2. Does not echo a path or internal detail |
| `operation_failed` | `mail call` could not confirm the result |
| `identity_error` | Tool arguments were rejected at the product entry point |
| `identity_not_found` | The identity does not exist |
| `identity_ambiguous` | The identity matched more than one |
| `identity_unusable` | The identity exists but is not usable |
| `identity_mismatch` | The reply identity does not match the thread or case |
| `identity_config_error` | The identity configuration is invalid |
| `policy_denied` | Policy denied the operation |
| `in_flight` | A request with the same content is still sending |
| `request_id_conflict` | The same `request_id` was used with different content |
| `reconcile_required` | The send result needs to be checked |
| `ambiguous_provider_result` | The provider result is uncertain |
| `case_not_found` | The case does not exist |
| `case_not_usable` | The case cannot continue a send or reply |
| `invalid_mail_ref` | The mail reference is invalid |
| `mail_ref_not_found` | The mail reference does not exist |
| `mail_ref_ambiguous` | The mail reference is not unique |
| `mail_ref_error` | The mail reference is not usable |
| `alias_provider_error` | The alias provider failed |
| `mail_transport_error` | Mail transport failed |
| `gmail_adapter_error` | The Gmail adapter failed |
| `internal_error` | A failure that could not be serialized safely |

The `identity_not_found` an Agent sees is fixed as `{"error": "identity_not_found", "message": "identity is not available"}`. It does not list identity names or aliases. The operator CLI `identity resolve` still lists known names and aliases in the error detail.

The `identity_config_error` an Agent sees is fixed as `{"error": "identity_config_error", "message": "identity configuration is not usable"}`. It contains no path, credentials, or configuration text. A closed gate is a separate type. The tool result's `error` is `template_gate_closed`, and it is not recognized by wording. `mail call` still rewrites it to the English response `{"error": "template_gate_closed", "message": "The template workspace gate is closed."}` and exits with code 2.

## Read isolation

`search_mail` and `get_thread` return only mail that identity can see. It can see mail when the public alias equals an addr-spec in the original headers (case-insensitive; an address that appears only in a display name or comment cannot pass isolation), or when that provider thread is already recorded on that identity's `operations`, or when that identity has already read the thread. One thread still has a single opaque ref, and every identity that has read it is recorded on it. Mail belonging to other identities in the same mailbox, and personal mail unrelated to the alias, is not returned.

When several identities are bound to the same account, `search_mail` fails if `identity` is omitted. The identity must be stated.

When `get_thread` is not visible to that identity, it is treated as a thread that was not found. The response does not say whether the thread exists, and it does not return another identity's name.

`search_mail` takes the transport results, filters them by identity, then truncates by `max_results`. The count after filtering can be less than `max_results`. The transport's own cap can also make the result shorter. That is not a signal that more hits remain.

### Reserved error codes (1.0 does not return them)

These codes keep only a name and extra fields. 1.0 does not raise or return them. Sample responses must pass `assert_agent_payload`.

| Error code | Extra fields |
| --- | --- |
| `needs_confirmation` | `confirmation` (`id`, `kind`, `identity`, `request_id`, `expires_at`, `status`), `message` |
| `confirmation_denied` | none |
| `confirmation_expired` | none |
| `confirmation_intent_mismatch` | none |
| `alias_unavailable` | `reason`: `domain_not_allowed`, `disabled`, `binding_ambiguous`, `inventory_incomplete`, `create_not_allowed` |
| `provider_capability_unavailable` | `capability` |

## 1.1 names, not enabled in 1.0

`policy.identity_discovery` is not in `_POLICY_ALLOWED_KEYS`. When 1.0 reads it, the unknown field fails closed. `POLICY_SELECTION_KEYS` does not include it. `identities.example.yaml` does not add this section, and it is not a runtime fallback configuration.

1.0 does not create the following tables, and it does not add `origin` or `confirmation_id` to `identity_records`:

```text
alias_inventory_meta
alias_inventory
provider_capabilities
identity_confirmations
```

`MailService` does not keep an empty identity-resolution hook. The success response shape is not changed for this.
