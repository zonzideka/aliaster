"""Identity Registry: YAML bootstrap, fail-closed resolution, Agent redaction."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    GetThreadIntent,
    ReplyThreadIntent,
    SearchMailIntent,
    SendMailIntent,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityAmbiguousError,
    IdentityConfigError,
    IdentityNotFoundError,
    IdentityUnusableError,
    UnknownIdentityError,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities, resolve_identity
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED, STATE_DISABLED
from aliaster.read import get_thread, search_mail
from aliaster.transaction import (
    begin_reply_thread,
    begin_send_mail,
    execute_outbound,
    mark_reconcile_required,
    record_failure,
    reply_thread,
    resume_after_unfound_marker,
    send_mail,
)
from tests.helpers import StubAliasProvider, register_inbound_refs

BOOTSTRAP = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  github:
    alias: github@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - cursor.com
  daily_quota:
    default: 100
"""

REGISTRY_YAML = """
identities:
  shopping.amazon:
    id: shopping.amazon
    alias: orders-7f@example.edu
    alias_provider: simplelogin-primary
    mailbox: personal-gmail
    transport: gmail-api-a
    correspondents:
      - support@amazon.com
    send_mode: reply-only
    state: ACTIVE
    version: 1
    bindings:
      alias_id: 42
      provider_ref: sl-alias-42
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    state: DISABLED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - amazon.com
      - cursor.com
  daily_quota:
    default: 100
"""

# send_mail tests need a new-thread-capable Identity. shopping.amazon stays
# reply-only in REGISTRY_YAML (architecture example + resolution tests).
SENDABLE_REGISTRY_YAML = REGISTRY_YAML.replace(
    "send_mode: reply-only", "send_mode: allow", 1
)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_bootstrap_yaml_defaults_to_active(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, BOOTSTRAP))
    cursor = resolve_identity("cursor", mapping)
    assert cursor.state == STATE_ACTIVE
    assert cursor.identity_id == "idn:cursor"
    assert cursor.to_agent_dict() == {"identity": "cursor", "state": "ACTIVE"}
    assert_agent_payload(cursor.to_agent_dict())
    record = mapping.registry.resolve("cursor")
    leaked = set(record.to_agent_dict()) & AGENT_FORBIDDEN_FIELDS
    assert not leaked
    assert "alias_provider" not in record.to_agent_dict()
    assert "mailbox" not in record.to_agent_dict()


def test_registry_fields_round_trip(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    record = mapping.registry.resolve("shopping.amazon")
    assert record.identity_id == "shopping.amazon"
    assert record.alias == "orders-7f@example.edu"
    assert record.alias_provider == "simplelogin-primary"
    assert record.mailbox == "personal-gmail"
    assert record.transport == "gmail-api-a"
    assert record.correspondents == ("support@amazon.com",)
    assert record.send_mode == "reply-only"
    assert record.bindings.alias_id == "42"
    agent = record.to_agent_dict()
    assert agent == {"identity": "shopping.amazon", "state": "ACTIVE"}
    assert_agent_payload(agent)
    blob = str(agent).lower()
    assert "alias_id" not in blob
    assert "simplelogin-primary" not in blob
    assert "42" not in blob
    with pytest.raises(RuntimeError):
        record.bindings.to_agent_dict()


def test_missing_identity_is_not_found(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, BOOTSTRAP))
    with pytest.raises(IdentityNotFoundError) as exc:
        resolve_identity("nope", mapping)
    assert isinstance(exc.value, UnknownIdentityError)
    assert exc.value.code == "identity_not_found"
    payload = exc.value.to_agent_dict()
    assert_agent_payload(payload)


def test_ambiguous_name_and_alias_fail_closed(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  shopping.amazon:
    alias: x@example.edu
    mailbox: personal-gmail
  x@example.edu:
    alias: other@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="collides with alias"):
        load_identities(path)


def test_resolve_ambiguous_when_name_equals_other_alias(tmp_path: Path) -> None:
    """If load allowed a collision, resolve must still fail closed.

    Load already rejects name/alias collisions; this covers the resolver
    matching two distinct records for one needle.
    """
    mapping = load_identities(_write(tmp_path, BOOTSTRAP))
    from aliaster.registry import RegisteredIdentity

    clone = RegisteredIdentity(
        identity_id="idn:impostor",
        name="impostor",
        alias="x@example.edu",
        mailbox="personal-gmail",
        state=STATE_ACTIVE,
    )
    mapping.registry._by_id[clone.identity_id] = clone
    with pytest.raises(IdentityAmbiguousError) as exc:
        mapping.registry.resolve("x@example.edu")
    payload = exc.value.to_agent_dict()
    assert payload["error"] == "identity_ambiguous"
    assert_agent_payload(payload)
    assert "alias_id" not in str(payload)


def test_duplicate_alias_still_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  other:
    alias: X@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="duplicate alias"):
        load_identities(path)


def test_duplicate_identity_id_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    id: shared
    alias: x@example.edu
    mailbox: personal-gmail
  github:
    id: shared
    alias: gh@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="duplicate identity id"):
        load_identities(path)


def test_secret_fields_rejected_on_identity(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    api_key: secret
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="must not contain secrets"):
        load_identities(path)


def test_bindings_reject_reverse_alias(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    bindings:
      reverse_alias: reply+abc@simplelogin.co
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="must not contain"):
        load_identities(path)


def test_unusable_identity_fails_closed_on_product_resolve(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    with pytest.raises(IdentityUnusableError) as exc:
        resolve_identity("cursor", mapping, require_usable=True)
    assert exc.value.state == STATE_DISABLED
    payload = exc.value.to_agent_dict()
    assert payload["error"] == "identity_unusable"
    assert payload["identity"] == "cursor"
    assert_agent_payload(payload)
    # Operator/compat resolve still returns the record.
    found = resolve_identity("cursor", mapping, require_usable=False)
    assert found.state == STATE_DISABLED


def test_send_mail_rejects_disabled_before_side_effects(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityUnusableError):
            begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-disabled",
                    identity="cursor",
                    recipient="support@cursor.com",
                    agent="grok-bot",
                ),
                mapping=mapping,
            )
        assert store.list_operations() == []


def test_send_mail_replay_after_disable_returns_cached_sent(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    record = mapping.registry.resolve("shopping.amazon")
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "case_replay",
            identity="shopping.amazon",
            identity_id=record.identity_id,
            status="open",
            agent="grok-bot",
        )
        store.insert_operation(
            request_id="req-replay",
            case_id="case_replay",
            kind="send_mail",
            state="sent",
            agent="grok-bot",
            outbound_message_id="<req-replay@mail-identity>",
            identity="shopping.amazon",
            identity_id=record.identity_id,
            mailbox="personal-gmail",
            mailbox_account="personal-primary",
            recipient="support@amazon.com",
            provider_message_id="msg-cached",
            provider_thread_id="th-cached",
        )
        mapping.ensure_overlay(store)
        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="pause after send",
            store=store,
            alias_provider=StubAliasProvider(),
        )
        replay = begin_send_mail(
            store,
            SendMailIntent(
                request_id="req-replay",
                identity="shopping.amazon",
                recipient="support@amazon.com",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        assert replay.state == "sent"
        assert replay.provider_message_id == "msg-cached"
        assert replay.provider_thread_id == "th-cached"


def test_reply_thread_rejects_disabled_before_side_effects(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityUnusableError):
            begin_reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="req-reply-disabled",
                    source_thread_id="th-1",
                    identity="cursor",
                    agent="grok-bot",
                    body="hi",
                ),
                mapping=mapping,
                thread_identities=("cursor",),
            )
        assert store.list_operations() == []


def test_execute_outbound_fails_pending_when_identity_disabled(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, SENDABLE_REGISTRY_YAML))
    record = mapping.registry.resolve("shopping.amazon")
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store,
            SendMailIntent(
                request_id="req-pending-disable",
                identity="shopping.amazon",
                recipient="support@amazon.com",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        assert op.state == "pending"
        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="revoke before submit",
            store=store,
            alias_provider=StubAliasProvider(),
        )
        with pytest.raises(IdentityUnusableError):
            execute_outbound(
                store,
                op.request_id,
                adapter,
                mapping=mapping,
                allow_recipient_fallback=True,
            )
        failed = store.get_operation(op.request_id)
        assert failed is not None
        assert failed.state == "failed"
        assert failed.error_code == "identity_unusable"


def test_reply_thread_resume_fails_when_identity_disabled_after_pending(
    tmp_path: Path,
) -> None:
    """Regression: ``reply_thread()`` must forward ``mapping`` to
    ``execute_outbound`` so the ACTIVE re-check also covers the reply path,
    not only ``send_mail``. Simulates the documented "abandoned worker"
    recovery: a ``pending`` reply row survives past an incident that
    disables its Identity, then a later call resumes it. Before this was
    wired, ``execute_outbound`` inside ``reply_thread()`` never re-checked
    ACTIVE, so the native Gmail reply would still be sent (fail-open on a
    disabled Identity — a violation of the non-ACTIVE-fails-closed rule).
    """
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    record = mapping.registry.resolve("shopping.amazon")
    client = FakeGmailClient()
    adapter = GmailAdapter(mapping, client=client)
    inbound = client.seed_inbound(
        account="personal-primary",
        to="orders-7f@example.edu",
        sender="support@amazon.com",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        pending = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="req-reply-resume",
                source_thread_id=inbound["threadId"],
                identity="shopping.amazon",
                agent="grok-bot",
                body="hi",
            ),
            mapping=mapping,
            thread_identities=("shopping.amazon",),
        )
        assert pending.state == "pending"

        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="incident before reply resumed",
            store=store,
            alias_provider=StubAliasProvider(),
        )

        with pytest.raises(IdentityUnusableError):
            reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="req-reply-resume",
                    source_thread_id=inbound["threadId"],
                    identity="shopping.amazon",
                    agent="grok-bot",
                    body="hi",
                ),
                mapping=mapping,
                transport=adapter,
            )
        failed = store.get_operation("req-reply-resume")
        assert failed is not None
        assert failed.state == "failed"
        assert failed.error_code == "identity_unusable"
        # No native reply was sent: the seeded thread only has the original
        # inbound message, never a second (reply) message appended.
        assert len(client.threads[inbound["threadId"]]) == 1


def test_reply_thread_resume_after_unfound_marker_fails_when_identity_disabled(
    tmp_path: Path,
) -> None:
    """``resume_after_unfound_marker`` must re-check Identity Policy too.

    Regression: unlike ``send_mail``, a ``reply_thread`` kind operation
    never routes through ``_PreparedSendTransport``/``prepare_send``, so
    it has no other gateway checkpoint between the original ambiguous
    attempt and an operator's later resume. Before this check, a
    ``reconcile_required`` reply resumed after the Identity was disabled
    would still get a native Gmail reply sent (fail-open on a disabled
    Identity, the same violation ``test_reply_thread_resume_fails_when_
    identity_disabled_after_pending`` regression-tests for the ``pending``
    resume path).
    """
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    record = mapping.registry.resolve("shopping.amazon")
    client = FakeGmailClient()
    adapter = GmailAdapter(mapping, client=client)
    inbound = client.seed_inbound(
        account="personal-primary",
        to="orders-7f@example.edu",
        sender="support@amazon.com",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="req-reply-reconcile",
                source_thread_id=inbound["threadId"],
                identity="shopping.amazon",
                agent="grok-bot",
                body="hi",
            ),
            mapping=mapping,
            thread_identities=("shopping.amazon",),
        )
        assert op.state == "pending"
        record_failure(store, op.request_id, error_code="ambiguous_provider_result")
        mark_reconcile_required(store, op.request_id)
        assert store.get_operation(op.request_id).state == "reconcile_required"

        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="incident while reply was reconcile_required",
            store=store,
            alias_provider=StubAliasProvider(),
        )

        with pytest.raises(IdentityUnusableError):
            resume_after_unfound_marker(
                store, op.request_id, adapter, mapping=mapping
            )

        final = store.get_operation(op.request_id)
        assert final is not None
        # Denial does not move the row. reconcile_required → failed exists
        # only as an explicit operator abandon, never as a side effect here.
        assert final.state == "reconcile_required"
        # No native reply was sent: the seeded thread only has the
        # original inbound message, never a second (reply) message.
        assert len(client.threads[inbound["threadId"]]) == 1


def test_search_mail_explicit_disabled_fails(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    with pytest.raises(IdentityUnusableError):
        search_mail(
            SearchMailIntent(query="in:inbox", identity="cursor"),
            adapter=adapter,
        )


def test_get_thread_unique_disabled_alias_fails_closed(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    client = FakeGmailClient()
    adapter = GmailAdapter(mapping, client=client)
    inbound = client.seed_inbound(
        account="personal-primary",
        to="x@example.edu",
        sender="support@cursor.com",
        subject="owned by disabled identity",
        body="secret ticket",
    )
    with pytest.raises(IdentityUnusableError) as exc:
        with CaseStore(tmp_path / "cases.db") as store:
            thread_ref = register_inbound_refs(
                store, inbound, mailbox_account="personal-primary"
            )[1]
            get_thread(
                GetThreadIntent(thread_id=thread_ref),
                adapter=adapter,
                store=store,
            )
    assert exc.value.identity == "cursor"


def test_require_usable_applies_default_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path, REGISTRY_YAML)
    db = tmp_path / "overlay.db"
    mapping = load_identities(path)
    record = mapping.registry.resolve("shopping.amazon")
    assert record.state == STATE_ACTIVE
    with CaseStore(db) as store:
        mapping.ensure_overlay(store)
        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="persist overlay",
            store=store,
            alias_provider=StubAliasProvider(),
        )
    monkeypatch.setenv("ALIASTER_CASES", str(db))
    fresh = load_identities(path)
    assert fresh.registry.get(record.identity_id).state == STATE_ACTIVE
    with pytest.raises(IdentityUnusableError):
        resolve_identity("shopping.amazon", fresh, require_usable=True)


def test_send_mail_attaches_registry_identity_id(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, SENDABLE_REGISTRY_YAML))
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store,
            SendMailIntent(
                request_id="req-shop",
                identity="shopping.amazon",
                recipient="support@amazon.com",
                agent="grok-bot",
            ),
            mapping=mapping,
        )
        assert op.identity == "shopping.amazon"
        assert op.identity_id == "shopping.amazon"
        agent = op.to_agent_dict()
        assert "identity_id" not in agent
        assert "mailbox" not in agent
        assert_agent_payload(agent)
        case = store.get(op.case_id)
        assert case is not None
        assert case.identity_id == "shopping.amazon"
        assert "identity_id" not in case.to_agent_dict()


def test_get_thread_explicit_disabled_fails(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    with pytest.raises(IdentityUnusableError):
        get_thread(
            GetThreadIntent(thread_id="th-1", identity="cursor"),
            adapter=adapter,
        )


def test_search_mail_skips_disabled_for_inference(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path, REGISTRY_YAML))
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    # Only shopping.amazon is ACTIVE and it shares the mailbox, so inference
    # can uniquely resolve.
    with CaseStore(tmp_path / "cases.db") as store:
        result = search_mail(
            SearchMailIntent(query="in:inbox"),
            adapter=adapter,
            store=store,
        )
        assert result.identity == "shopping.amazon"


def test_created_not_usable(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    state: CREATED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
""",
    )
    mapping = load_identities(path)
    assert mapping.registry.resolve("cursor").state == STATE_CREATED
    with pytest.raises(IdentityUnusableError):
        resolve_identity("cursor", mapping, require_usable=True)


def test_unknown_identity_field_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    spark_id: nope
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="unsupported fields"):
        load_identities(path)


def test_example_yaml_never_runtime_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    from aliaster.identities import find_identities_path

    with pytest.raises(IdentityConfigError, match="never loaded automatically"):
        find_identities_path()
