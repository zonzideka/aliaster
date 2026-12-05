"""Gmail adapter foundation: mailbox binding, fake transport, redaction."""

from __future__ import annotations

from pathlib import Path

import os
import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    ReplyThreadIntent,
    SendMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import GmailAdapterError, IdentityConfigError
from aliaster.gmail import (
    FakeGmailClient,
    GmailAdapter,
    gmail_client_from_env,
    live_gmail_enabled,
    sanitize_rfc822_header,
)
from aliaster.identities import load_identities
from aliaster.transaction import begin_reply_thread, begin_send_mail, execute_outbound

YAML = """
identities:
  cursor:
    alias: x@example.edu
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


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _adapter(tmp_path: Path, *, leak: bool = False, text: str = YAML) -> tuple:
    mapping = _mapping(tmp_path, text)
    client = FakeGmailClient(leak_sensitive=leak)
    return mapping, GmailAdapter(mapping, client=client), client


def _send_intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "req-g1",
        "identity": "cursor",
        "recipient": "support@cursor.com",
        "agent": "grok-bot",
    }
    data.update(overrides)
    return SendMailIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: object) -> None:
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        if isinstance(payload, dict):
            assert key not in payload
        assert key not in blob
    assert "ya29." not in blob
    assert "simplelogin.co" not in blob
    assert "refresh_token" not in blob
    assert "reverse_alias" not in blob
    assert "alias_id" not in blob
    assert "oauth" not in blob


def test_identity_resolves_to_mailbox_account(tmp_path: Path) -> None:
    mapping, adapter, _client = _adapter(tmp_path)
    binding = adapter.resolve_identity("cursor")
    assert binding.identity == "cursor"
    assert binding.mailbox == "personal-gmail"
    assert binding.account == "personal-primary"
    assert binding.runtime_label == "personal-primary"
    assert binding.provider == "gmail"
    box = mapping.mailbox("personal-gmail")
    assert box.account == "personal-primary"


def test_runtime_map_overrides_selector(tmp_path: Path) -> None:
    mapping, _unused_adapter, client = _adapter(tmp_path)
    adapter = GmailAdapter(
        mapping,
        client=client,
        account_runtime_map={"personal-primary": "mcp-personal"},
    )
    binding = adapter.resolve_identity("cursor")
    assert binding.account == "personal-primary"
    assert binding.runtime_label == "mcp-personal"


def test_incomplete_mailbox_fails_closed(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""
    mapping = _mapping(tmp_path, yaml)
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    with pytest.raises(IdentityConfigError, match="account is required"):
        adapter.resolve_identity("cursor")


def test_unsupported_provider_fails_closed(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: proton
    account: personal-proton
"""
    mapping = _mapping(tmp_path, yaml)
    adapter = GmailAdapter(mapping, client=FakeGmailClient())
    with pytest.raises(IdentityConfigError, match="not supported"):
        adapter.resolve_identity("cursor")


def test_mailbox_yaml_rejects_secrets(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
    refresh_token: ya29.not-a-real-token
"""
    with pytest.raises(IdentityConfigError, match="must not contain secrets"):
        _mapping(tmp_path, yaml)


def test_mailbox_yaml_rejects_unsupported_fields(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
    gmail_mcp_label: personal-primary
"""
    with pytest.raises(IdentityConfigError, match="unsupported fields"):
        _mapping(tmp_path, yaml)


def test_mailbox_yaml_requires_provider(tmp_path: Path) -> None:
    yaml = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    account: personal-primary
"""
    with pytest.raises(IdentityConfigError, match="provider is required"):
        _mapping(tmp_path, yaml)


def test_malformed_account_map_env_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mapping = _mapping(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_ACCOUNT_MAP", "personal-primary")
    with pytest.raises(IdentityConfigError, match="selector=label"):
        GmailAdapter(mapping, client=FakeGmailClient())


def test_fake_send_reply_get_search_roundtrip(tmp_path: Path) -> None:
    """Adapter-level roundtrip: exercises GmailAdapter directly, without the
    reverse-alias hop. ``allow_recipient_fallback=True`` is required so this
    intentionally raw usage does not hit send_mail's fail-closed default.
    """
    _mapping_obj, adapter, _client = _adapter(tmp_path, leak=True)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=_mapping_obj)
        sent = execute_outbound(
            store, op.request_id, adapter, allow_recipient_fallback=True
        )
        stored = store.get_operation(op.request_id)
        assert stored is not None
        assert stored.provider_message_id.startswith("gmsg-")
        assert stored.provider_thread_id.startswith("gth-")
        assert sent.message_id != stored.provider_message_id
        assert sent.thread_id != stored.provider_thread_id
        assert sent.case_id == op.case_id
        _assert_agent_clean(sent.to_dict())

        found = adapter.find_by_rfc_message_id(op.outbound_message_id)
        assert found is not None
        assert found.message_id == stored.provider_message_id
        assert found.thread_id == stored.provider_thread_id

        view = adapter.get_thread(stored.provider_thread_id, identity="cursor")
        payload = view.to_agent_dict()
        _assert_agent_clean(payload)
        assert payload["thread_id"] == stored.provider_thread_id
        assert payload["messages"][0]["message_id"] == stored.provider_message_id

        hits = adapter.search(stored.provider_message_id, identity="cursor")
        assert hits[0].message_id == stored.provider_message_id
        _assert_agent_clean([item.to_agent_dict() for item in hits])

        reply_op = begin_reply_thread(
            store,
            ReplyThreadIntent(
                request_id="req-g-reply",
                case_id=op.case_id,
                source_thread_id=stored.provider_thread_id,
                agent="grok-bot",
            ),
            mapping=_mapping_obj,
        )
        replied = execute_outbound(store, reply_op.request_id, adapter)
        assert replied.thread_id == sent.thread_id
        assert replied.message_id != sent.message_id
        _assert_agent_clean(replied.to_dict())


def test_provider_exception_is_redacted(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)

    class Boom:
        def send_message(self, **_kwargs: object) -> dict[str, str]:
            raise RuntimeError(
                "refresh_token=ya29.leak reverse_alias=reply+x@simplelogin.co alias_id=9"
            )

        def reply_message(self, **_kwargs: object) -> dict[str, str]:
            raise RuntimeError("nope")

        def get_thread(self, **_kwargs: object) -> dict[str, str]:
            raise RuntimeError("nope")

        def search(self, **_kwargs: object) -> list[dict[str, str]]:
            raise RuntimeError("nope")

    adapter = GmailAdapter(mapping, client=Boom())  # type: ignore[arg-type]
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        with pytest.raises(GmailAdapterError) as exc:
            execute_outbound(
                store, op.request_id, adapter, allow_recipient_fallback=True
            )
    payload = agent_error_dict(exc.value)
    _assert_agent_clean(payload)
    assert payload["error"] == "gmail_adapter_error"
    assert "ya29" not in str(exc.value)
    assert "simplelogin" not in str(exc.value).lower()


def test_outbound_marker_is_used_for_reconcile_lookup(tmp_path: Path) -> None:
    mapping, adapter, _client = _adapter(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(store, _send_intent(), mapping=mapping)
        execute_outbound(store, op.request_id, adapter, allow_recipient_fallback=True)
        assert op.outbound_message_id.startswith("<mi-")
        found = adapter.find_by_rfc_message_id(op.outbound_message_id)
        assert found is not None
        missing = adapter.find_by_rfc_message_id("<mi-does-not-exist@aliaster.invalid>")
        assert missing is None


@pytest.mark.skipif(
    live_gmail_enabled(),
    reason="live Gmail opted in; this default suite stays on FakeGmailClient",
)
def test_live_gmail_skipped_by_default() -> None:
    """Live Gmail is opt-in via ALIASTER_GMAIL_LIVE + injected creds.

    Env (never YAML, never committed): ALIASTER_GMAIL_LIVE=1,
    GMAIL_OAUTH_TOKEN_PATH or GOOGLE_APPLICATION_CREDENTIALS.
    """
    assert not live_gmail_enabled()
    assert os.environ.get("ALIASTER_GMAIL_LIVE") in (None, "", "0", "false")

def test_sanitize_rfc822_header_blocks_bcc_injection() -> None:
    cleaned = sanitize_rfc822_header("hello\r\nBcc: attacker@evil.com")
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert cleaned.startswith("hello")


def test_factory_returns_fake_when_flag_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(tmp_path / "tok.json"))
    client = gmail_client_from_env()
    assert isinstance(client, FakeGmailClient)


def test_factory_fail_closed_without_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setattr("aliaster.gmail_live._try_adc", lambda: None)
    with pytest.raises(IdentityConfigError, match="live Gmail"):
        gmail_client_from_env()


def test_factory_fake_wins_even_when_token_file_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = tmp_path / "tok.json"
    token.write_text("{\"type\": \"authorized_user\", \"refresh_token\": \"x\"}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ALIASTER_GMAIL_FAKE", "1")
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(token))
    assert isinstance(gmail_client_from_env(), FakeGmailClient)

