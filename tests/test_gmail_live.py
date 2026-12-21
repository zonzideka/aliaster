"""Unit tests for LiveGmailClient with an injected mock service.

Default CI never talks to Google. Live network search is skipif-gated.
"""

from __future__ import annotations

import base64
import email
import json
import sys
import types
from typing import Any
from unittest.mock import MagicMock

import pytest

from aliaster.exceptions import GmailAdapterError, IdentityConfigError
from aliaster.gmail import (
    LIVE_GOOGLE_CREDS_ENV,
    LIVE_TOKEN_ENV,
    gmail_client_from_env,
    live_gmail_integration_ready,
)
from aliaster.gmail_live import (
    LiveGmailClient,
    _reject_service_account_creds,
    _try_adc,
    encode_rfc822_raw,
    flatten_gmail_message,
)


def _gmail_resource() -> dict:
    return {
        "id": "m1",
        "threadId": "t1",
        "snippet": "hello",
        "labelIds": ["INBOX"],
        "payload": {
            "headers": [
                {"name": "Subject", "value": "Hello"},
                {"name": "From", "value": "Alice <alice@example.com>"},
                {"name": "To", "value": "bob@example.com"},
                {"name": "Message-ID", "value": "<mid@example.com>"},
                {"name": "References", "value": "<root@example.com>"},
            ]
        },
        "raw": "RFC822-SHOULD-NOT-LEAK",
    }


def _service() -> MagicMock:
    return MagicMock()


def _decode_raw(raw: str) -> email.message.Message:
    padded = raw + "=" * ((4 - len(raw) % 4) % 4)
    return email.message_from_bytes(base64.urlsafe_b64decode(padded))


def test_encode_rfc822_raw_strips_header_injection() -> None:
    raw = encode_rfc822_raw(
        to="bob@example.com",
        subject="hello\r\nBcc: attacker@evil.com",
        body="body\x00keep\nlines",
        rfc_message_id="<id@mail-identity.test>",
    )
    parsed = _decode_raw(raw)
    assert parsed.get("Bcc") is None
    assert parsed["To"] == "bob@example.com"
    assert "\r" not in (parsed["Subject"] or "")
    assert "\n" not in (parsed["Subject"] or "")
    payload = parsed.get_payload()
    text = payload if isinstance(payload, str) else parsed.get_payload(decode=True).decode()
    assert "\x00" not in text
    assert "keep" in text


def test_flatten_gmail_message_drops_payload_headers_raw() -> None:
    flat = flatten_gmail_message(_gmail_resource())
    assert flat["id"] == "m1"
    assert flat["threadId"] == "t1"
    assert flat["subject"] == "Hello"
    assert flat["from"] == "Alice <alice@example.com>"
    assert "payload" not in flat
    assert "headers" not in flat
    assert "raw" not in flat


def test_send_message_sanitizes_subject_and_returns_ids() -> None:
    service = _service()
    service.users.return_value.messages.return_value.send.return_value.execute.return_value = {
        "id": "sent1",
        "threadId": "t1",
        "labelIds": ["SENT"],
    }
    client = LiveGmailClient(service=service)
    result = client.send_message(
        account="personal-primary",
        to="bob@example.com",
        rfc_message_id="<out@mail-identity.test>",
        subject="hi\r\nBcc: attacker@evil.com",
        body="hello",
    )
    assert result == {"id": "sent1", "threadId": "t1"}
    body = service.users.return_value.messages.return_value.send.call_args.kwargs["body"]
    parsed = _decode_raw(body["raw"])
    assert parsed.get("Bcc") is None
    assert "payload" not in result


def test_reply_message_uses_last_from_and_thread_id() -> None:
    service = _service()
    service.users.return_value.threads.return_value.get.return_value.execute.return_value = {
        "id": "t1",
        "messages": [_gmail_resource()],
    }
    service.users.return_value.messages.return_value.send.return_value.execute.return_value = {
        "id": "r1",
        "threadId": "t1",
    }
    client = LiveGmailClient(service=service)
    result = client.reply_message(
        account="personal-primary",
        thread_id="t1",
        rfc_message_id="<reply@mail-identity.test>",
        body="thanks",
    )
    assert result["id"] == "r1"
    assert result["threadId"] == "t1"
    send_body = service.users.return_value.messages.return_value.send.call_args.kwargs["body"]
    assert send_body["threadId"] == "t1"
    parsed = _decode_raw(send_body["raw"])
    assert parsed["To"] == "alice@example.com"
    assert parsed.get("In-Reply-To") == "<mid@example.com>"
    assert parsed.get("Bcc") is None


def test_get_thread_flattens_and_omits_provider_structure() -> None:
    service = _service()
    service.users.return_value.threads.return_value.get.return_value.execute.return_value = {
        "id": "t1",
        "messages": [_gmail_resource()],
    }
    client = LiveGmailClient(service=service)
    view = client.get_thread(account="personal-primary", thread_id="t1")
    assert view["id"] == "t1"
    assert view["threadId"] == "t1"
    assert len(view["messages"]) == 1
    msg = view["messages"][0]
    assert msg["subject"] == "Hello"
    assert "payload" not in msg
    assert "headers" not in msg
    assert "raw" not in msg
    assert "payload" not in view


def test_search_lists_then_gets_metadata() -> None:
    service = _service()
    service.users.return_value.messages.return_value.list.return_value.execute.return_value = {
        "messages": [{"id": "m1", "threadId": "t1"}]
    }
    service.users.return_value.messages.return_value.get.return_value.execute.return_value = (
        _gmail_resource()
    )
    client = LiveGmailClient(service=service)
    rows = client.search(account="personal-primary", query="in:inbox")
    assert len(rows) == 1
    assert rows[0]["id"] == "m1"
    assert "payload" not in rows[0]
    assert "raw" not in rows[0]


def test_get_thread_404_is_gmail_adapter_error() -> None:
    service = _service()

    class Http404(Exception):
        def __init__(self) -> None:
            self.resp = type("Resp", (), {"status": 404})()

    service.users.return_value.threads.return_value.get.return_value.execute.side_effect = Http404()
    client = LiveGmailClient(service=service)
    with pytest.raises(GmailAdapterError, match="thread not found") as exc:
        client.get_thread(account="personal-primary", thread_id="missing")
    assert "ya29" not in str(exc.value)
    assert "payload" not in str(exc.value).lower()


def test_execute_generic_error_does_not_leak_provider_body() -> None:
    service = _service()
    service.users.return_value.threads.return_value.get.return_value.execute.side_effect = (
        RuntimeError("token ya29.secret leaked from google")
    )
    client = LiveGmailClient(service=service)
    with pytest.raises(GmailAdapterError, match="gmail request failed") as exc:
        client.get_thread(account="personal-primary", thread_id="t1")
    assert "ya29" not in str(exc.value)


def test_from_env_rejects_service_account_file(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = tmp_path / "sa.json"
    token.write_text(
        json.dumps(
            {
                "type": "service_account",
                "client_email": "bot@example.iam.gserviceaccount.com",
            }
        ),
        encoding="utf-8",
    )
    token.chmod(0o600)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.setenv(LIVE_TOKEN_ENV, str(token))
    monkeypatch.delenv(LIVE_GOOGLE_CREDS_ENV, raising=False)
    with pytest.raises(IdentityConfigError, match="service-account|domain-wide"):
        LiveGmailClient.from_env(workspace=None)


def test_from_env_fail_closed_when_adc_returns_none(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv(LIVE_TOKEN_ENV, raising=False)
    monkeypatch.delenv(LIVE_GOOGLE_CREDS_ENV, raising=False)
    monkeypatch.setattr("aliaster.gmail_live._try_adc", lambda: None)
    with pytest.raises(IdentityConfigError, match="live Gmail"):
        gmail_client_from_env()


def test_reject_service_account_credential_object() -> None:
    class _FakeServiceAccountCreds:
        service_account_email = "bot@example.iam.gserviceaccount.com"

    with pytest.raises(IdentityConfigError, match="service-account|domain-wide"):
        _reject_service_account_creds(_FakeServiceAccountCreds())
    _reject_service_account_creds(object())


def test_credentials_from_file_rejects_world_readable_symlink(tmp_path):
    from aliaster.gmail_live import _credentials_from_file

    target = tmp_path / "token.json"
    target.write_text('{"refresh_token":"x","type":"authorized_user"}', encoding="utf-8")
    target.chmod(0o644)
    link = tmp_path / "injected.json"
    link.symlink_to(target)
    with pytest.raises(IdentityConfigError, match="group- or world-readable"):
        _credentials_from_file(link)


def test_explicit_environment_never_falls_back_to_ambient_credentials(tmp_path, monkeypatch):
    from aliaster.gmail_live import load_live_gmail_credentials

    monkeypatch.setenv(LIVE_TOKEN_ENV, str(tmp_path / "ambient-secret.json"))
    (tmp_path / ".env").write_text(f"{LIVE_TOKEN_ENV}=another-secret.json\n")
    adc = MagicMock()
    monkeypatch.setattr("aliaster.gmail_live._try_adc", adc)
    with pytest.raises(IdentityConfigError, match="credentials are missing"):
        load_live_gmail_credentials(
            workspace=None, environ={}, dotenv_path=tmp_path / ".env"
        )
    adc.assert_not_called()


def test_explicit_environment_selects_exact_token_and_cache(tmp_path, monkeypatch):
    from aliaster.gmail_live import load_live_gmail_credentials
    from aliaster.gmail_oauth import REFRESH_CACHE_ENV

    monkeypatch.setenv(LIVE_TOKEN_ENV, "ambient-secret.json")
    loader = MagicMock(return_value=object())
    monkeypatch.setattr("aliaster.gmail_live._credentials_from_file", loader)
    token = tmp_path / "snapshot.json"
    cache = tmp_path / "cache.json"
    result = load_live_gmail_credentials(
        workspace=None,
        environ={LIVE_TOKEN_ENV: str(token), REFRESH_CACHE_ENV: str(cache)},
    )
    assert result is loader.return_value
    loader.assert_called_once_with(token, refresh_cache_path=cache)


def test_profile_address_comes_from_authenticated_gmail_user():
    service = _service()
    service.users().getProfile().execute.return_value = {"emailAddress": "verified@example.com"}
    client = LiveGmailClient(service=service)
    assert client.get_account_address() == "verified@example.com"
    service.users().getProfile.assert_called_with(userId="me")


@pytest.mark.parametrize("payload", [None, {}, {"emailAddress": ""}, {"emailAddress": "not-email"}, {"emailAddress": "a@b\n"}, {"emailAddress": "<a@b>"}, {"emailAddress": ["a@b"]}])
def test_invalid_profile_address_fails_closed(payload):
    service = _service()
    service.users().getProfile().execute.return_value = payload
    with pytest.raises(GmailAdapterError, match="invalid address"):
        LiveGmailClient(service=service).get_account_address()


def test_profile_error_never_exposes_google_exception():
    service = _service()
    service.users().getProfile().execute.side_effect = RuntimeError("ya29.secret")
    with pytest.raises(GmailAdapterError, match="profile request failed") as error:
        LiveGmailClient(service=service).get_account_address()
    assert "ya29" not in str(error.value)


def test_adc_rejects_service_account_credentials(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADC can resolve to a service account without a token file.

    Stubs ``google.auth`` in ``sys.modules`` so default CI covers this
    without installing Google libraries.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALIASTER_GMAIL_FAKE", raising=False)
    monkeypatch.delenv(LIVE_TOKEN_ENV, raising=False)
    monkeypatch.delenv(LIVE_GOOGLE_CREDS_ENV, raising=False)

    class _FakeServiceAccountCreds:
        service_account_email = "bot@example.iam.gserviceaccount.com"

    fake_auth = types.ModuleType("google.auth")
    fake_auth.default = lambda scopes=None: (_FakeServiceAccountCreds(), "fake-project")
    fake_google = types.ModuleType("google")
    fake_google.auth = fake_auth
    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.auth", fake_auth)
    with pytest.raises(IdentityConfigError, match="service-account|domain-wide"):
        _try_adc()


@pytest.mark.live_mailbox
@pytest.mark.skipif(
    not live_gmail_integration_ready(),
    reason="set ALIASTER_GMAIL_LIVE=1 and GMAIL_OAUTH_TOKEN_PATH to a token file",
)
def test_live_gmail_search_inbox() -> None:
    """Opt-in network search only. Never sends mail."""
    client = LiveGmailClient.from_env(workspace=None)
    rows = client.search(account="personal-primary", query="in:inbox newer_than:7d")
    assert isinstance(rows, list)
    for row in rows:
        assert "payload" not in row
        assert "headers" not in row
        assert "raw" not in row
