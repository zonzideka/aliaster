"""P2.2 SEND policy: allowlist, per-Agent UTC quota, deny-before-side-effects."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    ReplyThreadIntent,
    SendMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError, SendPolicyDenied
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.policy import (
    CODE_DENY_ALLOWLIST,
    CODE_DENY_GRANT,
    CODE_DENY_QUOTA,
    CODE_DENY_UNCONFIGURED,
    EnforcedSendPolicy,
    PolicyConfig,
    parse_policy_config,
)
from aliaster.transaction import begin_reply_thread, begin_send_mail, send_mail

REVERSE_ALIAS = "reply+secret@simplelogin.co"

BASE_YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""

POLICY_ALLOW_CURSOR = """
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
    recipients:
      - partner@openai.com
  daily_quota:
    default: 100
"""


class _CountingClient(FakeGmailClient):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.send_calls = 0
        self.reply_calls = 0

    def send_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.send_calls += 1
        return super().send_message(**kwargs)  # type: ignore[arg-type]

    def reply_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.reply_calls += 1
        return super().reply_message(**kwargs)  # type: ignore[arg-type]


class FakeSlctlSession:
    def __init__(self) -> None:
        self.create_contact_calls: list[tuple[str, str]] = []

    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        self.create_contact_calls.append((identifier, contact))
        return {
            "id": 7,
            "reverse_alias_address": REVERSE_ALIAS,
            "existed": False,
        }


def _write_yaml(tmp_path: Path, extra: str = POLICY_ALLOW_CURSOR) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(BASE_YAML + extra, encoding="utf-8")
    return path


def _mapping(tmp_path: Path, extra: str = POLICY_ALLOW_CURSOR):
    return load_identities(_write_yaml(tmp_path, extra))


def _send_intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "send-pol-1",
        "identity": "cursor",
        "recipient": "support@cursor.com",
        "agent": "grok-bot",
        "subject": "hello",
        "body": "body",
    }
    data.update(overrides)
    return SendMailIntent(**data)  # type: ignore[arg-type]


def _reply_intent(**overrides: object) -> ReplyThreadIntent:
    data: dict[str, object] = {
        "request_id": "reply-pol-1",
        "source_thread_id": "thread-1",
        "agent": "grok-bot",
        "identity": "cursor",
        "body": "thanks",
    }
    data.update(overrides)
    return ReplyThreadIntent(**data)  # type: ignore[arg-type]


def _assert_agent_clean(payload: object) -> None:
    blob = str(payload).lower()
    for key in AGENT_FORBIDDEN_FIELDS:
        if isinstance(payload, dict):
            assert key not in payload
        assert key not in blob
    assert "ya29." not in blob
    assert "simplelogin.co" not in blob
    assert REVERSE_ALIAS.lower() not in blob
    assert "refresh_token" not in blob
    assert "reverse_alias" not in blob
    assert "api_key" not in blob
    assert "test-api-key" not in blob
    assert "traceback" not in blob


def test_parse_policy_from_identities_yaml(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    assert mapping.policy.configured is True
    assert mapping.policy.timezone == "UTC"
    assert "SEND" in mapping.policy.grants_for("grok-bot")
    assert mapping.policy.recipient_allowed("support@cursor.com")
    assert mapping.policy.recipient_allowed("partner@openai.com")
    assert not mapping.policy.recipient_allowed("evil@evil.com")


def test_missing_policy_section_is_fail_closed(tmp_path: Path) -> None:
    mapping = load_identities(_write_yaml(tmp_path, extra=""))
    assert mapping.policy.configured is False
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_UNCONFIGURED
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "policy_denied"
        assert payload["policy_code"] == CODE_DENY_UNCONFIGURED


def test_allow_domain(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store,
            _send_intent(recipient="help@mail.cursor.com"),
            mapping=mapping,
        )
        assert op.state == "pending"
        assert "allow" in (op.policy_decision or "")


def test_deny_domain(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store,
                _send_intent(recipient="user@gmail.com"),
                mapping=mapping,
            )
        assert exc.value.policy_code == CODE_DENY_ALLOWLIST
        op = store.get_operation("send-pol-1")
        assert op is not None
        assert op.state == "failed"
        assert op.error_code == "policy_denied"


def test_deny_recipient(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    recipients:
      - support@cursor.com
  daily_quota:
    default: 10
"""
    mapping = _mapping(tmp_path, extra)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store,
                _send_intent(recipient="other@cursor.com"),
                mapping=mapping,
            )
        assert exc.value.policy_code == CODE_DENY_ALLOWLIST


def test_quota_exceeded(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 1
"""
    mapping = _mapping(tmp_path, extra)
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(store, _send_intent(request_id="q1"), mapping=mapping)
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(request_id="q2"), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_QUOTA
        assert store.agent_quota_used("grok-bot", datetime.now(timezone.utc).date().isoformat()) == 1


def test_quota_resets_at_utc_day_boundary(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 1
"""
    mapping = _mapping(tmp_path, extra)
    day1 = datetime(2026, 8, 23, 23, 30, tzinfo=timezone.utc)
    day2 = day1 + timedelta(hours=1)  # 00:30 UTC next day
    with CaseStore(tmp_path / "cases.db") as store:
        first = EnforcedSendPolicy(mapping.policy, ledger=store, clock=lambda: day1)
        begin_send_mail(
            store, _send_intent(request_id="d1"), mapping=mapping, policy=first
        )
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store, _send_intent(request_id="d1-over"), mapping=mapping, policy=first
            )
        assert exc.value.policy_code == CODE_DENY_QUOTA
        second = EnforcedSendPolicy(mapping.policy, ledger=store, clock=lambda: day2)
        op = begin_send_mail(
            store, _send_intent(request_id="d2"), mapping=mapping, policy=second
        )
        assert op.state == "pending"
        assert store.agent_quota_used("grok-bot", "2026-08-23") == 1
        assert store.agent_quota_used("grok-bot", "2026-08-24") == 1


def test_deny_before_sl_or_gmail_side_effects(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied):
            send_mail(
                store,
                _send_intent(recipient="not-allowed@evil.com"),
                mapping=mapping,
                transport=adapter,
                session=session,
            )
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert client.reply_calls == 0
        op = store.get_operation("send-pol-1")
        assert op is not None
        assert op.state == "failed"


def test_denied_request_id_replays_consistently(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    intent = _send_intent(recipient="x@evil.com")
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as first:
            send_mail(
                store, intent, mapping=mapping, transport=adapter, session=session
            )
        with pytest.raises(SendPolicyDenied) as second:
            send_mail(
                store, intent, mapping=mapping, transport=adapter, session=session
            )
        assert first.value.policy_code == second.value.policy_code == CODE_DENY_ALLOWLIST
        assert session.create_contact_calls == []
        assert client.send_calls == 0


def test_agent_deny_error_is_typed_and_redacted(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store,
                _send_intent(recipient="leak@evil.com"),
                mapping=mapping,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "policy_denied"
        assert payload["policy_code"] == CODE_DENY_ALLOWLIST
        assert "message" in payload
        assert REVERSE_ALIAS not in str(payload)
        assert "simplelogin" not in str(payload).lower()


def test_read_grant_does_not_allow_send(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 10
"""
    mapping = _mapping(tmp_path, extra)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_GRANT


def test_reply_allowed_with_reply_grant_without_weakening_allowlist(
    tmp_path: Path,
) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [REPLY]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 10
"""
    mapping = _mapping(tmp_path, extra)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as send_exc:
            begin_send_mail(
                store,
                _send_intent(recipient="support@cursor.com"),
                mapping=mapping,
            )
        assert send_exc.value.policy_code == CODE_DENY_GRANT
        op = begin_reply_thread(store, _reply_intent(), mapping=mapping)
        assert op.state == "pending"
        assert op.kind == "reply_thread"


def test_send_grant_also_permits_reply(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 10
"""
    mapping = _mapping(tmp_path, extra)
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_reply_thread(store, _reply_intent(), mapping=mapping)
        assert op.state == "pending"


def test_config_rejects_secrets_and_invalid_quota(tmp_path: Path) -> None:
    secret_yaml = BASE_YAML + """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  api_key: not-a-real-key
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: 1
"""
    path = tmp_path / "secret.yaml"
    path.write_text(secret_yaml, encoding="utf-8")
    with pytest.raises(IdentityConfigError, match="must not contain secrets"):
        load_identities(path)

    bad_quota = BASE_YAML + """
policy:
  timezone: UTC
  grants:
    grok-bot: [SEND]
  allowlist:
    domains: [cursor.com]
  daily_quota:
    default: -3
"""
    path2 = tmp_path / "quota.yaml"
    path2.write_text(bad_quota, encoding="utf-8")
    with pytest.raises(IdentityConfigError, match="non-negative"):
        load_identities(path2)


def test_config_rejects_non_utc_timezone() -> None:
    with pytest.raises(IdentityConfigError, match="UTC"):
        parse_policy_config(
            {
                "timezone": "Asia/Shanghai",
                "grants": {"grok-bot": ["SEND"]},
                "allowlist": {"domains": ["cursor.com"]},
                "daily_quota": {"default": 1},
            }
        )


def test_empty_allowlist_denies_send_mail() -> None:
    config = parse_policy_config(
        {
            "timezone": "UTC",
            "grants": {"grok-bot": ["SEND"]},
            "allowlist": {"recipients": [], "domains": []},
            "daily_quota": {"default": 5},
        }
    )
    assert config.configured is True
    assert config.recipient_allowed("support@cursor.com") is False


def test_example_yaml_policy_loads() -> None:
    root = Path(__file__).resolve().parents[1]
    mapping = load_identities(root / "identities.example.yaml")
    assert mapping.policy.configured is True
    assert mapping.policy.timezone == "UTC"
    assert mapping.policy.recipient_allowed("support@cursor.com")
    assert not mapping.policy.recipient_allowed("someone@gmail.com")


def test_unconfigured_policy_config_helper() -> None:
    config = PolicyConfig.fail_closed()
    assert config.configured is False
    assert config.quota_for("anyone") == 0
    assert config.grants_for("anyone") == frozenset()
