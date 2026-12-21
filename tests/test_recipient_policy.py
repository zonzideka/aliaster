"""Slice 4a: four-mode new-send recipient Policy + Gateway evaluation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from aliaster.agent import AGENT_FORBIDDEN_FIELDS, ReplyThreadIntent, SendMailIntent, agent_error_dict
from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityConfigError, SendPolicyDenied
from aliaster.gateway import PolicyGateway
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.policy import (
    CODE_ALLOW,
    CODE_DENY_ALLOWLIST,
    CODE_DENY_DENYLIST,
    CODE_DENY_GRANT,
    CODE_DENY_NEW_SEND,
    CODE_DENY_QUOTA,
    CODE_DENY_SEND_MODE,
    EnforcedSendPolicy,
    MODE_ALLOW_ALL,
    MODE_ALLOWLIST,
    MODE_DENY_NEW_SEND,
    MODE_DENYLIST,
    parse_policy_config,
)
from aliaster.transaction import begin_reply_thread, begin_send_mail, send_mail

REVERSE_ALIAS = "reply+secret@simplelogin.co"

BASE_YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
    send_mode: {mode}
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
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


def _write(tmp_path: Path, extra: str, *, mode: str = "allow") -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "identities.yaml"
    path.write_text(BASE_YAML.format(mode=mode) + extra, encoding="utf-8")
    return path


def _mapping(tmp_path: Path, extra: str, *, mode: str = "allow"):
    return load_identities(_write(tmp_path, extra, mode=mode))


def _send_intent(**overrides: object) -> SendMailIntent:
    data: dict[str, object] = {
        "request_id": "ns-send-1",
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
        "request_id": "ns-reply-1",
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
    assert REVERSE_ALIAS.lower() not in blob
    assert "api_key" not in blob


DENY_NEW_SEND = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: deny-new-send
    recipients: []
    domains: []
    allow_all_confirmed: false
  daily_quota:
    default: 10
"""

ALLOW_ALL = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: allow-all
    recipients: []
    domains: []
    allow_all_confirmed: true
  daily_quota:
    default: 10
"""

ALLOWLIST = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: allowlist
    recipients: [partner@openai.com]
    domains: [cursor.com]
    allow_all_confirmed: false
  daily_quota:
    default: 10
"""

DENYLIST = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY, SEND]
  new_send_recipients:
    mode: denylist
    recipients: []
    domains: [evil.com]
    allow_all_confirmed: false
  daily_quota:
    default: 10
"""


def test_legacy_empty_allowlist_migrates_to_deny_new_send() -> None:
    config = parse_policy_config(
        {
            "timezone": "UTC",
            "grants": {"grok-bot": ["SEND"]},
            "allowlist": {"recipients": [], "domains": []},
            "daily_quota": {"default": 5},
        }
    )
    assert config.recipient_mode == MODE_DENY_NEW_SEND
    assert config.recipient_allowed("support@cursor.com") is False


def test_legacy_nonempty_allowlist_migrates_to_allowlist() -> None:
    config = parse_policy_config(
        {
            "timezone": "UTC",
            "grants": {"grok-bot": ["SEND"]},
            "allowlist": {"domains": ["cursor.com"]},
            "daily_quota": {"default": 5},
        }
    )
    assert config.recipient_mode == MODE_ALLOWLIST
    assert config.recipient_allowed("a@cursor.com")
    assert not config.recipient_allowed("a@evil.com")


def test_legacy_cannot_infer_allow_all_or_denylist() -> None:
    config = parse_policy_config(
        {"timezone": "UTC", "grants": {"grok-bot": ["SEND"]}, "daily_quota": {"default": 1}}
    )
    assert config.recipient_mode == MODE_DENY_NEW_SEND
    with pytest.raises(IdentityConfigError, match="wildcard"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {"mode": "*", "allow_all_confirmed": True},
            }
        )
    with pytest.raises(IdentityConfigError, match="required"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {"allow_all_confirmed": True},
            }
        )


def test_malformed_empty_mismatched_lists_fail_closed() -> None:
    with pytest.raises(IdentityConfigError, match="allow_all_confirmed"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {
                    "mode": "allow-all",
                    "allow_all_confirmed": False,
                },
            }
        )
    with pytest.raises(IdentityConfigError, match="not allow-all"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {"mode": "allowlist", "recipients": [], "domains": []},
            }
        )
    with pytest.raises(IdentityConfigError, match="not allow-all"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {"mode": "denylist", "recipients": [], "domains": []},
            }
        )
    with pytest.raises(IdentityConfigError, match="rejects list"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {
                    "mode": "allow-all",
                    "allow_all_confirmed": True,
                    "domains": ["cursor.com"],
                },
            }
        )
    with pytest.raises(IdentityConfigError, match="does not match"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "allowlist": {"domains": ["other.com"]},
                "new_send_recipients": {
                    "mode": "allowlist",
                    "domains": ["cursor.com"],
                    "allow_all_confirmed": False,
                },
            }
        )
    with pytest.raises(IdentityConfigError, match="email"):
        parse_policy_config(
            {
                "timezone": "UTC",
                "grants": {"grok-bot": ["SEND"]},
                "new_send_recipients": {
                    "mode": "allowlist",
                    "recipients": ["not-an-email"],
                    "allow_all_confirmed": False,
                },
            }
        )


def test_deny_new_send_blocks_send_mail_not_reply(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, DENY_NEW_SEND, mode="allow")
    assert mapping.policy.recipient_mode == MODE_DENY_NEW_SEND
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_NEW_SEND
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        op = begin_reply_thread(store, _reply_intent(), mapping=mapping)
        assert op.state == "pending"


def test_allow_all_confirmed_allows_any_valid_recipient(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, ALLOW_ALL)
    assert mapping.policy.recipient_mode == MODE_ALLOW_ALL
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_send_mail(
            store, _send_intent(recipient="anyone@somewhere.example"), mapping=mapping
        )
        assert op.state == "pending"
        policy = EnforcedSendPolicy(mapping.policy, ledger=store)
        policy.decide(_send_intent(recipient="z@z.example", request_id="ns-send-2"))
        assert policy.last_audit is not None
        assert policy.last_audit["mode"] == MODE_ALLOW_ALL
        assert policy.last_audit["allow_all_confirmed"] is True
        assert policy.last_audit["config_fingerprint"]
        assert policy.last_audit["allowed"] is True
        assert "recipients" not in policy.last_audit


def test_allowlist_and_denylist_modes(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, ALLOWLIST)
    with CaseStore(tmp_path / "cases.db") as store:
        begin_send_mail(store, _send_intent(recipient="help@mail.cursor.com"), mapping=mapping)
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store,
                _send_intent(request_id="ns-send-deny", recipient="x@evil.com"),
                mapping=mapping,
            )
        assert exc.value.policy_code == CODE_DENY_ALLOWLIST

    mapping = _mapping(tmp_path / "dl", DENYLIST)
    with CaseStore(tmp_path / "dl" / "cases.db") as store:
        begin_send_mail(store, _send_intent(recipient="ok@cursor.com"), mapping=mapping)
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(
                store,
                _send_intent(request_id="ns-dl", recipient="bot@evil.com"),
                mapping=mapping,
            )
        assert exc.value.policy_code == CODE_DENY_DENYLIST
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert "evil.com" not in str(payload)


def test_reply_thread_bypasses_new_send_but_cc_does_not(tmp_path: Path) -> None:
    from types import SimpleNamespace

    mapping = _mapping(tmp_path, ALLOWLIST, mode="allow")
    with CaseStore(tmp_path / "cases.db") as store:
        op = begin_reply_thread(store, _reply_intent(), mapping=mapping)
        assert op.state == "pending"
        policy = EnforcedSendPolicy(mapping.policy, ledger=store)
        extra = SimpleNamespace(
            agent="grok-bot",
            source_thread_id="thread-1",
            recipient="cc@evil.com",
        )
        decision = policy.decide(extra)
        assert decision.allowed is False
        assert decision.code == CODE_DENY_ALLOWLIST


def test_grant_and_send_mode_mismatch_and_quota_ordering(tmp_path: Path) -> None:
    extra = """
policy:
  timezone: UTC
  grants:
    grok-bot: [READ, REPLY]
  new_send_recipients:
    mode: allow-all
    allow_all_confirmed: true
    recipients: []
    domains: []
  daily_quota:
    default: 1
"""
    mapping = _mapping(tmp_path, extra, mode="allow")
    client = _CountingClient()
    adapter = GmailAdapter(mapping, client=client)
    session = FakeSlctlSession()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as grant_exc:
            send_mail(
                store, _send_intent(), mapping=mapping, transport=adapter, session=session
            )
        assert grant_exc.value.policy_code == CODE_DENY_GRANT
        assert session.create_contact_calls == []
        assert client.send_calls == 0
        assert store.agent_quota_used("grok-bot", datetime.now(timezone.utc).date().isoformat()) == 0

        rec = mapping.registry.resolve("cursor")
        gateway = PolicyGateway(mapping, EnforcedSendPolicy(mapping.policy, ledger=store))
        decision = gateway.authorize(_send_intent(), identity=rec)
        assert decision.allowed is False
        assert decision.code in {CODE_DENY_GRANT, CODE_DENY_SEND_MODE}

    mapping_allow = _mapping(tmp_path / "q", ALLOW_ALL)
    allowed, code, _reason = mapping_allow.policy.new_send_decision("not-an-email")
    assert allowed is False
    assert code == CODE_DENY_ALLOWLIST
    client = _CountingClient()
    adapter = GmailAdapter(mapping_allow, client=client)
    session = FakeSlctlSession()
    with CaseStore(tmp_path / "q" / "cases.db") as store:
        with pytest.raises(SendPolicyDenied):
            send_mail(
                store,
                _send_intent(recipient="blocked@not-in-this-test.example"),
                mapping=_mapping(tmp_path / "q2", DENY_NEW_SEND),
                transport=adapter,
                session=session,
            )
        assert client.send_calls == 0
        assert session.create_contact_calls == []


def test_quota_consumed_only_on_allow(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, DENY_NEW_SEND)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_NEW_SEND
        assert store.agent_quota_used("grok-bot", datetime.now(timezone.utc).date().isoformat()) == 0

    mapping = _mapping(tmp_path / "ok", ALLOWLIST)
    extra_quota = ALLOWLIST.replace("default: 10", "default: 1")
    mapping = _mapping(tmp_path / "ok2", extra_quota)
    with CaseStore(tmp_path / "ok2" / "cases.db") as store:
        begin_send_mail(store, _send_intent(), mapping=mapping)
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(request_id="ns-q2"), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_QUOTA


def test_reply_only_identity_denies_send_before_recipient_mode(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, ALLOW_ALL, mode="reply-only")
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(SendPolicyDenied) as exc:
            begin_send_mail(store, _send_intent(), mapping=mapping)
        assert exc.value.policy_code == CODE_DENY_SEND_MODE
        assert store.agent_quota_used("grok-bot", datetime.now(timezone.utc).date().isoformat()) == 0
