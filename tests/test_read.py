"""Product get_thread / search_mail: Agent-safe reads, identity inference, no SL writes."""

from __future__ import annotations

import inspect
from dataclasses import fields, replace
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    AGENT_PRODUCT_TOOLS,
    MAIL_MCP_TOOLS,
    GetThreadIntent,
    SearchMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    GmailAdapterError,
    IdentityConfigError,
    IdentityUnusableError,
    UnknownIdentityError,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.read import get_thread, search_mail
from aliaster.refs import is_message_ref, is_thread_ref, looks_like_provider_mail_id
from tests.helpers import register_inbound_refs

YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  github:
    alias: gh@example.edu
    mailbox: work-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
  work-gmail:
    provider: gmail
    account: work-primary
"""

SHARED_YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  shopping:
    alias: shop@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""

SHARED_YAML_WITH_POLICY = (
    SHARED_YAML
    + """
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
  allowlist:
    domains: []
  daily_quota:
    default: 1
"""
)

INCOMPLETE_YAML = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""


class _CountingClient(FakeGmailClient):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.reply_calls = 0
        self.send_calls = 0

    def reply_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.reply_calls += 1
        return super().reply_message(**kwargs)  # type: ignore[arg-type]

    def send_message(self, **kwargs: object) -> dict:  # type: ignore[override]
        self.send_calls += 1
        return super().send_message(**kwargs)  # type: ignore[arg-type]


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _setup(
    tmp_path: Path,
    *,
    leak: bool = False,
    text: str = YAML,
) -> tuple:
    mapping = _mapping(tmp_path, text)
    client = _CountingClient(leak_sensitive=leak)
    adapter = GmailAdapter(mapping, client=client)
    return mapping, adapter, client


def _seed_cursor(adapter: GmailAdapter, client: FakeGmailClient, **kwargs: object) -> dict:
    binding = adapter.resolve_identity("cursor")
    data: dict[str, object] = {
        "account": binding.runtime_label,
        "to": "x@example.edu",
        "sender": "support@cursor.com",
        "body": "please look at this ticket",
        "subject": "help with ultra",
        "labels": ("INBOX", "UNREAD"),
    }
    data.update(kwargs)
    return client.seed_inbound(**data)  # type: ignore[arg-type]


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
    assert "simplelogin_contact_id" not in blob


def test_happy_get_thread(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        payload = result.to_dict()
        _assert_agent_clean(payload)
        assert payload["thread_id"] == thread_ref
        assert payload["thread_id"] != seeded["threadId"]
        assert is_thread_ref(payload["thread_id"])
        assert payload["identity"] == "cursor"
        assert payload["subject"] == "help with ultra"
        assert payload["snippet"]
        assert "please look" in payload["snippet"]
        assert "support@cursor.com" in payload["participants"]
        assert "x@example.edu" in payload["participants"]
        assert "INBOX" in payload["labels"]
        assert payload["messages"][0]["message_id"] != seeded["id"]
        assert is_message_ref(payload["messages"][0]["message_id"])
        assert not looks_like_provider_mail_id(payload["messages"][0]["message_id"])
        assert client.send_calls == 0
        assert client.reply_calls == 0


def test_happy_search_mail(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        result = search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        payload = result.to_dict()
        _assert_agent_clean(payload)
        assert payload["identity"] == "cursor"
        assert len(payload["results"]) == 1
        hit = payload["results"][0]
        assert hit["message_id"] != seeded["id"]
        assert hit["thread_id"] != seeded["threadId"]
        assert is_message_ref(hit["message_id"])
        assert is_thread_ref(hit["thread_id"])
        assert hit["subject"] == "help with ultra"
        assert "support@cursor.com" in hit["participants"]
        assert client.send_calls == 0
        assert client.reply_calls == 0


def test_get_thread_omits_identity_and_infers_from_thread(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref),
            adapter=adapter,
            store=store,
        )
        assert result.identity == "cursor"
        assert result.thread_id == thread_ref
        _assert_agent_clean(result.to_dict())


def test_search_mail_requires_identity_when_one_account_has_several(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path, text=SHARED_YAML)
    _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="pass identity explicitly"):
            search_mail(SearchMailIntent(query="ultra"), adapter=adapter, store=store)


def test_search_mail_requires_identity_when_multiple_accounts(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    _seed_cursor(adapter, client)
    with pytest.raises(IdentityConfigError, match="pass identity explicitly"):
        search_mail(SearchMailIntent(query="ultra"), adapter=adapter)


def test_get_thread_other_identity_is_not_found(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        with pytest.raises(GmailAdapterError, match="gmail thread not found") as exc:
            get_thread(
                GetThreadIntent(thread_id=thread_ref, identity="github"),
                adapter=adapter,
                store=store,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "gmail_adapter_error"
        assert "cursor" not in str(exc.value)
        assert "help with ultra" not in str(exc.value)
        assert client.send_calls == 0


def test_incomplete_mailbox_fails_closed(tmp_path: Path) -> None:
    _mapping_obj, adapter, _client = _setup(tmp_path, text=INCOMPLETE_YAML)
    with pytest.raises(IdentityConfigError, match="account is required"):
        get_thread(
            GetThreadIntent(thread_id="gth-missing", identity="cursor"),
            adapter=adapter,
        )
    with pytest.raises(IdentityConfigError, match="account is required"):
        search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
        )
    with pytest.raises(IdentityConfigError, match="complete Gmail mailbox"):
        get_thread(GetThreadIntent(thread_id="gth-missing"), adapter=adapter)
    with pytest.raises(IdentityConfigError, match="complete Gmail mailbox"):
        search_mail(SearchMailIntent(query="ultra"), adapter=adapter)


def test_redacts_forbidden_fields_on_leaky_provider_payload(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path, leak=True)
    seeded = _seed_cursor(
        adapter,
        client,
        to="x@example.edu, reply+secret@simplelogin.co",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        payload = result.to_dict()
        _assert_agent_clean(payload)
        assert "x@example.edu" in payload["participants"]
        assert "reply+secret@simplelogin.co" not in str(payload)
        hits = search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        _assert_agent_clean(hits.to_dict())
        assert "simplelogin.co" not in str(hits.to_dict()).lower()


@pytest.mark.parametrize(
    "domain",
    ["simplelogin.co", "simplelogin.net", "simplelogin.io", "simplelogin.com", "slmails.com"],
)
def test_redacts_reverse_alias_across_all_simplelogin_relay_domains(
    tmp_path: Path, domain: str
) -> None:
    """Every recognized SimpleLogin relay domain (and its subdomains) must be
    stripped from participants, and any reverse-alias text embedded in the
    subject/snippet must be redacted, not just the ``.co``/``.com`` domains."""
    _mapping_obj, adapter, client = _setup(tmp_path)
    reverse_alias = f"reply+secret123@relay.{domain}"
    seeded = _seed_cursor(
        adapter,
        client,
        to=f"x@example.edu, {reverse_alias}",
        subject=f"fwd leaked {reverse_alias} address",
        body=f"contact us at {reverse_alias} for followup",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        payload = result.to_dict()
        _assert_agent_clean(payload)
        assert reverse_alias not in str(payload)
        assert domain not in str(payload).lower()
        assert payload["subject"] is None
        assert payload["snippet"] is None
        assert reverse_alias not in payload["participants"]


def test_read_path_does_not_write_simplelogin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("read path must not write SimpleLogin")

    monkeypatch.setattr("aliaster.outbound.prepare_send_transport", boom)
    monkeypatch.setattr("aliaster.transaction.prepare_send_transport", boom)
    monkeypatch.setattr("aliaster.slctl.session.SlctlSession.create_contact", boom)
    monkeypatch.setattr("aliaster.slctl._client.SimpleLoginClient.create_contact", boom)
    monkeypatch.setattr("aliaster.policy.AllowAllPolicy.decide", boom)

    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        search_mail(
            SearchMailIntent(query="ultra", identity="cursor"),
            adapter=adapter,
            store=store,
        )
    assert client.send_calls == 0
    assert client.reply_calls == 0


def test_does_not_load_example_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("must not auto-load identities.yaml / example template")

    monkeypatch.setattr("aliaster.identities.load_identities", boom)
    monkeypatch.setattr("aliaster.identities.find_identities_path", boom)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        )
        assert result.thread_id == thread_ref
        assert result.thread_id != seeded["threadId"]


def test_intents_have_no_mailbox_override() -> None:
    assert {item.name for item in fields(GetThreadIntent)} == {
        "thread_id",
        "identity",
        "agent",
    }
    assert {item.name for item in fields(SearchMailIntent)} == {
        "query",
        "identity",
        "max_results",
        "agent",
    }
    assert "mailbox" not in inspect.signature(get_thread).parameters
    assert "mailbox" not in inspect.signature(search_mail).parameters


def test_product_tools_include_reads_but_not_prepare_send() -> None:
    assert "get_thread" in AGENT_PRODUCT_TOOLS
    assert "search_mail" in AGENT_PRODUCT_TOOLS
    assert "prepare_send" not in AGENT_PRODUCT_TOOLS

    assert callable(get_thread)
    assert callable(search_mail)
    assert "mail.prepare_send" not in MAIL_MCP_TOOLS
    assert list(MAIL_MCP_TOOLS) == [
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    ]


def test_search_mail_max_results(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path, text=SHARED_YAML)
    _seed_cursor(adapter, client, subject="ultra one")
    _seed_cursor(adapter, client, subject="ultra two")
    with CaseStore(tmp_path / "cases.db") as store:
        result = search_mail(
            SearchMailIntent(query="ultra", identity="cursor", max_results=1),
            adapter=adapter,
            store=store,
        )
        assert len(result.results) == 1
        _assert_agent_clean(result.to_dict())


def test_unknown_identity_fails_closed(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _setup(tmp_path)
    seeded = _seed_cursor(adapter, client)
    with pytest.raises(UnknownIdentityError):
        get_thread(
            GetThreadIntent(thread_id=seeded["threadId"], identity="nope"),
            adapter=adapter,
        )


def test_inferred_identity_without_capable_transport_fails_closed_on_get_thread(
    tmp_path: Path,
) -> None:
    """Unique thread inference still re-checks that identity's transport.

    Two identities share one mailbox. The seeded ``to`` matches only cursor,
    so the thread owner is unique. Forcing that identity onto a transport
    the injected Gmail adapter cannot satisfy must fail closed, not return
    the thread through the injected adapter.
    """
    mapping, adapter, client = _setup(tmp_path, text=SHARED_YAML_WITH_POLICY)
    seeded = _seed_cursor(adapter, client, to="x@example.edu")
    forced = replace(mapping.registry.resolve("cursor"), transport="himalaya")
    mapping.registry.register(forced)
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        with pytest.raises(IdentityUnusableError):
            get_thread(
                GetThreadIntent(thread_id=thread_ref, agent="grok-bot"),
                adapter=adapter,
                store=store,
            )


SINGLE_YAML_WITH_POLICY = """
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
  allowlist:
    domains: []
  daily_quota:
    default: 1
"""


def test_inferred_identity_without_capable_transport_fails_closed_on_search_mail(
    tmp_path: Path,
) -> None:
    """The single-identity omit path still re-checks that identity's transport."""
    mapping, adapter, client = _setup(tmp_path, text=SINGLE_YAML_WITH_POLICY)
    _seed_cursor(adapter, client)
    forced = replace(mapping.registry.resolve("cursor"), transport="himalaya")
    mapping.registry.register(forced)
    with pytest.raises(IdentityUnusableError):
        search_mail(SearchMailIntent(query="ultra", agent="grok-bot"), adapter=adapter)


def test_missing_thread_is_gmail_error_not_provider_leak(tmp_path: Path) -> None:
    _mapping_obj, adapter, _client = _setup(tmp_path, text=SHARED_YAML)
    with CaseStore(tmp_path / "cases.db") as store:
        thread_ref = store.ensure_mail_ref(
            kind="thread",
            provider="gmail",
            provider_id="gth-missing",
            mailbox_account="personal-primary",
        )
        with pytest.raises(GmailAdapterError) as exc:
            get_thread(
                GetThreadIntent(thread_id=thread_ref, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        payload = agent_error_dict(exc.value)
        _assert_agent_clean(payload)
        assert payload["error"] == "gmail_adapter_error"
        assert "gth-missing" not in str(payload)
