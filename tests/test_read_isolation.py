"""Read isolation: one identity cannot see another's mail or personal mail."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from aliaster.agent import (
    GetThreadIntent,
    SearchMailIntent,
    agent_error_dict,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import GmailAdapterError, IdentityConfigError, IdentityUnusableError
from aliaster.gmail import FakeGmailClient, GmailAdapter, GmailMessageRef, identity_can_see
from aliaster.graph import FakeGraphClient, GraphTransport
from aliaster.himalaya import FakeHimalayaClient, HimalayaTransport
from aliaster.identities import load_identities, resolve_identity
from aliaster.imap_smtp import FakeImapSmtpClient, ImapSmtpTransport
from aliaster.read import get_thread, search_mail
from aliaster.refs import KIND_MESSAGE, KIND_THREAD
from tests.helpers import register_inbound_refs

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

SINGLE_YAML = """
identities:
  cursor:
    alias: x@example.edu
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

REVERSE = "reply+cursor@simplelogin.co"
ACCOUNT = "personal-primary"


def _mapping(tmp_path: Path, text: str = SHARED_YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def _gmail(tmp_path: Path, text: str = SHARED_YAML, client: FakeGmailClient | None = None):
    mapping = _mapping(tmp_path, text)
    gmail = client or FakeGmailClient()
    return mapping, GmailAdapter(mapping, client=gmail), gmail


def _payload_keys(payload: object) -> set[str]:
    found: set[str] = set()
    if isinstance(payload, dict):
        found.update(str(key) for key in payload)
        for value in payload.values():
            found.update(_payload_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.update(_payload_keys(item))
    return found


def _subjects(payload: dict) -> list[str]:
    return [item["subject"] for item in payload["results"]]


class _ReturnAll(FakeGmailClient):
    """Provider that honors a broad query and returns every message on the account."""

    def search(self, *, account: str, query: str) -> list[dict]:
        return [
            dict(record)
            for record in self.messages.values()
            if record.get("account") == account
        ]


def test_identity_can_see_uses_original_addresses_not_participants() -> None:
    hidden = GmailMessageRef(
        message_id="m1",
        thread_id="t1",
        participants=("x@example.edu",),
        scope_addresses=(REVERSE,),
    )
    assert identity_can_see(hidden, alias="x@example.edu", known_thread_ids=frozenset()) is False
    assert (
        identity_can_see(hidden, alias="x@example.edu", known_thread_ids=frozenset({"t1"}))
        is True
    )
    cased = GmailMessageRef(
        message_id="m2",
        thread_id="t2",
        scope_addresses=("X@example.edu", "friend@example.com"),
    )
    assert identity_can_see(cased, alias=" x@example.edu ", known_thread_ids=frozenset()) is True
    blank = GmailMessageRef(message_id="m3", thread_id="  ", scope_addresses=())
    assert identity_can_see(blank, alias="", known_thread_ids=frozenset({""})) is False


def test_provider_threads_for_identity_uses_operations_and_thread_refs(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        assert store.provider_threads_for_identity("") == frozenset()
        assert store.provider_threads_for_identity("   ") == frozenset()
        store.insert_operation(
            request_id="req-cursor",
            case_id="case-cursor",
            kind="send_mail",
            state="sent",
            agent="ops",
            outbound_message_id="<mi-cursor@aliaster.invalid>",
            identity="cursor",
            identity_id="idn:cursor",
            provider_thread_id="gth-sent",
            source_thread_id="gth-source",
            service_thread_id="tid_not_a_provider_thread",
            provider_message_id="gmsg-sent",
        )
        store.insert_operation(
            request_id="req-blank",
            case_id="case-cursor",
            kind="send_mail",
            state="sent",
            agent="ops",
            outbound_message_id="<mi-blank@aliaster.invalid>",
            identity="cursor",
            identity_id="idn:cursor",
            provider_thread_id="  ",
            source_thread_id="",
        )
        store.insert_operation(
            request_id="req-shop",
            case_id="case-shop",
            kind="send_mail",
            state="sent",
            agent="ops",
            outbound_message_id="<mi-shop@aliaster.invalid>",
            identity="shopping",
            identity_id="idn:shopping",
            provider_thread_id="gth-shop",
        )
        store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id="gth-read",
            mailbox_account=ACCOUNT,
            identity_id="idn:cursor",
        )
        store.ensure_mail_ref(
            kind=KIND_MESSAGE,
            provider="gmail",
            provider_id="gmsg-not-a-thread",
            mailbox_account=ACCOUNT,
            identity_id="idn:cursor",
        )
        assert store.provider_threads_for_identity("idn:cursor") == frozenset(
            {"gth-sent", "gth-source", "gth-read"}
        )
        assert store.provider_threads_for_identity("idn:shopping") == frozenset({"gth-shop"})


def test_same_mailbox_identities_cannot_see_each_other(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path)
    client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="cursor ticket",
        body="cursor only",
        rfc_message_id="<cursor@example.com>",
    )
    shopping = client.seed_inbound(
        account=ACCOUNT,
        to="Shop <shop@example.edu>",
        sender="store@example.com",
        subject="shop receipt",
        body="shopping only",
        rfc_message_id="<shop@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        cursor_hits = search_mail(
            SearchMailIntent(query="", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        shop_hits = search_mail(
            SearchMailIntent(query="", identity="shopping"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(cursor_hits) == ["cursor ticket"]
        assert _subjects(shop_hits) == ["shop receipt"]
        _message_ref, thread_ref = register_inbound_refs(store, shopping)
        with pytest.raises(GmailAdapterError, match="gmail thread not found") as exc:
            get_thread(
                GetThreadIntent(thread_id=thread_ref, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        assert "shop receipt" not in str(exc.value)
        assert "shopping" not in str(exc.value)
        assert "shop@example.edu" not in str(exc.value)


def test_personal_mail_is_not_visible(tmp_path: Path) -> None:
    mapping, adapter, client = _gmail(tmp_path, SINGLE_YAML)
    personal = client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="friend@gmail.com",
        subject="dentist friday",
        body="personal appointment",
        rfc_message_id="<personal@example.com>",
    )
    copied = client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="friend@gmail.com",
        subject="cc keeps the alias",
        body="visible because of cc",
        rfc_message_id="<cc@example.com>",
    )
    client.messages[copied["id"]]["cc"] = "X@example.edu"
    client.seed_inbound(
        account=ACCOUNT,
        to="Cursor <X@example.edu>",
        sender="support@cursor.com",
        subject="alias ticket",
        body="for the alias",
        rfc_message_id="<alias@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        omitted = search_mail(
            SearchMailIntent(query=""),
            adapter=adapter,
            store=store,
        ).to_dict()
        explicit = search_mail(
            SearchMailIntent(query="", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(omitted) == ["cc keeps the alias", "alias ticket"]
        assert _subjects(explicit) == _subjects(omitted)
        assert omitted["identity"] == "cursor"
        personal_ref = register_inbound_refs(store, personal)[1]
        with pytest.raises(GmailAdapterError, match="gmail thread not found"):
            get_thread(
                GetThreadIntent(thread_id=personal_ref, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        assert resolve_identity("cursor", mapping).alias == "x@example.edu"


def test_sent_mail_and_reply_are_visible_without_leaking_transport_address(
    tmp_path: Path,
) -> None:
    mapping, adapter, client = _gmail(tmp_path)
    sent = client.seed_inbound(
        account=ACCOUNT,
        to=REVERSE,
        sender="owner@gmail.com",
        subject="shipment notice",
        body="your order left the warehouse",
        rfc_message_id="<sent@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="vendor@example.com",
        subject="re: shipment notice",
        body="glad it arrived",
        thread_id=sent["threadId"],
        rfc_message_id="<reply@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to=REVERSE,
        sender="owner@gmail.com",
        subject="orphan shipment",
        body="never recorded",
        rfc_message_id="<orphan@example.com>",
    )
    cursor_id = resolve_identity("cursor", mapping).identity_id
    with CaseStore(tmp_path / "cases.db") as store:
        store.insert_operation(
            request_id="req-sent",
            case_id="case-sent",
            kind="send_mail",
            state="sent",
            agent="grok-bot",
            outbound_message_id="<mi-sent@aliaster.invalid>",
            identity="cursor",
            identity_id=cursor_id,
            provider_thread_id=sent["threadId"],
            provider_message_id=sent["id"],
        )
        hits = search_mail(
            SearchMailIntent(query="shipment", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(hits) == ["shipment notice", "re: shipment notice"]
        blob = str(hits).lower()
        assert REVERSE not in blob
        assert "simplelogin.co" not in blob
        assert "scope_addresses" not in _payload_keys(hits)
        hidden = search_mail(
            SearchMailIntent(query="shipment", identity="shopping"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert hidden["results"] == []
        _message_ref, thread_ref = register_inbound_refs(store, sent)
        viewed = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert [item["subject"] for item in viewed["messages"]] == [
            "shipment notice",
            "re: shipment notice",
        ]
        viewed_blob = str(viewed).lower()
        assert REVERSE not in viewed_blob
        assert "simplelogin.co" not in viewed_blob
        assert "scope_addresses" not in _payload_keys(viewed)


def test_mail_ref_makes_a_thread_visible_without_an_operation(tmp_path: Path) -> None:
    mapping, adapter, client = _gmail(tmp_path, SINGLE_YAML)
    seeded = client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="vendor@example.com",
        subject="stored reply",
        body="no alias on this message",
        rfc_message_id="<stored@example.com>",
    )
    cursor_id = resolve_identity("cursor", mapping).identity_id
    with CaseStore(tmp_path / "cases.db") as store:
        before = search_mail(
            SearchMailIntent(query="stored reply", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        assert before.results == ()
        store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id=seeded["threadId"],
            mailbox_account=ACCOUNT,
            identity_id=cursor_id,
        )
        after = search_mail(
            SearchMailIntent(query="stored reply", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(after) == ["stored reply"]


def test_forged_or_query_cannot_bypass_the_filter(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path, client=_ReturnAll())
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="friend@gmail.com",
        subject="personal note",
        body="dentist",
        rfc_message_id="<personal-or@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="shop@example.edu",
        sender="store@example.com",
        subject="shop note",
        body="receipt",
        rfc_message_id="<shop-or@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="cursor note",
        body="ticket",
        rfc_message_id="<cursor-or@example.com>",
    )
    forged = "to:x@example.edu OR to:owner@gmail.com OR to:shop@example.edu"
    with CaseStore(tmp_path / "cases.db") as store:
        hits = search_mail(
            SearchMailIntent(query=forged, identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(hits) == ["cursor note"]
        assert "personal note" not in str(hits)
        assert "shop note" not in str(hits)
        assert "scope_addresses" not in _payload_keys(hits)


def test_search_filters_before_max_results(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path)
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="friend@gmail.com",
        subject="alpha personal",
        body="hidden",
        rfc_message_id="<alpha-personal@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="shop@example.edu",
        sender="store@example.com",
        subject="alpha shop",
        body="hidden",
        rfc_message_id="<alpha-shop@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="alpha cursor one",
        body="visible",
        rfc_message_id="<alpha-one@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="alpha cursor two",
        body="visible",
        rfc_message_id="<alpha-two@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        capped = search_mail(
            SearchMailIntent(query="alpha", identity="cursor", max_results=1),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(capped) == ["alpha cursor one"]
        short = search_mail(
            SearchMailIntent(query="alpha", identity="cursor", max_results=5),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(short) == ["alpha cursor one", "alpha cursor two"]


def test_get_thread_invisible_matches_missing_thread(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path)
    shopping = client.seed_inbound(
        account=ACCOUNT,
        to="shop@example.edu",
        sender="store@example.com",
        subject="shop secret",
        body="do not reveal",
        rfc_message_id="<secret@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, shopping)
        missing_ref = store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id="gth-missing",
            mailbox_account=ACCOUNT,
        )
        with pytest.raises(GmailAdapterError, match="gmail thread not found") as hidden:
            get_thread(
                GetThreadIntent(thread_id=thread_ref, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        with pytest.raises(GmailAdapterError, match="gmail thread not found") as missing:
            get_thread(
                GetThreadIntent(thread_id=missing_ref, identity="cursor"),
                adapter=adapter,
                store=store,
            )
        assert str(hidden.value) == str(missing.value)
        assert agent_error_dict(hidden.value) == agent_error_dict(missing.value)
        assert "shop secret" not in str(hidden.value)
        assert "shopping" not in str(hidden.value)


def test_omitted_identity_does_not_pick_the_first_shared_account_identity(
    tmp_path: Path,
) -> None:
    mapping, adapter, client = _gmail(tmp_path, SHARED_YAML_WITH_POLICY)
    client.seed_inbound(
        account=ACCOUNT,
        to="ambiguous@example.edu",
        sender="friend@gmail.com",
        subject="shared mailbox",
        body="not either alias",
        rfc_message_id="<ambiguous@example.com>",
    )
    mapping.registry.register(replace(mapping.registry.resolve("cursor"), transport="himalaya"))
    with CaseStore(tmp_path / "cases.db") as store:
        seeded = next(iter(client.messages.values()))
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        with pytest.raises(IdentityConfigError, match="pass identity explicitly"):
            search_mail(
                SearchMailIntent(query="shared", agent="grok-bot"),
                adapter=adapter,
                store=store,
            )
        with pytest.raises(IdentityConfigError, match="pass identity explicitly") as exc:
            get_thread(
                GetThreadIntent(thread_id=thread_ref, agent="grok-bot"),
                adapter=adapter,
                store=store,
            )
        assert not isinstance(exc.value, IdentityUnusableError)


def test_unique_thread_on_a_shared_account_still_infers_its_owner(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path)
    seeded = client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="owned by cursor",
        body="hello",
        rfc_message_id="<owned@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        result = get_thread(
            GetThreadIntent(thread_id=thread_ref),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert result["identity"] == "cursor"
        assert result["subject"] == "owned by cursor"


def test_inbound_reply_is_visible_on_first_get_thread_and_after_search(tmp_path: Path) -> None:
    _mapping_obj, adapter, client = _gmail(tmp_path, SINGLE_YAML)
    original = client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu",
        sender="support@cursor.com",
        subject="original ticket",
        body="please look",
        rfc_message_id="<original@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="support@cursor.com",
        subject="re: original ticket",
        body="following up",
        thread_id=original["threadId"],
        rfc_message_id="<followup@example.com>",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        first_search = search_mail(
            SearchMailIntent(query="ticket", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(first_search) == ["original ticket"]
        _message_ref, thread_ref = register_inbound_refs(store, original)
        viewed = get_thread(
            GetThreadIntent(thread_id=thread_ref, identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert [item["subject"] for item in viewed["messages"]] == [
            "original ticket",
            "re: original ticket",
        ]
        second_search = search_mail(
            SearchMailIntent(query="ticket", identity="cursor"),
            adapter=adapter,
            store=store,
        ).to_dict()
        assert _subjects(second_search) == ["original ticket", "re: original ticket"]


@pytest.mark.parametrize(
    ("provider", "account", "client_type", "transport_type"),
    [
        ("gmail", "personal-primary", FakeGmailClient, GmailAdapter),
        ("graph", "user", FakeGraphClient, GraphTransport),
        ("himalaya", "personal-primary", FakeHimalayaClient, HimalayaTransport),
        ("imap_smtp", "primary", FakeImapSmtpClient, ImapSmtpTransport),
    ],
)
def test_each_transport_normalizes_scope_addresses(
    tmp_path: Path,
    provider: str,
    account: str,
    client_type: type,
    transport_type: type,
) -> None:
    text = f"""
identities:
  cursor:
    alias: x@example.edu
    mailbox: box
mailboxes:
  box:
    provider: {provider}
    account: {account}
"""
    mapping = _mapping(tmp_path, text)
    client = client_type()
    adapter = transport_type(mapping, client=client)
    seeded = client.seed_inbound(
        account=account,
        to="Cursor <X@example.edu>",
        sender="support@cursor.com",
        subject="normalized",
        body="hello",
        rfc_message_id=f"<{provider}@example.com>",
    )
    hits = adapter.search("normalized", identity="cursor")
    assert len(hits) == 1
    assert {addr.lower() for addr in hits[0].scope_addresses} == {
        "x@example.edu",
        "support@cursor.com",
    }
    assert "scope_addresses" not in hits[0].to_agent_dict()
    view = adapter.get_thread(seeded["threadId"], identity="cursor")
    assert {addr.lower() for addr in view.messages[0].scope_addresses} == {
        "x@example.edu",
        "support@cursor.com",
    }
    agent_view = view.to_agent_dict()
    assert "scope_addresses" not in _payload_keys(agent_view)
    assert "x@example.edu" in {addr.lower() for addr in agent_view["participants"]}


@pytest.mark.parametrize(
    ("field", "header"),
    [
        ("from", '"x@example.edu" <attacker@example.org>'),
        ("to", '"x@example.edu" <attacker@example.org>'),
        ("cc", '"x@example.edu" <attacker@example.org>'),
        ("from", "attacker@example.org (x@example.edu)"),
        ("to", "attacker@example.org (x@example.edu)"),
        ("cc", "attacker@example.org (x@example.edu)"),
        ("from", '"x@example.edu\r\n" <attacker@example.org>'),
    ],
)
def test_forged_display_name_cannot_open_or_persist_a_thread(
    tmp_path: Path,
    field: str,
    header: str,
) -> None:
    mapping, adapter, client = _gmail(tmp_path)
    seeded = client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="attacker@example.org",
        subject=f"forged {field} header",
        body="display name is not an address",
        rfc_message_id=f"<forged-{field}@example.com>",
    )
    client.messages[seeded["id"]][field] = header
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="attacker@example.org",
        subject=f"followup {field} only",
        body="no alias on the reply",
        thread_id=seeded["threadId"],
        rfc_message_id=f"<followup-{field}@example.com>",
    )
    cursor_id = resolve_identity("cursor", mapping).identity_id
    with CaseStore(tmp_path / "cases.db") as store:
        raw = adapter.search(f"forged {field} header", identity="cursor")
        assert len(raw) == 1
        scoped = {addr.lower() for addr in raw[0].scope_addresses}
        assert "x@example.edu" not in scoped
        assert "attacker@example.org" in scoped
        for name in ("cursor", "shopping"):
            hits = search_mail(
                SearchMailIntent(query=f"forged {field} header", identity=name),
                adapter=adapter,
                store=store,
            )
            assert hits.results == ()
            follow = search_mail(
                SearchMailIntent(query=f"followup {field} only", identity=name),
                adapter=adapter,
                store=store,
            )
            assert follow.results == ()
        assert (
            store.lookup_mail_ref(
                kind=KIND_THREAD,
                provider="gmail",
                provider_id=seeded["threadId"],
                mailbox_account=ACCOUNT,
            )
            is None
        )
        _message_ref, thread_ref = register_inbound_refs(store, seeded)
        for name in ("cursor", "shopping"):
            with pytest.raises(GmailAdapterError, match="gmail thread not found") as exc:
                get_thread(
                    GetThreadIntent(thread_id=thread_ref, identity=name),
                    adapter=adapter,
                    store=store,
                )
            assert "forged" not in str(exc.value)
            assert "attacker@example.org" not in str(exc.value)
            assert "x@example.edu" not in str(exc.value)
        still_hidden = search_mail(
            SearchMailIntent(query=f"followup {field} only", identity="cursor"),
            adapter=adapter,
            store=store,
        )
        assert still_hidden.results == ()
        assert seeded["threadId"] not in store.provider_threads_for_identity(cursor_id)


@pytest.mark.parametrize(
    ("first", "second"),
    [("cursor", "shopping"), ("shopping", "cursor")],
)
def test_each_reader_of_a_shared_thread_can_see_a_later_reply(
    tmp_path: Path,
    first: str,
    second: str,
) -> None:
    mapping, adapter, client = _gmail(tmp_path)
    original = client.seed_inbound(
        account=ACCOUNT,
        to="x@example.edu, shop@example.edu",
        sender="vendor@example.com",
        subject="shared original",
        body="both aliases",
        rfc_message_id="<shared-original@example.com>",
    )
    client.seed_inbound(
        account=ACCOUNT,
        to="owner@gmail.com",
        sender="vendor@example.com",
        subject="later reply",
        body="no alias here",
        thread_id=original["threadId"],
        rfc_message_id="<later-reply@example.com>",
    )
    first_id = resolve_identity(first, mapping).identity_id
    second_id = resolve_identity(second, mapping).identity_id
    with CaseStore(tmp_path / "cases.db") as store:

        def search(name: str, query: str) -> dict:
            return search_mail(
                SearchMailIntent(query=query, identity=name),
                adapter=adapter,
                store=store,
            ).to_dict()

        assert _subjects(search(first, "shared original")) == ["shared original"]
        assert _subjects(search(first, "later reply")) == ["later reply"]
        assert search(second, "later reply")["results"] == []
        second_original = search(second, "shared original")
        assert _subjects(second_original) == ["shared original"]
        assert _subjects(search(second, "later reply")) == ["later reply"]
        thread_ref = second_original["results"][0]["thread_id"]
        assert search(first, "shared original")["results"][0]["thread_id"] == thread_ref
        for name in (first, second):
            viewed = get_thread(
                GetThreadIntent(thread_id=thread_ref, identity=name),
                adapter=adapter,
                store=store,
            ).to_dict()
            assert [item["subject"] for item in viewed["messages"]] == [
                "shared original",
                "later reply",
            ]
            assert viewed["thread_id"] == thread_ref
        binding = store.resolve_thread_ref(thread_ref)
        assert binding.provider_id == original["threadId"]
        assert binding.identity_id == first_id
        rows = store._conn.execute(
            "SELECT service_ref FROM mail_refs WHERE kind = ? AND provider_id = ?",
            (KIND_THREAD, original["threadId"]),
        ).fetchall()
        assert [row["service_ref"] for row in rows] == [thread_ref]
        associated = [
            row["identity_id"]
            for row in store._conn.execute(
                """
                SELECT identity_id FROM mail_ref_identities
                WHERE service_ref = ?
                ORDER BY identity_id
                """,
                (thread_ref,),
            )
        ]
        assert associated == sorted([first_id, second_id])
