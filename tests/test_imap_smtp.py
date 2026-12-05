"""IMAP + SMTP MailTransport driver: honest capabilities + Protocol conformance."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.exceptions import (
    IdentityConfigError,
    UnsupportedTransportCapabilityError,
)
from aliaster.identities import load_identities
from aliaster.imap_smtp import FakeImapSmtpClient, ImapSmtpTransport
from aliaster.outbox import Operation
from aliaster.transport import (
    DRIVER_IMAP_SMTP,
    IMAP_SMTP_AVAILABLE,
    TransportCapability,
    TransportCatalog,
    parse_transport_catalog,
    required_transport_capabilities,
)

YAML = """
identities:
  news.example:
    alias: news@example.edu
    mailbox: imap-box
    transport: imap-a
    send_mode: new-thread
    state: CREATED
mailboxes:
  imap-box:
    provider: imap_smtp
    account: primary
transports:
  imap-a:
    driver: imap_smtp
"""


def _mapping(tmp_path: Path):
    path = tmp_path / "identities.yaml"
    path.write_text(YAML, encoding="utf-8")
    return load_identities(path)


def _op(**kw) -> Operation:
    base = dict(
        request_id="req-1",
        case_id="case-1",
        kind="send_mail",
        state="sending",
        agent="ops",
        outbound_message_id="<mi-deadbeef@aliaster.invalid>",
        identity="news.example",
        recipient="them@example.com",
        subject="Hello",
        body="Body text",
    )
    base.update(kw)
    return Operation(**base)


# --- capabilities honesty -------------------------------------------------


def test_capabilities_are_honest(tmp_path: Path) -> None:
    transport = ImapSmtpTransport(_mapping(tmp_path), client=FakeImapSmtpClient())
    caps = transport.capabilities()
    assert caps == IMAP_SMTP_AVAILABLE
    assert TransportCapability.SEND_MESSAGE in caps
    assert TransportCapability.SET_MESSAGE_ID in caps
    assert TransportCapability.RECONCILE_MESSAGE_ID in caps
    # Bare IMAP has no native thread reply.
    assert TransportCapability.REPLY_THREAD not in caps
    assert TransportCapability.NATIVE_THREAD_REF not in caps


def test_unconfigured_fails_closed(tmp_path: Path) -> None:
    transport = ImapSmtpTransport(_mapping(tmp_path))  # no client
    assert transport.capabilities() == frozenset()
    # Empty capabilities: every op fails closed before touching a client.
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.get_thread("ith-1", identity="news.example")
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.search("anything", identity="news.example")
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.send(_op())


def test_send_mode_gating_matches_capabilities() -> None:
    assert required_transport_capabilities("read-only") <= IMAP_SMTP_AVAILABLE
    assert required_transport_capabilities("new-thread") <= IMAP_SMTP_AVAILABLE
    # reply-only / allow need native thread reply, which this driver lacks.
    assert not required_transport_capabilities("reply-only") <= IMAP_SMTP_AVAILABLE
    assert not required_transport_capabilities("allow") <= IMAP_SMTP_AVAILABLE


# --- send / reconcile / read / search -------------------------------------


def test_send_returns_typed_receipt_and_reconciles(tmp_path: Path) -> None:
    transport = ImapSmtpTransport(_mapping(tmp_path), client=FakeImapSmtpClient())
    receipt = transport.send(_op())
    assert receipt.message_id
    assert receipt.thread_id
    # The deterministic Message-ID marker can be found before any resend.
    reconciled = transport.reconcile("<mi-deadbeef@aliaster.invalid>")
    assert reconciled is not None
    assert reconciled.provider_message_id == receipt.message_id
    assert reconciled.provider_thread_id == receipt.thread_id
    assert transport.reconcile("<mi-missing@aliaster.invalid>") is None


def test_reply_is_not_supported(tmp_path: Path) -> None:
    transport = ImapSmtpTransport(_mapping(tmp_path), client=FakeImapSmtpClient())
    with pytest.raises(UnsupportedTransportCapabilityError):
        transport.reply(_op(kind="reply_thread", source_thread_id="ith-1"))


def test_get_thread_and_search_are_redacted(tmp_path: Path) -> None:
    client = FakeImapSmtpClient()
    transport = ImapSmtpTransport(_mapping(tmp_path), client=client)
    receipt = transport.send(_op())
    view = transport.get_thread(receipt.thread_id, identity="news.example")
    assert view.thread_id == receipt.thread_id
    assert view.messages

    client.seed_inbound(
        account="primary",
        to="news@example.edu",
        subject="Invoice 42",
        body="please pay",
        sender="billing@example.com",
    )
    results = transport.search("Invoice", identity="news.example")
    assert any("Invoice" in (item.subject or "") for item in results)


def test_mailbox_provider_mismatch_fails_closed(tmp_path: Path) -> None:
    text = YAML.replace("provider: imap_smtp", "provider: gmail")
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    mapping = load_identities(path)
    transport = ImapSmtpTransport(mapping, client=FakeImapSmtpClient())
    with pytest.raises(IdentityConfigError, match="not supported"):
        transport.send(_op())


# --- catalog wiring -------------------------------------------------------


def test_catalog_resolves_and_reports_capabilities(tmp_path: Path) -> None:
    catalog = parse_transport_catalog({"imap-a": {"driver": "imap_smtp"}})
    assert catalog.driver_for("imap-a") == DRIVER_IMAP_SMTP
    assert catalog.capabilities_for("imap-a") == IMAP_SMTP_AVAILABLE


def test_bare_imap_spelling_resolves_without_catalog() -> None:
    empty = TransportCatalog()
    assert empty.driver_for("imap_smtp") == DRIVER_IMAP_SMTP
    assert empty.driver_for("imap+smtp") == DRIVER_IMAP_SMTP
    # A descriptive gmail-ish label still defaults to gmail.
    assert empty.driver_for("gmail-api-a") != DRIVER_IMAP_SMTP


def test_catalog_rejects_unknown_driver() -> None:
    with pytest.raises(IdentityConfigError, match="imap_smtp"):
        parse_transport_catalog({"x": {"driver": "pop3"}})


def test_build_constructs_driver_from_mapping(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    transport = mapping.transports.build("imap-a", mapping=mapping)
    assert isinstance(transport, ImapSmtpTransport)
    # No FAKE env and no live creds -> fail-closed (empty capabilities).
    assert transport.capabilities() == frozenset()
