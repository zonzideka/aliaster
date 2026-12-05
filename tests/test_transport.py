"""M3 MailTransport Protocol: capability gating, Gmail driver, Himalaya spike."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    MAIL_MCP_TOOLS,
    GetThreadIntent,
    ReplyThreadIntent,
    SearchMailIntent,
    SendMailIntent,
    assert_agent_payload,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityConfigError,
    MailTransportError,
    UnsupportedTransportCapabilityError,
)
from aliaster.gateway import (
    OPERATION_REPLY,
    OPERATION_SEND,
    PolicyGateway,
)
from aliaster.gmail import FakeGmailClient, GmailAdapter
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_ACTIVE
from aliaster.mail_contract import list_mail_tools
from aliaster.policy import CODE_DENY_CAPABILITY, AllowAllPolicy
from aliaster.registry import RegisteredIdentity
from aliaster.transport import (
    DRIVER_GMAIL,
    DRIVER_HIMALAYA,
    GMAIL_AVAILABLE,
    GMAIL_PROFILE,
    GRAPH_AVAILABLE,
    GRAPH_PROFILE,
    HIMALAYA_AVAILABLE,
    HIMALAYA_PROFILE,
    HimalayaTransport,
    InternalReceipt,
    ProviderReceipt,
    TransportBinding,
    TransportCapability,
    TransportCatalog,
    parse_transport_catalog,
    required_transport_capabilities,
)
from aliaster.himalaya import FakeHimalayaClient, HIMALAYA_LIVE_AVAILABLE
from aliaster.read import get_thread, search_mail
from aliaster.transaction import begin_send_mail, execute_outbound, reply_thread
from tests.helpers import StubAliasProvider, register_inbound_refs


def _write_yaml(
    path: Path,
    extra_rows: str = "",
    extra_top: str = "",
    *,
    send_mode: str = "allow",
    transport: str | None = None,
    state: str = "ACTIVE",
    mailbox_provider: str = "gmail",
) -> None:
    transport_line = f"    transport: {transport}\n" if transport else ""
    path.write_text(
        extra_top
        + f"""
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: simplelogin
    send_mode: {send_mode}
{transport_line}    correspondents:
      - alice@client.example
    state: {state}
    bindings:
      alias_id: "11"
"""
        + extra_rows
        + f"""
mailboxes:
  personal-gmail:
    provider: {mailbox_provider}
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
      - client.example
  daily_quota:
    default: 10
""",
        encoding="utf-8",
    )


class RecordingSession:
    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        return {
            "id": 7,
            "reverse_alias": "ra@sl.example",
            "reverse_alias_address": "ra@sl.example",
            "existed": False,
        }

    def toggle_alias(self, identifier: str, *, enabled: bool | None = None) -> dict[str, object]:
        return {"enabled": enabled}


class TestCapabilityProfiles:
    def test_gmail_fuller_than_himalaya_expected_profile(self) -> None:
        assert TransportCapability.NATIVE_THREAD_REF in GMAIL_PROFILE
        assert TransportCapability.SET_MESSAGE_ID in GMAIL_PROFILE
        assert TransportCapability.RECONCILE_MESSAGE_ID in GMAIL_PROFILE
        assert TransportCapability.REPLY_THREAD not in HIMALAYA_PROFILE
        assert TransportCapability.READ_MESSAGES in HIMALAYA_PROFILE
        assert TransportCapability.SEND_MESSAGE in HIMALAYA_PROFILE
        assert TransportCapability.SET_MESSAGE_ID not in HIMALAYA_AVAILABLE
        assert TransportCapability.RECONCILE_MESSAGE_ID not in HIMALAYA_AVAILABLE
        assert TransportCapability.REPLY_THREAD not in HIMALAYA_AVAILABLE
        assert TransportCapability.NATIVE_THREAD_REF not in HIMALAYA_AVAILABLE
        assert GMAIL_AVAILABLE == GMAIL_PROFILE
        assert GRAPH_AVAILABLE == GRAPH_PROFILE
        assert TransportCapability.REPLY_THREAD in GRAPH_AVAILABLE
        assert HIMALAYA_AVAILABLE == HIMALAYA_PROFILE
        assert HIMALAYA_LIVE_AVAILABLE < HIMALAYA_AVAILABLE
        assert TransportCapability.SEND_MESSAGE not in HIMALAYA_LIVE_AVAILABLE

    def test_required_capabilities_by_send_mode(self) -> None:
        reply = required_transport_capabilities("reply-only")
        initiate = required_transport_capabilities("new-thread")
        allow = required_transport_capabilities("allow")
        read_only = required_transport_capabilities("read-only")
        assert TransportCapability.READ_MESSAGES in reply
        assert TransportCapability.REPLY_THREAD in reply
        assert TransportCapability.NATIVE_THREAD_REF in reply
        assert TransportCapability.SEND_MESSAGE not in reply
        assert TransportCapability.SEND_MESSAGE in initiate
        assert TransportCapability.SET_MESSAGE_ID in initiate
        assert TransportCapability.RECONCILE_MESSAGE_ID in initiate
        assert TransportCapability.REPLY_THREAD not in initiate
        assert TransportCapability.REPLY_THREAD in allow
        assert TransportCapability.SEND_MESSAGE in allow
        assert TransportCapability.READ_MESSAGES in read_only
        assert TransportCapability.SEARCH_MESSAGES in read_only
        assert TransportCapability.SEND_MESSAGE not in read_only
        assert TransportCapability.REPLY_THREAD not in read_only
        assert TransportCapability.SET_MESSAGE_ID not in read_only
        with pytest.raises(IdentityConfigError, match="unknown send_mode"):
            required_transport_capabilities("bogus")


class TestGmailAdapter:
    def test_reports_full_capabilities_and_driver(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path)
        mapping = load_identities(path)
        adapter = GmailAdapter(mapping, client=FakeGmailClient())
        assert adapter.driver == DRIVER_GMAIL
        assert adapter.capabilities() == GMAIL_AVAILABLE

    def test_internal_receipt_maps_to_provider_receipt_not_agent(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path)
        mapping = load_identities(path)
        client = FakeGmailClient()
        adapter = GmailAdapter(mapping, client=client)
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            op = begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-m3-1",
                    identity="work",
                    recipient="alice@client.example",
                    agent="grok-bot",
                    subject="hi",
                    body="body",
                ),
                mapping=mapping,
                policy=AllowAllPolicy(),
            )
        marker = (op.outbound_message_id or "").strip()
        assert marker
        receipt = adapter.send(op)
        assert receipt.message_id
        assert receipt.thread_id
        internal = InternalReceipt.from_provider_receipt(receipt)
        assert "gmail" in internal.provider_message_id or internal.provider_message_id
        assert "ra@sl.example" not in repr(internal)
        with pytest.raises(RuntimeError, match="not Agent-visible"):
            internal.to_agent_dict()
        compat = internal.to_provider_receipt()
        assert compat == receipt
        with pytest.raises(RuntimeError, match="provider message id"):
            assert_agent_payload(
                {"message_id": compat.message_id, "thread_id": compat.thread_id}
            )

    def test_reconcile_by_persisted_message_id(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path)
        mapping = load_identities(path)
        client = FakeGmailClient()
        adapter = GmailAdapter(mapping, client=client)
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            op = begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-m3-rec",
                    identity="work",
                    recipient="alice@client.example",
                    agent="grok-bot",
                    subject="hi",
                    body="body",
                ),
                mapping=mapping,
                policy=AllowAllPolicy(),
            )
        sent = adapter.send(op)
        found = adapter.reconcile(op.outbound_message_id or "")
        assert found is not None
        assert found.to_provider_receipt() == sent
        assert adapter.reconcile("rfc822msgid-missing-zzzz") is None

    def test_native_reply_does_not_create_contact(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, send_mode="allow")
        mapping = load_identities(path)
        client = FakeGmailClient()
        adapter = GmailAdapter(mapping, client=client)
        session = RecordingSession()
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            send_op = begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-m3-seed",
                    identity="work",
                    recipient="alice@client.example",
                    agent="grok-bot",
                    subject="hi",
                    body="first",
                ),
                mapping=mapping,
                policy=AllowAllPolicy(),
            )
            send_op.transport_to = "ra@sl.example"
            seed = execute_outbound(
                store,
                send_op.request_id,
                adapter,
                allow_recipient_fallback=True,
            )
            result = reply_thread(
                store,
                ReplyThreadIntent(
                    request_id="req-m3-reply",
                    source_thread_id=seed.thread_id,
                    agent="grok-bot",
                    identity="work",
                    body="thanks",
                ),
                mapping=mapping,
                transport=adapter,
                policy=AllowAllPolicy(),
            )
        assert result.thread_id == seed.thread_id
        assert result.message_id != seed.message_id
        assert_agent_payload(result.to_dict())


class TestFailClosedHimalaya:
    def test_unconfigured_instance_has_no_live_capabilities(self) -> None:
        driver = HimalayaTransport()
        assert driver.driver == DRIVER_HIMALAYA
        assert driver.capabilities() == frozenset()
        op = SimpleNamespace(
            identity="work",
            mailbox="personal-gmail",
            transport_to="a@b.example",
            recipient="a@b.example",
            outbound_message_id="<m3-test@mail-identity.test>",
            source_thread_id="t1",
            subject="s",
            body="b",
        )
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.send(op)  # type: ignore[arg-type]
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.reply(op)  # type: ignore[arg-type]
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.get_thread("t1")
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.search("in:inbox")
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.find_by_rfc_message_id("mid")

    def test_configured_driver_implements_honest_ops_and_fails_closed_on_gaps(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, mailbox_provider="himalaya")
        mapping = load_identities(path)
        client = FakeHimalayaClient()
        driver = HimalayaTransport(mapping, client=client)
        assert driver.capabilities() == HIMALAYA_AVAILABLE
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            op = begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-himalaya-send",
                    identity="work",
                    recipient="alice@client.example",
                    agent="grok-bot",
                    subject="hi",
                    body="body",
                ),
                mapping=mapping,
                policy=AllowAllPolicy(),
            )
        op.transport_to = "ra@sl.example"
        receipt = driver.send(op)
        assert receipt.message_id.startswith("hmsg-")
        assert receipt.thread_id.startswith("hth-")
        internal = InternalReceipt.from_provider_receipt(receipt)
        with pytest.raises(RuntimeError, match="not Agent-visible"):
            internal.to_agent_dict()
        with pytest.raises(RuntimeError, match="provider message id"):
            assert_agent_payload(
                {"message_id": receipt.message_id, "thread_id": receipt.thread_id}
            )
        view = driver.get_thread(receipt.thread_id, identity="work")
        assert view.thread_id == receipt.thread_id
        hits = driver.search("hi", identity="work")
        assert hits
        assert hits[0].message_id == receipt.message_id
        with pytest.raises(UnsupportedTransportCapabilityError) as reply_exc:
            driver.reply(op)
        assert any("REPLY_THREAD" in item for item in reply_exc.value.missing)
        with pytest.raises(UnsupportedTransportCapabilityError) as rec_exc:
            driver.find_by_rfc_message_id(op.outbound_message_id or "mid")
        assert any("RECONCILE_MESSAGE_ID" in item for item in rec_exc.value.missing)
        with pytest.raises(UnsupportedTransportCapabilityError):
            driver.reconcile(op.outbound_message_id or "")

    def test_rejects_gmail_mailbox_provider(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, mailbox_provider="gmail", state="CREATED")
        mapping = load_identities(path)
        driver = HimalayaTransport(mapping, client=FakeHimalayaClient())
        with pytest.raises(IdentityConfigError, match="not supported by the Himalaya adapter"):
            driver.resolve_identity("work")

    def test_agent_error_omits_vendor_ids(self) -> None:
        exc = UnsupportedTransportCapabilityError(
            {TransportCapability.SEND_MESSAGE}, driver="himalaya"
        )
        payload = exc.to_agent_dict()
        assert_agent_payload(payload)
        assert "himalaya" not in payload["message"]
        assert payload["error"] == "unsupported_transport_capability"


class TestCatalog:
    def test_empty_catalog_defaults_to_gmail(self) -> None:
        catalog = TransportCatalog()
        assert catalog.capabilities_for(None) == GMAIL_AVAILABLE
        assert catalog.capabilities_for("gmail") == GMAIL_AVAILABLE
        assert catalog.capabilities_for("gmail-api-a") == GMAIL_AVAILABLE
        adapter = SimpleNamespace(driver=DRIVER_GMAIL)

        class _Probe:
            driver = DRIVER_GMAIL

            def capabilities(self, binding: object | None = None) -> frozenset:
                return GMAIL_AVAILABLE

            def send(self, operation: object) -> ProviderReceipt:
                raise MailTransportError("unused")

            def reply(self, operation: object) -> ProviderReceipt:
                raise MailTransportError("unused")

            def find_by_rfc_message_id(self, message_id: str) -> ProviderReceipt | None:
                return None

            def get_thread(self, thread_id: str, **kwargs: object) -> object:
                return None

            def search(self, query: str, **kwargs: object) -> object:
                return []

            def reconcile(self, idempotency_marker: str) -> InternalReceipt | None:
                return None

        probe = _Probe()
        assert catalog.build("gmail-api-a", gmail=probe) is probe  # type: ignore[arg-type]
        assert adapter is not None

    def test_empty_catalog_still_resolves_himalaya_without_gmail_fallback(self) -> None:
        catalog = TransportCatalog()
        assert catalog.capabilities_for("himalaya") == HIMALAYA_AVAILABLE
        assert catalog.capabilities_for("himalaya-cli") == HIMALAYA_AVAILABLE
        built = catalog.build("himalaya")
        assert isinstance(built, HimalayaTransport)
        assert built.capabilities() == frozenset()
        assert catalog.capabilities_for(None) == GMAIL_AVAILABLE

    def test_himalaya_selector_does_not_fall_back_to_injected_gmail(self) -> None:
        catalog = TransportCatalog()

        class _Gmail:
            driver = DRIVER_GMAIL

        gmail = _Gmail()
        bound = catalog.bind("himalaya", gmail=gmail)  # type: ignore[arg-type]
        assert isinstance(bound, HimalayaTransport)
        assert bound is not gmail

    def test_configured_catalog_unknown_selector_fail_closed(self) -> None:
        catalog = TransportCatalog(
            {"gmail-api-a": TransportBinding(name="gmail-api-a", driver=DRIVER_GMAIL)}
        )
        with pytest.raises(IdentityConfigError, match="unknown transport"):
            catalog.capabilities_for("himalaya")
        with pytest.raises(IdentityConfigError):
            catalog.build("other")

    def test_yaml_unknown_driver_and_secrets_fail_closed(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  gmail-api-a:
    driver: spark
""",
        )
        with pytest.raises(IdentityConfigError, match="must be one of"):
            load_identities(path)

        _write_yaml(
            path,
            extra_top="""
transports:
  gmail-api-a:
    driver: gmail
    refresh_token: leaked
""",
        )
        with pytest.raises(IdentityConfigError, match="must not contain secrets"):
            load_identities(path)

    def test_unknown_selector_on_row_when_catalog_configured(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
transports:
  gmail-api-a:
    driver: gmail
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    transport: not-in-catalog
    send_mode: allow
    correspondents: []
    state: CREATED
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
""",
            encoding="utf-8",
        )
        with pytest.raises(IdentityConfigError, match="is not a key in transports"):
            load_identities(path)

    def test_parse_rejects_unknown_fields(self) -> None:
        with pytest.raises(IdentityConfigError, match="unsupported fields"):
            parse_transport_catalog({"gmail-api-a": {"driver": "gmail", "account": "x"}})


class TestRegistryCapabilityGating:
    def test_active_himalaya_row_rejected_at_load(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            state="ACTIVE",
        )
        with pytest.raises(IdentityConfigError, match="mail transport"):
            load_identities(path)

    def test_created_himalaya_cannot_activate(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            state="CREATED",
        )
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert rec.can_activate() is True
        assert rec.can_activate(transport_capabilities=frozenset()) is False
        assert identities.registry.capabilities_allow_active(rec) is False
        with CaseStore(tmp_path / "cases.db") as store:
            identities.bind_store(store)
            with pytest.raises(IdentityConfigError, match="lacks required capabilities"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_ACTIVE,
                    agent="ops",
                    reason="try activate himalaya stub",
                    store=store,
                    alias_provider=StubAliasProvider(),
                )

    def test_himalaya_selector_without_catalog_cannot_become_active(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, transport="himalaya", state="ACTIVE")
        with pytest.raises(IdentityConfigError, match="cannot be ACTIVE"):
            load_identities(path)

    def test_new_thread_himalaya_still_cannot_activate(self, tmp_path: Path) -> None:
        """SEND_MESSAGE alone is not enough: SET_MESSAGE_ID + RECONCILE stay △."""
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            send_mode="new-thread",
            state="CREATED",
        )
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert identities.registry.capabilities_allow_active(rec) is False
        with CaseStore(tmp_path / "cases.db") as store:
            identities.bind_store(store)
            with pytest.raises(IdentityConfigError, match="lacks required capabilities"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_ACTIVE,
                    agent="ops",
                    reason="try activate himalaya new-thread",
                    store=store,
                    alias_provider=StubAliasProvider(),
                )

    def test_reply_only_himalaya_still_cannot_activate(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            send_mode="reply-only",
            state="CREATED",
        )
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert identities.registry.capabilities_allow_active(rec) is False
        with CaseStore(tmp_path / "cases.db") as store:
            identities.bind_store(store)
            with pytest.raises(IdentityConfigError, match="lacks required capabilities"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_ACTIVE,
                    agent="ops",
                    reason="try activate himalaya reply-only",
                    store=store,
                    alias_provider=StubAliasProvider(),
                )

    def test_read_only_himalaya_can_become_active(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            send_mode="read-only",
            state="ACTIVE",
            mailbox_provider="himalaya",
        )
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert rec.state == STATE_ACTIVE
        assert identities.registry.capabilities_allow_active(rec) is True
        created_path = tmp_path / "created.yaml"
        _write_yaml(
            created_path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            send_mode="read-only",
            state="CREATED",
            mailbox_provider="himalaya",
        )
        created = load_identities(created_path)
        rec = created.registry.resolve("work")
        with CaseStore(tmp_path / "cases.db") as store:
            created.bind_store(store)
            updated = created.registry.transition(
                rec.identity_id,
                STATE_ACTIVE,
                agent="ops",
                reason="activate himalaya read-only",
                store=store,
                alias_provider=StubAliasProvider(),
            )
            assert updated.state == STATE_ACTIVE

    def test_m1_gmail_api_a_label_still_loads_as_gmail(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, transport="gmail-api-a", state="ACTIVE")
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert rec.transport == "gmail-api-a"
        assert identities.transports.driver_for("gmail-api-a") == DRIVER_GMAIL
        assert identities.registry.capabilities_allow_active(rec) is True


class TestGatewayAndProductPaths:
    def test_himalaya_denied_before_side_effects(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            state="CREATED",
        )
        mapping = load_identities(path)
        ident = mapping.registry.resolve("work")
        # Simulate an operator forcing ACTIVE in-memory without Registry transition.
        forced = RegisteredIdentity(
            identity_id=ident.identity_id,
            name=ident.name,
            alias=ident.alias,
            mailbox=ident.mailbox,
            alias_provider=ident.alias_provider,
            transport="himalaya",
            send_mode=ident.send_mode,
            correspondents=ident.correspondents,
            state=STATE_ACTIVE,
            bindings=ident.bindings,
        )
        gw = PolicyGateway(mapping, AllowAllPolicy())
        send = gw.authorize(
            SendMailIntent(
                request_id="r",
                identity="work",
                recipient="alice@client.example",
                agent="grok-bot",
            ),
            identity=forced,
            operation=OPERATION_SEND,
        )
        assert send.allowed is False
        assert send.code == CODE_DENY_CAPABILITY
        reply = gw.authorize(
            ReplyThreadIntent(
                request_id="r2",
                source_thread_id="t1",
                agent="grok-bot",
                identity="work",
            ),
            identity=forced,
            operation=OPERATION_REPLY,
        )
        assert reply.allowed is False
        assert reply.code == CODE_DENY_CAPABILITY
        # Honest READ/SEARCH are advertised; Gateway may allow READ. SEND/REPLY
        # stay denied because SET_MESSAGE_ID / RECONCILE / REPLY_THREAD /
        # NATIVE_THREAD_REF are unclaimed. Himalaya + allow still cannot
        # become ACTIVE; read-only is the product path that can (see Registry).
        read = gw.authorize_read(
            GetThreadIntent(thread_id="t1", identity="work", agent="grok-bot"),
            identity=forced,
        )
        assert read.allowed is True

    def test_registry_does_not_branch_on_transport_name(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  prod-gmail:
    driver: gmail
""",
            transport="prod-gmail",
        )
        mapping = load_identities(path)
        rec = mapping.registry.resolve("work")
        assert rec.transport == "prod-gmail"
        assert mapping.transports.driver_for("prod-gmail") == DRIVER_GMAIL
        adapter = GmailAdapter(mapping, client=FakeGmailClient())
        bound = mapping.transport_for(rec, injected=adapter)
        assert bound is adapter

    def test_himalaya_binding_does_not_silently_use_gmail_adapter(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  prod-gmail:
    driver: gmail
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            state="CREATED",
        )
        mapping = load_identities(path)
        rec = mapping.registry.resolve("work")
        adapter = GmailAdapter(mapping, client=FakeGmailClient())
        bound = mapping.transport_for(rec, injected=adapter)
        assert isinstance(bound, HimalayaTransport)
        assert bound is not adapter
        assert bound.driver == DRIVER_HIMALAYA

    def test_product_read_resolves_gmail_binding(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(path, transport="gmail-api-a")
        mapping = load_identities(path)
        client = FakeGmailClient()
        adapter = GmailAdapter(mapping, client=client)
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            op = begin_send_mail(
                store,
                SendMailIntent(
                    request_id="req-m3-read",
                    identity="work",
                    recipient="alice@client.example",
                    agent="grok-bot",
                    subject="Order",
                    body="hello",
                ),
                mapping=mapping,
                policy=AllowAllPolicy(),
            )
            op.transport_to = "ra@sl.example"
            sent = execute_outbound(
                store, op.request_id, adapter, allow_recipient_fallback=True
            )
            thread = get_thread(
                GetThreadIntent(
                    thread_id=sent.thread_id, identity="work", agent="grok-bot"
                ),
                adapter=adapter,
                store=store,
            )
            hits = search_mail(
                SearchMailIntent(query="Order", identity="work", agent="grok-bot"),
                adapter=adapter,
                store=store,
            )
        assert thread.identity == "work"
        assert thread.thread_id == sent.thread_id
        assert_agent_payload(thread.to_dict())
        assert_agent_payload(hits.to_dict())
        blob = str(thread.to_dict()) + str(hits.to_dict())
        assert "ra@sl.example" not in blob
        assert "simplelogin" not in blob.lower()

    def test_himalaya_read_only_product_get_thread_and_search(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
transports:
  himalaya:
    driver: himalaya
""",
            transport="himalaya",
            send_mode="read-only",
            state="ACTIVE",
            mailbox_provider="himalaya",
        )
        mapping = load_identities(path)
        client = FakeHimalayaClient()
        adapter = HimalayaTransport(mapping, client=client)
        seeded = client.seed_inbound(
            account="personal-primary",
            to="work@alias.example",
            sender="alice@client.example",
            body="hello from himalaya",
            subject="Hello",
        )
        with CaseStore(tmp_path / "cases.db") as store:
            mapping.bind_store(store)
            _message_ref, thread_ref = register_inbound_refs(
                store, seeded, provider="himalaya"
            )
            thread = get_thread(
                GetThreadIntent(
                    thread_id=thread_ref, identity="work", agent="grok-bot"
                ),
                adapter=adapter,
                store=store,
            )
            hits = search_mail(
                SearchMailIntent(
                    query="Hello", identity="work", agent="grok-bot"
                ),
                adapter=adapter,
                store=store,
            )
        assert thread.identity == "work"
        assert thread.thread_id == thread_ref
        assert hits.results
        assert_agent_payload(thread.to_dict())
        assert_agent_payload(hits.to_dict())
        blob = str(thread.to_dict()) + str(hits.to_dict())
        assert "hmsg-" not in blob
        assert "hth-" not in blob

    def test_mcp_catalog_still_four_tools(self) -> None:
        names = [item["name"] for item in list_mail_tools()]
        assert names == list(MAIL_MCP_TOOLS)
        assert len(names) == 4

    def test_example_yaml_is_never_runtime_fallback(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
        from aliaster.identities import find_identities_path

        with pytest.raises(IdentityConfigError, match="never loaded automatically"):
            find_identities_path()


class TestInternalReceiptForbidden:
    def test_forbidden_fields_include_provider_ids(self) -> None:
        assert "provider_message_id" in AGENT_FORBIDDEN_FIELDS
        assert "provider_thread_id" in AGENT_FORBIDDEN_FIELDS
        with pytest.raises(RuntimeError):
            assert_agent_payload({"provider_message_id": "x", "thread_id": "t"})
