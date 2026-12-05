"""M2/M6 AliasProvider Protocol: capability gating, real addy/CF drivers, SL adapter."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from aliaster.agent import AGENT_FORBIDDEN_FIELDS, MAIL_MCP_TOOLS, assert_agent_payload
from aliaster.alias_provider import (
    ADDY_AVAILABLE,
    ADDY_PROFILE,
    CLOUDFLARE_AVAILABLE,
    CLOUDFLARE_PROFILE,
    SIMPLELOGIN_AVAILABLE,
    SIMPLELOGIN_PROFILE,
    AddyIoAliasProvider,
    AliasCapability,
    AliasProviderBinding,
    AliasProviderCatalog,
    AliasSpec,
    CloudflareEmailRoutingProvider,
    InternalAliasRef,
    SimpleLoginAliasProvider,
    parse_alias_provider_catalog,
    required_capabilities,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    AliasProviderError,
    IdentityConfigError,
    IdentityUnusableError,
    UnsupportedAliasCapabilityError,
)
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_ACTIVE, STATE_COMPROMISED, STATE_CREATED, STATE_DISABLED
from aliaster.mail_contract import list_mail_tools
from aliaster.outbound import prepare_send_transport
from aliaster.registry import IdentityBinding, IdentityRegistry, RegisteredIdentity


class RecordingSession:
    def __init__(self) -> None:
        self.calls: list[tuple[object, ...]] = []

    def create_contact(self, identifier: str, contact: str) -> dict[str, object]:
        self.calls.append(("create_contact", identifier, contact))
        return {
            "id": 7,
            "reverse_alias": "ra@sl.example",
            "reverse_alias_address": "ra@sl.example",
            "existed": False,
        }

    def toggle_alias(self, identifier: str, *, enabled: bool | None = None) -> dict[str, object]:
        self.calls.append(("toggle_alias", identifier, enabled))
        return {"enabled": enabled}

    def create_alias(
        self, email: str, *, note: str | None = None, mailbox_email: str | None = None
    ) -> dict[str, object]:
        self.calls.append(("create_alias", email, note, mailbox_email))
        return {"id": 99, "email": email, "existed": False}


class RecordingProvider:
    driver = "simplelogin"

    def __init__(self) -> None:
        self.disabled: list[InternalAliasRef] = []

    def capabilities(self, binding: object | None = None) -> frozenset[AliasCapability]:
        return SIMPLELOGIN_AVAILABLE

    def disable_alias(self, alias_ref: InternalAliasRef) -> None:
        self.disabled.append(alias_ref)


def _write_yaml(
    path: Path, extra_rows: str = "", extra_top: str = "", *, send_mode: str = "reply-only"
) -> None:
    path.write_text(
        extra_top
        + f"""
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: simplelogin
    send_mode: {send_mode}
    correspondents:
      - alice@client.example
    state: ACTIVE
    bindings:
      alias_id: "11"
"""
        + extra_rows
        + """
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
      - client.example
  daily_quota:
    default: 10
""",
        encoding="utf-8",
    )


class TestCapabilityProfiles:
    def test_simplelogin_fuller_than_addy_and_cloudflare(self) -> None:
        assert AliasCapability.CONTACT_ISOLATION in SIMPLELOGIN_PROFILE
        assert AliasCapability.CONTACT_ISOLATION not in ADDY_PROFILE
        assert AliasCapability.CORRESPONDENT_ADDRESS not in CLOUDFLARE_PROFILE
        assert AliasCapability.FORWARD_INBOUND in CLOUDFLARE_PROFILE
        assert SIMPLELOGIN_AVAILABLE < SIMPLELOGIN_PROFILE
        assert AliasCapability.CREATE_ALIAS in SIMPLELOGIN_AVAILABLE
        assert AliasCapability.DELETE_ALIAS not in SIMPLELOGIN_AVAILABLE
        assert AliasCapability.INITIATE_AS_ALIAS not in ADDY_AVAILABLE
        assert AliasCapability.CORRESPONDENT_ADDRESS not in ADDY_AVAILABLE
        assert AliasCapability.REPLY_AS_ALIAS in ADDY_AVAILABLE
        assert AliasCapability.DELETE_ALIAS in ADDY_AVAILABLE
        assert AliasCapability.REPLY_AS_ALIAS not in CLOUDFLARE_AVAILABLE
        assert AliasCapability.INITIATE_AS_ALIAS not in CLOUDFLARE_AVAILABLE
        assert AliasCapability.FORWARD_INBOUND in CLOUDFLARE_AVAILABLE
        assert ADDY_AVAILABLE < ADDY_PROFILE
        assert CLOUDFLARE_AVAILABLE == CLOUDFLARE_PROFILE

    def test_required_capabilities_by_send_mode(self) -> None:
        reply = required_capabilities("reply-only")
        initiate = required_capabilities("new-thread")
        allow = required_capabilities("allow")
        assert AliasCapability.FORWARD_INBOUND in reply
        assert AliasCapability.REPLY_AS_ALIAS in reply
        assert AliasCapability.INITIATE_AS_ALIAS not in reply
        assert AliasCapability.INITIATE_AS_ALIAS in initiate
        assert AliasCapability.CORRESPONDENT_ADDRESS in initiate
        assert AliasCapability.REPLY_AS_ALIAS in allow
        assert AliasCapability.INITIATE_AS_ALIAS in allow
        read_only = required_capabilities("read-only")
        assert AliasCapability.FORWARD_INBOUND in read_only
        assert AliasCapability.REPLY_AS_ALIAS not in read_only
        assert AliasCapability.INITIATE_AS_ALIAS not in read_only
        with pytest.raises(IdentityConfigError, match="unknown send_mode"):
            required_capabilities("bogus")


class TestSimpleLoginAdapter:
    def test_bind_correspondent_uses_session_not_client(self) -> None:
        session = RecordingSession()
        provider = SimpleLoginAliasProvider(session)
        alias_ref = InternalAliasRef(
            public_address="work@alias.example",
            provider_alias_id="11",
            provider_selector="simplelogin",
        )
        route = provider.bind_correspondent(alias_ref, "alice@client.example")
        assert session.calls == [("create_contact", "work@alias.example", "alice@client.example")]
        assert route.correspondent_address == "alice@client.example"
        assert route.transport_address == "ra@sl.example"
        assert route.existed is False
        assert route.provider_contact_id == "7"
        with pytest.raises(RuntimeError, match="not Agent-visible"):
            route.to_agent_dict()
        assert "ra@sl.example" not in repr(route)
        op = route.to_operator_dict()
        assert "transport_address" not in op
        assert op["correspondent"] == "alice@client.example"
        assert_agent_payload(op)

    def test_disable_alias_uses_session(self) -> None:
        session = RecordingSession()
        alias_ref = InternalAliasRef(public_address="work@alias.example")
        SimpleLoginAliasProvider(session).disable_alias(alias_ref)
        assert session.calls == [("toggle_alias", "work@alias.example", False)]

    def test_enable_alias_uses_session(self) -> None:
        session = RecordingSession()
        alias_ref = InternalAliasRef(public_address="work@alias.example")
        SimpleLoginAliasProvider(session).enable_alias(alias_ref)
        assert session.calls == [("toggle_alias", "work@alias.example", True)]

    def test_create_uses_session_delete_still_fail_closed(self) -> None:
        session = RecordingSession()
        provider = SimpleLoginAliasProvider(session)
        created = provider.create_alias(
            AliasSpec(
                local_part="x",
                domain="alias.example",
                mailbox_email="forwarder@example.com",
            )
        )
        assert session.calls == [
            ("create_alias", "x@alias.example", None, "forwarder@example.com")
        ]
        assert created.public_address == "x@alias.example"
        with pytest.raises(UnsupportedAliasCapabilityError):
            provider.delete_alias(InternalAliasRef(public_address="work@alias.example"))
        assert session.calls == [
            ("create_alias", "x@alias.example", None, "forwarder@example.com")
        ]

    def test_rejects_bare_http_client(self) -> None:
        class BareClient:
            _ALIASTER_BARE_HTTP_CLIENT = True

        with pytest.raises(AliasProviderError, match="SlctlSession"):
            SimpleLoginAliasProvider(BareClient()).bind_correspondent(
                InternalAliasRef(public_address="work@alias.example"),
                "alice@client.example",
            )


class TestHonestNonSimpleLoginDrivers:
    def test_cloudflare_inbound_only_no_correspondent_route(self) -> None:
        provider = CloudflareEmailRoutingProvider()
        assert provider.capabilities() == CLOUDFLARE_AVAILABLE
        with pytest.raises(UnsupportedAliasCapabilityError):
            provider.bind_correspondent(
                InternalAliasRef(public_address="a@ex.com"), "a@b.example"
            )
        with pytest.raises(AliasProviderError, match="CloudflareEmailSession"):
            provider.create_alias(AliasSpec(local_part="a", domain="ex.com"))
        with pytest.raises(AliasProviderError, match="CloudflareEmailSession"):
            provider.disable_alias(InternalAliasRef(public_address="a@ex.com"))

    def test_addy_has_no_reverse_alias_equivalent(self) -> None:
        provider = AddyIoAliasProvider()
        assert provider.capabilities() == ADDY_AVAILABLE
        with pytest.raises(UnsupportedAliasCapabilityError):
            provider.bind_correspondent(
                InternalAliasRef(public_address="a@ex.com"), "a@b.example"
            )
        with pytest.raises(AliasProviderError, match="AddySession"):
            provider.create_alias(AliasSpec(local_part="a", domain="ex.com"))

    def test_rejects_bare_http_client_and_wrong_session(self) -> None:
        class BareAddy:
            _ADDY_BARE_HTTP_CLIENT = True

        with pytest.raises(AliasProviderError, match="AddySession"):
            AddyIoAliasProvider(BareAddy()).create_alias(
                AliasSpec(local_part="a", domain="ex.com")
            )
        with pytest.raises(AliasProviderError, match="not another provider"):
            AddyIoAliasProvider(RecordingSession()).create_alias(
                AliasSpec(local_part="a", domain="ex.com")
            )


class TestCatalog:
    def test_empty_catalog_defaults_to_simplelogin(self) -> None:
        catalog = AliasProviderCatalog()
        assert catalog.capabilities_for("simplelogin") == SIMPLELOGIN_AVAILABLE
        # A descriptive M1-era label with no recognized driver spelling
        # (not one of DRIVER_ALIASES' addy/cloudflare keys) is not itself
        # an alias-provider selection; it still defaults to SimpleLogin,
        # matching identities.yaml written before the M2 catalog existed.
        assert catalog.capabilities_for("simplelogin-primary") == SIMPLELOGIN_AVAILABLE
        assert catalog.capabilities_for("anything") == SIMPLELOGIN_AVAILABLE
        driver = catalog.build("simplelogin", session=RecordingSession())
        assert isinstance(driver, SimpleLoginAliasProvider)

    def test_empty_catalog_still_resolves_addy_cloudflare_without_sl_fallback(self) -> None:
        """A selector that spells out a non-default driver name must not
        silently inherit SimpleLogin's full capability set just because no
        ``alias_providers:`` catalog is configured. It must resolve to its
        real driver instead. Regression for a bug where any selector —
        including recognized ``addy``/``cloudflare`` spellings — silently
        resolved to SimpleLogin's full capability set whenever the catalog
        was empty."""
        catalog = AliasProviderCatalog()
        assert catalog.capabilities_for("addy") == ADDY_AVAILABLE
        assert catalog.capabilities_for("addy.io") == ADDY_AVAILABLE
        assert catalog.capabilities_for("cloudflare") == CLOUDFLARE_AVAILABLE
        assert AliasCapability.INITIATE_AS_ALIAS not in catalog.capabilities_for("addy")
        assert AliasCapability.CORRESPONDENT_ADDRESS not in catalog.capabilities_for(
            "cloudflare"
        )
        assert catalog.capabilities_for("addy") != SIMPLELOGIN_AVAILABLE
        assert catalog.capabilities_for("cloudflare") != SIMPLELOGIN_AVAILABLE
        assert isinstance(catalog.build("addy"), AddyIoAliasProvider)
        assert isinstance(catalog.build("cloudflare"), CloudflareEmailRoutingProvider)

    def test_configured_catalog_unknown_selector_fail_closed(self) -> None:
        catalog = AliasProviderCatalog(
            {"simplelogin": AliasProviderBinding(name="simplelogin", driver="simplelogin")}
        )
        with pytest.raises(IdentityConfigError, match="unknown alias_provider"):
            catalog.capabilities_for("addy.io")
        with pytest.raises(IdentityConfigError):
            catalog.build("cloudflare")

    def test_yaml_unknown_driver_and_secrets_fail_closed(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        _write_yaml(
            path,
            extra_top="""
alias_providers:
  simplelogin:
    driver: not-a-driver
""",
        )
        with pytest.raises(IdentityConfigError, match="must be one of"):
            load_identities(path)

        _write_yaml(
            path,
            extra_top="""
alias_providers:
  simplelogin:
    driver: simplelogin
    api_key: leaked
""",
        )
        with pytest.raises(IdentityConfigError, match="must not contain secrets"):
            load_identities(path)

    def test_unknown_selector_on_row_when_catalog_configured(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
alias_providers:
  simplelogin:
    driver: simplelogin
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: addy.io
    send_mode: reply-only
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
        with pytest.raises(IdentityConfigError, match="is not a key in alias_providers"):
            load_identities(path)


class TestRegistryCapabilityGating:
    def test_active_cloudflare_row_rejected_at_load(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
alias_providers:
  cloudflare:
    driver: cloudflare
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: cloudflare
    send_mode: reply-only
    correspondents: []
    state: ACTIVE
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
        with pytest.raises(IdentityConfigError, match="cannot be ACTIVE"):
            load_identities(path)

    def test_created_cloudflare_cannot_activate(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
alias_providers:
  cloudflare:
    driver: cloudflare
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: cloudflare
    send_mode: reply-only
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
        identities = load_identities(path)
        rec = identities.registry.resolve("work")
        assert rec.can_activate() is True
        assert rec.can_activate(capabilities=frozenset()) is False
        assert identities.registry.capabilities_allow_active(rec) is False
        with CaseStore(tmp_path / "cases.db") as store:
            identities.bind_store(store)
            with pytest.raises(IdentityConfigError, match="lacks required capabilities"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_ACTIVE,
                    agent="ops",
                    reason="try activate inbound-only provider",
                    store=store,
                )

    def test_addy_reply_only_can_be_active(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
alias_providers:
  addy:
    driver: addy
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: addy
    send_mode: reply-only
    correspondents: []
    state: ACTIVE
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
        identities = load_identities(path)
        rec = identities.registry.resolve("work", require_usable=True)
        assert rec.send_mode == "reply-only"

    def test_cloudflare_read_only_can_be_active(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
alias_providers:
  cloudflare:
    driver: cloudflare
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: cloudflare
    send_mode: read-only
    correspondents: []
    state: ACTIVE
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
        identities = load_identities(path)
        rec = identities.registry.resolve("work", require_usable=True)
        assert rec.send_mode == "read-only"

    def test_cloudflare_disable_required_when_capability_advertised(
        self, tmp_path: Path
    ) -> None:
        rec = RegisteredIdentity(
            identity_id="idn:work",
            name="work",
            alias="work@alias.example",
            mailbox="personal-gmail",
            alias_provider="cloudflare",
            send_mode="read-only",
            correspondents=(),
            state=STATE_ACTIVE,
            bindings=IdentityBinding(alias_id="11"),
        )
        catalog = parse_alias_provider_catalog({"cloudflare": {"driver": "cloudflare"}})
        registry = IdentityRegistry([rec], catalog=catalog)
        provider = catalog.build("cloudflare")
        assert AliasCapability.DISABLE_ALIAS in provider.capabilities()
        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            with pytest.raises(AliasProviderError, match="CloudflareEmailSession"):
                registry.transition(
                    rec.identity_id,
                    STATE_DISABLED,
                    agent="ops",
                    reason="pause inbound",
                    store=store,
                    alias_provider=provider,
                )
            assert registry.resolve("work").state == STATE_ACTIVE

    def test_resolve_fail_closed_when_capabilities_insufficient(self) -> None:
        rec = RegisteredIdentity(
            identity_id="idn:work",
            name="work",
            alias="work@alias.example",
            mailbox="personal-gmail",
            alias_provider="cloudflare",
            send_mode="reply-only",
            correspondents=(),
            state=STATE_ACTIVE,
            bindings=IdentityBinding(alias_id="11"),
        )
        catalog = parse_alias_provider_catalog({"cloudflare": {"driver": "cloudflare"}})
        registry = IdentityRegistry([rec], catalog=catalog)
        with pytest.raises(IdentityUnusableError):
            registry.resolve("work", require_usable=True)
        resolved = registry.resolve("work", require_usable=False)
        assert resolved.name == "work"


class TestNonDefaultDriverWithoutCatalogFailsClosed:
    """Regression: an identity that names a non-SimpleLogin driver must fail
    closed even when the operator never wrote an alias_providers: catalog,
    instead of silently receiving SimpleLogin's full capability set."""

    def test_addy_selector_without_catalog_cannot_become_active(self, tmp_path: Path) -> None:
        path = tmp_path / "ids.yaml"
        path.write_text(
            """
identities:
  work:
    alias: work@alias.example
    mailbox: personal-gmail
    alias_provider: addy
    send_mode: allow
    correspondents: []
    state: ACTIVE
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
        with pytest.raises(IdentityConfigError, match="cannot be ACTIVE"):
            load_identities(path)

    def test_resolve_fail_closed_for_addy_selector_with_no_catalog(self) -> None:
        """Same shape as the cloudflare/catalog test above, but proves the
        *absence* of an alias_providers: catalog is not itself an escape
        hatch back to SimpleLogin's full capability set."""
        rec = RegisteredIdentity(
            identity_id="idn:work",
            name="work",
            alias="work@alias.example",
            mailbox="personal-gmail",
            alias_provider="addy",
            send_mode="allow",
            correspondents=(),
            state=STATE_ACTIVE,
            bindings=IdentityBinding(alias_id="11"),
        )
        registry = IdentityRegistry([rec])  # no catalog at all
        assert registry.capabilities_allow_active(rec) is False
        with pytest.raises(IdentityUnusableError):
            registry.resolve("work", require_usable=True)


class TestPrepareSendUsesProtocol:
    def test_sl_path_still_binds_via_provider(self, tmp_path: Path) -> None:
        ids = tmp_path / "ids.yaml"
        _write_yaml(ids, send_mode="allow")
        identities = load_identities(ids)
        session = RecordingSession()
        result = prepare_send_transport(
            "work",
            "alice@client.example",
            session=session,
            mapping=identities,
        )
        assert result.reverse_alias_address == "ra@sl.example"
        payload = result.to_dict()
        assert "reverse_alias_address" not in payload
        assert "alias_id" not in payload
        assert session.calls == [("create_contact", "work@alias.example", "alice@client.example")]


class TestLifecycleDisable:
    def test_disable_runs_before_persist_when_provider_passed(self, tmp_path: Path) -> None:
        ids = tmp_path / "ids.yaml"
        _write_yaml(ids)
        identities = load_identities(ids)
        rec = identities.registry.resolve("work")
        provider = RecordingProvider()
        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            identities.bind_store(store)
            identities.registry.transition(
                rec.identity_id,
                STATE_DISABLED,
                agent="ops",
                reason="pause routing",
                store=store,
                alias_provider=provider,
            )
        assert [item.public_address for item in provider.disabled] == ["work@alias.example"]
        reloaded = load_identities(ids)
        with CaseStore(db) as store:
            reloaded.bind_store(store)
            assert reloaded.registry.resolve("work").state == STATE_DISABLED

    def test_compromised_disables_alias(self, tmp_path: Path) -> None:
        ids = tmp_path / "ids.yaml"
        _write_yaml(ids)
        identities = load_identities(ids)
        rec = identities.registry.resolve("work")
        provider = RecordingProvider()
        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            identities.bind_store(store)
            identities.registry.transition(
                rec.identity_id,
                STATE_COMPROMISED,
                agent="ops",
                reason="alias leaked",
                store=store,
                alias_provider=provider,
            )
            assert identities.registry.resolve("work").state == STATE_COMPROMISED
        assert [item.public_address for item in provider.disabled] == ["work@alias.example"]

    def test_failed_disable_does_not_persist_compromised(self, tmp_path: Path) -> None:
        ids = tmp_path / "ids.yaml"
        _write_yaml(ids)
        identities = load_identities(ids)
        rec = identities.registry.resolve("work")

        class BoomProvider(RecordingProvider):
            def disable_alias(self, alias_ref: InternalAliasRef) -> None:
                raise AliasProviderError("vendor disable failed")

        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            identities.bind_store(store)
            with pytest.raises(AliasProviderError, match="vendor disable failed"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_COMPROMISED,
                    agent="ops",
                    reason="alias leaked",
                    store=store,
                    alias_provider=BoomProvider(),
                )
            assert identities.registry.resolve("work").state == STATE_ACTIVE
            assert store.get_identity_state(rec.identity_id) is None
            assert store.list_identity_events(rec.identity_id) == []

    def test_transition_without_provider_fails_closed_when_disable_required(
        self, tmp_path: Path
    ) -> None:
        ids = tmp_path / "ids.yaml"
        _write_yaml(ids)
        identities = load_identities(ids)
        rec = identities.registry.resolve("work")
        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            identities.bind_store(store)
            with pytest.raises(AliasProviderError, match="alias provider is required"):
                identities.registry.transition(
                    rec.identity_id,
                    STATE_DISABLED,
                    agent="ops",
                    reason="pause routing",
                    store=store,
                )
            assert identities.registry.resolve("work").state == STATE_ACTIVE
            assert store.get_identity_state(rec.identity_id) is None

    def test_driver_without_disable_capability_persists(self, tmp_path: Path) -> None:
        rec = RegisteredIdentity(
            identity_id="idn:work",
            name="work",
            alias="work@alias.example",
            mailbox="personal-gmail",
            alias_provider="inbound",
            send_mode="read-only",
            correspondents=(),
            state=STATE_ACTIVE,
            bindings=IdentityBinding(alias_id="11"),
        )

        class InboundOnly:
            driver = "inbound"

            def capabilities(self, binding: object | None = None) -> frozenset[AliasCapability]:
                return frozenset({AliasCapability.FORWARD_INBOUND})

            def disable_alias(self, alias_ref: InternalAliasRef) -> None:
                raise AssertionError("disable must not run when capability is absent")

        catalog = AliasProviderCatalog()
        registry = IdentityRegistry([rec], catalog=catalog)
        provider = InboundOnly()
        assert AliasCapability.DISABLE_ALIAS not in provider.capabilities()
        db = tmp_path / "cases.db"
        with CaseStore(db) as store:
            registry.transition(
                rec.identity_id,
                STATE_DISABLED,
                agent="ops",
                reason="pause inbound-only driver without disable",
                store=store,
                alias_provider=provider,
            )
            assert registry.resolve("work").state == STATE_DISABLED


class TestAgentSurfaceUnchanged:
    def test_mcp_still_four_tools(self) -> None:
        listed = list_mail_tools()
        assert len(listed) == 4
        names = {item["name"] for item in listed}
        assert names == set(MAIL_MCP_TOOLS)
        blob = str(listed).lower()
        assert "reverse" not in blob
        assert "alias_id" not in blob

    def test_internal_alias_ref_not_agent_payload(self) -> None:
        ref = InternalAliasRef(
            public_address="work@alias.example",
            provider_alias_id="11",
            provider_selector="simplelogin",
        )
        with pytest.raises(RuntimeError, match="not Agent-visible"):
            ref.to_agent_dict()
        from_id = InternalAliasRef.from_identity(
            SimpleNamespace(
                alias="work@alias.example",
                alias_provider="simplelogin",
                bindings=IdentityBinding(alias_id="11"),
            )
        )
        assert from_id.provider_alias_id == "11"

    def test_forbidden_fields_cover_route_terms(self) -> None:
        for key in ("correspondent_route", "internal_route", "transport_address", "reverse_alias"):
            assert key in AGENT_FORBIDDEN_FIELDS


class TestParseCatalog:
    def test_non_mapping_fail_closed(self) -> None:
        with pytest.raises(IdentityConfigError):
            parse_alias_provider_catalog("nope")
        with pytest.raises(IdentityConfigError):
            parse_alias_provider_catalog({"simplelogin": "simplelogin"})


class TestNoHardcodedOperatorSecrets:
    def test_src_has_no_hardcoded_operator_domains_or_zone_ids(self) -> None:
        src = Path(__file__).resolve().parents[1] / "src"
        banned = (bytes((113, 117, 97, 99, 105, 122, 46, 99, 111, 109)).decode("ascii"), "CLOUDFLARE_ZONE_ID=", "addy-live-token")
        offenders: list[str] = []
        for path in src.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for needle in banned:
                if needle in text:
                    offenders.append(f"{path.relative_to(src)}: {needle}")
        assert offenders == []
