"""M5 Identity auto-provision: policy gate, idempotency, Agent-safe view."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from aliaster.agent import (
    AGENT_FORBIDDEN_FIELDS,
    MAIL_MCP_TOOLS,
    assert_agent_payload,
)
from aliaster.alias_provider import (
    AliasCapability,
    AliasSpec,
    InternalAliasRef,
    InternalRoute,
)
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    AliasProviderError,
    IdentityAmbiguousError,
    IdentityConfigError,
    IdentityNotFoundError,
    IdentityUnusableError,
    ProvisionDeniedError,
    UnsupportedAliasCapabilityError,
)
from aliaster.identities import CONFIG_ENV, find_identities_path, load_identities
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED
from aliaster.mail_contract import list_mail_tools
from aliaster.provision import (
    alias_local_part,
    identity_name_for,
    provision_identity,
    registrable_domain,
)
from tests.helpers import StubAliasProvider

PROVISION_YAML = """
identities: {{}}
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
  daily_quota:
    default: 10
  provisioning:
    enabled: {enabled}
    agents:
{agents}
    mailbox: {mailbox}
    alias_domain: example.edu
    send_mode: allow
{extra}
"""


def _agents_block(*names: str) -> str:
    if not names:
        return "      []\n"
    return "".join(f"      - {name}\n" for name in names)


def _write_yaml(
    tmp_path: Path,
    *,
    enabled: bool = True,
    agents: tuple[str, ...] = ("grok-bot",),
    mailbox: str = "personal-gmail",
    extra: str = "",
    extra_identities: str = "",
    mailbox_email: str | None = None,
) -> Path:
    text = PROVISION_YAML.format(
        enabled="true" if enabled else "false",
        agents=_agents_block(*agents),
        mailbox=mailbox,
        extra=extra,
    )
    if mailbox_email:
        text = text.replace(
            "    account: personal-primary\n",
            "    account: personal-primary\n"
            f"    email: {mailbox_email}\n",
        )
    if extra_identities:
        text = text.replace("identities: {}", "identities:\n" + extra_identities)
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


class RecordingCreateProvider(StubAliasProvider):
    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self.created.append(spec)
        return InternalAliasRef(
            public_address=f"{spec.local_part}@{spec.domain}",
            provider_alias_id=str(len(self.created)),
        )

    def bind_correspondent(self, alias_ref: InternalAliasRef, address: str) -> InternalRoute:
        self.bound.append((alias_ref, address))
        return InternalRoute(
            correspondent_address=address,
            transport_address="ra@sl.example",
            existed=False,
        )


class CreateOnlyProvider(RecordingCreateProvider):
    def capabilities(self, binding: object | None = None) -> frozenset[AliasCapability]:
        return frozenset({AliasCapability.CREATE_ALIAS, AliasCapability.FORWARD_INBOUND})


class BindFailProvider(RecordingCreateProvider):
    def bind_correspondent(self, alias_ref: InternalAliasRef, address: str) -> InternalRoute:
        self.bound.append((alias_ref, address))
        raise AliasProviderError("bind failed")


class FlakyCreateProvider(RecordingCreateProvider):
    def __init__(self) -> None:
        super().__init__()
        self.attempts = 0

    def create_alias(self, spec: AliasSpec) -> InternalAliasRef:
        self.attempts += 1
        if self.attempts == 1:
            raise AliasProviderError("temporary alias create failure")
        return super().create_alias(spec)


def test_registrable_domain_normalizes_and_rejects_junk() -> None:
    assert registrable_domain("https://www.amazon.com/foo") == "amazon.com"
    assert registrable_domain("AMAZON.COM") == "amazon.com"
    assert registrable_domain("shop.amazon.co.uk") == "amazon.co.uk"
    with pytest.raises(ProvisionDeniedError):
        registrable_domain("")
    with pytest.raises(ProvisionDeniedError):
        registrable_domain("127.0.0.1")
    with pytest.raises(ProvisionDeniedError):
        registrable_domain("not a domain")
    assert identity_name_for("amazon.com") == "site.amazon.com"
    assert alias_local_part("amazon.com") == "site-amazon.com"
    assert alias_local_part("example.co.uk") == "site-example.co.uk"
    assert alias_local_part("example-co.uk") == "site-example-co.uk"
    assert alias_local_part("example.co.uk") != alias_local_part("example-co.uk")


def test_registrable_domain_isolates_public_suffix_tenants() -> None:
    """P1-1: PSL private suffixes must not collapse distinct tenants."""
    assert registrable_domain("alice.github.io") == "alice.github.io"
    assert registrable_domain("bob.github.io") == "bob.github.io"
    assert registrable_domain("https://www.alice.github.io/docs") == "alice.github.io"
    assert registrable_domain("alice.github.io") != registrable_domain("bob.github.io")
    with pytest.raises(ProvisionDeniedError):
        registrable_domain("github.io")
    with pytest.raises(ProvisionDeniedError):
        registrable_domain("https://github.io/")


def test_github_io_tenants_get_distinct_identities(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        alice = provision_identity(
            "https://alice.github.io/project",
            agent="grok-bot",
            reason="register alice pages",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@alice.github.io",
        )
        bob = provision_identity(
            "bob.github.io",
            agent="grok-bot",
            reason="register bob pages",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="hello@bob.github.io",
        )
        assert alice.identity == "site.alice.github.io"
        assert bob.identity == "site.bob.github.io"
        assert alice.identity != bob.identity
        alice_rec = mapping.registry.resolve("site.alice.github.io", require_usable=True)
        bob_rec = mapping.registry.resolve("site.bob.github.io", require_usable=True)
        assert alice_rec.provision_key == "alice.github.io"
        assert bob_rec.provision_key == "bob.github.io"
        assert alice_rec.alias != bob_rec.alias
        assert mapping.registry.get_by_provision_key("github.io") is None


def test_policy_deny_disabled_agent_and_site(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, enabled=False)
    mapping = load_identities(path)
    store = CaseStore(tmp_path / "cases.db")
    with store:
        with pytest.raises(ProvisionDeniedError) as exc:
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="nope",
                mapping=mapping,
                store=store,
                alias_provider=RecordingCreateProvider(),
            )
        assert exc.value.policy_code in {"deny_provision", "deny_grant"}
        payload = exc.value.to_agent_dict()
        assert_agent_payload(payload)
        assert not AGENT_FORBIDDEN_FIELDS.intersection(payload)

    path = _write_yaml(tmp_path, agents=("other-bot",))
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases-agent.db") as store:
        with pytest.raises(ProvisionDeniedError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="nope",
                mapping=mapping,
                store=store,
                alias_provider=RecordingCreateProvider(),
            )

    path = _write_yaml(tmp_path, extra="    allowed_sites:\n      - example.com\n")
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases-site.db") as store:
        with pytest.raises(ProvisionDeniedError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="nope",
                mapping=mapping,
                store=store,
                alias_provider=RecordingCreateProvider(),
            )


def test_policy_deny_missing_mailbox_binding(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, mailbox="no-such-mailbox")
    with pytest.raises((ProvisionDeniedError, IdentityConfigError)):
        mapping = load_identities(path)
        with CaseStore(tmp_path / "cases.db") as store:
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="nope",
                mapping=mapping,
                store=store,
                alias_provider=RecordingCreateProvider(),
            )


def test_unsupported_provider_capability_fail_closed(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, extra="    alias_provider: cloudflare\n")
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises((ProvisionDeniedError, UnsupportedAliasCapabilityError)):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="cloudflare inbound-only cannot initiate",
                mapping=mapping,
                store=store,
            )


class _AddyRecordingProvider(RecordingCreateProvider):
    driver = "addy"

    def capabilities(self, binding: object | None = None) -> frozenset:
        from aliaster.alias_provider import ADDY_AVAILABLE

        return ADDY_AVAILABLE


def test_addy_allow_provision_fail_closed_before_create(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, extra="    alias_provider: addy\n")
    mapping = load_identities(path)
    provider = _AddyRecordingProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(UnsupportedAliasCapabilityError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="addy cannot initiate new threads",
                mapping=mapping,
                store=store,
                alias_provider=provider,
            )
    assert provider.created == []


def test_addy_reply_only_provision_creates(tmp_path: Path) -> None:
    path = _write_yaml(
        tmp_path,
        extra="    alias_provider: addy\n    send_mode: reply-only\n",
        mailbox_email="you@mailbox.example",
    )
    mapping = load_identities(path)
    provider = _AddyRecordingProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        result = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="inbound plus native reply",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert result.state == STATE_ACTIVE
        assert result.reused is False
        assert len(provider.created) == 1
        payload = result.to_agent_dict()
        assert "alias_id" not in payload
        assert_agent_payload(payload)


def test_creates_active_identity_and_agent_view(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        result = provision_identity(
            "https://www.amazon.com/shop",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        assert result.identity == "site.amazon.com"
        assert result.state == STATE_ACTIVE
        assert result.reused is False
        payload = result.to_agent_dict()
        assert payload == {
            "identity": "site.amazon.com",
            "state": STATE_ACTIVE,
            "reused": False,
        }
        assert_agent_payload(payload)
        leaked = AGENT_FORBIDDEN_FIELDS.intersection(payload)
        assert not leaked
        assert len(provider.created) == 1
        spec = provider.created[0]
        assert spec.local_part == "site-amazon.com"
        assert spec.domain == "example.edu"
        assert len(provider.bound) == 1
        assert provider.bound[0][1] == "support@amazon.com"
        record = mapping.registry.resolve("site.amazon.com", require_usable=True)
        assert record.correspondents == ("support@amazon.com",)
        assert record.provision_key == "amazon.com"
        assert record.mailbox == "personal-gmail"
        events = store.list_identity_events(record.identity_id)
        types = {item.event_type for item in events}
        assert "provision" in types
        assert any(item.agent == "grok-bot" for item in events)
        assert any((item.reason or "").find("register amazon shopping") >= 0 for item in events)


def test_idempotent_reuse_does_not_create_second_alias(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        first = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        second = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping again",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert first.reused is False
        assert second.reused is True
        assert second.identity == first.identity
        assert len(provider.created) == 1
        record = mapping.registry.resolve("site.amazon.com", require_usable=False)
        events = store.list_identity_events(record.identity_id)
        assert any(item.event_type == "provision_reuse" for item in events)


def test_active_reuse_does_not_need_create_policy(tmp_path: Path) -> None:
    """Lookup-first: an existing ACTIVE Identity is reused even if creation is later disabled."""
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        off = _write_yaml(tmp_path, enabled=False)
        mapping_off = load_identities(off)
        reused = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="reuse after policy off",
            mapping=mapping_off,
            store=store,
            alias_provider=provider,
        )
        assert reused.reused is True
        assert reused.state == STATE_ACTIVE
        assert len(provider.created) == 1


def test_unique_provision_key_rejects_duplicate_row(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert_identity_record(
            "idn:site.amazon.com",
            provision_key="amazon.com",
            name="site.amazon.com",
            alias="site-amazon.com@example.edu",
            mailbox="personal-gmail",
        )
        with pytest.raises(sqlite3.IntegrityError):
            store.upsert_identity_record(
                "idn:other.amazon.com",
                provision_key="amazon.com",
                name="other.amazon.com",
                alias="other@example.edu",
                mailbox="personal-gmail",
            )


class _ReuseMailboxMismatchSession:
    """Stub SlctlSession: reuse path reports a forwarding-mailbox mismatch."""

    def create_alias(
        self,
        email: str,
        *,
        note: str | None = None,
        mailbox_email: str | None = None,
    ) -> dict[str, object]:
        from aliaster.slctl.exceptions import PolicyError

        raise PolicyError(
            "existing alias forwarding mailbox does not uniquely match "
            "the configured mailbox email"
        )


def test_partial_failure_stays_created_then_resume(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = FlakyCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(AliasProviderError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="first attempt",
                mapping=mapping,
                store=store,
                alias_provider=provider,
            )
        mapping.ensure_overlay(store)
        parked = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert parked.state == STATE_CREATED
        with pytest.raises(IdentityUnusableError):
            mapping.registry.resolve("site.amazon.com", require_usable=True)
        resumed = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="retry",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert resumed.state == STATE_ACTIVE
        assert resumed.reused is False
        assert provider.attempts == 2


def test_provision_reuse_mailbox_mismatch_stays_created(tmp_path: Path) -> None:
    """Codex P1: vendor alias reuse with the wrong mailbox never becomes ACTIVE."""
    path = _write_yaml(tmp_path, mailbox_email="forwarder@example.com")
    mapping = load_identities(path)
    session = _ReuseMailboxMismatchSession()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(AliasProviderError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="reuse existing alias",
                mapping=mapping,
                store=store,
                session=session,
            )
        mapping.ensure_overlay(store)
        parked = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert parked.state == STATE_CREATED
        with pytest.raises(IdentityUnusableError):
            mapping.registry.resolve("site.amazon.com", require_usable=True)


def _park_created_with_alias_id(store: CaseStore) -> None:
    store.upsert_identity_record(
        "idn:site.amazon.com",
        provision_key="amazon.com",
        name="site.amazon.com",
        alias="site-amazon.com@example.edu",
        mailbox="personal-gmail",
        bindings={"alias_id": "42"},
    )
    store.upsert_identity_state(
        "idn:site.amazon.com", state=STATE_CREATED, version=1
    )


def test_created_resume_with_alias_id_rechecks_mailbox(tmp_path: Path) -> None:
    """CREATED + existing alias_id still re-runs create_alias (detail+match)."""
    path = _write_yaml(tmp_path, mailbox_email="forwarder@example.com")
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        _park_created_with_alias_id(store)
        mapping.ensure_overlay(store)
        parked = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert parked.state == STATE_CREATED
        assert parked.bindings.alias_id == "42"
        resumed = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="resume after prior create",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert resumed.state == STATE_ACTIVE
        assert len(provider.created) == 1
        spec = provider.created[0]
        assert spec.mailbox_email == "forwarder@example.com"
        assert spec.local_part == "site-amazon.com"
        assert spec.domain == "example.edu"


def test_created_resume_mailbox_mismatch_stays_created(tmp_path: Path) -> None:
    """CREATED resume with alias_id must not become ACTIVE on mailbox mismatch."""
    path = _write_yaml(tmp_path, mailbox_email="forwarder@example.com")
    mapping = load_identities(path)
    session = _ReuseMailboxMismatchSession()
    with CaseStore(tmp_path / "cases.db") as store:
        _park_created_with_alias_id(store)
        with pytest.raises(AliasProviderError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="resume with drifted mailbox",
                mapping=mapping,
                store=store,
                session=session,
            )
        mapping.ensure_overlay(store)
        parked = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert parked.state == STATE_CREATED
        assert parked.bindings.alias_id == "42"
        with pytest.raises(IdentityUnusableError):
            mapping.registry.resolve("site.amazon.com", require_usable=True)


def test_capability_mismatch_cannot_activate(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = CreateOnlyProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(UnsupportedAliasCapabilityError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="insufficient capabilities",
                mapping=mapping,
                store=store,
                alias_provider=provider,
            )
        assert provider.created == []
        mapping.ensure_overlay(store)
        with pytest.raises(IdentityNotFoundError):
            mapping.registry.resolve("site.amazon.com", require_usable=False)


def test_ambiguous_correspondent_fail_closed(tmp_path: Path) -> None:
    extra = """  shop:
    alias: shop@example.edu
    mailbox: personal-gmail
    correspondents:
      - support@amazon.com
  retail:
    alias: retail@example.edu
    mailbox: personal-gmail
    correspondents:
      - support@amazon.com
"""
    path = _write_yaml(tmp_path, extra_identities=extra)
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityAmbiguousError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="which identity",
                mapping=mapping,
                store=store,
                correspondent="support@amazon.com",
                alias_provider=RecordingCreateProvider(),
            )


def test_never_loads_example_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write_yaml(tmp_path)
    monkeypatch.setenv(CONFIG_ENV, str(path))
    monkeypatch.chdir(tmp_path)
    found = find_identities_path()
    assert found.resolve() == path.resolve()
    assert "example" not in found.name
    mapping = load_identities()
    with CaseStore(tmp_path / "cases.db") as store:
        result = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="from env config",
            mapping=mapping,
            store=store,
            alias_provider=RecordingCreateProvider(),
        )
    assert result.identity == "site.amazon.com"
    assert mapping.path.resolve() == path.resolve()


def test_provision_forwards_mailbox_email_from_config(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, mailbox_email="forwarder@example.com")
    mapping = load_identities(path)
    assert mapping.mailbox("personal-gmail").email == "forwarder@example.com"
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register with mailbox binding",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
    assert provider.created[0].mailbox_email == "forwarder@example.com"


def test_empty_identities_yaml_can_provision(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    assert mapping.identities == ()
    with CaseStore(tmp_path / "cases.db") as store:
        result = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="first identity",
            mapping=mapping,
            store=store,
            alias_provider=RecordingCreateProvider(),
        )
    assert result.state == STATE_ACTIVE


def test_mcp_catalog_still_four_tools() -> None:
    assert MAIL_MCP_TOOLS == (
        "mail.send_mail",
        "mail.reply_thread",
        "mail.search_mail",
        "mail.get_thread",
    )
    names = tuple(item["name"] for item in list_mail_tools())
    assert names == MAIL_MCP_TOOLS


def test_provisioning_unknown_keys_and_secrets_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(IdentityConfigError):
        load_identities(_write_yaml(tmp_path, extra="    unexpected_knob: true\n"))
    with pytest.raises(IdentityConfigError):
        load_identities(_write_yaml(tmp_path, extra="    api_key: secret\n"))

def test_active_reuse_binds_correspondent_when_none_bound(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        first = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert first.reused is False
        assert provider.bound == []
        second = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="bind support later",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        assert second.reused is True
        assert second.state == STATE_ACTIVE
        assert len(provider.created) == 1
        assert len(provider.bound) == 1
        assert provider.bound[0][1] == "support@amazon.com"
        record = mapping.registry.resolve("site.amazon.com", require_usable=True)
        assert record.correspondents == ("support@amazon.com",)
        events = store.list_identity_events(record.identity_id)
        assert any(item.event_type == "provision_reuse" for item in events)


def test_active_reuse_skips_bind_when_already_bound(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="reuse with same correspondent",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        assert len(provider.bound) == 1


def test_active_reuse_binds_additional_correspondent(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        reused = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="add retail contact",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="retail@amazon.com",
        )
        assert reused.reused is True
        assert len(provider.bound) == 2
        record = mapping.registry.resolve("site.amazon.com", require_usable=True)
        assert "support@amazon.com" in record.correspondents
        assert "retail@amazon.com" in record.correspondents


def test_create_bind_failure_stays_created(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = BindFailProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(AliasProviderError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="bind will fail",
                mapping=mapping,
                store=store,
                alias_provider=provider,
                correspondent="support@amazon.com",
            )
        mapping.ensure_overlay(store)
        parked = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert parked.state == STATE_CREATED
        assert parked.correspondents == ()
        with pytest.raises(IdentityUnusableError):
            mapping.registry.resolve("site.amazon.com", require_usable=True)


def test_active_reuse_bind_failure_fail_closed(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=RecordingCreateProvider(),
        )
        failing = BindFailProvider()
        with pytest.raises(AliasProviderError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="bind on reuse",
                mapping=mapping,
                store=store,
                alias_provider=failing,
                correspondent="support@amazon.com",
            )
        mapping.ensure_overlay(store)
        record = mapping.registry.resolve("site.amazon.com", require_usable=True)
        assert record.state == STATE_ACTIVE
        assert record.correspondents == ()
        assert failing.bound
        events = store.list_identity_events(record.identity_id)
        reuse_after_fail = [
            item
            for item in events
            if item.event_type == "provision_reuse" and "bind on reuse" in (item.reason or "")
        ]
        assert reuse_after_fail == []


def test_active_reuse_bind_requires_provisioning_policy(tmp_path: Path) -> None:
    """P1-4: new correspondent bind on ACTIVE reuse still needs Gateway grant."""
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        off = _write_yaml(tmp_path, enabled=False)
        mapping_off = load_identities(off)
        with pytest.raises(ProvisionDeniedError):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="bind after policy off",
                mapping=mapping_off,
                store=store,
                alias_provider=provider,
                correspondent="support@amazon.com",
            )
        assert provider.bound == []
        record = mapping_off.registry.resolve("site.amazon.com", require_usable=True)
        assert record.correspondents == ()


def test_active_reuse_bind_requires_authorized_agent(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        with pytest.raises(ProvisionDeniedError):
            provision_identity(
                "amazon.com",
                agent="stranger-bot",
                reason="unauthorized bind",
                mapping=mapping,
                store=store,
                alias_provider=provider,
                correspondent="support@amazon.com",
            )
        assert provider.bound == []


def test_active_reuse_already_bound_skips_policy_when_disabled(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="register amazon shopping",
            mapping=mapping,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        off = _write_yaml(tmp_path, enabled=False)
        mapping_off = load_identities(off)
        reused = provision_identity(
            "amazon.com",
            agent="grok-bot",
            reason="idempotent reuse",
            mapping=mapping_off,
            store=store,
            alias_provider=provider,
            correspondent="support@amazon.com",
        )
        assert reused.reused is True
        assert len(provider.bound) == 1


def test_overlay_yaml_alias_collision_with_sqlite_fail_closed(tmp_path: Path) -> None:
    """P1-5: YAML + persisted Identities must not share an alias."""
    extra = """  occupied:
    alias: site-amazon.com@example.edu
    mailbox: personal-gmail
"""
    path = _write_yaml(tmp_path, extra_identities=extra)
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert_identity_record(
            "idn:site.amazon.com",
            provision_key="amazon.com",
            name="site.amazon.com",
            alias="site-amazon.com@example.edu",
            mailbox="personal-gmail",
        )
        store.upsert_identity_state(
            "idn:site.amazon.com", state=STATE_ACTIVE, version=1
        )
        with pytest.raises(IdentityConfigError, match="collides"):
            mapping.ensure_overlay(store)
        names = {item.name for item in mapping.registry.records()}
        assert "occupied" in names
        assert "site.amazon.com" not in names


def test_overlay_yaml_name_collision_with_sqlite_fail_closed(tmp_path: Path) -> None:
    extra = """  site.amazon.com:
    id: yaml-amazon
    alias: yaml-amazon@example.edu
    mailbox: personal-gmail
"""
    path = _write_yaml(tmp_path, extra_identities=extra)
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert_identity_record(
            "idn:site.amazon.com",
            provision_key="amazon.com",
            name="site.amazon.com",
            alias="site-amazon.com@example.edu",
            mailbox="personal-gmail",
        )
        with pytest.raises(IdentityConfigError, match="collides"):
            mapping.ensure_overlay(store)


def test_overlay_same_identity_id_is_lifecycle_merge(tmp_path: Path) -> None:
    extra = """  site.amazon.com:
    alias: site-amazon.com@example.edu
    mailbox: personal-gmail
"""
    path = _write_yaml(tmp_path, extra_identities=extra)
    mapping = load_identities(path)
    record = mapping.registry.resolve("site.amazon.com")
    assert record.state == STATE_ACTIVE
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert_identity_record(
            record.identity_id,
            provision_key="amazon.com",
            name=record.name,
            alias=record.alias,
            mailbox=record.mailbox,
        )
        store.upsert_identity_state(record.identity_id, state=STATE_CREATED, version=2)
        mapping.ensure_overlay(store)
        overlaid = mapping.registry.resolve("site.amazon.com", require_usable=False)
        assert overlaid.identity_id == record.identity_id
        assert overlaid.state == STATE_CREATED
        assert len([item for item in mapping.registry.records() if item.alias == record.alias]) == 1


def test_distinct_registrable_domains_get_distinct_aliases(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        a = provision_identity(
            "example.co.uk",
            agent="grok-bot",
            reason="uk site",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        b = provision_identity(
            "example-co.uk",
            agent="grok-bot",
            reason="hyphen site",
            mapping=mapping,
            store=store,
            alias_provider=provider,
        )
        assert a.identity != b.identity
        assert {spec.local_part for spec in provider.created} == {
            "site-example.co.uk",
            "site-example-co.uk",
        }


def test_duplicate_alias_fail_closed(tmp_path: Path) -> None:
    extra = """  occupied:
    alias: site-amazon.com@example.edu
    mailbox: personal-gmail
"""
    path = _write_yaml(tmp_path, extra_identities=extra)
    mapping = load_identities(path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="duplicate alias"):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="alias already taken",
                mapping=mapping,
                store=store,
                alias_provider=RecordingCreateProvider(),
            )


def test_correspondent_local_part_rejected(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    bad = (
        "@amazon.com",
        "support.@amazon.com",
        ".support@amazon.com",
        "support..x@amazon.com",
        "support x@amazon.com",
        "support@example.com",
    )
    with CaseStore(tmp_path / "cases.db") as store:
        for addr in bad:
            with pytest.raises(ProvisionDeniedError):
                provision_identity(
                    "amazon.com",
                    agent="grok-bot",
                    reason="bad correspondent",
                    mapping=mapping,
                    store=store,
                    alias_provider=provider,
                    correspondent=addr,
                )
        assert provider.created == []


# --- provisioning granularity (decision 2: key_strategy + overrides) ------


def _overrides_extra(*domains: str) -> str:
    lines = ["    overrides:\n"]
    for domain in domains:
        lines.append(f"      - site: {domain}\n")
        lines.append("        separation: per_account\n")
    return "".join(lines)


def test_provision_as_requires_override(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path)  # no overrides configured
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(ProvisionDeniedError, match="per-account separation"):
            provision_identity(
                "amazon.com",
                agent="grok-bot",
                reason="second account",
                mapping=mapping,
                store=store,
                alias_provider=provider,
                as_identity="shopping.amazon.work",
            )
        assert provider.created == []


def test_provision_as_creates_separated_identities(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, extra=_overrides_extra("amazon.com"))
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        work = provision_identity(
            "amazon.com", agent="grok-bot", reason="work acct",
            mapping=mapping, store=store, alias_provider=provider,
            as_identity="shopping.amazon.work",
        )
        personal = provision_identity(
            "amazon.com", agent="grok-bot", reason="personal acct",
            mapping=mapping, store=store, alias_provider=provider,
            as_identity="shopping.amazon.personal",
        )
        domain = provision_identity(
            "amazon.com", agent="grok-bot", reason="domain default",
            mapping=mapping, store=store, alias_provider=provider,
        )
        assert work.identity == "shopping.amazon.work"
        assert personal.identity == "shopping.amazon.personal"
        assert domain.identity == "site.amazon.com"
        assert len({work.identity, personal.identity, domain.identity}) == 3
        work_rec = mapping.registry.resolve("shopping.amazon.work", require_usable=True)
        personal_rec = mapping.registry.resolve(
            "shopping.amazon.personal", require_usable=True
        )
        domain_rec = mapping.registry.resolve("site.amazon.com", require_usable=True)
        assert {work_rec.provision_key, personal_rec.provision_key, domain_rec.provision_key} == {
            "shopping.amazon.work",
            "shopping.amazon.personal",
            "amazon.com",
        }
        assert len({work_rec.alias, personal_rec.alias, domain_rec.alias}) == 3


def test_provision_as_is_idempotent(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, extra=_overrides_extra("amazon.com"))
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        first = provision_identity(
            "amazon.com", agent="grok-bot", reason="acct",
            mapping=mapping, store=store, alias_provider=provider,
            as_identity="shopping.amazon.work",
        )
        second = provision_identity(
            "amazon.com", agent="grok-bot", reason="acct again",
            mapping=mapping, store=store, alias_provider=provider,
            as_identity="shopping.amazon.work",
        )
        assert first.identity == second.identity == "shopping.amazon.work"
        assert second.reused is True


def test_provision_as_rejects_bad_name(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, extra=_overrides_extra("amazon.com"))
    mapping = load_identities(path)
    provider = RecordingCreateProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(ProvisionDeniedError, match="explicit identity name"):
            provision_identity(
                "amazon.com", agent="grok-bot", reason="bad",
                mapping=mapping, store=store, alias_provider=provider,
                as_identity="not valid@name",
            )
        assert provider.created == []


def test_provisioning_parses_key_strategy_and_overrides() -> None:
    from aliaster.policy import parse_policy_config

    cfg = parse_policy_config(
        {
            "provisioning": {
                "enabled": True,
                "agents": ["grok-bot"],
                "mailbox": "personal-gmail",
                "alias_domain": "example.edu",
                "key_strategy": "registrable_domain",
                "overrides": [{"site": "amazon.com", "separation": "per_account"}],
            }
        }
    ).provisioning
    assert cfg.key_strategy == "registrable_domain"
    assert cfg.allows_separation("amazon.com")
    assert not cfg.allows_separation("ebay.com")


@pytest.mark.parametrize(
    "raw",
    [
        {"provisioning": {"key_strategy": "per_alias"}},
        {"provisioning": {"overrides": [{"site": "amazon.com", "separation": "per_site"}]}},
        {"provisioning": {"overrides": [{"site": "amazon.com", "bogus": 1}]}},
        {"provisioning": {"overrides": [{"site": "not a domain", "separation": "per_account"}]}},
        {"provisioning": {"overrides": "amazon.com"}},
    ],
)
def test_provisioning_rejects_bad_granularity_config(raw: dict) -> None:
    from aliaster.policy import parse_policy_config

    with pytest.raises(IdentityConfigError):
        parse_policy_config(raw)
