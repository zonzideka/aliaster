"""Identity lifecycle state machine: validated transitions and audit."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.agent import assert_agent_payload
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    AliasProviderError,
    IdentityConfigError,
    IdentityNotFoundError,
    InvalidLifecycleTransitionError,
)
from aliaster.identities import load_identities
from aliaster.lifecycle import (
    ALLOWED_LIFECYCLE_TRANSITIONS,
    LIFECYCLE_STATES,
    STATE_ACTIVE,
    STATE_COMPROMISED,
    STATE_CREATED,
    STATE_DISABLED,
    STATE_RETIRED,
    STATE_ROTATED,
    STATES_REQUIRING_ALIAS_DISABLE,
    requires_alias_disable,
    validate_lifecycle_transition,
)
from aliaster.registry import RegisteredIdentity
from tests.helpers import StubAliasProvider

YAML = """
identities:
  shopping.amazon:
    alias: orders@example.edu
    mailbox: personal-gmail
    alias_provider: simplelogin-primary
    transport: gmail-api-a
    correspondents:
      - support@amazon.com
    send_mode: allow
    state: CREATED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
"""


def _mapping(tmp_path: Path, text: str = YAML):
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


def test_lifecycle_vocabulary_is_exact() -> None:
    assert LIFECYCLE_STATES == {
        STATE_CREATED,
        STATE_ACTIVE,
        STATE_COMPROMISED,
        STATE_DISABLED,
        STATE_ROTATED,
        STATE_RETIRED,
    }
    assert STATES_REQUIRING_ALIAS_DISABLE == {STATE_COMPROMISED, STATE_DISABLED}
    assert requires_alias_disable("compromised")
    assert requires_alias_disable(STATE_DISABLED)
    assert not requires_alias_disable(STATE_ACTIVE)
    assert not requires_alias_disable(STATE_RETIRED)
    assert (STATE_CREATED, STATE_ACTIVE) in ALLOWED_LIFECYCLE_TRANSITIONS
    assert (STATE_ROTATED, STATE_RETIRED) in ALLOWED_LIFECYCLE_TRANSITIONS
    assert (STATE_RETIRED, STATE_ACTIVE) not in ALLOWED_LIFECYCLE_TRANSITIONS
    assert (STATE_CREATED, STATE_COMPROMISED) not in ALLOWED_LIFECYCLE_TRANSITIONS


@pytest.mark.parametrize(
    ("src", "dst"),
    sorted(ALLOWED_LIFECYCLE_TRANSITIONS),
)
def test_allowed_transitions_validate(src: str, dst: str) -> None:
    validate_lifecycle_transition(src, dst)


def test_illegal_transition_rejected() -> None:
    with pytest.raises(InvalidLifecycleTransitionError) as exc:
        validate_lifecycle_transition(STATE_CREATED, STATE_COMPROMISED)
    assert exc.value.current == STATE_CREATED
    assert exc.value.target == STATE_COMPROMISED
    payload = exc.value.to_agent_dict()
    assert payload["error"] == "invalid_lifecycle_transition"
    assert_agent_payload(payload)


def test_primary_path_and_recovery_are_attributed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    record = mapping.registry.resolve("shopping.amazon")
    assert record.state == STATE_CREATED
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        with pytest.raises(InvalidLifecycleTransitionError, match="agent is required"):
            mapping.registry.transition(
                record.identity_id, STATE_ACTIVE, agent="", reason="go", store=store
            )
        with pytest.raises(InvalidLifecycleTransitionError, match="reason is required"):
            mapping.registry.transition(
                record.identity_id, STATE_ACTIVE, agent="ops", reason="  ", store=store
            )

        active = mapping.registry.transition(
            record.identity_id,
            STATE_ACTIVE,
            agent="ops",
            reason="bindings complete",
            store=store,
        )
        assert active.state == STATE_ACTIVE
        assert active.version == record.version + 1

        provider = StubAliasProvider()
        compromised = mapping.registry.transition(
            active.identity_id,
            STATE_COMPROMISED,
            agent="ops",
            reason="alias leaked",
            store=store,
            alias_provider=provider,
        )
        assert [item.public_address for item in provider.disabled] == [
            "orders@example.edu"
        ]
        recovered = mapping.registry.transition(
            compromised.identity_id,
            STATE_ACTIVE,
            agent="ops",
            reason="false alarm",
            store=store,
        )
        assert recovered.state == STATE_ACTIVE

        disabled = mapping.registry.transition(
            recovered.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="pause routing",
            store=store,
            alias_provider=StubAliasProvider(),
        )
        rotated = mapping.registry.transition(
            disabled.identity_id,
            STATE_ROTATED,
            agent="ops",
            reason="new alias issued",
            store=store,
        )
        retired = mapping.registry.transition(
            rotated.identity_id,
            STATE_RETIRED,
            agent="ops",
            reason="retention expired",
            store=store,
        )
        assert retired.state == STATE_RETIRED
        with pytest.raises(InvalidLifecycleTransitionError):
            mapping.registry.transition(
                retired.identity_id,
                STATE_ACTIVE,
                agent="ops",
                reason="undo",
                store=store,
            )

        events = store.list_identity_events(record.identity_id)
        assert [item.from_state for item in events] == [
            STATE_CREATED,
            STATE_ACTIVE,
            STATE_COMPROMISED,
            STATE_ACTIVE,
            STATE_DISABLED,
            STATE_ROTATED,
        ]
        assert all(item.agent == "ops" for item in events)
        assert all(item.reason for item in events)
        assert all(item.to_state for item in events)
        for item in events:
            payload = item.to_agent_dict()
            assert_agent_payload(payload)
            assert "identity_id" not in payload
            assert "alias_id" not in (item.affected_bindings or {})
            if item.affected_bindings:
                assert "mailbox" in item.affected_bindings
                blob = str(item.affected_bindings).lower()
                assert "reverse_alias" not in blob
                assert "token" not in blob


def test_overlay_survives_reload(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    record = mapping.registry.resolve("shopping.amazon")
    db = tmp_path / "cases.db"
    with CaseStore(db) as store:
        mapping.registry.transition(
            record.identity_id,
            STATE_ACTIVE,
            agent="ops",
            reason="activate",
            store=store,
        )
        mapping.registry.transition(
            record.identity_id,
            STATE_DISABLED,
            agent="ops",
            reason="disable",
            store=store,
            alias_provider=StubAliasProvider(),
        )
    reloaded = load_identities(tmp_path / "identities.yaml")
    assert reloaded.registry.resolve("shopping.amazon").state == STATE_CREATED
    with CaseStore(db) as store:
        reloaded.bind_store(store)
        assert reloaded.registry.resolve("shopping.amazon").state == STATE_DISABLED


def test_compromised_without_provider_fails_closed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    record = mapping.registry.resolve("shopping.amazon")
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        mapping.registry.transition(
            record.identity_id,
            STATE_ACTIVE,
            agent="ops",
            reason="activate",
            store=store,
        )
        with pytest.raises(AliasProviderError, match="alias provider is required"):
            mapping.registry.transition(
                record.identity_id,
                STATE_COMPROMISED,
                agent="ops",
                reason="alias leaked",
                store=store,
            )
        assert mapping.registry.resolve("shopping.amazon").state == STATE_ACTIVE
        events = store.list_identity_events(record.identity_id)
        assert [item.to_state for item in events] == [STATE_ACTIVE]


def test_unknown_identity_id_cannot_transition(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityNotFoundError):
            mapping.registry.transition(
                "idn:missing", STATE_ACTIVE, agent="ops", reason="nope", store=store
            )


def test_active_requires_bindings(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    incomplete = RegisteredIdentity(
        identity_id="idn:incomplete",
        name="incomplete",
        alias="",
        mailbox="",
        state=STATE_CREATED,
    )
    mapping.registry._by_id[incomplete.identity_id] = incomplete
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityConfigError, match="cannot become ACTIVE"):
            mapping.registry.transition(
                incomplete.identity_id,
                STATE_ACTIVE,
                agent="ops",
                reason="try",
                store=store,
            )


def test_illegal_registry_transition_does_not_write(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    record = mapping.registry.resolve("shopping.amazon")
    assert record.state == STATE_CREATED
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(InvalidLifecycleTransitionError):
            mapping.registry.transition(
                record.identity_id,
                STATE_COMPROMISED,
                agent="ops",
                reason="skip ACTIVE",
                store=store,
            )
        assert mapping.registry.resolve("shopping.amazon").state == STATE_CREATED
        assert store.get_identity_state(record.identity_id) is None
        assert store.list_identity_events(record.identity_id) == []


class _BoomAuditStore(CaseStore):
    def record_identity_event(self, *args: object, **kwargs: object) -> object:
        raise RuntimeError("audit boom")


def test_transition_is_atomic_on_audit_failure(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    record = mapping.registry.resolve("shopping.amazon")
    with _BoomAuditStore(tmp_path / "cases.db") as store:
        with pytest.raises(RuntimeError, match="audit boom"):
            mapping.registry.transition(
                record.identity_id,
                STATE_ACTIVE,
                agent="ops",
                reason="activate",
                store=store,
            )
        assert mapping.registry.resolve("shopping.amazon").state == STATE_CREATED
        assert store.get_identity_state(record.identity_id) is None
        assert store.list_identity_events(record.identity_id) == []
