"""Rotation to a new linked Identity (decision 1: new_identity_on_rotate)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityAmbiguousError,
    IdentityConfigError,
    InvalidLifecycleTransitionError,
)
from aliaster.identities import load_identities
from aliaster.lifecycle import (
    STATE_ACTIVE,
    STATE_CREATED,
    STATE_DISABLED,
    STATE_ROTATED,
)
from aliaster.policy import parse_policy_config
from tests.helpers import StubAliasProvider

YAML = """
identities:
  shopping.amazon:
    alias: orders@example.edu
    mailbox: personal-gmail
    alias_provider: simplelogin-primary
    transport: gmail-api-a
    send_mode: allow
    state: CREATED
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    ops:
      - READ
  lifecycle:
    rotation:
      new_identity_on_rotate: {enabled}
"""


def _mapping(tmp_path: Path, *, enabled: bool = True):
    path = tmp_path / "identities.yaml"
    path.write_text(YAML.format(enabled=str(enabled).lower()), encoding="utf-8")
    return load_identities(path)


def _drive_to_disabled(mapping, store):
    old = mapping.registry.resolve("shopping.amazon")
    mapping.bind_store(store)
    mapping.registry.transition(
        old.identity_id, STATE_ACTIVE, agent="ops", reason="go", store=store
    )
    mapping.registry.transition(
        old.identity_id, STATE_DISABLED, agent="ops", reason="pause",
        store=store, alias_provider=StubAliasProvider(),
    )
    return mapping.registry.resolve("shopping.amazon")


def test_rotation_policy_parses_true() -> None:
    cfg = parse_policy_config({"lifecycle": {"rotation": {"new_identity_on_rotate": True}}})
    assert cfg.lifecycle.rotation.new_identity_on_rotate is True
    default = parse_policy_config({"grants": {"ops": ["READ"]}})
    assert default.lifecycle.rotation.new_identity_on_rotate is False


def test_rotate_to_new_identity_links_and_inherits(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        old = _drive_to_disabled(mapping, store)
        rotated, new = mapping.registry.rotate_to_new_identity(
            old.identity_id,
            new_name="shopping.amazon.r2",
            new_alias="orders2@example.edu",
            agent="ops",
            reason="burned alias",
            store=store,
        )
        assert rotated.state == STATE_ROTATED
        assert rotated.linked_identity_id == new.identity_id
        assert new.state == STATE_CREATED
        assert new.linked_identity_id == old.identity_id
        assert new.mailbox == old.mailbox
        assert new.alias_provider == old.alias_provider
        assert new.transport == old.transport
        assert new.send_mode == old.send_mode
        assert new.alias == "orders2@example.edu"
        assert new.correspondents == ()
        assert mapping.registry.resolve("shopping.amazon").state == STATE_ROTATED
        assert mapping.registry.resolve("shopping.amazon.r2").state == STATE_CREATED
        assert store.list_identity_events(old.identity_id)[-1].event_type == "rotate_new_identity"
        assert store.list_identity_events(new.identity_id)[-1].event_type == "rotate_created"

    reloaded = load_identities(tmp_path / "identities.yaml")
    with CaseStore(tmp_path / "cases.db") as store:
        reloaded.bind_store(store)
        assert reloaded.registry.resolve("shopping.amazon").state == STATE_ROTATED
        assert reloaded.registry.resolve("shopping.amazon.r2").state == STATE_CREATED


def test_rotate_disabled_by_policy_fails_closed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, enabled=False)
    with CaseStore(tmp_path / "cases.db") as store:
        old = _drive_to_disabled(mapping, store)
        with pytest.raises(InvalidLifecycleTransitionError, match="new-identity rotation is disabled"):
            mapping.registry.rotate_to_new_identity(
                old.identity_id, new_name="shopping.amazon.r2",
                new_alias="orders2@example.edu", agent="ops", reason="x", store=store,
            )
        assert mapping.registry.resolve("shopping.amazon").state == STATE_DISABLED
        assert mapping.registry.get("idn:shopping.amazon.r2") is None


def test_rotate_requires_disabled_source(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        old = mapping.registry.resolve("shopping.amazon")
        mapping.bind_store(store)
        mapping.registry.transition(
            old.identity_id, STATE_ACTIVE, agent="ops", reason="go", store=store
        )
        with pytest.raises(InvalidLifecycleTransitionError):
            mapping.registry.rotate_to_new_identity(
                old.identity_id, new_name="shopping.amazon.r2",
                new_alias="orders2@example.edu", agent="ops", reason="x", store=store,
            )


def test_rotate_alias_collision_fails_closed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        old = _drive_to_disabled(mapping, store)
        with pytest.raises(IdentityConfigError, match="duplicate alias"):
            mapping.registry.rotate_to_new_identity(
                old.identity_id, new_name="shopping.amazon.r2",
                new_alias="orders@example.edu",  # same as old alias
                agent="ops", reason="x", store=store,
            )


def test_rotate_requires_new_name_and_alias(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with CaseStore(tmp_path / "cases.db") as store:
        old = _drive_to_disabled(mapping, store)
        with pytest.raises(IdentityConfigError, match="new identity name is required"):
            mapping.registry.rotate_to_new_identity(
                old.identity_id, new_name="  ", new_alias="orders2@example.edu",
                agent="ops", reason="x", store=store,
            )
        with pytest.raises(IdentityConfigError, match="alias must be an email"):
            mapping.registry.rotate_to_new_identity(
                old.identity_id, new_name="shopping.amazon.r2", new_alias="not-an-email",
                agent="ops", reason="x", store=store,
            )


# --- CLI wiring -----------------------------------------------------------

from typer.testing import CliRunner  # noqa: E402

from aliaster.slctl.cli import app  # noqa: E402

_runner = CliRunner()


def _out(result) -> str:  # noqa: ANN001
    return f"{result.stdout}\n{result.stderr}"


def test_cli_new_identity_only_for_rotated(slctl_env: Path) -> None:
    result = _runner.invoke(
        app,
        ["identity", "transition", "cursor", "DISABLED", "--new-identity",
         "--new-name", "cursor.r2", "--new-alias", "c2@example.edu",
         "--agent", "ops", "--reason", "x"],
    )
    assert result.exit_code == 1
    assert "only valid when transitioning to rotated" in _out(result).lower()


def test_cli_new_identity_requires_name_and_alias(slctl_env: Path) -> None:
    result = _runner.invoke(
        app,
        ["identity", "transition", "cursor", "ROTATED", "--new-identity",
         "--agent", "ops", "--reason", "x"],
    )
    assert result.exit_code == 1
    assert "requires --new-name and --new-alias" in _out(result).lower()


def test_cli_new_identity_disabled_by_policy(slctl_env: Path) -> None:
    # slctl_env has no policy: section, so rotation.new_identity_on_rotate is false.
    result = _runner.invoke(
        app,
        ["identity", "transition", "cursor", "ROTATED", "--new-identity",
         "--new-name", "cursor.r2", "--new-alias", "c2@example.edu",
         "--agent", "ops", "--reason", "x"],
    )
    assert result.exit_code == 1
    assert "new-identity rotation is disabled" in _out(result).lower()
