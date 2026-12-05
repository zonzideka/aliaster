"""Retention + admin-gated provider-side alias delete (lifecycle policy).

Covers policy.lifecycle parsing (fail-closed) and
``IdentityRegistry.delete_provider_alias`` / ``ensure_provider_delete_allowed``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from aliaster.agent import assert_agent_payload
from aliaster.alias_provider import ADDY_AVAILABLE, SIMPLELOGIN_AVAILABLE
from aliaster.cases import CaseStore
from aliaster.exceptions import (
    IdentityConfigError,
    IdentityNotFoundError,
    ProviderDeleteDeniedError,
    UnsupportedAliasCapabilityError,
)
from aliaster.identities import load_identities
from aliaster.lifecycle import STATE_CREATED, STATE_RETIRED
from aliaster.policy import (
    LifecycleConfig,
    ProviderDeleteConfig,
    RetentionConfig,
    parse_policy_config,
)

BASE_YAML = """
identities:
  shopping.amazon:
    alias: orders@example.edu
    mailbox: personal-gmail
    alias_provider: addy
    send_mode: read-only
    state: {state}
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
alias_providers:
  addy:
    driver: addy
policy:
  timezone: UTC
  grants:
    ops:
      - READ
  lifecycle:
    retention:
      min_days: 30
    provider_delete:
      enabled: {enabled}
      require_admin_grant: {admin_required}
      block_if_unreconciled: {block}
"""


def _mapping(
    tmp_path: Path,
    *,
    state: str = "CREATED",
    enabled: bool = True,
    admin_required: bool = True,
    block: bool = True,
):
    text = BASE_YAML.format(
        state=state,
        enabled=str(enabled).lower(),
        admin_required=str(admin_required).lower(),
        block=str(block).lower(),
    )
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return load_identities(path)


class DeletingAliasProvider:
    """Test double advertising DELETE_ALIAS (addy-like). Records deletes."""

    driver = "addy"

    def __init__(self, *, capabilities=ADDY_AVAILABLE) -> None:
        self.deleted: list[Any] = []
        self._caps = capabilities

    def capabilities(self, binding: Any | None = None):
        return self._caps

    def delete_alias(self, alias_ref: Any) -> None:
        self.deleted.append(alias_ref)


def _far_future_clock():
    moment = datetime.now(timezone.utc) + timedelta(days=31)
    return lambda: moment


# --- policy parsing -------------------------------------------------------


def test_lifecycle_defaults_are_fail_closed() -> None:
    cfg = parse_policy_config({"grants": {"ops": ["READ"]}}).lifecycle
    assert cfg == LifecycleConfig()
    assert cfg.retention == RetentionConfig(min_days=30, disable_on_retire=True)
    assert cfg.provider_delete == ProviderDeleteConfig(
        enabled=False,
        require_admin_grant=True,
        block_if_unreconciled=True,
        min_retention_elapsed=True,
    )


def test_lifecycle_parses_overrides() -> None:
    cfg = parse_policy_config(
        {
            "lifecycle": {
                "retention": {"min_days": 7, "disable_on_retire": False},
                "provider_delete": {
                    "enabled": True,
                    "require_admin_grant": False,
                    "block_if_unreconciled": False,
                    "min_retention_elapsed": False,
                },
            }
        }
    ).lifecycle
    assert cfg.retention == RetentionConfig(min_days=7, disable_on_retire=False)
    assert cfg.provider_delete.enabled is True
    assert cfg.provider_delete.require_admin_grant is False


@pytest.mark.parametrize(
    "raw",
    [
        {"lifecycle": {"unknown": 1}},
        {"lifecycle": {"retention": {"min_days": -1}}},
        {"lifecycle": {"retention": {"min_days": "soon"}}},
        {"lifecycle": {"provider_delete": {"enabled": "yes"}}},
        {"lifecycle": {"provider_delete": {"bogus": True}}},
        {"lifecycle": {"rotation": {"link_history": "maybe"}}},
    ],
)
def test_lifecycle_rejects_bad_config(raw: dict) -> None:
    with pytest.raises(IdentityConfigError):
        parse_policy_config(raw)


def test_rotation_new_identity_flag_parses() -> None:
    cfg = parse_policy_config(
        {"lifecycle": {"rotation": {"new_identity_on_rotate": True}}}
    ).lifecycle
    assert cfg.rotation.new_identity_on_rotate is True


# --- session-free preconditions ------------------------------------------


def test_precheck_denies_when_disabled(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="RETIRED", enabled=False)
    record = mapping.registry.resolve("shopping.amazon")
    with pytest.raises(ProviderDeleteDeniedError, match="disabled"):
        mapping.registry.ensure_provider_delete_allowed(record, admin=True)


def test_precheck_requires_admin_grant(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="RETIRED")
    record = mapping.registry.resolve("shopping.amazon")
    with pytest.raises(ProviderDeleteDeniedError, match="administrative grant"):
        mapping.registry.ensure_provider_delete_allowed(record, admin=False)


def test_precheck_requires_retired_state(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="CREATED")
    record = mapping.registry.resolve("shopping.amazon")
    with pytest.raises(ProviderDeleteDeniedError, match="RETIRED"):
        mapping.registry.ensure_provider_delete_allowed(record, admin=True)


def test_precheck_requires_delete_capability(tmp_path: Path) -> None:
    # SimpleLogin does not advertise DELETE_ALIAS: fail closed on capability.
    text = BASE_YAML.format(state="RETIRED", enabled="true", admin_required="true", block="true")
    text = text.replace("alias_provider: addy", "alias_provider: simplelogin-primary")
    text = text.replace("alias_providers:\n  addy:\n    driver: addy\n", "")
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    mapping = load_identities(path)
    record = mapping.registry.resolve("shopping.amazon")
    assert record.alias_provider not in (None, "addy")
    with pytest.raises(UnsupportedAliasCapabilityError):
        mapping.registry.ensure_provider_delete_allowed(record, admin=True)


# --- full delete operation ------------------------------------------------


def test_delete_requires_agent_and_reason(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="RETIRED")
    record = mapping.registry.resolve("shopping.amazon")
    provider = DeletingAliasProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(ProviderDeleteDeniedError, match="agent is required"):
            mapping.registry.delete_provider_alias(
                record.identity_id, agent="", reason="cleanup", store=store,
                alias_provider=provider, admin=True,
            )
        with pytest.raises(ProviderDeleteDeniedError, match="reason is required"):
            mapping.registry.delete_provider_alias(
                record.identity_id, agent="ops", reason="  ", store=store,
                alias_provider=provider, admin=True,
            )
    assert provider.deleted == []


def test_delete_blocked_until_retention_elapses(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="CREATED")
    record = mapping.registry.resolve("shopping.amazon")
    provider = DeletingAliasProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        mapping.registry.transition(
            record.identity_id, STATE_RETIRED, agent="ops", reason="abandon", store=store
        )
        # Just retired: window not elapsed (real clock).
        with pytest.raises(ProviderDeleteDeniedError, match="retention window"):
            mapping.registry.delete_provider_alias(
                record.identity_id, agent="ops", reason="cleanup", store=store,
                alias_provider=provider, admin=True,
            )
        assert provider.deleted == []
        # Same request once the window has elapsed succeeds.
        deleted = mapping.registry.delete_provider_alias(
            record.identity_id, agent="ops", reason="cleanup", store=store,
            alias_provider=provider, admin=True, clock=_far_future_clock(),
        )
        assert deleted.state == STATE_RETIRED
        assert [ref.public_address for ref in provider.deleted] == ["orders@example.edu"]
        events = store.list_identity_events(record.identity_id)
        assert events[-1].event_type == "provider_delete"
        assert events[-1].to_state == STATE_RETIRED
        assert events[-1].agent == "ops"
        assert events[-1].reason == "cleanup"


def test_delete_blocked_by_unreconciled_operation(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="CREATED")
    record = mapping.registry.resolve("shopping.amazon")
    provider = DeletingAliasProvider()
    with CaseStore(tmp_path / "cases.db") as store:
        mapping.bind_store(store)
        mapping.registry.transition(
            record.identity_id, STATE_RETIRED, agent="ops", reason="abandon", store=store
        )
        store.insert_operation(
            request_id="req-1",
            case_id="case-1",
            kind="send_mail",
            state="sending",
            agent="ops",
            outbound_message_id="<m@aliaster.invalid>",
            identity_id=record.identity_id,
        )
        with pytest.raises(ProviderDeleteDeniedError, match="unreconciled"):
            mapping.registry.delete_provider_alias(
                record.identity_id, agent="ops", reason="cleanup", store=store,
                alias_provider=provider, admin=True, clock=_far_future_clock(),
            )
        assert provider.deleted == []
        # Settling the operation (sent) unblocks the delete.
        store.transition_operation("req-1", "sent")
        mapping.registry.delete_provider_alias(
            record.identity_id, agent="ops", reason="cleanup", store=store,
            alias_provider=provider, admin=True, clock=_far_future_clock(),
        )
        assert len(provider.deleted) == 1


def test_delete_unknown_identity_fails_closed(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path, state="RETIRED")
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(IdentityNotFoundError):
            mapping.registry.delete_provider_alias(
                "idn:missing", agent="ops", reason="cleanup", store=store,
                alias_provider=DeletingAliasProvider(), admin=True,
            )


def test_provider_delete_denied_payload_is_agent_safe() -> None:
    payload = ProviderDeleteDeniedError("nope").to_agent_dict()
    assert payload["error"] == "provider_delete_denied"
    assert payload["policy_code"] == "deny_provider_delete"
    assert_agent_payload(payload)


# --- CLI ------------------------------------------------------------------

from typer.testing import CliRunner  # noqa: E402

from aliaster.slctl.cli import app  # noqa: E402

_runner = CliRunner()


def _cli_output(result) -> str:  # noqa: ANN001
    return f"{result.stdout}\n{result.stderr}"


def test_cli_identity_help_lists_delete_alias() -> None:
    identity_help = _runner.invoke(app, ["identity", "--help"])
    assert identity_help.exit_code == 0
    assert "delete-alias" in identity_help.stdout


def test_cli_delete_alias_requires_agent_and_reason(slctl_env: Path) -> None:
    missing = _runner.invoke(app, ["identity", "delete-alias", "cursor"])
    assert missing.exit_code != 0


def test_cli_delete_alias_disabled_fails_closed_without_session(slctl_env: Path) -> None:
    # slctl_env has no policy: section, so provider_delete is disabled. The
    # command must fail closed before opening any provider session.
    result = _runner.invoke(
        app,
        [
            "identity",
            "delete-alias",
            "cursor",
            "--agent",
            "ops",
            "--reason",
            "cleanup",
            "--admin",
        ],
    )
    assert result.exit_code == 1
    assert "disabled" in _cli_output(result).lower()
    blob = _cli_output(result).lower()
    assert "x@example.edu" not in blob
    assert "reverse_alias" not in blob
