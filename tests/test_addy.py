"""M6 addy.io AliasProvider: mocked HTTP, session facade, fail-closed policy."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from aliaster.addy_session import AddyConfig, AddySession
from aliaster.agent import AGENT_FORBIDDEN_FIELDS, assert_agent_payload
from aliaster.alias_provider import (
    ADDY_AVAILABLE,
    AddyIoAliasProvider,
    AliasCapability,
    AliasSpec,
    InternalAliasRef,
)
from aliaster.exceptions import AliasProviderError, UnsupportedAliasCapabilityError
from aliaster.slctl.exceptions import ConfigError, PolicyError

BASE = "https://app.addy.io"
ALIAS_ID = "50c9e585-e7f5-41c4-9016-9014c15454bc"
RECIPIENT_ID = "46eebc50-f7f8-46d7-beb9-c37f04c29a84"
MAILBOX = "forwarder@mailbox.example"
ALIAS_EMAIL = "shop@alias.example"


def _alias_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": ALIAS_ID,
        "local_part": "shop",
        "domain": "alias.example",
        "email": ALIAS_EMAIL,
        "active": True,
        "description": None,
        "recipients": [{"id": RECIPIENT_ID, "email": MAILBOX}],
    }
    payload.update(overrides)
    return payload


def _recipient_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": RECIPIENT_ID,
        "email": MAILBOX,
        "email_verified_at": "2019-10-01 09:00:00",
        "active": True,
    }
    payload.update(overrides)
    return payload


def _config(tmp_path: Path, **overrides: object) -> AddyConfig:
    kwargs: dict[str, object] = {
        "api_key": "addy-test-token-not-real",
        "base_url": BASE,
        "audit_log_path": tmp_path / "audit.log",
        "domain_allowlist": ("alias.example",),
    }
    kwargs.update(overrides)
    return AddyConfig(**kwargs)  # type: ignore[arg-type]


def _session(tmp_path: Path, **overrides: object) -> AddySession:
    return AddySession(_config(tmp_path, **overrides))


def _mock_empty_alias_search() -> None:
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200,
            json={"data": [], "meta": {"last_page": 1}},
        )
    )


@respx.mock
def test_create_alias_posts_custom_format_and_unique_recipient(tmp_path: Path) -> None:
    _mock_empty_alias_search()
    respx.get(f"{BASE}/api/v1/recipients").mock(
        return_value=httpx.Response(200, json={"data": [_recipient_payload()]})
    )
    create = respx.post(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    created = provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    assert created.public_address == ALIAS_EMAIL
    assert created.provider_alias_id == ALIAS_ID
    assert create.call_count == 1
    body = create.calls[0].request.read()
    assert b'"format":"custom"' in body
    assert b'"local_part":"shop"' in body
    assert RECIPIENT_ID.encode() in body
    with pytest.raises(RuntimeError, match="not Agent-visible"):
        created.to_agent_dict()


@respx.mock
def test_create_reuses_enabled_alias_with_matching_recipient(tmp_path: Path) -> None:
    listed = _alias_payload()
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200,
            json={"data": [listed], "meta": {"last_page": 1}},
        )
    )
    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": listed})
    )
    create = respx.post(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    created = provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    assert created.provider_alias_id == ALIAS_ID
    assert create.call_count == 0


@respx.mock
def test_create_refuses_disabled_existing_alias(tmp_path: Path) -> None:
    listed = _alias_payload(active=False)
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200, json={"data": [listed], "meta": {"last_page": 1}}
        )
    )
    create = respx.post(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    with pytest.raises(PolicyError, match="disabled"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0


@respx.mock
def test_create_refuses_recipient_mismatch(tmp_path: Path) -> None:
    listed = _alias_payload(recipients=[{"id": "other", "email": "other@mailbox.example"}])
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200, json={"data": [listed], "meta": {"last_page": 1}}
        )
    )
    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": listed})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    with pytest.raises(PolicyError, match="mailbox email"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )


@respx.mock
def test_create_never_uses_recipient_index_zero(tmp_path: Path) -> None:
    _mock_empty_alias_search()
    respx.get(f"{BASE}/api/v1/recipients").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    _recipient_payload(id="aaa", email="other@mailbox.example"),
                    _recipient_payload(),
                ]
            },
        )
    )
    create = respx.post(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    body = create.calls[0].request.read()
    assert RECIPIENT_ID.encode() in body
    assert b"aaa" not in body


@respx.mock
def test_empty_allowlist_deny_all(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path, domain_allowlist=()))
    with pytest.raises(PolicyError, match="allowlist"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "denied" in log
    assert "addy-test-token-not-real" not in log


@respx.mock
def test_disable_is_idempotent(tmp_path: Path) -> None:
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200, json={"data": [_alias_payload()], "meta": {"last_page": 1}}
        )
    )
    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload()})
    )
    deactivate = respx.delete(f"{BASE}/api/v1/active-aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(204)
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    provider.disable_alias(InternalAliasRef(public_address=ALIAS_EMAIL))
    assert deactivate.call_count == 1

    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload(active=False)})
    )
    provider.disable_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=ALIAS_ID)
    )
    assert deactivate.call_count == 1


@respx.mock
def test_enable_is_idempotent(tmp_path: Path) -> None:
    respx.get(f"{BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200, json={"data": [_alias_payload(active=False)], "meta": {"last_page": 1}}
        )
    )
    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload(active=False)})
    )
    activate = respx.post(f"{BASE}/api/v1/active-aliases").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload()})
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    provider.enable_alias(InternalAliasRef(public_address=ALIAS_EMAIL))
    assert activate.call_count == 1
    assert ALIAS_ID.encode() in activate.calls[0].request.read()

    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload(active=True)})
    )
    provider.enable_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=ALIAS_ID)
    )
    assert activate.call_count == 1


@respx.mock
def test_delete_alias(tmp_path: Path) -> None:
    respx.get(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(200, json={"data": _alias_payload()})
    )
    delete = respx.delete(f"{BASE}/api/v1/aliases/{ALIAS_ID}").mock(
        return_value=httpx.Response(204)
    )
    provider = AddyIoAliasProvider(_session(tmp_path))
    provider.delete_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=ALIAS_ID)
    )
    assert delete.call_count == 1


def test_bind_correspondent_capability_off() -> None:
    provider = AddyIoAliasProvider()
    assert AliasCapability.CORRESPONDENT_ADDRESS not in ADDY_AVAILABLE
    with pytest.raises(UnsupportedAliasCapabilityError):
        provider.bind_correspondent(
            InternalAliasRef(public_address=ALIAS_EMAIL), "support@shop.example"
        )


def test_missing_api_key_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ADDY_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="ADDY_API_KEY"):
        AddyConfig.from_env(dotenv_path=tmp_path / "missing.env")


def test_config_repr_hides_token(tmp_path: Path) -> None:
    config = _config(tmp_path)
    blob = repr(config)
    assert "addy-test-token-not-real" not in blob
    assert "***" in blob


def test_no_session_fail_closed() -> None:
    provider = AddyIoAliasProvider()
    with pytest.raises(AliasProviderError, match="AddySession"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )


def test_agent_payload_does_not_include_alias_id() -> None:
    ref = InternalAliasRef(
        public_address=ALIAS_EMAIL, provider_alias_id=ALIAS_ID, provider_selector="addy"
    )
    with pytest.raises(RuntimeError):
        ref.to_agent_dict()
    payload = {"identity": "shop", "state": "ACTIVE"}
    assert_agent_payload(payload)
    assert "alias_id" in AGENT_FORBIDDEN_FIELDS
