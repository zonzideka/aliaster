"""M6 Cloudflare Email Routing AliasProvider: mocked HTTP, inbound-only."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from aliaster.agent import AGENT_FORBIDDEN_FIELDS, assert_agent_payload
from aliaster.alias_provider import (
    CLOUDFLARE_AVAILABLE,
    AliasCapability,
    AliasSpec,
    CloudflareEmailRoutingProvider,
    InternalAliasRef,
)
from aliaster.cloudflare_email_session import (
    CloudflareEmailConfig,
    CloudflareEmailSession,
)
from aliaster.exceptions import AliasProviderError, UnsupportedAliasCapabilityError
from aliaster.slctl.exceptions import ConfigError, PolicyError

BASE = "https://api.cloudflare.com/client/v4"
ZONE = "zone-test-not-a-real-id"
ACCOUNT = "account-test-not-a-real-id"
RULE_ID = "a7e6fb77503c41d8a7f3113c6918f10c"
ALIAS_EMAIL = "shop@alias.example"
MAILBOX = "forwarder@mailbox.example"
# Official Cloudflare Address.verified example (date-time, not boolean).
# https://developers.cloudflare.com/api/resources/email_routing/subresources/addresses/
CF_VERIFIED_AT = "2014-01-02T02:20:00Z"
_MISSING = object()
_NON_RFC3339_VERIFIED = (
    _MISSING,
    None,
    "",
    True,
    False,
    "not-a-timestamp",
    "2014-01-02",
    "2014-01-02T02:20:00",
    "2014-W01-4T02:20:00+00:00",
    "20140102T022000+0000",
    "2014-01-02 02:20:00Z",
)
_NON_RFC3339_IDS = (
    "missing",
    "null",
    "empty",
    "boolean_true",
    "boolean_false",
    "invalid_string",
    "date_only",
    "naive_no_offset",
    "week_date",
    "compact",
    "space_separator",
)


def _rule(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": RULE_ID,
        "name": "mail-identity shop",
        "enabled": True,
        "matchers": [{"type": "literal", "field": "to", "value": ALIAS_EMAIL}],
        "actions": [{"type": "forward", "value": [MAILBOX]}],
    }
    payload.update(overrides)
    return payload


def _destination(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": "dest-1",
        "email": MAILBOX,
        "verified": CF_VERIFIED_AT,
    }
    payload.update(overrides)
    return payload


def _destination_with_verified(verified: object) -> dict[str, object]:
    dest = _destination()
    if verified is _MISSING:
        dest.pop("verified", None)
    else:
        dest["verified"] = verified
    return dest


def _cf_ok(result: object, *, total: int | None = None) -> httpx.Response:
    body: dict[str, object] = {"success": True, "result": result, "errors": [], "messages": []}
    if total is not None:
        body["result_info"] = {
            "page": 1,
            "per_page": 50,
            "count": total,
            "total_count": total,
        }
    return httpx.Response(200, json=body)


def _config(tmp_path: Path, **overrides: object) -> CloudflareEmailConfig:
    kwargs: dict[str, object] = {
        "api_token": "cf-test-token-not-real",
        "zone_id": ZONE,
        "account_id": ACCOUNT,
        "base_url": BASE,
        "audit_log_path": tmp_path / "audit.log",
        "domain_allowlist": ("alias.example",),
    }
    kwargs.update(overrides)
    return CloudflareEmailConfig(**kwargs)  # type: ignore[arg-type]


def _session(tmp_path: Path, **overrides: object) -> CloudflareEmailSession:
    return CloudflareEmailSession(_config(tmp_path, **overrides))


@respx.mock
def test_create_rule_forwards_to_verified_destination(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([], total=0)
    )
    respx.get(f"{BASE}/accounts/{ACCOUNT}/email/routing/addresses").mock(
        return_value=_cf_ok([_destination()], total=1)
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    created = provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    assert created.public_address == ALIAS_EMAIL
    assert created.provider_alias_id == RULE_ID
    assert create.call_count == 1
    body = create.calls[0].request.read()
    assert b'"type":"forward"' in body
    assert MAILBOX.encode() in body
    assert ALIAS_EMAIL.encode() in body
    with pytest.raises(RuntimeError, match="not Agent-visible"):
        created.to_agent_dict()


def test_destination_verified_rfc3339_timestamp_only() -> None:
    """Address.verified is a strict RFC3339 date-time; ISO-like extras are not verified."""
    from aliaster.cloudflare_email_session import _destination_verified

    assert _destination_verified(CF_VERIFIED_AT) is True
    assert _destination_verified("2014-01-02T02:20:00+00:00") is True
    assert _destination_verified("2014-01-02T02:20:00-05:00") is True
    assert _destination_verified("2014-01-02T02:20:00.123Z") is True
    assert _destination_verified(None) is False
    assert _destination_verified("") is False
    assert _destination_verified(True) is False
    assert _destination_verified(False) is False
    assert _destination_verified("not-a-timestamp") is False
    assert _destination_verified("2014-01-02") is False
    assert _destination_verified("2014-01-02T02:20:00") is False
    assert _destination_verified("2014-W01-4T02:20:00+00:00") is False
    assert _destination_verified("20140102T022000+0000") is False
    assert _destination_verified("2014-01-02 02:20:00Z") is False


@pytest.mark.parametrize(
    "verified",
    [
        CF_VERIFIED_AT,
        "2014-01-02T02:20:00+00:00",
        "2014-01-02T02:20:00-05:00",
        "2014-01-02T02:20:00.123Z",
    ],
    ids=["zulu", "offset_zero", "offset_minutes", "fractional"],
)
def test_destination_for_create_accepts_rfc3339_verified(verified: str) -> None:
    from aliaster.cloudflare_email_session import _destination_for_create

    selected = _destination_for_create(
        [_destination_with_verified(verified)],
        mailbox_email=MAILBOX,
    )
    assert selected == MAILBOX


@pytest.mark.parametrize("verified", _NON_RFC3339_VERIFIED, ids=_NON_RFC3339_IDS)
def test_destination_for_create_fail_closed_non_timestamp(verified: object) -> None:
    from aliaster.cloudflare_email_session import _destination_for_create

    with pytest.raises(PolicyError, match="mailbox email"):
        _destination_for_create(
            [_destination_with_verified(verified)],
            mailbox_email=MAILBOX,
        )


@respx.mock
def test_create_rule_forwards_when_verified_is_rfc3339_string(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([], total=0)
    )
    respx.get(f"{BASE}/accounts/{ACCOUNT}/email/routing/addresses").mock(
        return_value=_cf_ok(
            [
                {
                    "id": "dest-1",
                    "email": MAILBOX,
                    "verified": CF_VERIFIED_AT,
                }
            ],
            total=1,
        )
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    created = provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    assert created.public_address == ALIAS_EMAIL
    assert create.call_count == 1
    body = create.calls[0].request.read()
    assert MAILBOX.encode() in body


@pytest.mark.parametrize("verified", _NON_RFC3339_VERIFIED, ids=_NON_RFC3339_IDS)
@respx.mock
def test_create_refuses_non_rfc3339_verified(tmp_path: Path, verified: object) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([], total=0)
    )
    respx.get(f"{BASE}/accounts/{ACCOUNT}/email/routing/addresses").mock(
        return_value=_cf_ok([_destination_with_verified(verified)], total=1)
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    with pytest.raises(PolicyError, match="mailbox email"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0


@respx.mock
def test_create_reuses_enabled_matching_rule(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([_rule()], total=1)
    )
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule())
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    created = provider.create_alias(
        AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
    )
    assert created.provider_alias_id == RULE_ID
    assert create.call_count == 0


@respx.mock
def test_create_refuses_disabled_existing_rule(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([_rule(enabled=False)], total=1)
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    with pytest.raises(PolicyError, match="disabled"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0


@respx.mock
def test_create_refuses_unverified_or_mismatched_destination(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([], total=0)
    )
    respx.get(f"{BASE}/accounts/{ACCOUNT}/email/routing/addresses").mock(
        return_value=_cf_ok(
            [
                _destination(verified=None),
                _destination(
                    id="dest-2",
                    email="other@mailbox.example",
                    verified=CF_VERIFIED_AT,
                ),
            ],
            total=2,
        )
    )
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    with pytest.raises(PolicyError, match="mailbox email"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0


@respx.mock
def test_empty_allowlist_deny_all(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path, domain_allowlist=()))
    with pytest.raises(PolicyError, match="allowlist"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )
    assert create.call_count == 0
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "denied" in log
    assert "cf-test-token-not-real" not in log
    assert ZONE not in log


@respx.mock
def test_disable_puts_enabled_false_and_is_idempotent(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([_rule()], total=1)
    )
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule())
    )
    update = respx.put(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule(enabled=False))
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    provider.disable_alias(InternalAliasRef(public_address=ALIAS_EMAIL))
    assert update.call_count == 1
    body = update.calls[0].request.read()
    assert b'"enabled":false' in body

    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule(enabled=False))
    )
    provider.disable_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=RULE_ID)
    )
    assert update.call_count == 1


@respx.mock
def test_enable_puts_enabled_true_and_is_idempotent(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules").mock(
        return_value=_cf_ok([_rule(enabled=False)], total=1)
    )
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule(enabled=False))
    )
    update = respx.put(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule(enabled=True))
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    provider.enable_alias(InternalAliasRef(public_address=ALIAS_EMAIL))
    assert update.call_count == 1
    body = update.calls[0].request.read()
    assert b'"enabled":true' in body

    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule(enabled=True))
    )
    provider.enable_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=RULE_ID)
    )
    assert update.call_count == 1


@respx.mock
def test_delete_rule(tmp_path: Path) -> None:
    respx.get(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule())
    )
    delete = respx.delete(f"{BASE}/zones/{ZONE}/email/routing/rules/{RULE_ID}").mock(
        return_value=_cf_ok(_rule())
    )
    provider = CloudflareEmailRoutingProvider(_session(tmp_path))
    provider.delete_alias(
        InternalAliasRef(public_address=ALIAS_EMAIL, provider_alias_id=RULE_ID)
    )
    assert delete.call_count == 1


def test_bind_correspondent_capability_off() -> None:
    provider = CloudflareEmailRoutingProvider()
    assert AliasCapability.CORRESPONDENT_ADDRESS not in CLOUDFLARE_AVAILABLE
    assert AliasCapability.REPLY_AS_ALIAS not in CLOUDFLARE_AVAILABLE
    with pytest.raises(UnsupportedAliasCapabilityError):
        provider.bind_correspondent(
            InternalAliasRef(public_address=ALIAS_EMAIL), "support@shop.example"
        )


def test_missing_creds_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.delenv("CLOUDFLARE_ZONE_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    with pytest.raises(ConfigError, match="CLOUDFLARE_API_TOKEN"):
        CloudflareEmailConfig.from_env(dotenv_path=tmp_path / "missing.env")
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "cf-test-token-not-real")
    with pytest.raises(ConfigError, match="CLOUDFLARE_ZONE_ID"):
        CloudflareEmailConfig.from_env(dotenv_path=tmp_path / "missing.env")
    monkeypatch.setenv("CLOUDFLARE_ZONE_ID", ZONE)
    with pytest.raises(ConfigError, match="CLOUDFLARE_ACCOUNT_ID"):
        CloudflareEmailConfig.from_env(dotenv_path=tmp_path / "missing.env")


def test_config_repr_hides_secrets(tmp_path: Path) -> None:
    blob = repr(_config(tmp_path))
    assert "cf-test-token-not-real" not in blob
    assert ZONE not in blob
    assert ACCOUNT not in blob
    assert "***" in blob


def test_no_session_fail_closed() -> None:
    provider = CloudflareEmailRoutingProvider()
    with pytest.raises(AliasProviderError, match="CloudflareEmailSession"):
        provider.create_alias(
            AliasSpec(local_part="shop", domain="alias.example", mailbox_email=MAILBOX)
        )


def test_agent_forbidden_fields_cover_vendor_selectors() -> None:
    payload = {"identity": "shop", "state": "ACTIVE"}
    assert_agent_payload(payload)
    for key in ("alias_id", "vendor_id", "provider_ref", "transport_address"):
        assert key in AGENT_FORBIDDEN_FIELDS
