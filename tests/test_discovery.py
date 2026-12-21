"""Slice 3: provider discovery behind session facades."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from aliaster.addy_session import AddyConfig, AddySession
from aliaster.agent import MAIL_MCP_TOOLS
from aliaster.cloudflare_email_session import CloudflareEmailConfig, CloudflareEmailSession
from aliaster.discovery import (
    DISCOVERY_FORBIDDEN_FIELDS,
    FetchedPage,
    collect_pages,
    discover_alias_provider,
    forbidden_fields_at,
    open_discovery_session,
)
from aliaster.mail_contract import list_mail_tools
from aliaster.slctl.cli import app
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import PolicyError
from aliaster.slctl.session import SlctlSession
from aliaster.template import TemplateOrchestrator, TemplateState
from tests.helpers import sample_alias
from tests.test_template_orchestrator import TEST_PIN, _deployed
from tests.test_template_slice2 import CANARY_SECRET, _bind

_runner = CliRunner()

SL_BASE = "https://app.simplelogin.io"
ADDY_BASE = "https://app.addy.io"
CF_BASE = "https://api.cloudflare.com/client/v4"
CF_VERIFIED = "2014-01-02T02:20:00Z"
SRC = Path(__file__).resolve().parents[1] / "src"


def _assert_public(payload: dict) -> None:
    hits = forbidden_fields_at(payload)
    assert hits == [], hits
    blob = json.dumps(payload)
    for needle in (
        "signed_suffix",
        "reverse_alias",
        "alias_id",
        "mailbox_id",
        "zone_id",
        "account_id",
        "recipient_id",
        CANARY_SECRET,
        "cf-test-token-not-real",
        "addy-test-token-not-real",
        "test-api-key-not-real",
    ):
        assert needle not in blob


def _assert_persisted(payload: dict) -> None:
    """Answers/config: same forbidden keys except vault binding *names*."""
    hits = forbidden_fields_at(payload)
    allowed_vault = {
        h
        for h in hits
        if h.startswith("$.vault_bindings.")
        and h.split(".")[-1]
        in {"SIMPLELOGIN_API_KEY", "ADDY_API_KEY", "CLOUDFLARE_API_TOKEN"}
    }
    remaining = [h for h in hits if h not in allowed_vault]
    assert remaining == [], remaining
    blob = json.dumps(payload)
    for needle in (CANARY_SECRET, "reverse_alias", "signed_suffix"):
        assert needle not in blob


def _sl_session(tmp_path: Path) -> SlctlSession:
    return SlctlSession(
        Config(
            api_key="test-api-key-not-real",
            base_url=SL_BASE,
            audit_log_path=tmp_path / "audit.log",
        ),
        discovery=True,
    )


def _addy_session(tmp_path: Path) -> AddySession:
    return AddySession(
        AddyConfig(
            api_key="addy-test-token-not-real",
            base_url=ADDY_BASE,
            audit_log_path=tmp_path / "audit.log",
        ),
        discovery=True,
    )


def _cf_session(tmp_path: Path, **overrides: object) -> CloudflareEmailSession:
    kwargs: dict[str, object] = {
        "api_token": "cf-test-token-not-real",
        "base_url": CF_BASE,
        "audit_log_path": tmp_path / "audit.log",
        "discovery_bootstrap": True,
        "readonly": True,
        "domain_allowlist": (),
    }
    kwargs.update(overrides)
    return CloudflareEmailSession(CloudflareEmailConfig(**kwargs), discovery=True)  # type: ignore[arg-type]


def _cf_page(items: list, *, page: int = 1, total: int | None = None, per: int = 50) -> dict:
    count = total if total is not None else len(items)
    total_pages = max(1, (count + per - 1) // per) if count else 1
    return {
        "success": True,
        "result": items,
        "result_info": {
            "page": page,
            "per_page": per,
            "total_count": count,
            "total_pages": total_pages,
        },
    }


def test_collect_pages_malformed_and_truncated_are_incomplete() -> None:
    def malformed(_page: int) -> FetchedPage:
        return FetchedPage(items=[{"ok": True}], page=1, last_page=None, malformed=True)

    walk = collect_pages(malformed, first_page=1, require_last_page=True)
    assert walk.complete is False
    assert "malformed_pagination" in walk.warnings

    def truncated(page: int) -> FetchedPage:
        if page == 1:
            return FetchedPage(items=[{"n": 1}], page=1, last_page=3, malformed=False)
        return FetchedPage(items=[], page=2, last_page=3, malformed=False)

    walk = collect_pages(truncated, first_page=1, require_last_page=True)
    assert walk.complete is False
    assert "pagination_truncated" in walk.warnings

    def missing_meta(page: int) -> FetchedPage:
        return FetchedPage(items=[{"n": 1}], page=page, last_page=None, malformed=False)

    walk = collect_pages(missing_meta, first_page=1, require_last_page=True)
    assert walk.complete is False
    assert "malformed_pagination" in walk.warnings


def test_forbidden_field_walker_nested() -> None:
    payload = {
        "ok": True,
        "nested": [{"address": "a@b.example", "secret": {"alias_id": 1}}],
    }
    hits = forbidden_fields_at(payload)
    assert any(h.endswith(".alias_id") for h in hits)
    assert any(".secret" in h or h.endswith(".secret") for h in hits)


def _mock_sl_happy(
    *,
    mailboxes: list[dict] | None = None,
    aliases: list[dict] | None = None,
    suffixes: list[dict] | None = None,
    mailbox_list: list[dict] | None = None,
) -> None:
    boxes = mailboxes if mailboxes is not None else [
        {"id": 1, "email": "owner@example.net", "verified": True}
    ]
    suff = suffixes if suffixes is not None else [
        {"suffix": "@aliases.example", "signed_suffix": "MUST-NOT-LEAK.sig"}
    ]
    respx.get(f"{SL_BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200, json={"suffixes": suff, "mailboxes": boxes}
        )
    )
    listed = aliases if aliases is not None else [
        sample_alias(
            id=1,
            email="shop@aliases.example",
            enabled=True,
            mailboxes=[{"id": 1, "email": "owner@example.net"}],
        )
    ]
    respx.get(f"{SL_BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": listed})
    )
    for item in listed:
        respx.get(f"{SL_BASE}/api/aliases/{item['id']}").mock(
            return_value=httpx.Response(200, json=item)
        )
    respx.get(f"{SL_BASE}/api/mailboxes").mock(
        return_value=httpx.Response(
            200,
            json={"mailboxes": mailbox_list if mailbox_list is not None else boxes},
        )
    )


@respx.mock
def test_simplelogin_one_usable(tmp_path: Path) -> None:
    _mock_sl_happy()
    doc = _sl_session(tmp_path).discover().to_dict()
    _assert_public(doc)
    assert doc["provider"] == "simplelogin"
    assert doc["complete"] is True
    assert doc["setup_blocked"] is False
    assert doc["free_text_destination"] is False
    assert "FORWARD_INBOUND" in doc["capabilities"]
    assert doc["domains"][0]["domain"] == "aliases.example"
    assert doc["aliases"][0]["address"] == "shop@aliases.example"
    assert doc["aliases"][0]["destination_addresses"] == ["owner@example.net"]
    dest = doc["destinations"][0]
    assert dest["address"] == "owner@example.net"
    assert dest["usable"] is True
    assert dest["bound_aliases"] == ["shop@aliases.example"]
    assert "MUST-NOT-LEAK" not in json.dumps(doc)


@respx.mock
def test_simplelogin_zero_destinations_blocks_setup(tmp_path: Path) -> None:
    _mock_sl_happy(mailboxes=[], aliases=[], mailbox_list=[])
    doc = _sl_session(tmp_path).discover().to_dict()
    _assert_public(doc)
    assert doc["complete"] is True
    assert doc["setup_blocked"] is True
    assert doc["setup_block_code"] == "no_usable_destinations"
    assert doc["next_action"] == "rediscover"
    assert doc["free_text_destination"] is False
    assert "Free-text" in doc["message"]
    assert doc["usable_destination_count"] == 0


@respx.mock
def test_simplelogin_unverified_mailbox_not_selectable(tmp_path: Path) -> None:
    box = {"id": 1, "email": "owner@example.net", "verified": False}
    _mock_sl_happy(mailboxes=[box], mailbox_list=[box], aliases=[])
    doc = _sl_session(tmp_path).discover().to_dict()
    dest = doc["destinations"][0]
    assert dest["usable"] is False
    assert dest["unavailable_reason"] == "unverified"
    assert doc["setup_blocked"] is True


@respx.mock
def test_simplelogin_duplicate_and_many(tmp_path: Path) -> None:
    boxes = [
        {"id": 1, "email": "Owner@example.net", "verified": True},
        {"id": 2, "email": "owner@example.net", "verified": True},
        {"id": 3, "email": "other@example.net", "verified": True},
    ]
    aliases = [
        sample_alias(id=1, email="a@aliases.example", mailboxes=[{"email": "owner@example.net"}]),
        sample_alias(id=2, email="A@aliases.example", mailboxes=[{"email": "owner@example.net"}]),
        sample_alias(id=3, email="b@aliases.example", mailboxes=[{"email": "other@example.net"}]),
    ]
    _mock_sl_happy(mailboxes=boxes, mailbox_list=boxes, aliases=aliases)
    doc = _sl_session(tmp_path).discover().to_dict()
    addrs = [item["address"] for item in doc["destinations"]]
    assert addrs.count("owner@example.net") == 1
    assert "duplicate_address" in doc["warnings"]
    assert {item["address"] for item in doc["aliases"]} == {
        "a@aliases.example",
        "b@aliases.example",
    }


@respx.mock
def test_simplelogin_unauthorized_and_rate_limited(tmp_path: Path) -> None:
    respx.get(f"{SL_BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(401, json={"error": "nope"})
    )
    doc = _sl_session(tmp_path).discover().to_dict()
    _assert_public(doc)
    assert doc["complete"] is False
    assert "unauthorized" in doc["warnings"]
    assert doc["setup_blocked"] is False

    respx.get(f"{SL_BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(429, json={"error": "slow"})
    )
    doc = _sl_session(tmp_path).discover().to_dict()
    assert "rate_limited" in doc["warnings"]
    assert doc["complete"] is False


@respx.mock
def test_simplelogin_multi_page_aliases(tmp_path: Path) -> None:
    from aliaster.slctl._client import PAGE_SIZE

    page0 = [
        sample_alias(id=i, email=f"a{i}@aliases.example")
        for i in range(PAGE_SIZE)
    ]
    page1 = [sample_alias(id=20, email="a20@aliases.example")]

    def aliases_side_effect(request: httpx.Request) -> httpx.Response:
        page_id = int(request.url.params.get("page_id", "0"))
        if page_id == 0:
            return httpx.Response(200, json={"aliases": page0})
        if page_id == 1:
            return httpx.Response(200, json={"aliases": page1})
        return httpx.Response(200, json={"aliases": []})

    respx.get(f"{SL_BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [{"suffix": "@aliases.example"}],
                "mailboxes": [{"id": 1, "email": "owner@example.net", "verified": True}],
            },
        )
    )
    respx.get(f"{SL_BASE}/api/v2/aliases").mock(side_effect=aliases_side_effect)
    for item in page0 + page1:
        respx.get(f"{SL_BASE}/api/aliases/{item['id']}").mock(
            return_value=httpx.Response(200, json=item)
        )
    respx.get(f"{SL_BASE}/api/mailboxes").mock(
        return_value=httpx.Response(
            200, json={"mailboxes": [{"id": 1, "email": "owner@example.net", "verified": True}]}
        )
    )
    doc = _sl_session(tmp_path).discover().to_dict()
    assert doc["complete"] is True
    assert len(doc["aliases"]) == PAGE_SIZE + 1


@respx.mock
def test_simplelogin_write_denied_during_discovery(tmp_path: Path) -> None:
    create = respx.post(f"{SL_BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(201, json={"email": "x@aliases.example"})
    )
    session = _sl_session(tmp_path)
    assert session.config.readonly is True
    assert session.config.domain_allowlist == ()
    with pytest.raises(PolicyError, match="readonly"):
        session.create_alias("x@aliases.example", mailbox_email="owner@example.net")
    assert create.call_count == 0


def _mock_addy(
    *,
    recipients: list[dict] | None = None,
    aliases: list[dict] | None = None,
    domains: list[dict] | None = None,
    last_page: int = 1,
    recipients_pages: list[list[dict]] | None = None,
) -> None:
    recs = recipients if recipients is not None else [
        {
            "id": "rec-1",
            "email": "owner@example.net",
            "email_verified_at": "2019-10-01 09:00:00",
            "active": True,
        }
    ]
    als = aliases if aliases is not None else [
        {
            "id": "al-1",
            "email": "shop@alias.example",
            "active": True,
            "recipients": [{"id": "rec-1", "email": "owner@example.net"}],
        }
    ]
    doms = domains if domains is not None else [
        {"id": "dom-1", "domain": "alias.example", "active": True, "domain_verified_at": "2019-01-01"}
    ]
    if recipients_pages is None:
        respx.get(f"{ADDY_BASE}/api/v1/recipients").mock(
            return_value=httpx.Response(
                200, json={"data": recs, "meta": {"last_page": last_page}}
            )
        )
    else:
        def rec_side_effect(request: httpx.Request) -> httpx.Response:
            page = int(request.url.params.get("page[number]", "1"))
            idx = page - 1
            batch = recipients_pages[idx] if 0 <= idx < len(recipients_pages) else []
            return httpx.Response(
                200,
                json={"data": batch, "meta": {"last_page": len(recipients_pages)}},
            )

        respx.get(f"{ADDY_BASE}/api/v1/recipients").mock(side_effect=rec_side_effect)
    respx.get(f"{ADDY_BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(
            200, json={"data": als, "meta": {"last_page": 1}}
        )
    )
    respx.get(f"{ADDY_BASE}/api/v1/domains").mock(
        return_value=httpx.Response(
            200, json={"data": doms, "meta": {"last_page": 1}}
        )
    )
    for item in als:
        respx.get(f"{ADDY_BASE}/api/v1/aliases/{item['id']}").mock(
            return_value=httpx.Response(200, json={"data": item})
        )


@respx.mock
def test_addy_paginated_recipients_and_unverified(tmp_path: Path) -> None:
    page1 = [
        {
            "id": "r1",
            "email": "one@example.net",
            "email_verified_at": "2019-01-01",
            "active": True,
        }
    ]
    page2 = [
        {
            "id": "r2",
            "email": "two@example.net",
            "email_verified_at": None,
            "active": True,
        }
    ]
    _mock_addy(
        recipients_pages=[page1, page2],
        aliases=[
            {
                "id": "al-1",
                "email": "shop@alias.example",
                "active": True,
                "recipients": [{"email": "one@example.net"}],
            }
        ],
    )
    doc = _addy_session(tmp_path).discover().to_dict()
    _assert_public(doc)
    assert doc["complete"] is True
    by_addr = {item["address"]: item for item in doc["destinations"]}
    assert by_addr["one@example.net"]["usable"] is True
    assert by_addr["two@example.net"]["usable"] is False
    assert by_addr["two@example.net"]["unavailable_reason"] == "unverified"
    assert by_addr["one@example.net"]["bound_aliases"] == ["shop@alias.example"]


@respx.mock
def test_addy_malformed_pagination_incomplete(tmp_path: Path) -> None:
    respx.get(f"{ADDY_BASE}/api/v1/recipients").mock(
        return_value=httpx.Response(200, json={"data": [], "meta": {}})
    )
    respx.get(f"{ADDY_BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(200, json={"data": [], "meta": {"last_page": 1}})
    )
    respx.get(f"{ADDY_BASE}/api/v1/domains").mock(
        return_value=httpx.Response(200, json={"data": [], "meta": {"last_page": 1}})
    )
    doc = _addy_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "malformed_pagination" in doc["warnings"]


@respx.mock
def test_addy_unauthorized(tmp_path: Path) -> None:
    respx.get(f"{ADDY_BASE}/api/v1/recipients").mock(
        return_value=httpx.Response(401, json={"message": "nope"})
    )
    doc = _addy_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "unauthorized" in doc["warnings"]


@respx.mock
def test_addy_write_denied_during_discovery(tmp_path: Path) -> None:
    create = respx.post(f"{ADDY_BASE}/api/v1/aliases").mock(
        return_value=httpx.Response(201, json={"data": {}})
    )
    with pytest.raises(PolicyError, match="readonly"):
        _addy_session(tmp_path).create_alias(
            "shop@alias.example", mailbox_email="owner@example.net"
        )
    assert create.call_count == 0


def _mock_cf(
    *,
    accounts: list[dict] | None = None,
    zones: list[dict] | None = None,
    destinations: list[dict] | None = None,
    rules: list[dict] | None = None,
    routing_enabled: bool = True,
    dest_pages: list[list[dict]] | None = None,
    accounts_status: int = 200,
    zones_status: int = 200,
) -> None:
    acc = accounts if accounts is not None else [{"id": "acc-internal", "name": "acct"}]
    zns = zones if zones is not None else [
        {"id": "zone-internal", "name": "alias.example", "account": {"id": "acc-internal"}}
    ]
    dests = destinations if destinations is not None else [
        {"id": "dest-internal", "email": "owner@example.net", "verified": CF_VERIFIED}
    ]
    rls = rules if rules is not None else [
        {
            "id": "rule-internal",
            "enabled": True,
            "matchers": [{"type": "literal", "field": "to", "value": "shop@alias.example"}],
            "actions": [{"type": "forward", "value": ["owner@example.net"]}],
        }
    ]
    if accounts_status != 200:
        respx.get(f"{CF_BASE}/accounts").mock(
            return_value=httpx.Response(accounts_status, json={"success": False, "errors": [{"message": "nope"}]})
        )
    else:
        respx.get(f"{CF_BASE}/accounts").mock(
            return_value=httpx.Response(200, json=_cf_page(acc))
        )
    if zones_status != 200:
        respx.get(f"{CF_BASE}/zones").mock(
            return_value=httpx.Response(zones_status, json={"success": False, "errors": [{"message": "nope"}]})
        )
    else:
        respx.get(f"{CF_BASE}/zones").mock(
            return_value=httpx.Response(200, json=_cf_page(zns))
        )
    if dest_pages is None:
        respx.get(f"{CF_BASE}/accounts/acc-internal/email/routing/addresses").mock(
            return_value=httpx.Response(200, json=_cf_page(dests))
        )
    else:
        def dest_side_effect(request: httpx.Request) -> httpx.Response:
            page = int(request.url.params.get("page", "1"))
            idx = page - 1
            batch = dest_pages[idx] if 0 <= idx < len(dest_pages) else []
            total = sum(len(p) for p in dest_pages)
            return httpx.Response(
                200, json=_cf_page(batch, page=page, total=total, per=1)
            )

        respx.get(f"{CF_BASE}/accounts/acc-internal/email/routing/addresses").mock(
            side_effect=dest_side_effect
        )
    respx.get(f"{CF_BASE}/zones/zone-internal/email/routing").mock(
        return_value=httpx.Response(
            200,
            json={"success": True, "result": {"name": "alias.example", "enabled": routing_enabled}},
        )
    )
    respx.get(f"{CF_BASE}/zones/zone-internal/email/routing/rules").mock(
        return_value=httpx.Response(200, json=_cf_page(rls))
    )


@respx.mock
def test_cloudflare_token_only_bootstrap(tmp_path: Path) -> None:
    _mock_cf()
    session = _cf_session(tmp_path)  # no zone/account ids
    assert session.config.zone_id == ""
    assert session.config.account_id == ""
    doc = session.discover().to_dict()
    _assert_public(doc)
    assert doc["provider"] == "cloudflare"
    assert doc["complete"] is True
    assert doc["domains"][0]["domain"] == "alias.example"
    assert doc["aliases"][0]["address"] == "shop@alias.example"
    dest = [item for item in doc["destinations"] if item["address"] == "owner@example.net"][0]
    assert dest["usable"] is True
    assert dest["bound_aliases"] == ["shop@alias.example"]
    blob = json.dumps(doc)
    assert "acc-internal" not in blob
    assert "zone-internal" not in blob
    assert "dest-internal" not in blob
    assert "rule-internal" not in blob


@respx.mock
def test_cloudflare_unverified_and_disabled_rule(tmp_path: Path) -> None:
    _mock_cf(
        destinations=[
            {"id": "d1", "email": "owner@example.net", "verified": None},
            {"id": "d2", "email": "ok@example.net", "verified": CF_VERIFIED},
        ],
        rules=[
            {
                "id": "r1",
                "enabled": False,
                "matchers": [{"type": "literal", "field": "to", "value": "off@alias.example"}],
                "actions": [{"type": "forward", "value": ["ok@example.net"]}],
            }
        ],
    )
    doc = _cf_session(tmp_path).discover().to_dict()
    by_dest = {item["address"]: item for item in doc["destinations"]}
    assert by_dest["owner@example.net"]["usable"] is False
    assert by_dest["ok@example.net"]["usable"] is True
    alias = doc["aliases"][0]
    assert alias["enabled"] is False
    assert alias["destination_addresses"] == ["ok@example.net"]


@respx.mock
def test_cloudflare_paginated_destinations(tmp_path: Path) -> None:
    _mock_cf(
        dest_pages=[
            [{"id": "d1", "email": "one@example.net", "verified": CF_VERIFIED}],
            [{"id": "d2", "email": "two@example.net", "verified": CF_VERIFIED}],
        ]
    )
    doc = _cf_session(tmp_path).discover().to_dict()
    assert {item["address"] for item in doc["destinations"]} >= {
        "one@example.net",
        "two@example.net",
    }
    assert doc["complete"] is True


@respx.mock
def test_cloudflare_enumeration_unauthorized_fail_closed(tmp_path: Path) -> None:
    _mock_cf(accounts_status=403, zones_status=403)
    doc = _cf_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "unauthorized" in doc["warnings"]
    assert doc["domains"] == []
    assert "CLOUDFLARE_ZONE_ID" not in json.dumps(doc)


@respx.mock
def test_cloudflare_enumeration_fallback_to_existing_env_selectors(tmp_path: Path) -> None:
    respx.get(f"{CF_BASE}/accounts").mock(
        return_value=httpx.Response(403, json={"success": False, "errors": [{"message": "nope"}]})
    )
    respx.get(f"{CF_BASE}/zones").mock(
        return_value=httpx.Response(403, json={"success": False, "errors": [{"message": "nope"}]})
    )
    respx.get(f"{CF_BASE}/accounts/acc-internal/email/routing/addresses").mock(
        return_value=httpx.Response(
            200,
            json=_cf_page(
                [{"id": "d1", "email": "owner@example.net", "verified": CF_VERIFIED}]
            ),
        )
    )
    respx.get(f"{CF_BASE}/zones/zone-internal/email/routing").mock(
        return_value=httpx.Response(
            200, json={"success": True, "result": {"name": "alias.example", "enabled": True}}
        )
    )
    respx.get(f"{CF_BASE}/zones/zone-internal/email/routing/rules").mock(
        return_value=httpx.Response(200, json=_cf_page([]))
    )
    session = _cf_session(tmp_path, account_id="acc-internal", zone_id="zone-internal")
    doc = session.discover().to_dict()
    _assert_public(doc)
    assert "cloudflare_enumeration_unavailable" in doc["warnings"]
    assert doc["complete"] is False
    assert any(item["address"] == "owner@example.net" for item in doc["destinations"])
    assert "acc-internal" not in json.dumps(doc)


@respx.mock
def test_cloudflare_malformed_pagination(tmp_path: Path) -> None:
    respx.get(f"{CF_BASE}/accounts").mock(
        return_value=httpx.Response(
            200, json={"success": True, "result": [], "result_info": "bogus"}
        )
    )
    respx.get(f"{CF_BASE}/zones").mock(
        return_value=httpx.Response(200, json=_cf_page([]))
    )
    doc = _cf_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "malformed_pagination" in doc["warnings"]


@respx.mock
def test_cloudflare_write_denied_during_discovery(tmp_path: Path) -> None:
    create = respx.post(f"{CF_BASE}/zones/zone-internal/email/routing/rules").mock(
        return_value=httpx.Response(200, json={"success": True, "result": {}})
    )
    session = _cf_session(tmp_path, zone_id="zone-internal", account_id="acc-internal")
    with pytest.raises(PolicyError, match="readonly"):
        session.create_alias("shop@alias.example", mailbox_email="owner@example.net")
    assert create.call_count == 0


@respx.mock
def test_cli_discover_json_and_no_secret_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_sl_happy()
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", SL_BASE)
    monkeypatch.setenv("ALIASTER_AUDIT_LOG", str(tmp_path / "audit.log"))
    help_result = _runner.invoke(app, ["discover", "alias-provider", "--help"])
    assert help_result.exit_code == 0
    assert "--api-key" not in help_result.stdout
    assert "--token" not in help_result.stdout
    result = _runner.invoke(
        app,
        ["discover", "alias-provider", "--provider", "simplelogin", "--json"],
    )
    assert result.exit_code == 0, result.stdout + (result.stderr or "")
    payload = json.loads(result.stdout)
    _assert_public(payload)
    assert payload["provider"] == "simplelogin"
    assert CANARY_SECRET not in result.stdout
    assert payload["free_text_destination"] is False


@respx.mock
def test_cli_missing_secret_fails_before_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    called = {"n": 0}

    def boom(*_a: object, **_k: object) -> object:
        called["n"] += 1
        raise AssertionError("provider API must not be called")

    monkeypatch.setattr(httpx.Client, "request", boom)
    result = _runner.invoke(
        app,
        ["discover", "alias-provider", "--provider", "simplelogin", "--json"],
    )
    assert result.exit_code != 0
    assert called["n"] == 0


@respx.mock
def test_orchestrator_discover_advances_and_blocks_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch)
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", SL_BASE)
    _mock_sl_happy()
    snap = orch.discover_provider(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert snap.state is TemplateState.DISCOVERED
    assert snap.discovery is not None
    _assert_public(snap.discovery)
    assert snap.connector.enabled is False
    assert tuple(snap.connector.tools) == MAIL_MCP_TOOLS
    answers = json.loads((orch.workspace / "answers.json").read_text(encoding="utf-8"))
    _assert_persisted(answers)
    state = json.loads((orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8"))
    _assert_persisted(state)
    disc_path = orch.workspace / ".aliaster" / "discovery.json"
    stored = json.loads(disc_path.read_text(encoding="utf-8"))
    _assert_public(stored)
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["target_state"] == "PROVIDER_BINDING_SELECTED"
    assert prompt.get("implemented") is True
    assert prompt.get("free_text_destination") is False
    assert prompt.get("position_based") is False

    _mock_sl_happy(mailboxes=[], aliases=[], mailbox_list=[])
    orch2, _, _ = _deployed(tmp_path / "blocked")
    _bind(orch2)
    snap2 = orch2.discover_provider(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert snap2.state is TemplateState.PROVIDER_SECRET_BOUND
    assert snap2.discovery["setup_blocked"] is True
    assert snap2.discovery["next_action"] == "rediscover"
    assert snap2.discovery["free_text_destination"] is False


@respx.mock
def test_orchestrator_failed_rediscover_reverts_from_discovered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch, _, _ = _deployed(tmp_path)
    _bind(orch)
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", SL_BASE)
    _mock_sl_happy()
    snap = orch.discover_provider(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert snap.state is TemplateState.DISCOVERED
    assert orch.machine.discovery_complete is True

    _mock_sl_happy(mailboxes=[], aliases=[], mailbox_list=[])
    snap2 = orch.discover_provider(environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET})
    assert snap2.state is TemplateState.PROVIDER_SECRET_BOUND
    assert orch.machine.discovery_complete is False
    assert snap2.discovery["setup_blocked"] is True
    assert snap2.discovery["next_action"] == "rediscover"
    prompt = orch.next_prompt()
    assert prompt is not None
    assert prompt["id"] == "discover_provider"
    assert prompt["target_state"] == "DISCOVERED"
    state = json.loads((orch.workspace / ".aliaster" / "state.json").read_text(encoding="utf-8"))
    assert state["state"] == "PROVIDER_SECRET_BOUND"
    assert state["discovery_complete"] is False
    assert TemplateState.DISCOVERED.value not in state["history"]
    resumed = TemplateOrchestrator(orch.workspace)
    assert resumed.machine.state is TemplateState.PROVIDER_SECRET_BOUND
    assert resumed.machine.discovery_complete is False


@respx.mock
def test_cloudflare_routing_server_error_marks_incomplete(tmp_path: Path) -> None:
    _mock_cf()
    respx.get(f"{CF_BASE}/zones/zone-internal/email/routing").mock(
        return_value=httpx.Response(
            500, json={"success": False, "errors": [{"message": "boom"}]}
        )
    )
    doc = _cf_session(tmp_path).discover().to_dict()
    _assert_public(doc)
    assert doc["complete"] is False
    assert "pagination_incomplete" in doc["warnings"]
    by_domain = {item["domain"]: item for item in doc["domains"]}
    assert by_domain["alias.example"]["usable"] is False
    assert by_domain["alias.example"]["unavailable_reason"] == "disabled"


def test_mcp_catalog_still_exactly_four_no_discovery_tool() -> None:
    names = [tool["name"] for tool in list_mail_tools()]
    assert names == list(MAIL_MCP_TOOLS)
    assert len(names) == 4
    blob = json.dumps(names)
    assert "discover" not in blob


def test_discovery_module_does_not_import_raw_clients() -> None:
    path = SRC / "aliaster" / "discovery.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in {"SimpleLoginClient", "AddyClient", "CloudflareEmailClient"}:
                    hits.append(alias.name)
        if isinstance(node, ast.Attribute) and node.attr in {
            "SimpleLoginClient",
            "AddyClient",
            "CloudflareEmailClient",
        }:
            hits.append(node.attr)
    assert hits == []


def test_open_discovery_session_is_bootstrap_readonly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", CANARY_SECRET)
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", SL_BASE)
    session = open_discovery_session(
        "simplelogin",
        environ={"SIMPLELOGIN_API_KEY": CANARY_SECRET, "SIMPLELOGIN_BASE_URL": SL_BASE},
        process_env_only=True,
        audit_log_path=tmp_path / "audit.log",
    )
    assert getattr(session, "_discovery") is True
    assert session.config.readonly is True
    assert session.config.domain_allowlist == ()
    session.close()


@respx.mock
def test_discover_alias_provider_rejects_runtime_session(tmp_path: Path) -> None:
    session = SlctlSession(
        Config(
            api_key="test-api-key-not-real",
            base_url=SL_BASE,
            audit_log_path=tmp_path / "audit.log",
            domain_allowlist=("aliases.example",),
        )
    )
    assert getattr(session, "_discovery") is False
    with pytest.raises(Exception, match="bootstrap session"):
        discover_alias_provider("simplelogin", session=session)


@respx.mock
def test_ambiguous_alias_mailbox_binding_still_lists_destinations(tmp_path: Path) -> None:
    alias = sample_alias(
        id=1,
        email="shop@aliases.example",
        mailboxes=[
            {"id": 1, "email": "one@example.net"},
            {"id": 2, "email": "two@example.net"},
        ],
    )
    _mock_sl_happy(
        mailboxes=[
            {"id": 1, "email": "one@example.net", "verified": True},
            {"id": 2, "email": "two@example.net", "verified": True},
        ],
        mailbox_list=[
            {"id": 1, "email": "one@example.net", "verified": True},
            {"id": 2, "email": "two@example.net", "verified": True},
        ],
        aliases=[alias],
    )
    doc = _sl_session(tmp_path).discover().to_dict()
    assert set(doc["aliases"][0]["destination_addresses"]) == {
        "one@example.net",
        "two@example.net",
    }


@respx.mock
def test_addy_zero_rate_limit_and_disabled(tmp_path: Path) -> None:
    _mock_addy(recipients=[], aliases=[], domains=[])
    doc = _addy_session(tmp_path).discover().to_dict()
    assert doc["complete"] is True
    assert doc["setup_blocked"] is True
    assert doc["next_action"] == "rediscover"

    respx.get(f"{ADDY_BASE}/api/v1/recipients").mock(
        return_value=httpx.Response(429, json={"message": "slow"})
    )
    doc = _addy_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "rate_limited" in doc["warnings"]

    _mock_addy(
        recipients=[
            {
                "id": "r1",
                "email": "Owner@example.net",
                "email_verified_at": "2019-01-01",
                "active": True,
            },
            {
                "id": "r2",
                "email": "owner@example.net",
                "email_verified_at": "2019-01-01",
                "active": False,
            },
        ],
        aliases=[],
    )
    doc = _addy_session(tmp_path).discover().to_dict()
    dest = [item for item in doc["destinations"] if item["address"] == "owner@example.net"]
    assert len(dest) == 1
    assert dest[0]["usable"] is False
    assert dest[0]["unavailable_reason"] == "ambiguous_binding"


@respx.mock
def test_cloudflare_zero_and_rate_limited(tmp_path: Path) -> None:
    _mock_cf(destinations=[], rules=[])
    doc = _cf_session(tmp_path).discover().to_dict()
    assert doc["complete"] is True
    assert doc["setup_blocked"] is True
    assert doc["free_text_destination"] is False

    _mock_cf(accounts_status=429, zones_status=429)
    doc = _cf_session(tmp_path).discover().to_dict()
    assert doc["complete"] is False
    assert "rate_limited" in doc["warnings"]


def test_forbidden_fields_cover_vendor_tokens_and_raw() -> None:
    for key in (
        "id",
        "alias_id",
        "mailbox_id",
        "recipient_id",
        "zone_id",
        "account_id",
        "signed_suffix",
        "contacts",
        "reverse_alias",
        "api_key",
        "token",
        "raw",
        "payload",
        "CLOUDFLARE_ZONE_ID",
        "SIMPLELOGIN_API_KEY",
    ):
        assert key in DISCOVERY_FORBIDDEN_FIELDS
