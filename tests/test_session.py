from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import PolicyError
from aliaster.slctl.session import SlctlSession
from tests.helpers import sample_alias, sample_contact

BASE = "https://app.simplelogin.io"


def _session(tmp_path: Path, **overrides: object) -> SlctlSession:
    kwargs: dict[str, object] = {
        "api_key": "test-api-key-not-real",
        "base_url": BASE,
        "audit_log_path": tmp_path / "audit.log",
        "domain_allowlist": ("example.edu",),
    }
    kwargs.update(overrides)
    return SlctlSession(Config(**kwargs))  # type: ignore[arg-type]


@respx.mock
def test_facade_empty_allowlist_rejects_former_default_domain(tmp_path: Path) -> None:
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    with _session(tmp_path, domain_allowlist=()) as session:
        with pytest.raises(PolicyError, match="allowlist"):
            session.toggle_alias("x@example.edu")
    assert toggle.call_count == 0


@respx.mock
def test_facade_toggle_rejects_non_allowlisted_email(tmp_path: Path) -> None:
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="allowlist"):
            session.toggle_alias("someone@gmail.com")
    assert toggle.call_count == 0
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "denied" in log
    assert "test-api-key-not-real" not in log


@respx.mock
def test_facade_create_contact_readonly(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    with _session(tmp_path, readonly=True) as session:
        with pytest.raises(PolicyError, match="readonly"):
            session.create_contact("x@example.edu", "hi@cursor.com")
    assert create.call_count == 0
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "denied" in log


@respx.mock
def test_facade_toggle_enable_noop_when_already_enabled(tmp_path: Path) -> None:
    alias = sample_alias(enabled=True)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    with _session(tmp_path) as session:
        result = session.toggle_alias("x@example.edu", enabled=True)
    assert result["changed"] is False
    assert result["enabled"] is True
    assert toggle.call_count == 0
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "noop" in log


@respx.mock
def test_facade_toggle_enable_flips_when_disabled(tmp_path: Path) -> None:
    alias = sample_alias(enabled=False)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": True})
    )
    with _session(tmp_path) as session:
        result = session.toggle_alias("x@example.edu", enabled=True)
    assert result["changed"] is True
    assert result["to"] is True


@respx.mock
def test_facade_create_alias_rejects_non_allowlisted_email(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(201, json={"id": 9, "email": "x@gmail.com"})
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="allowlist"):
            session.create_alias("x@gmail.com")
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_readonly(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(201, json={"id": 9, "email": "x@example.edu"})
    )
    with _session(tmp_path, readonly=True) as session:
        with pytest.raises(PolicyError, match="readonly"):
            session.create_alias("x@example.edu")
    assert create.call_count == 0


def _mock_existing_alias(
    listed: dict[str, object],
    *,
    detail: dict[str, object] | None = None,
) -> tuple[respx.Route, respx.Route, respx.Route]:
    """List + GET /api/aliases/:id + unused create. Detail defaults to list."""
    list_route = respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [listed]})
    )
    alias_id = listed.get("id", 1)
    detail_payload = listed if detail is None else detail
    detail_route = respx.get(f"{BASE}/api/aliases/{alias_id}").mock(
        return_value=httpx.Response(200, json=detail_payload)
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 9, "email": listed.get("email")}
        )
    )
    return list_route, detail_route, create


@respx.mock
def test_facade_create_alias_reuses_existing(tmp_path: Path) -> None:
    """Codex P1: reuse is allowed only when forwarding mailbox uniquely matches."""
    alias = sample_alias(email="site-amazon-com@example.edu")
    _, detail, create = _mock_existing_alias(alias)
    with _session(tmp_path) as session:
        result = session.create_alias(
            "site-amazon-com@example.edu",
            note="register",
            mailbox_email="Mailbox@Example.com",
        )
    assert result["existed"] is True
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_wrong_mailbox_fail_closed(tmp_path: Path) -> None:
    alias = sample_alias(
        email="site-amazon-com@example.edu",
        mailbox={"id": 2, "email": "other@example.com"},
        mailboxes=[{"id": 2, "email": "other@example.com"}],
    )
    _, detail, create = _mock_existing_alias(alias)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_missing_mailbox_config_fail_closed(
    tmp_path: Path,
) -> None:
    alias = sample_alias(email="site-amazon-com@example.edu")
    _, detail, create = _mock_existing_alias(alias)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox email"):
            session.create_alias("site-amazon-com@example.edu", note="register")
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_ambiguous_mailboxes_fail_closed(
    tmp_path: Path,
) -> None:
    alias = sample_alias(
        email="site-amazon-com@example.edu",
        mailbox={"id": 1, "email": "mailbox@example.com"},
        mailboxes=[
            {"id": 1, "email": "mailbox@example.com"},
            {"id": 2, "email": "other@example.com"},
        ],
    )
    _, detail, create = _mock_existing_alias(alias)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="ambiguous"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_missing_alias_mailboxes_fail_closed(
    tmp_path: Path,
) -> None:
    alias = sample_alias(email="site-amazon-com@example.edu")
    alias.pop("mailboxes")
    alias.pop("mailbox")
    _, detail, create = _mock_existing_alias(alias)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_list_summary_detail_ambiguous_fail_closed(
    tmp_path: Path,
) -> None:
    """Codex P1: list may show one mailbox; detail with two must fail closed."""
    listed = sample_alias(
        email="site-amazon-com@example.edu",
        mailbox={"id": 1, "email": "mailbox@example.com"},
        mailboxes=[{"id": 1, "email": "mailbox@example.com"}],
    )
    detail_payload = sample_alias(
        email="site-amazon-com@example.edu",
        mailbox={"id": 1, "email": "mailbox@example.com"},
        mailboxes=[
            {"id": 1, "email": "mailbox@example.com"},
            {"id": 2, "email": "other@example.com"},
        ],
    )
    _, detail, create = _mock_existing_alias(listed, detail=detail_payload)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="ambiguous"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_list_summary_detail_empty_fail_closed(
    tmp_path: Path,
) -> None:
    """List unique-match summary is not enough when detail omits mailboxes."""
    listed = sample_alias(email="site-amazon-com@example.edu")
    detail_payload = sample_alias(email="site-amazon-com@example.edu")
    detail_payload.pop("mailboxes")
    detail_payload.pop("mailbox")
    _, detail, create = _mock_existing_alias(listed, detail=detail_payload)
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_list_and_detail_single_match_ok(
    tmp_path: Path,
) -> None:
    """Codex P1: list + detail both a single matching mailbox may reuse."""
    listed = sample_alias(email="site-amazon-com@example.edu")
    detail_payload = sample_alias(email="site-amazon-com@example.edu")
    _, detail, create = _mock_existing_alias(listed, detail=detail_payload)
    with _session(tmp_path) as session:
        result = session.create_alias(
            "site-amazon-com@example.edu",
            mailbox_email="Mailbox@Example.com",
        )
    assert result["existed"] is True
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_list_omits_mailboxes_detail_match_ok(
    tmp_path: Path,
) -> None:
    """List-only summary omitted; detail unique match still reuses."""
    listed = sample_alias(email="site-amazon-com@example.edu")
    listed.pop("mailboxes")
    listed.pop("mailbox")
    detail_payload = sample_alias(email="site-amazon-com@example.edu")
    _, detail, create = _mock_existing_alias(listed, detail=detail_payload)
    with _session(tmp_path) as session:
        result = session.create_alias(
            "site-amazon-com@example.edu",
            mailbox_email="mailbox@example.com",
        )
    assert result["existed"] is True
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_reuse_detail_missing_fail_closed(tmp_path: Path) -> None:
    listed = sample_alias(email="site-amazon-com@example.edu")
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [listed]})
    )
    detail = respx.get(f"{BASE}/api/aliases/1").mock(
        return_value=httpx.Response(404, json={"error": "not found"})
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 9, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="detail"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert detail.call_count == 1
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_custom_new(tmp_path: Path) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [{"id": 1, "email": "mailbox@example.com"}],
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        result = session.create_alias(
            "site-amazon-com@example.edu",
            note="register amazon",
            mailbox_email="mailbox@example.com",
        )
    assert result["existed"] is False
    assert result["email"] == "site-amazon-com@example.edu"
    assert create.call_count == 1
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "alias.create" in log
    assert "test-api-key-not-real" not in log


@respx.mock
def test_facade_create_alias_exact_suffix_not_substring(tmp_path: Path) -> None:
    """P1-2: example.com must not match notexample.com via substring."""
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {
                        "suffix": "@notexample.com",
                        "signed_suffix": ".notexample.com.signed",
                    },
                    {"suffix": "@example.com", "signed_suffix": ".example.com.signed"},
                ],
                "mailboxes": [{"id": 1, "email": "mailbox@example.com"}],
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-shop@example.com"}
        )
    )
    with _session(tmp_path, domain_allowlist=("example.com",)) as session:
        session.create_alias(
            "site-shop@example.com",
            note="register",
            mailbox_email="mailbox@example.com",
        )
    assert create.call_count == 1
    sent = create.calls[0].request
    body = json.loads(sent.content)
    assert body["signed_suffix"] == ".example.com.signed"
    assert body["signed_suffix"] != ".notexample.com.signed"


@respx.mock
def test_facade_create_alias_selects_mailbox_by_email(tmp_path: Path) -> None:
    """P1-3: match configured mailbox email; never mailboxes[0]."""
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [
                    {"id": 1, "email": "first@example.com"},
                    {"id": 2, "email": "mailbox@example.com"},
                ],
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        session.create_alias(
            "site-amazon-com@example.edu",
            mailbox_email="mailbox@example.com",
        )
    body = json.loads(create.calls[0].request.content)
    assert body["mailbox_ids"] == [2]


@respx.mock
def test_facade_create_alias_uses_list_mailboxes_when_options_omit_them(
    tmp_path: Path,
) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ]
            },
        )
    )
    respx.get(f"{BASE}/api/mailboxes").mock(
        return_value=httpx.Response(
            200,
            json={
                "mailboxes": [
                    {"id": 1, "email": "first@example.com", "verified": True},
                    {"id": 2, "email": "mailbox@example.com", "verified": True},
                    {"id": 3, "email": "mailbox@example.com", "verified": False},
                ]
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        result = session.create_alias(
            "site-amazon-com@example.edu",
            mailbox_email="mailbox@example.com",
        )
    assert result["existed"] is False
    body = json.loads(create.calls[0].request.content)
    assert body["mailbox_ids"] == [2]


@respx.mock
def test_facade_create_alias_options_mismatch_does_not_fallback_to_list(
    tmp_path: Path,
) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [
                    {"id": 1, "email": "first@example.com"},
                    {"id": 9, "email": "other@example.com"},
                ],
            },
        )
    )
    listed = respx.get(f"{BASE}/api/mailboxes").mock(
        return_value=httpx.Response(
            200,
            json={"mailboxes": [{"id": 2, "email": "mailbox@example.com"}]},
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert listed.call_count == 0
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_list_mailboxes_malformed_fail_closed(
    tmp_path: Path,
) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [],
            },
        )
    )
    respx.get(f"{BASE}/api/mailboxes").mock(
        return_value=httpx.Response(
            200, json={"mailboxes": [{"id": 1, "email": "mailbox@example.com"}, "bad"]}
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="malformed"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_mailbox_missing_or_ambiguous_fail_closed(
    tmp_path: Path,
) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {"suffix": "@example.edu", "signed_suffix": ".example.edu.signed"}
                ],
                "mailboxes": [
                    {"id": 1, "email": "first@example.com"},
                    {"id": 2, "email": "second@example.com"},
                ],
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-amazon-com@example.edu"}
        )
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="mailbox email"):
            session.create_alias("site-amazon-com@example.edu")
        with pytest.raises(PolicyError, match="mailbox"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="missing@example.com",
            )
    assert create.call_count == 0


@respx.mock
def test_facade_create_alias_rejects_disabled_existing(tmp_path: Path) -> None:
    """P1-6: disabled vendor alias must not be reused as ACTIVE."""
    alias = sample_alias(email="site-amazon-com@example.edu", enabled=False)
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 9, "email": "site-amazon-com@example.edu"}
        )
    )
    toggle = respx.post(f"{BASE}/api/aliases/1/toggle").mock(
        return_value=httpx.Response(200, json={"enabled": True})
    )
    with _session(tmp_path) as session:
        with pytest.raises(PolicyError, match="disabled"):
            session.create_alias(
                "site-amazon-com@example.edu",
                mailbox_email="mailbox@example.com",
            )
    assert create.call_count == 0
    assert toggle.call_count == 0


@respx.mock
def test_facade_create_alias_rejects_substring_only_suffix(tmp_path: Path) -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": []})
    )
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [
                    {
                        "suffix": "@notexample.com",
                        "signed_suffix": ".notexample.com.signed",
                    }
                ],
                "mailboxes": [{"id": 1, "email": "mailbox@example.com"}],
            },
        )
    )
    create = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 42, "email": "site-shop@example.com"}
        )
    )
    with _session(tmp_path, domain_allowlist=("example.com",)) as session:
        with pytest.raises(PolicyError, match="not available"):
            session.create_alias(
                "site-shop@example.com",
                mailbox_email="mailbox@example.com",
            )
    assert create.call_count == 0
