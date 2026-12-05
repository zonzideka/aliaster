from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from aliaster.cases import CaseStore
from aliaster.exceptions import UnknownIdentityError
from aliaster.identities import load_identities
from aliaster.outbound import (
    REVERSE_ALIAS_IS_INTERNAL,
    PrepareSendResult,
    prepare_send_transport,
)
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import PolicyError
from aliaster.slctl.session import SlctlSession
from tests.helpers import sample_alias, sample_contact

BASE = "https://app.simplelogin.io"

IDENTITIES = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""


def _session(tmp_path: Path, **overrides: object) -> SlctlSession:
    kwargs: dict[str, object] = {
        "api_key": "test-api-key-not-real",
        "base_url": BASE,
        "audit_log_path": tmp_path / "audit.log",
        "domain_allowlist": ("example.edu",),
    }
    kwargs.update(overrides)
    return SlctlSession(Config(**kwargs))  # type: ignore[arg-type]


def _mapping(tmp_path: Path):
    path = tmp_path / "identities.yaml"
    path.write_text(IDENTITIES, encoding="utf-8")
    return load_identities(path)


def _mock_create() -> None:
    alias = sample_alias()
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact(existed=True, id=42))
    )


@respx.mock
def test_prepare_send_resolves_and_creates_contact(tmp_path: Path) -> None:
    _mock_create()
    mapping = _mapping(tmp_path)
    with _session(tmp_path) as session:
        result = prepare_send_transport("cursor", "support@cursor.com", session=session, mapping=mapping)
    assert result.identity == "cursor"
    assert result.alias == "x@example.edu"
    assert result.mailbox == "personal-gmail"
    assert result.recipient == "support@cursor.com"
    assert result.reverse_alias_address == "reply+abc@simplelogin.co"
    assert result.existed is True
    assert result.contact_id == 42
    public = result.to_dict()
    assert "reverse_alias_address" not in public
    assert "reply+abc@simplelogin.co" not in str(public)
    assert "reply+abc@simplelogin.co" not in repr(result)
    assert "reply+abc@simplelogin.co" not in str(result)
    assert public["reverse_alias_internal"] is True
    assert public["contact_id"] == 42
    transport = result.to_dict(include_transport=True)
    assert transport["reverse_alias_address"] == "reply+abc@simplelogin.co"
    assert REVERSE_ALIAS_IS_INTERNAL is True
    log = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "contact.create" in log
    assert "test-api-key-not-real" not in log


@respx.mock
def test_prepare_send_unknown_identity_does_not_call_api(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    mapping = _mapping(tmp_path)
    with _session(tmp_path) as session:
        with pytest.raises(UnknownIdentityError, match="unknown identity"):
            prepare_send_transport("nope", "support@cursor.com", session=session, mapping=mapping)
    assert create.call_count == 0


@respx.mock
def test_prepare_send_readonly_blocks_write(tmp_path: Path) -> None:
    create = respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    mapping = _mapping(tmp_path)
    with _session(tmp_path, readonly=True) as session:
        with pytest.raises(PolicyError, match="readonly"):
            prepare_send_transport("cursor", "support@cursor.com", session=session, mapping=mapping)
    assert create.call_count == 0


@respx.mock
def test_prepare_send_optional_case_upsert(tmp_path: Path) -> None:
    _mock_create()
    mapping = _mapping(tmp_path)
    db = tmp_path / "cases.db"
    with CaseStore(db) as store, _session(tmp_path) as session:
        result = prepare_send_transport(
            "cursor",
            "support@cursor.com",
            session=session,
            mapping=mapping,
            case_store=store,
            case_id="cursor-ultra-legacy",
        )
        stored = store.get("cursor-ultra-legacy")
    assert result.case_id == "cursor-ultra-legacy"
    assert stored is not None
    assert stored.identity == "cursor"
    assert stored.recipient == "support@cursor.com"
    assert stored.reverse_alias == "reply+abc@simplelogin.co"
    assert stored.simplelogin_contact_id == 42
    assert stored.status == "open"


def test_prepare_send_name_is_not_defined() -> None:
    import aliaster.outbound as outbound

    assert not hasattr(outbound, "prepare_send")
    assert callable(prepare_send_transport)


def test_prepare_send_result_repr_omits_reverse_alias() -> None:
    result = PrepareSendResult(
        identity="cursor",
        alias="x@example.edu",
        recipient="support@cursor.com",
        reverse_alias_address="reply+secret@simplelogin.co",
        existed=False,
        mailbox="personal-gmail",
        contact_id=9,
    )
    assert result.reverse_alias_address == "reply+secret@simplelogin.co"
    leaked = f"{result!r}\n{result!s}\n{result}"
    assert "reply+secret@simplelogin.co" not in leaked
    assert "reverse_alias_address" not in repr(result)


def test_prepare_send_rejects_bad_recipient(tmp_path: Path) -> None:
    mapping = _mapping(tmp_path)
    with _session(tmp_path) as session:
        with pytest.raises(ValueError, match="recipient"):
            prepare_send_transport("cursor", "not-an-email", session=session, mapping=mapping)
