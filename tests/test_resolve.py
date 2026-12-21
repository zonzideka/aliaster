from __future__ import annotations

import httpx
import pytest
import respx

from aliaster.slctl._client import SimpleLoginClient
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import NotFoundError, PolicyError
from aliaster.slctl.policy import Policy
from aliaster.slctl.resolve import resolve_alias
from tests.helpers import sample_alias

BASE = "https://app.simplelogin.io"


def _runtime() -> tuple[SimpleLoginClient, Policy]:
    config = Config(
        api_key="test-api-key-not-real",
        base_url=BASE,
        domain_allowlist=("example.edu",),
    )
    return SimpleLoginClient(config), Policy(config)


@respx.mock
def test_resolve_email_is_case_insensitive() -> None:
    alias = sample_alias(email="x@example.edu")
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [alias]})
    )
    respx.get(f"{BASE}/api/aliases/1").mock(return_value=httpx.Response(200, json=alias))
    client, policy = _runtime()
    with client:
        found = resolve_alias(client, policy, "X@example.edu")
    assert found["id"] == 1
    assert found["email"] == "x@example.edu"


@respx.mock
def test_resolve_rejects_unknown_email() -> None:
    respx.get(f"{BASE}/api/v2/aliases").mock(
        return_value=httpx.Response(200, json={"aliases": [sample_alias()]})
    )
    client, policy = _runtime()
    with client:
        with pytest.raises(NotFoundError, match="not found"):
            resolve_alias(client, policy, "missing@example.edu")


def test_resolve_rejects_foreign_email_before_lookup() -> None:
    client, policy = _runtime()
    with pytest.raises(PolicyError, match="allowlist"):
        resolve_alias(client, policy, "x@gmail.com")
