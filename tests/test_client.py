from __future__ import annotations

import json

import httpx
import pytest
import respx

from aliaster.slctl._client import PAGE_SIZE, SimpleLoginClient, paginate
from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import APIError, NetworkError
from tests.helpers import sample_alias, sample_contact

BASE = "https://app.simplelogin.io"


def _client() -> SimpleLoginClient:
    return SimpleLoginClient(Config(api_key="test-api-key-not-real", base_url=BASE))


def test_paginate_stops_on_short_page() -> None:
    pages = {
        0: list(range(PAGE_SIZE)),
        1: list(range(PAGE_SIZE, PAGE_SIZE + 5)),
        2: ["should-not-be-fetched"],
    }
    calls: list[int] = []

    def fetch(page_id: int) -> list[int]:
        calls.append(page_id)
        return pages[page_id]

    assert list(paginate(fetch)) == list(range(PAGE_SIZE + 5))
    assert calls == [0, 1]


def test_paginate_stops_when_page_is_empty() -> None:
    pages: dict[int, list[int]] = {0: list(range(PAGE_SIZE)), 1: []}
    calls: list[int] = []

    def fetch(page_id: int) -> list[int]:
        calls.append(page_id)
        return pages.get(page_id, [])

    assert list(paginate(fetch)) == list(range(PAGE_SIZE))
    assert calls == [0, 1]


def test_paginate_empty_first_page() -> None:
    assert list(paginate(lambda _page_id: [])) == []


@respx.mock
def test_iter_aliases_paginates_until_done() -> None:
    def side_effect(request: httpx.Request) -> httpx.Response:
        page_id = int(request.url.params.get("page_id", "0"))
        if page_id == 0:
            aliases = [sample_alias(id=i, email=f"a{i}@example.edu") for i in range(PAGE_SIZE)]
        elif page_id == 1:
            aliases = [sample_alias(id=20, email="a20@example.edu")]
        else:
            aliases = []
        return httpx.Response(200, json={"aliases": aliases})

    respx.get(f"{BASE}/api/v2/aliases").mock(side_effect=side_effect)
    with _client() as client:
        aliases = client.list_aliases()
    assert len(aliases) == 21
    assert aliases[-1]["email"] == "a20@example.edu"


@respx.mock
def test_create_contact_parses_reverse_alias_address() -> None:
    route = respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(201, json=sample_contact())
    )
    with _client() as client:
        created = client.create_contact(1, "hi@cursor.com")
    assert created["reverse_alias_address"] == "reply+abc@simplelogin.co"
    assert created["existed"] is False
    assert route.called
    request = route.calls.last.request
    assert request.headers["Authentication"] == "test-api-key-not-real"
    assert "Bearer" not in request.headers.get("Authorization", "")
    assert json.loads(request.content) == {"contact": "hi@cursor.com"}


@respx.mock
def test_api_error_uses_json_error_field() -> None:
    respx.post(f"{BASE}/api/aliases/1/contacts").mock(
        return_value=httpx.Response(
            403,
            json={"error": "Please upgrade to create a reverse-alias"},
        )
    )
    with _client() as client:
        with pytest.raises(APIError, match="Please upgrade to create a reverse-alias") as exc_info:
            client.create_contact(1, "a@b.com")
    assert exc_info.value.status_code == 403
    assert "test-api-key-not-real" not in str(exc_info.value)


@respx.mock
def test_request_maps_http_error_without_leaking_headers() -> None:
    respx.get(f"{BASE}/api/user_info").mock(side_effect=httpx.ConnectError("refused"))
    with _client() as client:
        with pytest.raises(NetworkError, match="network error") as exc_info:
            client.user_info()
    assert "test-api-key-not-real" not in str(exc_info.value)
    assert "Authentication" not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


@respx.mock
def test_user_info_uses_authentication_header() -> None:
    route = respx.get(f"{BASE}/api/user_info").mock(
        return_value=httpx.Response(
            200,
            json={"name": "Quazi", "is_premium": True, "email": "mailbox@example.com"},
        )
    )
    with _client() as client:
        info = client.user_info()
    assert info["is_premium"] is True
    assert route.calls.last.request.headers["Authentication"] == "test-api-key-not-real"


def test_simplelogin_client_is_not_package_export() -> None:
    import aliaster.slctl as slctl
    import aliaster.slctl._client as private_client

    assert "SimpleLoginClient" not in slctl.__all__
    assert not hasattr(slctl, "SimpleLoginClient")
    assert "SimpleLoginClient" not in private_client.__all__
    assert hasattr(private_client, "SimpleLoginClient")


@respx.mock
def test_get_alias_options() -> None:
    respx.get(f"{BASE}/api/v5/alias/options").mock(
        return_value=httpx.Response(
            200,
            json={
                "suffixes": [{"suffix": "@example.edu", "signed_suffix": "sig"}],
                "mailboxes": [{"id": 1}],
            },
        )
    )
    data = _client().get_alias_options()
    assert data["suffixes"][0]["suffix"] == "@example.edu"


@respx.mock
def test_create_custom_alias_posts_prefix_and_mailboxes() -> None:
    route = respx.post(f"{BASE}/api/v3/alias/custom/new").mock(
        return_value=httpx.Response(
            201, json={"id": 7, "email": "site-amazon-com@example.edu"}
        )
    )
    data = _client().create_custom_alias(
        prefix="site-amazon-com",
        signed_suffix=".example.edu.signed",
        mailbox_ids=[1],
        note="register",
    )
    assert data["id"] == 7
    sent = json.loads(route.calls[0].request.content.decode("utf-8"))
    assert sent["alias_prefix"] == "site-amazon-com"
    assert sent["signed_suffix"] == ".example.edu.signed"
    assert sent["mailbox_ids"] == [1]
    assert sent["note"] == "register"
    assert "Authorization" not in str(route.calls[0].request.headers.get("Authentication", ""))
