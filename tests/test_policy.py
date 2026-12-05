from __future__ import annotations

import pytest

from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import PolicyError
from aliaster.slctl.policy import Policy


def test_allowlist_rejects_other_domain() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", domain_allowlist=("quaciz.com",)))
    with pytest.raises(PolicyError, match="outside the allowlist"):
        policy.assert_alias_allowed("someone@gmail.com")


def test_allowlist_accepts_case_insensitive_configured_domain() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", domain_allowlist=("quaciz.com",)))
    policy.assert_alias_allowed("x@quaciz.com")
    policy.assert_alias_allowed("X@Quaciz.COM")


def test_empty_allowlist_denies_all_including_former_default_domain() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", domain_allowlist=()))
    with pytest.raises(PolicyError, match="allowlist"):
        policy.assert_alias_allowed("x@quaciz.com")
    with pytest.raises(PolicyError, match="allowlist"):
        policy.assert_domain_allowed("quaciz.com")
    assert policy.filter_aliases([{"email": "x@quaciz.com"}]) == []


def test_filter_aliases_drops_foreign_domains() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", domain_allowlist=("quaciz.com",)))
    kept = policy.filter_aliases(
        [
            {"email": "x@quaciz.com"},
            {"email": "y@simplelogin.co"},
            {"email": "not-an-email"},
        ]
    )
    assert [item["email"] for item in kept] == ["x@quaciz.com"]


def test_readonly_blocks_writes() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", readonly=True))
    with pytest.raises(PolicyError, match="readonly"):
        policy.assert_writable("alias.toggle")
    with pytest.raises(PolicyError, match="readonly"):
        policy.assert_writable("contact.create")


def test_writable_when_not_readonly() -> None:
    policy = Policy(Config(api_key="test-api-key-not-real", readonly=False))
    policy.assert_writable("contact.create")
