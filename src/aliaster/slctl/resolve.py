"""Resolve an alias by email address or numeric SimpleLogin id."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Protocol

from aliaster.slctl.exceptions import NotFoundError
from aliaster.slctl.policy import Policy


class _AliasHttpClient(Protocol):
    """Minimal HTTP surface used by alias resolution.

    Implemented by the private ``SimpleLoginClient``. Resolve does not import
    that class so product/CLI code cannot pick it up through this module.
    """

    def get_alias(self, alias_id: int) -> dict[str, Any]: ...

    def iter_aliases(self) -> Iterator[dict[str, Any]]: ...


def resolve_alias(
    client: _AliasHttpClient,
    policy: Policy,
    identifier: str,
    *,
    refresh: bool = True,
) -> dict[str, Any]:
    """Return alias info for ``identifier`` (email or numeric id).

    Email match is case-insensitive. Aliases outside the allowlist are rejected
    before any write, and before listing work when the identifier is an email.
    """
    ident = identifier.strip()
    if not ident:
        raise NotFoundError("alias identifier is empty")

    if ident.isdigit():
        alias = client.get_alias(int(ident))
        policy.assert_alias_allowed(str(alias.get("email") or ""))
        return alias

    if "@" not in ident:
        raise NotFoundError(f"expected alias email or numeric id, got: {identifier}")

    policy.assert_alias_allowed(ident)
    target = ident.lower()
    for alias in client.iter_aliases():
        email = str(alias.get("email") or "")
        if email.lower() == target:
            if refresh and alias.get("id") is not None:
                detail = client.get_alias(int(alias["id"]))
                policy.assert_alias_allowed(str(detail.get("email") or email))
                return detail
            return alias
    raise NotFoundError(f"alias not found: {ident}")
