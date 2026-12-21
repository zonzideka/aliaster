"""Domain allowlist and readonly guards for alias operations."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from aliaster.slctl.config import Config
from aliaster.slctl.exceptions import PolicyError


def domain_of(email: str) -> str:
    if "@" not in email:
        raise PolicyError(f"not an email address: {email}")
    domain = email.rsplit("@", 1)[1].strip().lower()
    if not domain:
        raise PolicyError(f"not an email address: {email}")
    return domain


class Policy:
    """Reject aliases outside the allowlist; block writes when readonly."""

    def __init__(self, config: Config) -> None:
        self.allowlist = tuple(d.lower().lstrip("@") for d in config.domain_allowlist)
        self.readonly = config.readonly

    def is_allowed(self, email: str) -> bool:
        try:
            return domain_of(email) in self.allowlist
        except PolicyError:
            return False

    def assert_alias_allowed(self, email: str) -> None:
        domain = domain_of(email)
        if domain not in self.allowlist:
            allowed = ", ".join(self.allowlist) or "(empty)"
            raise PolicyError(
                f"refused {email}: domain {domain} is outside the allowlist ({allowed})"
            )

    def assert_domain_allowed(self, domain: str) -> None:
        cleaned = domain.strip().lower().lstrip("@")
        if cleaned not in self.allowlist:
            allowed = ", ".join(self.allowlist) or "(empty)"
            raise PolicyError(
                f"refused domain {cleaned}: outside the allowlist ({allowed})"
            )

    def assert_writable(self, action: str) -> None:
        if self.readonly:
            raise PolicyError(f"write blocked in readonly mode: {action}")

    def filter_aliases(self, aliases: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [alias for alias in aliases if self.is_allowed(str(alias.get("email") or ""))]
