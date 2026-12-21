"""Load slctl settings from the environment (and optional .env)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from aliaster.slctl.exceptions import ConfigError

DEFAULT_BASE_URL = "https://app.simplelogin.io"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_dotenv(path: Path) -> dict[str, str]:
    """Parse a .env file. Does not mutate ``os.environ``.

    Empty values (``KEY=`` / ``KEY=""``) are omitted so a checkout ``.env``
    cannot mask a real process-environment credential via setdefault-style
    merges.
    """
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or key in values:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if not value.strip():
            continue
        values[key] = value
    return values


def lookup_env(
    name: str,
    dotenv: Mapping[str, str] | None = None,
    default: str = "",
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Process environment wins over ``.env`` when the name is present.

    An explicit ``environ`` map (tests / injected launch env) wins first.
    Presence in process env wins even when the value is empty, so
    ``ALIASTER_DOMAIN_ALLOWLIST=`` remains deny-all rather than falling
    through to a dotenv list.
    """
    source = dotenv or {}
    if environ is not None and name in environ:
        return str(environ.get(name) or "")
    if name in os.environ:
        return os.environ[name]
    return str(source.get(name, default) or default)


def merge_runtime_environ(
    dotenv: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Compose runtime env: ``.env`` then process env then explicit ``environ``.

    Keys present in process/explicit environ overwrite dotenv, so a repo
    checkout ``.env`` cannot shadow live ``GMAIL_OAUTH_TOKEN_PATH`` /
    ``SIMPLELOGIN_API_KEY``. Do not use setdefault after loading dotenv.
    """
    merged: dict[str, str] = {}
    if dotenv:
        merged.update({str(k): str(v) for k, v in dict(dotenv).items()})
    merged.update({str(k): str(v) for k, v in os.environ.items()})
    if environ:
        merged.update({str(k): str(v) for k, v in dict(environ).items()})
    return merged


def _lookup(name: str, dotenv: dict[str, str], default: str = "") -> str:
    return lookup_env(name, dotenv, default)


def validate_base_url(url: str, *, env_name: str = "SIMPLELOGIN_BASE_URL") -> str:
    """Require https, except loopback http for local mocks.

    ``http://127.0.0.1`` and ``http://localhost`` (optional port) are allowed.
    Any other ``http://`` URL is rejected so the API key is not sent in cleartext.
    The error text never echoes the raw URL (it may contain credentials).
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise ConfigError(
            f"{env_name} must be an absolute https URL "
            "(http:// is only allowed for localhost / 127.0.0.1)."
        )
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        raise ConfigError(
            f"{env_name} must be an absolute https URL "
            "(http:// is only allowed for localhost / 127.0.0.1)."
        )
    if scheme == "https":
        return cleaned
    if scheme == "http" and host in LOOPBACK_HOSTS:
        return cleaned
    raise ConfigError(
        f"{env_name} must use https://. "
        "http:// is only allowed for loopback (127.0.0.1 or localhost)."
    )


def parse_allowlist(raw: str | None) -> tuple[str, ...]:
    """Parse a comma-separated domain allowlist.

    Missing, blank, or comma-only input is deny-all (empty tuple). There is
    no baked-in operator domain; aliases outside the configured list are
    refused by :class:`slctl.policy.Policy`.
    """
    if raw is None or not str(raw).strip():
        return ()
    domains: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        domain = part.strip().lower().lstrip("@")
        if domain and domain not in seen:
            seen.add(domain)
            domains.append(domain)
    return tuple(domains)


def default_aliaster_data_dir(*, dotenv: dict[str, str] | None = None) -> Path:
    """Well-known leaf data dir: ``$XDG_DATA_HOME/aliaster`` or ``~/.local/share/aliaster``."""
    source = dotenv or {}
    xdg = _lookup("XDG_DATA_HOME", source).strip()
    if xdg:
        return Path(xdg).expanduser() / "aliaster"
    return Path.home() / ".local" / "share" / "aliaster"


def default_audit_log_path(*, dotenv: dict[str, str] | None = None) -> Path:
    source = dotenv or {}
    explicit = _lookup("ALIASTER_AUDIT_LOG", source).strip()
    if explicit:
        return Path(explicit).expanduser()
    return default_aliaster_data_dir(dotenv=source) / "audit.log"


@dataclass(frozen=True)
class Config:
    api_key: str
    base_url: str = DEFAULT_BASE_URL
    domain_allowlist: tuple[str, ...] = ()
    readonly: bool = False
    audit_log_path: Path = field(default_factory=default_audit_log_path)

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_url", validate_base_url(self.base_url.rstrip("/")))

    @classmethod
    def from_env(cls, *, dotenv_path: Path | None = None) -> Config:
        env_file = dotenv_path if dotenv_path is not None else Path.cwd() / ".env"
        dotenv = load_dotenv(env_file)
        workspace = env_file.expanduser().resolve().parent
        from aliaster.secret_store import load_declaration, resolve_simplelogin_key

        if load_declaration(workspace).is_keychain_read:
            # Pass the real process environment (N10): a matching injected
            # SimpleLogin value is the MCP injection, a different value
            # conflicts, and an explicit empty value is deny.
            api_key = (
                resolve_simplelogin_key(
                    workspace=workspace, environ=os.environ, dotenv=dotenv
                )
                or ""
            ).strip()
        else:
            api_key = _lookup("SIMPLELOGIN_API_KEY", dotenv).strip()
        if not api_key:
            raise ConfigError(
                "SIMPLELOGIN_API_KEY is required. Copy .env.example to .env or export "
                "the key from the SimpleLogin Dashboard (API Key). Do not commit .env."
            )
        base = _lookup("SIMPLELOGIN_BASE_URL", dotenv).strip() or DEFAULT_BASE_URL
        return cls(
            api_key=api_key,
            base_url=base.rstrip("/"),
            domain_allowlist=parse_allowlist(_lookup("ALIASTER_DOMAIN_ALLOWLIST", dotenv)),
            readonly=_truthy(_lookup("ALIASTER_READONLY", dotenv)),
            audit_log_path=default_audit_log_path(dotenv=dotenv),
        )

    def __repr__(self) -> str:
        return (
            f"Config(api_key=***, base_url={self.base_url!r}, "
            f"domain_allowlist={self.domain_allowlist!r}, readonly={self.readonly}, "
            f"audit_log_path={self.audit_log_path!r})"
        )
