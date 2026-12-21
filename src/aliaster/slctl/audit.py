"""Append-only local audit log. Never writes the API key or message bodies."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aliaster.slctl.config import Config, default_audit_log_path, default_aliaster_data_dir

DIR_MODE = 0o700
FILE_MODE = 0o600

# Authentication / Authorization header values (with or without a colon).
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authentication|authorization)\b\s*[:=]\s*\S+")


def redact(text: str | None, secrets: Iterable[str] = ()) -> str:
    """Return ``text`` with known secrets and auth-header patterns removed.

    Used before any audit field is written. Status codes should still be short
    (``ok``, ``denied``, ``error:network``); never pass ``str(exc)`` wholesale.
    """
    if text is None:
        return ""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    out = _AUTH_HEADER_RE.sub(lambda match: f"{match.group(1)}: ***", out)
    return out


def _chmod_best_effort(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        return


def _path_key(path: Path) -> str:
    expanded = path.expanduser()
    try:
        return str(expanded.resolve())
    except OSError:
        return str(expanded)


def well_known_slctl_data_dirs(*, dotenv: dict[str, str] | None = None) -> frozenset[str]:
    """Absolute paths of the well-known ``slctl`` data directory.

    Only this leaf (not shared parents like ``~/.local/share``) may be
    chmod'd when it already exists.
    """
    dirs = {default_aliaster_data_dir(dotenv=dotenv)}
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        dirs.add(Path(xdg).expanduser() / "aliaster")
    dirs.add(Path.home() / ".local" / "share" / "aliaster")
    return frozenset(_path_key(item) for item in dirs)


def ensure_parent_dirs(path: Path, *, dotenv: dict[str, str] | None = None) -> list[Path]:
    """Create missing parents of ``path``.

    Newly created directories are chmod'd to ``DIR_MODE``. Already-existing
    parents are **never** chmod'd, except the well-known leaf data dir
    (``~/.local/share/slctl`` or ``$XDG_DATA_HOME/slctl``).

    User-supplied ``ALIASTER_AUDIT_LOG`` / ``ALIASTER_CASES`` paths may
    sit under a shared parent (``/tmp``, a team directory). Tightening
    that parent to ``0700`` would break other users; we only lock down
    directories this process created.
    """
    parent = path.expanduser().parent
    missing: list[Path] = []
    cursor = parent
    while not cursor.exists():
        missing.append(cursor)
        nxt = cursor.parent
        if nxt == cursor:
            break
        cursor = nxt

    created: list[Path] = []
    for directory in reversed(missing):
        directory.mkdir(mode=DIR_MODE, exist_ok=True)
        _chmod_best_effort(directory, DIR_MODE)
        created.append(directory)

    if parent.exists() and _path_key(parent) in well_known_slctl_data_dirs(dotenv=dotenv):
        _chmod_best_effort(parent, DIR_MODE)
    return created


def _open_append(path: Path):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    fd = os.open(path, flags, FILE_MODE)
    try:
        _chmod_best_effort(path, FILE_MODE)
        return os.fdopen(fd, "a", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


class AuditLog:
    """JSONL audit trail: time, action, alias, contact, status."""

    def __init__(self, path: Path, *, secrets: tuple[str, ...] = ()) -> None:
        self.path = path
        self.secrets = tuple(s for s in secrets if s)

    @classmethod
    def from_config(cls, config: Config) -> AuditLog:
        path = config.audit_log_path or default_audit_log_path()
        secrets = (config.api_key,) if config.api_key else ()
        return cls(path, secrets=secrets)

    def record(
        self,
        action: str,
        *,
        alias: str | None = None,
        contact: str | None = None,
        status: str = "ok",
    ) -> None:
        entry: dict[str, Any] = {
            "time": datetime.now(timezone.utc).isoformat(),
            "action": redact(action, self.secrets),
            "alias": redact(alias, self.secrets) if alias is not None else None,
            "contact": redact(contact, self.secrets) if contact is not None else None,
            "status": redact(status, self.secrets),
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        ensure_parent_dirs(self.path)
        with _open_append(self.path) as handle:
            handle.write(line + "\n")
            handle.flush()
