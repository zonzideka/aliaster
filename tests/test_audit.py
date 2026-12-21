from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from aliaster.slctl.audit import AuditLog, redact
from aliaster.slctl.config import Config


def test_audit_is_append_only_and_omits_secrets(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "audit.log"
    config = Config(api_key="super-secret-key", audit_log_path=path)
    log = AuditLog.from_config(config)
    log.record("contact.create", alias="x@example.edu", contact="hi@cursor.com", status="ok")
    log.record("alias.toggle", alias="x@example.edu", status="denied")
    text = path.read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line]
    assert len(lines) == 2
    assert "contact.create" in text
    assert "x@example.edu" in text
    assert "hi@cursor.com" in text
    assert "super-secret-key" not in text
    assert "Authentication" not in text
    assert "body" not in text


def test_redact_replaces_api_key_and_auth_headers() -> None:
    key = "super-secret-key"
    blob = f"Authentication: {key} Authorization: Bearer abc action={key}"
    cleaned = redact(blob, secrets=(key,))
    assert key not in cleaned
    assert "Bearer abc" not in cleaned
    assert "***" in cleaned


def test_audit_never_writes_key_even_when_fields_contain_it(tmp_path: Path) -> None:
    key = "super-secret-key"
    path = tmp_path / "audit.log"
    log = AuditLog(path, secrets=(key,))
    log.record(
        f"alias.toggle Authentication: {key}",
        alias=f"x@example.edu/{key}",
        contact=f"Authorization: Bearer {key}",
        status=f"error: Authentication: {key}",
    )
    text = path.read_text(encoding="utf-8")
    assert key not in text
    assert "Authentication: ***" in text


def test_audit_file_and_dir_modes(tmp_path: Path) -> None:
    path = tmp_path / "aliaster" / "audit.log"
    log = AuditLog(path, secrets=("sekrit",))
    log.record("whoami", status="ok")
    assert "sekrit" not in path.read_text(encoding="utf-8")
    if os.name != "posix":
        return
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_custom_audit_path_does_not_chmod_preexisting_parent(tmp_path: Path) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o755)
    path = parent / "audit.log"
    log = AuditLog(path)
    log.record("whoami", status="ok")
    if os.name != "posix":
        return
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_newly_created_parents_are_0700(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "audit.log"
    log = AuditLog(path)
    log.record("whoami", status="ok")
    if os.name != "posix":
        return
    assert stat.S_IMODE((tmp_path / "a").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "a" / "b").stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_well_known_slctl_leaf_is_tightened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    data = tmp_path / "aliaster"
    data.mkdir()
    data.chmod(0o755)
    before_xdg = stat.S_IMODE(tmp_path.stat().st_mode)
    path = data / "audit.log"
    log = AuditLog(path)
    log.record("whoami", status="ok")
    if os.name != "posix":
        return
    assert stat.S_IMODE(data.stat().st_mode) == 0o700
    assert stat.S_IMODE(tmp_path.stat().st_mode) == before_xdg
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_audit_chmods_existing_world_readable_file(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text("", encoding="utf-8")
    path.chmod(0o644)
    log = AuditLog(path)
    log.record("whoami", status="ok")
    if os.name != "posix":
        return
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
