#!/usr/bin/env python3
"""Point MCP registration at a copied workspace without touching gate proofs.

``.env``, ``identities.yaml``, ``answers.json``, ``state.json``, and
``discovery.json`` stay byte-for-byte. Those bytes are part of the Python
config fingerprint. Credential paths inside ``.env`` stay as recorded so the
copied workspace still opens the same credential files (relative paths
resolve against the process working directory).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def _die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _origin(workspace: Path) -> str:
    marker = workspace / ".aliaster" / "rehearsal-origin.txt"
    if marker.is_file():
        text = marker.read_text(encoding="utf-8").strip()
        if text:
            return str(Path(text))
    registration = workspace / ".aliaster" / "mcp-registration.json"
    if registration.is_file():
        payload = json.loads(registration.read_text(encoding="utf-8"))
        command = str(payload.get("command") or "")
        suffix = "/.venv/bin/aliaster-mcp"
        if command.endswith(suffix):
            return command[: -len(suffix)]
    return ""


def _ensure_mcp_binary(workspace: Path) -> Path:
    from aliaster.template.connector import venv_mcp_command
    from aliaster.template.deploy import venv_dir

    bindir = venv_dir(workspace) / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    mcp = bindir / "aliaster-mcp"
    if mcp.is_symlink() and not mcp.exists():
        mcp.unlink()
    if not mcp.is_file():
        mcp.write_text("#!/bin/sh\nexec python3 -m aliaster.mcp\n", encoding="utf-8")
        mcp.chmod(0o755)
    elif not os.access(mcp, os.X_OK):
        mcp.chmod(mcp.stat().st_mode | 0o755)
    return venv_mcp_command(workspace)


def _rewrite_prefix(value: object, origin: str, dest: str) -> object:
    if isinstance(value, str):
        if origin and (value == origin or value.startswith(origin + "/")):
            return dest + value[len(origin) :]
        return value
    if isinstance(value, list):
        return [_rewrite_prefix(item, origin, dest) for item in value]
    if isinstance(value, dict):
        return {key: _rewrite_prefix(item, origin, dest) for key, item in value.items()}
    return value


def _write_json(path: Path, payload: object) -> None:
    mode = path.stat().st_mode if path.exists() else 0o600
    text = json.dumps(payload, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode & 0o777)


def rebind(workspace: Path) -> None:
    workspace = workspace.resolve()
    command = str(_ensure_mcp_binary(workspace))
    origin = _origin(workspace)
    dest = str(workspace)
    registration_path = workspace / ".aliaster" / "mcp-registration.json"
    if not registration_path.is_file():
        _die("mcp-registration.json is missing")
    registration = json.loads(registration_path.read_text(encoding="utf-8"))
    if not isinstance(registration, dict):
        _die("mcp-registration.json is not an object")
    rewritten = _rewrite_prefix(registration, origin, dest)
    if not isinstance(rewritten, dict):
        _die("mcp-registration.json rewrite failed")
    rewritten["command"] = command
    rewritten["args"] = []
    _write_json(registration_path, rewritten)

    cursor_path = workspace / ".aliaster" / "cursor-mcp.json"
    if cursor_path.is_file():
        cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
        cursor = _rewrite_prefix(cursor, origin, dest)
        if isinstance(cursor, dict):
            servers = cursor.get("mcpServers")
            if isinstance(servers, dict) and isinstance(servers.get("aliaster-bot"), dict):
                servers["aliaster-bot"]["command"] = command
        _write_json(cursor_path, cursor)
    print(f"rebound mcp command {command}")


def main() -> None:
    if len(sys.argv) != 2:
        _die("usage: scripts/rehearse_rebind.py <workspace>")
    rebind(Path(sys.argv[1]))


if __name__ == "__main__":
    main()
