#!/usr/bin/env python3
"""Prove aliaster-mcp reaches stdio and answers MCP initialize.

A process that exits in ``from_env()`` before ``run_stdio`` is a failure.
This script builds a throwaway offline workspace (fake Gmail, READ-only
policy, no credentials), sends one JSON-RPC ``initialize`` request on
stdin, and requires ``result.serverInfo`` before the timeout.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Same shape as tests/test_mcp.py, narrowed so startup does not claim SEND
# and therefore does not need an alias-provider credential.
_IDENTITIES = """\
identities:
  smoke:
    alias: smoke@example.com
    mailbox: personal
    send_mode: read-only
mailboxes:
  personal:
    provider: gmail
    account: smoke-primary
policy:
  timezone: UTC
  grants:
    smoke:
      - READ
"""

_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
}

# Parent environment keys that are safe to forward. Aliaster and credential
# variables are never copied, so a developer shell cannot leak a real secret
# into this offline process.
_PASSTHROUGH = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


def _fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def resolve_command(explicit: str | None) -> list[str]:
    """Prefer the aliaster-mcp installed next to this interpreter."""
    if explicit:
        parts = shlex.split(explicit)
        if not parts:
            raise SystemExit("empty --command")
        return parts
    # Do not resolve the interpreter. venv ``python`` is a symlink to the base
    # executable, and the console script lives beside the symlink.
    sibling = Path(sys.executable).parent / "aliaster-mcp"
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return [str(sibling)]
    found = shutil.which("aliaster-mcp")
    if found:
        return [found]
    raise SystemExit(
        "aliaster-mcp was not found next to this Python or on PATH"
    )


def _child_env(workspace: Path) -> dict[str, str]:
    env = {key: os.environ[key] for key in _PASSTHROUGH if os.environ.get(key)}
    env.update(
        {
            "HOME": str(workspace),
            "TMPDIR": str(workspace),
            "XDG_CONFIG_HOME": str(workspace / "config"),
            "XDG_DATA_HOME": str(workspace / "data"),
            "XDG_CACHE_HOME": str(workspace / "cache"),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "ALIASTER_CONFIG": str(workspace / "identities.yaml"),
            "ALIASTER_CASES": str(workspace / "cases.db"),
            "ALIASTER_AGENT": "smoke",
            "ALIASTER_GMAIL_FAKE": "1",
            "ALIASTER_AUDIT_LOG": str(workspace / "audit.log"),
        }
    )
    return env


def _server_info(stdout: str) -> dict[str, object] | None:
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        result = payload.get("result")
        if not isinstance(result, dict):
            continue
        info = result.get("serverInfo")
        if isinstance(info, dict) and info.get("name") and info.get("version"):
            return info
    return None


def smoke(command: list[str], *, timeout: float) -> int:
    if timeout <= 0:
        return _fail("timeout must be positive")
    with tempfile.TemporaryDirectory(prefix="aliaster-mcp-smoke-") as raw:
        workspace = Path(raw)
        (workspace / "identities.yaml").write_text(_IDENTITIES, encoding="utf-8")
        for name in ("config", "data", "cache"):
            (workspace / name).mkdir()
        request = json.dumps(_INITIALIZE) + "\n"
        try:
            completed = subprocess.run(
                command,
                input=request,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=workspace,
                env=_child_env(workspace),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _fail(
                f"aliaster-mcp did not answer initialize within {timeout:g}s"
            )
    stderr = completed.stderr or ""
    if "ImportError" in stderr or "ModuleNotFoundError" in stderr:
        return _fail("aliaster-mcp failed to import\n" + stderr)
    info = _server_info(completed.stdout or "")
    if info is None:
        detail = stderr.strip() or (completed.stdout or "").strip() or "(no output)"
        return _fail(
            "aliaster-mcp did not return result.serverInfo "
            f"(exit {completed.returncode})\n{detail}"
        )
    if completed.returncode != 0:
        return _fail(
            "aliaster-mcp returned serverInfo but exited "
            f"{completed.returncode}\n{stderr.strip()}"
        )
    print(f"aliaster-mcp initialize ok: {info['name']} {info['version']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--command",
        help="aliaster-mcp executable. Default: beside this Python, else PATH.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20,
        help="Seconds to wait for initialize. Timeout is a failure.",
    )
    args = parser.parse_args(argv)
    try:
        command = resolve_command(args.command)
    except SystemExit as exc:
        text = exc.code if isinstance(exc.code, str) else "aliaster-mcp was not found"
        return _fail(str(text))
    return smoke(command, timeout=args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
