"""Shared SecretStore test doubles. Canaries must never appear in outputs."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from aliaster.secret_store import (
    BACKEND_KEYCHAIN,
    KEYRING_SERVICE,
    SECRET_GMAIL_OAUTH_TOKEN,
    SECRET_GMAIL_REFRESH_CACHE,
    SECRET_SIMPLELOGIN_API_KEY,
    Declaration,
    KeychainAdapter,
    declaration_path,
    keychain_username,
    save_declaration,
    workspace_identity_digest,
)

CANARY = "canary-secret-value-do-not-leak"
CANARY_SL = "canary-simplelogin-key-do-not-leak"
CANARY_REVERSE = "reply+canary@simplelogin.co"
EXAMPLE_ACCOUNT = "owner@example.com"

IDENTITIES = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    alias_provider: simplelogin
mailboxes:
  personal:
    provider: gmail
alias_providers:
  simplelogin:
    driver: simplelogin
"""

MCP_IDENTITIES = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    alias_provider: simplelogin
mailboxes:
  personal:
    provider: gmail
    account: primary
alias_providers:
  simplelogin:
    driver: simplelogin
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
      - REPLY
      - SEND
  allowlist:
    domains:
      - example.com
  daily_quota:
    default: 100
"""

HIMALAYA_IDENTITIES = """
identities:
  cursor:
    alias: cursor@example.com
    mailbox: personal
    transport: himalaya-a
mailboxes:
  personal:
    provider: himalaya
    account: primary
transports:
  himalaya-a:
    driver: himalaya
policy:
  timezone: UTC
  grants:
    grok-bot:
      - READ
"""

DESKTOP_CLIENT = {
    "installed": {
        "client_id": "client.apps.googleusercontent.com",
        "client_secret": "desktop-client-secret",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }
}


class FakeKeyring:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}
        self.calls: list[tuple[str, str, str]] = []

    def get_password(self, service: str, username: str) -> str | None:
        self.calls.append(("get", service, username))
        return self.data.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.calls.append(("set", service, username))
        self.data[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.calls.append(("delete", service, username))
        self.data.pop((service, username), None)

    def usernames(self) -> list[str]:
        return [item[2] for item in self.calls]

    def get_secret(self, store_id: str, name: str) -> str | None:
        return self.data.get((KEYRING_SERVICE, keychain_username(store_id, name)))


class CountingSpy(FakeKeyring):
    pass


class _RejectedKeyring:
    def get_password(self, service: str, username: str) -> str | None:
        return None

    def set_password(self, service: str, username: str, password: str) -> None:
        return None

    def delete_password(self, service: str, username: str) -> None:
        return None


def rejected_backend(module: str, name: str = "Keyring") -> _RejectedKeyring:
    cls = type(name, (_RejectedKeyring,), {})
    cls.__module__ = module
    return cls()


def authorized_user_bytes(**overrides: object) -> bytes:
    payload = {
        "type": "authorized_user",
        "client_id": "client.apps.googleusercontent.com",
        "client_secret": "client-secret",
        "refresh_token": "refresh-token",
        "token": "access-token",
        "expiry": "2030-01-01T00:00:00Z",
    }
    payload.update(overrides)
    return (json.dumps(payload) + "\n").encode("utf-8")


def write_secret_file(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def write_identities(workspace: Path, text: str = IDENTITIES) -> Path:
    path = workspace / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def write_state_files(workspace: Path, files: dict[str, str]) -> Path:
    folder = workspace / ".aliaster"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "state.json"
    path.write_text(
        json.dumps({"selections": {"credential_files": files}}, indent=2),
        encoding="utf-8",
    )
    return path


def write_desktop_client(path: Path) -> Path:
    return write_secret_file(path, json.dumps(DESKTOP_CLIENT) + "\n")


def sl_gmail_workspace(
    workspace: Path, *, sl: str = CANARY_SL, gmail: bytes | None = None
) -> dict[str, Path]:
    workspace.mkdir(parents=True, exist_ok=True)
    write_identities(workspace)
    sl_path = write_secret_file(workspace / "simplelogin-api-key", sl)
    gmail_path = write_secret_file(
        workspace / "gmail-token.json",
        gmail if gmail is not None else authorized_user_bytes(),
    )
    write_state_files(
        workspace,
        {
            "SIMPLELOGIN_API_KEY_FILE": str(sl_path),
            "GMAIL_OAUTH_TOKEN_PATH": str(gmail_path),
        },
    )
    return {"sl": sl_path, "gmail": gmail_path}


def declare_keychain(
    workspace: Path, *, store_id: str, migrated_from: dict | None = None
) -> None:
    from aliaster.secret_store import MigratedSource

    sources = {}
    for name, raw in dict(migrated_from or {}).items():
        sources[name] = MigratedSource(
            recorded_key=raw["recorded_key"],
            path=raw["path"],
            sha256=raw["sha256"],
        )
    save_declaration(
        Declaration(
            workspace=workspace,
            backend=BACKEND_KEYCHAIN,
            store_id=store_id,
            managed=(SECRET_GMAIL_OAUTH_TOKEN, SECRET_SIMPLELOGIN_API_KEY),
            migrated_from=sources,
            pending=None,
            created_for_realpath_sha256=workspace_identity_digest(workspace),
        )
    )


def put_managed_secrets(
    ring: FakeKeyring,
    store_id: str,
    *,
    sl: str = CANARY_SL,
    gmail: bytes | None = None,
) -> None:
    adapter = KeychainAdapter(ring, store_id=store_id)
    adapter.put(SECRET_SIMPLELOGIN_API_KEY, sl.encode("utf-8"), overwrite=True)
    adapter.put(
        SECRET_GMAIL_OAUTH_TOKEN,
        gmail if gmail is not None else authorized_user_bytes(),
        overwrite=True,
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def persist_watch_paths(workspace: Path) -> list[Path]:
    return [
        declaration_path(workspace),
        workspace / ".aliaster" / "state.json",
        workspace / ".aliaster" / "mcp-registration.json",
        workspace / "mcp.json",
        workspace / ".env",
        workspace / "cases.db",
    ]


def assert_canary_absent(
    *blobs: object,
    files: list[Path] | None = None,
    capsys: object | None = None,
    caplog: object | None = None,
) -> None:
    needles = (CANARY, CANARY_SL, CANARY_REVERSE)
    extra: list[object] = []
    if capsys is not None:
        captured = capsys.readouterr()
        extra.extend((captured.out, captured.err))
    if caplog is not None:
        extra.append(getattr(caplog, "text", ""))
    for blob in (*blobs, *extra):
        text = "" if blob is None else str(blob)
        for needle in needles:
            assert needle not in text
    for path in files or []:
        if path.exists():
            data = path.read_bytes()
            for needle in needles:
                assert needle.encode() not in data
