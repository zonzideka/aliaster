from __future__ import annotations

from pathlib import Path
import socket

import pytest


@pytest.fixture(autouse=True)
def no_external_network(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Unit tests must inject network doubles, including installed Google SDKs."""
    if request.node.get_closest_marker("live_mailbox"):
        # Each live test also requires its existing explicit env/token opt-in.
        return
    original = socket.socket.connect

    def connect(sock: socket.socket, address: object) -> None:
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            raise RuntimeError("external network is disabled in unit tests")
        original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


SAMPLE_IDENTITIES = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""


@pytest.fixture(autouse=True)
def _disable_real_keychain() -> None:
    """Tests must never touch the machine keychain. Opt in with inject_keychain."""
    from aliaster.secret_store import inject_keychain

    with inject_keychain(available=False):
        yield


@pytest.fixture(autouse=True)
def _isolate_aliaster_config_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep well-known credential files and the audit log out of the operator home.

    Also drop resolvable credential env names so ``from_env`` file injection
    cannot leak a SimpleLogin key or Gmail path into a later test.
    """
    from aliaster.credential_files import FILE_POINTER_ENV, RESOLVABLE_ENV

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("xdg-config")))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path_factory.mktemp("xdg-data")))
    for name in sorted(RESOLVABLE_ENV | frozenset(FILE_POINTER_ENV.values())):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def slctl_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    audit = tmp_path / "audit.log"
    identities = tmp_path / "identities.yaml"
    identities.write_text(SAMPLE_IDENTITIES, encoding="utf-8")
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", "https://app.simplelogin.io")
    monkeypatch.setenv("ALIASTER_DOMAIN_ALLOWLIST", "example.edu")
    monkeypatch.setenv("ALIASTER_AUDIT_LOG", str(audit))
    monkeypatch.setenv("ALIASTER_CONFIG", str(identities))
    monkeypatch.setenv("ALIASTER_CASES", str(tmp_path / "cases.db"))
    monkeypatch.delenv("ALIASTER_READONLY", raising=False)
    return audit
