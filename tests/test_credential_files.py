"""Secret-safe credential file resolution for local MCP / stdio hosts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from aliaster.credential_files import (
    apply_credential_files_to_environ,
    assert_secret_file_perms,
    resolve_credential_environ,
    resolved_credential_source,
)
from aliaster.exceptions import IdentityConfigError

CANARY = "canary-secret-value-do-not-print"

_SL_GMAIL_YAML = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: gmail-a
    send_mode: reply-only
mailboxes:
  forwarding:
    provider: gmail
    email: owner@example.net
transports:
  gmail-a:
    driver: gmail
alias_providers:
  simplelogin-a:
    driver: simplelogin
"""

_SL_IMAP_YAML = """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: imap-a
    send_mode: reply-only
mailboxes:
  forwarding:
    provider: imap
    email: owner@example.net
transports:
  imap-a:
    driver: imap_smtp
alias_providers:
  simplelogin-a:
    driver: simplelogin
"""


def _secret_file(path: Path, contents: str = CANARY, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    path.chmod(mode)
    return path


def _sl_gmail_workspace(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "identities.yaml").write_text(_SL_GMAIL_YAML, encoding="utf-8")
    return path


def _sl_imap_workspace(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "identities.yaml").write_text(_SL_IMAP_YAML, encoding="utf-8")
    return path


def _gmail_state_workspace(path: Path, selections: dict) -> Path:
    workspace = _sl_gmail_workspace(path)
    aliaster = workspace / ".aliaster"
    aliaster.mkdir()
    (aliaster / "state.json").write_text(
        json.dumps({"selections": selections}), encoding="utf-8"
    )
    return workspace


def test_assert_secret_file_perms_rejects_group_readable(
    tmp_path: Path,
) -> None:
    path = _secret_file(tmp_path / "simplelogin-api-key", mode=0o640)
    with pytest.raises(IdentityConfigError, match="group- or world-readable") as exc:
        assert_secret_file_perms(path, env_name="SIMPLELOGIN_API_KEY")
    text = str(exc.value)
    assert CANARY not in text
    assert str(path) not in text
    assert "simplelogin-api-key" not in text


def test_assert_secret_file_perms_rejects_symlink(tmp_path: Path) -> None:
    real = _secret_file(tmp_path / "real.key")
    link = tmp_path / "link.key"
    link.symlink_to(real)
    with pytest.raises(IdentityConfigError, match="symlink") as exc:
        assert_secret_file_perms(link, env_name="SIMPLELOGIN_API_KEY")
    text = str(exc.value)
    assert CANARY not in text
    assert str(link) not in text
    assert str(real) not in text


def test_assert_secret_file_perms_rejects_other_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _secret_file(tmp_path / "sl.key")
    real_uid = os.getuid()
    monkeypatch.setattr("os.getuid", lambda: real_uid + 1)
    with pytest.raises(IdentityConfigError, match="not owned") as exc:
        assert_secret_file_perms(path, env_name="SIMPLELOGIN_API_KEY")
    assert CANARY not in str(exc.value)
    assert str(path) not in str(exc.value)


def test_assert_secret_file_perms_rejects_world_writable_parent(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "wide"
    parent.mkdir()
    path = _secret_file(parent / "sl.key")
    parent.chmod(0o777)
    with pytest.raises(IdentityConfigError, match="group- or world-writable") as exc:
        assert_secret_file_perms(path, env_name="SIMPLELOGIN_API_KEY")
    assert CANARY not in str(exc.value)
    assert str(path) not in str(exc.value)


def test_resolve_from_file_pointer_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = _secret_file(tmp_path / "sl.key")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    overlay = resolve_credential_environ(
        workspace=tmp_path,
        environ={"SIMPLELOGIN_API_KEY_FILE": str(key_file)},
    )
    assert overlay["SIMPLELOGIN_API_KEY"] == CANARY


def test_resolve_from_registration_and_state_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _secret_file(tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}')
    key_file = _secret_file(tmp_path / "sl.key")
    aliaster = tmp_path / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {
                "enabled": False,
                "command": "aliaster-mcp",
                "credential_files": {
                    "SIMPLELOGIN_API_KEY": str(key_file),
                    "GMAIL_OAUTH_TOKEN_PATH": str(token),
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    overlay = resolve_credential_environ(workspace=tmp_path)
    assert overlay["SIMPLELOGIN_API_KEY"] == CANARY
    assert overlay["GMAIL_OAUTH_TOKEN_PATH"] == str(token)


def test_resolve_well_known_files_scoped_to_configured_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    cred_dir = xdg / "aliaster"
    _secret_file(cred_dir / "simplelogin-api-key")
    token = _secret_file(cred_dir / "gmail-token.json", contents='{"refresh_token":"x"}')
    _secret_file(cred_dir / "addy-api-key", contents="addy-should-be-ignored", mode=0o644)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("ADDY_API_KEY", raising=False)
    workspace = _sl_gmail_workspace(tmp_path / "bot")
    overlay = resolve_credential_environ(workspace=workspace)
    assert "SIMPLELOGIN_API_KEY" not in overlay
    assert overlay["GMAIL_OAUTH_TOKEN_PATH"] == str(token)
    assert "ADDY_API_KEY" not in overlay


def test_well_known_not_scanned_without_configured_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    cred_dir = xdg / "aliaster"
    _secret_file(cred_dir / "simplelogin-api-key")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    overlay = resolve_credential_environ(workspace=tmp_path / "empty-bot")
    assert overlay == {}


def test_missing_explicit_file_fails_closed_without_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing-sl.key"
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(IdentityConfigError, match="missing or unreadable") as exc:
        resolve_credential_environ(
            workspace=tmp_path,
            environ={"SIMPLELOGIN_API_KEY_FILE": str(missing)},
        )
    text = str(exc.value)
    assert CANARY not in text
    assert str(missing) not in text


def test_process_env_path_still_requires_secret_perms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _secret_file(
        tmp_path / "gmail-token.json",
        contents='{"refresh_token":"x"}',
        mode=0o644,
    )
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", str(token))
    with pytest.raises(IdentityConfigError, match="group- or world-readable") as exc:
        resolve_credential_environ(
            workspace=tmp_path,
            environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)},
        )
    text = str(exc.value)
    assert "refresh_token" not in text
    assert str(token) not in text


def test_explicit_empty_process_env_is_not_filled_from_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = _secret_file(tmp_path / "sl.key", contents="from-file")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    overlay = resolve_credential_environ(
        workspace=tmp_path,
        environ={
            "SIMPLELOGIN_API_KEY": "",
            "SIMPLELOGIN_API_KEY_FILE": str(key_file),
        },
    )
    assert "SIMPLELOGIN_API_KEY" not in overlay


def test_pointer_and_registration_conflict_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = _secret_file(tmp_path / "a.key", contents="aaa")
    second = _secret_file(tmp_path / "b.key", contents="bbb")
    aliaster = tmp_path / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {
                "credential_files": {"SIMPLELOGIN_API_KEY": str(second)},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(IdentityConfigError, match="sources conflict") as exc:
        resolve_credential_environ(
            workspace=tmp_path,
            environ={"SIMPLELOGIN_API_KEY_FILE": str(first)},
        )
    text = str(exc.value)
    assert "aaa" not in text
    assert "bbb" not in text
    assert str(first) not in text
    assert str(second) not in text


def test_state_and_registration_conflict_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registration_key = _secret_file(tmp_path / "reg.key", contents="from-registration")
    state_key = _secret_file(tmp_path / "state.key", contents="from-state")
    aliaster = tmp_path / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {"credential_files": {"SIMPLELOGIN_API_KEY": str(registration_key)}}
        ),
        encoding="utf-8",
    )
    (aliaster / "state.json").write_text(
        json.dumps(
            {
                "selections": {
                    "credential_files": {"SIMPLELOGIN_API_KEY_FILE": str(state_key)}
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(IdentityConfigError, match="sources conflict") as exc:
        resolve_credential_environ(workspace=tmp_path)
    assert "from-registration" not in str(exc.value)
    assert "from-state" not in str(exc.value)


def test_state_and_registration_agree_when_paths_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _secret_file(tmp_path / "same.key", contents="shared")
    aliaster = tmp_path / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps({"credential_files": {"SIMPLELOGIN_API_KEY": str(key)}}),
        encoding="utf-8",
    )
    (aliaster / "state.json").write_text(
        json.dumps(
            {
                "selections": {
                    "credential_files": {"SIMPLELOGIN_API_KEY_FILE": str(key)}
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    overlay = resolve_credential_environ(workspace=tmp_path)
    assert overlay["SIMPLELOGIN_API_KEY"] == "shared"


def test_multi_deployment_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    _secret_file(xdg / "aliaster" / "simplelogin-api-key", contents="global-sl")
    _secret_file(
        xdg / "aliaster" / "gmail-token.json",
        contents='{"refresh_token":"global"}',
    )
    bot_a = _sl_gmail_workspace(tmp_path / "bot-a")
    bot_b = _sl_gmail_workspace(tmp_path / "bot-b")
    key_a = _secret_file(tmp_path / "a.key", contents="sl-a")
    key_b = _secret_file(tmp_path / "b.key", contents="sl-b")
    token_a = _secret_file(tmp_path / "a-gmail.json", contents='{"refresh_token":"a"}')
    token_b = _secret_file(tmp_path / "b-gmail.json", contents='{"refresh_token":"b"}')
    for bot, key, token in ((bot_a, key_a, token_a), (bot_b, key_b, token_b)):
        aliaster = bot / ".aliaster"
        aliaster.mkdir()
        (aliaster / "mcp-registration.json").write_text(
            json.dumps(
                {
                    "credential_files": {
                        "SIMPLELOGIN_API_KEY": str(key),
                        "GMAIL_OAUTH_TOKEN_PATH": str(token),
                    }
                }
            ),
            encoding="utf-8",
        )
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    overlay_a = resolve_credential_environ(workspace=bot_a)
    overlay_b = resolve_credential_environ(workspace=bot_b)
    assert overlay_a["SIMPLELOGIN_API_KEY"] == "sl-a"
    assert overlay_b["SIMPLELOGIN_API_KEY"] == "sl-b"
    assert overlay_a["GMAIL_OAUTH_TOKEN_PATH"] == str(token_a)
    assert overlay_b["GMAIL_OAUTH_TOKEN_PATH"] == str(token_b)
    assert overlay_a["SIMPLELOGIN_API_KEY"] != overlay_b["SIMPLELOGIN_API_KEY"]


def test_apply_does_not_overwrite_existing_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = _secret_file(tmp_path / "sl.key", contents="already-set")
    env = {
        "SIMPLELOGIN_API_KEY": "already-set",
        "SIMPLELOGIN_API_KEY_FILE": str(key_file),
    }
    applied = apply_credential_files_to_environ(workspace=tmp_path, environ=env)
    assert "SIMPLELOGIN_API_KEY" not in applied
    assert env["SIMPLELOGIN_API_KEY"] == "already-set"


def test_raw_and_file_different_values_fail_closed(tmp_path: Path) -> None:
    key_file = _secret_file(tmp_path / "sl.key", contents="from-file")
    with pytest.raises(IdentityConfigError, match="sources conflict") as exc:
        apply_credential_files_to_environ(
            workspace=tmp_path,
            environ={
                "SIMPLELOGIN_API_KEY": "already-set",
                "SIMPLELOGIN_API_KEY_FILE": str(key_file),
            },
        )
    text = str(exc.value)
    assert "already-set" not in text
    assert "from-file" not in text
    assert str(key_file) not in text


def test_placeholder_is_replaced_by_explicit_file(tmp_path):
    key_file = _secret_file(tmp_path / "sl.key")
    env = {"SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}",
           "SIMPLELOGIN_API_KEY_FILE": str(key_file)}
    assert "SIMPLELOGIN_API_KEY" in apply_credential_files_to_environ(workspace=tmp_path, environ=env)
    assert env["SIMPLELOGIN_API_KEY"] == CANARY


def test_resolved_source_matches_apply_for_placeholder_and_file(tmp_path, monkeypatch):
    key_file = _secret_file(tmp_path / "sl.key")
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY_FILE", raising=False)
    file_only = resolved_credential_source(
        workspace=tmp_path, environ={"SIMPLELOGIN_API_KEY_FILE": str(key_file)}
    )
    placeholder = resolved_credential_source(
        workspace=tmp_path,
        environ={
            "SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}",
            "SIMPLELOGIN_API_KEY_FILE": str(key_file),
        },
    )
    raw = resolved_credential_source(
        workspace=tmp_path, environ={"SIMPLELOGIN_API_KEY": CANARY}
    )
    assert file_only["SIMPLELOGIN_API_KEY"] == CANARY
    assert placeholder["SIMPLELOGIN_API_KEY"] == CANARY
    assert raw["SIMPLELOGIN_API_KEY"] == CANARY
    (tmp_path / ".env").write_text(
        f"SIMPLELOGIN_API_KEY=${{secret:SIMPLELOGIN_API_KEY}}\n"
        f"SIMPLELOGIN_API_KEY_FILE={key_file}\n",
        encoding="utf-8",
    )
    dotenv = resolved_credential_source(
        workspace=tmp_path, dotenv_path=tmp_path / ".env", environ={}
    )
    assert dotenv["SIMPLELOGIN_API_KEY"] == CANARY


@pytest.mark.parametrize("contents", [b"\xff\xfe", b"x" * (1024 * 1024 + 1)])
def test_invalid_or_oversized_secret_is_rejected_without_contents(tmp_path, contents, monkeypatch):
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    key_file = _secret_file(tmp_path / "sl.key")
    key_file.write_bytes(contents)
    with pytest.raises(IdentityConfigError) as exc:
        resolve_credential_environ(workspace=tmp_path, environ={"SIMPLELOGIN_API_KEY_FILE": str(key_file)})
    assert str(key_file) not in str(exc.value)
    assert CANARY not in str(exc.value)


def test_permission_change_between_stat_and_open_is_rejected(tmp_path, monkeypatch):
    path = _secret_file(tmp_path / "sl.key")
    path.chmod(0o644)
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(IdentityConfigError, match="group- or world-readable"):
        resolve_credential_environ(workspace=tmp_path, environ={"SIMPLELOGIN_API_KEY_FILE": str(path)})


def test_live_credential_fingerprint_rejects_fifo_without_blocking(tmp_path):
    import os
    from aliaster.template.fingerprint import live_credential_material
    fifo = tmp_path / "token.pipe"
    os.mkfifo(fifo)
    with pytest.raises(IdentityConfigError):
        live_credential_material(tmp_path, environ={"GMAIL_OAUTH_TOKEN_PATH": str(fifo)})


def test_running_mcp_refreshes_owned_secret_files_and_honors_host_override(tmp_path, monkeypatch):
    from aliaster.gmail import FakeGmailClient
    from aliaster.mcp import MailMcpServer
    from tests.test_mcp import YAML

    config = tmp_path / "identities.yaml"
    config.write_text(YAML)
    key_file = _secret_file(tmp_path / "sl.key", contents="first-key")
    for name, value in {
        "ALIASTER_CONFIG": str(config), "ALIASTER_CASES": str(tmp_path / "cases.db"),
        "ALIASTER_AGENT": "grok-bot",
        "SIMPLELOGIN_API_KEY_FILE": str(key_file), "ALIASTER_DOMAIN_ALLOWLIST": "example.edu",
    }.items():
        monkeypatch.setenv(name, value)
    with MailMcpServer.from_env(gmail_client=FakeGmailClient()) as server:
        first = server._session
        key_file.write_text("second-key")
        assert not server.call_tool("mail.search_mail", {"query": ""}).is_error
        assert server._session is not first
        assert server._session.config.api_key == "second-key"
        key_file.chmod(0o644)
        assert server.call_tool("mail.search_mail", {"query": ""}).is_error
        key_file.chmod(0o600)
        assert not server.call_tool("mail.search_mail", {"query": ""}).is_error
        key_file.unlink()
        assert server.call_tool("mail.search_mail", {"query": ""}).is_error
        monkeypatch.setenv("SIMPLELOGIN_API_KEY", "explicit-host-key")
        assert not server.call_tool("mail.search_mail", {"query": ""}).is_error
        assert server._session.config.api_key == "explicit-host-key"


@pytest.mark.parametrize("source", ["environment", "private_file"])
def test_running_mcp_rebuilds_imap_client_after_password_rotation(tmp_path, monkeypatch, source):
    """Construct clients offline; never contact an IMAP or SMTP server."""
    from aliaster.mcp import MailMcpServer
    from tests.test_imap_smtp import YAML

    config = tmp_path / "identities.yaml"
    config.write_text(YAML.replace("state: CREATED", "state: ACTIVE").replace("send_mode: new-thread", "send_mode: read-only") + '\npolicy:\n  grants:\n    local-user: [READ]\n')
    for key, value in {
        "ALIASTER_CONFIG": str(config), "ALIASTER_CASES": str(tmp_path / "cases.db"),
        "ALIASTER_AGENT": "local-user", "ALIASTER_IMAP_HOST": "imap.invalid",
        "ALIASTER_SMTP_HOST": "smtp.invalid", "ALIASTER_IMAP_SMTP_USERNAME": "test-user",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ALIASTER_IMAP_SMTP_FAKE", raising=False)
    monkeypatch.delenv("ALIASTER_TEMPLATE_WORKSPACE", raising=False)
    secret = tmp_path / "private-password"
    if source == "private_file":
        secret.write_text("test-old-password")
        secret.chmod(0o600)
        monkeypatch.delenv("ALIASTER_IMAP_SMTP_PASSWORD", raising=False)
        monkeypatch.setenv("ALIASTER_IMAP_SMTP_PASSWORD_FILE", str(secret))
    else:
        monkeypatch.setenv("ALIASTER_IMAP_SMTP_PASSWORD", "test-old-password")
    try:
        with MailMcpServer.from_env() as server:
            client = server._pool.primary_adapter()._client
            assert client._password == "test-old-password"
            if source == "private_file":
                secret.write_text("test-new-password")
            else:
                monkeypatch.setenv("ALIASTER_IMAP_SMTP_PASSWORD", "test-new-password")
            server._sync_live_workspace()
            rebuilt = server._pool.primary_adapter()._client
            assert rebuilt is not client
            assert rebuilt._password == "test-new-password"
    finally:
        if source == "private_file":
            monkeypatch.delenv("ALIASTER_IMAP_SMTP_PASSWORD", raising=False)


def test_refresh_rereads_file_backed_values(tmp_path: Path) -> None:
    key_file = _secret_file(tmp_path / "sl.key", contents="first-secret")
    env: dict[str, str] = {"SIMPLELOGIN_API_KEY_FILE": str(key_file)}
    apply_credential_files_to_environ(workspace=tmp_path, environ=env)
    assert env["SIMPLELOGIN_API_KEY"] == "first-secret"
    key_file.write_text("rotated-secret", encoding="utf-8")
    key_file.chmod(0o600)
    apply_credential_files_to_environ(
        workspace=tmp_path,
        environ=env,
        refresh=True,
        preserve=(),
    )
    assert env["SIMPLELOGIN_API_KEY"] == "rotated-secret"
    assert "first-secret" not in env["SIMPLELOGIN_API_KEY"]


def test_explicit_empty_environ_does_not_read_os_environ_file_pointer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leaked = _secret_file(tmp_path / "leaked.key", contents="from-process")
    monkeypatch.setenv("SIMPLELOGIN_API_KEY_FILE", str(leaked))
    overlay = resolve_credential_environ(workspace=tmp_path, environ={})
    assert overlay == {}
    assert "from-process" not in overlay.values()


def test_process_empty_denies_file_fill_even_when_environ_arg_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = _secret_file(tmp_path / "sl.key", contents="from-file")
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "")
    overlay = resolve_credential_environ(
        workspace=tmp_path,
        environ={"SIMPLELOGIN_API_KEY_FILE": str(key_file)},
    )
    assert "SIMPLELOGIN_API_KEY" not in overlay


def test_identity_without_transports_catalog_defaults_to_gmail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """runtime.py defaults a missing transports: catalog to Gmail."""
    from aliaster.credential_files import configured_credential_env_names

    workspace = tmp_path / "no-transport"
    workspace.mkdir()
    (workspace / "identities.yaml").write_text(
        """
identities:
  notes:
    alias: notes@aliases.example
    mailbox: notes-box
    send_mode: read-only
mailboxes:
  notes-box:
    email: notes@example.net
""",
        encoding="utf-8",
    )
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    token = _secret_file(
        xdg / "aliaster" / "gmail-token.json", contents='{"refresh_token":"x"}'
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    assert "GMAIL_OAUTH_TOKEN_PATH" in configured_credential_env_names(workspace)
    overlay = resolve_credential_environ(workspace=workspace, environ={})
    assert overlay["GMAIL_OAUTH_TOKEN_PATH"] == str(token)


def test_ancestor_world_writable_without_sticky_is_rejected(tmp_path: Path) -> None:
    ancestor = tmp_path / "wide"
    parent = ancestor / "safe"
    parent.mkdir(parents=True)
    path = _secret_file(parent / "sl.key")
    ancestor.chmod(0o777)
    with pytest.raises(IdentityConfigError, match="group- or world-writable"):
        assert_secret_file_perms(path, env_name="SIMPLELOGIN_API_KEY")


def test_capture_skips_well_known_gmail_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import capture_credential_file_paths, well_known_credential_path

    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    token = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert token is not None
    _secret_file(token, contents='{"refresh_token":"x"}')
    stored = capture_credential_file_paths({"GMAIL_OAUTH_TOKEN_PATH": str(token)})
    assert "GMAIL_OAUTH_TOKEN_PATH" not in stored


def test_assert_gmail_account_matches_binding_uses_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        digest_secret_file,
    )

    token = _secret_file(tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}')
    digest = digest_secret_file(token, env_name="GMAIL_OAUTH_TOKEN_PATH")
    workspace = _gmail_state_workspace(
        tmp_path / "bot",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": digest,
            },
        },
    )

    def _forbidden(_environ, **_kwargs):
        raise AssertionError("live Gmail profile must not run on cache hit")

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _forbidden
    )
    assert_gmail_account_matches_binding(
        workspace, {"GMAIL_OAUTH_TOKEN_PATH": str(token)}, live=False
    )


def test_explicit_gmail_oauth_token_path_symlink_is_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#59 host-injected Gmail symlink: explicit path, target still 0600."""
    from aliaster.credential_files import digest_secret_file

    target = _secret_file(
        tmp_path / "host-token.json", contents='{"refresh_token":"injected"}'
    )
    link = tmp_path / "injected.json"
    link.symlink_to(target)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    env = {"GMAIL_OAUTH_TOKEN_PATH": str(link)}
    apply_credential_files_to_environ(workspace=tmp_path, environ=env)
    assert env["GMAIL_OAUTH_TOKEN_PATH"] == str(link)
    assert_secret_file_perms(link, env_name="GMAIL_OAUTH_TOKEN_PATH")
    digest = digest_secret_file(link, env_name="GMAIL_OAUTH_TOKEN_PATH")
    assert digest == hashlib.sha256(target.read_bytes()).hexdigest()


def test_explicit_gmail_symlink_target_must_still_be_private(tmp_path: Path) -> None:
    target = _secret_file(
        tmp_path / "wide-token.json",
        contents='{"refresh_token":"x"}',
        mode=0o644,
    )
    link = tmp_path / "injected.json"
    link.symlink_to(target)
    with pytest.raises(IdentityConfigError, match="group- or world-readable"):
        assert_secret_file_perms(link, env_name="GMAIL_OAUTH_TOKEN_PATH")


def test_well_known_gmail_token_symlink_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import well_known_credential_path

    target = _secret_file(
        tmp_path / "real-token.json", contents='{"refresh_token":"x"}'
    )
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    known.parent.mkdir(parents=True)
    known.symlink_to(target)
    with pytest.raises(IdentityConfigError, match="symlink"):
        assert_secret_file_perms(known, env_name="GMAIL_OAUTH_TOKEN_PATH")
    workspace = _sl_gmail_workspace(tmp_path / "bot")
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    with pytest.raises(IdentityConfigError, match="symlink"):
        resolve_credential_environ(workspace=workspace, environ={})


def test_assert_gmail_well_known_without_cache_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        well_known_credential_path,
    )

    workspace = _gmail_state_workspace(
        tmp_path / "bot", {"account_address": "owner@example.net"}
    )
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    token = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert token is not None
    _secret_file(token, contents='{"refresh_token":"x"}')
    with pytest.raises(IdentityConfigError, match="not bound"):
        assert_gmail_account_matches_binding(
            workspace,
            {"GMAIL_OAUTH_TOKEN_PATH": str(token), "ALIASTER_GMAIL_FAKE": "1"},
            live=False,
        )


def test_capture_records_file_pointer_from_dotenv(tmp_path: Path) -> None:
    from aliaster.credential_files import capture_credential_file_paths

    key_file = _secret_file(tmp_path / "sl.key")
    token = _secret_file(tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}')
    (tmp_path / ".env").write_text(
        f"SIMPLELOGIN_API_KEY_FILE={key_file}\nGMAIL_OAUTH_TOKEN_PATH={token}\n",
        encoding="utf-8",
    )
    stored = capture_credential_file_paths({}, dotenv_path=tmp_path / ".env")
    assert stored["SIMPLELOGIN_API_KEY_FILE"] == str(key_file)
    assert stored["GMAIL_OAUTH_TOKEN_PATH"] == str(token)


def test_live_credential_material_respects_process_empty_when_environ_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.template.fingerprint import live_credential_material

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}'
    )
    (workspace / ".env").write_text(
        "SIMPLELOGIN_API_KEY=dotenv-secret\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "")
    material = live_credential_material(
        workspace, environ={"GMAIL_OAUTH_TOKEN_PATH": str(token)}
    )
    assert material["alias_values"]["SIMPLELOGIN_API_KEY"] == ""


def test_assert_gmail_cache_digest_mismatch_fails_closed_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        digest_secret_file,
    )

    original = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"original"}'
    )
    digest = digest_secret_file(original, env_name="GMAIL_OAUTH_TOKEN_PATH")
    workspace = _gmail_state_workspace(
        tmp_path / "bot",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": digest,
            },
        },
    )
    rotated = _secret_file(
        tmp_path / "rotated-token.json", contents='{"refresh_token":"rotated"}'
    )

    def _forbidden(_environ, **_kwargs):
        raise AssertionError("live Gmail profile must not run on cache mismatch")

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _forbidden
    )
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ):
        assert_gmail_account_matches_binding(
            workspace, {"GMAIL_OAUTH_TOKEN_PATH": str(rotated)}, live=False
        )


def test_merge_dotenv_path_vars_copies_paths_not_secrets(tmp_path: Path) -> None:
    from aliaster.credential_files import merge_dotenv_path_vars

    token = str(tmp_path / "gmail-token.json")
    target: dict[str, str] = {}
    merge_dotenv_path_vars(
        target,
        {
            "GMAIL_OAUTH_TOKEN_PATH": token,
            "SIMPLELOGIN_API_KEY": "dotenv-secret",
            "SIMPLELOGIN_API_KEY_FILE": str(tmp_path / "sl.key"),
        },
    )
    assert target["GMAIL_OAUTH_TOKEN_PATH"] == token
    assert target["SIMPLELOGIN_API_KEY_FILE"] == str(tmp_path / "sl.key")
    assert "SIMPLELOGIN_API_KEY" not in target


def test_assert_gmail_account_matches_binding_live_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import assert_gmail_account_matches_binding

    token = _secret_file(tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}')
    workspace = _gmail_state_workspace(
        tmp_path / "bot", {"account_address": "owner@example.net"}
    )
    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email",
        lambda _environ, **_kwargs: "other@example.net",
    )
    with pytest.raises(IdentityConfigError, match="does not match"):
        assert_gmail_account_matches_binding(
            workspace, {"GMAIL_OAUTH_TOKEN_PATH": str(token)}, live=True
        )


def test_resolve_ignores_world_readable_gac_when_gmail_path_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.template.fingerprint import live_credential_material

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"x"}'
    )
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "GOOGLE_APPLICATION_CREDENTIALS": str(adc),
        },
    )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay
    material = live_credential_material(
        workspace,
        environ={
            "GMAIL_OAUTH_TOKEN_PATH": str(token),
            "GOOGLE_APPLICATION_CREDENTIALS": str(adc),
        },
    )
    assert material["files"]["GOOGLE_APPLICATION_CREDENTIALS"] == ""
    assert material["files"]["GMAIL_OAUTH_TOKEN_PATH"] == hashlib.sha256(
        token.read_bytes()
    ).hexdigest()


def test_resolve_ignores_world_readable_gac_without_gmail_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        gmail_account_binding_record,
    )

    workspace = _sl_imap_workspace(tmp_path / "bot")
    aliaster = workspace / ".aliaster"
    aliaster.mkdir()
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    (aliaster / "state.json").write_text(
        json.dumps(
            {
                "selections": {
                    "account_address": "owner@example.net",
                    "transport_driver": "imap_smtp",
                    "gmail_account_binding": {
                        "account": "owner@example.net",
                        "token_digest": "stale-digest",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert overlay == {}
    assert (
        gmail_account_binding_record(
            {"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
            "owner@example.net",
            workspace=workspace,
        )
        == {}
    )
    assert_gmail_account_matches_binding(
        workspace,
        {"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
        live=False,
    )


def test_gac_gmail_fallback_still_requires_secret_perms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _sl_gmail_workspace(tmp_path / "bot")
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    with pytest.raises(IdentityConfigError, match="group- or world-readable") as exc:
        resolve_credential_environ(
            workspace=workspace,
            environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
        )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in str(exc.value)
    assert "GMAIL_OAUTH_TOKEN_PATH" in str(exc.value)
    assert str(adc) not in str(exc.value)


def test_gac_gmail_fallback_uses_gmail_token_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        digest_secret_file,
        gmail_account_binding_record,
    )
    from aliaster.template.fingerprint import live_credential_material

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    target = _secret_file(
        tmp_path / "host-token.json", contents='{"refresh_token":"injected"}'
    )
    link = tmp_path / "gac-injected.json"
    link.symlink_to(target)
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(link)},
    )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay
    digest = digest_secret_file(link, env_name="GOOGLE_APPLICATION_CREDENTIALS")
    assert digest == hashlib.sha256(target.read_bytes()).hexdigest()
    record = gmail_account_binding_record(
        {"GOOGLE_APPLICATION_CREDENTIALS": str(link)},
        "owner@example.net",
        workspace=workspace,
    )
    assert record["token_digest"] == digest
    material = live_credential_material(
        workspace, environ={"GOOGLE_APPLICATION_CREDENTIALS": str(link)}
    )
    assert material["files"]["GMAIL_OAUTH_TOKEN_PATH"] == digest
    assert material["files"]["GOOGLE_APPLICATION_CREDENTIALS"] == ""


def test_well_known_gmail_token_ignores_world_readable_gac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import well_known_credential_path

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    _secret_file(known, contents='{"refresh_token":"well-known"}')
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert overlay["GMAIL_OAUTH_TOKEN_PATH"] == str(known)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay


def test_standalone_resolve_ignores_world_readable_gac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        apply_credential_files_to_environ,
        capture_credential_file_paths,
    )

    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=None,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay
    env = {"GOOGLE_APPLICATION_CREDENTIALS": str(adc)}
    apply_credential_files_to_environ(dotenv_path=tmp_path / ".env", environ=env)
    assert env["GOOGLE_APPLICATION_CREDENTIALS"] == str(adc)
    stored = capture_credential_file_paths(
        {"GOOGLE_APPLICATION_CREDENTIALS": str(adc)}
    )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in stored


def test_imap_workspace_well_known_gmail_path_does_not_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        capture_credential_file_paths,
        well_known_credential_path,
    )

    workspace = _sl_imap_workspace(tmp_path / "bot")
    (workspace / ".aliaster").mkdir()
    (workspace / ".aliaster" / "state.json").write_text(
        json.dumps(
            {
                "selections": {
                    "account_address": "owner@example.net",
                    "transport_driver": "imap_smtp",
                }
            }
        ),
        encoding="utf-8",
    )
    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    _secret_file(known, contents='{"refresh_token":"x"}', mode=0o644)
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GMAIL_OAUTH_TOKEN_PATH": str(known)},
    )
    assert "GMAIL_OAUTH_TOKEN_PATH" not in overlay
    assert_gmail_account_matches_binding(
        workspace,
        {"GMAIL_OAUTH_TOKEN_PATH": str(known)},
        live=False,
    )
    stored = capture_credential_file_paths(
        {"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
        workspace=workspace,
    )
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in stored


def test_empty_gmail_key_denies_gac_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        capture_credential_file_paths,
        consider_google_application_credentials,
        gmail_token_path_from_mapping,
    )
    from aliaster.doctor import _live_transport_creds_ok
    from aliaster.template.fingerprint import live_credential_material
    from aliaster.template.mail_binding import _credential_present
    from aliaster.transport import DRIVER_GMAIL

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    token = _secret_file(
        tmp_path / "gac-token.json", contents='{"refresh_token":"gac"}'
    )
    env = {
        "GMAIL_OAUTH_TOKEN_PATH": "",
        "GOOGLE_APPLICATION_CREDENTIALS": str(token),
    }
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(workspace=workspace, environ=env)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay
    assert gmail_token_path_from_mapping(env, workspace=workspace) == ""
    assert gmail_token_path_from_mapping(env, gmail_transport=True) == ""
    assert (
        consider_google_application_credentials(workspace=workspace, environ=env)
        is False
    )
    assert _credential_present(DRIVER_GMAIL, env) is False
    ok, _code, _detail = _live_transport_creds_ok(DRIVER_GMAIL, {}, env)
    assert ok is False
    material = live_credential_material(workspace, environ=env)
    assert material["files"]["GMAIL_OAUTH_TOKEN_PATH"] == ""
    assert material["files"]["GOOGLE_APPLICATION_CREDENTIALS"] == ""
    stored = capture_credential_file_paths(env, workspace=workspace)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in stored


def test_no_transports_catalog_configures_gmail_token_env(tmp_path: Path) -> None:
    from aliaster.credential_files import configured_credential_env_names

    workspace = tmp_path / "bot"
    workspace.mkdir()
    (workspace / "identities.yaml").write_text(
        "identities:\n  shopping:\n    alias: shop@aliases.example\n",
        encoding="utf-8",
    )
    names = configured_credential_env_names(workspace)
    assert "GMAIL_OAUTH_TOKEN_PATH" in names


def test_registration_gmail_path_ignores_world_readable_gac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-install-mcp: registration GMAIL is declared; leftover ADC is ignored."""
    workspace = _sl_gmail_workspace(tmp_path / "bot")
    token = _secret_file(
        tmp_path / "reg-token.json", contents='{"refresh_token":"registered"}'
    )
    link = tmp_path / "reg-token-link.json"
    link.symlink_to(token)
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"type":"authorized_user","refresh_token":"adc"}',
        mode=0o644,
    )
    aliaster = workspace / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {
                "enabled": False,
                "command": "aliaster-mcp",
                "credential_files": {"GMAIL_OAUTH_TOKEN_PATH": str(link)},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert overlay["GMAIL_OAUTH_TOKEN_PATH"] == str(link)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay

    (aliaster / "mcp-registration.json").unlink()
    (aliaster / "state.json").write_text(
        json.dumps(
            {
                "selections": {
                    "credential_files": {"GMAIL_OAUTH_TOKEN_PATH": str(token)}
                }
            }
        ),
        encoding="utf-8",
    )
    overlay_state = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert overlay_state["GMAIL_OAUTH_TOKEN_PATH"] == str(token)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay_state


def test_gmail_token_path_from_mapping_reads_only_the_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        gmail_token_path_from_mapping,
        well_known_credential_path,
    )
    from aliaster.gmail_live import load_live_gmail_credentials

    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    _secret_file(known, contents='{"refresh_token":"well-known"}')
    gac = _secret_file(
        tmp_path / "gac-token.json", contents='{"refresh_token":"gac"}'
    )
    assert gmail_token_path_from_mapping({}) == ""
    assert gmail_token_path_from_mapping({}, gmail_transport=True) == ""
    with pytest.raises(
        IdentityConfigError, match="missing at the runtime injection boundary"
    ):
        load_live_gmail_credentials(workspace=None, environ={})
    assert (
        gmail_token_path_from_mapping(
            {"GOOGLE_APPLICATION_CREDENTIALS": str(gac)}, gmail_transport=True
        )
        == str(gac)
    )
    assert (
        gmail_token_path_from_mapping(
            {
                "GMAIL_OAUTH_TOKEN_PATH": "",
                "GOOGLE_APPLICATION_CREDENTIALS": str(gac),
            },
            gmail_transport=True,
        )
        == ""
    )
    assert (
        gmail_token_path_from_mapping(
            {
                "GMAIL_OAUTH_TOKEN_PATH": "${secret:GMAIL_OAUTH_TOKEN_PATH}",
                "GOOGLE_APPLICATION_CREDENTIALS": str(gac),
            },
            gmail_transport=True,
        )
        == str(gac)
    )


def test_imap_smtp_identity_without_catalog_does_not_require_gmail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import configured_credential_env_names

    workspace = tmp_path / "bot"
    workspace.mkdir()
    (workspace / "identities.yaml").write_text(
        """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
    transport: imap_smtp
mailboxes:
  forwarding:
    email: owner@example.net
""",
        encoding="utf-8",
    )
    names = configured_credential_env_names(workspace)
    assert "GMAIL_OAUTH_TOKEN_PATH" not in names
    assert "ALIASTER_IMAP_SMTP_PASSWORD" in names
    adc = _secret_file(
        tmp_path / "adc.json",
        contents='{"refresh_token":"adc"}',
        mode=0o644,
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    overlay = resolve_credential_environ(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(adc)},
    )
    assert "GMAIL_OAUTH_TOKEN_PATH" not in overlay
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in overlay


def test_fresh_skip_derives_no_transport_creds(tmp_path: Path) -> None:
    from aliaster.credential_files import configured_credential_env_names

    workspace = tmp_path / "bot"
    workspace.mkdir()
    (workspace / "identities.yaml").write_text(
        """
identities:
  shopping:
    alias: shop@aliases.example
    mailbox: forwarding
mailboxes:
  forwarding:
    email: owner@example.net
""",
        encoding="utf-8",
    )
    names = configured_credential_env_names(
        workspace,
        selections={"mail_binding_mode": "skipped", "fresh_skip": True},
    )
    assert "GMAIL_OAUTH_TOKEN_PATH" not in names
    assert "ALIASTER_IMAP_SMTP_PASSWORD" not in names
    assert "ALIASTER_GRAPH_TOKEN" not in names
    assert "ALIASTER_HIMALAYA_CONFIG" not in names


def test_mail_binding_placeholders_are_not_live_gmail_credentials() -> None:
    from aliaster.template.mail_binding import _credential_present
    from aliaster.transport import DRIVER_GMAIL

    assert (
        _credential_present(
            DRIVER_GMAIL,
            {"GMAIL_OAUTH_TOKEN_PATH": "${secret:GMAIL_OAUTH_TOKEN_PATH}"},
        )
        is False
    )
    assert (
        _credential_present(
            DRIVER_GMAIL,
            {
                "GOOGLE_APPLICATION_CREDENTIALS": (
                    "${secret_file:GOOGLE_APPLICATION_CREDENTIALS}"
                )
            },
        )
        is False
    )


def test_select_mail_binding_resolves_well_known_gmail_before_identities_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Main-equivalent: well-known Gmail token resolves before generate_config."""
    from aliaster.credential_files import (
        configured_credential_env_names,
        well_known_credential_path,
    )
    from aliaster.template import TemplateState
    from aliaster.template.mail_binding import MODE_MATCH
    from tests.test_template_slice4b import _policy_selected

    orch = _policy_selected(tmp_path)
    assert not (orch.workspace / "identities.yaml").is_file()
    names = configured_credential_env_names(
        orch.workspace, selections=orch.machine.selections
    )
    assert "SIMPLELOGIN_API_KEY" in names
    assert "GMAIL_OAUTH_TOKEN_PATH" not in names

    known = well_known_credential_path("GMAIL_OAUTH_TOKEN_PATH")
    assert known is not None
    _secret_file(known, contents='{"refresh_token":"well-known"}')
    dest = "owner@example.net"
    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email",
        lambda environ, **_kwargs: dest
        if str(environ.get("GMAIL_OAUTH_TOKEN_PATH") or "") == str(known)
        else None,
    )
    snap = orch.select_mail_binding(
        MODE_MATCH, environ={}, vault_revision="gmail-rev"
    )
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    assert (snap.mail_binding or {}).get("account_address") == dest


def test_live_credential_material_placeholder_does_not_block_registration_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unexpanded ${secret_file:…} is absent; registration path is hashed."""
    from aliaster.template.fingerprint import live_credential_material

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    token = _secret_file(
        tmp_path / "reg-token.json", contents='{"refresh_token":"registered"}'
    )
    aliaster = workspace / ".aliaster"
    aliaster.mkdir()
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {
                "enabled": False,
                "command": "aliaster-mcp",
                "credential_files": {"GMAIL_OAUTH_TOKEN_PATH": str(token)},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    material = live_credential_material(
        workspace,
        environ={"GMAIL_OAUTH_TOKEN_PATH": "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"},
    )
    assert material["files"]["GMAIL_OAUTH_TOKEN_PATH"] == hashlib.sha256(
        token.read_bytes()
    ).hexdigest()

    bare = _sl_gmail_workspace(tmp_path / "bare")
    skipped = live_credential_material(
        bare,
        environ={"GMAIL_OAUTH_TOKEN_PATH": "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"},
    )
    assert skipped["files"]["GMAIL_OAUTH_TOKEN_PATH"] == ""


def test_credential_present_filters_non_gmail_placeholders() -> None:
    from aliaster.template.mail_binding import _credential_present
    from aliaster.transport import DRIVER_GRAPH, DRIVER_HIMALAYA, DRIVER_IMAP_SMTP

    assert (
        _credential_present(
            DRIVER_IMAP_SMTP,
            {"ALIASTER_IMAP_SMTP_PASSWORD": "${secret:ALIASTER_IMAP_SMTP_PASSWORD}"},
        )
        is False
    )
    assert (
        _credential_present(
            DRIVER_GRAPH,
            {"ALIASTER_GRAPH_TOKEN": "${secret:ALIASTER_GRAPH_TOKEN}"},
        )
        is False
    )
    assert (
        _credential_present(
            DRIVER_HIMALAYA,
            {"ALIASTER_HIMALAYA_CONFIG": "${secret_file:ALIASTER_HIMALAYA_CONFIG}"},
        )
        is False
    )
    assert (
        _credential_present(
            DRIVER_IMAP_SMTP,
            {"ALIASTER_IMAP_SMTP_PASSWORD": "real-password"},
        )
        is True
    )


def test_dotenv_gmail_placeholder_does_not_block_gac_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        consider_google_application_credentials,
        gmail_token_path_from_mapping,
    )
    from aliaster.template.mail_binding import _credential_present
    from aliaster.transport import DRIVER_GMAIL

    workspace = _sl_gmail_workspace(tmp_path / "bot")
    gac = _secret_file(tmp_path / "gac-token.json", contents='{"refresh_token":"gac"}')
    placeholder = "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    (workspace / ".env").write_text(
        f"GMAIL_OAUTH_TOKEN_PATH={placeholder}\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    dotenv = {"GMAIL_OAUTH_TOKEN_PATH": placeholder}
    assert consider_google_application_credentials(
        workspace=workspace,
        environ={"GOOGLE_APPLICATION_CREDENTIALS": str(gac)},
        dotenv=dotenv,
    )
    assert (
        gmail_token_path_from_mapping(
            {
                "GMAIL_OAUTH_TOKEN_PATH": placeholder,
                "GOOGLE_APPLICATION_CREDENTIALS": str(gac),
            },
            workspace=workspace,
            dotenv=dotenv,
            gmail_transport=True,
        )
        == str(gac)
    )
    assert (
        _credential_present(
            DRIVER_GMAIL,
            {
                "GMAIL_OAUTH_TOKEN_PATH": placeholder,
                "GOOGLE_APPLICATION_CREDENTIALS": str(gac),
            },
        )
        is True
    )


def test_apply_clears_unresolved_placeholders(tmp_path: Path) -> None:
    env = {
        "SIMPLELOGIN_API_KEY": "${secret:SIMPLELOGIN_API_KEY}",
        "GMAIL_OAUTH_TOKEN_PATH": "${secret_file:GMAIL_OAUTH_TOKEN_PATH}",
        "GOOGLE_APPLICATION_CREDENTIALS": (
            "${secret_file:GOOGLE_APPLICATION_CREDENTIALS}"
        ),
    }
    applied = apply_credential_files_to_environ(workspace=tmp_path, environ=env)
    assert "SIMPLELOGIN_API_KEY" not in env
    assert "GMAIL_OAUTH_TOKEN_PATH" not in env
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in env
    assert applied == ()


def test_merge_dotenv_path_vars_uses_selections_for_gac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import merge_dotenv_path_vars

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    workspace = tmp_path / "bot"
    workspace.mkdir()
    adc = str(tmp_path / "adc.json")
    dotenv = {"GOOGLE_APPLICATION_CREDENTIALS": adc}
    target: dict[str, str] = {}
    merge_dotenv_path_vars(target, dotenv, workspace=workspace)
    assert "GOOGLE_APPLICATION_CREDENTIALS" not in target
    merge_dotenv_path_vars(
        target,
        dotenv,
        workspace=workspace,
        selections={
            "mail_binding_mode": "match-forwarding",
            "transport_driver": "gmail",
        },
    )
    assert target["GOOGLE_APPLICATION_CREDENTIALS"] == adc


def test_select_mail_binding_resolves_gac_from_dotenv_before_identities_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.template import TemplateState
    from aliaster.template.mail_binding import MODE_MATCH
    from tests.test_template_slice4b import _policy_selected

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    orch = _policy_selected(tmp_path)
    assert not (orch.workspace / "identities.yaml").is_file()
    token = _secret_file(
        tmp_path / "adc.json", contents='{"refresh_token":"gac-canary-secret"}'
    )
    (orch.workspace / ".env").write_text(
        f"GOOGLE_APPLICATION_CREDENTIALS={token}\n", encoding="utf-8"
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    dest = "owner@example.net"
    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email",
        lambda environ, **_kwargs: dest
        if str(token) in (
            str(environ.get("GMAIL_OAUTH_TOKEN_PATH") or ""),
            str(environ.get("GOOGLE_APPLICATION_CREDENTIALS") or ""),
        )
        else None,
    )
    snap = orch.select_mail_binding(
        MODE_MATCH, environ={}, vault_revision="gmail-rev"
    )
    assert snap.state is TemplateState.MAIL_BINDING_DECIDED
    assert (snap.mail_binding or {}).get("account_address") == dest
    assert orch.machine.vault_bindings.get("GMAIL_OAUTH_TOKEN_PATH") == "gmail-rev"
    stored = orch.machine.selections.get("credential_files") or {}
    assert stored.get("GOOGLE_APPLICATION_CREDENTIALS") == str(token)
    dumped = json.dumps(orch.snapshot().to_dict())
    assert "gac-canary-secret" not in dumped


def test_assert_gmail_binding_and_digest_load_workspace_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        digest_secret_file,
    )
    from aliaster.mcp import _gmail_token_digest_from_env

    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"dotenv-token"}'
    )
    digest = digest_secret_file(token, env_name="GMAIL_OAUTH_TOKEN_PATH")
    stale = _gmail_state_workspace(
        tmp_path / "stale",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": "stale-digest",
            },
        },
    )
    (stale / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    bound = _gmail_state_workspace(
        tmp_path / "bound",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": digest,
            },
        },
    )
    (bound / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    def _forbidden(_environ, **_kwargs):
        raise AssertionError("live Gmail profile must not run on cache mismatch")

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _forbidden
    )
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ) as exc:
        assert_gmail_account_matches_binding(stale, {}, live=False)
    err = str(exc.value)
    assert "dotenv-token" not in err
    assert str(token) not in err
    assert_gmail_account_matches_binding(bound, {}, live=False)
    assert _gmail_token_digest_from_env(workspace=bound) == digest
    assert _gmail_token_digest_from_env(workspace=bound) != ""
    monkeypatch.setenv(
        "GMAIL_OAUTH_TOKEN_PATH", "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    )
    assert _gmail_token_digest_from_env(workspace=bound) == digest


def test_gmail_token_path_source_placeholder_falls_through_to_dotenv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aliaster.credential_files import gmail_token_path_from_mapping

    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    placeholder = "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    dotenv_path = "/x/tok.json"
    assert (
        gmail_token_path_from_mapping(
            {"GMAIL_OAUTH_TOKEN_PATH": placeholder},
            dotenv={"GMAIL_OAUTH_TOKEN_PATH": dotenv_path},
            gmail_transport=True,
        )
        == dotenv_path
    )
    assert (
        gmail_token_path_from_mapping(
            {"GMAIL_OAUTH_TOKEN_PATH": placeholder},
            gmail_transport=True,
        )
        == ""
    )


def test_assert_gmail_binding_process_placeholder_uses_dotenv_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import (
        assert_gmail_account_matches_binding,
        digest_secret_file,
    )

    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"dotenv-real"}'
    )
    digest = digest_secret_file(token, env_name="GMAIL_OAUTH_TOKEN_PATH")
    stale = _gmail_state_workspace(
        tmp_path / "stale",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": "stale-digest",
            },
        },
    )
    (stale / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    bound = _gmail_state_workspace(
        tmp_path / "bound",
        {
            "account_address": "owner@example.net",
            "gmail_account_binding": {
                "account": "owner@example.net",
                "token_digest": digest,
            },
        },
    )
    (bound / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    placeholder = "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    def _forbidden(_environ, **_kwargs):
        raise AssertionError("live Gmail profile must not run on cache mismatch")

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _forbidden
    )
    with pytest.raises(
        IdentityConfigError, match="credentials changed.*reprove-binding"
    ) as exc:
        assert_gmail_account_matches_binding(
            stale, {"GMAIL_OAUTH_TOKEN_PATH": placeholder}, live=False
        )
    err = str(exc.value)
    assert "dotenv-real" not in err
    assert placeholder not in err
    assert str(token) not in err
    assert_gmail_account_matches_binding(
        bound, {"GMAIL_OAUTH_TOKEN_PATH": placeholder}, live=False
    )


def test_assert_gmail_binding_unresolved_placeholder_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import assert_gmail_account_matches_binding

    workspace = _gmail_state_workspace(
        tmp_path / "bot", {"account_address": "owner@example.net"}
    )
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    placeholder = "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    with pytest.raises(
        IdentityConfigError, match="token path could not be resolved"
    ) as exc:
        assert_gmail_account_matches_binding(
            workspace, {"GMAIL_OAUTH_TOKEN_PATH": placeholder}, live=False
        )
    err = str(exc.value)
    assert placeholder not in err
    assert "owner@example.net" not in err


def test_assert_gmail_binding_live_dotenv_only_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import assert_gmail_account_matches_binding

    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"live-dotenv"}'
    )
    workspace = _gmail_state_workspace(
        tmp_path / "bot", {"account_address": "owner@example.net"}
    )
    (workspace / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    monkeypatch.delenv("GMAIL_OAUTH_TOKEN_PATH", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    seen: list[dict[str, str]] = []

    def _profile(environ, **_kwargs):
        seen.append(dict(environ))
        if str(environ.get("GMAIL_OAUTH_TOKEN_PATH") or "") == str(token):
            return "owner@example.net"
        return None

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _profile
    )
    assert_gmail_account_matches_binding(workspace, {}, live=True)
    assert seen
    assert seen[0].get("GMAIL_OAUTH_TOKEN_PATH") == str(token)
    assert "live-dotenv" not in json.dumps(seen)


def test_assert_gmail_binding_live_placeholder_plus_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aliaster.credential_files import assert_gmail_account_matches_binding

    token = _secret_file(
        tmp_path / "gmail-token.json", contents='{"refresh_token":"live-pad"}'
    )
    workspace = _gmail_state_workspace(
        tmp_path / "bot", {"account_address": "owner@example.net"}
    )
    (workspace / ".env").write_text(f"GMAIL_OAUTH_TOKEN_PATH={token}\n", encoding="utf-8")
    placeholder = "${secret_file:GMAIL_OAUTH_TOKEN_PATH}"
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    seen: list[dict[str, str]] = []

    def _profile(environ, **_kwargs):
        seen.append(dict(environ))
        path = str(environ.get("GMAIL_OAUTH_TOKEN_PATH") or "")
        if path == str(token):
            return "owner@example.net"
        return None

    monkeypatch.setattr(
        "aliaster.gmail_live.fetch_authorized_user_profile_email", _profile
    )
    assert_gmail_account_matches_binding(
        workspace, {"GMAIL_OAUTH_TOKEN_PATH": placeholder}, live=True
    )
    assert seen
    assert seen[0].get("GMAIL_OAUTH_TOKEN_PATH") == str(token)
    assert placeholder not in str(seen[0].get("GMAIL_OAUTH_TOKEN_PATH") or "")
    with pytest.raises(IdentityConfigError, match="does not match"):
        monkeypatch.setattr(
            "aliaster.gmail_live.fetch_authorized_user_profile_email",
            lambda environ, **_kwargs: (
                "other@example.net"
                if str(environ.get("GMAIL_OAUTH_TOKEN_PATH") or "") == str(token)
                else None
            ),
        )
        assert_gmail_account_matches_binding(
            workspace, {"GMAIL_OAUTH_TOKEN_PATH": placeholder}, live=True
        )
