"""Disabled-until-ACTIVE MCP registration for a template workspace."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from aliaster.template.deploy import keep_venv_leaf
from aliaster.template.errors import TemplateCapabilityError, TemplateDeployError
from aliaster.template.states import (
    CAPABILITY_READ,
    CAPABILITY_REPLY,
    CAPABILITY_SEND,
    FROZEN_MCP_TOOLS,
    KNOWN_CAPABILITIES,
    TemplateState,
    tools_for_capabilities,
)

REGISTRATION_FILENAME = "mcp-registration.json"
CURSOR_REGISTRATION_FILENAME = "cursor-mcp.json"
CURSOR_INSTALL_TARGET_FILENAME = "cursor-mcp-target"
CURSOR_SERVER_NAME = "aliaster-bot"
_CURSOR_ALLOWED_ENV = frozenset({"ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"})
_CURSOR_SECRET_NEEDLES = (
    "${secret",
    "refresh_token",
    "access_token",
    "ya29.",
    "begin private",
    "api_key",
    "client_secret",
    "simplelogin_api_key",
    "addy_api_key",
    "cloudflare_api_token",
    "authorization",
    "bearer ",
    "password",
)
TEMPLATE_WORKSPACE_ENV = "ALIASTER_TEMPLATE_WORKSPACE"


def venv_mcp_command(workspace: Path) -> Path:
    """Resolve ``aliaster-mcp`` from the workspace venv, never ambient PATH."""
    candidates = (
        workspace / ".venv" / "bin" / "aliaster-mcp",
        workspace / ".venv" / "Scripts" / "aliaster-mcp.exe",
        workspace / ".venv" / "Scripts" / "aliaster-mcp",
    )
    for path in candidates:
        if path.is_file():
            return keep_venv_leaf(path)
    raise TemplateDeployError(
        "venv-local aliaster-mcp is missing; deploy did not complete"
    )


@dataclass(frozen=True)
class McpRegistration:
    """Host-facing connector description. Disabled until ``ACTIVE``."""

    enabled: bool
    command: str
    args: tuple[str, ...] = ()
    env: dict[str, str] | None = None
    tools: tuple[str, ...] = FROZEN_MCP_TOOLS
    effective_capabilities: tuple[str, ...] = ()
    enabled_tools: tuple[str, ...] = ()
    credential_files: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "enabled": self.enabled,
            "command": self.command,
            "args": list(self.args),
            "env": dict(self.env or {}),
            "tools": list(self.tools),
            "effective_capabilities": list(self.effective_capabilities),
            "enabled_tools": list(self.enabled_tools),
        }
        files = {
            str(k): str(v)
            for k, v in dict(self.credential_files or {}).items()
            if str(k).strip() and str(v).strip()
        }
        if files:
            data["credential_files"] = files
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> McpRegistration:
        tools = tuple(str(item) for item in (data.get("tools") or FROZEN_MCP_TOOLS))
        raw_files = data.get("credential_files") or {}
        files = (
            {str(k): str(v) for k, v in dict(raw_files).items() if str(v).strip()}
            if isinstance(raw_files, Mapping)
            else {}
        )
        return cls(
            enabled=bool(data.get("enabled")),
            command=str(data.get("command") or ""),
            args=tuple(str(item) for item in (data.get("args") or ())),
            env={str(k): str(v) for k, v in dict(data.get("env") or {}).items()},
            tools=tools,
            effective_capabilities=tuple(
                str(item) for item in (data.get("effective_capabilities") or ())
            ),
            enabled_tools=tuple(str(item) for item in (data.get("enabled_tools") or ())),
            credential_files=files or None,
        )


def disabled_registration(
    workspace: Path,
    *,
    vault_env_names: tuple[str, ...] = (),
    credential_files: Mapping[str, str] | None = None,
    principal: str | None = None,
) -> McpRegistration:
    """Prepare a connector that names the venv command but stays disabled.

    Env contains workspace path placeholders plus named vault bindings
    (``${secret:ENV_NAME}`` or ``${secret_file:ENV_NAME}``), never secret
    values. Empty allowlists remain deny-all. No domains or accounts are
    hardcoded. ``credential_files`` maps env names to non-secret filesystem
    paths for local stdio hosts (Cursor) that do not expand vault placeholders.
    """
    from aliaster.template.secrets import vault_placeholder

    command = str(venv_mcp_command(workspace))
    env = {
        "ALIASTER_CONFIG": "${WORKDIR}/identities.yaml",
        "ALIASTER_CASES": "${WORKDIR}/cases.db",
        TEMPLATE_WORKSPACE_ENV: "${WORKDIR}",
    }
    if principal and principal.strip():
        env["ALIASTER_AGENT"] = principal.strip()
    for name in vault_env_names:
        env[str(name)] = vault_placeholder(str(name))
    files = {
        str(k): str(v)
        for k, v in dict(credential_files or {}).items()
        if str(k).strip() and str(v).strip()
    }
    return McpRegistration(
        enabled=False,
        command=command,
        args=(),
        env=env,
        tools=FROZEN_MCP_TOOLS,
        effective_capabilities=(),
        enabled_tools=(),
        credential_files=files or None,
    )


def registration_for_state(
    workspace: Path,
    state: TemplateState,
    *,
    reported_capabilities: tuple[str, ...] = (),
    health_valid: bool = True,
    vault_env_names: tuple[str, ...] = (),
    credential_files: Mapping[str, str] | None = None,
    principal: str | None = None,
) -> McpRegistration:
    """Enable tools only at ACTIVE with a still-valid health fingerprint."""
    base = disabled_registration(
        workspace, vault_env_names=vault_env_names, principal=principal,
        credential_files=credential_files,
    )
    if state != TemplateState.ACTIVE or not health_valid:
        return base
    caps = frozenset(reported_capabilities)
    extra = caps - KNOWN_CAPABILITIES
    if extra:
        raise TemplateCapabilityError(
            f"unknown capabilities cannot be enabled: {sorted(extra)}"
        )
    enabled_tools = tools_for_capabilities(caps)
    return McpRegistration(
        enabled=True,
        command=base.command,
        args=base.args,
        env=base.env,
        tools=FROZEN_MCP_TOOLS,
        effective_capabilities=tuple(
            name
            for name in (CAPABILITY_READ, CAPABILITY_REPLY, CAPABILITY_SEND)
            if name in caps
        ),
        enabled_tools=enabled_tools,
        credential_files=base.credential_files,
    )


def _replace_file_preserving_mode(
    path: Path, payload: str, *, default_mode: int = 0o600
) -> None:
    """Atomically replace ``path``, keeping mode/owner when the destination exists.

    ``Path.replace`` of a umask-created temp file would otherwise drop ``0600``
    to ``0644`` and expose other servers' env/headers in a shared mcp.json.
    The temp inode is created with the destination mode so secrets are never
    briefly world-readable.
    """
    tmp = path.with_name(path.name + ".tmp")
    mode = default_mode
    uid = gid = None
    if path.exists():
        info = path.stat()
        mode = stat.S_IMODE(info.st_mode)
        uid, gid = info.st_uid, info.st_gid
    data = payload.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(tmp), flags, mode)
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            os.chmod(tmp, mode)
        if uid is not None:
            try:
                os.fchown(fd, uid, gid)
            except (AttributeError, OSError, PermissionError):
                pass
        os.write(fd, data)
        os.close(fd)
        fd = -1
        tmp.replace(path)
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def cursor_mcp_registration_path(workspace: Path) -> Path:
    return Path(workspace) / ".aliaster" / CURSOR_REGISTRATION_FILENAME


def cursor_mcp_install_target_path(workspace: Path) -> Path:
    return Path(workspace) / ".aliaster" / CURSOR_INSTALL_TARGET_FILENAME


def remembered_cursor_mcp_target(workspace: Path) -> Path | None:
    path = cursor_mcp_install_target_path(workspace)
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not text:
        return None
    return Path(text).expanduser()


def remember_cursor_mcp_target(workspace: Path, target: Path) -> None:
    path = cursor_mcp_install_target_path(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    resolved = str(Path(target).expanduser().resolve())
    tmp = path.with_suffix(".tmp")
    tmp.write_text(resolved + "\n", encoding="utf-8")
    tmp.replace(path)


def build_cursor_mcp_document(
    *,
    command: str,
    config_path: Path,
    cases_path: Path,
    agent: str | None,
    enabled: bool,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Cursor-installable MCP server. Secret-free; disabled until ACTIVE."""
    env: dict[str, str] = {
        "ALIASTER_CONFIG": str(Path(config_path).resolve()),
        "ALIASTER_CASES": str(Path(cases_path).resolve()),
    }
    principal = str(agent or "").strip()
    if principal:
        env["ALIASTER_AGENT"] = principal
    workdir = (
        Path(cwd).expanduser().resolve()
        if cwd is not None
        else Path(config_path).resolve().parent
    )
    return {
        "mcpServers": {
            CURSOR_SERVER_NAME: {
                "command": command,
                "args": [],
                "cwd": str(workdir),
                "env": env,
                "disabled": not enabled,
            }
        }
    }


def _assert_cursor_server_secret_free(server: Mapping[str, Any]) -> None:
    blob = json.dumps(dict(server), ensure_ascii=False).lower()
    for needle in _CURSOR_SECRET_NEEDLES:
        if needle in blob:
            raise TemplateDeployError(
                "refusing to write a secret into Cursor MCP registration"
            )
    env = server.get("env")
    if env is None:
        return
    if not isinstance(env, Mapping):
        raise TemplateDeployError("Cursor MCP registration env is invalid")
    extra = set(str(key) for key in env) - _CURSOR_ALLOWED_ENV
    if extra:
        raise TemplateDeployError(
            "Cursor MCP registration cannot include vault or token env names"
        )


def write_cursor_mcp_registration(
    workspace: Path,
    *,
    registration: McpRegistration,
    agent: str | None = None,
) -> Path:
    """Write ``.aliaster/cursor-mcp.json`` next to the Aliaster registration."""
    workspace = Path(workspace)
    document = build_cursor_mcp_document(
        command=registration.command,
        config_path=workspace / "identities.yaml",
        cases_path=workspace / "cases.db",
        agent=agent,
        enabled=registration.enabled,
        cwd=workspace,
    )
    server = document["mcpServers"][CURSOR_SERVER_NAME]
    _assert_cursor_server_secret_free(server)
    path = cursor_mcp_registration_path(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    try:
        _replace_file_preserving_mode(path, payload)
    except OSError as exc:
        raise TemplateDeployError("Cursor MCP registration write failed") from exc
    return path


def install_cursor_mcp(*, workspace: Path, target: Path) -> dict[str, Any]:
    """Merge workspace ``aliaster-bot`` into an existing Cursor mcp.json.

    Does not write ``~/.cursor/mcp.json`` unless that path is the target.
    Other servers in the target file are left intact. No secret values.
    """
    source = cursor_mcp_registration_path(workspace)
    if not source.is_file():
        raise TemplateDeployError(
            "workspace cursor MCP registration is missing; deploy or finalize first"
        )
    try:
        incoming = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError) as exc:
        raise TemplateDeployError("workspace cursor MCP registration is invalid") from exc
    if not isinstance(incoming, dict):
        raise TemplateDeployError("workspace cursor MCP registration is invalid")
    incoming_servers = incoming.get("mcpServers")
    if not isinstance(incoming_servers, Mapping) or CURSOR_SERVER_NAME not in incoming_servers:
        raise TemplateDeployError("workspace cursor MCP registration is invalid")
    server = incoming_servers[CURSOR_SERVER_NAME]
    if not isinstance(server, Mapping):
        raise TemplateDeployError("workspace cursor MCP registration is invalid")
    _assert_cursor_server_secret_free(server)

    target = Path(target).expanduser().resolve()
    existing: dict[str, Any] = {}
    if target.is_file():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError) as exc:
            raise TemplateDeployError("target MCP file is invalid") from exc
        if isinstance(loaded, dict):
            existing = loaded
    servers = existing.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
        existing["mcpServers"] = servers
    servers[CURSOR_SERVER_NAME] = dict(server)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(existing, indent=2, ensure_ascii=False) + "\n"
    try:
        _replace_file_preserving_mode(target, payload)
    except OSError as exc:
        raise TemplateDeployError("Cursor MCP install write failed") from exc
    remember_cursor_mcp_target(workspace, target)
    return existing


def public_cursor_mcp_install_document(merged: Mapping[str, Any]) -> dict[str, Any]:
    """Stdout/host-log view of an install. Other servers' env/headers stay private."""
    servers = merged.get("mcpServers") if isinstance(merged, Mapping) else None
    ours = servers.get(CURSOR_SERVER_NAME) if isinstance(servers, Mapping) else None
    if not isinstance(ours, Mapping):
        return {"mcpServers": {}}
    _assert_cursor_server_secret_free(ours)
    return {"mcpServers": {CURSOR_SERVER_NAME: dict(ours)}}


def _cursor_server_owner_workspace(server: Mapping[str, Any]) -> Path | None:
    env = server.get("env")
    if isinstance(env, Mapping):
        config = str(env.get("ALIASTER_CONFIG") or "").strip()
        if config:
            return Path(config).expanduser().resolve().parent
    cwd = str(server.get("cwd") or "").strip()
    if cwd:
        return Path(cwd).expanduser().resolve()
    return None


def refresh_installed_cursor_mcp(workspace: Path) -> None:
    """Re-merge workspace registration into the last install-mcp target.

    Later policy/health writes disable the workspace file; this keeps the
    installed Cursor target in lockstep. Missing target is a no-op. If a
    later workspace installed over the same target, leave that entry alone.
    """
    workspace = Path(workspace).expanduser().resolve()
    target = remembered_cursor_mcp_target(workspace)
    if target is None:
        return
    target = Path(target).expanduser().resolve()
    if not target.is_file():
        return
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return
    servers = loaded.get("mcpServers") if isinstance(loaded, dict) else None
    existing = servers.get(CURSOR_SERVER_NAME) if isinstance(servers, dict) else None
    if isinstance(existing, Mapping):
        owner = _cursor_server_owner_workspace(existing)
        if owner is not None and owner != workspace:
            return
    install_cursor_mcp(workspace=workspace, target=target)


def assert_enabled_within_subset(
    registration: McpRegistration, reported: tuple[str, ...]
) -> None:
    """Enabled behavior must not exceed the reported READ/REPLY/SEND subset."""
    if not registration.enabled:
        if registration.enabled_tools:
            raise TemplateCapabilityError(
                "disabled connector cannot list enabled_tools"
            )
        return
    allowed = tools_for_capabilities(frozenset(reported))
    extra_tools = [name for name in registration.enabled_tools if name not in allowed]
    if extra_tools:
        raise TemplateCapabilityError(
            "enabled tools exceed the reported capability subset"
        )
    extra_caps = [
        name
        for name in registration.effective_capabilities
        if name not in reported
    ]
    if extra_caps:
        raise TemplateCapabilityError(
            "effective capabilities exceed the reported subset"
        )
