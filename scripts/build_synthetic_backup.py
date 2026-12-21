#!/usr/bin/env python3
"""Build a synthetic pre-cutover workspace with the same shape as a real backup.

The fixture is an ACTIVE Python template at user_version 2. Addresses, the
API key, and the Gmail token are fake. No network connection is opened.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
from pathlib import Path
from typing import Any

FAKE_API_KEY = "sl-fake-rehearsal-0001"
TOKEN_RELATIVE = ".aliaster/gmail-token.json"
KEY_RELATIVE = ".aliaster/simplelogin-api-key"
PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
PAPER_PROVIDER_ID = "gmsg-rehearsal-paper"
IDENTITY = "paper"
AGENT = "grok-bot"
ALIAS = "paper@aliases.example"
DESTINATION = "owner@example.net"
DOMAIN = "aliases.example"
RECIPIENT = "rehearsal-recipient@example.test"
PIN_REF = "a" * 40

_SECRET_NEEDLES = (
    FAKE_API_KEY,
    "rehearsal-client-secret",
    "rehearsal-refresh-token",
)


def _block_network() -> None:
    def blocked(*_args: object, **_kwargs: object) -> None:
        raise OSError("synthetic backup builder blocked a network connection")

    socket.socket.connect = blocked  # type: ignore[method-assign]
    socket.socket.connect_ex = blocked  # type: ignore[method-assign]
    socket.create_connection = blocked  # type: ignore[assignment]


def _redact(text: str) -> str:
    for needle in _SECRET_NEEDLES:
        text = text.replace(needle, "[redacted]")
    return text


def _die(message: str) -> None:
    print(_redact(message), file=sys.stderr)
    raise SystemExit(1)


class _RecordingInstaller:
    """Materialize a fake checkout and venv. Never clones or installs."""

    def checkout(self, workspace: Path, pin: Any) -> None:
        from aliaster.template.definition import validate_pin
        from aliaster.template.deploy import checkout_dir

        validate_pin(pin)
        dest = checkout_dir(workspace)
        dest.mkdir(parents=True, exist_ok=True)
        marker = dest / "PIN"
        marker.write_text(f"{pin.kind}:{pin.ref}\n", encoding="utf-8")

    def create_venv(self, workspace: Path) -> Path:
        from aliaster.template.deploy import venv_dir

        bindir = venv_dir(workspace) / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        python = bindir / "python"
        python.write_text("#!/bin/sh\n", encoding="utf-8")
        python.chmod(0o755)
        mcp = bindir / "aliaster-mcp"
        mcp.write_text("#!/bin/sh\nexec python3 -m aliaster.mcp\n", encoding="utf-8")
        mcp.chmod(0o755)
        return venv_dir(workspace)

    def install(self, workspace: Path, extras: tuple[str, ...]) -> None:
        del extras
        self.create_venv(workspace)


def _probe(address: str) -> Any:
    from aliaster.template.mail_binding import TransportProbeResult
    from aliaster.transport import GMAIL_AVAILABLE

    caps = tuple(sorted(item.value for item in GMAIL_AVAILABLE))

    def hook(driver: str, _environ: dict[str, str], expected: str | None) -> TransportProbeResult:
        proved = expected or address
        return TransportProbeResult(
            driver=driver,
            grokbot_bindable=True,
            credential_present=True,
            account_address=proved,
            capabilities=caps,
        )

    return hook


def _discovery() -> dict[str, Any]:
    return {
        "version": 1,
        "provider": "simplelogin",
        "capabilities": ["FORWARD_INBOUND", "REPLY_AS_ALIAS"],
        "complete": True,
        "setup_blocked": False,
        "free_text_destination": False,
        "warnings": [],
        "domains": [
            {"domain": DOMAIN, "usable": True, "unavailable_reason": None},
        ],
        "aliases": [
            {
                "address": ALIAS,
                "enabled": True,
                "destination_addresses": [DESTINATION],
            },
        ],
        "destinations": [
            {
                "address": DESTINATION,
                "usable": True,
                "bound_aliases": [ALIAS],
                "unavailable_reason": None,
            },
        ],
    }


def _write_token(workspace: Path) -> None:
    path = workspace / TOKEN_RELATIVE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "rehearsal-client",
                "client_secret": "rehearsal-client-secret",
                "refresh_token": "rehearsal-refresh-token",
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    path.parent.chmod(0o700)


def _merge_env(path: Path, updates: dict[str, str]) -> None:
    lines: list[str] = []
    seen: set[str] = set()
    if path.is_file():
        for raw in path.read_text(encoding="utf-8").splitlines():
            if not raw.strip() or raw.lstrip().startswith("#") or "=" not in raw:
                lines.append(raw)
                continue
            key, _, _value = raw.partition("=")
            key = key.strip()
            if key in updates:
                lines.append(f"{key}={updates[key]}")
                seen.add(key)
            else:
                lines.append(raw)
    for key, value in updates.items():
        if key not in seen:
            lines.append(f"{key}={value}")
    text = "\n".join(lines)
    if text and not text.endswith("\n"):
        text += "\n"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def _write_key(workspace: Path) -> None:
    path = workspace / KEY_RELATIVE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(FAKE_API_KEY + "\n", encoding="utf-8")
    path.chmod(0o600)
    path.parent.chmod(0o700)


def _credential_env() -> dict[str, str]:
    """Paths only. The API key stays in the 0600 file, not in the process env."""
    return {
        "SIMPLELOGIN_API_KEY_FILE": KEY_RELATIVE,
        "GMAIL_OAUTH_TOKEN_PATH": TOKEN_RELATIVE,
        "ALIASTER_DOMAIN_ALLOWLIST": DOMAIN,
        "ALIASTER_AGENT": AGENT,
    }


def _dotenv_env() -> dict[str, str]:
    """Non-secret settings. Credential paths live in credential_files, not .env."""
    return {
        "ALIASTER_DOMAIN_ALLOWLIST": DOMAIN,
        "ALIASTER_AGENT": AGENT,
    }


def _scan_for_secrets(workspace: Path) -> None:
    allowed = {workspace / TOKEN_RELATIVE, workspace / KEY_RELATIVE}
    for path in workspace.rglob("*"):
        if not path.is_file() or path in allowed:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for needle in _SECRET_NEEDLES:
            if needle in text:
                _die(f"fake secret leaked into {path.relative_to(workspace)}")


def _chmod_tree(workspace: Path) -> None:
    workspace.chmod(0o700)
    aliaster = workspace / ".aliaster"
    if aliaster.is_dir():
        aliaster.chmod(0o700)
    for name in (".env", ".aliaster-secrets.json", TOKEN_RELATIVE, KEY_RELATIVE):
        path = workspace / name
        if path.is_file():
            path.chmod(0o600)


def _insert_paper_case(workspace: Path) -> None:
    from aliaster.cases import CaseStore
    from aliaster.identities import load_identities
    from aliaster.refs import KIND_MESSAGE

    yaml_path = workspace / "identities.yaml"
    mapping = load_identities(yaml_path)
    store = CaseStore(workspace / "cases.db")
    try:
        mapping.ensure_overlay(store)
        record = mapping.registry.resolve(IDENTITY)
        if record.state != "ACTIVE":
            _die(f"identity {IDENTITY} overlay is {record.state}")
        store.upsert(
            PAPER_CASE,
            provider="gmail",
            identity=IDENTITY,
            recipient=RECIPIENT,
            reverse_alias="route+paper@sl.example",
            status="open",
            agent=AGENT,
            identity_id=record.identity_id,
        )
        box = mapping.mailbox(record.mailbox)
        account = str(getattr(box, "account", "") or "")
        now = "2000-01-01T00:00:00+00:00"
        store._conn.execute(
            """
            INSERT INTO mail_refs (
                service_ref, kind, provider, provider_id, mailbox_account,
                identity_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                PAPER_REF,
                KIND_MESSAGE,
                "gmail",
                PAPER_PROVIDER_ID,
                account or "gmail-a",
                record.identity_id,
                now,
            ),
        )
        store._conn.execute(
            """
            INSERT OR IGNORE INTO mail_ref_identities (
                service_ref, identity_id, created_at
            ) VALUES (?, ?, ?)
            """,
            (PAPER_REF, record.identity_id, now),
        )
        store._conn.commit()
        version = store._conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        store.close()
    if int(version) != 2:
        _die(f"synthetic cases.db user_version is {version}, expected 2")


def _assert_credential_files(dest: Path, registration: dict[str, Any]) -> None:
    files = registration.get("credential_files")
    if not isinstance(files, dict):
        _die("mcp registration is missing credential_files")
    if files.get("SIMPLELOGIN_API_KEY") != KEY_RELATIVE:
        _die("registration credential_files must point SIMPLELOGIN_API_KEY at the key file")
    if files.get("GMAIL_OAUTH_TOKEN_PATH") != TOKEN_RELATIVE:
        _die("registration credential_files must point GMAIL_OAUTH_TOKEN_PATH at the token file")
    state = json.loads((dest / ".aliaster" / "state.json").read_text(encoding="utf-8"))
    selected = state.get("selections") if isinstance(state, dict) else None
    stored = selected.get("credential_files") if isinstance(selected, dict) else None
    if not isinstance(stored, dict):
        _die("state selections.credential_files is missing")
    if stored.get("SIMPLELOGIN_API_KEY_FILE") != KEY_RELATIVE:
        _die("state credential_files must record SIMPLELOGIN_API_KEY_FILE")
    if stored.get("GMAIL_OAUTH_TOKEN_PATH") != TOKEN_RELATIVE:
        _die("state credential_files must record GMAIL_OAUTH_TOKEN_PATH")
    dotenv = (dest / ".env").read_text(encoding="utf-8") if (dest / ".env").is_file() else ""
    for forbidden in (
        "SIMPLELOGIN_API_KEY=",
        "SIMPLELOGIN_API_KEY_FILE=",
        "GMAIL_OAUTH_TOKEN_PATH=",
    ):
        if forbidden in dotenv:
            _die(f".env must not carry {forbidden[:-1]}")
    if FAKE_API_KEY in dotenv or FAKE_API_KEY in json.dumps(registration):
        _die("fake API key leaked into .env or mcp registration")


def build(dest: Path) -> None:
    from aliaster.template import TemplateOrchestrator, TemplateState
    from aliaster.template.connector import venv_mcp_command
    from aliaster.template.definition import PinSpec
    from aliaster.template.mail_binding import MODE_MATCH

    if dest.exists() and any(dest.iterdir()):
        _die(f"destination is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True)
    os.chdir(dest)
    _write_token(dest)
    _write_key(dest)

    pin = PinSpec(
        kind="commit",
        ref=PIN_REF,
        source="https://github.com/zonzideka/aliaster",
    )
    orch = TemplateOrchestrator(dest, pin=pin, installer=_RecordingInstaller())
    orch.confirm_and_deploy()
    orch.select_provider("simplelogin")
    orch.bind_provider_secret(vault_revision="rev-rehearsal", environ=_credential_env())
    dest.joinpath(".aliaster").mkdir(parents=True, exist_ok=True)
    orch._write_discovery(_discovery())
    orch._advance_state_machine(TemplateState.DISCOVERED, discovery_complete=True)
    orch.select_provider_binding(
        domain=DOMAIN,
        alias=ALIAS,
        forwarding_destination=DESTINATION,
        identity_name=IDENTITY,
    )
    orch.select_principal(AGENT)
    orch.select_recipient_policy("allow-all", allow_all_confirmed=True)
    orch._transport_probe = _probe(DESTINATION)
    orch.select_mail_binding(
        MODE_MATCH,
        environ=_credential_env(),
        vault_revision="gmail-rev",
        probe=_probe(DESTINATION),
    )
    generated = orch.generate_config()
    if generated.state is not TemplateState.CONFIGURED:
        _die(f"generate_config left state {generated.state}")
    _merge_env(dest / ".env", _dotenv_env())
    preflight = orch.run_preflight(environ=_credential_env(), probe=_probe(DESTINATION))
    if preflight.state is not TemplateState.PREFLIGHT_PASSED:
        _die("preflight did not pass")
    activated = orch.activate_identity(actor=AGENT, reason="rehearsal-activation")
    if activated.state is not TemplateState.IDENTITY_ACTIVATED:
        _die(f"activate_identity left state {activated.state}")
    finalized = orch.finalize_activation(
        environ=_credential_env(),
        probe=_probe(DESTINATION),
    )
    if finalized.state is not TemplateState.ACTIVE or not finalized.connector.enabled:
        _die("finalize did not open the connector")
    caps = set(finalized.connector.effective_capabilities)
    if "SEND" not in caps or "mail.send_mail" not in set(finalized.connector.enabled_tools):
        _die(f"SEND is not proved; capabilities={sorted(caps)}")
    command = str(venv_mcp_command(dest))
    registration = json.loads((dest / ".aliaster" / "mcp-registration.json").read_text(encoding="utf-8"))
    if registration.get("command") != command:
        _die("mcp registration command does not match the venv binary")
    _assert_credential_files(dest, registration)
    for name in ("answers.json", ".aliaster/state.json", ".aliaster/discovery.json", ".aliaster/cursor-mcp.json"):
        if not (dest / name).is_file():
            _die(f"missing {name}")
    _insert_paper_case(dest)
    (dest / ".aliaster" / "rehearsal-origin.txt").write_text(str(dest.resolve()) + "\n", encoding="utf-8")
    _chmod_tree(dest)
    _scan_for_secrets(dest)
    mode = (dest / ".aliaster").stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        _die(".aliaster is group or world accessible")
    print(f"synthetic backup {dest}")
    print(f"user_version 2 case {PAPER_CASE} ref {PAPER_REF}")
    print(f"identity {IDENTITY} agent {AGENT}")


def main() -> None:
    if len(sys.argv) != 2:
        _die("usage: scripts/build_synthetic_backup.py <dest>")
    _block_network()
    os.umask(0o077)
    try:
        build(Path(sys.argv[1]).expanduser().resolve())
    except SystemExit:
        raise
    except Exception as exc:
        _die(f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
