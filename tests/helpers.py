from __future__ import annotations

from pathlib import Path
from typing import Any

from aliaster.template.definition import PinSpec, validate_pin
from aliaster.template.deploy import checkout_dir, venv_dir


class StubAliasProvider:
    """Test double: SimpleLogin capabilities, records ``disable_alias`` calls.

    Production COMPROMISED/DISABLED transitions require a real AliasProvider
    when DISABLE_ALIAS is advertised. Tests that only need Registry state
    can pass this stub.
    """

    driver = "simplelogin"

    def __init__(self) -> None:
        self.disabled: list[Any] = []
        self.enabled: list[Any] = []
        self.created: list[Any] = []
        self.bound: list[Any] = []

    def capabilities(self, binding: object | None = None) -> frozenset[Any]:
        from aliaster.alias_provider import SIMPLELOGIN_AVAILABLE

        return SIMPLELOGIN_AVAILABLE

    def disable_alias(self, alias_ref: Any) -> None:
        self.disabled.append(alias_ref)

    def enable_alias(self, alias_ref: Any) -> None:
        self.enabled.append(alias_ref)

    def create_alias(self, spec: Any) -> Any:
        from aliaster.alias_provider import InternalAliasRef

        self.created.append(spec)
        local = getattr(spec, "local_part", None) or "alias"
        domain = getattr(spec, "domain", None) or "example.com"
        return InternalAliasRef(
            public_address=f"{local}@{domain}",
            provider_alias_id="stub-1",
        )

    def bind_correspondent(self, alias_ref: Any, address: str) -> Any:
        from aliaster.alias_provider import InternalRoute

        self.bound.append((alias_ref, address))
        return InternalRoute(
            correspondent_address=address,
            transport_address="ra@sl.example",
            existed=False,
        )


def register_inbound_refs(
    store: Any,
    seeded: dict[str, Any],
    *,
    mailbox_account: str = "personal-primary",
    provider: str = "gmail",
) -> tuple[str, str]:
    """Persist opaque message/thread refs for a FakeGmail inbound seed."""
    return store.bind_provider_receipt(
        provider=provider,
        message_id=seeded["id"],
        thread_id=seeded["threadId"],
        mailbox_account=mailbox_account,
    )


def sample_alias(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": 1,
        "email": "x@example.edu",
        "name": "Cursor",
        "enabled": True,
        "creation_timestamp": 1586195834,
        "note": None,
        "nb_block": 0,
        "nb_forward": 1,
        "nb_reply": 0,
        "pinned": False,
        "mailbox": {"id": 1, "email": "mailbox@example.com"},
        "mailboxes": [{"id": 1, "email": "mailbox@example.com"}],
    }
    payload.update(overrides)
    return payload


def sample_contact(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": 9,
        "contact": "hi@cursor.com",
        "creation_date": "2020-03-14 11:52:41+00:00",
        "creation_timestamp": 1584186761,
        "last_email_sent_date": None,
        "last_email_sent_timestamp": None,
        "reverse_alias": "hi@cursor.com <reply+abc@simplelogin.co>",
        "reverse_alias_address": "reply+abc@simplelogin.co",
        "existed": False,
        "block_forward": False,
    }
    payload.update(overrides)
    return payload


def advance_for_tests(orchestrator: Any, target: Any, **proof: Any) -> Any:
    """Proof-gated template state walk for tests.

    Production hosts use the public phase methods. This calls the
    orchestrator's private advance so the class has no test hook.
    """
    return orchestrator._advance_state_machine(target, **proof)


class RecordingInstaller:
    """Test double: records operations and materializes a fake venv MCP binary."""

    def __init__(self) -> None:
        self.operations: list[tuple[str, object]] = []

    def checkout(self, workspace: Path, pin: PinSpec) -> None:
        validate_pin(pin)
        self.operations.append(("checkout", pin.to_dict()))
        dest = checkout_dir(workspace)
        dest.mkdir(parents=True, exist_ok=True)
        marker = dest / "PIN"
        marker.write_text(f"{pin.kind}:{pin.ref}\n", encoding="utf-8")

    def create_venv(self, workspace: Path) -> Path:
        self.operations.append(("create_venv", str(workspace)))
        bindir = venv_dir(workspace) / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        python = bindir / "python"
        if not python.exists():
            python.write_text("#!/bin/sh\n", encoding="utf-8")
            python.chmod(0o755)
        mcp = bindir / "aliaster-mcp"
        if not mcp.exists():
            mcp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mcp.chmod(0o755)
        return venv_dir(workspace)

    def install(self, workspace: Path, extras: tuple[str, ...]) -> None:
        self.operations.append(("install", tuple(extras)))
        bindir = venv_dir(workspace) / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        mcp = bindir / "aliaster-mcp"
        if not mcp.exists():
            mcp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mcp.chmod(0o755)
