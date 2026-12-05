#!/usr/bin/env python3
"""Open the Python gate and replay three sent request ids without a re-send.

``ALIASTER_GMAIL_FAKE`` must be unset. A socket guard plus an injected
``FakeGmailClient`` keep the process off the network. The gate under test
is the installed package, which is the frozen e2ae143 ``TemplateRuntimeGate``.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
from pathlib import Path

_CONNECTS = 0


def _die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _block_network() -> None:
    def blocked(*_args: object, **_kwargs: object) -> None:
        global _CONNECTS
        _CONNECTS += 1
        raise OSError("rehearsal blocked a network connection")

    socket.socket.connect = blocked  # type: ignore[method-assign]
    socket.socket.connect_ex = blocked  # type: ignore[method-assign]
    socket.create_connection = blocked  # type: ignore[assignment]


def _load_plan(workspace: Path) -> dict:
    path = workspace / ".aliaster" / "rehearsal-plan.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        _die("rehearsal plan is not an object")
    return payload


def _arguments(plan: dict, request_id: str) -> dict[str, str]:
    operations = plan.get("operations")
    if not isinstance(operations, dict) or request_id not in operations:
        _die(f"plan is missing {request_id}")
    spec = operations[request_id]
    if not isinstance(spec, dict):
        _die(f"plan entry {request_id} is not an object")
    arguments = {
        "identity": str(plan["identity"]),
        "recipient": str(plan["recipient"]),
        "subject": str(spec["subject"]),
        "body": str(spec["body"]),
        "request_id": request_id,
    }
    if spec.get("case_id"):
        arguments["case_id"] = str(spec["case_id"])
    return arguments


def replay(workspace: Path, receipts_path: Path) -> None:
    for name in (
        "ALIASTER_GMAIL_FAKE",
        "ALIASTER_GRAPH_FAKE",
        "ALIASTER_IMAP_SMTP_FAKE",
        "ALIASTER_HIMALAYA_FAKE",
    ):
        if os.environ.get(name, "").strip():
            _die(f"{name} is set; the Python gate must run without a fake transport")

    workspace = workspace.resolve()
    os.chdir(workspace)
    plan = _load_plan(workspace)
    agent = str(plan["agent"])
    os.environ["ALIASTER_CONFIG"] = str(workspace / "identities.yaml")
    os.environ["ALIASTER_CASES"] = str(workspace / "cases.db")
    os.environ["ALIASTER_AGENT"] = agent
    os.environ["ALIASTER_TEMPLATE_WORKSPACE"] = str(workspace)

    from aliaster.cases import CaseStore
    from aliaster.gmail import FakeGmailClient
    from aliaster.identities import load_identities
    from aliaster.mcp import MailMcpServer
    from aliaster.template.runtime_gate import TemplateRuntimeGate

    yaml_path = workspace / "identities.yaml"
    mapping = load_identities(yaml_path)
    store = CaseStore(workspace / "cases.db")
    try:
        gate = TemplateRuntimeGate(
            workspace,
            mapping=mapping,
            store=store,
            agent=agent,
            dotenv_path=workspace / ".env",
            loaded_config_fingerprint=hashlib.sha256(yaml_path.read_bytes()).hexdigest(),
        )
        gate.verify("mail.send_mail")
        if "mail.send_mail" not in gate.enabled_tools():
            _die("TemplateRuntimeGate.verify() did not enable mail.send_mail")
        print("TemplateRuntimeGate.verify() opened")

        gmail = FakeGmailClient()
        server = MailMcpServer.from_env(gmail_client=gmail)
        receipts = json.loads(receipts_path.read_text(encoding="utf-8"))
        for request_id in (
            "pre-cutover-pending-1",
            "pre-cutover-reconcile-1",
            "rehearsal-post-cutover-1",
        ):
            response = server.handle_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "tools/call",
                    "params": {
                        "name": "mail.send_mail",
                        "arguments": _arguments(plan, request_id),
                    },
                }
            )
            if not isinstance(response, dict) or "error" in response:
                _die(f"python replay failed for {request_id}")
            result = response.get("result")
            if not isinstance(result, dict) or result.get("isError"):
                _die(f"python replay returned an error for {request_id}")
            structured = result.get("structuredContent")
            if not isinstance(structured, dict):
                _die(f"python replay missing structuredContent for {request_id}")
            expected = receipts.get(request_id)
            if not isinstance(expected, dict):
                _die(f"rust receipt missing for {request_id}")
            for key in ("message_id", "thread_id", "case_id"):
                if structured.get(key) != expected.get(key):
                    _die(f"python replay {request_id} {key} does not match rust")
        if getattr(gmail, "messages", None):
            _die("FakeGmailClient recorded a send")
        if _CONNECTS != 0:
            _die(f"python replay opened the network {_CONNECTS} times")
    finally:
        store.close()
    print("python replay matched three receipts with no re-send")


def main() -> None:
    if len(sys.argv) != 3:
        _die("usage: scripts/rehearse_python_replay.py <workspace> <receipts.json>")
    _block_network()
    try:
        replay(Path(sys.argv[1]), Path(sys.argv[2]))
    except SystemExit:
        raise
    except Exception as exc:
        text = str(exc)
        for needle in ("sl-fake-rehearsal-0001", "rehearsal-client-secret", "rehearsal-refresh-token"):
            text = text.replace(needle, "[redacted]")
        _die(f"{type(exc).__name__}: {text}")


if __name__ == "__main__":
    main()
