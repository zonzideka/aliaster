"""Agent mail ingress. Template workspaces use the MCP gate; standalone does not."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import typer

from aliaster.agent import assert_agent_payload
from aliaster.exceptions import IdentityConfigError, TemplateGateClosedError
from aliaster.mail_contract import (
    EXIT_INPUT_OR_RUNTIME,
    EXIT_OPERATION_FAILED,
    TOOL_SCHEMAS,
    ToolCallResult,
    list_mail_tools,
    validate_tool_arguments,
)
from aliaster.mail_service import MailService
from aliaster.runtime_config import template_workspace

app = typer.Typer(help="Mail operations constrained by identity policy. Input and output are both JSON.", no_args_is_help=True)
MAX_INPUT_CHARS = 1_000_000
_RUNTIME_UNAVAILABLE = "The mail runtime is not ready. Check the identity configuration, authorized principal, and credentials."
_GATE_CLOSED_MESSAGE = "The template workspace gate is closed."


class _TemplateGateClosed(Exception):
    """Template workspace refused to open. Carries no path or internal cause."""


def _error(code: str, message: str, *, exit_code: int = EXIT_INPUT_OR_RUNTIME) -> None:
    typer.echo(json.dumps({"error": code, "message": message}, ensure_ascii=False))
    raise typer.Exit(exit_code)


def _explicit_config_path() -> Path | None:
    """Absolute identities path, or None when mail must stay on the standalone entry."""
    config = os.environ.get("ALIASTER_CONFIG", "").strip()
    if not config:
        return None
    path = Path(config).expanduser()
    if not path.is_absolute():
        return None
    try:
        return path.resolve(strict=True)
    except OSError:
        return None


def _caused_by_gate(exc: BaseException) -> bool:
    """True when a template gate refusal is in the cause chain."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, TemplateGateClosedError):
            return True
        current = current.__cause__
    return False


def _config_error_result() -> ToolCallResult:
    """Fixed Agent response. Never copies the operator message or a path."""
    return ToolCallResult(
        {
            "error": IdentityConfigError.code,
            "message": IdentityConfigError.agent_message,
        },
        is_error=True,
    )


def _open_runtime() -> MailService:
    """Template workspaces share the MCP gate. Standalone never imports it."""
    config = _explicit_config_path()
    managed = config is not None and template_workspace(config) is not None
    try:
        if managed:
            # Delayed import: a standalone process must not load template modules.
            from aliaster.mcp import MailMcpServer

            return MailMcpServer.from_env()
        return MailService.from_env()
    except Exception as exc:
        if managed and _caused_by_gate(exc):
            raise _TemplateGateClosed() from None
        raise


def _gate_closed() -> None:
    _error(
        "template_gate_closed",
        _GATE_CLOSED_MESSAGE,
        exit_code=EXIT_INPUT_OR_RUNTIME,
    )


@app.command("tools")
def tools() -> None:
    """List the four mail operations and their parameters offline, without reading configuration or connecting to a mailbox."""
    typer.echo(json.dumps(list_mail_tools(), ensure_ascii=False))


@app.command("call")
def call(name: str = typer.Argument(..., help="For example, mail.search_mail. Parameter JSON is read from standard input.")) -> None:
    """Run one mail operation. Send and reply must supply a reusable request_id."""
    if name not in TOOL_SCHEMAS:
        _error("invalid_arguments", "Unknown mail operation. Run mail tools to see the parameters.")
    try:
        raw = sys.stdin.read(MAX_INPUT_CHARS + 1)
        if len(raw) > MAX_INPUT_CHARS:
            raise ValueError("input too large")
        arguments = json.loads(raw)
        if not isinstance(arguments, dict):
            raise ValueError("expected object")
        if name in {"mail.send_mail", "mail.reply_thread"}:
            request_id = arguments.get("request_id")
            if not isinstance(request_id, str) or not request_id.strip():
                _error(
                    "request_id_required",
                    "Send and reply require a request_id. Reuse the original value when retrying the same operation.",
                )
        arguments = validate_tool_arguments(TOOL_SCHEMAS[name]["inputSchema"], arguments)
    except (ValueError, OSError, UnicodeError, RecursionError):
        # Never echo untrusted input, field names, or exception text.
        _error("invalid_arguments", "Input must be a JSON object that matches the parameter schema from mail tools.")
    try:
        server = _open_runtime()
    except _TemplateGateClosed:
        _gate_closed()
    except Exception:
        _error("runtime_unavailable", _RUNTIME_UNAVAILABLE)
    gate_closed = False
    try:
        result = server.call_tool(name, arguments)
        # typer.Exit is an Exception. Classify here and exit only after the
        # runtime is closed. The gate is a type/code, not a phrase. A runtime
        # config error keeps its code and drops whatever path the reload put
        # in the operator message.
        code = result.payload.get("error") if result.is_error else None
        if code == TemplateGateClosedError.code:
            gate_closed = True
        elif code == IdentityConfigError.code:
            result = _config_error_result()
        if not gate_closed:
            assert_agent_payload(result.payload)
    except Exception:
        _error(
            "operation_failed",
            "The operation result is unconfirmed. Keep the original request_id and do not resend under a new id.",
            exit_code=EXIT_OPERATION_FAILED,
        )
    finally:
        # A cleanup error must not hide a confirmed send receipt.
        try:
            server.close()
        except Exception:
            pass
    if gate_closed:
        _gate_closed()
    typer.echo(json.dumps(result.payload, ensure_ascii=False))
    if result.is_error:
        raise typer.Exit(EXIT_OPERATION_FAILED)


@app.command("status")
def status() -> None:
    """Inspect logical identities, principal permissions, and local configuration problems offline. Does not verify credentials or the mailbox connection."""
    from aliaster.mail_status import local_configuration_status

    result = local_configuration_status()
    typer.echo(json.dumps(result, ensure_ascii=False))
    if not result["local_configuration_ready"]:
        raise typer.Exit(EXIT_INPUT_OR_RUNTIME)
