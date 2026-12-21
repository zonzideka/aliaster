"""Operator outbox recovery. Not an Agent or MCP tool.

``list`` and ``show`` never print the message body or a reverse alias.
``recover``, ``reconcile``, ``abandon``, and ``resubmit`` run only when
an operator invokes them. A lease never sends mail by itself.
"""

from __future__ import annotations

import json
from typing import Any

import typer

from aliaster.cases import CaseStore
from aliaster.exceptions import IdentityError
from aliaster.outbox import Operation
from aliaster.outbox_ops import (
    DEFAULT_LEASE,
    OutboxRecoveryError,
    abandon,
    operator_view,
    parse_older_than,
    reconcile,
    recover_stale,
    resubmit,
    resubmit_preconditions,
    select_operations,
)

app = typer.Typer(
    help=(
        "INTERNAL operator outbox recovery. Not an Agent tool. "
        "Nothing is resent unless you run resubmit."
    ),
    no_args_is_help=True,
)


def _emit_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def _fail(exc: Exception, *, code: int = 1) -> None:
    typer.secho(str(exc), err=True, fg=typer.colors.RED)
    raise typer.Exit(code=code) from exc


def _print_operation(operation: Operation) -> None:
    view = operator_view(operation)
    for key in (
        "request_id",
        "state",
        "kind",
        "identity",
        "agent",
        "recipient",
        "subject",
        "case_id",
        "error_code",
        "updated_at",
        "created_at",
        "outbound_message_id",
    ):
        if key in view:
            typer.echo(f"{key}: {view[key]}")


def _guard(action):  # noqa: ANN001
    try:
        return action()
    except OutboxRecoveryError as exc:
        _fail(exc, code=2 if exc.code == "outbox_lease_too_short" else 1)
    except IdentityError as exc:
        _fail(exc)


@app.command("list")
def outbox_list(
    state: str | None = typer.Option(None, "--state", help="Filter by outbox state."),
    stale: bool = typer.Option(
        False,
        "--stale",
        help="Only preparing/sending rows older than the 15 minute lease.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print a JSON array."),
) -> None:
    """List outbox rows. The body, reverse alias, and free-text addresses are omitted."""

    def _do() -> list[Operation]:
        with CaseStore.open_default() as store:
            return select_operations(store, state=state, stale=stale, older_than=DEFAULT_LEASE)

    rows = _guard(_do)
    views = [operator_view(item) for item in rows]
    if as_json:
        _emit_json(views)
        return
    if not views:
        typer.echo("no matching outbox operations")
        return
    for view in views:
        typer.echo(
            f"{view.get('request_id')}  {view.get('state')}  {view.get('kind')}  "
            f"{view.get('identity') or '-'}  {view.get('updated_at') or '-'}"
        )


@app.command("show")
def outbox_show(
    request_id: str = typer.Argument(..., help="Outbox request_id."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Show one outbox row. The body, reverse alias, and free-text addresses are omitted."""

    def _do() -> Operation:
        with CaseStore.open_default() as store:
            found = store.get_operation(request_id.strip())
            if found is None:
                raise OutboxRecoveryError(
                    f"operation not found: {request_id.strip()}",
                    code="operation_not_found",
                )
            return found

    operation = _guard(_do)
    if as_json:
        _emit_json(operator_view(operation))
        return
    _print_operation(operation)


@app.command("recover")
def outbox_recover(
    request_id: str = typer.Argument(..., help="Outbox request_id."),
    agent: str = typer.Option(..., "--agent", help="Operator principal recorded on the audit."),
    reason: str = typer.Option(..., "--reason", help="Why this row is being recovered."),
    older_than: str = typer.Option(
        "15m",
        "--older-than",
        help="Minimum age before a claimed row is stuck. Floor is 60s. Example: 15m.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the updated row as JSON."),
) -> None:
    """preparing → failed, or sending → reconcile_required. Never sends."""

    def _do() -> Operation:
        lease = parse_older_than(older_than)
        with CaseStore.open_default() as store:
            return recover_stale(
                store,
                request_id,
                actor=agent,
                reason=reason,
                older_than=lease,
            )

    operation = _guard(_do)
    if as_json:
        _emit_json(operator_view(operation))
        return
    _print_operation(operation)


@app.command("reconcile")
def outbox_reconcile(
    request_id: str = typer.Argument(..., help="Outbox request_id."),
    agent: str = typer.Option(..., "--agent", help="Operator principal recorded on the audit."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
) -> None:
    """Search the stored Message-ID. A hit completes; a miss only reports."""

    def _do() -> dict[str, Any]:
        with CaseStore.open_default() as store:
            current = store.get_operation(request_id.strip())
            if current is None:
                raise OutboxRecoveryError(
                    f"operation not found: {request_id.strip()}",
                    code="operation_not_found",
                )
            if current.state != "reconcile_required":
                raise OutboxRecoveryError(
                    "reconcile only accepts reconcile_required "
                    f"(state={current.state})",
                    code="outbox_state",
                )
            _mapping, transport, _dotenv = _open_transport(current.identity)
            outcome = reconcile(store, request_id, transport, actor=agent)
        payload = operator_view(outcome.operation)
        payload["found"] = outcome.found
        return payload

    payload = _guard(_do)
    if as_json:
        _emit_json(payload)
        return
    typer.echo(f"found: {payload['found']}")
    for key in ("request_id", "state", "error_code", "updated_at"):
        if key in payload:
            typer.echo(f"{key}: {payload[key]}")


@app.command("resubmit")
def outbox_resubmit(
    request_id: str = typer.Argument(..., help="Outbox request_id."),
    agent: str = typer.Option(..., "--agent", help="Operator principal recorded on the audit."),
    reason: str = typer.Option(..., "--reason", help="Why this row is being sent again."),
    as_json: bool = typer.Option(False, "--json", help="Print the send result as JSON."),
) -> None:
    """Send once after a reconcile miss. Refuses a closed template gate."""

    def _do() -> dict[str, Any]:
        from aliaster.identities import find_identities_path, load_identities

        config = find_identities_path()
        dotenv = config.parent / ".env"
        mapping = load_identities(config, dotenv_path=dotenv if dotenv.is_file() else None)
        with CaseStore.open_default() as store:
            operation = resubmit_preconditions(
                store, request_id, mapping=mapping, actor=agent
            )
            _mapping, transport, dotenv_path = _open_transport(operation.identity)
            session = None
            try:
                if operation.kind == "send_mail":
                    session = _open_send_session(mapping, operation.identity, dotenv_path)
                result = resubmit(
                    store,
                    request_id,
                    transport,
                    session=session,
                    mapping=mapping,
                    actor=agent,
                    reason=reason,
                )
            finally:
                if session is not None:
                    session.close()
        return result.to_dict()

    payload = _guard(_do)
    if as_json:
        _emit_json(payload)
        return
    for key in ("message_id", "thread_id", "case_id"):
        typer.echo(f"{key}: {payload.get(key)}")


@app.command("abandon")
def outbox_abandon(
    request_id: str = typer.Argument(..., help="Outbox request_id."),
    agent: str = typer.Option(..., "--agent", help="Operator principal recorded on the audit."),
    reason: str = typer.Option(..., "--reason", help="Why this row is being given up."),
    as_json: bool = typer.Option(False, "--json", help="Print the updated row as JSON."),
) -> None:
    """reconcile_required → failed. Does not search and does not send."""

    def _do() -> Operation:
        with CaseStore.open_default() as store:
            return abandon(store, request_id, actor=agent, reason=reason)

    operation = _guard(_do)
    if as_json:
        _emit_json(operator_view(operation))
        return
    _print_operation(operation)


def _open_transport(identity: str | None):
    from pathlib import Path

    from aliaster.exceptions import IdentityConfigError
    from aliaster.identities import find_identities_path, load_identities
    from aliaster.runtime import IdentityTransportPool

    config = find_identities_path()
    dotenv = config.parent / ".env"
    dotenv_path = dotenv if dotenv.is_file() else None
    mapping = load_identities(config, dotenv_path=dotenv_path)
    pool = IdentityTransportPool.from_env(mapping, dotenv_path=dotenv_path)
    if (identity or "").strip():
        transport = pool.adapter_for_identity(identity or "")
    else:
        transport = pool.primary_adapter()
        if transport is None:
            raise IdentityConfigError("outbox operation has no single mail transport")
    return mapping, transport, dotenv_path if isinstance(dotenv_path, Path) else None


def _open_send_session(mapping, identity: str | None, dotenv_path):  # noqa: ANN001
    from aliaster.alias_provider import open_alias_session
    from aliaster.identities import resolve_identity

    resolved = resolve_identity(identity or "", mapping, require_usable=True)
    driver = mapping.alias_providers.driver_for(resolved.alias_provider)
    return open_alias_session(driver, dotenv_path=dotenv_path)
