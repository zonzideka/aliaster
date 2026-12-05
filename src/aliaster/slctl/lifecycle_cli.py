"""Template identity lifecycle commands.

Kept out of ``cli.py`` so parallel CLI work (outbox, request_id) can rebase
without sharing command bodies. ``cli.py`` only registers these commands and
calls the template-workspace guards.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

from aliaster.cases import CaseStore
from aliaster.lifecycle import STATE_ACTIVE, normalize_lifecycle_state
from aliaster.runtime_config import template_workspace


def template_identity_block_reason(
    config_path: Path,
    *,
    target: str | None = None,
    new_identity: bool = False,
    provision: bool = False,
) -> str | None:
    """Return an error when a template workspace forbids the identity command.

    ``None`` means the command may proceed. Non-template workspaces are unchanged.
    """
    workspace = template_workspace(config_path)
    if workspace is None:
        return None
    if provision:
        return (
            "template workspaces cannot provision an Identity; "
            "use template add-identity"
        )
    if new_identity:
        return (
            "template workspaces cannot use --new-identity; "
            "use template add-identity"
        )
    if target is not None and normalize_lifecycle_state(target) == STATE_ACTIVE:
        return (
            "template workspaces cannot transition an Identity back to ACTIVE; "
            "use template restore-identity"
        )
    return None


def template_provision_block_message() -> str | None:
    """Block ``identity provision`` before a provider session is opened."""
    try:
        from aliaster.identities import find_identities_path

        path = find_identities_path()
    except Exception:
        return None
    return template_identity_block_reason(path, provision=True)


def open_identity_case_store(config_path: Path) -> CaseStore:
    """Template transitions write the workspace case store the gate reads.

    Other workspaces keep ``CaseStore.open_default()``.
    """
    workspace = template_workspace(config_path)
    if workspace is None:
        return CaseStore.open_default()
    from aliaster.template.activation import cases_path_for_workspace

    return CaseStore(cases_path_for_workspace(workspace))


def register_template_lifecycle_commands(template_app: typer.Typer) -> None:
    """Attach remove-identity and restore-identity. Bodies import CLI helpers lazily."""

    @template_app.command("remove-identity")
    def template_remove_identity_cmd(
        name: str = typer.Argument(..., help="Logical Identity name to remove."),
        workspace: str = typer.Option(
            ".", "--workspace", help="Template work directory (isolated bot checkout)."
        ),
        actor: str = typer.Option(
            ..., "--actor", help="Attributable operator. Required."
        ),
        reason: str = typer.Option(
            ..., "--reason", help="Why this Identity is leaving the workspace. Required."
        ),
        as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
    ) -> None:
        """Remove one Identity from selections and YAML. The gate must be passed again."""
        from aliaster.template import TemplateError

        from aliaster.slctl.cli import _emit_json, _fail_message, _template_orchestrator

        orch = _template_orchestrator(workspace)
        try:
            snap = orch.remove_identity(name=name, actor=actor, reason=reason)
        except TemplateError as exc:
            _fail_message(str(exc))
        if as_json:
            _emit_json(snap.to_dict())
            return
        typer.echo(f"state: {snap.state.value}")
        typer.echo(f"identity: {name}")

    @template_app.command("restore-identity")
    def template_restore_identity_cmd(
        name: str = typer.Argument(..., help="Logical Identity name to restore."),
        workspace: str = typer.Option(
            ".", "--workspace", help="Template work directory (isolated bot checkout)."
        ),
        actor: str = typer.Option(
            ..., "--actor", help="Attributable operator. Required."
        ),
        reason: str = typer.Option(
            ..., "--reason", help="Why this Identity is returning to ACTIVE. Required."
        ),
        as_json: bool = typer.Option(False, "--json", help="Emit the snapshot as JSON."),
    ) -> None:
        """Restore DISABLED or COMPROMISED to ACTIVE and require the gate again."""
        from aliaster.template import TemplateError

        from aliaster.slctl.cli import _emit_json, _fail_message, _template_orchestrator

        orch = _template_orchestrator(workspace)
        try:
            snap = orch.restore_identity(name=name, actor=actor, reason=reason)
        except TemplateError as exc:
            _fail_message(str(exc))
        notice = str(getattr(orch, "restore_notice", "") or "")
        if as_json:
            payload: dict[str, Any] = snap.to_dict()
            if notice:
                payload["notice"] = notice
            _emit_json(payload)
            return
        typer.echo(f"state: {snap.state.value}")
        typer.echo(f"identity: {name}")
        if notice:
            typer.echo(notice)
