"""Operator-only SecretStore commands. Values never echo."""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from aliaster.exceptions import IdentityConfigError
from aliaster.secret_store import (
    BACKEND_FILE,
    BACKEND_KEYCHAIN,
    KNOWN_SET_NAMES,
    WORKSPACE_REQUIRED,
    describe_secret_store,
    maybe_git_declaration_hint,
    migrate_abort,
    migrate_to_file,
    migrate_to_keychain,
    secrets_init,
    secrets_set,
)

app = typer.Typer(help="Workspace secret-store declaration, set, and migrate.", no_args_is_help=True)


def _fail(exc: BaseException) -> None:
    typer.secho(str(exc), err=True, fg=typer.colors.RED)
    raise typer.Exit(code=1) from exc


def _workspace_opt(workspace: Path | None) -> Path:
    if workspace is None:
        _fail(IdentityConfigError(WORKSPACE_REQUIRED))
    return workspace.expanduser().resolve()


def _read_secret_value() -> bytes:
    if sys.stdin.isatty():
        value = typer.prompt("Secret value", hide_input=True)
    else:
        value = sys.stdin.read()
    payload = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    if not payload.strip():
        _fail(IdentityConfigError("SECRET_BACKEND_EMPTY_VALUE: secret value is empty"))
    return payload


@app.command("describe")
def describe(
    workspace: Path | None = typer.Option(None, "--workspace"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Probe the declared backend. Does not read keychain secret values."""
    try:
        desc = describe_secret_store(_workspace_opt(workspace))
    except IdentityConfigError as exc:
        _fail(exc)
    if as_json:
        typer.echo(__import__("json").dumps(desc.to_dict(), indent=2, sort_keys=True))
        return
    typer.echo(f"backend={desc.backend}")
    typer.echo(f"keychain_available={desc.keychain_available}")
    if desc.pending:
        typer.echo(f"pending={desc.pending}")
    if desc.stale_sources:
        typer.echo("stale_sources=" + ",".join(desc.stale_sources))
    if desc.store_id_mismatch:
        typer.echo("store_id may be shared by copied workspaces")


@app.command("init")
def init_secrets(
    workspace: Path | None = typer.Option(None, "--workspace"),
    backend: str = typer.Option(..., "--backend", help="file or keychain"),
) -> None:
    """Declare a backend for an undeclared workspace. Does not copy secrets."""
    try:
        ws = _workspace_opt(workspace)
        chosen = backend.strip().lower()
        if chosen not in {BACKEND_FILE, BACKEND_KEYCHAIN}:
            raise IdentityConfigError("SECRET_BACKEND_UNSUPPORTED: backend must be file or keychain")
        secrets_init(ws, backend=chosen)
    except IdentityConfigError as exc:
        _fail(exc)
    hint = maybe_git_declaration_hint(ws)
    if hint:
        typer.secho(hint, err=True, fg=typer.colors.YELLOW)
    typer.echo(f"declared backend={chosen}")


@app.command("set")
def set_secret(
    name: str = typer.Argument(..., help="simplelogin-api-key or gmail-oauth-token"),
    workspace: Path | None = typer.Option(None, "--workspace"),
    overwrite: bool = typer.Option(False, "--overwrite"),
) -> None:
    """Write one managed secret from stdin or a hidden prompt. Does not echo."""
    try:
        if name not in KNOWN_SET_NAMES:
            raise IdentityConfigError("SECRET_BACKEND_UNKNOWN_SECRET: unknown secret name")
        payload = _read_secret_value()
        secrets_set(_workspace_opt(workspace), name, payload, overwrite=overwrite)
    except IdentityConfigError as exc:
        _fail(exc)
    typer.echo(f"stored {name}")


@app.command("migrate")
def migrate(
    workspace: Path | None = typer.Option(None, "--workspace"),
    to: str | None = typer.Option(None, "--to", help="keychain or file"),
    abort: bool = typer.Option(False, "--abort"),
    overwrite: bool = typer.Option(False, "--overwrite"),
) -> None:
    """Copy recorded file secrets into the keychain, or back to recorded files."""
    try:
        ws = _workspace_opt(workspace)
        if abort:
            migrate_abort(ws)
            typer.echo("migration aborted")
            return
        dest = str(to or "").strip().lower()
        if dest not in {BACKEND_FILE, BACKEND_KEYCHAIN}:
            raise IdentityConfigError("SECRET_BACKEND_UNSUPPORTED: --to must be file or keychain")
        if dest == BACKEND_KEYCHAIN:
            result = migrate_to_keychain(ws)
        else:
            result = migrate_to_file(ws, overwrite=overwrite)
    except IdentityConfigError as exc:
        _fail(exc)
    typer.echo("migrated: [" + ", ".join(result.migrated) + "]")
