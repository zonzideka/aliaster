"""Operator-only Gmail desktop OAuth command; never exposed as an Agent tool."""

from pathlib import Path

import typer

from aliaster.exceptions import IdentityConfigError
from aliaster.gmail_oauth import authorize_gmail

app = typer.Typer(help="Local Gmail OAuth authorization.", no_args_is_help=True,
                  pretty_exceptions_show_locals=False)


@app.command("authorize")
def authorize(
    client_secrets: Path = typer.Option(..., "--client-secrets", help="Google Desktop app client JSON outside the project."),
    token: Path | None = typer.Option(None, "--token", help="Absolute output path in a private directory outside the project. Required without --workspace."),
    workspace: Path | None = typer.Option(None, "--workspace", help="Declared workspace. Keychain workspaces store the seed in the keychain."),
    overwrite: bool = typer.Option(False, "--overwrite", help="Explicitly replace an existing token file or keychain seed."),
    timeout: int = typer.Option(180, "--timeout", min=1, max=600, help="Loopback consent timeout in seconds."),
) -> None:
    """Open the system browser for Gmail consent and save a private token file."""
    try:
        if workspace is None and token is None:
            raise IdentityConfigError("Gmail OAuth token path is required without --workspace")
        authorize_gmail(
            client_secrets_path=client_secrets.expanduser(),
            token_path=token.expanduser() if token is not None else None,
            workspace=workspace.expanduser() if workspace is not None else None,
            overwrite=overwrite,
            timeout_seconds=timeout,
        )
    except IdentityConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    if workspace is not None:
        typer.echo("Gmail authorization complete. The keychain workspace wrote the seed; the file workspace wrote the recorded token path.")
        return
    typer.echo("Gmail authorization complete. The token was saved securely. Inject that file through GMAIL_OAUTH_TOKEN_PATH. To persist refreshes, also set GMAIL_OAUTH_REFRESH_CACHE_PATH.")
