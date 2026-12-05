"""Install the skill and bind its standalone, non-secret local configuration."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
from importlib.resources import files
from pathlib import Path

import typer

from aliaster.exceptions import IdentityConfigError
from aliaster.identities import load_identities
from aliaster.runtime_config import template_workspace

app = typer.Typer(help="Install and configure the standalone Aliaster mail skill.", no_args_is_help=True)
RESOURCE_FILES = ("SKILL.md", "agents/openai.yaml", "scripts/mail.py")


def _skill_root(target: Path | None) -> Path:
    return target if target is not None else Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "skills"


def configure_skill(root: Path, *, config: Path, cases: Path, agent: str) -> Path:
    """Persist only explicit paths/principal, without loading any credentials.

    The existing identity parser validates the operator's configuration. This
    is a local binding, not mailbox verification or a lifecycle transition.
    """
    principal = agent.strip()
    if not principal or len(principal) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in principal):
        raise ValueError("The authorized principal must be non-empty and must not contain control characters.")
    config_path = config.expanduser().resolve()
    cases_path = cases.expanduser().resolve()
    if any(ord(c) < 32 or ord(c) == 127 for path in (config_path, cases_path) for c in str(path)):
        raise ValueError("Configuration and database paths must not contain control characters.")
    if not config_path.is_file():
        raise ValueError("The identity configuration must be a readable regular file. Run aliaster init first.")
    if config_path == cases_path or (cases_path.exists() and not cases_path.is_file()):
        raise ValueError("The case/outbox path must be a separate database file.")
    try:
        legacy_workspace = template_workspace(config_path)
    except IdentityConfigError:
        raise ValueError("The legacy host configuration could not be confirmed. Run aliaster init in a standalone directory, then bind again.") from None
    if legacy_workspace is not None:
        raise ValueError("The standalone skill does not accept a legacy host template configuration. Run aliaster init in a standalone directory, then bind again.")
    try:
        mapping = load_identities(config_path)
    except (IdentityConfigError, OSError, UnicodeError, ValueError, RecursionError):
        # Do not echo paths, YAML values, or exception text from operator files.
        raise ValueError("The identity configuration is invalid. Check identities.yaml.") from None
    if not mapping.policy.configured or not mapping.policy.grants_for(principal):
        raise ValueError("The authorized principal must have mail permissions in policy.grants of the identity configuration.")

    destination = root.expanduser().absolute() / "aliaster"
    scripts = destination / "scripts"
    for part in (destination, scripts, scripts / "mail.py", scripts / "runtime.json"):
        if part.is_symlink() or not part.exists():
            raise ValueError("Install the skill in the target directory first. Symlink installs are not supported.")
    if not scripts.is_dir() or not (scripts / "mail.py").is_file() or not (scripts / "runtime.json").is_file():
        raise ValueError("The skill installation is incomplete. Install it again.")
    binding = scripts / "config.json"
    if binding.is_symlink() or (binding.exists() and not stat.S_ISREG(binding.stat().st_mode)):
        raise ValueError("The skill configuration target must be a regular file, not a symlink.")
    document = {
        "version": 1,
        "env": {
            "ALIASTER_CONFIG": str(config_path),
            "ALIASTER_CASES": str(cases_path),
            "ALIASTER_AGENT": principal,
        },
    }
    fd, temporary = tempfile.mkstemp(prefix=".config-", suffix=".json", dir=scripts)
    staged = Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(document, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, binding)
    finally:
        staged.unlink(missing_ok=True)
    return binding


def install_skill(root: Path) -> tuple[Path, bool]:
    """Return destination and whether it was created; preserve existing skills."""
    root = root.expanduser().absolute()
    destination = root / "aliaster"
    resources = files("aliaster").joinpath("skills", "aliaster")
    contents = {name: resources.joinpath(*name.split("/")).read_bytes() for name in RESOURCE_FILES}
    contents["scripts/runtime.json"] = (
        json.dumps({"python": os.path.abspath(sys.executable)}, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    if destination.is_symlink():
        raise FileExistsError("The target is a symlink. Choose another install directory.")
    if destination.exists():
        if destination.is_dir() and all(
            (destination / name).is_file()
            and not any(
                destination.joinpath(*Path(name).parts[:index]).is_symlink()
                for index in range(1, len(Path(name).parts) + 1)
            )
            and (destination / name).read_bytes() == data
            for name, data in contents.items()
        ):
            return destination, False
        raise FileExistsError("A different version or local modification already exists. Back up and move the existing skill, or choose another install directory.")
    root.mkdir(parents=True, exist_ok=True)
    staged = Path(tempfile.mkdtemp(prefix=".aliaster-install-", dir=root))
    try:
        for name, data in contents.items():
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            if name == "scripts/runtime.json":
                target.chmod(0o600)
        # rename refuses to replace an existing nonempty directory.
        staged.rename(destination)
    finally:
        if staged.exists():
            shutil.rmtree(staged)
    return destination, True


@app.command("install")
def install(
    target: Path | None = typer.Option(None, "--target", help="Parent directory of skills. Defaults to CODEX_HOME/skills."),
) -> None:
    """Install the skill and bind the current Python environment. Does not copy mailbox configuration or credentials."""
    root = _skill_root(target)
    try:
        destination, created = install_skill(root)
    except FileExistsError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from None
    except OSError:
        typer.echo("Skill installation failed. Check the target directory permissions.", err=True)
        raise typer.Exit(2) from None
    typer.echo(json.dumps({"path": str(destination), "status": "installed" if created else "unchanged"}, ensure_ascii=False))


@app.command("configure")
def configure(
    config: Path = typer.Option(..., "--config", help="identities.yaml already prepared by aliaster init or an operator."),
    cases: Path = typer.Option(..., "--cases", help="Path of the persistent case/outbox database."),
    agent: str = typer.Option(..., "--agent", help="Trusted principal from policy.grants."),
    target: Path | None = typer.Option(None, "--target", help="Parent directory of skills. Defaults to CODEX_HOME/skills."),
) -> None:
    """Bind the standalone runtime configuration. Saves only three non-secret fields. Does not connect to a mailbox or change grants."""
    try:
        binding = configure_skill(_skill_root(target), config=config, cases=cases, agent=agent)
    except ValueError as exc:
        typer.echo(json.dumps({"error": "invalid_configuration", "message": str(exc)}, ensure_ascii=False))
        raise typer.Exit(2) from None
    except OSError:
        typer.echo(json.dumps({"error": "configuration_write_failed", "message": "Could not save the skill configuration. Check the path and directory permissions."}, ensure_ascii=False))
        raise typer.Exit(2) from None
    typer.echo(json.dumps({"path": str(binding), "status": "configured", "verified": "local_config_only"}, ensure_ascii=False))
