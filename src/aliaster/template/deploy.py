"""Pinned workspace checkout, venv, and full-send install (Slice 1)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Protocol

from aliaster.template.definition import (
    FULL_SEND_EXTRAS,
    PinSpec,
    USER_CONFIG_FILENAMES,
    validate_pin,
)
from aliaster.template.errors import TemplateDeployError

CHECKOUT_DIRNAME = ".aliaster/src"


def resolve_workspace(workspace: Path | str) -> Path:
    """Absolutize a template workspace. Relative paths follow the current cwd."""
    return Path(workspace).expanduser().resolve()


def keep_venv_leaf(path: Path) -> Path:
    """Absolutize a venv binary without following a leaf symlink.

    POSIX ``.venv/bin/python`` is a symlink to the base interpreter.
    ``Path.resolve()`` would make later ``pip install`` run outside the
    venv. Keep the in-venv path so extras land in ``workspace/.venv``.
    """
    return Path(path).expanduser().absolute()


class WorkspaceInstaller(Protocol):
    """Host-injectable deploy steps. Tests record calls; production uses git+venv."""

    def checkout(self, workspace: Path, pin: PinSpec) -> None:
        """Place a pinned tree under ``workspace/.aliaster/src``. Never ``main``."""

    def create_venv(self, workspace: Path) -> Path:
        """Create ``workspace/.venv`` and return that path."""

    def install(self, workspace: Path, extras: tuple[str, ...]) -> None:
        """Install Aliaster plus extras into the workspace venv."""


def checkout_dir(workspace: Path) -> Path:
    return resolve_workspace(workspace) / ".aliaster" / "src"


def venv_dir(workspace: Path) -> Path:
    return resolve_workspace(workspace) / ".venv"


def venv_python(workspace: Path) -> Path:
    workspace = resolve_workspace(workspace)
    unix = venv_dir(workspace) / "bin" / "python"
    if unix.exists():
        return keep_venv_leaf(unix)
    windows = venv_dir(workspace) / "Scripts" / "python.exe"
    if windows.exists():
        return keep_venv_leaf(windows)
    raise TemplateDeployError("workspace .venv is missing a python interpreter")


def protected_user_paths(workspace: Path) -> tuple[Path, ...]:
    return tuple(workspace / name for name in USER_CONFIG_FILENAMES)


class PinnedWorkspaceInstaller:
    """Production installer: git-checkout a pin, ``python -m venv``, pip extras.

    Never clones an unpinned moving branch. Never deletes
    ``identities.yaml`` / ``.env`` / answers / case store.
    """

    def __init__(self, *, runner: object | None = None) -> None:
        self._runner = runner or subprocess.run

    def _run(self, argv: list[str], *, cwd: Path | None = None) -> None:
        try:
            completed = self._runner(  # type: ignore[operator]
                argv,
                cwd=str(cwd) if cwd is not None else None,
                check=True,
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            raise TemplateDeployError(f"deploy command failed to start: {argv[0]}") from exc
        except subprocess.CalledProcessError as exc:
            raise TemplateDeployError(
                f"deploy command failed: {argv[0]} (exit {exc.returncode})"
            ) from exc
        _ = completed

    def checkout(self, workspace: Path, pin: PinSpec) -> None:
        pin = validate_pin(pin)
        workspace = resolve_workspace(workspace)
        dest = checkout_dir(workspace)
        marker = dest / "PIN"
        expected = f"{pin.kind}:{pin.ref}"
        if dest.is_dir() and marker.is_file() and marker.read_text(encoding="utf-8").strip() == expected:
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            # Incomplete (no PIN) or pin-changed: replace only the checkout
            # tree so a failed fetch is retryable and never touches user config.
            shutil.rmtree(dest)
        dest.mkdir(parents=True, exist_ok=True)
        try:
            self._run(["git", "init", str(dest)])
            self._run(["git", "remote", "add", "origin", pin.source], cwd=dest)
            if pin.kind == "tag":
                self._run(
                    ["git", "fetch", "--depth", "1", "origin", "tag", pin.ref],
                    cwd=dest,
                )
            else:
                self._run(["git", "fetch", "--depth", "1", "origin", pin.ref], cwd=dest)
            self._run(["git", "checkout", "FETCH_HEAD"], cwd=dest)
            marker.write_text(expected + "\n", encoding="utf-8")
        except TemplateDeployError:
            # Leave no PIN marker so the next deploy can rmtree and retry.
            if marker.is_file():
                marker.unlink()
            raise

    def create_venv(self, workspace: Path) -> Path:
        workspace = resolve_workspace(workspace)
        target = venv_dir(workspace)
        if (target / "bin" / "python").exists() or (
            target / "Scripts" / "python.exe"
        ).exists():
            return target
        self._run([sys.executable, "-m", "venv", str(target)])
        return target

    def install(self, workspace: Path, extras: tuple[str, ...] = FULL_SEND_EXTRAS) -> None:
        workspace = resolve_workspace(workspace)
        python = venv_python(workspace)
        extra_spec = f".[{','.join(extras)}]" if extras else "."
        src = checkout_dir(workspace)
        if not src.is_dir():
            raise TemplateDeployError("pinned checkout is missing; cannot install")
        env_python = os.fspath(python)
        if not Path(env_python).is_absolute():
            raise TemplateDeployError("venv python must be an absolute path")
        self._run([env_python, "-m", "pip", "install", "--upgrade", "pip"], cwd=src)
        self._run([env_python, "-m", "pip", "install", extra_spec], cwd=src)
