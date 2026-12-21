"""PR0 packaging: wheel contents, installed template resources, Typer locals."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

from aliaster.gmail_live import MISSING_LIBS_MESSAGE
from aliaster.slctl.cli import app
from aliaster.template.host_schema import HOST_SCHEMA_ID, host_connector_document


REPO_ROOT = Path(__file__).resolve().parents[1]


def test_root_typer_hides_locals_in_tracebacks() -> None:
    assert app.pretty_exceptions_show_locals is False


def test_missing_gmail_libs_message_points_at_pipx_git_not_pypi() -> None:
    lower = MISSING_LIBS_MESSAGE.lower()
    assert "pipx" in lower
    assert "git" in lower
    assert "pypi" not in lower
    assert "pip install -e '.[gmail]'" in MISSING_LIBS_MESSAGE


def test_pyproject_full_extra_authors_and_repository() -> None:
    import tomllib

    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    assert project["version"] == "0.20.0"
    assert project["optional-dependencies"]["full"] == ["aliaster[gmail,keyring]"]
    assert project["urls"]["Repository"] == "https://github.com/zonzideka/aliaster"
    assert any(author.get("name") == "zonzideka" for author in project["authors"])
    description = project["description"].lower()
    assert "experimental" in description
    for name in ("addy", "cloudflare", "graph", "imap", "himalaya"):
        assert name in description


def test_readme_installs_with_pipx_and_documents_pin_source() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert (
        "pipx install 'aliaster[full] @ "
        "git+https://github.com/zonzideka/aliaster@master_YYYYMMDD_HHMM'"
    ) in readme
    assert "aliaster init" in readme
    assert "aliaster template confirm-and-deploy" in readme
    assert "--pin-source" in readme
    assert "gh auth setup-git" in readme
    assert "only Linux needs" not in readme
    assert "every platform needs the `keyring` extra" in readme
    assert "keyring" in readme
    assert "token@" not in readme.lower()


def test_license_is_mit_for_zonzideka() -> None:
    text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert "zonzideka" in text
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = {text = "MIT"}' in pyproject
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "pypi.org" not in readme.lower()
    assert "pip install aliaster" not in readme.lower()


def _build_wheel(dist: Path, root: Path | None = None) -> Path:
    cmd = [
        sys.executable,
        "-m",
        "pip",
        "wheel",
        str(root or REPO_ROOT),
        "--no-deps",
        "-w",
        str(dist),
    ]
    if importlib.util.find_spec("setuptools") is not None:
        cmd.append("--no-build-isolation")
    built = subprocess.run(
        cmd,
        cwd=dist,
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stdout + built.stderr
    wheels = sorted(dist.glob("aliaster-*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


def _isolated_env() -> dict[str, str]:
    """Drop the checkout from the child environment.

    ``PYTHONPATH=src`` plus the egg-info written by a wheel build makes pip
    treat the checkout as an already-installed distribution and skip the wheel.
    """
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONNOUSERSITE"] = "1"
    for key in ("ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"):
        env.pop(key, None)
    return env


def test_wheel_install_reads_host_schema_outside_checkout(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = _build_wheel(dist)

    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
    assert any(name.endswith("skills/aliaster/SKILL.md") for name in names)
    assert any(name.endswith("template/data/grokbot/connector.json") for name in names)
    assert any(
        name.endswith("template/data/grokbot/onboarding.answers.example.json") for name in names
    )
    assert not any(
        part == "integrations" for name in names for part in Path(name).parts
    )

    venv_dir = tmp_path / "venv"
    created = subprocess.run(
        [sys.executable, "-m", "venv", str(venv_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert created.returncode == 0, created.stdout + created.stderr
    venv_python = venv_dir / "bin" / "python"
    env = _isolated_env()
    installed = subprocess.run(
        [
            str(venv_python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            str(wheel),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert installed.returncode == 0, installed.stdout + installed.stderr

    work = tmp_path / "outside-checkout"
    work.mkdir()
    (work / "identities.example.yaml").write_text(
        "identities: {injected: true}\nmailboxes: {}\n", encoding="utf-8"
    )

    probe = r"""
import json
from pathlib import Path
from aliaster.template.host_schema import (
    answers_example_path,
    connector_path,
    host_connector_document,
    packaged_grokbot_dir,
)
root = packaged_grokbot_dir()
assert root.is_dir()
assert connector_path().is_file()
assert answers_example_path().is_file()
assert "identities.example.yaml" not in str(root)
doc = host_connector_document()
print(json.dumps({
    "packaged_dir": str(root.resolve()),
    "module": str(Path(__import__("aliaster.template.host_schema", fromlist=["x"]).__file__).resolve()),
    "schema": doc["schema"],
}))
"""
    probed = subprocess.run(
        [str(venv_python), "-c", probe],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert probed.returncode == 0, probed.stdout + probed.stderr
    payload = json.loads(probed.stdout)
    assert payload["schema"] == HOST_SCHEMA_ID
    assert "site-packages" in payload["module"]
    assert str(REPO_ROOT) not in payload["module"]
    assert str(REPO_ROOT) not in payload["packaged_dir"]
    assert "identities.example.yaml" not in payload["packaged_dir"]

    aliaster_bin = venv_dir / "bin" / "aliaster"
    assert aliaster_bin.is_file(), "wheel install must provide the aliaster console script"
    host_schema = subprocess.run(
        [str(aliaster_bin), "template", "host-schema", "--json"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert host_schema.returncode == 0, host_schema.stdout + host_schema.stderr
    schema = json.loads(host_schema.stdout)
    assert schema == host_connector_document()

    definition = subprocess.run(
        [str(aliaster_bin), "template", "definition", "--json"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert definition.returncode == 0, definition.stdout + definition.stderr
    defined = json.loads(definition.stdout)
    assert defined["id"] == "aliaster-bot"
    assert "template/data/grokbot" in defined["extension_points"]["later_slices"]


# The token is assembled so this file does not contain the removed name.
_REMOVED_EXPORT = "n" + "8n"


def _payload_has_removed_export(payload: bytes) -> bool:
    return _REMOVED_EXPORT.encode("ascii") in payload.lower()


def _tree_text_has_removed_export(path: Path) -> bool:
    """Case-insensitive text search, matching ``rg -i`` on these trees.

    Hidden paths, bytecode, and other non-text files are skipped. ``rg`` does
    not search them either, and a checkout whose directory name contains the
    token would otherwise match inside compiled files.
    """
    relative_parts = path.relative_to(REPO_ROOT).parts
    if any(
        part.startswith(".") or part == "__pycache__" or part.endswith(".egg-info")
        for part in relative_parts
    ):
        return False
    if path.suffix.lower() in {".pyc", ".pyo", ".pyd", ".so"}:
        return False
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return False
    return _REMOVED_EXPORT.casefold() in text.casefold()


def test_project_trees_omit_removed_automation_export() -> None:
    hits = [
        path.relative_to(REPO_ROOT).as_posix()
        for folder in ("src", "tests", "integrations")
        for path in (REPO_ROOT / folder).rglob("*")
        if path.is_file() and not path.is_symlink() and _tree_text_has_removed_export(path)
    ]
    assert hits == []


def _zip_members_with_removed_export(path: Path) -> list[str]:
    hits: list[str] = []
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if _REMOVED_EXPORT in info.filename.lower() or _payload_has_removed_export(
                archive.read(info)
            ):
                hits.append(info.filename)
    return hits


def _tar_members_with_removed_export(path: Path) -> list[str]:
    hits: list[str] = []
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            name_hit = _REMOVED_EXPORT in member.name.lower()
            if not member.isfile():
                if name_hit:
                    hits.append(member.name)
                continue
            extracted = archive.extractfile(member)
            payload = b"" if extracted is None else extracted.read()
            if name_hit or _payload_has_removed_export(payload):
                hits.append(member.name)
    return hits


def _clean_project_copy(dest: Path) -> None:
    shutil.copytree(
        REPO_ROOT,
        dest,
        ignore=shutil.ignore_patterns(
            ".git",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            "__pycache__",
            "*.py[cod]",
            "*.egg-info",
            "dist",
            "build",
        ),
    )


def _build_sdist(dist: Path, root: Path | None = None) -> Path:
    dist.mkdir(parents=True, exist_ok=True)
    project = root or REPO_ROOT
    script = (
        "from setuptools.build_meta import build_sdist\n"
        "import sys\n"
        "print(build_sdist(sys.argv[1]))\n"
    )
    if importlib.util.find_spec("setuptools") is not None:
        python = sys.executable
    else:
        tool_venv = dist.parent / "sdist-tools"
        created = subprocess.run(
            [sys.executable, "-m", "venv", str(tool_venv)],
            env=_isolated_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert created.returncode == 0, created.stdout + created.stderr
        python = str(tool_venv / "bin" / "python")
        installed = subprocess.run(
            [
                python,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "setuptools>=68",
            ],
            env=_isolated_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert installed.returncode == 0, installed.stdout + installed.stderr
    built = subprocess.run(
        [python, "-c", script, str(dist)],
        cwd=project,
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stdout + built.stderr
    archive = dist / built.stdout.strip().splitlines()[-1]
    assert archive.is_file(), built.stdout + built.stderr
    return archive


def test_wheel_and_sdist_omit_removed_automation_export(tmp_path: Path) -> None:
    project = tmp_path / "project"
    _clean_project_copy(project)
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = _build_wheel(dist, project)
    sdist = _build_sdist(dist, project)
    wheel_hits = _zip_members_with_removed_export(wheel)
    sdist_hits = _tar_members_with_removed_export(sdist)
    assert wheel_hits == [], wheel_hits
    assert sdist_hits == [], sdist_hits
