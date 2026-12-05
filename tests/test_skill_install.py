from __future__ import annotations

import json
import os
import runpy
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.skill_install import configure_skill, install_skill
from aliaster.slctl.cli import app


def test_install_binds_current_venv_and_launcher_works_from_other_cwd(tmp_path):
    destination, created = install_skill(tmp_path / "skills")
    assert created
    config = json.loads((destination / "scripts/runtime.json").read_text())
    assert config == {"python": os.path.abspath(sys.executable)}
    result = subprocess.run([sys.executable, str(destination / "scripts/mail.py"), "tools"], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert len(json.loads(result.stdout)) == 4
    assert install_skill(tmp_path / "skills") == (destination, False)


def test_existing_skill_is_preserved(tmp_path):
    destination, _ = install_skill(tmp_path)
    entry = destination / "SKILL.md"
    entry.write_text("my local edit")
    with pytest.raises(FileExistsError):
        install_skill(tmp_path)
    assert entry.read_text() == "my local edit"


@pytest.mark.parametrize("source", ["cwd", "pythonpath"])
def test_launcher_ignores_shadow_packages(tmp_path, source):
    destination, _ = install_skill(tmp_path / "skills")
    shadow = tmp_path / "shadow"
    package = shadow / "aliaster"
    package.mkdir(parents=True)
    marker = tmp_path / "shadow-imported"
    (package / "__init__.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('hijacked')\n"
    )
    (package / "slctl.py").write_text("print('hijacked')\n")
    environment = dict(os.environ)
    if source == "pythonpath":
        environment["PYTHONPATH"] = str(shadow)
    result = subprocess.run(
        [sys.executable, str(destination / "scripts/mail.py"), "tools"],
        cwd=shadow if source == "cwd" else tmp_path,
        env=environment, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(json.loads(result.stdout)) == 4
    assert not marker.exists()


@pytest.mark.parametrize("relative", ["aliaster", "aliaster/scripts", "aliaster/SKILL.md"])
def test_symlink_destination_is_rejected(tmp_path, relative):
    outside = tmp_path / "outside"
    outside.mkdir()
    if relative == "aliaster":
        (tmp_path / relative).symlink_to(outside, target_is_directory=True)
    else:
        destination, _ = install_skill(tmp_path)
        target = tmp_path / relative
        moved = outside / target.name
        target.rename(moved)
        target.symlink_to(moved, target_is_directory=moved.is_dir())
    with pytest.raises(FileExistsError):
        install_skill(tmp_path)


def test_install_honors_codex_home(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    result = CliRunner().invoke(app, ["skill", "install"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["path"] == str(tmp_path / "skills/aliaster")


def test_missing_runtime_does_not_expose_paths(tmp_path):
    destination, _ = install_skill(tmp_path)
    (destination / "scripts/runtime.json").write_text('{"python":"/private/missing-python"}')
    result = subprocess.run([sys.executable, str(destination / "scripts/mail.py"), "tools"], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 2
    assert json.loads(result.stdout)["error"] == "runtime_unavailable"
    assert "private" not in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("problem", ["fifo", "symlink", "writable", "unknown_fields", "too_large", "invalid_utf8"])
def test_unsafe_runtime_file_fails_without_hanging_or_echoing_values(tmp_path, problem):
    destination, _ = install_skill(tmp_path / "skills")
    runtime = destination / "scripts/runtime.json"
    if problem == "fifo":
        runtime.unlink()
        os.mkfifo(runtime)
    elif problem == "symlink":
        moved = tmp_path / "runtime.json"
        runtime.rename(moved)
        runtime.symlink_to(moved)
    elif problem == "writable":
        runtime.chmod(0o666)
    elif problem == "unknown_fields":
        runtime.write_text(json.dumps({"python": sys.executable, "secret": "private-secret-value"}))
    elif problem == "too_large":
        runtime.write_text(" " * 32_769)
    elif problem == "invalid_utf8":
        runtime.write_bytes(b'{"python":"private-secret-value\xff"}')
    result = subprocess.run(
        [sys.executable, str(destination / "scripts/mail.py"), "tools"],
        cwd=tmp_path, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 2
    assert json.loads(result.stdout)["error"] == "runtime_unavailable"
    assert "private-secret-value" not in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("replacement", ["fifo", "symlink"])
def test_document_reader_validates_opened_descriptor(tmp_path, monkeypatch, replacement):
    destination, _ = install_skill(tmp_path / "skills")
    read_document = runpy.run_path(str(destination / "scripts/mail.py"))["_read_document"]
    runtime = destination / "scripts/runtime.json"
    original_open = os.open

    def replace_before_open(path, flags, *args, **kwargs):
        assert flags & os.O_NONBLOCK
        assert flags & os.O_NOFOLLOW
        runtime.unlink()
        if replacement == "fifo":
            os.mkfifo(runtime)
        else:
            elsewhere = tmp_path / "elsewhere.json"
            elsewhere.write_text('{"python":"private-secret-value"}')
            runtime.symlink_to(elsewhere)
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", replace_before_open)
    with pytest.raises((ValueError, OSError)):
        read_document(runtime)


def _identities(tmp_path, *, name="example", agent="mail-agent"):
    directory = tmp_path / name
    directory.mkdir()
    path = directory / "identities.yaml"
    path.write_text(f"""
identities:
  {name}:
    alias: test@example.com
    mailbox: test-mailbox
    send_mode: read-only
mailboxes:
  test-mailbox:
    provider: gmail
    account: test-account
policy:
  grants:
    {agent}: [READ]
  new_send_recipients:
    mode: deny-new-send
""")
    # Explicit test-only transport; no actual credentials or network calls.
    (directory / ".env").write_text("ALIASTER_GMAIL_FAKE=1\n")
    return path


def _launch(destination, cwd, *, arguments=None, env=None):
    process_env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("ALIASTER_", "GMAIL_", "GOOGLE_", "SIMPLELOGIN_", "ADDY_", "CLOUDFLARE_"))
    }
    process_env.update({"HOME": str(cwd), "XDG_CONFIG_HOME": str(cwd / "xdg-config"), "XDG_DATA_HOME": str(cwd / "xdg-data")})
    process_env.update(env or {})
    return subprocess.run(
        [sys.executable, str(destination / "scripts/mail.py"), "call", "mail.search_mail"],
        input=json.dumps(arguments or {"identity": "example", "query": ""}),
        cwd=cwd, env=process_env, capture_output=True, text=True, timeout=15,
    )


def test_configure_persists_only_explicit_non_secret_binding(tmp_path, monkeypatch):
    destination, _ = install_skill(tmp_path / "skills")
    identities = _identities(tmp_path)
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "private-secret-value")
    monkeypatch.setenv("ALIASTER_AGENT", "not-the-selected-agent")
    monkeypatch.chdir(tmp_path)
    binding = configure_skill(Path("skills"), config=Path("example/identities.yaml"), cases=Path("state/cases.db"), agent="mail-agent")
    assert json.loads(binding.read_text()) == {
        "version": 1,
        "env": {
            "ALIASTER_CONFIG": str(identities),
            "ALIASTER_CASES": str(tmp_path / "state/cases.db"),
            "ALIASTER_AGENT": "mail-agent",
        },
    }
    assert stat.S_IMODE(binding.stat().st_mode) == 0o600
    assert "private-secret-value" not in binding.read_text()
    assert not (tmp_path / "state/cases.db").exists()
    assert install_skill(tmp_path / "skills") == (destination, False)
    assert binding.is_file()


def test_configured_launcher_works_without_host_env_from_other_cwd(tmp_path):
    destination, _ = install_skill(tmp_path / "skills")
    identities = _identities(tmp_path)
    cases = tmp_path / "state/cases.db"
    configure_skill(tmp_path / "skills", config=identities, cases=cases, agent="mail-agent")
    elsewhere = tmp_path / "unrelated-cwd"
    elsewhere.mkdir()
    result = _launch(destination, elsewhere)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["results"] == []
    assert cases.is_file()
    assert not list(elsewhere.rglob("cases.db"))
    assert result.stderr == ""


def test_explicit_environment_overrides_all_configured_binding_fields(tmp_path):
    destination, _ = install_skill(tmp_path / "skills")
    configured = _identities(tmp_path)
    cases = tmp_path / "configured-cases.db"
    configure_skill(tmp_path / "skills", config=configured, cases=cases, agent="mail-agent")
    alternate = _identities(tmp_path, name="alternate", agent="alternate-agent")
    override_cases = tmp_path / "overridden-cases.db"
    result = _launch(destination, tmp_path, arguments={"identity": "alternate", "query": ""}, env={
        "ALIASTER_CONFIG": str(alternate),
        "ALIASTER_CASES": str(override_cases),
        "ALIASTER_AGENT": "alternate-agent",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["results"] == []
    assert override_cases.is_file()
    assert not cases.exists()


@pytest.mark.parametrize("name", ["ALIASTER_CONFIG", "ALIASTER_CASES", "ALIASTER_AGENT"])
def test_explicit_empty_environment_never_falls_back_to_saved_binding(tmp_path, name):
    destination, _ = install_skill(tmp_path / "skills")
    identities = _identities(tmp_path)
    cases = tmp_path / "cases.db"
    configure_skill(tmp_path / "skills", config=identities, cases=cases, agent="mail-agent")
    result = _launch(destination, tmp_path, env={name: ""})
    assert result.returncode == 2
    assert json.loads(result.stdout)["error"] == "skill_configuration_invalid"
    assert not cases.exists()


def test_configure_command_uses_codex_home_and_does_not_connect(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    install_skill(tmp_path / "codex/skills")
    identities = _identities(tmp_path)
    result = CliRunner().invoke(app, [
        "skill", "configure", "--config", str(identities),
        "--cases", str(tmp_path / "cases.db"), "--agent", "mail-agent",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "configured"
    assert payload["verified"] == "local_config_only"
    assert payload["path"] == str(tmp_path / "codex/skills/aliaster/scripts/config.json")
    assert not (tmp_path / "cases.db").exists()


@pytest.mark.parametrize("marker", ["directory", "answers", "explicit_env", "invalid_env", "invalid_answers"])
def test_configure_rejects_legacy_workspace_and_preserves_binding(tmp_path, monkeypatch, marker):
    root = tmp_path / "skills"
    install_skill(root)
    identities = _identities(tmp_path)
    binding = configure_skill(root, config=identities, cases=tmp_path / "cases.db", agent="mail-agent")
    original = binding.read_bytes()
    if marker == "directory":
        (identities.parent / ".aliaster").mkdir()
    elif marker == "answers":
        (identities.parent / "answers.json").write_text('{"template_id":"aliaster-bot"}')
    elif marker == "explicit_env":
        monkeypatch.setenv("ALIASTER_TEMPLATE_WORKSPACE", str(identities.parent))
    elif marker == "invalid_env":
        monkeypatch.setenv("ALIASTER_TEMPLATE_WORKSPACE", "")
    elif marker == "invalid_answers":
        (identities.parent / "answers.json").write_text("private-secret-value")
    result = CliRunner().invoke(app, [
        "skill", "configure", "--target", str(root), "--config", str(identities),
        "--cases", str(tmp_path / "other.db"), "--agent", "mail-agent",
    ])
    assert result.exit_code == 2
    payload = json.loads(result.stdout)
    assert payload["error"] == "invalid_configuration"
    assert "aliaster init" in payload["message"]
    assert "private-secret-value" not in result.output
    assert binding.read_bytes() == original


@pytest.mark.parametrize("problem", ["missing", "invalid_yaml", "no_grants", "wrong_agent", "empty_agent", "cases_directory", "same_path", "not_installed"])
def test_configure_rejects_invalid_configuration_without_writing(tmp_path, problem):
    root = tmp_path / "skills"
    if problem != "not_installed":
        install_skill(root)
    identities = _identities(tmp_path)
    cases = tmp_path / "cases.db"
    agent = "mail-agent"
    if problem == "missing":
        identities = tmp_path / "missing-identities.yaml"
    elif problem == "invalid_yaml":
        identities.write_text("[private-secret-value")
    elif problem == "no_grants":
        identities.write_text(identities.read_text().replace("[READ]", "[]"))
    elif problem == "wrong_agent":
        agent = "other-agent"
    elif problem == "empty_agent":
        agent = " "
    elif problem == "cases_directory":
        cases.mkdir()
    elif problem == "same_path":
        cases = identities
    result = CliRunner().invoke(app, [
        "skill", "configure", "--target", str(root), "--config", str(identities),
        "--cases", str(cases), "--agent", agent,
    ])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "invalid_configuration"
    assert "private-secret-value" not in result.output
    assert not (root / "aliaster/scripts/config.json").exists()


@pytest.mark.parametrize("relative", ["aliaster", "aliaster/scripts", "aliaster/scripts/config.json"])
def test_configure_never_writes_through_symlinks(tmp_path, relative):
    root = tmp_path / "skills"
    destination, _ = install_skill(root)
    identities = _identities(tmp_path)
    binding = configure_skill(root, config=identities, cases=tmp_path / "cases.db", agent="mail-agent")
    original = binding.read_bytes()
    target = root / relative
    moved = tmp_path / "moved"
    target.rename(moved)
    target.symlink_to(moved, target_is_directory=moved.is_dir())
    with pytest.raises(ValueError):
        configure_skill(root, config=identities, cases=tmp_path / "different.db", agent="mail-agent")
    assert binding.read_bytes() == original


def test_failed_configuration_write_preserves_previous_binding(tmp_path, monkeypatch):
    root = tmp_path / "skills"
    install_skill(root)
    identities = _identities(tmp_path)
    binding = configure_skill(root, config=identities, cases=tmp_path / "cases.db", agent="mail-agent")
    original = binding.read_bytes()

    def fail_replace(*_):
        raise OSError("private-secret-value")

    monkeypatch.setattr("aliaster.skill_install.os.replace", fail_replace)
    result = CliRunner().invoke(app, [
        "skill", "configure", "--target", str(root), "--config", str(identities),
        "--cases", str(tmp_path / "different.db"), "--agent", "mail-agent",
    ])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["error"] == "configuration_write_failed"
    assert "private-secret-value" not in result.output
    assert binding.read_bytes() == original
    assert not list(binding.parent.glob(".config-*.json"))


@pytest.mark.parametrize("mutation", ["secret", "unexpected_field", "relative_path", "invalid_version", "invalid_type", "invalid_json", "writable", "symlink", "fifo"])
def test_launcher_rejects_invalid_or_secret_bearing_binding(tmp_path, mutation):
    root = tmp_path / "skills"
    destination, _ = install_skill(root)
    identities = _identities(tmp_path)
    binding = configure_skill(root, config=identities, cases=tmp_path / "cases.db", agent="mail-agent")
    document = json.loads(binding.read_text())
    if mutation == "secret":
        document["env"]["SIMPLELOGIN_API_KEY"] = "private-secret-value"
    elif mutation == "unexpected_field":
        document["credential"] = "private-secret-value"
    elif mutation == "relative_path":
        document["env"]["ALIASTER_CONFIG"] = "identities.yaml"
    elif mutation == "invalid_version":
        document["version"] = True
    elif mutation == "invalid_type":
        document["env"]["ALIASTER_AGENT"] = ["mail-agent"]
    binding.write_text(json.dumps(document))
    if mutation == "invalid_json":
        binding.write_text("private-secret-value")
    elif mutation == "writable":
        binding.chmod(0o666)
    elif mutation == "symlink":
        moved = tmp_path / "binding.json"
        binding.rename(moved)
        binding.symlink_to(moved)
    elif mutation == "fifo":
        binding.unlink()
        os.mkfifo(binding)
    result = _launch(destination, tmp_path)
    assert result.returncode == 2
    assert json.loads(result.stdout)["error"] == "skill_configuration_invalid"
    assert "private-secret-value" not in result.stdout
    assert result.stderr == ""
    assert not (tmp_path / "cases.db").exists()
