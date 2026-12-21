"""Syntax and safety checks for the GATE-14 operator script.

The script is not executed through a real send. These tests cover bash
syntax, the Darwin stop before Cursor is quit, and the Python 3.9 helper.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "gate14-send-once.sh"
PACKAGE = REPO_ROOT / "scripts" / "package-release.sh"
ACCEPTANCE = REPO_ROOT / "docs" / "ACCEPTANCE-1.0.md"
HELPER_RE = re.compile(r"<<'PY'\n(.*)\nPY\n", re.DOTALL)
_EMAIL = re.compile(r"[A-Za-z0-9._%+=-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_EXAMPLE_DOMAINS = frozenset({"example.com", "example.test", "example.org"})
_OPAQUE_REF = re.compile(r"\b(?:case|mid|tid)_[0-9a-fA-F]{16,}\b")
_REVERSE_ALIAS = re.compile(
    r"[A-Za-z0-9._%+=-]+@simplelogin\.co\b",
    re.IGNORECASE,
)


def _operator_leaks(text: str) -> list[str]:
    """Emails outside the example domains, long opaque refs, and relay addresses."""
    leaks: list[str] = []
    for match in _EMAIL.finditer(text):
        address = match.group(0)
        domain = address.rsplit("@", 1)[1].lower()
        if domain not in _EXAMPLE_DOMAINS:
            leaks.append(address)
    leaks.extend(match.group(0) for match in _OPAQUE_REF.finditer(text))
    leaks.extend(match.group(0) for match in _REVERSE_ALIAS.finditer(text))
    return leaks


def _helper_source() -> str:
    match = HELPER_RE.search(SCRIPT.read_text(encoding="utf-8"))
    assert match is not None
    return match.group(1)


def _write_helper(tmp_path: Path) -> Path:
    path = tmp_path / "gate14.py"
    path.write_text(_helper_source(), encoding="utf-8")
    return path


def _run_helper(path: Path, args: list[str], *, env: dict[str, str], stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(path), *args],
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def _base_env(tmp_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    home = tmp_path / "home"
    home.mkdir()
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    env["HOME"] = str(home)
    env["TMPDIR"] = str(tmp)
    for name in (
        "GATE14_IDENTITY",
        "GATE14_RECIPIENT",
        "GATE14_SCENARIO",
        "GATE14_THREAD_CASE_ID",
        "ALIASTER_WORKSPACE",
        "ALIASTER_BIN",
        "ALIASTER_AGENT",
        "ALIASTER_CONFIG",
        "ALIASTER_CASES",
        "GATE14_REDACT_DIR",
    ):
        env.pop(name, None)
    return env


def _sentinel_bin(tmp_path: Path, env: dict[str, str]) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "cursor-tool-invoked"
    for name in ("osascript", "open"):
        tool = bin_dir / name
        tool.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$0\" >> " + repr(str(marker)) + "\nexit 99\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    return marker


def _run_script(
    env: dict[str, str], *args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        text=True,
        capture_output=True,
        env=env,
        cwd=cwd,
        check=False,
    )


def test_shell_scripts_pass_bash_n() -> None:
    for path in (SCRIPT, PACKAGE):
        result = subprocess.run(
            ["bash", "-n", str(path)],
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr


def test_gate14_script_has_no_workspace_literals() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert _operator_leaks(text) == []
    assert "sum(used)" in text
    assert "count(*) from agent_daily_quota" not in text
    assert "agent_daily_quota" in text
    assert "GATE14_THREAD_CASE_ID" in text
    assert "workspace_locked" in text
    assert re.search(r"(?<![A-Za-z0-9_])f[\"']", text) is None


def test_package_release_strip_is_platform_aware() -> None:
    text = PACKAGE.read_text(encoding="utf-8")
    assert 'uname -s' in text
    assert '"Darwin"' in text
    assert "*-apple-darwin" in text
    assert "strip -x" in text
    assert "strip --strip-unneeded" in text
    assert 'strip "$bin"' in text
    assert "15 * 1024 * 1024" in text


def test_acceptance_records_cutover_without_addresses() -> None:
    text = ACCEPTANCE.read_text(encoding="utf-8")
    assert "@" not in text
    assert _operator_leaks(text) == []
    assert "Known policy gap:" in text
    assert "omitted-until-reply-enforcement" in text
    assert "797aa1f" in text
    assert "797aa1fe6482024981288305065b29509c41c385" in text
    assert "1.0.0-dev+797aa1f" in text
    assert "schema v3" in text
    assert "VERIFIED_OPEN" in text
    assert "doctor --live" in text
    assert "the paper identity" in text
    assert "the allowlisted test recipient" in text
    assert "2026-11-26 07:01" in text
    assert "2026-11-26 07:16" in text
    assert "2026-11-26 07:20" in text
    assert "no release for now" in text
    assert "MacOsKeychain" in text
    assert "strip -x" in text
    assert "workspace.lock" in text
    assert "Needs a human reply" in text
    assert "allow-all" in text


def test_help_does_not_quit_cursor(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    marker = _sentinel_bin(tmp_path, env)
    result = _run_script(env, "--help")
    assert result.returncode == 0
    assert "GATE14_IDENTITY" in result.stdout
    assert "@" not in result.stdout
    assert "@" not in result.stderr
    assert not marker.exists()


def test_missing_env_does_not_quit_cursor(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    marker = _sentinel_bin(tmp_path, env)
    result = _run_script(env)
    assert result.returncode == 2
    assert "GATE14_IDENTITY" in result.stderr
    assert "@" not in result.stdout
    assert "@" not in result.stderr
    assert not marker.exists()


def test_bad_recipient_is_not_echoed(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    marker = _sentinel_bin(tmp_path, env)
    env["GATE14_IDENTITY"] = "paper"
    env["GATE14_RECIPIENT"] = "not an address secret@example.com"
    env["GATE14_SCENARIO"] = "S1"
    result = _run_script(env)
    combined = result.stdout + result.stderr
    assert result.returncode == 2
    assert "secret@example.com" not in combined
    assert "not an address" not in combined
    assert "GATE14_RECIPIENT" in result.stderr
    assert not marker.exists()


def test_linux_stops_before_quitting_cursor(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    marker = _sentinel_bin(tmp_path, env)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "identities.yaml").write_text("identities: {}\n", encoding="utf-8")
    (workspace / "cases.db").write_bytes(b"")
    binary = tmp_path / "aliaster"
    binary.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    env["ALIASTER_WORKSPACE"] = str(workspace)
    env["ALIASTER_BIN"] = str(binary)
    env["ALIASTER_AGENT"] = "grok-bot"
    env["GATE14_IDENTITY"] = "paper"
    env["GATE14_RECIPIENT"] = "person@example.com"
    env["GATE14_SCENARIO"] = "S1"
    result = _run_script(env)
    combined = result.stdout + result.stderr
    assert result.returncode == 2, combined
    assert "macOS" in result.stderr
    assert "person@example.com" not in combined
    assert "@" not in combined
    assert not marker.exists()


def test_helper_compiles_and_masks_addresses(tmp_path: Path) -> None:
    source = _helper_source()
    assert 'f"' not in source
    assert "f'" not in source
    path = _write_helper(tmp_path)
    subprocess.run(
        [sys.executable, "-m", "py_compile", str(path)],
        check=True,
        capture_output=True,
    )
    redact = tmp_path / "redact"
    redact.mkdir()
    (redact / "recipient.txt").write_text("person@example.com\n", encoding="utf-8")
    (redact / "identity.txt").write_text("alias@example.test\n", encoding="utf-8")
    env = _base_env(tmp_path)
    env["GATE14_REDACT_DIR"] = str(redact)
    result = _run_helper(
        path,
        ["mask"],
        env=env,
        stdin="to person@example.com and Alias@Example.Test plus ra+x@simplelogin.co\n",
    )
    assert result.returncode == 0, result.stderr
    assert "@" not in result.stdout
    assert "person" not in result.stdout
    assert "Alias" not in result.stdout
    assert "simplelogin" not in result.stdout
    assert result.stdout.count("[redacted-email]") == 3


def test_relative_workspace_is_resolved_before_cd(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    marker = _sentinel_bin(tmp_path, env)
    parent = tmp_path / "launch"
    workspace = parent / "workspace"
    workspace.mkdir(parents=True)
    (workspace / "identities.yaml").write_text("identities: {}\n", encoding="utf-8")
    (workspace / "cases.db").write_bytes(b"")
    (workspace / ".env").write_text("ALIASTER_AGENT=grok-bot\n", encoding="utf-8")
    binary = tmp_path / "aliaster"
    binary.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    env["ALIASTER_WORKSPACE"] = "workspace"
    env["ALIASTER_BIN"] = str(binary)
    env["GATE14_IDENTITY"] = "paper"
    env["GATE14_RECIPIENT"] = "person@example.com"
    env["GATE14_SCENARIO"] = "S1"
    result = _run_script(env, cwd=parent)
    combined = result.stdout + result.stderr
    assert result.returncode == 2, combined
    assert "macOS" in result.stderr
    assert "principal was not resolved" not in combined
    assert "person@example.com" not in combined
    assert not marker.exists()


def test_sent_check_requires_the_sent_message(tmp_path: Path) -> None:
    path = _write_helper(tmp_path)
    sent = tmp_path / "send1.json"
    found = tmp_path / "s.json"
    sent.write_text(
        json.dumps({"message_id": "mid_sent", "thread_id": "tid_sent", "case_id": "case_sent"}),
        encoding="utf-8",
    )
    env = _base_env(tmp_path)
    needle = "GATE-14 S1]"

    def run(payload: object) -> subprocess.CompletedProcess[str]:
        found.write_text(json.dumps(payload), encoding="utf-8")
        return _run_helper(
            path,
            ["summarize-search", str(found), needle, str(sent)],
            env=env,
        )

    confirmed = run(
        {
            "results": [
                {"message_id": "mid_sent", "subject": "[aliaster-1.0 GATE-14 S1] acceptance"}
            ]
        }
    )
    assert confirmed.returncode == 0, confirmed.stderr
    assert "sent id matches=1" in confirmed.stdout
    assert "mid_sent" not in confirmed.stdout
    missing = run({"results": []})
    assert missing.returncode == 2
    other = run({"results": [{"message_id": "mid_other", "subject": "GATE-14 S1]"}]})
    assert other.returncode == 2
    extra = run(
        {
            "results": [
                {"message_id": "mid_sent", "subject": "GATE-14 S1]"},
                {"message_id": "mid_old", "subject": "GATE-14 S1]"},
            ]
        }
    )
    assert extra.returncode == 2
    broken = _run_helper(
        path,
        ["summarize-search", str(tmp_path / "missing.json"), needle, str(sent)],
        env=env,
    )
    assert broken.returncode == 2
    errored = run({"error": "runtime_unavailable"})
    assert errored.returncode == 2
    assert "runtime_unavailable" in errored.stdout


def test_search_query_has_no_format_string_escapes(tmp_path: Path) -> None:
    path = _write_helper(tmp_path)
    redact = tmp_path / "redact"
    redact.mkdir()
    (redact / "identity.txt").write_text("paper\n", encoding="utf-8")
    env = _base_env(tmp_path)
    env["GATE14_REDACT_DIR"] = str(redact)
    dest = tmp_path / "search.json"
    result = _run_helper(path, ["write-search", str(dest), "S1"], env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    payload = json.loads(dest.read_text(encoding="utf-8"))
    assert payload["identity"] == "paper"
    assert payload["max_results"] == 10
    assert payload["query"] == 'in:sent subject:"GATE-14 S1]"'
    assert "\\" not in _helper_source().split("def write_search", 1)[1].split("def summarize_search", 1)[0]


def test_replay_compare_checks_ids_and_operation_count(tmp_path: Path) -> None:
    path = _write_helper(tmp_path)
    first = tmp_path / "send1.json"
    second = tmp_path / "send2.json"
    body = {"message_id": "mid_a", "thread_id": "tid_a", "case_id": "case_a"}
    first.write_text(json.dumps(body), encoding="utf-8")
    second.write_text(json.dumps(body), encoding="utf-8")
    env = _base_env(tmp_path)
    same = _run_helper(
        path,
        ["compare-replay", str(first), str(second), "4", "4"],
        env=env,
    )
    assert same.returncode == 0, same.stderr
    assert "message_id" in same.stdout
    assert "True" in same.stdout
    assert "mid_a" not in same.stdout
    changed = _run_helper(
        path,
        ["compare-replay", str(first), str(second), "4", "5"],
        env=env,
    )
    assert changed.returncode == 2
    other = dict(body)
    other["message_id"] = "mid_b"
    second.write_text(json.dumps(other), encoding="utf-8")
    mismatch = _run_helper(
        path,
        ["compare-replay", str(first), str(second), "4", "4"],
        env=env,
    )
    assert mismatch.returncode == 2
    second.write_text(json.dumps({"error": "runtime_unavailable"}), encoding="utf-8")
    failed = _run_helper(
        path,
        ["compare-replay", str(first), str(second), "4", "4"],
        env=env,
    )
    assert failed.returncode == 2
    assert "mid_a" not in failed.stdout


def test_audit_names_drop_addresses(tmp_path: Path) -> None:
    path = _write_helper(tmp_path)
    audit = tmp_path / "audit.jsonl"
    audit.write_text(
        "\n".join(
            [
                json.dumps({"action": "whoami", "status": "ok", "alias": "old@example.com"}),
                json.dumps(
                    {
                        "action": "contact.create",
                        "status": "ok",
                        "alias": "hidden@simplelogin.co",
                        "contact": "person@example.com",
                    }
                ),
                json.dumps({"action": "contact.create", "status": "ok person@example.com"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    env = _base_env(tmp_path)
    result = _run_helper(path, ["audit-names", str(audit), "1"], env=env)
    assert result.returncode == 0, result.stderr
    assert "contact.create" in result.stdout
    assert "@" not in result.stdout
    assert "person" not in result.stdout
    assert "hidden" not in result.stdout
    assert "whoami" not in result.stdout


def test_resolve_agent_does_not_print_other_env(tmp_path: Path) -> None:
    path = _write_helper(tmp_path)
    workspace = tmp_path / "workspace"
    aliaster = workspace / ".aliaster"
    aliaster.mkdir(parents=True)
    (workspace / ".env").write_text(
        "\n".join(
            [
                "SIMPLELOGIN_API_KEY=super-secret-value",
                "export ALIASTER_AGENT='grok-bot'",
                "GMAIL_OAUTH_TOKEN_PATH=/tmp/token.json",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (aliaster / "mcp-registration.json").write_text(
        json.dumps(
            {
                "env": {
                    "ALIASTER_AGENT": "other-bot",
                    "SIMPLELOGIN_API_KEY_FILE": "/tmp/key",
                }
            }
        ),
        encoding="utf-8",
    )
    env = _base_env(tmp_path)
    dest = tmp_path / "agent.txt"
    result = _run_helper(path, ["resolve-agent", str(workspace), str(dest)], env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert "super-secret-value" not in result.stderr
    assert "/tmp/key" not in result.stderr
    assert dest.read_text(encoding="utf-8") == "grok-bot\n"
    env["ALIASTER_AGENT"] = "from-env"
    override = tmp_path / "override.txt"
    result = _run_helper(path, ["resolve-agent", str(workspace), str(override)], env=env)
    assert result.returncode == 0, result.stderr
    assert override.read_text(encoding="utf-8") == "from-env\n"
