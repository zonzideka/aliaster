import json
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"
COMMAND = "/synthetic/workspace/.venv/bin/aliaster"


def _run_cursor(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "cursor", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "cursor.json"
    path.write_text(text, encoding="utf-8")
    return path


def _assert_rejected(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "invalid cursor configuration\n"


def test_cursor_rejects_duplicate_command_key(tmp_path: Path) -> None:
    config = _write_config(
        tmp_path,
        '{"mcpServers": {"aliaster-bot": {'
        '"command": "/synthetic/other", '
        f'"command": "{COMMAND}"'
        '}}}',
    )

    _assert_rejected(_run_cursor(str(config), COMMAND))


def test_cursor_rejects_missing_argument_without_traceback(tmp_path: Path) -> None:
    config = _write_config(
        tmp_path,
        json.dumps(
            {"mcpServers": {"aliaster-bot": {"command": COMMAND}}}
        ),
    )

    result = _run_cursor(str(config))

    _assert_rejected(result)
    assert "Traceback" not in result.stderr
    assert "IndexError" not in result.stderr
    assert str(config) not in result.stderr


def test_cursor_accepts_matching_command(tmp_path: Path) -> None:
    config = _write_config(
        tmp_path,
        json.dumps(
            {
                "unrelated": {"enabled": True},
                "mcpServers": {"aliaster-bot": {"command": COMMAND}},
            }
        ),
    )

    result = _run_cursor(str(config), COMMAND)

    assert result.returncode == 0
    assert result.stdout == "restored cursor mcp command\n"
    assert result.stderr == ""
