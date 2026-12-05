from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.slctl.config import (
    Config,
    default_aliaster_data_dir,
    load_dotenv,
    lookup_env,
    merge_runtime_environ,
    parse_allowlist,
    validate_base_url,
)
from aliaster.slctl.exceptions import ConfigError, PolicyError
from aliaster.slctl.policy import Policy


def test_from_env_requires_api_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="SIMPLELOGIN_API_KEY"):
        Config.from_env(dotenv_path=tmp_path / "missing.env")


def test_from_env_reads_dotenv_without_overriding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("ALIASTER_READONLY", raising=False)
    monkeypatch.setenv("ALIASTER_DOMAIN_ALLOWLIST", "kept.example")
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SIMPLELOGIN_API_KEY=from-file\n"
        "ALIASTER_DOMAIN_ALLOWLIST=from.file\n"
        "ALIASTER_READONLY=1\n",
        encoding="utf-8",
    )
    config = Config.from_env(dotenv_path=dotenv)
    assert config.api_key == "from-file"
    assert config.domain_allowlist == ("kept.example",)
    assert config.readonly is True
    assert "from-file" not in repr(config)


def test_from_env_reads_allowlist_from_dotenv_when_env_unset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SIMPLELOGIN_API_KEY", raising=False)
    monkeypatch.delenv("ALIASTER_DOMAIN_ALLOWLIST", raising=False)
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SIMPLELOGIN_API_KEY=from-file\n"
        "ALIASTER_DOMAIN_ALLOWLIST=from.file\n",
        encoding="utf-8",
    )
    config = Config.from_env(dotenv_path=dotenv)
    assert config.domain_allowlist == ("from.file",)


def test_parse_allowlist_missing_or_empty_is_deny_all() -> None:
    assert parse_allowlist(None) == ()
    assert parse_allowlist("") == ()
    assert parse_allowlist("   ") == ()
    assert parse_allowlist(",,@,") == ()


def test_parse_allowlist_splits_and_dedupes() -> None:
    assert parse_allowlist("Example.COM, other.example, example.com") == (
        "example.com",
        "other.example",
    )


def test_from_env_missing_allowlist_does_not_fall_back_to_hardcoded_domain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.delenv("ALIASTER_DOMAIN_ALLOWLIST", raising=False)
    config = Config.from_env(dotenv_path=tmp_path / "missing.env")
    assert config.domain_allowlist == ()
    policy = Policy(config)
    with pytest.raises(PolicyError, match="allowlist"):
        policy.assert_alias_allowed("x@example.edu")
    assert policy.filter_aliases([{"email": "x@example.edu"}]) == []


def test_from_env_empty_allowlist_is_deny_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("ALIASTER_DOMAIN_ALLOWLIST", "")
    config = Config.from_env(dotenv_path=tmp_path / "missing.env")
    assert config.domain_allowlist == ()


def test_config_constructor_default_allowlist_is_empty() -> None:
    config = Config(api_key="test-api-key-not-real")
    assert config.domain_allowlist == ()


def test_src_python_has_no_hardcoded_operator_allowlist() -> None:
    src = Path(__file__).resolve().parents[1] / "src"
    banned = (
        bytes((113, 117, 97, 99, 105, 122, 46, 99, 111, 109)).decode("ascii"),
        bytes((122, 111, 110, 122, 105, 100, 101, 107, 97, 64, 103, 109, 97, 105, 108, 46, 99, 111, 109)).decode("ascii"),
        "DEFAULT_ALLOWLIST",
    )
    offenders: list[str] = []
    for path in src.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(src).as_posix()
        for token in banned:
            if token in text:
                offenders.append(f"{rel}: {token}")
    assert offenders == [], f"operator defaults must not be baked into src/: {offenders}"


def test_from_env_rejects_http_base_url(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", "http://evil.example")
    with pytest.raises(ConfigError, match="https"):
        Config.from_env(dotenv_path=tmp_path / "missing.env")


def test_from_env_rejects_http_lookalike_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", "http://127.0.0.1.attacker.example")
    with pytest.raises(ConfigError, match="https"):
        Config.from_env(dotenv_path=tmp_path / "missing.env")


def test_from_env_allows_https(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", "https://app.simplelogin.io")
    config = Config.from_env(dotenv_path=tmp_path / "missing.env")
    assert config.base_url == "https://app.simplelogin.io"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1",
        "http://localhost",
        "http://127.0.0.1:8080",
        "http://localhost:9",
        "http://LocalHost:3000",
    ],
)
def test_from_env_allows_loopback_http(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, url: str
) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "test-api-key-not-real")
    monkeypatch.setenv("SIMPLELOGIN_BASE_URL", url)
    config = Config.from_env(dotenv_path=tmp_path / "missing.env")
    assert config.base_url == url.rstrip("/")


def test_validate_base_url_rejects_empty_and_schemeless() -> None:
    with pytest.raises(ConfigError, match="https"):
        validate_base_url("")
    with pytest.raises(ConfigError, match="https"):
        validate_base_url("app.simplelogin.io")


def test_default_aliaster_data_dir_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert default_aliaster_data_dir() == tmp_path / "aliaster"


def test_load_dotenv_omits_empty_values(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SIMPLELOGIN_API_KEY=\n"
        'GMAIL_OAUTH_TOKEN_PATH=""\n'
        "ALIASTER_AGENT=grok-bot\n",
        encoding="utf-8",
    )
    loaded = load_dotenv(dotenv)
    assert "SIMPLELOGIN_API_KEY" not in loaded
    assert "GMAIL_OAUTH_TOKEN_PATH" not in loaded
    assert loaded["ALIASTER_AGENT"] == "grok-bot"


def test_lookup_env_process_env_wins_over_dotenv_including_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dotenv = {
        "SIMPLELOGIN_API_KEY": "from-file",
        "GMAIL_OAUTH_TOKEN_PATH": "/dotenv/missing.json",
    }
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "from-process")
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", "/process/token.json")
    assert lookup_env("SIMPLELOGIN_API_KEY", dotenv) == "from-process"
    assert lookup_env("GMAIL_OAUTH_TOKEN_PATH", dotenv) == "/process/token.json"
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "")
    assert lookup_env("SIMPLELOGIN_API_KEY", dotenv) == ""


def test_merge_runtime_environ_process_env_overwrites_dotenv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "live-key")
    monkeypatch.setenv("GMAIL_OAUTH_TOKEN_PATH", "/live/token.json")
    merged = merge_runtime_environ(
        {
            "SIMPLELOGIN_API_KEY": "",
            "GMAIL_OAUTH_TOKEN_PATH": "/checkout/missing.json",
            "ALIASTER_AGENT": "grok-bot",
        }
    )
    assert merged["SIMPLELOGIN_API_KEY"] == "live-key"
    assert merged["GMAIL_OAUTH_TOKEN_PATH"] == "/live/token.json"
    assert merged["ALIASTER_AGENT"] == "grok-bot"


def test_from_env_empty_dotenv_key_does_not_mask_process_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SIMPLELOGIN_API_KEY", "live-key")
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SIMPLELOGIN_API_KEY=\nALIASTER_DOMAIN_ALLOWLIST=from.file\n",
        encoding="utf-8",
    )
    config = Config.from_env(dotenv_path=dotenv)
    assert config.api_key == "live-key"
    assert "live-key" not in repr(config)


def test_config_constructor_rejects_cleartext_remote() -> None:
    with pytest.raises(ConfigError, match="https"):
        Config(api_key="test-api-key-not-real", base_url="http://app.simplelogin.io")
