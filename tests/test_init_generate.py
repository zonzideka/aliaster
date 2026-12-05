"""P2: generate .env + identities.yaml from onboarding answers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aliaster.exceptions import IdentityConfigError
from aliaster.identities import IDENTITIES_SCHEMA_VERSION, load_identities
from aliaster.lifecycle import STATE_ACTIVE, STATE_CREATED
from aliaster.onboarding import generate_config
from aliaster.slctl.cli import app

_runner = CliRunner()


def _base_answers(**over) -> dict:
    answers = {
        "components": ["core", "policy", "alias.simplelogin", "transport.gmail", "mcp"],
        "env": {
            "SIMPLELOGIN_API_KEY": "sl-key",
            "ALIASTER_DOMAIN_ALLOWLIST": "example.com",
            "GMAIL_OAUTH_TOKEN_PATH": "/abs/token.json",
            "ALIASTER_AGENT": "grok-bot",
        },
        "policy": {"agent": "grok-bot", "allow_domains": "cursor.com", "daily_quota": 20},
        "identities": [
            {"name": "cursor", "alias": "cursor@example.com", "mailbox": "personal", "send_mode": "allow"}
        ],
        "mailboxes": {"personal": {"account": "primary"}},
    }
    answers.update(over)
    return answers


def _roundtrip(tmp_path: Path, gen) -> None:
    path = tmp_path / "identities.yaml"
    path.write_text(gen.identities_yaml(), encoding="utf-8")
    mapping = load_identities(path)
    rec = mapping.registry.resolve("cursor", require_usable=True)
    assert rec.state == STATE_ACTIVE


def test_generate_config_writes_supported_schema_version(tmp_path: Path) -> None:
    gen = generate_config(_base_answers())
    assert gen.identities["schema_version"] == IDENTITIES_SCHEMA_VERSION
    assert gen.identities_yaml().startswith(
        f"schema_version: {IDENTITIES_SCHEMA_VERSION}\n"
    )
    _roundtrip(tmp_path, gen)


def test_generate_gmail_simplelogin_roundtrips(tmp_path: Path) -> None:
    gen = generate_config(_base_answers())
    doc = gen.identities
    assert doc["identities"]["cursor"]["alias"] == "cursor@example.com"
    assert doc["identities"]["cursor"]["send_mode"] == "allow"
    # gmail is the default transport / simplelogin the default alias: no catalogs.
    assert "transports" not in doc
    assert "alias_providers" not in doc
    assert doc["mailboxes"]["personal"]["provider"] == "gmail"
    assert doc["policy"]["grants"] == {"grok-bot": ["READ", "REPLY", "SEND"]}
    assert doc["policy"]["allowlist"]["domains"] == ["cursor.com"]
    assert "SIMPLELOGIN_API_KEY=sl-key" in gen.env_text
    assert gen.warnings == ()
    # Secrets never leak into the YAML doc.
    assert "sl-key" not in gen.identities_yaml()
    _roundtrip(tmp_path, gen)


def test_generate_graph_new_thread_builds_catalog(tmp_path: Path) -> None:
    answers = _base_answers(
        components=["core", "policy", "alias.simplelogin", "transport.graph"],
        env={
            "SIMPLELOGIN_API_KEY": "sl-key",
            "ALIASTER_DOMAIN_ALLOWLIST": "example.com",
            "ALIASTER_GRAPH_TOKEN": "graph-tok",
        },
        identities=[
            {"name": "cursor", "alias": "cursor@example.com", "mailbox": "personal", "send_mode": "new-thread"}
        ],
    )
    gen = generate_config(answers)
    doc = gen.identities
    assert doc["transports"] == {"graph-a": {"driver": "graph"}}
    assert doc["identities"]["cursor"]["transport"] == "graph-a"
    assert doc["mailboxes"]["personal"]["provider"] == "graph"
    _roundtrip(tmp_path, gen)


def test_generate_graph_reply_only_builds_catalog(tmp_path: Path) -> None:
    answers = _base_answers(
        components=["core", "policy", "alias.simplelogin", "transport.graph"],
        env={
            "SIMPLELOGIN_API_KEY": "sl-key",
            "ALIASTER_DOMAIN_ALLOWLIST": "example.com",
            "ALIASTER_GRAPH_TOKEN": "graph-tok",
        },
        identities=[
            {
                "name": "cursor",
                "alias": "cursor@example.com",
                "mailbox": "personal",
                "send_mode": "reply-only",
            }
        ],
    )
    gen = generate_config(answers)
    doc = gen.identities
    assert doc["transports"] == {"graph-a": {"driver": "graph"}}
    assert doc["identities"]["cursor"]["transport"] == "graph-a"
    assert doc["identities"]["cursor"]["send_mode"] == "reply-only"
    assert doc["mailboxes"]["personal"]["provider"] == "graph"
    _roundtrip(tmp_path, gen)
    # addy.io supports reply-only (native reply) — not only SimpleLogin.
    answers = _base_answers(
        components=["core", "policy", "alias.addy", "transport.gmail"],
        env={
            "ADDY_API_KEY": "addy-key",
            "ADDY_DOMAIN_ALLOWLIST": "example.com",
            "GMAIL_OAUTH_TOKEN_PATH": "/abs/token.json",
        },
        identities=[
            {"name": "cursor", "alias": "cursor@example.com", "mailbox": "personal", "send_mode": "reply-only"}
        ],
    )
    gen = generate_config(answers)
    assert gen.identities["alias_providers"] == {"addy": {"driver": "addy"}}
    assert gen.identities["identities"]["cursor"]["alias_provider"] == "addy"


def test_new_thread_with_addy_fails_closed() -> None:
    answers = _base_answers(
        components=["core", "alias.addy", "transport.gmail"],
        env={"ADDY_API_KEY": "k", "ADDY_DOMAIN_ALLOWLIST": "example.com", "GMAIL_OAUTH_TOKEN_PATH": "/t"},
        identities=[
            {"name": "cursor", "alias": "cursor@example.com", "mailbox": "personal", "send_mode": "new-thread"}
        ],
        policy=None,
    )
    answers.pop("policy")
    answers["components"] = ["core", "alias.addy", "transport.gmail"]
    with pytest.raises(IdentityConfigError, match="not supported by AliasProvider"):
        generate_config(answers)


def test_missing_required_non_secret_fails() -> None:
    answers = _base_answers()
    del answers["env"]["ALIASTER_DOMAIN_ALLOWLIST"]  # required, non-secret
    answers["identities"] = []
    answers.pop("binding", None)
    with pytest.raises(IdentityConfigError, match="ALIASTER_DOMAIN_ALLOWLIST"):
        generate_config(answers)


def test_secret_in_vault_is_warned_not_required() -> None:
    answers = _base_answers()
    del answers["env"]["SIMPLELOGIN_API_KEY"]  # required secret
    answers["secrets_in_vault"] = True
    gen = generate_config(answers)
    assert any("SIMPLELOGIN_API_KEY" in w for w in gen.warnings)
    assert "SIMPLELOGIN_API_KEY" not in gen.env_text


def test_missing_core_fails() -> None:
    with pytest.raises(IdentityConfigError, match="core"):
        generate_config({"components": ["policy"]})


# --- CLI --from-answers ---------------------------------------------------


def test_cli_init_from_answers_writes_files(tmp_path: Path) -> None:
    answers_path = tmp_path / "answers.json"
    answers_path.write_text(json.dumps(_base_answers()), encoding="utf-8")
    out = tmp_path / "out"
    result = _runner.invoke(
        app,
        [
            "init",
            "--from-answers",
            str(answers_path),
            "--out-dir",
            str(out),
            "--secret-backend",
            "file",
        ],
    )
    assert result.exit_code == 0, f"{result.stdout}\n{result.stderr}"
    assert (out / "identities.yaml").is_file()
    assert (out / ".env").is_file()
    # generated identities.yaml is loadable + ACTIVE
    mapping = load_identities(out / "identities.yaml")
    assert mapping.registry.resolve("cursor", require_usable=True).state == STATE_ACTIVE
    # refuse overwrite without --force
    again = _runner.invoke(
        app, ["init", "--from-answers", str(answers_path), "--out-dir", str(out)]
    )
    assert again.exit_code == 1
    assert "already exists" in f"{again.stdout}\n{again.stderr}"


def test_cli_init_from_template_answers_writes_created(tmp_path: Path) -> None:
    answers = _base_answers()
    answers["template_id"] = "aliaster-bot"
    answers["secrets_in_vault"] = True
    answers["identities"][0]["send_mode"] = "reply-only"
    answers["policy"] = {
        "agent": "grok-bot",
        "new_send_recipients": {
            "mode": "deny-new-send",
            "recipients": [],
            "domains": [],
            "allow_all_confirmed": False,
        },
        "daily_quota": 20,
    }
    answers_path = tmp_path / "answers.json"
    answers_path.write_text(json.dumps(answers), encoding="utf-8")
    out = tmp_path / "out"
    result = _runner.invoke(
        app,
        [
            "init",
            "--from-answers",
            str(answers_path),
            "--out-dir",
            str(out),
            "--secret-backend",
            "file",
        ],
    )
    assert result.exit_code == 0, f"{result.stdout}\n{result.stderr}"
    mapping = load_identities(out / "identities.yaml")
    rec = mapping.registry.resolve("cursor", require_usable=False)
    assert rec.state == STATE_CREATED
    with pytest.raises(Exception, match="not usable"):
        mapping.registry.resolve("cursor", require_usable=True)


def test_cli_init_interactive_minimal(tmp_path: Path) -> None:
    out = tmp_path / "out"
    # AliasProvider=none, transport=gmail, fake=yes, policy=yes, mcp=no, then
    # policy + identity prompts. Avoids any secret (hidden) prompt.
    answers_stream = "\n".join(
        [
            "none",              # AliasProvider
            "gmail",             # MailTransport
            "y",                 # use fake gmail
            "y",                 # configure policy
            "n",                 # enable mcp
            "grok-bot",          # policy agent
            "cursor.com",        # allow domains
            "20",                # daily quota
            "cursor",            # identity name
            "cursor@example.com",  # alias
            "personal",          # mailbox
            "primary",           # account
            "read-only",         # send_mode
        ]
    ) + "\n"
    result = _runner.invoke(
        app,
        ["init", "--out-dir", str(out), "--secret-backend", "file"],
        input=answers_stream,
    )
    assert result.exit_code == 0, f"{result.stdout}\n{result.stderr}"
    mapping = load_identities(out / "identities.yaml")
    rec = mapping.registry.resolve("cursor", require_usable=True)
    assert rec.state == STATE_ACTIVE


def test_standalone_example_generates_usable_read_only_configuration(tmp_path: Path) -> None:
    """The documented bootstrap needs neither a host template nor secret values."""
    answers_path = Path(__file__).resolve().parents[1] / "examples" / "standalone" / "answers.json"
    out = tmp_path / "standalone"
    result = _runner.invoke(
        app,
        [
            "init",
            "--from-answers",
            str(answers_path),
            "--out-dir",
            str(out),
            "--secret-backend",
            "file",
        ],
    )
    assert result.exit_code == 0, f"{result.stdout}\n{result.stderr}"
    mapping = load_identities(out / "identities.yaml")
    rec = mapping.registry.resolve("personal", require_usable=True)
    assert rec.state == STATE_ACTIVE
    assert rec.send_mode == "read-only"
    assert mapping.policy.grants_for("aliaster-user") == frozenset({"READ"})
    assert not (out / ".aliaster").exists()
    assert (out / ".env").read_text(encoding="utf-8") == "ALIASTER_AGENT=aliaster-user\n"
