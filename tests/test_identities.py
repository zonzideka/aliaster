from __future__ import annotations

from pathlib import Path

import pytest

from aliaster.exceptions import IdentityConfigError, UnknownIdentityError
from aliaster.identities import (
    IDENTITIES_SCHEMA_VERSION,
    find_identities_path,
    load_identities,
    resolve_identity,
)

SAMPLE = """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  github:
    alias: github@example.edu
    mailbox: personal-gmail
mailboxes:
  personal-gmail:
    provider: gmail
"""


def _write(tmp_path: Path, text: str = SAMPLE) -> Path:
    path = tmp_path / "identities.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_schema_version_missing_loads_without_rewriting(tmp_path: Path) -> None:
    path = _write(tmp_path)
    before = path.read_bytes()
    mapping = load_identities(path)
    assert path.read_bytes() == before
    assert "schema_version" not in path.read_text(encoding="utf-8")
    assert resolve_identity("cursor", mapping).alias == "x@example.edu"


def test_schema_version_supported_value_loads(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        f"schema_version: {IDENTITIES_SCHEMA_VERSION}\nnote: kept{SAMPLE}",
    )
    mapping = load_identities(path)
    assert resolve_identity("github", mapping).alias == "github@example.edu"


def test_schema_version_newer_than_supported_fails_closed(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        f"schema_version: {IDENTITIES_SCHEMA_VERSION + 1}{SAMPLE}",
    )
    before = path.read_bytes()
    with pytest.raises(IdentityConfigError, match="schema_version"):
        load_identities(path)
    assert path.read_bytes() == before


def test_load_and_resolve_by_name_and_alias(tmp_path: Path) -> None:
    path = _write(tmp_path)
    mapping = load_identities(path)
    assert [item.name for item in mapping.identities] == ["cursor", "github"]
    assert mapping.mailboxes["personal-gmail"]["provider"] == "gmail"

    by_name = resolve_identity("cursor", mapping)
    assert by_name.alias == "x@example.edu"
    assert by_name.mailbox == "personal-gmail"

    by_alias = resolve_identity("X@example.edu", mapping)
    assert by_alias.name == "cursor"
    assert by_alias.mailbox == "personal-gmail"


def test_unknown_identity_lists_known_names(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path))
    with pytest.raises(UnknownIdentityError, match="unknown identity") as exc:
        resolve_identity("not-a-real-id", mapping)
    message = str(exc.value)
    assert "cursor" in message
    assert "github" in message
    assert "x@example.edu" in message


def test_empty_identity_rejected(tmp_path: Path) -> None:
    mapping = load_identities(_write(tmp_path))
    with pytest.raises(UnknownIdentityError, match="empty"):
        resolve_identity("  ", mapping)


def test_missing_alias_field(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "identities:\n  cursor:\n    mailbox: personal-gmail\n",
    )
    with pytest.raises(IdentityConfigError, match="alias"):
        load_identities(path)


def test_duplicate_alias_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
  other:
    alias: X@example.edu
    mailbox: personal-gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="duplicate alias"):
        load_identities(path)


def test_find_path_uses_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path)
    monkeypatch.setenv("ALIASTER_CONFIG", str(path))
    monkeypatch.chdir(tmp_path)
    found = find_identities_path()
    assert found == path
    mapping = load_identities()
    assert resolve_identity("cursor", mapping).alias == "x@example.edu"


def test_find_path_missing_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "nope.yaml"
    monkeypatch.setenv("ALIASTER_CONFIG", str(missing))
    with pytest.raises(IdentityConfigError, match="ALIASTER_CONFIG"):
        find_identities_path()


def test_repo_example_yaml_loads_by_explicit_path() -> None:
    root = Path(__file__).resolve().parents[1]
    example = root / "identities.example.yaml"
    mapping = load_identities(example)
    cursor = resolve_identity("cursor", mapping)
    assert cursor.alias == "x@example.com"
    assert cursor.mailbox == "personal-gmail"
    box = mapping.mailbox("personal-gmail")
    assert box.provider == "gmail"
    assert box.account == "personal-primary"


def test_never_auto_loads_example_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(IdentityConfigError, match="never loaded automatically"):
        find_identities_path()


def test_cwd_identities_yaml_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALIASTER_CONFIG", raising=False)
    path = _write(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert find_identities_path().resolve() == path.resolve()


def test_mailboxes_section_required(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="mailboxes"):
        load_identities(path)


def test_unknown_mailbox_ref_fails(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmai
mailboxes:
  personal-gmail:
    provider: gmail
""",
    )
    with pytest.raises(IdentityConfigError, match="not a key in mailboxes"):
        load_identities(path)


def test_empty_mailboxes_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities:
  cursor:
    alias: x@example.edu
    mailbox: personal-gmail
mailboxes: {}
""",
    )
    with pytest.raises(IdentityConfigError, match="mailboxes"):
        load_identities(path)


def test_empty_identities_allowed_with_mailboxes(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        '''
identities: {}
mailboxes:
  personal-gmail:
    provider: gmail
''',
    )
    mapping = load_identities(path)
    assert mapping.identities == ()
    assert "personal-gmail" in mapping.mailboxes


def test_mailbox_email_must_be_an_address_when_set(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities: {}
mailboxes:
  personal-gmail:
    provider: gmail
    email: not-an-email
""",
    )
    with pytest.raises(IdentityConfigError, match="email"):
        load_identities(path)


def test_mailbox_email_round_trip(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
identities: {}
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
    email: forwarder@example.com
""",
    )
    mapping = load_identities(path)
    box = mapping.mailbox("personal-gmail")
    assert box.email == "forwarder@example.com"
