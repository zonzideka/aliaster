from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from aliaster.cases import (
    CASES_SCHEMA_VERSION,
    CaseStore,
    CaseStoreSchemaTooNew,
    default_cases_path,
    redact_reverse_alias,
)
from aliaster.refs import KIND_THREAD


def test_upsert_get_list_and_partial_update(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "cases.db"
    with CaseStore(db) as store:
        first = store.upsert(
            "cursor-ultra-legacy",
            provider="Cursor",
            identity="cursor",
            recipient="support@cursor.com",
            reverse_alias="reply+abc@simplelogin.co",
            agent="grok-bot",
            external_ticket="T-F4563",
        )
        assert first.status == "open"
        assert first.provider == "Cursor"
        store.upsert("cursor-ultra-legacy", status="waiting", gmail_thread_id="thread-1")
        got = store.get("cursor-ultra-legacy")
        assert got is not None
        assert got.status == "waiting"
        assert got.identity == "cursor"
        assert got.gmail_thread_id == "thread-1"
        assert got.reverse_alias == "reply+abc@simplelogin.co"
        listed = store.list()
        assert [item.case_id for item in listed] == ["cursor-ultra-legacy"]
        redacted = got.to_dict(include_reverse=False)
        assert redacted["reverse_alias"] == "reply+***@simplelogin.co"
        assert redacted["reverse_alias_internal"] is True
        assert "reply+abc@simplelogin.co" not in str(redacted)
        raw = got.to_dict(include_reverse=True)
        assert raw["reverse_alias"] == "reply+abc@simplelogin.co"


def test_cases_file_and_dir_modes(tmp_path: Path) -> None:
    db = tmp_path / "aliaster" / "cases.db"
    with CaseStore(db) as store:
        store.upsert("one", identity="cursor")
    if os.name != "posix":
        return
    assert stat.S_IMODE(db.stat().st_mode) == 0o600
    assert stat.S_IMODE(db.parent.stat().st_mode) == 0o700


def test_chmod_existing_world_readable_db(tmp_path: Path) -> None:
    db = tmp_path / "cases.db"
    db.write_bytes(b"")
    db.chmod(0o644)
    with CaseStore(db) as store:
        store.upsert("one")
    if os.name != "posix":
        return
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_get_missing_returns_none(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        assert store.get("missing") is None


def test_empty_case_id_rejected(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        with pytest.raises(ValueError, match="case_id"):
            store.upsert("  ")


def test_default_path_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "custom.db"
    monkeypatch.setenv("ALIASTER_CASES", str(target))
    assert default_cases_path() == target


def test_upsert_new_schema_fields(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "cases.db") as store:
        store.upsert(
            "one",
            identity="cursor",
            simplelogin_contact_id=42,
            last_message_at="2026-08-22T00:00:00+00:00",
            next_action="wait-for-reply",
        )
        got = store.get("one")
    assert got is not None
    assert got.simplelogin_contact_id == 42
    assert got.last_message_at == "2026-08-22T00:00:00+00:00"
    assert got.next_action == "wait-for-reply"
    listed = got.to_dict(include_reverse=False)
    assert listed["simplelogin_contact_id"] == 42
    assert listed["next_action"] == "wait-for-reply"


def _user_version(path: Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def test_legacy_store_upgrades_user_version_from_zero(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE cases (
            case_id TEXT PRIMARY KEY,
            identity TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO cases (case_id, identity, updated_at) "
        "VALUES ('old', 'cursor', '2026-01-01T00:00:00+00:00')"
    )
    conn.execute("PRAGMA user_version = 0")
    conn.commit()
    conn.close()
    assert _user_version(db) == 0

    with CaseStore(db) as store:
        got = store.get("old")
        assert got is not None
        assert got.identity == "cursor"
        assert got.simplelogin_contact_id is None
    assert _user_version(db) == CASES_SCHEMA_VERSION

    with CaseStore(db) as store:
        assert store.get("old") is not None
    assert _user_version(db) == CASES_SCHEMA_VERSION


def test_case_store_rejects_newer_schema(tmp_path: Path) -> None:
    db = tmp_path / "future.db"
    conn = sqlite3.connect(db)
    conn.execute(f"PRAGMA user_version = {CASES_SCHEMA_VERSION + 1}")
    conn.execute("CREATE TABLE sentinel (id INTEGER)")
    conn.commit()
    conn.close()
    before = db.read_bytes()

    with pytest.raises(CaseStoreSchemaTooNew) as exc:
        CaseStore(db)
    assert exc.value.code == "case_store_schema_too_new"
    assert exc.value.found == CASES_SCHEMA_VERSION + 1
    assert exc.value.supported == CASES_SCHEMA_VERSION
    assert _user_version(db) == CASES_SCHEMA_VERSION + 1
    conn = sqlite3.connect(db)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        conn.close()
    assert tables == {"sentinel"}
    assert db.read_bytes() == before


def test_v1_thread_ref_keeps_its_ref_and_gains_later_readers(tmp_path: Path) -> None:
    db = tmp_path / "v1.db"
    service_ref = "tid_" + ("ab" * 16)
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE mail_refs (
            service_ref TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            provider TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            mailbox_account TEXT,
            identity_id TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO mail_refs (
            service_ref, kind, provider, provider_id, mailbox_account,
            identity_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            service_ref,
            KIND_THREAD,
            "gmail",
            "gth-shared",
            "personal-primary",
            "idn:cursor",
            "2026-01-01T00:00:00+00:00",
        ),
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    with CaseStore(db) as store:
        assert store.provider_threads_for_identity("idn:cursor") == frozenset(
            {"gth-shared"}
        )
        assert store.provider_threads_for_identity("idn:shopping") == frozenset()
        again = store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id="gth-shared",
            mailbox_account="personal-primary",
            identity_id="  idn:shopping  ",
        )
        assert again == service_ref
        binding = store.resolve_thread_ref(again)
        assert binding.identity_id == "idn:cursor"
        assert binding.provider_id == "gth-shared"
        assert store.provider_threads_for_identity("idn:shopping") == frozenset(
            {"gth-shared"}
        )
        assert store.provider_threads_for_identity("idn:cursor") == frozenset(
            {"gth-shared"}
        )
        rows = store._conn.execute(
            "SELECT service_ref FROM mail_refs WHERE provider_id = ?",
            ("gth-shared",),
        ).fetchall()
        assert [row["service_ref"] for row in rows] == [service_ref]
        associated = [
            row["identity_id"]
            for row in store._conn.execute(
                """
                SELECT identity_id FROM mail_ref_identities
                WHERE service_ref = ?
                ORDER BY identity_id
                """,
                (service_ref,),
            )
        ]
        assert associated == ["idn:cursor", "idn:shopping"]
        fresh = store.ensure_mail_ref(
            kind=KIND_THREAD,
            provider="gmail",
            provider_id="gth-new",
            mailbox_account="personal-primary",
            identity_id="idn:shopping",
        )
        assert fresh != service_ref
        assert store.provider_threads_for_identity("idn:shopping") == frozenset(
            {"gth-shared", "gth-new"}
        )
    assert _user_version(db) == CASES_SCHEMA_VERSION


def test_migrates_legacy_sqlite_schema(tmp_path: Path) -> None:
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE cases (
            case_id TEXT PRIMARY KEY,
            provider TEXT,
            identity TEXT,
            recipient TEXT,
            gmail_thread_id TEXT,
            reverse_alias TEXT,
            status TEXT,
            agent TEXT,
            external_ticket TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO cases (case_id, identity, reverse_alias, status, updated_at) "
        "VALUES ('old', 'cursor', 'reply+abc@simplelogin.co', 'open', "
        "'2026-01-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()
    with CaseStore(db) as store:
        got = store.get("old")
        assert got is not None
        assert got.identity == "cursor"
        assert got.simplelogin_contact_id is None
        assert got.next_action is None
        store.upsert(
            "old",
            simplelogin_contact_id=7,
            next_action="follow-up",
            last_message_at="2026-08-01T00:00:00+00:00",
        )
        got = store.get("old")
    assert got is not None
    assert got.simplelogin_contact_id == 7
    assert got.next_action == "follow-up"
    assert got.reverse_alias == "reply+abc@simplelogin.co"
    assert got.to_dict()["reverse_alias"] == "reply+***@simplelogin.co"


def test_custom_cases_path_does_not_chmod_preexisting_parent(tmp_path: Path) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o755)
    db = parent / "cases.db"
    with CaseStore(db) as store:
        store.upsert("one", identity="cursor")
    if os.name != "posix":
        return
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_redact_reverse_alias_shapes() -> None:
    assert redact_reverse_alias("reply+abc@simplelogin.co") == "reply+***@simplelogin.co"
    assert redact_reverse_alias("ab@example.com") == "***@example.com"
    assert redact_reverse_alias("abcd@example.com") == "ab***@example.com"
    assert redact_reverse_alias("") == ""
    assert redact_reverse_alias("no-at") == "***"
