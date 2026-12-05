"""Minimal SQLite case store plus durable send/reply outbox (ARCHITECTURE §6).

The ``cases`` row is the cross-Agent summary (open / waiting / resolved / …).
Send-attempt state lives in ``operations``, keyed by ``request_id``. Reverse
aliases and SimpleLogin contact ids are internal.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from aliaster.slctl.audit import FILE_MODE, _chmod_best_effort, ensure_parent_dirs
from aliaster.slctl.config import default_aliaster_data_dir, load_dotenv
from aliaster.exceptions import (
    CaseError,
    CaseNotFoundError,
    CaseNotUsableError,
    CaseStatusError,
    InvalidMailRefError,
    MailRefAmbiguousError,
    MailRefNotFoundError,
    OperationNotFoundError,
)
from aliaster.lifecycle import STATE_RETIRED
from aliaster.outbox import IN_FLIGHT_STATES, Operation, validate_transition
from aliaster.refs import (
    KIND_MESSAGE,
    KIND_THREAD,
    MailRefBinding,
    is_message_ref,
    is_thread_ref,
    mint_message_ref,
    mint_thread_ref,
    parse_message_ref,
    parse_thread_ref,
)

CASES_ENV = "ALIASTER_CASES"

# Outbox states that still need resolution before an irreversible provider
# alias delete: in-flight sends plus reconcile_required (an ambiguous send
# whose Message-ID must still be searched). ``sent`` / ``failed`` are settled.
_UNSETTLED_OPERATION_STATES: frozenset[str] = IN_FLIGHT_STATES | {"reconcile_required"}

USABLE_CASE_STATUSES = frozenset({"open", "waiting"})
UNUSABLE_CASE_STATUSES = frozenset({"resolved", "archived"})
CASE_STATUSES = USABLE_CASE_STATUSES | UNUSABLE_CASE_STATUSES

# SQLite ``PRAGMA user_version``. A pre-version file is 0 and upgrades in place.
# Version 2 adds ``mail_ref_identities`` so one opaque mail ref can be tied to
# every identity that has read it. ``mail_refs`` stays unique per provider
# receipt and keeps the first ``identity_id``. A higher value was written by
# a newer aliaster; open fails closed.
CASES_SCHEMA_VERSION = 2

# Summary-status transitions. Reopen from resolved/archived requires
# ``allow_reopen=True`` so a resolved case cannot be silently reused.
_CASE_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"open", "waiting", "resolved", "archived"}),
    "waiting": frozenset({"open", "waiting", "resolved", "archived"}),
    "resolved": frozenset({"resolved", "archived"}),
    "archived": frozenset({"archived"}),
}

_CREATE = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    provider TEXT,
    identity TEXT,
    recipient TEXT,
    gmail_thread_id TEXT,
    reverse_alias TEXT,
    status TEXT,
    agent TEXT,
    external_ticket TEXT,
    updated_at TEXT NOT NULL,
    simplelogin_contact_id INTEGER,
    last_message_at TEXT,
    next_action TEXT
)
"""

_CREATE_OPERATIONS = """
CREATE TABLE IF NOT EXISTS operations (
    request_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    identity TEXT,
    identity_id TEXT,
    mailbox TEXT,
    mailbox_account TEXT,
    recipient TEXT,
    source_thread_id TEXT,
    subject TEXT,
    body TEXT,
    outbound_message_id TEXT NOT NULL,
    provider_message_id TEXT,
    provider_thread_id TEXT,
    service_message_id TEXT,
    service_thread_id TEXT,
    policy_decision TEXT,
    error_code TEXT,
    error_class TEXT,
    agent TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""

_CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS case_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    agent TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
)
"""

_CREATE_QUOTA = """
CREATE TABLE IF NOT EXISTS agent_daily_quota (
    agent TEXT NOT NULL,
    utc_date TEXT NOT NULL,
    used INTEGER NOT NULL,
    PRIMARY KEY (agent, utc_date)
)
"""

_CREATE_IDENTITY_STATE = """
CREATE TABLE IF NOT EXISTS identity_state (
    identity_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    linked_identity_id TEXT,
    updated_at TEXT NOT NULL
)
"""

_CREATE_IDENTITY_EVENTS = """
CREATE TABLE IF NOT EXISTS identity_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT,
    agent TEXT NOT NULL,
    reason TEXT,
    affected_bindings TEXT,
    created_at TEXT NOT NULL
)
"""

_CREATE_IDENTITY_RECORDS = """
CREATE TABLE IF NOT EXISTS identity_records (
    identity_id TEXT PRIMARY KEY,
    provision_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    alias TEXT NOT NULL UNIQUE,
    mailbox TEXT NOT NULL,
    alias_provider TEXT,
    transport TEXT,
    correspondents TEXT,
    send_mode TEXT,
    bindings TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""


_CREATE_MAIL_REFS = """
CREATE TABLE IF NOT EXISTS mail_refs (
    service_ref TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    mailbox_account TEXT,
    identity_id TEXT,
    created_at TEXT NOT NULL
)
"""

# One provider receipt keeps a single opaque ref. Each identity that later
# reads it is recorded here without changing that ref or ``mail_refs.identity_id``.
_CREATE_MAIL_REF_IDENTITIES = """
CREATE TABLE IF NOT EXISTS mail_ref_identities (
    service_ref TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (service_ref, identity_id)
)
"""


# Added after the original Phase A table. CREATE TABLE IF NOT EXISTS will
# not alter an existing file; _migrate_schema issues ADD COLUMN.
_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("simplelogin_contact_id", "INTEGER"),
    ("last_message_at", "TEXT"),
    ("next_action", "TEXT"),
    ("identity_id", "TEXT"),
)

_AGENT_CASE_OMIT = frozenset(
    {"reverse_alias", "simplelogin_contact_id", "identity_id", "gmail_thread_id"}
)


def redact_reverse_alias(address: str | None) -> str:
    """Mask a reverse-alias local-part for operator display."""
    if not address:
        return ""
    text = str(address)
    if "@" not in text:
        return "***"
    local, _, domain = text.partition("@")
    if "+" in local:
        prefix, _, _rest = local.partition("+")
        return f"{prefix}+***@{domain}"
    if len(local) <= 2:
        return f"***@{domain}"
    return f"{local[:2]}***@{domain}"


def normalize_case_status(status: str | None) -> str:
    """Treat missing/empty status as ``open`` (legacy rows)."""
    text = (status or "").strip().lower()
    return text if text else "open"


def default_cases_path(*, dotenv_path: Path | None = None) -> Path:
    """``ALIASTER_CASES`` or ``~/.local/share/slctl/cases.db`` (XDG-aware)."""
    dotenv = load_dotenv(dotenv_path if dotenv_path is not None else Path.cwd() / ".env")
    if CASES_ENV in os.environ:
        explicit = os.environ[CASES_ENV].strip()
    else:
        explicit = (dotenv.get(CASES_ENV) or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    return default_aliaster_data_dir(dotenv=dotenv) / "cases.db"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _identity_record_from_sql(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    for field in ("correspondents", "bindings"):
        raw = data.get(field)
        if not raw:
            data[field] = [] if field == "correspondents" else {}
            continue
        try:
            parsed = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            parsed = [] if field == "correspondents" else {}
        data[field] = parsed
    return data


class CaseStoreSchemaTooNew(CaseError):
    """Case store ``user_version`` is newer than this aliaster."""

    code = "case_store_schema_too_new"

    def __init__(self, found: int, supported: int) -> None:
        self.found = found
        self.supported = supported
        super().__init__(
            f"case store schema version {found} is newer than supported {supported}"
        )


def _migrate_schema(conn: sqlite3.Connection) -> None:
    found = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if found > CASES_SCHEMA_VERSION:
        raise CaseStoreSchemaTooNew(found, CASES_SCHEMA_VERSION)
    conn.execute(_CREATE)
    existing = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
    for name, decl in _MIGRATIONS:
        if name not in existing:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {decl}")
    conn.execute(_CREATE_OPERATIONS)
    existing_ops = {row[1] for row in conn.execute("PRAGMA table_info(operations)")}
    if existing_ops and "body" not in existing_ops:
        conn.execute("ALTER TABLE operations ADD COLUMN body TEXT")
    if existing_ops and "subject" not in existing_ops:
        conn.execute("ALTER TABLE operations ADD COLUMN subject TEXT")
    if existing_ops and "identity_id" not in existing_ops:
        conn.execute("ALTER TABLE operations ADD COLUMN identity_id TEXT")
    if existing_ops and "service_message_id" not in existing_ops:
        conn.execute("ALTER TABLE operations ADD COLUMN service_message_id TEXT")
    if existing_ops and "service_thread_id" not in existing_ops:
        conn.execute("ALTER TABLE operations ADD COLUMN service_thread_id TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS operations_case_id ON operations(case_id)"
    )
    conn.execute(_CREATE_EVENTS)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS case_events_case_id ON case_events(case_id)"
    )
    conn.execute(_CREATE_QUOTA)
    conn.execute(_CREATE_IDENTITY_STATE)
    conn.execute(_CREATE_IDENTITY_EVENTS)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS identity_events_identity_id ON identity_events(identity_id)"
    )
    conn.execute(_CREATE_IDENTITY_RECORDS)
    conn.execute(_CREATE_MAIL_REFS)
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS mail_refs_provider "
        "ON mail_refs(kind, provider, provider_id, mailbox_account)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS mail_refs_provider_lookup "
        "ON mail_refs(kind, provider, provider_id)"
    )
    conn.execute(_CREATE_MAIL_REF_IDENTITIES)
    conn.execute(
        """
        INSERT OR IGNORE INTO mail_ref_identities (
            service_ref, identity_id, created_at
        )
        SELECT service_ref, trim(identity_id), created_at
        FROM mail_refs
        WHERE identity_id IS NOT NULL AND trim(identity_id) != ''
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS mail_ref_identities_identity "
        "ON mail_ref_identities(identity_id)"
    )
    # Constant, not user input. SQLite rejects bound parameters for this pragma.
    conn.execute(f"PRAGMA user_version = {int(CASES_SCHEMA_VERSION)}")
    conn.commit()


@dataclass
class Case:
    case_id: str
    provider: str | None = None
    identity: str | None = None
    recipient: str | None = None
    gmail_thread_id: str | None = None
    reverse_alias: str | None = None
    status: str | None = None
    agent: str | None = None
    external_ticket: str | None = None
    updated_at: str | None = None
    simplelogin_contact_id: int | None = None
    last_message_at: str | None = None
    next_action: str | None = None
    identity_id: str | None = None

    def to_dict(
        self,
        *,
        include_reverse: bool = False,
        include_transport: bool | None = None,
    ) -> dict[str, Any]:
        """Operator-facing dump.

        Default redacts ``reverse_alias`` and still includes
        ``simplelogin_contact_id`` (operator CLI is not an Agent boundary).
        Pass ``include_transport=True`` / ``include_reverse=True`` for the
        plaintext reverse alias. Agents must use :meth:`to_agent_dict`.
        """
        if include_transport is None:
            include_transport = include_reverse
        data = asdict(self)
        stored = data.get("reverse_alias")
        if include_transport:
            data["reverse_alias_internal"] = True
            return data
        data["reverse_alias"] = redact_reverse_alias(stored) if stored else None
        data["reverse_alias_internal"] = True
        return data

    def to_agent_dict(self) -> dict[str, Any]:
        """Agent-facing view: no reverse alias, no SimpleLogin contact id."""
        data = asdict(self)
        for key in _AGENT_CASE_OMIT:
            data.pop(key, None)
        data.pop("alias_id", None)
        return data


def case_is_usable(case: Case) -> bool:
    """Return whether a send/reply may attach to ``case``.

    Usable means summary status ``open`` or ``waiting`` (empty/None → open).
    ``resolved``, ``archived``, and unknown statuses fail closed. There is
    no silent bypass; operators must :func:`reopen_case` first.
    """
    return normalize_case_status(case.status) in USABLE_CASE_STATUSES


@dataclass(frozen=True)
class IdentityEvent:
    """INTERNAL Identity lifecycle audit row. Not Agent-visible."""

    event_id: int
    identity_id: str
    event_type: str
    agent: str
    from_state: str | None = None
    to_state: str | None = None
    reason: str | None = None
    affected_bindings: dict[str, Any] | None = None
    created_at: str | None = None

    def to_agent_dict(self) -> dict[str, Any]:
        """Even internal events redact bindings if serialized at an Agent edge."""
        from aliaster.agent import assert_agent_payload

        data = {
            "event_type": self.event_type,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "agent": self.agent,
        }
        assert_agent_payload(data)
        return data


@dataclass(frozen=True)
class CaseEvent:
    """INTERNAL audit row. Not Agent-visible."""

    event_id: int
    case_id: str
    event_type: str
    agent: str
    from_status: str | None = None
    to_status: str | None = None
    reason: str | None = None
    created_at: str | None = None


class CaseStore:
    """SQLite file. Leaf file ``0600``; parents chmod'd only if we created them."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._tx_depth = 0
        self._conn = self._connect(path)

    @classmethod
    def open_default(cls, *, dotenv_path: Path | None = None) -> CaseStore:
        return cls(default_cases_path(dotenv_path=dotenv_path))

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> CaseStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        ensure_parent_dirs(path)
        if not path.exists():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
            os.close(fd)
        _chmod_best_effort(path, FILE_MODE)
        conn = sqlite3.connect(str(path), timeout=30.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000")
            _migrate_schema(conn)
        except BaseException:
            conn.close()
            raise
        _chmod_best_effort(path, FILE_MODE)
        return conn

    def _commit_if_idle(self) -> None:
        if self._tx_depth == 0:
            self._conn.commit()
            _chmod_best_effort(self.path, FILE_MODE)

    @contextmanager
    def transaction(self) -> Iterator[CaseStore]:
        """``BEGIN IMMEDIATE`` writer transaction. Nested calls share it."""
        if self._tx_depth == 0:
            self._conn.execute("BEGIN IMMEDIATE")
        self._tx_depth += 1
        try:
            yield self
        except BaseException:
            if self._tx_depth > 0:
                self._tx_depth = 0
                self._conn.rollback()
            raise
        else:
            self._tx_depth -= 1
            if self._tx_depth == 0:
                self._conn.commit()
                _chmod_best_effort(self.path, FILE_MODE)

    def get(self, case_id: str) -> Case | None:
        row = self._conn.execute(
            "SELECT * FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        if row is None:
            return None
        return Case(**dict(row))

    def list(self) -> list[Case]:
        rows = self._conn.execute(
            "SELECT * FROM cases ORDER BY updated_at DESC, case_id ASC"
        ).fetchall()
        return [Case(**dict(row)) for row in rows]

    def require_usable(self, case_id: str) -> Case:
        case = self.get(case_id)
        if case is None:
            raise CaseNotFoundError(case_id)
        if not case_is_usable(case):
            raise CaseNotUsableError(case_id, case.status)
        return case

    def record_event(
        self,
        case_id: str,
        *,
        event_type: str,
        agent: str,
        from_status: str | None = None,
        to_status: str | None = None,
        reason: str | None = None,
    ) -> CaseEvent:
        """Append an INTERNAL case audit event."""
        ident = (case_id or "").strip()
        kind = (event_type or "").strip()
        principal = (agent or "").strip()
        if not ident or not kind or not principal:
            raise CaseStatusError("case_id, event_type, and agent are required")
        now = _now()
        cur = self._conn.execute(
            """
            INSERT INTO case_events (
                case_id, event_type, from_status, to_status, agent, reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ident, kind, from_status, to_status, principal, reason, now),
        )
        self._commit_if_idle()
        return CaseEvent(
            event_id=int(cur.lastrowid),
            case_id=ident,
            event_type=kind,
            agent=principal,
            from_status=from_status,
            to_status=to_status,
            reason=reason,
            created_at=now,
        )

    def list_events(self, case_id: str) -> list[CaseEvent]:
        rows = self._conn.execute(
            """
            SELECT event_id, case_id, event_type, from_status, to_status,
                   agent, reason, created_at
            FROM case_events
            WHERE case_id = ?
            ORDER BY event_id ASC
            """,
            (case_id,),
        ).fetchall()
        return [
            CaseEvent(
                event_id=int(row["event_id"]),
                case_id=row["case_id"],
                event_type=row["event_type"],
                agent=row["agent"],
                from_status=row["from_status"],
                to_status=row["to_status"],
                reason=row["reason"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def get_identity_state(self, identity_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT identity_id, state, version, linked_identity_id, updated_at "
            "FROM identity_state WHERE identity_id = ?",
            (identity_id,),
        ).fetchone()
        if row is None:
            return None
        return dict(row)

    def upsert_identity_state(
        self,
        identity_id: str,
        *,
        state: str,
        version: int,
        linked_identity_id: str | None = None,
    ) -> None:
        ident = (identity_id or "").strip()
        if not ident:
            raise CaseStatusError("identity_id is required")
        now = _now()
        self._conn.execute(
            """
            INSERT INTO identity_state (
                identity_id, state, version, linked_identity_id, updated_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(identity_id) DO UPDATE SET
                state = excluded.state,
                version = excluded.version,
                linked_identity_id = excluded.linked_identity_id,
                updated_at = excluded.updated_at
            """,
            (ident, state, version, linked_identity_id, now),
        )
        self._commit_if_idle()

    def record_identity_event(
        self,
        identity_id: str,
        *,
        event_type: str,
        agent: str,
        from_state: str | None = None,
        to_state: str | None = None,
        reason: str | None = None,
        affected_bindings: dict[str, Any] | None = None,
    ) -> IdentityEvent:
        ident = (identity_id or "").strip()
        kind = (event_type or "").strip()
        principal = (agent or "").strip()
        if not ident or not kind or not principal:
            raise CaseStatusError("identity_id, event_type, and agent are required")
        now = _now()
        payload = json.dumps(affected_bindings, sort_keys=True) if affected_bindings else None
        cur = self._conn.execute(
            """
            INSERT INTO identity_events (
                identity_id, event_type, from_state, to_state, agent, reason,
                affected_bindings, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ident, kind, from_state, to_state, principal, reason, payload, now),
        )
        self._commit_if_idle()
        return IdentityEvent(
            event_id=int(cur.lastrowid),
            identity_id=ident,
            event_type=kind,
            agent=principal,
            from_state=from_state,
            to_state=to_state,
            reason=reason,
            affected_bindings=affected_bindings,
            created_at=now,
        )

    def retired_at(self, identity_id: str) -> str | None:
        """ISO timestamp of the most recent transition into RETIRED, or None.

        The retention window for an irreversible provider alias delete is
        measured from this event's ``created_at``. Missing means the identity
        was never retired, so the delete path fails closed.
        """
        ident = (identity_id or "").strip()
        if not ident:
            return None
        row = self._conn.execute(
            "SELECT created_at FROM identity_events "
            "WHERE identity_id = ? AND to_state = ? "
            "ORDER BY event_id DESC LIMIT 1",
            (ident, STATE_RETIRED),
        ).fetchone()
        return row["created_at"] if row is not None else None

    def has_unreconciled_operations(self, identity_id: str) -> bool:
        """True when an in-flight or reconcile_required outbox row still refs this identity."""
        ident = (identity_id or "").strip()
        if not ident:
            return False
        states = sorted(_UNSETTLED_OPERATION_STATES)
        placeholders = ", ".join("?" for _ in states)
        row = self._conn.execute(
            f"SELECT 1 FROM operations WHERE identity_id = ? "
            f"AND state IN ({placeholders}) LIMIT 1",
            (ident, *states),
        ).fetchone()
        return row is not None

    def list_identity_events(self, identity_id: str) -> list[IdentityEvent]:
        rows = self._conn.execute(
            """
            SELECT event_id, identity_id, event_type, from_state, to_state,
                   agent, reason, affected_bindings, created_at
            FROM identity_events
            WHERE identity_id = ?
            ORDER BY event_id ASC
            """,
            (identity_id,),
        ).fetchall()
        events: list[IdentityEvent] = []
        for row in rows:
            raw = row["affected_bindings"]
            bindings = None
            if raw:
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict):
                    bindings = parsed
            events.append(
                IdentityEvent(
                    event_id=int(row["event_id"]),
                    identity_id=row["identity_id"],
                    event_type=row["event_type"],
                    agent=row["agent"],
                    from_state=row["from_state"],
                    to_state=row["to_state"],
                    reason=row["reason"],
                    affected_bindings=bindings,
                    created_at=row["created_at"],
                )
            )
        return events

    def upsert_identity_record(
        self,
        identity_id: str,
        *,
        provision_key: str,
        name: str,
        alias: str,
        mailbox: str,
        alias_provider: str | None = None,
        transport: str | None = None,
        correspondents: tuple[str, ...] | list[str] = (),
        send_mode: str | None = None,
        bindings: dict[str, Any] | None = None,
    ) -> None:
        ident = (identity_id or "").strip()
        key = (provision_key or "").strip().lower()
        ident_name = (name or "").strip()
        ident_alias = (alias or "").strip()
        box = (mailbox or "").strip()
        if not ident or not key or not ident_name or not ident_alias or not box:
            raise CaseStatusError(
                "identity_id, provision_key, name, alias, and mailbox are required"
            )
        now = _now()
        self._conn.execute(
            """
            INSERT INTO identity_records (
                identity_id, provision_key, name, alias, mailbox, alias_provider,
                transport, correspondents, send_mode, bindings, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_id) DO UPDATE SET
                provision_key = excluded.provision_key,
                name = excluded.name,
                alias = excluded.alias,
                mailbox = excluded.mailbox,
                alias_provider = excluded.alias_provider,
                transport = excluded.transport,
                correspondents = excluded.correspondents,
                send_mode = excluded.send_mode,
                bindings = excluded.bindings,
                updated_at = excluded.updated_at
            """,
            (
                ident,
                key,
                ident_name,
                ident_alias,
                box,
                (alias_provider or "").strip() or None,
                (transport or "").strip() or None,
                json.dumps(list(correspondents), sort_keys=True),
                send_mode,
                json.dumps(bindings, sort_keys=True) if bindings else None,
                now,
                now,
            ),
        )
        self._commit_if_idle()

    def get_identity_record(self, identity_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM identity_records WHERE identity_id = ?",
            (identity_id,),
        ).fetchone()
        return _identity_record_from_sql(row) if row is not None else None

    def get_identity_record_by_provision_key(self, provision_key: str) -> dict[str, Any] | None:
        key = (provision_key or "").strip().lower()
        if not key:
            return None
        row = self._conn.execute(
            "SELECT * FROM identity_records WHERE provision_key = ?",
            (key,),
        ).fetchone()
        return _identity_record_from_sql(row) if row is not None else None

    def list_identity_records(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM identity_records ORDER BY name ASC"
        ).fetchall()
        return [_identity_record_from_sql(row) for row in rows]

    def ensure_mail_ref(
        self,
        *,
        kind: str,
        provider: str,
        provider_id: str,
        mailbox_account: str | None = None,
        identity_id: str | None = None,
    ) -> str:
        """Mint or reuse a service-owned ref for a provider receipt.

        Unique on ``(kind, provider, provider_id, mailbox_account)``.
        Concurrent inserts reload the winner. A later identity keeps that
        opaque ref and is recorded beside it. Missing/empty provider ids
        fail closed rather than inventing a mapping.
        """
        kind_key = (kind or "").strip()
        vendor = (provider or "").strip()
        receipt = (provider_id or "").strip()
        account = (mailbox_account or "").strip()
        if kind_key not in {KIND_MESSAGE, KIND_THREAD}:
            raise CaseStatusError(f"unknown mail ref kind {kind!r}")
        if not vendor or not receipt:
            raise MailRefNotFoundError("provider receipt is required")
        existing = self._lookup_mail_refs(
            kind=kind_key, provider=vendor, provider_id=receipt, mailbox_account=account
        )
        if len(existing) == 1:
            self._associate_mail_ref_identity(existing[0].service_ref, identity_id)
            return existing[0].service_ref
        if len(existing) > 1:
            raise MailRefAmbiguousError("provider receipt maps to multiple refs")
        service_ref = mint_message_ref() if kind_key == KIND_MESSAGE else mint_thread_ref()
        now = _now()
        self._conn.execute("SAVEPOINT mail_ref_insert")
        try:
            self._conn.execute(
                """
                INSERT INTO mail_refs (
                    service_ref, kind, provider, provider_id, mailbox_account,
                    identity_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    service_ref,
                    kind_key,
                    vendor,
                    receipt,
                    account,
                    (identity_id or "").strip() or None,
                    now,
                ),
            )
            self._conn.execute("RELEASE SAVEPOINT mail_ref_insert")
        except sqlite3.IntegrityError:
            self._conn.execute("ROLLBACK TO SAVEPOINT mail_ref_insert")
            self._conn.execute("RELEASE SAVEPOINT mail_ref_insert")
            rows = self._lookup_mail_refs(
                kind=kind_key,
                provider=vendor,
                provider_id=receipt,
                mailbox_account=account,
            )
            if len(rows) == 1:
                self._associate_mail_ref_identity(rows[0].service_ref, identity_id)
                return rows[0].service_ref
            if len(rows) > 1:
                raise MailRefAmbiguousError(
                    "provider receipt maps to multiple refs"
                ) from None
            raise MailRefNotFoundError(
                "provider receipt mapping could not be persisted"
            ) from None
        self._associate_mail_ref_identity(service_ref, identity_id)
        self._commit_if_idle()
        return service_ref

    def _associate_mail_ref_identity(
        self, service_ref: str, identity_id: str | None
    ) -> None:
        """Remember ``identity_id`` on an existing opaque ref. Blank ids are skipped."""
        ref = (service_ref or "").strip()
        ident = (identity_id or "").strip()
        if not ref or not ident:
            return
        self._conn.execute(
            """
            INSERT OR IGNORE INTO mail_ref_identities (
                service_ref, identity_id, created_at
            ) VALUES (?, ?, ?)
            """,
            (ref, ident, _now()),
        )
        self._commit_if_idle()

    def resolve_thread_ref(self, service_ref: str) -> MailRefBinding:
        parsed = parse_thread_ref(service_ref)
        return self._require_mail_ref(parsed, kind=KIND_THREAD)

    def resolve_message_ref(self, service_ref: str) -> MailRefBinding:
        parsed = parse_message_ref(service_ref)
        return self._require_mail_ref(parsed, kind=KIND_MESSAGE)

    def lookup_mail_ref(
        self,
        *,
        kind: str,
        provider: str,
        provider_id: str,
        mailbox_account: str | None = None,
    ) -> str | None:
        rows = self._lookup_mail_refs(
            kind=kind,
            provider=provider,
            provider_id=provider_id,
            mailbox_account=mailbox_account,
        )
        if not rows:
            return None
        if len(rows) > 1:
            raise MailRefAmbiguousError("provider receipt maps to multiple refs")
        return rows[0].service_ref

    def bind_provider_receipt(
        self,
        *,
        provider: str,
        message_id: str,
        thread_id: str,
        mailbox_account: str | None = None,
        identity_id: str | None = None,
    ) -> tuple[str, str]:
        """Persist message+thread mappings. Returns service refs."""
        message_ref = self.ensure_mail_ref(
            kind=KIND_MESSAGE,
            provider=provider,
            provider_id=message_id,
            mailbox_account=mailbox_account,
            identity_id=identity_id,
        )
        thread_ref = self.ensure_mail_ref(
            kind=KIND_THREAD,
            provider=provider,
            provider_id=thread_id,
            mailbox_account=mailbox_account,
            identity_id=identity_id,
        )
        return message_ref, thread_ref

    def provider_threads_for_identity(self, identity_id: str) -> frozenset[str]:
        """Provider thread ids already tied to this identity.

        ``operations.provider_thread_id`` and ``source_thread_id`` cover sent
        mail and replies whose ``To`` is only a transport address. Thread
        ``mail_refs`` cover threads this identity has already read, including
        a later reader recorded in ``mail_ref_identities``. The opaque ref
        stays the one minted for the first receipt. Service refs are not
        provider thread ids. An empty id matches nothing.
        """
        ident = (identity_id or "").strip()
        if not ident:
            return frozenset()
        found: set[str] = set()
        rows = self._conn.execute(
            """
            SELECT provider_thread_id, source_thread_id
            FROM operations
            WHERE identity_id = ?
            """,
            (ident,),
        ).fetchall()
        for row in rows:
            for value in (row["provider_thread_id"], row["source_thread_id"]):
                text = (value or "").strip()
                if text:
                    found.add(text)
        ref_rows = self._conn.execute(
            """
            SELECT provider_id FROM mail_refs
            WHERE kind = ? AND identity_id = ?
            UNION
            SELECT mail_refs.provider_id
            FROM mail_refs
            INNER JOIN mail_ref_identities
                ON mail_ref_identities.service_ref = mail_refs.service_ref
            WHERE mail_refs.kind = ?
              AND mail_ref_identities.identity_id = ?
            """,
            (KIND_THREAD, ident, KIND_THREAD, ident),
        ).fetchall()
        for row in ref_rows:
            text = (row["provider_id"] or "").strip()
            if text:
                found.add(text)
        return frozenset(found)

    def _require_mail_ref(self, service_ref: str, *, kind: str) -> MailRefBinding:
        rows = self._conn.execute(
            "SELECT * FROM mail_refs WHERE service_ref = ?",
            (service_ref,),
        ).fetchall()
        if not rows:
            raise MailRefNotFoundError("mail reference is not usable")
        if len(rows) > 1:
            raise MailRefAmbiguousError("mail reference is ambiguous")
        binding = _mail_ref_from_row(rows[0])
        if binding.kind != kind:
            raise InvalidMailRefError("unknown or invalid mail ref")
        if kind == KIND_MESSAGE and not is_message_ref(binding.service_ref):
            raise InvalidMailRefError("unknown or invalid message ref")
        if kind == KIND_THREAD and not is_thread_ref(binding.service_ref):
            raise InvalidMailRefError("unknown or invalid thread ref")
        return binding

    def _lookup_mail_refs(
        self,
        *,
        kind: str,
        provider: str,
        provider_id: str,
        mailbox_account: str | None = None,
    ) -> list[MailRefBinding]:
        kind_key = (kind or "").strip()
        vendor = (provider or "").strip()
        receipt = (provider_id or "").strip()
        if not kind_key or not vendor or not receipt:
            return []
        if mailbox_account is None:
            rows = self._conn.execute(
                """
                SELECT * FROM mail_refs
                WHERE kind = ? AND provider = ? AND provider_id = ?
                """,
                (kind_key, vendor, receipt),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT * FROM mail_refs
                WHERE kind = ? AND provider = ? AND provider_id = ?
                  AND mailbox_account = ?
                """,
                (kind_key, vendor, receipt, (mailbox_account or "").strip()),
            ).fetchall()
        return [_mail_ref_from_row(row) for row in rows]

    def transition_status(
        self,
        case_id: str,
        status: str,
        *,
        agent: str,
        allow_reopen: bool = False,
    ) -> Case:
        """Validated, attributed case-summary status change."""
        principal = (agent or "").strip()
        if not principal:
            raise CaseStatusError("agent is required for a case status change")
        target = normalize_case_status(status)
        if target not in CASE_STATUSES:
            raise CaseStatusError(
                f"unknown case status {status!r}. "
                f"Allowed: {', '.join(sorted(CASE_STATUSES))}"
            )
        existing = self.get(case_id)
        if existing is None:
            raise CaseNotFoundError(case_id)
        current = normalize_case_status(existing.status)
        allowed = set(_CASE_TRANSITIONS.get(current, frozenset()))
        if allow_reopen and current in UNUSABLE_CASE_STATUSES:
            allowed.add("open")
            allowed.add("waiting")
        if target not in allowed:
            raise CaseStatusError(
                f"cannot transition case {case_id} {current} → {target}"
            )
        return self.upsert(case_id, status=target, agent=principal)

    def upsert(
        self,
        case_id: str,
        *,
        provider: str | None = None,
        identity: str | None = None,
        recipient: str | None = None,
        gmail_thread_id: str | None = None,
        reverse_alias: str | None = None,
        status: str | None = None,
        agent: str | None = None,
        external_ticket: str | None = None,
        simplelogin_contact_id: int | None = None,
        last_message_at: str | None = None,
        next_action: str | None = None,
        identity_id: str | None = None,
    ) -> Case:
        """Insert or patch. ``None`` fields leave existing values (or stay empty)."""
        ident = (case_id or "").strip()
        if not ident:
            raise ValueError("case_id is required")
        existing = self.get(ident)
        merged = Case(
            case_id=ident,
            provider=_pick(provider, existing.provider if existing else None),
            identity=_pick(identity, existing.identity if existing else None),
            recipient=_pick(recipient, existing.recipient if existing else None),
            gmail_thread_id=_pick(
                gmail_thread_id, existing.gmail_thread_id if existing else None
            ),
            reverse_alias=_pick(reverse_alias, existing.reverse_alias if existing else None),
            status=_pick(status, existing.status if existing else None) or "open",
            agent=_pick(agent, existing.agent if existing else None),
            external_ticket=_pick(
                external_ticket, existing.external_ticket if existing else None
            ),
            updated_at=_now(),
            simplelogin_contact_id=_pick(
                simplelogin_contact_id,
                existing.simplelogin_contact_id if existing else None,
            ),
            last_message_at=_pick(
                last_message_at, existing.last_message_at if existing else None
            ),
            next_action=_pick(next_action, existing.next_action if existing else None),
            identity_id=_pick(identity_id, existing.identity_id if existing else None),
        )
        self._conn.execute(
            """
            INSERT INTO cases (
                case_id, provider, identity, recipient, gmail_thread_id,
                reverse_alias, status, agent, external_ticket, updated_at,
                simplelogin_contact_id, last_message_at, next_action, identity_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                provider = excluded.provider,
                identity = excluded.identity,
                recipient = excluded.recipient,
                gmail_thread_id = excluded.gmail_thread_id,
                reverse_alias = excluded.reverse_alias,
                status = excluded.status,
                agent = excluded.agent,
                external_ticket = excluded.external_ticket,
                updated_at = excluded.updated_at,
                simplelogin_contact_id = excluded.simplelogin_contact_id,
                last_message_at = excluded.last_message_at,
                next_action = excluded.next_action,
                identity_id = excluded.identity_id
            """,
            (
                merged.case_id,
                merged.provider,
                merged.identity,
                merged.recipient,
                merged.gmail_thread_id,
                merged.reverse_alias,
                merged.status,
                merged.agent,
                merged.external_ticket,
                merged.updated_at,
                merged.simplelogin_contact_id,
                merged.last_message_at,
                merged.next_action,
                merged.identity_id,
            ),
        )
        self._commit_if_idle()
        stored = self.get(ident)
        assert stored is not None
        return stored

    def get_operation(self, request_id: str) -> Operation | None:
        row = self._conn.execute(
            "SELECT * FROM operations WHERE request_id = ?", (request_id,)
        ).fetchone()
        if row is None:
            return None
        return _operation_from_row(row)

    def list_operations(self, case_id: str | None = None) -> list[Operation]:
        if case_id:
            rows = self._conn.execute(
                "SELECT * FROM operations WHERE case_id = ? "
                "ORDER BY created_at DESC, request_id ASC",
                (case_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM operations ORDER BY created_at DESC, request_id ASC"
            ).fetchall()
        return [_operation_from_row(row) for row in rows]

    def consume_agent_quota(self, agent: str, utc_date: str, limit: int) -> bool:
        """Atomically consume one UTC-day slot for ``agent``. False if at limit."""
        principal = (agent or "").strip().lower()
        day = (utc_date or "").strip()
        if not principal or not day or limit <= 0:
            return False
        row = self._conn.execute(
            "SELECT used FROM agent_daily_quota WHERE agent = ? AND utc_date = ?",
            (principal, day),
        ).fetchone()
        used = int(row["used"]) if row is not None else 0
        if used >= limit:
            return False
        if row is None:
            self._conn.execute(
                "INSERT INTO agent_daily_quota (agent, utc_date, used) "
                "VALUES (?, ?, 1)",
                (principal, day),
            )
        else:
            self._conn.execute(
                "UPDATE agent_daily_quota SET used = used + 1 "
                "WHERE agent = ? AND utc_date = ?",
                (principal, day),
            )
        self._commit_if_idle()
        return True

    def agent_quota_used(self, agent: str, utc_date: str) -> int:
        """Slots already consumed for ``agent`` on ``utc_date`` (YYYY-MM-DD)."""
        principal = (agent or "").strip().lower()
        day = (utc_date or "").strip()
        row = self._conn.execute(
            "SELECT used FROM agent_daily_quota WHERE agent = ? AND utc_date = ?",
            (principal, day),
        ).fetchone()
        if row is None:
            return 0
        return int(row["used"])

    def insert_operation(
        self,
        *,
        request_id: str,
        case_id: str,
        kind: str,
        state: str,
        agent: str,
        outbound_message_id: str,
        identity: str | None = None,
        identity_id: str | None = None,
        mailbox: str | None = None,
        mailbox_account: str | None = None,
        recipient: str | None = None,
        source_thread_id: str | None = None,
        subject: str | None = None,
        body: str | None = None,
        provider_message_id: str | None = None,
        provider_thread_id: str | None = None,
        service_message_id: str | None = None,
        service_thread_id: str | None = None,
        policy_decision: str | None = None,
        error_code: str | None = None,
        error_class: str | None = None,
    ) -> Operation:
        now = _now()
        self._conn.execute(
            """
            INSERT INTO operations (
                request_id, case_id, kind, state, identity, identity_id, mailbox,
                mailbox_account, recipient, source_thread_id, subject, body,
                outbound_message_id, provider_message_id, provider_thread_id,
                service_message_id, service_thread_id,
                policy_decision, error_code, error_class, agent,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request_id,
                case_id,
                kind,
                state,
                identity,
                identity_id,
                mailbox,
                mailbox_account,
                recipient,
                source_thread_id,
                subject,
                body,
                outbound_message_id,
                provider_message_id,
                provider_thread_id,
                service_message_id,
                service_thread_id,
                policy_decision,
                error_code,
                error_class,
                agent,
                now,
                now,
            ),
        )
        self._commit_if_idle()
        stored = self.get_operation(request_id)
        assert stored is not None
        return stored

    def claim_operation(
        self,
        request_id: str,
        *,
        from_state: str,
        to_state: str,
    ) -> Operation | None:
        """Compare-and-set state change. Returns ``None`` if the claim lost."""
        validate_transition(from_state, to_state)
        now = _now()
        cursor = self._conn.execute(
            """
            UPDATE operations
            SET state = ?, updated_at = ?
            WHERE request_id = ? AND state = ?
            """,
            (to_state, now, request_id, from_state),
        )
        self._commit_if_idle()
        if cursor.rowcount != 1:
            return None
        return self.get_operation(request_id)

    def transition_operation(
        self,
        request_id: str,
        to_state: str,
        *,
        provider_message_id: str | None = None,
        provider_thread_id: str | None = None,
        service_message_id: str | None = None,
        service_thread_id: str | None = None,
        error_code: str | None = None,
        error_class: str | None = None,
    ) -> Operation:
        current = self.get_operation(request_id)
        if current is None:
            raise OperationNotFoundError(request_id)
        validate_transition(current.state, to_state)
        now = _now()
        self._conn.execute(
            """
            UPDATE operations
            SET state = ?,
                provider_message_id = COALESCE(?, provider_message_id),
                provider_thread_id = COALESCE(?, provider_thread_id),
                service_message_id = COALESCE(?, service_message_id),
                service_thread_id = COALESCE(?, service_thread_id),
                error_code = COALESCE(?, error_code),
                error_class = COALESCE(?, error_class),
                updated_at = ?
            WHERE request_id = ?
            """,
            (
                to_state,
                provider_message_id,
                provider_thread_id,
                service_message_id,
                service_thread_id,
                error_code,
                error_class,
                now,
                request_id,
            ),
        )
        self._commit_if_idle()
        stored = self.get_operation(request_id)
        assert stored is not None
        return stored


def _operation_from_row(row: sqlite3.Row) -> Operation:
    data = dict(row)
    return Operation(
        request_id=data["request_id"],
        case_id=data["case_id"],
        kind=data["kind"],
        state=data["state"],
        agent=data["agent"],
        outbound_message_id=data["outbound_message_id"],
        identity=data.get("identity"),
        identity_id=data.get("identity_id"),
        mailbox=data.get("mailbox"),
        mailbox_account=data.get("mailbox_account"),
        recipient=data.get("recipient"),
        source_thread_id=data.get("source_thread_id"),
        subject=data.get("subject"),
        body=data.get("body"),
        provider_message_id=data.get("provider_message_id"),
        provider_thread_id=data.get("provider_thread_id"),
        service_message_id=data.get("service_message_id"),
        service_thread_id=data.get("service_thread_id"),
        policy_decision=data.get("policy_decision"),
        error_code=data.get("error_code"),
        error_class=data.get("error_class"),
        created_at=data.get("created_at"),
        updated_at=data.get("updated_at"),
    )


def _mail_ref_from_row(row: sqlite3.Row) -> MailRefBinding:
    data = dict(row)
    account = data.get("mailbox_account")
    ident = data.get("identity_id")
    return MailRefBinding(
        service_ref=data["service_ref"],
        kind=data["kind"],
        provider=data["provider"],
        provider_id=data["provider_id"],
        mailbox_account=(account or None),
        identity_id=(ident or None),
    )


def _pick(new: Any, old: Any) -> Any:
    if new is not None:
        return new
    return old
