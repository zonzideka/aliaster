//! `cases.db` schema. v2 tables match Python `e2ae143`. v3 adds
//! `transport_addresses` and `workspace_meta`.
//!
//! `workspace_compat_version` is the monotonic pin from `aliaster-core`
//! (`1` for Rust 1.0). It is not the SQLite `user_version`. Storing `"3"`
//! there would make every cutover fail the startup check against pin 1.

use crate::util::{case_err, sql_err, utc_now};
pub use aliaster_core::CASES_SCHEMA_VERSION;
use aliaster_core::{address_digest, AliasterError, ErrorCode};
use rusqlite::{Connection, Transaction};
use std::collections::{BTreeMap, HashSet};

pub const PYTHON_SCHEMA_VERSION: u32 = 2;

const V2_SCHEMA: &str = r#"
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
    next_action TEXT,
    identity_id TEXT
);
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
);
CREATE INDEX IF NOT EXISTS operations_case_id ON operations(case_id);
CREATE TABLE IF NOT EXISTS case_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    agent TEXT NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_events_case_id ON case_events(case_id);
CREATE TABLE IF NOT EXISTS agent_daily_quota (
    agent TEXT NOT NULL,
    utc_date TEXT NOT NULL,
    used INTEGER NOT NULL,
    PRIMARY KEY (agent, utc_date)
);
CREATE TABLE IF NOT EXISTS identity_state (
    identity_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    version INTEGER NOT NULL,
    linked_identity_id TEXT,
    updated_at TEXT NOT NULL
);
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
);
CREATE INDEX IF NOT EXISTS identity_events_identity_id ON identity_events(identity_id);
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
);
CREATE TABLE IF NOT EXISTS mail_refs (
    service_ref TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    mailbox_account TEXT,
    identity_id TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS mail_refs_provider
ON mail_refs(kind, provider, provider_id, mailbox_account);
CREATE INDEX IF NOT EXISTS mail_refs_provider_lookup
ON mail_refs(kind, provider, provider_id);
CREATE TABLE IF NOT EXISTS mail_ref_identities (
    service_ref TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (service_ref, identity_id)
);
INSERT OR IGNORE INTO mail_ref_identities (service_ref, identity_id, created_at)
SELECT service_ref, trim(identity_id), created_at
FROM mail_refs
WHERE identity_id IS NOT NULL AND trim(identity_id) != '';
CREATE INDEX IF NOT EXISTS mail_ref_identities_identity
ON mail_ref_identities(identity_id);
"#;

const V3_TABLES: &str = r#"
CREATE TABLE IF NOT EXISTS transport_addresses (
    digest TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    first_seen_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

const LEGACY_CASE_COLUMNS: &[(&str, &str)] = &[
    ("simplelogin_contact_id", "INTEGER"),
    ("last_message_at", "TEXT"),
    ("next_action", "TEXT"),
    ("identity_id", "TEXT"),
];

const LEGACY_OPERATION_COLUMNS: &[(&str, &str)] = &[
    ("body", "TEXT"),
    ("subject", "TEXT"),
    ("identity_id", "TEXT"),
    ("service_message_id", "TEXT"),
    ("service_thread_id", "TEXT"),
];

pub fn read_user_version(conn: &Connection) -> Result<u32, AliasterError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(sql_err)?;
    if version < 0 {
        return Err(case_err("case store user_version is invalid"));
    }
    Ok(version as u32)
}

pub fn schema_too_new(found: u32) -> AliasterError {
    AliasterError::new(
        ErrorCode::CaseStoreSchemaTooNew,
        format!("case store schema version {found} is newer than supported {CASES_SCHEMA_VERSION}"),
    )
}

pub fn integrity_ok(conn: &Connection) -> Result<(), AliasterError> {
    let mut stmt = conn.prepare("PRAGMA integrity_check").map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
    if rows.len() == 1 && rows[0] == "ok" {
        Ok(())
    } else {
        Err(case_err("case store integrity check failed"))
    }
}

pub fn configure(conn: &Connection) -> Result<(), AliasterError> {
    conn.pragma_update(None, "busy_timeout", 5000_i64)
        .map_err(sql_err)?;
    conn.pragma_update(None, "foreign_keys", 0_i64)
        .map_err(sql_err)?;
    Ok(())
}

pub fn ensure_v2(tx: &Transaction<'_>) -> Result<(), AliasterError> {
    tx.execute_batch(V2_SCHEMA).map_err(sql_err)?;
    for (name, decl) in LEGACY_CASE_COLUMNS {
        ensure_column(tx, "cases", name, decl)?;
    }
    for (name, decl) in LEGACY_OPERATION_COLUMNS {
        ensure_column(tx, "operations", name, decl)?;
    }
    Ok(())
}

pub fn ensure_v3_tables(tx: &Transaction<'_>) -> Result<(), AliasterError> {
    tx.execute_batch(V3_TABLES).map_err(sql_err)
}

/// Backfill `transport_addresses` from non-empty `cases.reverse_alias` rows.
/// The plaintext address is hashed and dropped; it is never copied into an error.
pub fn backfill_transport_addresses(tx: &Transaction<'_>, now: &str) -> Result<(), AliasterError> {
    let mut stmt = tx
        .prepare("SELECT reverse_alias, updated_at FROM cases")
        .map_err(sql_err)?;
    let mut grouped: BTreeMap<String, (String, String)> = BTreeMap::new();
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        })
        .map_err(sql_err)?;
    for row in rows {
        let (alias, updated) = row.map_err(sql_err)?;
        let Some(alias) = alias else {
            continue;
        };
        let Some((digest, domain)) = split_reverse_alias(&alias) else {
            continue;
        };
        let seen = updated.unwrap_or_else(|| now.to_string());
        grouped
            .entry(digest)
            .and_modify(|(_, first)| {
                if !seen.is_empty() && (first.is_empty() || seen < *first) {
                    *first = seen.clone();
                }
            })
            .or_insert((domain, seen));
    }
    drop(stmt);
    for (digest, (domain, first_seen)) in grouped {
        tx.execute(
            "INSERT OR IGNORE INTO transport_addresses (digest, domain, first_seen_at) VALUES (?, ?, ?)",
            rusqlite::params![digest, domain, first_seen],
        )
        .map_err(sql_err)?;
    }
    Ok(())
}

pub fn split_reverse_alias(alias: &str) -> Option<(String, String)> {
    let normalized = alias.trim().to_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let (_, domain) = normalized.rsplit_once('@')?;
    if domain.is_empty() {
        return None;
    }
    let digest = hex_bytes(&address_digest(&normalized));
    Some((digest, domain.to_string()))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn set_user_version(conn: &Connection, version: u32) -> Result<(), AliasterError> {
    conn.pragma_update(None, "user_version", i64::from(version))
        .map_err(sql_err)
}

pub fn upsert_meta(
    tx: &Transaction<'_>,
    key: &str,
    value: &str,
    now: &str,
) -> Result<(), AliasterError> {
    tx.execute(
        "INSERT INTO workspace_meta (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        rusqlite::params![key, value, now],
    )
    .map_err(sql_err)?;
    Ok(())
}

pub fn meta_value(conn: &Connection, key: &str) -> Result<Option<String>, AliasterError> {
    conn.query_row(
        "SELECT value FROM workspace_meta WHERE key = ?",
        rusqlite::params![key],
        |row| row.get(0),
    )
    .optional_text()
}

pub fn pre_cutover_outbox_digest(conn: &Connection) -> Result<String, AliasterError> {
    let mut stmt = conn
        .prepare(
            "SELECT request_id,
                    COALESCE(state, ''),
                    COALESCE(updated_at, ''),
                    COALESCE(provider_message_id, ''),
                    COALESCE(provider_thread_id, ''),
                    COALESCE(service_message_id, ''),
                    COALESCE(service_thread_id, ''),
                    COALESCE(error_code, '')
             FROM operations
             ORDER BY request_id",
        )
        .map_err(sql_err)?;
    let mut body = String::from("v1\n");
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })
        .map_err(sql_err)?;
    for row in rows {
        let (
            request_id,
            state,
            updated,
            provider_message,
            provider_thread,
            service_message,
            service_thread,
            error_code,
        ) = row.map_err(sql_err)?;
        body.push_str(&request_id);
        body.push('\t');
        body.push_str(&state);
        body.push('\t');
        body.push_str(&updated);
        body.push('\t');
        body.push_str(&provider_message);
        body.push('\t');
        body.push_str(&provider_thread);
        body.push('\t');
        body.push_str(&service_message);
        body.push('\t');
        body.push_str(&service_thread);
        body.push('\t');
        body.push_str(&error_code);
        body.push('\n');
    }
    drop(stmt);
    let (max_event, count): (i64, i64) = conn
        .query_row(
            "SELECT COALESCE(MAX(event_id), 0), COUNT(*)
             FROM case_events
             WHERE event_type IN (
                 'outbox_recover',
                 'outbox_reconcile_hit',
                 'outbox_reconcile_unfound',
                 'outbox_resubmit',
                 'outbox_abandon'
             )",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql_err)?;
    body.push_str(&format!("events\t{max_event}\t{count}\n"));
    Ok(crate::util::sha256_hex(body.as_bytes()))
}

pub fn stamp_cutover(
    tx: &Transaction<'_>,
    build: &crate::build::BinaryBuild,
    backup_name: Option<&str>,
    now: &str,
) -> Result<(), AliasterError> {
    let digest = pre_cutover_outbox_digest(tx)?;
    let pairs = [
        (
            "workspace_compat_version",
            build.workspace_compat_version.to_string(),
        ),
        ("verified_binary_build_id", build.build_id.clone()),
        ("written_by_version", build.version.clone()),
        ("written_by_git_sha", build.git_sha.clone()),
        ("written_by_build_timestamp", build.build_timestamp.clone()),
        ("verified_at", now.to_string()),
        ("cutover_timestamp", now.to_string()),
        ("pre_cutover_outbox_digest", digest),
    ];
    for (key, value) in pairs {
        upsert_meta(tx, key, &value, now)?;
    }
    if let Some(name) = backup_name {
        upsert_meta(tx, "pre_rust_backup", name, now)?;
    }
    Ok(())
}

fn ensure_column(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<(), AliasterError> {
    let mut stmt = tx
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(sql_err)?;
    let mut names = HashSet::new();
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sql_err)?;
    for name in rows {
        names.insert(name.map_err(sql_err)?);
    }
    drop(stmt);
    if names.contains(column) {
        return Ok(());
    }
    if !is_ident(table) || !is_ident(column) || !is_sql_type(decl) {
        return Err(case_err("refusing to alter case store schema"));
    }
    tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
        .map_err(sql_err)
}

fn is_ident(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn is_sql_type(text: &str) -> bool {
    matches!(text, "TEXT" | "INTEGER")
}

trait OptionalText {
    fn optional_text(self) -> Result<Option<String>, AliasterError>;
}

impl OptionalText for Result<String, rusqlite::Error> {
    fn optional_text(self) -> Result<Option<String>, AliasterError> {
        match self {
            Ok(value) => Ok(Some(value)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(err) => Err(sql_err(err)),
        }
    }
}

pub fn touch_now() -> String {
    utc_now()
}
