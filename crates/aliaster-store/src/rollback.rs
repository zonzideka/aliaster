//! In-place v3 → v2 downgrade.
//!
//! The default mode keeps every `operations` and `cases` row, drops only the
//! v3 tables, and restores Python gate files from the pre-rust bundle.
//! `--full-snapshot` is allowed only when `pre_cutover_outbox_digest` is
//! unchanged and no operation was created or advanced after `cutover_timestamp`.

use crate::backup::{is_safe_relative, read_manifest};
use crate::schema::{meta_value, pre_cutover_outbox_digest, read_user_version, set_user_version};
use crate::util::{backup_stamp, case_err, set_mode, utc_now, write_private};
use aliaster_core::{AliasterError, ErrorCode};
use rusqlite::{Connection, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};

const PRESERVE_FILES: &[&str] = &[
    "answers.json",
    ".aliaster/state.json",
    ".aliaster/discovery.json",
    ".aliaster/mcp-registration.json",
    ".aliaster/cursor-mcp.json",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackMode {
    PreserveRows,
    FullSnapshot,
}

#[derive(Debug, Clone, Default)]
pub struct RollbackOptions {
    /// When set, the backed-up `.aliaster/cursor-mcp.json` is also copied here.
    /// The library does not write `~/.cursor/mcp.json` on its own.
    pub cursor_mcp_target: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    pub user_version: u32,
    pub post_rust_backup: PathBuf,
    pub restored: Vec<String>,
    /// Config, credentials, or identity lifecycle audits differ from the
    /// pre-rust bundle. The caller prints the Python re-gate commands.
    pub reproof_required: bool,
    pub workspace: PathBuf,
}

pub(crate) fn bundle_dir(conn: &Connection, workspace: &Path) -> Result<PathBuf, AliasterError> {
    let version = read_user_version(conn)?;
    if version != crate::schema::CASES_SCHEMA_VERSION {
        return Err(case_err("rollback requires cases.db user_version 3"));
    }
    let backup_name = meta_value(conn, "pre_rust_backup")?
        .ok_or_else(|| case_err("pre-rust backup bundle is missing"))?;
    if !is_safe_relative(&backup_name) {
        return Err(case_err("pre-rust backup name is invalid"));
    }
    let bundle = workspace
        .join(".aliaster")
        .join("backups")
        .join(&backup_name);
    if !bundle.is_dir() {
        return Err(case_err("pre-rust backup bundle is missing"));
    }
    Ok(bundle)
}

pub(crate) fn write_post_rust_backup(
    conn: &Connection,
    workspace: &Path,
) -> Result<PathBuf, AliasterError> {
    let path = post_rust_path(workspace)?;
    vacuum_into(conn, &path)?;
    Ok(path)
}

pub(crate) fn restore_preserve_files(
    bundle: &Path,
    workspace: &Path,
) -> Result<Vec<String>, AliasterError> {
    restore_named(bundle, workspace, PRESERVE_FILES)
}

pub(crate) fn restore_full_snapshot(
    bundle: &Path,
    workspace: &Path,
    cases_path: &Path,
) -> Result<Vec<String>, AliasterError> {
    let names = read_manifest(bundle)?;
    drop_connection_side_files(cases_path);
    restore_all(bundle, workspace, cases_path, &names)?;
    Ok(names)
}

/// Merge `aliaster-bot` into an existing Cursor `mcp.json`.
///
/// Other servers in the target stay in place. A missing target is created.
/// Invalid JSON is left untouched and the rollback does not continue.
pub(crate) fn merge_cursor_mcp_target(bundle: &Path, target: &Path) -> Result<bool, AliasterError> {
    let src = bundle.join(".aliaster/cursor-mcp.json");
    if !src.is_file() {
        return Ok(false);
    }
    let incoming: serde_json::Value =
        serde_json::from_slice(&fs::read(&src).map_err(|_| case_err("cannot read backup file"))?)
            .map_err(|_| case_err("cursor mcp registration is invalid"))?;
    let Some(server) = incoming
        .pointer("/mcpServers/aliaster-bot")
        .and_then(serde_json::Value::as_object)
        .cloned()
    else {
        // A pre-rust bundle may have an empty registration. Leave the
        // operator's global file alone instead of replacing it.
        return Ok(false);
    };

    let mut existing = if target.is_file() {
        if fs::symlink_metadata(target)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(case_err("cannot replace symlink"));
        }
        let parsed: serde_json::Value = serde_json::from_slice(
            &fs::read(target).map_err(|_| case_err("cannot read cursor mcp target"))?,
        )
        .map_err(|_| case_err("cursor mcp target is invalid"))?;
        match parsed {
            serde_json::Value::Object(map) => map,
            _ => return Err(case_err("cursor mcp target is invalid")),
        }
    } else {
        serde_json::Map::new()
    };
    let servers = existing
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    let Some(servers) = servers.as_object_mut() else {
        return Err(case_err("cursor mcp target is invalid"));
    };
    servers.insert(
        "aliaster-bot".to_string(),
        serde_json::Value::Object(server),
    );
    let mut rendered = serde_json::to_vec_pretty(&serde_json::Value::Object(existing))
        .map_err(|_| case_err("cannot write cursor mcp target"))?;
    rendered.push(b'\n');
    if let Some(parent) = target.parent() {
        crate::util::ensure_dir(parent, 0o700)?;
    }
    write_private(target, &rendered)?;
    Ok(true)
}

pub(crate) fn ensure_full_snapshot_allowed(conn: &Connection) -> Result<(), AliasterError> {
    let cutover = meta_value(conn, "cutover_timestamp")?.unwrap_or_default();
    let expected = meta_value(conn, "pre_cutover_outbox_digest")?.unwrap_or_default();
    let advanced: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM operations
             WHERE COALESCE(created_at, '') >= ?1 OR COALESCE(updated_at, '') >= ?1",
            rusqlite::params![cutover],
            |row| row.get(0),
        )
        .map_err(crate::util::sql_err)?;
    let actual = pre_cutover_outbox_digest(conn)?;
    if expected.is_empty() || actual != expected {
        return Err(AliasterError::new(
            ErrorCode::CaseError,
            "full snapshot refused because pre_cutover_outbox_digest changed; use row-preserving rollback",
        ));
    }
    if advanced != 0 {
        return Err(AliasterError::new(
            ErrorCode::CaseError,
            "full snapshot refused because operations advanced after cutover; use row-preserving rollback",
        ));
    }
    Ok(())
}

/// True when identities, dotenv, the secret declaration, or identity lifecycle
/// audits differ from the pre-rust bundle. Gate JSON is restored separately.
pub(crate) fn proofs_mutated(
    conn: &Connection,
    bundle: &Path,
    workspace: &Path,
) -> Result<bool, AliasterError> {
    for name in ["identities.yaml", ".env", ".aliaster-secrets.json"] {
        if file_bytes_differ(&workspace.join(name), &bundle.join(name))? {
            return Ok(true);
        }
    }
    let backup_db = bundle.join("cases.db");
    if !backup_db.is_file() {
        return Ok(true);
    }
    let backup =
        Connection::open_with_flags(&backup_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(crate::util::sql_err)?;
    Ok(identity_event_count(conn)? != identity_event_count(&backup)?)
}

pub(crate) fn downgrade_in_place(conn: &mut Connection) -> Result<(), AliasterError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(crate::util::sql_err)?;
    tx.execute_batch(
        "DROP TABLE IF EXISTS transport_addresses;
         DROP TABLE IF EXISTS workspace_meta;",
    )
    .map_err(crate::util::sql_err)?;
    set_user_version(&tx, crate::schema::PYTHON_SCHEMA_VERSION)?;
    tx.commit().map_err(crate::util::sql_err)?;
    Ok(())
}

fn vacuum_into(conn: &Connection, dest: &Path) -> Result<(), AliasterError> {
    if dest.exists() {
        return Err(case_err("post-rust backup already exists"));
    }
    let text = dest
        .to_str()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| case_err("post-rust backup path is not valid utf-8"))?;
    // SQLite accepts a bound filename for VACUUM INTO. Apostrophes in a
    // workspace path stay data, not SQL syntax.
    conn.execute("VACUUM INTO ?1", rusqlite::params![text])
        .map_err(crate::util::sql_err)?;
    set_mode(dest, 0o600)
}

fn post_rust_path(workspace: &Path) -> Result<PathBuf, AliasterError> {
    let backups = workspace.join(".aliaster").join("backups");
    crate::util::ensure_dir(&backups, 0o700)?;
    let stamp = backup_stamp(&utc_now());
    let mut path = backups.join(format!("post-rust-{stamp}.db"));
    let mut suffix = 2_u32;
    while path.exists() {
        path = backups.join(format!("post-rust-{stamp}-{suffix}.db"));
        suffix += 1;
    }
    Ok(path)
}

fn restore_named(
    bundle: &Path,
    workspace: &Path,
    names: &[&str],
) -> Result<Vec<String>, AliasterError> {
    let mut restored = Vec::new();
    for name in names {
        let src = bundle.join(name);
        if !src.is_file() {
            continue;
        }
        let dest = workspace.join(name);
        replace_file(&src, &dest)?;
        restored.push((*name).to_string());
    }
    Ok(restored)
}

fn restore_all(
    bundle: &Path,
    workspace: &Path,
    cases_path: &Path,
    names: &[String],
) -> Result<(), AliasterError> {
    for name in names {
        if !is_safe_relative(name) {
            return Err(case_err("pre-rust backup manifest path is invalid"));
        }
        let src = bundle.join(name);
        let dest = if name == "cases.db" {
            cases_path.to_path_buf()
        } else {
            workspace.join(name)
        };
        replace_file(&src, &dest)?;
    }
    Ok(())
}

fn replace_file(src: &Path, dest: &Path) -> Result<(), AliasterError> {
    if let Some(parent) = dest.parent() {
        crate::util::ensure_dir(parent, 0o700)?;
    }
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            fs::remove_file(dest).map_err(|_| case_err("cannot replace symlink"))?;
        }
    }
    let bytes = fs::read(src).map_err(|_| case_err("cannot read backup file"))?;
    write_private(dest, &bytes)?;
    Ok(())
}

fn file_bytes_differ(live: &Path, backed_up: &Path) -> Result<bool, AliasterError> {
    match (live.is_file(), backed_up.is_file()) {
        (false, false) => Ok(false),
        (true, true) => {
            let left = fs::read(live).map_err(|_| case_err("cannot read workspace file"))?;
            let right = fs::read(backed_up).map_err(|_| case_err("cannot read backup file"))?;
            Ok(left != right)
        }
        _ => Ok(true),
    }
}

fn identity_event_count(conn: &Connection) -> Result<i64, AliasterError> {
    let present: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'identity_events'",
            [],
            |row| row.get(0),
        )
        .map_err(crate::util::sql_err)?;
    if present == 0 {
        return Ok(0);
    }
    conn.query_row("SELECT COUNT(*) FROM identity_events", [], |row| row.get(0))
        .map_err(crate::util::sql_err)
}

fn drop_connection_side_files(cases_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut name = cases_path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = fs::remove_file(PathBuf::from(name));
    }
}
