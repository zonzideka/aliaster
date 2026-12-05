//! `CaseStore`: one SQLite connection. Writers also hold the workspace flock.
//!
//! [`CaseStore::open`] takes the exclusive lock and may migrate. [`CaseStore::open_readonly`]
//! does not take the lock, opens SQLite with `mode=ro` (`immutable` left off so a
//! WAL still applies), and does not migrate or change file mode.

use crate::backup::create_pre_rust_bundle;
use crate::build::{BinaryBuild, StartupPurpose};
use crate::compat::{restamp_build, startup_check};
use crate::lock::WorkspaceLock;
use crate::outbox::{self, NewOperation};
use crate::records::{
    self, CaseWrite, IdentityStateRow, MailRefRow, OperationPatch, ReplyHop, StoreWrite,
    StoredCase, StoredOperation,
};
use crate::rollback::{self, RollbackMode, RollbackOptions, RollbackReport};
use crate::schema::{
    backfill_transport_addresses, configure, ensure_v2, ensure_v3_tables, integrity_ok,
    read_user_version, schema_too_new, set_user_version, stamp_cutover, CASES_SCHEMA_VERSION,
    PYTHON_SCHEMA_VERSION,
};
use crate::snapshot::manifest;
use crate::util::{case_err, create_empty_private, set_mode, sql_err, utc_now};
use aliaster_core::AliasterError;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub struct OpenOptions {
    pub workspace: PathBuf,
    pub cases_path: Option<PathBuf>,
    pub build: BinaryBuild,
    pub purpose: StartupPurpose,
    pub executable: Option<PathBuf>,
}

impl OpenOptions {
    pub fn new(workspace: impl Into<PathBuf>, build: BinaryBuild) -> Self {
        Self {
            workspace: workspace.into(),
            cases_path: None,
            build,
            purpose: StartupPurpose::Business,
            executable: None,
        }
    }

    pub fn purpose(mut self, purpose: StartupPurpose) -> Self {
        self.purpose = purpose;
        self
    }

    pub fn cases_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.cases_path = Some(path.into());
        self
    }

    pub fn executable(mut self, path: impl Into<PathBuf>) -> Self {
        self.executable = Some(path.into());
        self
    }
}

#[derive(Debug)]
pub struct CaseStore {
    conn: Connection,
    workspace: PathBuf,
    path: PathBuf,
    backup_dir: Option<PathBuf>,
    build: BinaryBuild,
    purpose: StartupPurpose,
    _lock: Option<WorkspaceLock>,
    read_only: bool,
}

impl CaseStore {
    pub fn open(options: OpenOptions) -> Result<Self, AliasterError> {
        let workspace = canonicalize_dir(&options.workspace)?;
        let path = match &options.cases_path {
            Some(path) => path.clone(),
            None => workspace.join("cases.db"),
        };
        let lock = WorkspaceLock::acquire(&workspace)?;
        let executable = options
            .executable
            .clone()
            .or_else(|| std::env::current_exe().ok())
            .unwrap_or_else(|| PathBuf::from("aliaster"));
        let created = !path.exists();
        if created {
            create_empty_private(&path)?;
        } else if std::fs::symlink_metadata(&path)
            .map_err(|_| case_err("cannot stat cases.db"))?
            .file_type()
            .is_symlink()
        {
            return Err(case_err("cases.db must not be a symlink"));
        }

        let now = utc_now();
        let mut backup_dir = None;
        if !created {
            let version = read_only_version(&path)?;
            if version > CASES_SCHEMA_VERSION {
                return Err(schema_too_new(version));
            }
            // Cutover is verify-only. Business and doctor must leave a v2 file
            // untouched so Python can still open it; startup_check then refuses
            // the unverified workspace.
            if version < CASES_SCHEMA_VERSION && options.purpose == StartupPurpose::Verify {
                checkpoint_wal(&path)?;
                let readable = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(sql_err)?;
                integrity_ok(&readable)?;
                drop(readable);
                let bundle = create_pre_rust_bundle(&workspace, &path, &now)?;
                backup_dir = Some(bundle.directory);
                let mut conn = open_rw(&path)?;
                migrate_to_v3(&mut conn, &options.build, &bundle.name, &now)?;
                let mut store = CaseStore {
                    conn,
                    workspace,
                    path,
                    backup_dir,
                    build: options.build.clone(),
                    purpose: options.purpose,
                    _lock: Some(lock),
                    read_only: false,
                };
                store.finish_open(&options, &executable, &now)?;
                return Ok(store);
            }
        }

        let mut conn = open_rw(&path)?;
        if created {
            migrate_fresh(&mut conn, &options.build, &now)?;
        } else if read_user_version(&conn)? >= CASES_SCHEMA_VERSION {
            backup_dir = existing_backup(&conn, &workspace)?;
        }
        let mut store = CaseStore {
            conn,
            workspace,
            path,
            backup_dir,
            build: options.build.clone(),
            purpose: options.purpose,
            _lock: Some(lock),
            read_only: false,
        };
        store.finish_open(&options, &executable, &now)?;
        Ok(store)
    }

    /// Open `cases.db` without `workspace.lock`.
    ///
    /// The connection is SQLite `mode=ro` with `immutable` omitted and
    /// `PRAGMA query_only` enabled. A missing database is an error. This path
    /// does not create the file, migrate it, restamp build metadata, or chmod it.
    pub fn open_readonly(options: OpenOptions) -> Result<Self, AliasterError> {
        let workspace = canonicalize_dir(&options.workspace)?;
        let path = match &options.cases_path {
            Some(path) => path.clone(),
            None => workspace.join("cases.db"),
        };
        if !path.exists() {
            return Err(case_err(
                "cases.db is missing; a read-only open does not create it",
            ));
        }
        let meta =
            std::fs::symlink_metadata(&path).map_err(|_| case_err("cannot stat cases.db"))?;
        if meta.file_type().is_symlink() {
            return Err(case_err("cases.db must not be a symlink"));
        }
        let executable = options
            .executable
            .clone()
            .or_else(|| std::env::current_exe().ok())
            .unwrap_or_else(|| PathBuf::from("aliaster"));
        let conn = open_ro(&path)?;
        let version = read_user_version(&conn)?;
        if version > CASES_SCHEMA_VERSION {
            return Err(schema_too_new(version));
        }
        let backup_dir = if version >= CASES_SCHEMA_VERSION {
            existing_backup(&conn, &workspace)?
        } else {
            None
        };
        let store = CaseStore {
            conn,
            workspace,
            path,
            backup_dir,
            build: options.build.clone(),
            purpose: options.purpose,
            _lock: None,
            read_only: true,
        };
        startup_check(
            &store.conn,
            &store.workspace,
            &executable,
            &options.build,
            options.purpose,
        )?;
        Ok(store)
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn require_writable(&self) -> Result<(), AliasterError> {
        if self.read_only {
            return Err(case_err("read-only case store does not accept writes"));
        }
        Ok(())
    }

    fn finish_open(
        &mut self,
        options: &OpenOptions,
        executable: &Path,
        now: &str,
    ) -> Result<(), AliasterError> {
        startup_check(
            &self.conn,
            &self.workspace,
            executable,
            &options.build,
            options.purpose,
        )?;
        if options.purpose == StartupPurpose::Verify
            && read_user_version(&self.conn)? == CASES_SCHEMA_VERSION
        {
            let pinned = crate::schema::meta_value(&self.conn, "verified_binary_build_id")?
                .unwrap_or_default();
            if pinned != options.build.build_id {
                let tx = self
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(sql_err)?;
                restamp_build(&tx, &options.build, now)?;
                tx.commit().map_err(sql_err)?;
            }
        }
        set_mode(&self.path, 0o600)?;
        Ok(())
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn cases_path(&self) -> &Path {
        &self.path
    }

    pub fn backup_dir(&self) -> Option<&Path> {
        self.backup_dir.as_deref()
    }

    pub fn purpose(&self) -> StartupPurpose {
        self.purpose
    }

    pub fn build_id(&self) -> &str {
        &self.build.build_id
    }

    pub fn user_version(&self) -> Result<u32, AliasterError> {
        read_user_version(&self.conn)
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>, AliasterError> {
        crate::schema::meta_value(&self.conn, key)
    }

    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<(), AliasterError> {
        self.require_writable()?;
        if key.is_empty()
            || !key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return Err(case_err("workspace meta key is invalid"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        crate::schema::upsert_meta(&tx, key, value, &utc_now())?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn manifest(&self) -> Result<Value, AliasterError> {
        manifest(&self.conn)
    }

    pub fn insert_operation(&mut self, op: &NewOperation) -> Result<(), AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        outbox::insert_operation(&tx, op)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn operation_state(&self, request_id: &str) -> Result<Option<String>, AliasterError> {
        outbox::operation_state(&self.conn, request_id)
    }

    /// `BEGIN IMMEDIATE` for one local state change. The closure must not
    /// perform network I/O; the engine commits before it calls a facade.
    pub fn immediate<T>(
        &mut self,
        body: impl FnOnce(&mut StoreWrite<'_>) -> Result<T, AliasterError>,
    ) -> Result<T, AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let mut write = StoreWrite::new(tx);
        let value = body(&mut write)?;
        write.commit()?;
        Ok(value)
    }

    pub fn get_operation(
        &self,
        request_id: &str,
    ) -> Result<Option<StoredOperation>, AliasterError> {
        records::fetch_operation(&self.conn, request_id)
    }

    pub fn list_operations(&self) -> Result<Vec<StoredOperation>, AliasterError> {
        records::list_operations(&self.conn)
    }

    pub fn get_case(&self, case_id: &str) -> Result<Option<StoredCase>, AliasterError> {
        records::fetch_case(&self.conn, case_id)
    }

    /// Reverse-alias hops for a provider thread, or for one case id.
    ///
    /// The hop plaintext stays inside [`ReplyHop`] and is not an agent field.
    pub fn reply_hops(
        &self,
        thread_id: &str,
        case_id: Option<&str>,
    ) -> Result<Vec<ReplyHop>, AliasterError> {
        records::reply_hops(&self.conn, thread_id, case_id)
    }

    pub fn list_identity_states(&self) -> Result<Vec<IdentityStateRow>, AliasterError> {
        records::list_identity_states(&self.conn)
    }

    pub fn quota_used(&self, agent: &str, utc_date: &str) -> Result<i64, AliasterError> {
        records::quota_used(&self.conn, agent, utc_date)
    }

    pub fn known_provider_threads(&self, identity_id: &str) -> Result<Vec<String>, AliasterError> {
        records::known_provider_threads(&self.conn, identity_id)
    }

    pub fn transport_domains(&self) -> Result<Vec<String>, AliasterError> {
        records::transport_domains(&self.conn)
    }

    pub fn transport_digests(&self) -> Result<Vec<[u8; 32]>, AliasterError> {
        records::transport_digests(&self.conn)
    }

    pub fn resolve_ref(&self, service_ref: &str) -> Result<MailRefRow, AliasterError> {
        records::require_ref(&self.conn, service_ref)
    }

    pub fn transition_details(
        &mut self,
        request_id: &str,
        patch: &OperationPatch,
    ) -> Result<StoredOperation, AliasterError> {
        self.immediate(|tx| tx.transition(request_id, patch))
    }

    pub fn upsert_case(&mut self, write: &CaseWrite<'_>) -> Result<(), AliasterError> {
        self.immediate(|tx| tx.upsert_case(write))
    }

    pub fn claim_operation(
        &mut self,
        request_id: &str,
        from_state: &str,
        to_state: &str,
    ) -> Result<Option<String>, AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let claimed = outbox::claim_operation(&tx, request_id, from_state, to_state)?;
        tx.commit().map_err(sql_err)?;
        Ok(claimed)
    }

    pub fn transition_operation(
        &mut self,
        request_id: &str,
        to_state: &str,
    ) -> Result<(), AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        outbox::transition_operation(&tx, request_id, to_state)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn record_case_event(
        &mut self,
        case_id: &str,
        event_type: &str,
        agent: &str,
        reason: Option<&str>,
    ) -> Result<(), AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        outbox::record_case_event(&tx, case_id, event_type, agent, None, None, reason)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn attempt_version(&self, case_id: &str, request_id: &str) -> Result<i64, AliasterError> {
        outbox::attempt_version(&self.conn, case_id, request_id)
    }

    pub fn record_unfound(
        &mut self,
        request_id: &str,
        attempt: i64,
        actor: &str,
    ) -> Result<(), AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        outbox::record_unfound(&tx, request_id, attempt, actor)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn consume_unfound_and_claim(
        &mut self,
        request_id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<(), AliasterError> {
        self.require_writable()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        outbox::consume_unfound_and_claim(&tx, request_id, actor, reason)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    pub fn rollback(
        mut self,
        mode: RollbackMode,
        options: RollbackOptions,
    ) -> Result<RollbackReport, AliasterError> {
        self.require_writable()?;
        let bundle = rollback::bundle_dir(&self.conn, &self.workspace)?;
        if mode == RollbackMode::FullSnapshot {
            rollback::ensure_full_snapshot_allowed(&self.conn)?;
        }
        let reproof_required = mode == RollbackMode::PreserveRows
            && rollback::proofs_mutated(&self.conn, &bundle, &self.workspace)?;
        let workspace = self.workspace.clone();
        // Merge the global Cursor file before any database change. A bad
        // target must not downgrade cases.db or replace other MCP servers.
        let mut cursor_restored = false;
        if let Some(target) = &options.cursor_mcp_target {
            cursor_restored = rollback::merge_cursor_mcp_target(&bundle, target)?;
        }
        let post = rollback::write_post_rust_backup(&self.conn, &self.workspace)?;
        match mode {
            RollbackMode::PreserveRows => {
                rollback::downgrade_in_place(&mut self.conn)?;
                let mut restored = rollback::restore_preserve_files(&bundle, &self.workspace)?;
                if cursor_restored {
                    restored.push("cursor-mcp-target".to_string());
                }
                let user_version = read_user_version(&self.conn)?;
                Ok(RollbackReport {
                    user_version,
                    post_rust_backup: post,
                    restored,
                    reproof_required,
                    workspace,
                })
            }
            RollbackMode::FullSnapshot => {
                let path = self.path.clone();
                drop(self.conn);
                let mut restored = rollback::restore_full_snapshot(&bundle, &workspace, &path)?;
                if cursor_restored {
                    restored.push("cursor-mcp-target".to_string());
                }
                let check = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(sql_err)?;
                let user_version = read_user_version(&check)?;
                if user_version != PYTHON_SCHEMA_VERSION {
                    return Err(case_err("restored cases.db is not user_version 2"));
                }
                Ok(RollbackReport {
                    user_version,
                    post_rust_backup: post,
                    restored,
                    reproof_required: false,
                    workspace,
                })
            }
        }
    }
}

fn finish_transaction_schema(
    conn: &mut Connection,
    build: &BinaryBuild,
    backup_name: Option<&str>,
    now: &str,
) -> Result<(), AliasterError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_err)?;
    ensure_v2(&tx)?;
    ensure_v3_tables(&tx)?;
    backfill_transport_addresses(&tx, now)?;
    stamp_cutover(&tx, build, backup_name, now)?;
    set_user_version(&tx, CASES_SCHEMA_VERSION)?;
    tx.commit().map_err(sql_err)?;
    Ok(())
}

fn migrate_to_v3(
    conn: &mut Connection,
    build: &BinaryBuild,
    backup_name: &str,
    now: &str,
) -> Result<(), AliasterError> {
    finish_transaction_schema(conn, build, Some(backup_name), now)
}

fn migrate_fresh(
    conn: &mut Connection,
    build: &BinaryBuild,
    now: &str,
) -> Result<(), AliasterError> {
    finish_transaction_schema(conn, build, None, now)
}

/// Fold committed WAL frames into the main database before the byte copy.
/// A DELETE-journal database is unchanged. Copying only `cases.db` while a
/// WAL still holds committed pages would make the pre-rust bundle older than
/// the database verify just checked.
fn checkpoint_wal(path: &Path) -> Result<(), AliasterError> {
    let conn = Connection::open(path).map_err(sql_err)?;
    configure(&conn)?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .map_err(sql_err)?;
    Ok(())
}

fn open_rw(path: &Path) -> Result<Connection, AliasterError> {
    let conn = Connection::open(path).map_err(sql_err)?;
    configure(&conn)?;
    Ok(conn)
}

/// `file:` URI with `mode=ro`. `immutable` is omitted so a WAL is still read.
fn open_ro(path: &Path) -> Result<Connection, AliasterError> {
    let uri = sqlite_readonly_uri(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(uri, flags).map_err(sql_err)?;
    configure(&conn)?;
    conn.pragma_update(None, "query_only", 1_i64)
        .map_err(sql_err)?;
    Ok(conn)
}

fn sqlite_readonly_uri(path: &Path) -> Result<String, AliasterError> {
    let absolute = path
        .canonicalize()
        .map_err(|_| case_err("cannot resolve cases.db"))?;
    let text = absolute
        .to_str()
        .ok_or_else(|| case_err("cases.db path is not utf-8"))?;
    let mut uri = String::from("file:");
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                uri.push(char::from(byte));
            }
            _ => {
                uri.push('%');
                uri.push(hex_digit(byte >> 4));
                uri.push(hex_digit(byte & 0x0f));
            }
        }
    }
    uri.push_str("?mode=ro");
    debug_assert!(
        !query_sets_immutable(uri.split_once('?').map(|(_, query)| query).unwrap_or("")),
        "read-only URI must not set immutable: {uri}"
    );
    Ok(uri)
}

/// True when a URI query names `immutable`, ignoring the filesystem path.
fn query_sets_immutable(query: &str) -> bool {
    query.split('&').any(|param| {
        let name = param.split_once('=').map(|(name, _)| name).unwrap_or(param);
        name == "immutable"
    })
}

fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789ABCDEF"[nibble as usize])
}

fn read_only_version(path: &Path) -> Result<u32, AliasterError> {
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql_err)?;
    read_user_version(&conn)
}

fn existing_backup(conn: &Connection, workspace: &Path) -> Result<Option<PathBuf>, AliasterError> {
    let Some(name) = crate::schema::meta_value(conn, "pre_rust_backup")? else {
        return Ok(None);
    };
    if !crate::backup::is_safe_relative(&name) {
        return Err(case_err("pre-rust backup name is invalid"));
    }
    Ok(Some(workspace.join(".aliaster").join("backups").join(name)))
}

fn canonicalize_dir(path: &Path) -> Result<PathBuf, AliasterError> {
    if !path.is_dir() {
        return Err(case_err("workspace directory is missing"));
    }
    path.canonicalize()
        .map_err(|_| case_err("cannot resolve workspace directory"))
}

#[cfg(test)]
mod tests {
    use super::sqlite_readonly_uri;
    use std::fs;

    #[test]
    fn readonly_uri_uses_mode_ro_and_leaves_immutable_off() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("O'Brien files");
        fs::create_dir(&nested).expect("dir");
        let db = nested.join("cases.db");
        fs::write(&db, b"not a database").expect("file");
        let uri = sqlite_readonly_uri(&db).expect("uri");
        assert!(uri.starts_with("file:"), "{uri}");
        assert!(uri.ends_with("?mode=ro"), "{uri}");
        assert!(uri.contains("%27"), "{uri}");
        assert!(uri.contains("%20"), "{uri}");
        let (_, query) = uri.split_once('?').expect("query");
        assert!(!super::query_sets_immutable(query), "{uri}");
    }

    #[test]
    fn readonly_uri_ignores_immutable_in_the_filesystem_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("immutable-workspace");
        fs::create_dir(&nested).expect("dir");
        let db = nested.join("cases.db");
        fs::write(&db, b"not a database").expect("file");
        let uri = sqlite_readonly_uri(&db).expect("uri");
        let (path, query) = uri.split_once('?').expect("query");
        assert!(path.contains("immutable-workspace"), "{uri}");
        assert_eq!(query, "mode=ro");
        assert!(!super::query_sets_immutable(query), "{uri}");
    }
}
