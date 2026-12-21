//! Read-only opens do not take `workspace.lock` and do not write `cases.db`.

#[path = "common/mod.rs"]
mod support;

use aliaster_core::ErrorCode;
use aliaster_store::{CaseStore, LockState, OpenOptions, StartupPurpose, WorkspaceLock};
use rusqlite::OpenFlags;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use support::{helper_bin, mode_of, sample_build, user_version};

#[test]
fn probe_does_not_create_a_missing_lock_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert_eq!(
        WorkspaceLock::probe(dir.path()).expect("probe"),
        LockState::Free
    );
    assert!(!dir.path().join(".aliaster").exists());
}

#[test]
fn readonly_open_reads_while_another_process_holds_the_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut store = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Verify),
    )
    .expect("create");
    store.set_meta("readonly_canary", "1").expect("canary");
    assert_eq!(store.user_version().expect("version"), 3);
    drop(store);

    let db = dir.path().join("cases.db");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).expect("mode");
    fs::remove_file(WorkspaceLock::path(dir.path())).expect("remove lock");
    let untouched = CaseStore::open_readonly(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect("readonly without a lock file");
    assert!(untouched.is_read_only());
    assert_eq!(
        untouched.meta("readonly_canary").expect("meta").as_deref(),
        Some("1")
    );
    drop(untouched);
    assert!(
        !WorkspaceLock::path(dir.path()).exists(),
        "read-only open must not create workspace.lock"
    );

    // An idle connection matches the MCP server: it holds `cases.db` open
    // without a write transaction. The read-only open must still succeed.
    let idle = rusqlite::Connection::open(&db).expect("idle connection");
    let bytes = fs::read(&db).expect("bytes");
    let version = user_version(&db);
    let counts = table_counts(&db);
    let mode = mode_of(&db);
    let held = hold_lock(dir.path());

    let mut readonly = CaseStore::open_readonly(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect("readonly while locked");
    assert!(readonly.is_read_only());
    assert_eq!(readonly.user_version().expect("version"), version);
    assert_eq!(
        readonly.meta("readonly_canary").expect("meta").as_deref(),
        Some("1")
    );
    let write = readonly
        .set_meta("readonly_canary", "2")
        .expect_err("write");
    assert!(write.message.contains("read-only"));
    drop(readonly);

    let locked = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Business),
    )
    .expect_err("writer");
    assert_eq!(locked.code, ErrorCode::WorkspaceLocked);
    assert_eq!(locked.code.as_str(), "workspace_locked");
    assert!(locked.to_string().contains("ERROR [workspace_locked]"));

    assert_eq!(fs::read(&db).expect("bytes"), bytes);
    assert_eq!(user_version(&db), version);
    assert_eq!(table_counts(&db), counts);
    assert_eq!(mode_of(&db), mode);
    assert!(sidecars(dir.path()).is_empty());
    held.release();
    drop(idle);
}

#[test]
fn readonly_open_reads_a_wal_without_changing_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Verify),
    )
    .expect("create");
    drop(store);

    let db = dir.path().join("cases.db");
    let writer = rusqlite::Connection::open(&db).expect("writer");
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             INSERT INTO workspace_meta(key, value, updated_at)
             VALUES ('wal_marker', 'visible', '2026-01-01T00:00:00+00:00');",
        )
        .expect("wal insert");
    let version = user_version(&db);
    let counts = table_counts(&db);
    let main_before = fs::read(&db).expect("main");
    let wal = dir.path().join("cases.db-wal");
    let wal_before = fs::read(&wal).expect("wal");
    let held = hold_lock(dir.path());

    let readonly = CaseStore::open_readonly(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect("readonly wal");
    assert_eq!(readonly.user_version().expect("version"), version);
    assert_eq!(
        readonly.meta("wal_marker").expect("meta").as_deref(),
        Some("visible")
    );
    drop(readonly);

    let locked = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Business),
    )
    .expect_err("writer");
    assert_eq!(locked.code.as_str(), "workspace_locked");
    assert_eq!(fs::read(&db).expect("main"), main_before);
    assert_eq!(fs::read(&wal).expect("wal"), wal_before);
    assert_eq!(user_version(&db), version);
    assert_eq!(table_counts(&db), counts);
    held.release();
    drop(writer);
}

#[test]
fn readonly_open_does_not_create_or_migrate() {
    let missing = tempfile::tempdir().expect("tempdir");
    let err = CaseStore::open_readonly(
        OpenOptions::new(missing.path(), sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect_err("missing");
    assert!(err.message.contains("does not create"));
    assert!(!missing.path().join("cases.db").exists());

    let v2 = tempfile::tempdir().expect("tempdir");
    let db = v2.path().join("cases.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.pragma_update(None, "user_version", 2_i64)
        .expect("version");
    drop(conn);
    let bytes = fs::read(&db).expect("bytes");
    let err = CaseStore::open_readonly(
        OpenOptions::new(v2.path(), sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect_err("v2");
    assert_eq!(err.code.as_str(), "workspace_version_mismatch");
    assert_eq!(fs::read(&db).expect("bytes"), bytes);
    assert_eq!(user_version(&db), 2);
    assert!(!v2.path().join(".aliaster/backups").exists());
}

#[test]
fn readonly_open_accepts_an_apostrophe_in_the_path() {
    let parent = tempfile::tempdir().expect("tempdir");
    let root = parent.path().join("O'Brien");
    fs::create_dir(&root).expect("dir");
    let store =
        CaseStore::open(OpenOptions::new(&root, sample_build()).purpose(StartupPurpose::Verify))
            .expect("create");
    drop(store);
    let readonly = CaseStore::open_readonly(
        OpenOptions::new(&root, sample_build()).purpose(StartupPurpose::Doctor),
    )
    .expect("readonly");
    assert_eq!(readonly.user_version().expect("version"), 3);
}

struct HeldLock {
    child: std::process::Child,
}

impl HeldLock {
    fn release(mut self) {
        let mut stdin = self.child.stdin.take().expect("stdin");
        stdin.write_all(b"done\n").expect("write");
        drop(stdin);
        let status = self.child.wait().expect("wait");
        assert!(status.success());
    }
}

fn hold_lock(workspace: &Path) -> HeldLock {
    let bin = helper_bin("aliaster-store-lock-helper");
    let mut child = Command::new(bin)
        .arg(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read");
    assert_eq!(line, "locked\n");
    HeldLock { child }
}

fn table_counts(path: &Path) -> Vec<(String, i64)> {
    let conn = rusqlite::Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("count open");
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
             ORDER BY name",
        )
        .expect("prepare");
    let names: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("names")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows");
    drop(stmt);
    names
        .into_iter()
        .map(|name| {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })
                .expect("count");
            (name, count)
        })
        .collect()
}

fn sidecars(workspace: &Path) -> Vec<String> {
    ["cases.db-wal", "cases.db-shm", "cases.db-journal"]
        .into_iter()
        .filter(|name| workspace.join(name).exists())
        .map(|name| (*name).to_string())
        .collect()
}
