//! Startup self-check. A compat or build-pin mismatch exits 2.

#[path = "common/mod.rs"]
mod support;

use aliaster_store::{BinaryBuild, CaseStore, OpenOptions, StartupPurpose};
use std::path::Path;
use std::process::Command;
use support::{helper_bin, sample_build};

const SHA_A: &str = "274c44c000000000000000000000000000000000";
const SHA_B: &str = "f0c45b2000000000000000000000000000000000";
const DIRTY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STAMP: &str = "2026-12-01T10:00:00Z";

#[test]
fn compat_and_build_pin_mismatches_exit_2() {
    // (a) A higher workspace_compat_version with the same build id.
    let higher = fresh();
    let build = build_id("1.0.0", SHA_A, "");
    with_store(higher.path(), &build, |store| {
        store
            .set_meta("workspace_compat_version", "2")
            .expect("compat");
    });
    let (code, err) = run_check(higher.path(), &build.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("workspace_version_mismatch"));
    assert!(err.contains("workspace_compat_version"));

    // (b) Same semver, different git SHA.
    let shas = fresh();
    let pinned = build_id("1.0.0", SHA_A, "");
    with_store(shas.path(), &pinned, |_| {});
    let other = build_id("1.0.0", SHA_B, "");
    let (code, err) = run_check(shas.path(), &other.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("workspace_version_mismatch"));
    assert!(err.contains(SHA_A));
    assert!(err.contains(SHA_B));

    // (c) Divergent commits that share a commit timestamp still mismatch.
    let stamps = fresh();
    let left = build_id("1.0.0", SHA_A, "");
    with_store(stamps.path(), &left, |store| {
        store
            .set_meta("written_by_build_timestamp", STAMP)
            .expect("stamp");
        store.set_meta("verified_at", STAMP).expect("verified");
        assert_eq!(
            store
                .meta("written_by_build_timestamp")
                .expect("meta")
                .as_deref(),
            Some(STAMP)
        );
    });
    let right = build_id("1.0.0", SHA_B, "");
    assert_eq!(left.build_timestamp, right.build_timestamp);
    assert_ne!(left.build_id, right.build_id);
    let (code, err) = run_check(stamps.path(), &right.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("workspace_version_mismatch"));
    assert!(err.contains(&left.build_id));
    assert!(err.contains(&right.build_id));

    // (d) Dirty and clean build ids are different pins, in both directions.
    let clean_to_dirty = fresh();
    let clean = build_id("1.0.0", SHA_A, "");
    with_store(clean_to_dirty.path(), &clean, |_| {});
    let dirty = build_id("1.0.0", SHA_A, &format!("+dirty.{DIRTY}"));
    let (code, err) = run_check(clean_to_dirty.path(), &dirty.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("+dirty."));

    let dirty_to_clean = fresh();
    with_store(dirty_to_clean.path(), &dirty, |_| {});
    let (code, err) = run_check(dirty_to_clean.path(), &clean.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("workspace_version_mismatch"));
    assert!(err.contains("+dirty."));
}

#[test]
fn verify_restamps_then_business_accepts_the_new_pin() {
    let dir = fresh();
    let first = build_id("1.0.0", SHA_A, "");
    with_store(dir.path(), &first, |_| {});
    let second = build_id("1.0.0", SHA_B, "");
    let (code, err) = run_check(dir.path(), &second.build_id, 1, "verify");
    assert_eq!(code, 0, "{err}");
    let (code, err) = run_check(dir.path(), &second.build_id, 1, "business");
    assert_eq!(code, 0, "{err}");
    let (code, err) = run_check(dir.path(), &first.build_id, 1, "doctor");
    assert_eq!(code, 0, "{err}");
    let (code, err) = run_check(dir.path(), &first.build_id, 1, "business");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("workspace_version_mismatch"));
}

#[test]
fn newer_user_version_fails_closed_without_a_backup() {
    let dir = fresh();
    let db = dir.path().join("cases.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.pragma_update(None, "user_version", 4_i64)
        .expect("version");
    drop(conn);
    let err = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Business),
    )
    .expect_err("too new");
    assert_eq!(err.code.as_str(), "case_store_schema_too_new");
    assert_eq!(err.code.process_exit_code(), 1);
    assert!(!dir.path().join(".aliaster/backups").exists());
    let build = sample_build();
    let (code, err_text) = run_check(dir.path(), &build.build_id, 1, "business");
    assert_eq!(code, 1, "{err_text}");
    assert!(err_text.contains("newer than"));
}

#[test]
fn business_and_doctor_do_not_cut_over_a_v2_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cases.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.pragma_update(None, "user_version", 2_i64)
        .expect("version");
    drop(conn);
    for purpose in [StartupPurpose::Business, StartupPurpose::Doctor] {
        let err = CaseStore::open(OpenOptions::new(dir.path(), sample_build()).purpose(purpose))
            .expect_err("v2 is not verified");
        assert_eq!(err.code.as_str(), "workspace_version_mismatch");
        assert_eq!(err.code.process_exit_code(), 2);
    }
    let version: i64 =
        rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("reopen")
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("version");
    assert_eq!(version, 2);
    assert!(!dir.path().join(".aliaster/backups").exists());
}

#[test]
fn verify_backup_includes_rows_that_were_only_in_the_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("cases.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA wal_autocheckpoint=0;
         PRAGMA user_version=2;
         CREATE TABLE marker(id INTEGER PRIMARY KEY);
         INSERT INTO marker(id) VALUES (9);",
    )
    .expect("seed wal");
    let main_only = dir.path().join("main-only.db");
    std::fs::copy(&db, &main_only).expect("copy main file");
    let before = rusqlite::Connection::open(&main_only)
        .expect("open copy")
        .query_row("SELECT id FROM marker", [], |row| row.get::<_, i64>(0));
    assert!(
        before.is_err(),
        "the committed row must still live only in the wal"
    );
    let store = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Verify),
    )
    .expect("verify");
    let backup = store.backup_dir().expect("bundle").join("cases.db");
    let found: i64 =
        rusqlite::Connection::open_with_flags(&backup, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("backup")
            .query_row("SELECT id FROM marker", [], |row| row.get(0))
            .expect("marker row survived the backup");
    assert_eq!(found, 9);
    drop(conn);
}

#[test]
fn rollback_accepts_an_apostrophe_in_the_workspace_path() {
    let parent = tempfile::tempdir().expect("tempdir");
    let root = parent.path().join("O'Brien");
    std::fs::create_dir(&root).expect("dir");
    let db = root.join("cases.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.pragma_update(None, "user_version", 2_i64)
        .expect("version");
    drop(conn);
    let store =
        CaseStore::open(OpenOptions::new(&root, sample_build()).purpose(StartupPurpose::Verify))
            .expect("verify");
    let report = store
        .rollback(
            aliaster_store::RollbackMode::PreserveRows,
            aliaster_store::RollbackOptions::default(),
        )
        .expect("rollback");
    assert_eq!(report.user_version, 2);
    assert!(report.post_rust_backup.is_file());
}

fn fresh() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Verify),
    )
    .expect("fresh store");
    drop(store);
    dir
}

fn with_store(root: &Path, build: &BinaryBuild, body: impl FnOnce(&mut aliaster_store::CaseStore)) {
    let mut store =
        CaseStore::open(OpenOptions::new(root, build.clone()).purpose(StartupPurpose::Doctor))
            .expect("doctor open");
    store
        .set_meta("verified_binary_build_id", &build.build_id)
        .expect("pin");
    store
        .set_meta("written_by_version", &build.version)
        .expect("version");
    store
        .set_meta("written_by_git_sha", &build.git_sha)
        .expect("sha");
    store
        .set_meta("workspace_compat_version", "1")
        .expect("compat");
    body(&mut store);
}

fn build_id(version: &str, sha: &str, dirty: &str) -> BinaryBuild {
    BinaryBuild::compose(version, sha, dirty, STAMP, 1)
}

fn run_check(workspace: &Path, build_id: &str, compat: u32, purpose: &str) -> (i32, String) {
    let bin = helper_bin("aliaster-store-check");
    let output = Command::new(bin)
        .args([
            workspace.to_str().expect("utf-8"),
            build_id,
            &compat.to_string(),
            purpose,
        ])
        .output()
        .expect("spawn check");
    let err = String::from_utf8_lossy(&output.stderr).to_string();
    (output.status.code().unwrap_or(127), err)
}
