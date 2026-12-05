//! Python user_version 2 cases.db opened by the Rust store.

#[path = "common/mod.rs"]
mod support;

use aliaster_store::{
    BinaryBuild, CaseStore, OpenOptions, RollbackMode, RollbackOptions, StartupPurpose,
};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::time::Duration;
use support::{mode_of, python_ok, sample_build, sha256_file, user_version};

#[test]
fn python_v2_database_upgrades_in_place_and_python_fails_closed() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    let stdout = python_ok("seed_v2_cases.py", &[root]);
    assert_eq!(stdout.trim(), "seeded");

    let db = root.join("cases.db");
    let before = sha256_file(&db);
    assert_eq!(user_version(&db), 2);

    let store = open_verify(root);
    let backup = store.backup_dir().expect("pre-rust backup").to_path_buf();
    assert!(
        backup
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("pre-rust-")),
        "backup directory must be named pre-rust-<stamp>"
    );
    assert_eq!(mode_of(&backup), 0o700);
    assert_eq!(user_version(store.cases_path()), 3);
    assert_eq!(
        store
            .meta("workspace_compat_version")
            .expect("meta")
            .as_deref(),
        Some("1")
    );

    let backup_db = backup.join("cases.db");
    assert_eq!(sha256_file(&backup_db), before);
    assert_eq!(user_version(&backup_db), 2);
    for name in [
        "cases.db",
        "identities.yaml",
        ".env",
        "answers.json",
        ".aliaster-secrets.json",
        "bundle-manifest.json",
    ] {
        let path = backup.join(name);
        assert!(path.is_file(), "{name} is in the bundle");
        assert_eq!(mode_of(&path), 0o600, "{name} mode");
    }
    for name in [
        ".aliaster/state.json",
        ".aliaster/discovery.json",
        ".aliaster/mcp-registration.json",
        ".aliaster/cursor-mcp.json",
    ] {
        let path = backup.join(name);
        assert!(path.is_file(), "{name} is in the bundle");
        assert_eq!(mode_of(&path), 0o600, "{name} mode");
    }

    let mut expected: Value = serde_json::from_str(
        &fs::read_to_string(root.join("golden-manifest.json")).expect("manifest"),
    )
    .expect("manifest json");
    expected
        .as_object_mut()
        .expect("object")
        .remove("source_user_version");
    let actual = store.manifest().expect("rust manifest");
    let rendered = serde_json::to_string(&actual).expect("render");
    assert!(
        !rendered.contains("route+"),
        "manifest included a reverse-alias local part"
    );
    assert_eq!(actual, expected);

    drop(store);
    let python = python_ok("expect_schema_too_new.py", &[&db]);
    assert_eq!(python.trim(), "case_store_schema_too_new");
}

#[test]
fn row_preserving_rollback_keeps_post_cutover_rows() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    python_ok("seed_v2_cases.py", &[root]);
    let mut store = open_verify(root);
    store
        .insert_operation(&aliaster_store::NewOperation {
            request_id: "post-cutover-1".to_string(),
            case_id: "case-early".to_string(),
            kind: "send_mail".to_string(),
            state: "pending".to_string(),
            agent: "planner".to_string(),
            outbound_message_id: "out-post".to_string(),
            identity: None,
            identity_id: None,
            mailbox: None,
            mailbox_account: None,
            recipient: None,
            source_thread_id: None,
            subject: None,
            body: None,
            provider_message_id: None,
            provider_thread_id: None,
            service_message_id: None,
            service_thread_id: None,
            policy_decision: None,
            error_code: None,
            error_class: None,
        })
        .expect("insert");
    fs::write(
        root.join(".aliaster/state.json"),
        b"{\"gate\":\"changed\"}\n",
    )
    .expect("state");
    fs::write(
        root.join("identities.yaml"),
        b"identities:\n  - name: changed\n",
    )
    .expect("yaml");
    fs::write(root.join("answers.json"), b"{\"ready\":false}\n").expect("answers");

    let refused = store.rollback(RollbackMode::FullSnapshot, RollbackOptions::default());
    // rollback consumes the store. Re-open after a refused full snapshot.
    let message = refused
        .expect_err("full snapshot must be refused")
        .to_string();
    assert!(message.contains("full snapshot refused"));
    assert!(message.contains("use row-preserving rollback"));

    let store = open_business(root);
    let report = store
        .rollback(RollbackMode::PreserveRows, RollbackOptions::default())
        .expect("preserve rows");
    assert_eq!(report.user_version, 2);
    assert!(report.restored.iter().any(|name| name == "answers.json"));
    assert!(report
        .restored
        .iter()
        .any(|name| name == ".aliaster/state.json"));
    assert!(!report
        .restored
        .iter()
        .any(|name| name == "identities.yaml" || name == ".env"));
    assert_eq!(user_version(&report.post_rust_backup), 3);
    assert_eq!(
        fs::read_to_string(root.join(".aliaster/state.json")).expect("state"),
        "{\"gate\": \"open\"}\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("answers.json")).expect("answers"),
        "{\"ready\": true}\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("identities.yaml")).expect("yaml"),
        "identities:\n  - name: changed\n"
    );
    let db = root.join("cases.db");
    assert_eq!(user_version(&db), 2);
    assert!(
        !table_exists(&db, "transport_addresses"),
        "v3 table must be dropped"
    );
    assert!(!table_exists(&db, "workspace_meta"));
    let opened = python_ok("open_v2_ok.py", &[&db, Path::new("post-cutover-1")]);
    assert_eq!(
        opened.trim(),
        "opened-v2 cases=6 request=post-cutover-1 state=pending"
    );
}

#[test]
fn full_snapshot_restores_the_pre_cutover_database_when_nothing_advanced() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    python_ok("seed_v2_cases.py", &[root]);
    std::thread::sleep(Duration::from_millis(1100));
    let before = sha256_file(&root.join("cases.db"));
    let original_state = fs::read(root.join(".aliaster/state.json")).expect("state");
    fs::write(
        root.join(".aliaster/state.json"),
        b"{\"gate\":\"changed\"}\n",
    )
    .expect("mutate");
    // The mutation above happened before cutover only if we mutate after open.
    // Restore the original, open, then mutate so the bundle holds the original.
    fs::write(root.join(".aliaster/state.json"), &original_state).expect("restore fixture");
    let store = open_verify(root);
    fs::write(
        root.join(".aliaster/state.json"),
        b"{\"gate\":\"changed\"}\n",
    )
    .expect("mutate");
    let backup = store.backup_dir().expect("bundle").to_path_buf();
    fs::write(
        backup.join(".aliaster/cursor-mcp.json"),
        "{\"mcpServers\":{\"aliaster-bot\":{\"command\":\"/workspace/.venv/bin/aliaster-mcp\",\"args\":[]}}}\n",
    )
    .expect("bundle cursor");
    let probe = root.join("cursor-mcp-probe.json");
    fs::write(
        &probe,
        b"{\"mcpServers\":{\"other-bot\":{\"command\":\"other\"},\"aliaster-bot\":{\"command\":\"stale\"}}}\n",
    )
    .expect("global mcp");
    let report = store
        .rollback(
            RollbackMode::FullSnapshot,
            RollbackOptions {
                cursor_mcp_target: Some(probe.clone()),
            },
        )
        .expect("full snapshot");
    assert_eq!(report.user_version, 2);
    assert_eq!(sha256_file(&root.join("cases.db")), before);
    assert_eq!(
        fs::read(root.join(".aliaster/state.json")).expect("state"),
        original_state
    );
    assert!(probe.is_file(), "explicit cursor mcp target is written");
    assert_eq!(mode_of(&probe) & 0o077, 0);
    let merged: Value =
        serde_json::from_str(&fs::read_to_string(&probe).expect("probe")).expect("probe json");
    assert_eq!(
        merged
            .pointer("/mcpServers/other-bot/command")
            .and_then(Value::as_str),
        Some("other"),
        "other Cursor servers must survive rollback"
    );
    assert_ne!(
        merged
            .pointer("/mcpServers/aliaster-bot/command")
            .and_then(Value::as_str),
        Some("stale")
    );
    let opened = python_ok(
        "open_v2_ok.py",
        &[&root.join("cases.db"), Path::new("req-sent")],
    );
    assert_eq!(
        opened.trim(),
        "opened-v2 cases=6 request=req-sent state=sent"
    );
}

#[test]
fn rollback_merges_aliaster_into_the_global_mcp_file() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    python_ok("seed_v2_cases.py", &[root]);
    let store = open_verify(root);
    let backup = store.backup_dir().expect("bundle").to_path_buf();
    fs::write(
        backup.join(".aliaster/cursor-mcp.json"),
        "{\"mcpServers\":{\"aliaster-bot\":{\"command\":\"/workspace/.venv/bin/aliaster-mcp\"}}}\n",
    )
    .expect("bundle cursor");
    let global = root.join("home-mcp.json");
    let original = b"{not json\n";
    fs::write(&global, original).expect("global");
    let refused = store.rollback(
        RollbackMode::PreserveRows,
        RollbackOptions {
            cursor_mcp_target: Some(global.clone()),
        },
    );
    let message = refused.expect_err("invalid mcp json").to_string();
    assert!(message.contains("cursor mcp target is invalid"));
    assert_eq!(fs::read(&global).expect("unchanged"), original);
    assert_eq!(user_version(&root.join("cases.db")), 3);
}

fn open_verify(root: &Path) -> CaseStore {
    open_with(root, StartupPurpose::Verify)
}

fn open_business(root: &Path) -> CaseStore {
    open_with(root, StartupPurpose::Business)
}

fn open_with(root: &Path, purpose: StartupPurpose) -> CaseStore {
    let build: BinaryBuild = sample_build();
    CaseStore::open(OpenOptions::new(root, build).purpose(purpose)).expect("open store")
}

fn table_exists(path: &Path, table: &str) -> bool {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open");
    let found: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            rusqlite::params![table],
            |row| row.get(0),
        )
        .expect("count");
    found == 1
}
