//! Linux `flock` on a second descriptor conflicts in the same process.
//! A `CaseStore` already holds `workspace.lock`, so secret access takes only
//! `.aliaster-secrets.lock`.

use aliaster_secrets::{SecretLocks, SecretsFileLock};
use aliaster_store::{CaseStore, OpenOptions, StartupPurpose};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn case_store_and_secrets_file_lock_compose_in_one_process() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = CaseStore::open(
        OpenOptions::new(
            dir.path(),
            aliaster_store::BinaryBuild::compose(
                "1.0.0",
                "274c44c000000000000000000000000000000000",
                "",
                "2026-12-01T10:00:00Z",
                1,
            ),
        )
        .purpose(StartupPurpose::Verify),
    )
    .expect("store");
    let secrets = SecretsFileLock::acquire(dir.path()).expect("secrets lock beside the store");
    let err = SecretLocks::acquire(dir.path()).expect_err("second workspace lock");
    assert_eq!(err.code.as_str(), "workspace_locked");
    drop(secrets);
    drop(store);

    let bin = helper_bin("aliaster-secrets-lock-helper");
    let mut child = Command::new(bin)
        .arg(dir.path())
        .arg("secrets")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read");
    assert_eq!(line, "locked\n");
    let err = SecretsFileLock::acquire(dir.path()).expect_err("busy");
    assert!(err.to_string().contains("SECRET_BACKEND_BUSY"));
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(b"done\n").expect("write");
    drop(stdin);
    assert!(child.wait().expect("wait").success());
}

fn helper_bin(name: &str) -> std::path::PathBuf {
    let key = format!("CARGO_BIN_EXE_{}", name.replace('-', "_"));
    if let Some(value) = std::env::var_os(&key) {
        return std::path::PathBuf::from(value);
    }
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push(if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    });
    path.push(name);
    path
}
