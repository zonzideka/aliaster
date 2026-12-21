//! Cross-process workspace.lock. Same-process flock does not conflict.

#[path = "common/mod.rs"]
mod support;

use aliaster_store::{CaseStore, OpenOptions, StartupPurpose};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use support::{helper_bin, sample_build};

#[test]
fn a_second_process_sees_workspace_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = helper_bin("aliaster-store-lock-helper");
    let mut child = Command::new(bin)
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read");
    assert_eq!(line, "locked\n");

    let err = CaseStore::open(
        OpenOptions::new(dir.path(), sample_build()).purpose(StartupPurpose::Business),
    )
    .expect_err("locked");
    assert_eq!(err.code.as_str(), "workspace_locked");
    assert_eq!(err.code.process_exit_code(), 2);
    assert!(err.to_string().contains("ERROR [workspace_locked]"));

    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(b"done\n").expect("write");
    drop(stdin);
    let status = child.wait().expect("wait");
    assert!(status.success());
}
