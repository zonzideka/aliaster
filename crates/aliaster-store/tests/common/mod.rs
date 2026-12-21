//! Shared process helpers for store integration tests.
//! Each integration binary includes this module and uses only some helpers.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn python_output(script: &str, args: &[&Path]) -> Output {
    let program = std::env::var("ALIASTER_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src");
    let script_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/py")
        .join(script);
    let mut command = Command::new(program);
    command.env("PYTHONPATH", src);
    command.env("PYTHONDONTWRITEBYTECODE", "1");
    command.arg(script_path);
    for arg in args {
        command.arg(arg);
    }
    command.output().expect("python starts")
}

pub fn python_ok(script: &str, args: &[&Path]) -> String {
    let output = python_output(script, args);
    if !output.status.success() {
        panic!(
            "{script} failed ({:?}): {}",
            output.status.code(),
            scrub(&String::from_utf8_lossy(&output.stderr))
        );
    }
    String::from_utf8(output.stdout).expect("python stdout is utf-8")
}

pub fn scrub(text: &str) -> String {
    if text.contains("route+") || text.contains("fixture-secret") {
        format!("redacted failure output ({} bytes)", text.len())
    } else {
        text.to_string()
    }
}

pub fn sha256_file(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "{:x}",
        Sha256::digest(std::fs::read(path).expect("read file"))
    )
}

pub fn user_version(path: &Path) -> u32 {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open sqlite");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("user_version");
    version as u32
}

pub fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).expect("stat").mode() & 0o777
}

/// Path to a package binary. Cargo does not always export `CARGO_BIN_EXE_*`
/// into the test process, so fall back to the workspace target directory.
pub fn helper_bin(name: &str) -> PathBuf {
    let key = format!("CARGO_BIN_EXE_{}", name.replace('-', "_"));
    if let Some(value) = std::env::var_os(&key) {
        return PathBuf::from(value);
    }
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let mut path = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            workspace.pop();
            workspace.pop();
            workspace.join("target")
        });
    path.push(profile);
    path.push(name);
    path
}

pub fn sample_build() -> aliaster_store::BinaryBuild {
    aliaster_store::BinaryBuild::compose(
        "1.0.0",
        "274c44c000000000000000000000000000000000",
        "",
        "2026-12-01T10:00:00Z",
        1,
    )
}
