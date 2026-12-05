//! Startup compatibility and verified-build pin.
//!
//! Comparison uses the exact `verified_binary_build_id` string. Commit
//! timestamps are stored as provenance and are not a compatibility signal:
//! two binaries can share a timestamp and still be different builds.

use crate::build::{BinaryBuild, StartupPurpose};
use crate::schema::{meta_value, schema_too_new, CASES_SCHEMA_VERSION};
use aliaster_core::{AliasterError, ErrorCode};
use rusqlite::{Connection, Transaction};
use std::path::Path;

pub fn startup_check(
    conn: &Connection,
    workspace: &Path,
    executable: &Path,
    build: &BinaryBuild,
    purpose: StartupPurpose,
) -> Result<(), AliasterError> {
    let version = crate::schema::read_user_version(conn)?;
    if version > CASES_SCHEMA_VERSION {
        return Err(schema_too_new(version));
    }
    if version < CASES_SCHEMA_VERSION {
        if purpose == StartupPurpose::Rollback {
            return Ok(());
        }
        return Err(AliasterError::new(
            ErrorCode::WorkspaceVersionMismatch,
            format!(
                "ERROR [workspace_version_mismatch]: Workspace {} has not been verified by this binary.\n\
                 Remediation:\n\
                   1. Re-verify the workspace to cut over cases.db:\n\
                      aliaster verify --workspace {}",
                workspace.display(),
                workspace.display()
            ),
        ));
    }
    let compat_raw = meta_value(conn, "workspace_compat_version")?.unwrap_or_default();
    let compat: u32 = compat_raw.parse().map_err(|_| {
        mismatch(
            workspace,
            executable,
            &format!("workspace_compat_version {compat_raw:?} is not a number"),
        )
    })?;
    if compat > build.workspace_compat_version {
        return Err(mismatch(
            workspace,
            executable,
            &format!(
                "is pinned to workspace_compat_version {compat}, but this binary supports {}",
                build.workspace_compat_version
            ),
        ));
    }
    if !purpose.checks_build_pin() {
        return Ok(());
    }
    let pinned = meta_value(conn, "verified_binary_build_id")?.unwrap_or_default();
    if pinned == build.build_id {
        return Ok(());
    }
    let verified_at = meta_value(conn, "verified_at")?
        .or(meta_value(conn, "written_by_build_timestamp")?)
        .unwrap_or_else(|| "unknown".to_string());
    Err(AliasterError::new(
        ErrorCode::WorkspaceVersionMismatch,
        format!(
            "ERROR [workspace_version_mismatch]: Workspace {} is pinned to build '{}' (verified {}), but the running binary is {} (build '{}').\n\
             Remediation:\n\
               1. Invoke the canonical binary on PATH: ~/.local/bin/aliaster\n\
               2. Or if you intentionally upgraded/switched binaries, re-verify the workspace to advance its build pin:\n\
                  ~/.local/bin/aliaster verify --workspace {}",
            workspace.display(),
            pinned,
            verified_at,
            executable.display(),
            build.build_id,
            workspace.display()
        ),
    ))
}

fn mismatch(workspace: &Path, executable: &Path, detail: &str) -> AliasterError {
    AliasterError::new(
        ErrorCode::WorkspaceVersionMismatch,
        format!(
            "ERROR [workspace_version_mismatch]: Workspace {} {}. The running binary is {}.\n\
             Remediation:\n\
               1. Invoke a binary that supports this workspace pin.\n\
               2. Or restore a backup taken before the newer pin was written.",
            workspace.display(),
            detail,
            executable.display()
        ),
    )
}

pub fn restamp_build(
    tx: &Transaction<'_>,
    build: &BinaryBuild,
    now: &str,
) -> Result<(), AliasterError> {
    for (key, value) in [
        ("verified_binary_build_id", build.build_id.as_str()),
        ("written_by_version", build.version.as_str()),
        ("written_by_git_sha", build.git_sha.as_str()),
        ("written_by_build_timestamp", build.build_timestamp.as_str()),
        ("verified_at", now),
    ] {
        crate::schema::upsert_meta(tx, key, value, now)?;
    }
    Ok(())
}

pub fn exit_code_of(result: &Result<(), AliasterError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => err.code.process_exit_code(),
    }
}
