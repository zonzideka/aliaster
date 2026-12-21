//! Shared helpers for the case store. Error text never includes row values.

use aliaster_core::{AliasterError, ErrorCode};
use rusqlite::Error as SqlError;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn sql_err(err: SqlError) -> AliasterError {
    let detail = match &err {
        SqlError::SqliteFailure(code, _) => format!("{:?}", code.code),
        SqlError::QueryReturnedNoRows => "no_rows".to_string(),
        _ => "sqlite".to_string(),
    };
    AliasterError::new(
        ErrorCode::CaseError,
        format!("case store operation failed ({detail})"),
    )
}

pub fn case_err(message: impl Into<String>) -> AliasterError {
    AliasterError::new(ErrorCode::CaseError, message)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// UTC timestamp matching Python `datetime.now(timezone.utc).replace(microsecond=0).isoformat()`.
pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format_unix_seconds(secs)
}

pub fn format_unix_seconds(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = (secs % 86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = tod / 3_600;
    let minute = (tod % 3_600) / 60;
    let second = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

/// Compact stamp for backup directory names. Same instant as [`utc_now`], without `:`.
pub fn backup_stamp(timestamp: &str) -> String {
    // 2026-11-25T16:17:30+00:00 -> 2026-11-25T161730Z
    if timestamp.len() >= 19 {
        format!(
            "{}T{}{}{}Z",
            &timestamp[0..10],
            &timestamp[11..13],
            &timestamp[14..16],
            &timestamp[17..19]
        )
    } else {
        "unknown".to_string()
    }
}

/// Howard Hinnant's `civil_from_days`. `days` is days since 1970-01-01.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (if month <= 2 { y + 1 } else { y }) as i32;
    (year, month, day)
}

pub fn set_mode(path: &Path, mode: u32) -> Result<(), AliasterError> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)
        .map_err(|_| case_err("cannot stat path"))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).map_err(|_| case_err("cannot set permissions"))
}

pub fn mode_bits(path: &Path) -> Result<u32, AliasterError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|_| case_err("cannot stat path"))?
        .permissions()
        .mode();
    Ok(mode & 0o777)
}

/// Create `path` as a directory. Mode is forced to `mode` only when this call creates it.
pub fn ensure_dir(path: &Path, mode: u32) -> Result<bool, AliasterError> {
    if path.is_dir() {
        return Ok(false);
    }
    if path.exists() {
        return Err(case_err("expected a directory"));
    }
    if let Some(parent) = path.parent() {
        if parent != path && !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_dir(parent, mode)?;
        }
    }
    fs::create_dir(path).map_err(|_| case_err("cannot create directory"))?;
    set_mode(path, mode)?;
    Ok(true)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AliasterError> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent, 0o700)?;
    }
    let tmp = temp_sibling(path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| case_err("cannot create private file"))?;
        file.write_all(bytes)
            .map_err(|_| case_err("cannot write private file"))?;
        file.sync_all()
            .map_err(|_| case_err("cannot sync private file"))?;
    }
    set_mode(&tmp, 0o600)?;
    fs::rename(&tmp, path).map_err(|_| case_err("cannot publish private file"))?;
    set_mode(path, 0o600)?;
    Ok(())
}

pub fn copy_private(src: &Path, dest: &Path) -> Result<(), AliasterError> {
    if fs::symlink_metadata(src)
        .map_err(|_| case_err("cannot stat backup source"))?
        .file_type()
        .is_symlink()
    {
        return Err(case_err("refusing to back up a symlink"));
    }
    let bytes = fs::read(src).map_err(|_| case_err("cannot read backup source"))?;
    write_private(dest, &bytes)
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    path.with_file_name(format!(".{name}.{nanos}.tmp"))
}

/// Touch an empty 0600 file. Fails if the path exists or is a symlink.
pub fn create_empty_private(path: &Path) -> Result<(), AliasterError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_dir(parent, 0o700)?;
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| case_err("cannot create case store file"))?;
    file.sync_all()
        .map_err(|_| case_err("cannot sync case store file"))?;
    set_mode(path, 0o600)
}
