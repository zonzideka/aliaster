//! Strict 0600 credential reader.
//!
//! The file is opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`.
//! The immediate parent must be mode 0700 and owned by the current user.
//! A `.git` ancestor fails closed. Error text names the env var and never
//! includes file bytes or the path.

use crate::messages::{CREDENTIAL_FILE_MAX_BYTES, STORAGE_ERROR};
use aliaster_core::{AliasterError, ErrorCode};
use nix::fcntl::OFlag;
use nix::unistd::geteuid;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;

pub fn read_credential_file(
    path: &Path,
    env_name: &str,
) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
    assert_ancestors(path, env_name)?;
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits();
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|err| open_error(env_name, err))?;
    let meta = file
        .metadata()
        .map_err(|_| file_error(env_name, "is missing or unreadable"))?;
    if !meta.file_type().is_file() {
        return Err(file_error(env_name, "is not a regular file"));
    }
    if meta.uid() != geteuid().as_raw() {
        return Err(file_error(env_name, "is not owned by the current user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(file_error(
            env_name,
            "is group- or world-readable; mode must be 0600 or stricter",
        ));
    }
    if meta.len() > CREDENTIAL_FILE_MAX_BYTES {
        return Err(file_error(
            env_name,
            "must be a readable regular file no larger than 1 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| file_error(env_name, "is missing or unreadable"))?;
    if bytes.len() as u64 > CREDENTIAL_FILE_MAX_BYTES {
        return Err(file_error(
            env_name,
            "must be a readable regular file no larger than 1 MiB",
        ));
    }
    Ok(Zeroizing::new(bytes))
}

fn assert_ancestors(path: &Path, env_name: &str) -> Result<(), AliasterError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|_| file_error(env_name, "credential directory is invalid"))?;
        cwd.join(path)
    };
    let Some(parent) = absolute.parent() else {
        return Err(file_error(env_name, "credential directory is invalid"));
    };
    if parent.as_os_str().is_empty() {
        return Err(file_error(env_name, "credential directory is invalid"));
    }
    let mut current = parent.to_path_buf();
    let mut first = true;
    for _ in 0..64 {
        let meta = fs::symlink_metadata(&current)
            .map_err(|_| file_error(env_name, "is missing or unreadable"))?;
        if first {
            if meta.file_type().is_symlink() {
                return Err(file_error(
                    env_name,
                    "credential directory must not be a symlink",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(file_error(env_name, "credential directory is invalid"));
            }
            if meta.uid() != geteuid().as_raw() {
                return Err(file_error(
                    env_name,
                    "credential directory is not owned by the current user",
                ));
            }
            if meta.mode() & 0o777 != 0o700 {
                return Err(file_error(
                    env_name,
                    "credential directory must be mode 0700",
                ));
            }
            first = false;
        } else if meta.file_type().is_dir() && meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0
        {
            return Err(file_error(
                env_name,
                "credential directory is group- or world-writable",
            ));
        }
        if fs::symlink_metadata(current.join(".git")).is_ok() {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                STORAGE_ERROR,
            ));
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent.to_path_buf(),
            _ => return Ok(()),
        }
        if current.as_os_str().is_empty() {
            return Ok(());
        }
    }
    Err(file_error(env_name, "credential directory is invalid"))
}

fn open_error(env_name: &str, err: std::io::Error) -> AliasterError {
    if err.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
        file_error(env_name, "path must not be a symlink")
    } else {
        file_error(env_name, "is missing or unreadable")
    }
}

fn file_error(env_name: &str, detail: &str) -> AliasterError {
    AliasterError::new(
        ErrorCode::IdentityConfigError,
        format!("{env_name} credential file {detail}"),
    )
}
