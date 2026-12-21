//! Advisory locks shared with Python: `flock(LOCK_EX | LOCK_NB)`.
//!
//! Workspace mutations take `<workspace>/.aliaster/workspace.lock` first.
//! Secret declaration and keychain access also take `<workspace>/.aliaster-secrets.lock`.
//!
//! On Linux, `flock` on two different descriptors of the same file conflicts
//! even inside one process. [`SecretLocks::acquire`] therefore cannot be
//! nested under a `CaseStore` that already holds `workspace.lock`. Callers
//! that already hold the workspace lock take [`SecretsFileLock`] only.

use crate::messages::{LOCK_BUSY, LOCK_FILENAME, STORAGE_ERROR};
use aliaster_core::{AliasterError, ErrorCode};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use nix::sys::stat::{fchmod, Mode};
use std::fs::{self, File};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;

#[derive(Debug)]
pub struct SecretLocks {
    _workspace: Flock<File>,
    _secrets: Flock<File>,
}

impl SecretLocks {
    pub fn acquire(workspace: &Path) -> Result<Self, AliasterError> {
        let workspace_lock = lock_file(
            &workspace.join(".aliaster").join("workspace.lock"),
            true,
            ErrorCode::WorkspaceLocked,
            "ERROR [workspace_locked]: workspace is locked",
        )?;
        let secrets_lock = lock_file(
            &workspace.join(LOCK_FILENAME),
            false,
            ErrorCode::IdentityConfigError,
            LOCK_BUSY,
        )?;
        Ok(Self {
            _workspace: workspace_lock,
            _secrets: secrets_lock,
        })
    }

    /// Lock only `.aliaster-secrets.lock`. Prefer [`SecretsFileLock`] at the crate root.
    pub fn acquire_secrets_file(workspace: &Path) -> Result<Flock<File>, AliasterError> {
        SecretsFileLock::acquire(workspace).map(|lock| lock._lock)
    }
}

/// Exclusive lock on `<workspace>/.aliaster-secrets.lock` alone.
///
/// Use this when the caller already holds `workspace.lock` (for example an
/// open `CaseStore`). [`SecretLocks::acquire`] takes both files and will fail
/// with `workspace_locked` if the workspace lock is already held.
#[derive(Debug)]
pub struct SecretsFileLock {
    _lock: Flock<File>,
}

impl SecretsFileLock {
    pub fn acquire(workspace: &Path) -> Result<Self, AliasterError> {
        Ok(Self {
            _lock: lock_file(
                &workspace.join(LOCK_FILENAME),
                false,
                ErrorCode::IdentityConfigError,
                LOCK_BUSY,
            )?,
        })
    }
}

fn lock_file(
    path: &Path,
    create_parent: bool,
    busy_code: ErrorCode,
    busy_message: &str,
) -> Result<Flock<File>, AliasterError> {
    if create_parent {
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir(parent).map_err(|_| config(STORAGE_ERROR))?;
                set_mode(parent, 0o700)?;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(config(STORAGE_ERROR));
        }
    }
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(path)
        .map_err(|_| config(STORAGE_ERROR))?;
    fchmod(file.as_raw_fd(), Mode::S_IRUSR | Mode::S_IWUSR).map_err(|_| config(STORAGE_ERROR))?;
    set_mode(path, 0o600)?;
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => Ok(lock),
        Err((_, err)) if err == Errno::EAGAIN || err == Errno::EWOULDBLOCK => {
            Err(AliasterError::new(busy_code, busy_message))
        }
        Err(_) => Err(config(STORAGE_ERROR)),
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), AliasterError> {
    let mut permissions = fs::metadata(path)
        .map_err(|_| config(STORAGE_ERROR))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).map_err(|_| config(STORAGE_ERROR))
}

fn config(message: &str) -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, message)
}
