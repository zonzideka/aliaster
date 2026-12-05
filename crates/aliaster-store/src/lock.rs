//! Exclusive `flock` on `<workspace>/.aliaster/workspace.lock` (mode 0600).
//!
//! The lock is non-blocking (`LOCK_EX | LOCK_NB`). A second descriptor of the
//! same file conflicts even in this process, so another workspace lock in the
//! same process returns [`ErrorCode::WorkspaceLocked`]. Cross-process
//! contention returns the same error.

use crate::util::{case_err, ensure_dir, set_mode};
use aliaster_core::{AliasterError, ErrorCode};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use nix::sys::stat::{fchmod, Mode};
use std::fs::{self, File};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Whether an exclusive `workspace.lock` holder was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    /// No exclusive holder. The probe does not keep a lock.
    Free,
    /// Another open file description holds `LOCK_EX`.
    Held,
}

#[derive(Debug)]
pub struct WorkspaceLock {
    _lock: Flock<File>,
}

impl WorkspaceLock {
    pub fn acquire(workspace: &Path) -> Result<Self, AliasterError> {
        let directory = workspace.join(".aliaster");
        ensure_dir(&directory, 0o700)?;
        let path = directory.join("workspace.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(case_err("workspace lock path must not be a symlink"));
            }
        }
        let file = open_lock(&path)?;
        fchmod(file.as_raw_fd(), Mode::S_IRUSR | Mode::S_IWUSR)
            .map_err(|_| case_err("cannot chmod workspace lock"))?;
        set_mode(&path, 0o600)?;
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => Ok(Self { _lock: lock }),
            Err((_, err)) if err == Errno::EAGAIN || err == Errno::EWOULDBLOCK => {
                Err(AliasterError::new(
                    ErrorCode::WorkspaceLocked,
                    "ERROR [workspace_locked]: workspace is locked",
                ))
            }
            Err((_, err)) => Err(lock_io(err, "cannot lock workspace")),
        }
    }

    pub fn path(workspace: &Path) -> PathBuf {
        workspace.join(".aliaster").join("workspace.lock")
    }

    /// Report whether an exclusive holder exists.
    ///
    /// Does not create the lock file, does not change its mode, and does not
    /// keep a lock after returning. A missing file is [`LockState::Free`].
    pub fn probe(workspace: &Path) -> Result<LockState, AliasterError> {
        let path = Self::path(workspace);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(case_err("workspace lock path must not be a symlink"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(LockState::Free),
            Err(_) => return Err(case_err("cannot stat workspace lock")),
        }
        let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(&path)
            .map_err(|err| {
                if err.raw_os_error() == Some(Errno::ELOOP as i32) {
                    case_err("workspace lock path must not be a symlink")
                } else {
                    case_err("cannot open workspace lock")
                }
            })?;
        match Flock::lock(file, FlockArg::LockSharedNonblock) {
            Ok(lock) => {
                drop(lock);
                Ok(LockState::Free)
            }
            Err((_, err)) if err == Errno::EAGAIN || err == Errno::EWOULDBLOCK => {
                Ok(LockState::Held)
            }
            Err((_, err)) => Err(lock_io(err, "cannot probe workspace lock")),
        }
    }
}

fn open_lock(path: &Path) -> Result<File, AliasterError> {
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(Errno::ELOOP as i32) {
                case_err("workspace lock path must not be a symlink")
            } else {
                case_err("cannot open workspace lock")
            }
        })
}

fn lock_io(err: Errno, fallback: &str) -> AliasterError {
    if err == Errno::ELOOP {
        case_err("workspace lock path must not be a symlink")
    } else {
        case_err(fallback)
    }
}
