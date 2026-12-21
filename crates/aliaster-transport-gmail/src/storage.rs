//! Private 0600 files for the OAuth seed and the refresh cache.
//!
//! The seed file is never rewritten by a refresh. A `.git` ancestor fails
//! closed. Symlinks are not followed.

use aliaster_core::{AliasterError, ErrorCode};
use nix::fcntl::OFlag;
use nix::unistd::geteuid;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 1024 * 1024;

pub(crate) fn write_private(
    path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), AliasterError> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(storage_error());
    }
    let path = absolute(path)?;
    if path.file_name().is_none() {
        return Err(storage_error());
    }
    let parent = path.parent().ok_or_else(storage_error)?;
    reject_git(parent)?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|_| storage_error())?;
        chmod(parent, 0o700)?;
    }
    require_private_dir(parent)?;
    if path.exists() && !overwrite {
        return Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            "Gmail OAuth token already exists; use --overwrite to replace it",
        ));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(storage_error)?;
    let temporary = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(&temporary)
        .map_err(|_| storage_error())?;
    file.write_all(bytes).map_err(|_| storage_error())?;
    file.sync_all().map_err(|_| storage_error())?;
    chmod_file(&file)?;
    if overwrite {
        fs::rename(&temporary, &path).map_err(|_| storage_error())?;
    } else if let Err(error) = fs::hard_link(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "Gmail OAuth token already exists; use --overwrite to replace it",
            ));
        }
        return Err(storage_error());
    } else {
        let _ = fs::remove_file(&temporary);
    }
    chmod(&path, 0o600)?;
    Ok(())
}

fn absolute(path: &Path) -> Result<PathBuf, AliasterError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|_| storage_error())?;
        Ok(cwd.join(path))
    }
}

fn reject_git(start: &Path) -> Result<(), AliasterError> {
    let mut current = start.to_path_buf();
    for _ in 0..64 {
        // A symlink anywhere in the chain can point into a project. Reject
        // the component itself instead of walking only the lexical names.
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Err(storage_error());
            }
        }
        if fs::symlink_metadata(current.join(".git")).is_ok() {
            return Err(storage_error());
        }
        if !current.pop() {
            break;
        }
    }
    Ok(())
}

fn require_private_dir(path: &Path) -> Result<(), AliasterError> {
    let meta = fs::symlink_metadata(path).map_err(|_| storage_error())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(storage_error());
    }
    if meta.uid() != geteuid().as_raw() || meta.mode() & 0o777 != 0o700 {
        return Err(storage_error());
    }
    Ok(())
}

fn chmod(path: &Path, mode: u32) -> Result<(), AliasterError> {
    let mut permissions = fs::metadata(path)
        .map_err(|_| storage_error())?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).map_err(|_| storage_error())
}

fn chmod_file(file: &File) -> Result<(), AliasterError> {
    let mut permissions = file.metadata().map_err(|_| storage_error())?.permissions();
    permissions.set_mode(0o600);
    file.set_permissions(permissions)
        .map_err(|_| storage_error())
}

fn storage_error() -> AliasterError {
    AliasterError::new(
        ErrorCode::IdentityConfigError,
        "Gmail OAuth storage requires a private directory and regular 0600 files outside a project",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_dir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(path, permissions).unwrap();
    }

    #[test]
    fn symlink_ancestor_cannot_hide_a_git_directory() {
        let root = tempfile::tempdir().unwrap();
        private_dir(root.path());
        let repo = root.path().join("repo");
        private_dir(&repo);
        fs::create_dir(repo.join(".git")).unwrap();
        let private = repo.join("private");
        private_dir(&private);
        let credentials = private.join("credentials");
        private_dir(&credentials);
        let outside = root.path().join("outside");
        private_dir(&outside);
        std::os::unix::fs::symlink(&private, outside.join("link")).unwrap();
        let target = outside.join("link").join("credentials").join("token.json");
        let error = write_private(&target, b"{}\n", false).unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityConfigError);
        assert!(!target.exists());
    }
}
