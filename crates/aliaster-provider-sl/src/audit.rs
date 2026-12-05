//! Append-only JSONL audit log. Mode 0600. Never writes the API key,
//! a reverse alias, or a message body.

use aliaster_core::AliasterError;
use chrono::{SecondsFormat, Utc};
use nix::fcntl::OFlag;
use regex::Regex;
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use zeroize::Zeroizing;

static AUTH_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(authentication|authorization)\b\s*[:=]\s*\S+").expect("auth header regex")
});

pub(crate) struct AuditLog {
    path: PathBuf,
    secrets: Vec<Zeroizing<String>>,
}

impl AuditLog {
    pub(crate) fn new(path: PathBuf, api_key: &str) -> Self {
        let secrets = if api_key.is_empty() {
            Vec::new()
        } else {
            vec![Zeroizing::new(api_key.to_string())]
        };
        Self { path, secrets }
    }

    pub(crate) fn record(
        &self,
        action: &str,
        alias: Option<&str>,
        contact: Option<&str>,
        status: &str,
    ) -> Result<(), AliasterError> {
        let entry = json!({
            "time": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            "action": redact(action, &self.secrets),
            "alias": alias.map(|value| redact(value, &self.secrets)),
            "contact": contact.map(|value| redact(value, &self.secrets)),
            "status": redact(status, &self.secrets),
        });
        let line = serde_json::to_string(&entry).map_err(|_| audit_error())?;
        ensure_parents(&self.path).map_err(|_| audit_error())?;
        let mut file = open_append(&self.path).map_err(|_| audit_error())?;
        file.write_all(line.as_bytes()).map_err(|_| audit_error())?;
        file.write_all(b"\n").map_err(|_| audit_error())?;
        file.flush().map_err(|_| audit_error())?;
        Ok(())
    }
}

pub(crate) fn redact(text: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret.as_str(), "***");
        }
    }
    AUTH_HEADER_RE
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            format!("{}: ***", &caps[1])
        })
        .into_owned()
}

fn audit_error() -> AliasterError {
    aliaster_core::AliasterError::new(
        aliaster_core::ErrorCode::InternalError,
        "audit log write failed",
    )
}

fn ensure_parents(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cursor = parent.to_path_buf();
    while !cursor.exists() {
        missing.push(cursor.clone());
        if !cursor.pop() {
            break;
        }
    }
    for directory in missing.iter().rev() {
        fs::create_dir(directory)?;
        let mut permissions = fs::metadata(directory)?.permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(directory, permissions)?;
    }
    Ok(())
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(flags)
        .open(path)?;
    let mut permissions = file.metadata()?.permissions();
    permissions.set_mode(0o600);
    file.set_permissions(permissions)?;
    Ok(file)
}
