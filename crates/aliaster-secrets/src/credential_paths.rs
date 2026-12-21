//! Workspace credential file paths.
//!
//! Precedence for the path that is opened (first match wins):
//!
//! 1. An explicit process environment variable (`SIMPLELOGIN_API_KEY_FILE`,
//!    `GMAIL_OAUTH_TOKEN_PATH`, and the other `*_FILE` / path variables). An
//!    empty value is a deny and is not a path. A vault placeholder is absent.
//! 2. The same variable in the workspace dotenv, when it is not a placeholder.
//! 3. `.aliaster/mcp-registration.json` `credential_files` merged with
//!    `.aliaster/state.json` `selections.credential_files`.
//! 4. Nothing. There is no well-known directory fallback.
//!
//! Placeholder handling matches Python `credential_files._is_placeholder`:
//! a trimmed value that starts with `${secret:` or `${secret_file:` is not a
//! path and not a secret. `${WORKDIR}` and other tokens are not rewritten.
//! `~` is expanded the way Python `Path.expanduser` expands it.
//!
//! Registration keys use the Python state-key map (`SIMPLELOGIN_API_KEY_FILE`
//! → `SIMPLELOGIN_API_KEY`) and also accept the resolvable env name itself
//! (`SIMPLELOGIN_API_KEY` → file path, `GMAIL_OAUTH_TOKEN_PATH` → file path).
//! Conflicting paths for one env name fail closed. The error names the env
//! var and the two paths. It never includes file bytes.

use aliaster_core::{AliasterError, ErrorCode};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

const REGISTRATION_RELATIVE: &str = ".aliaster/mcp-registration.json";
const STATE_RELATIVE: &str = ".aliaster/state.json";

/// Python `STATE_FILE_KEYS`: persisted state key → resolvable env name.
const STATE_FILE_KEYS: &[(&str, &str)] = &[
    ("SIMPLELOGIN_API_KEY_FILE", "SIMPLELOGIN_API_KEY"),
    ("ADDY_API_KEY_FILE", "ADDY_API_KEY"),
    ("CLOUDFLARE_API_TOKEN_FILE", "CLOUDFLARE_API_TOKEN"),
    ("ALIASTER_GRAPH_TOKEN_FILE", "ALIASTER_GRAPH_TOKEN"),
    (
        "ALIASTER_IMAP_SMTP_PASSWORD_FILE",
        "ALIASTER_IMAP_SMTP_PASSWORD",
    ),
    ("GMAIL_OAUTH_TOKEN_PATH", "GMAIL_OAUTH_TOKEN_PATH"),
    (
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ),
    ("ALIASTER_HIMALAYA_CONFIG", "ALIASTER_HIMALAYA_CONFIG"),
];

/// Env names a registration map may use directly (Python `RESOLVABLE_ENV`
/// intersected with the keys this crate reads).
const DIRECT_REGISTRATION_KEYS: &[&str] = &[
    "SIMPLELOGIN_API_KEY",
    "ADDY_API_KEY",
    "CLOUDFLARE_API_TOKEN",
    "ALIASTER_GRAPH_TOKEN",
    "ALIASTER_IMAP_SMTP_PASSWORD",
    "GMAIL_OAUTH_TOKEN_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "ALIASTER_HIMALAYA_CONFIG",
];

pub fn is_vault_placeholder(raw: &str) -> bool {
    let text = raw.trim();
    text.starts_with("${secret:") || text.starts_with("${secret_file:")
}

/// Merged registration + state paths, keyed by resolvable env name.
/// Unreadable JSON is an empty map, matching Python. A path conflict is an error.
pub fn merged_credential_files(
    workspace: &Path,
) -> Result<BTreeMap<String, String>, AliasterError> {
    let registration = registration_paths(workspace);
    let state = state_paths(workspace);
    for env_name in registration.keys() {
        if let Some(other) = state.get(env_name) {
            if !same_path(&registration[env_name], other) {
                return Err(conflict(env_name, &registration[env_name], other));
            }
        }
    }
    let mut merged = registration;
    for (env_name, path) in state {
        merged.entry(env_name).or_insert(path);
    }
    Ok(merged)
}

pub fn recorded_credential_path(
    workspace: &Path,
    env_name: &str,
) -> Result<Option<String>, AliasterError> {
    let merged = merged_credential_files(workspace)?;
    Ok(merged.get(env_name).cloned())
}

fn registration_paths(workspace: &Path) -> BTreeMap<String, String> {
    let Some(raw) = json_object(&workspace.join(REGISTRATION_RELATIVE)) else {
        return BTreeMap::new();
    };
    let Some(files) = raw
        .get("credential_files")
        .and_then(|value| value.as_object())
    else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, value) in files {
        let Some(text) = value.as_str() else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() || is_vault_placeholder(text) {
            continue;
        }
        let Some(env_name) = registration_env_name(key.trim()) else {
            continue;
        };
        out.insert(env_name.to_string(), expand_user(text));
    }
    out
}

fn state_paths(workspace: &Path) -> BTreeMap<String, String> {
    let Some(raw) = json_object(&workspace.join(STATE_RELATIVE)) else {
        return BTreeMap::new();
    };
    let Some(selections) = raw.get("selections").and_then(|value| value.as_object()) else {
        return BTreeMap::new();
    };
    let Some(files) = selections
        .get("credential_files")
        .and_then(|value| value.as_object())
    else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, value) in files {
        let Some(env_name) = state_env_name(key.trim()) else {
            continue;
        };
        let Some(text) = value.as_str() else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() || is_vault_placeholder(text) {
            continue;
        }
        out.insert(env_name.to_string(), expand_user(text));
    }
    out
}

fn registration_env_name(name: &str) -> Option<&'static str> {
    state_env_name(name).or_else(|| {
        DIRECT_REGISTRATION_KEYS
            .iter()
            .copied()
            .find(|candidate| *candidate == name)
    })
}

fn state_env_name(name: &str) -> Option<&'static str> {
    STATE_FILE_KEYS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, env_name)| *env_name)
}

fn json_object(path: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.as_object().cloned()
}

fn conflict(env_name: &str, left: &str, right: &str) -> AliasterError {
    AliasterError::new(
        ErrorCode::IdentityConfigError,
        format!("{env_name} credential file sources conflict: {left} and {right}"),
    )
}

pub fn expand_user(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(home) = std::env::var_os("HOME") else {
        return trimmed.to_string();
    };
    let home = PathBuf::from(home);
    if trimmed == "~" {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().into_owned();
    }
    trimmed.to_string()
}

fn same_path(left: &str, right: &str) -> bool {
    let left = expand_user(left);
    let right = expand_user(right);
    match (
        Path::new(&left).canonicalize(),
        Path::new(&right).canonicalize(),
    ) {
        (Ok(left_real), Ok(right_real)) => left_real == right_real,
        _ => normalize(&left) == normalize(&right),
    }
}

fn normalize(raw: &str) -> String {
    let path = Path::new(raw);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out.to_string_lossy().into_owned()
}
