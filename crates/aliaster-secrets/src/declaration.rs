//! `.aliaster-secrets.json` version 1, including a non-null `pending` migration.
//!
//! The JSON shape matches Python `Declaration.to_payload` (`sort_keys`, indent 2).

use crate::messages::{
    BACKEND_FILE, BACKEND_KEYCHAIN, DECLARATION_FILENAME, DECLARATION_INVALID, STORAGE_ERROR,
};
use aliaster_core::{AliasterError, ErrorCode};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const STORE_ID_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratedSource {
    pub recorded_key: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMigration {
    pub to: String,
    pub store_id: String,
    pub prior_backend: String,
    pub sources: BTreeMap<String, MigratedSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub workspace: PathBuf,
    pub backend: Option<String>,
    pub store_id: Option<String>,
    pub managed: Vec<String>,
    pub migrated_from: BTreeMap<String, MigratedSource>,
    pub pending: Option<PendingMigration>,
    pub created_for_realpath_sha256: Option<String>,
}

impl Declaration {
    pub fn is_undeclared(&self) -> bool {
        self.backend.is_none() && self.pending.is_none()
    }

    /// Python `Declaration.is_keychain_read`: a pending migration reads the
    /// keychain if and only if `prior_backend == "K"`.
    pub fn is_keychain_read(&self) -> bool {
        if let Some(pending) = &self.pending {
            return pending.prior_backend == "K";
        }
        self.backend.as_deref() == Some(BACKEND_KEYCHAIN)
    }

    pub fn store_id_mismatch(&self, workspace: &Path) -> Result<bool, AliasterError> {
        let Some(expected) = &self.created_for_realpath_sha256 else {
            return Ok(false);
        };
        Ok(expected != &workspace_realpath_digest(workspace)?)
    }

    pub fn to_value(&self) -> Value {
        let mut root = Map::new();
        root.insert(
            "backend".to_string(),
            match &self.backend {
                Some(backend) => Value::String(backend.clone()),
                None => Value::Null,
            },
        );
        if let Some(digest) = &self.created_for_realpath_sha256 {
            root.insert(
                "created_for_realpath_sha256".to_string(),
                Value::String(digest.clone()),
            );
        }
        root.insert(
            "managed".to_string(),
            Value::Array(self.managed.iter().cloned().map(Value::String).collect()),
        );
        root.insert(
            "migrated_from".to_string(),
            sources_value(&self.migrated_from),
        );
        root.insert(
            "pending".to_string(),
            match &self.pending {
                Some(pending) => pending_value(pending),
                None => Value::Null,
            },
        );
        root.insert(
            "store_id".to_string(),
            match &self.store_id {
                Some(store_id) => Value::String(store_id.clone()),
                None => Value::Null,
            },
        );
        root.insert("version".to_string(), Value::from(1));
        Value::Object(root)
    }
}

pub fn declaration_path(workspace: &Path) -> PathBuf {
    workspace.join(DECLARATION_FILENAME)
}

pub fn load_declaration(workspace: &Path) -> Result<Declaration, AliasterError> {
    let workspace = workspace.canonicalize().map_err(|_| invalid())?;
    let path = declaration_path(&workspace);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(invalid());
            }
            if meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 || meta.uid() != current_uid() {
                return Err(invalid());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(undeclared(workspace));
        }
        Err(_) => return Err(invalid()),
    }
    assert_declaration_parent(&path)?;
    let bytes = read_exact_private(&path)?;
    parse_declaration(&workspace, &bytes)
}

pub fn save_declaration(declaration: &Declaration) -> Result<(), AliasterError> {
    let path = declaration_path(&declaration.workspace);
    let text = serde_json::to_string_pretty(&declaration.to_value()).map_err(|_| invalid())?;
    let payload = format!("{text}\n");
    if let Some(parent) = path.parent() {
        if !parent.is_dir() {
            return Err(config(STORAGE_ERROR));
        }
    }
    let tmp = unique_temp_path(&path);
    {
        use nix::fcntl::OFlag;
        use std::io::Write;
        let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
        // O_EXCL plus O_NOFOLLOW: a pre-created symlink is not followed or truncated.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(flags)
            .open(&tmp)
            .map_err(|_| config(STORAGE_ERROR))?;
        file.write_all(payload.as_bytes())
            .map_err(|_| config(STORAGE_ERROR))?;
        file.sync_all().map_err(|_| config(STORAGE_ERROR))?;
    }
    set_mode(&tmp, 0o600)?;
    fs::rename(&tmp, &path).map_err(|_| config(STORAGE_ERROR))?;
    set_mode(&path, 0o600)
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    path.with_file_name(format!(".aliaster-secrets.json.{nanos}.tmp"))
}

pub fn workspace_realpath_digest(workspace: &Path) -> Result<String, AliasterError> {
    let canon = workspace.canonicalize().map_err(|_| invalid())?;
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(canon.as_os_str());
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn parse_declaration(workspace: &Path, raw: &[u8]) -> Result<Declaration, AliasterError> {
    let payload: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let object = payload.as_object().ok_or_else(invalid)?;
    if object.get("version").and_then(Value::as_i64) != Some(1) {
        return Err(invalid());
    }
    let backend = match object.get("backend") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if text == BACKEND_FILE || text == BACKEND_KEYCHAIN => {
            Some(text.clone())
        }
        _ => return Err(invalid()),
    };
    let store_id = match object.get("store_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else if is_store_id(trimmed) {
                Some(trimmed.to_string())
            } else {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    };
    if backend.as_deref() == Some(BACKEND_KEYCHAIN) && store_id.is_none() {
        return Err(invalid());
    }
    if backend.as_deref() == Some(BACKEND_FILE) && store_id.is_some() {
        return Err(invalid());
    }
    let managed = parse_managed(object.get("managed"), backend.as_deref())?;
    let migrated_from = parse_sources(object.get("migrated_from").unwrap_or(&Value::Null))?;
    let pending = match object.get("pending") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) if map.is_empty() => None,
        Some(value) => Some(parse_pending(value)?),
    };
    let created = match object.get("created_for_realpath_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else if is_sha256(trimmed) {
                Some(trimmed.to_string())
            } else {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    };
    Ok(Declaration {
        workspace: workspace.to_path_buf(),
        backend,
        store_id,
        managed,
        migrated_from,
        pending,
        created_for_realpath_sha256: created,
    })
}

fn parse_managed(
    value: Option<&Value>,
    backend: Option<&str>,
) -> Result<Vec<String>, AliasterError> {
    match value {
        None | Some(Value::Null) => {
            if backend == Some(BACKEND_KEYCHAIN) {
                Ok(vec![
                    crate::messages::SECRET_GMAIL_OAUTH_TOKEN.to_string(),
                    crate::messages::SECRET_SIMPLELOGIN_API_KEY.to_string(),
                ])
            } else {
                Ok(Vec::new())
            }
        }
        Some(Value::Array(items)) => {
            let mut names = Vec::new();
            for item in items {
                let name = item.as_str().ok_or_else(invalid)?;
                if !is_known_secret(name) {
                    return Err(invalid());
                }
                names.push(name.to_string());
            }
            Ok(names)
        }
        _ => Err(invalid()),
    }
}

fn parse_sources(value: &Value) -> Result<BTreeMap<String, MigratedSource>, AliasterError> {
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let object = value.as_object().ok_or_else(invalid)?;
    let mut sources = BTreeMap::new();
    for (name, raw) in object {
        sources.insert(name.clone(), parse_source(raw)?);
    }
    Ok(sources)
}

fn parse_source(value: &Value) -> Result<MigratedSource, AliasterError> {
    let object = value.as_object().ok_or_else(invalid)?;
    let recorded = required_text(object, "recorded_key")?;
    let path = required_text(object, "path")?;
    let digest = required_text(object, "sha256")?;
    if recorded.is_empty() || path.is_empty() || !is_sha256(&digest) {
        return Err(invalid());
    }
    Ok(MigratedSource {
        recorded_key: recorded,
        path,
        sha256: digest,
    })
}

fn parse_pending(value: &Value) -> Result<PendingMigration, AliasterError> {
    let object = value.as_object().ok_or_else(invalid)?;
    let dest = required_text(object, "to")?;
    let store_id = object
        .get("store_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let prior = required_text(object, "prior_backend")?;
    if dest != BACKEND_FILE && dest != BACKEND_KEYCHAIN {
        return Err(invalid());
    }
    if prior != "U" && prior != "F" && prior != "K" {
        return Err(invalid());
    }
    if dest == BACKEND_KEYCHAIN && !is_store_id(&store_id) {
        return Err(invalid());
    }
    if dest == BACKEND_FILE && !store_id.is_empty() && !is_store_id(&store_id) {
        return Err(invalid());
    }
    let sources = parse_sources(object.get("sources").unwrap_or(&Value::Null))?;
    Ok(PendingMigration {
        to: dest,
        store_id,
        prior_backend: prior,
        sources,
    })
}

fn sources_value(sources: &BTreeMap<String, MigratedSource>) -> Value {
    let mut object = Map::new();
    for (name, source) in sources {
        let mut item = Map::new();
        item.insert("path".to_string(), Value::String(source.path.clone()));
        item.insert(
            "recorded_key".to_string(),
            Value::String(source.recorded_key.clone()),
        );
        item.insert("sha256".to_string(), Value::String(source.sha256.clone()));
        object.insert(name.clone(), Value::Object(item));
    }
    Value::Object(object)
}

fn pending_value(pending: &PendingMigration) -> Value {
    let mut object = Map::new();
    object.insert(
        "prior_backend".to_string(),
        Value::String(pending.prior_backend.clone()),
    );
    object.insert("sources".to_string(), sources_value(&pending.sources));
    object.insert(
        "store_id".to_string(),
        Value::String(pending.store_id.clone()),
    );
    object.insert("to".to_string(), Value::String(pending.to.clone()));
    Value::Object(object)
}

fn required_text(object: &Map<String, Value>, key: &str) -> Result<String, AliasterError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(invalid)
}

fn is_known_secret(name: &str) -> bool {
    name == crate::messages::SECRET_GMAIL_OAUTH_TOKEN
        || name == crate::messages::SECRET_SIMPLELOGIN_API_KEY
}

fn is_store_id(text: &str) -> bool {
    text.len() == STORE_ID_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn undeclared(workspace: PathBuf) -> Declaration {
    Declaration {
        workspace,
        backend: None,
        store_id: None,
        managed: Vec::new(),
        migrated_from: BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: None,
    }
}

fn assert_declaration_parent(path: &Path) -> Result<(), AliasterError> {
    let parent = path.parent().ok_or_else(invalid)?;
    let meta = fs::symlink_metadata(parent).map_err(|_| invalid())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(invalid());
    }
    if meta.uid() != current_uid() || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(())
}

fn read_exact_private(path: &Path) -> Result<Vec<u8>, AliasterError> {
    use nix::fcntl::OFlag;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = (OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW).bits();
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| invalid())?;
    if bytes.len() as u64 > crate::messages::CREDENTIAL_FILE_MAX_BYTES {
        return Err(invalid());
    }
    Ok(bytes)
}

fn current_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

fn set_mode(path: &Path, mode: u32) -> Result<(), AliasterError> {
    let mut permissions = fs::metadata(path)
        .map_err(|_| config(STORAGE_ERROR))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).map_err(|_| config(STORAGE_ERROR))
}

fn invalid() -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, DECLARATION_INVALID)
}

fn config(message: &str) -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, message)
}
