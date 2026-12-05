//! Secret resolution order (decision R6, explicit env first):
//!
//! 1. Explicit process env, including an empty value (fail closed) and `op://`.
//!    A `${secret:}` / `${secret_file:}` placeholder is absent, not a value.
//! 2. Declared keychain when `Declaration::is_keychain_read` is true.
//! 3. A dotenv `op://` reference.
//! 4. A strict 0600 file. Path precedence is explicit env var, then dotenv,
//!    then workspace registration/state `credential_files`, then nothing.
//!    See `credential_paths`.

use crate::credential_paths::{expand_user, is_vault_placeholder, recorded_credential_path};
use crate::declaration::Declaration;
use crate::files::read_credential_file;
use crate::keychain::{keychain_name, keychain_unavailable, KeychainBackend};
use crate::messages::{
    BACKEND_FILE, MIGRATION_PENDING, SECRET_GMAIL_OAUTH_TOKEN, SECRET_GMAIL_REFRESH_CACHE,
    SECRET_SIMPLELOGIN_API_KEY, SET_UNSUPPORTED_FILE, UNDECLARED_WRITE,
};
use crate::op::{validate_reference, OpReader};
use aliaster_core::{AliasterError, ErrorCode, SecretKey, SecretSource};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

pub struct ResolveEnv<'a> {
    pub environ: &'a BTreeMap<String, String>,
    pub dotenv: &'a BTreeMap<String, String>,
    pub op: Option<&'a dyn OpReader>,
}

struct Binding {
    value_env: Option<&'static str>,
    file_env: Option<&'static str>,
    value_is_path: bool,
    label: &'static str,
}

fn binding(key: SecretKey) -> Binding {
    match key {
        SecretKey::SimpleLoginApiKey => Binding {
            value_env: Some("SIMPLELOGIN_API_KEY"),
            file_env: Some("SIMPLELOGIN_API_KEY_FILE"),
            value_is_path: false,
            label: SECRET_SIMPLELOGIN_API_KEY,
        },
        SecretKey::GmailOAuthSeed => Binding {
            value_env: Some("GMAIL_OAUTH_TOKEN_PATH"),
            file_env: None,
            value_is_path: true,
            label: SECRET_GMAIL_OAUTH_TOKEN,
        },
        SecretKey::GmailOAuthRefreshCache => Binding {
            value_env: Some("GMAIL_OAUTH_REFRESH_CACHE_PATH"),
            file_env: None,
            value_is_path: true,
            label: SECRET_GMAIL_REFRESH_CACHE,
        },
        SecretKey::McpHttpBearerToken => Binding {
            value_env: Some("ALIASTER_MCP_HTTP_TOKEN"),
            file_env: Some("ALIASTER_MCP_HTTP_TOKEN_FILE"),
            value_is_path: false,
            label: "mcp-http-bearer-token",
        },
    }
}

pub fn resolve_secret(
    declaration: &Declaration,
    keychain: Option<&dyn KeychainBackend>,
    env: &ResolveEnv<'_>,
    key: SecretKey,
) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
    let binding = binding(key);
    if let Some(name) = binding.value_env {
        if let Some(raw) = env.environ.get(name) {
            if !is_vault_placeholder(raw) {
                return resolve_explicit(raw, binding.value_is_path, name, env.op);
            }
        }
    }
    // Plan section 3.5: a process value (including an empty deny) wins, then the
    // declared backend, then `*_FILE` paths. An explicit file variable does not
    // override a keychain declaration and an empty file variable does not deny
    // one.
    if declaration.is_keychain_read() {
        if let Some(account_name) = keychain_name(key) {
            let backend = keychain.ok_or_else(keychain_unavailable)?;
            return read_keychain_account(backend, declaration, account_name);
        }
    }
    if !binding.value_is_path {
        if let Some(name) = binding.value_env {
            if let Some(raw) = env.dotenv.get(name) {
                if raw.trim().starts_with("op://") {
                    return read_op(raw, env.op);
                }
            }
        }
    }
    if let Some(located) = file_path(&binding, env) {
        if located.path.trim().is_empty() {
            return Err(explicit_deny(located.env_name));
        }
        if located.path.trim().starts_with("op://") {
            return read_op(located.path, env.op);
        }
        return read_credential_file(Path::new(located.path.trim()), located.env_name);
    }
    if let Some(name) = recorded_env_name(&binding) {
        if let Some(path) = recorded_credential_path(&declaration.workspace, name)? {
            return read_credential_file(Path::new(&path), name);
        }
    }
    Err(AliasterError::new(
        ErrorCode::IdentityConfigError,
        format!("secret is not configured: {}", binding.label),
    ))
}

/// File path that [`resolve_secret`] would open for `key` after an inline
/// process value. `Ok(None)` means an inline value, an explicit empty deny,
/// or no path at all. A registration/state conflict is an error.
pub fn active_credential_file(
    key: SecretKey,
    workspace: &Path,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
) -> Result<Option<ActiveCredentialFile>, AliasterError> {
    let binding = binding(key);
    if let Some(name) = binding.value_env {
        if let Some(raw) = environ.get(name) {
            if !is_vault_placeholder(raw) {
                if !binding.value_is_path || raw.trim().is_empty() {
                    return Ok(None);
                }
                return Ok(Some(ActiveCredentialFile {
                    env_name: name,
                    path: expand_user(raw),
                }));
            }
        }
    }
    let env = ResolveEnv {
        environ,
        dotenv,
        op: None,
    };
    if let Some(located) = file_path(&binding, &env) {
        if located.path.trim().is_empty() {
            return Ok(None);
        }
        return Ok(Some(ActiveCredentialFile {
            env_name: located.env_name,
            path: expand_user(located.path),
        }));
    }
    if let Some(name) = recorded_env_name(&binding) {
        if let Some(path) = recorded_credential_path(workspace, name)? {
            return Ok(Some(ActiveCredentialFile {
                env_name: name,
                path,
            }));
        }
    }
    Ok(None)
}

/// Path selected for a secret, plus the env name used in errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveCredentialFile {
    pub env_name: &'static str,
    pub path: String,
}

struct LocatedFile<'a> {
    env_name: &'static str,
    path: &'a str,
}

fn recorded_env_name(binding: &Binding) -> Option<&'static str> {
    binding.value_env.or(binding.file_env)
}

fn read_keychain_account(
    backend: &dyn KeychainBackend,
    declaration: &Declaration,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
    let store_id = declaration
        .store_id
        .clone()
        .filter(|id| !id.is_empty())
        .or_else(|| {
            declaration
                .pending
                .as_ref()
                .map(|pending| pending.store_id.clone())
        })
        .ok_or_else(keychain_unavailable)?;
    let account = crate::keychain::keychain_account(&store_id, name);
    backend
        .get_password(crate::messages::KEYRING_SERVICE, &account)?
        .ok_or_else(|| {
            AliasterError::new(
                ErrorCode::IdentityConfigError,
                format!("secret is not configured: {name}"),
            )
        })
}

pub fn put_keychain_secret(
    declaration: &Declaration,
    keychain: &dyn KeychainBackend,
    name: &str,
    value: &[u8],
) -> Result<(), AliasterError> {
    if declaration.pending.is_some() {
        return Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            MIGRATION_PENDING,
        ));
    }
    if declaration.is_undeclared() {
        return Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            UNDECLARED_WRITE,
        ));
    }
    if declaration.backend.as_deref() == Some(BACKEND_FILE) {
        return Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            SET_UNSUPPORTED_FILE,
        ));
    }
    let store_id = declaration
        .store_id
        .as_deref()
        .ok_or_else(keychain_unavailable)?;
    let account = crate::keychain::keychain_account(store_id, name);
    keychain.set_password(crate::messages::KEYRING_SERVICE, &account, value)
}

fn resolve_explicit(
    raw: &str,
    value_is_path: bool,
    env_name: &str,
    op: Option<&dyn OpReader>,
) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
    if raw.trim().is_empty() {
        return Err(explicit_deny(env_name));
    }
    if raw.trim().starts_with("op://") {
        return read_op(raw, op);
    }
    if value_is_path {
        return read_credential_file(Path::new(raw.trim()), env_name);
    }
    Ok(Zeroizing::new(raw.as_bytes().to_vec()))
}

fn read_op(raw: &str, op: Option<&dyn OpReader>) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
    let reference = raw.trim();
    validate_reference(reference)?;
    let reader = op.ok_or_else(|| {
        AliasterError::new(ErrorCode::IdentityConfigError, crate::messages::OP_FAILED)
    })?;
    reader.read_reference(reference)
}

fn file_path<'a>(binding: &Binding, env: &'a ResolveEnv<'_>) -> Option<LocatedFile<'a>> {
    if binding.value_is_path {
        return non_placeholder(binding.value_env, env.dotenv).map(|path| LocatedFile {
            env_name: binding.value_env.unwrap_or(binding.label),
            path,
        });
    }
    if let Some(name) = binding.file_env {
        if let Some(path) = non_placeholder(Some(name), env.environ) {
            return Some(LocatedFile {
                env_name: name,
                path,
            });
        }
        if let Some(path) = non_placeholder(Some(name), env.dotenv) {
            return Some(LocatedFile {
                env_name: name,
                path,
            });
        }
    }
    None
}

fn non_placeholder<'a>(
    name: Option<&'static str>,
    source: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let name = name?;
    let value = source.get(name)?;
    if is_vault_placeholder(value) {
        None
    } else {
        Some(value.as_str())
    }
}

fn explicit_deny(name: &str) -> AliasterError {
    AliasterError::new(
        ErrorCode::IdentityConfigError,
        format!("SECRET_BACKEND_EXPLICIT_DENY: {name} is set empty"),
    )
}

/// `SecretSource` adapter over the ranked resolver. Holds no secret bytes.
pub struct RankedSecretSource<'a> {
    pub declaration: &'a Declaration,
    pub keychain: Option<&'a dyn KeychainBackend>,
    pub env: ResolveEnv<'a>,
}

impl SecretSource for RankedSecretSource<'_> {
    fn backend_name(&self) -> &'static str {
        if self.declaration.is_keychain_read() {
            "keychain"
        } else if self.declaration.backend.as_deref() == Some(BACKEND_FILE)
            || self.declaration.is_undeclared()
        {
            "file"
        } else {
            "ranked"
        }
    }

    fn resolve_secret(&self, key: SecretKey) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
        resolve_secret(self.declaration, self.keychain, &self.env, key)
    }

    fn secret_digest(&self, key: SecretKey) -> Result<String, AliasterError> {
        let bytes = self.resolve_secret(key)?;
        Ok(format!("{:x}", Sha256::digest(bytes.as_slice())))
    }
}
