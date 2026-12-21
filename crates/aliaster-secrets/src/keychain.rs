//! Keychain accounts use service `"aliaster"` and account `"<store_id>/<name>"`,
//! matching Python `keychain_username`.
//!
//! The Security framework backend is compiled only for `target_os = "macos"`.
//! Other targets fail closed unless the caller injects a [`KeychainBackend`]
//! (tests use [`MemoryKeychain`]).

use crate::messages::{
    KEYCHAIN_OPERATION_FAILED, KEYCHAIN_UNAVAILABLE, KEYRING_SERVICE, SECRET_GMAIL_OAUTH_TOKEN,
    SECRET_GMAIL_REFRESH_CACHE, SECRET_SIMPLELOGIN_API_KEY,
};
use aliaster_core::{AliasterError, ErrorCode, SecretKey, SecretSource};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub fn keychain_account(store_id: &str, name: &str) -> String {
    format!("{store_id}/{name}")
}

pub fn keychain_name(key: SecretKey) -> Option<&'static str> {
    match key {
        SecretKey::SimpleLoginApiKey => Some(SECRET_SIMPLELOGIN_API_KEY),
        SecretKey::GmailOAuthSeed => Some(SECRET_GMAIL_OAUTH_TOKEN),
        SecretKey::GmailOAuthRefreshCache => Some(SECRET_GMAIL_REFRESH_CACHE),
        SecretKey::McpHttpBearerToken => None,
    }
}

pub trait KeychainBackend: Send + Sync {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, AliasterError>;
    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &[u8],
    ) -> Result<(), AliasterError>;
    fn delete_password(&self, service: &str, account: &str) -> Result<(), AliasterError>;
}

/// Process-local keychain. Debug output does not include secret bytes.
#[derive(Default)]
pub struct MemoryKeychain {
    entries: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

impl fmt::Debug for MemoryKeychain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|guard| guard.len()).unwrap_or(0);
        formatter
            .debug_struct("MemoryKeychain")
            .field("entries", &count)
            .finish()
    }
}

impl KeychainBackend for MemoryKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, AliasterError> {
        let guard = self.entries.lock().map_err(|_| keychain_failed())?;
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned()
            .map(Zeroizing::new))
    }

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &[u8],
    ) -> Result<(), AliasterError> {
        let mut guard = self.entries.lock().map_err(|_| keychain_failed())?;
        guard.insert(
            (service.to_string(), account.to_string()),
            password.to_vec(),
        );
        Ok(())
    }

    fn delete_password(&self, service: &str, account: &str) -> Result<(), AliasterError> {
        let mut guard = self.entries.lock().map_err(|_| keychain_failed())?;
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

pub struct KeychainSecretSource<B: KeychainBackend> {
    pub store_id: String,
    pub backend: B,
}

impl<B: KeychainBackend> fmt::Debug for KeychainSecretSource<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeychainSecretSource")
            .field("service", &KEYRING_SERVICE)
            .field("store_id", &self.store_id)
            .finish()
    }
}

impl<B: KeychainBackend> KeychainSecretSource<B> {
    pub fn new(store_id: impl Into<String>, backend: B) -> Self {
        Self {
            store_id: store_id.into(),
            backend,
        }
    }

    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), AliasterError> {
        let account = keychain_account(&self.store_id, name);
        self.backend.set_password(KEYRING_SERVICE, &account, value)
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, AliasterError> {
        let account = keychain_account(&self.store_id, name);
        self.backend.get_password(KEYRING_SERVICE, &account)
    }
}

impl<B: KeychainBackend> SecretSource for KeychainSecretSource<B> {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    fn resolve_secret(&self, key: SecretKey) -> Result<Zeroizing<Vec<u8>>, AliasterError> {
        let Some(name) = keychain_name(key) else {
            return Err(AliasterError::new(
                ErrorCode::IdentityConfigError,
                "secret is not configured: mcp-http-bearer-token",
            ));
        };
        self.get(name)?.ok_or_else(|| {
            AliasterError::new(
                ErrorCode::IdentityConfigError,
                format!("secret is not configured: {name}"),
            )
        })
    }

    fn secret_digest(&self, key: SecretKey) -> Result<String, AliasterError> {
        let bytes = self.resolve_secret(key)?;
        Ok(format!("{:x}", Sha256::digest(bytes.as_slice())))
    }
}

#[cfg(target_os = "macos")]
pub struct MacOsKeychain;

#[cfg(target_os = "macos")]
impl KeychainBackend for MacOsKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, AliasterError> {
        match security_framework::passwords::get_generic_password(service, account) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(err) if err.code() == -25300 => Ok(None),
            Err(_) => Err(keychain_failed()),
        }
    }

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &[u8],
    ) -> Result<(), AliasterError> {
        security_framework::passwords::set_generic_password(service, account, password)
            .map_err(|_| keychain_failed())
    }

    fn delete_password(&self, service: &str, account: &str) -> Result<(), AliasterError> {
        match security_framework::passwords::delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == -25300 => Ok(()),
            Err(_) => Err(keychain_failed()),
        }
    }
}

pub fn native_keychain_compiled() -> bool {
    cfg!(target_os = "macos")
}

/// Linux and other headless hosts default to a 0600 file. macOS defaults to keychain.
pub fn default_secret_backend() -> &'static str {
    if cfg!(target_os = "macos") {
        "keychain"
    } else {
        "file"
    }
}

fn keychain_failed() -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, KEYCHAIN_OPERATION_FAILED)
}

pub fn keychain_unavailable() -> AliasterError {
    AliasterError::new(ErrorCode::IdentityConfigError, KEYCHAIN_UNAVAILABLE)
}
