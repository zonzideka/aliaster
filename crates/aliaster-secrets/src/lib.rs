//! Secret sources for milestone M1.
//!
//! Ranked resolution is explicit process env, then macOS Keychain (service
//! `"aliaster"`, account `"<store_id>/<name>"`), then 1Password `op://`
//! references, then a strict 0600 file. Linux defaults to the file backend.
//! The native Security framework keychain is `cfg(target_os = "macos")`.
//! On other targets a caller-supplied [`KeychainBackend`] is required.

#![forbid(unsafe_code)]

mod credential_paths;
mod declaration;
mod files;
mod flock;
mod keychain;
mod messages;
mod op;
mod resolve;

pub use credential_paths::{
    expand_user, is_vault_placeholder, merged_credential_files, recorded_credential_path,
};
pub use declaration::{
    load_declaration, save_declaration, workspace_realpath_digest, Declaration, MigratedSource,
    PendingMigration,
};
pub use files::read_credential_file;
pub use flock::{SecretLocks, SecretsFileLock};
pub use keychain::{
    default_secret_backend, keychain_account, native_keychain_compiled, KeychainBackend,
    KeychainSecretSource, MemoryKeychain,
};
pub use messages::{
    BACKEND_FILE, BACKEND_KEYCHAIN, DECLARATION_FILENAME, KEYRING_SERVICE, LOCK_FILENAME,
    SECRET_GMAIL_OAUTH_TOKEN, SECRET_GMAIL_REFRESH_CACHE, SECRET_SIMPLELOGIN_API_KEY,
};
pub use op::{OpCli, OpReader};
pub use resolve::{
    active_credential_file, put_keychain_secret, resolve_secret, ActiveCredentialFile,
    RankedSecretSource, ResolveEnv,
};

pub use aliaster_core::{SecretKey, SecretSource};
