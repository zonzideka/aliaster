//! Operator messages. They name the failing check and never include secret bytes.

pub const DECLARATION_INVALID: &str =
    "SECRET_BACKEND_DECLARATION_INVALID: secret backend declaration is invalid";
pub const MIGRATION_PENDING: &str = "SECRET_BACKEND_MIGRATION_PENDING: migration is pending; rerun aliaster secrets migrate or pass --abort";
pub const KEYCHAIN_UNAVAILABLE: &str =
    "SECRET_BACKEND_KEYCHAIN_UNAVAILABLE: system keychain is unavailable";
pub const KEYCHAIN_OPERATION_FAILED: &str = "system keychain operation failed";
pub const LOCK_BUSY: &str = "SECRET_BACKEND_BUSY: secret store is busy";
pub const UNDECLARED_WRITE: &str = "SECRET_BACKEND_UNDECLARED_WRITE: run aliaster secrets migrate or secrets init --backend file first";
pub const SET_UNSUPPORTED_FILE: &str =
    "SECRET_BACKEND_SET_UNSUPPORTED: file-backend secrets stay on the main file path";
pub const STORAGE_ERROR: &str = "secret store requires a private directory and regular 0600 files";
pub const OP_FAILED: &str = "1password op read failed";
pub const OP_INVALID: &str = "1password reference is invalid";

pub const KEYRING_SERVICE: &str = "aliaster";
pub const SECRET_SIMPLELOGIN_API_KEY: &str = "simplelogin-api-key";
pub const SECRET_GMAIL_OAUTH_TOKEN: &str = "gmail-oauth-token";
pub const SECRET_GMAIL_REFRESH_CACHE: &str = "gmail-oauth-refresh-cache";
pub const BACKEND_FILE: &str = "file";
pub const BACKEND_KEYCHAIN: &str = "keychain";
pub const DECLARATION_FILENAME: &str = ".aliaster-secrets.json";
pub const LOCK_FILENAME: &str = ".aliaster-secrets.lock";
pub const CREDENTIAL_FILE_MAX_BYTES: u64 = 1024 * 1024;
