//! `.aliaster-secrets.json` version 1 and the keychain account format.
//!
//! The Security framework backend (MacOsKeychain) is compiled only for
//! cfg(target_os = "macos"). Linux and other hosts use MemoryKeychain as the
//! mock backend. This test states that explicitly.

use aliaster_secrets::{
    load_declaration, native_keychain_compiled, put_keychain_secret, resolve_secret,
    save_declaration, workspace_realpath_digest, Declaration, KeychainBackend, MemoryKeychain,
    RankedSecretSource, ResolveEnv, SecretKey, SecretSource, KEYRING_SERVICE,
    SECRET_SIMPLELOGIN_API_KEY,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn python_declaration_and_keychain_account_round_trip() {
    // Linux CI does not compile the macOS Security framework keychain.
    // `native_keychain_compiled()` is true only on macOS; the read below uses
    // the in-memory mock keyed by the same service and account Python uses.
    assert_eq!(native_keychain_compiled(), cfg!(target_os = "macos"));

    let live = tempfile::tempdir().expect("tempdir");
    let info = python("init-keychain", live.path());
    let account = info["account"].as_str().expect("account");
    let store_id = info["store_id"].as_str().expect("store id");
    assert_eq!(account, &format!("{store_id}/{SECRET_SIMPLELOGIN_API_KEY}"));
    assert_eq!(info["service"].as_str(), Some("aliaster"));
    let secret_sha = info["secret_sha256"].as_str().expect("digest").to_string();
    let realpath = info["realpath_sha256"].as_str().expect("realpath");
    assert_eq!(
        workspace_realpath_digest(live.path()).expect("digest"),
        realpath
    );

    let declaration = load_declaration(live.path()).expect("load");
    assert_eq!(declaration.backend.as_deref(), Some("keychain"));
    assert_eq!(declaration.store_id.as_deref(), Some(store_id));
    assert_eq!(
        declaration.managed,
        vec![
            "gmail-oauth-token".to_string(),
            "simplelogin-api-key".to_string()
        ]
    );
    assert!(declaration.pending.is_none());
    assert_eq!(
        declaration.created_for_realpath_sha256.as_deref(),
        Some(realpath)
    );
    let migrated = declaration
        .migrated_from
        .get("simplelogin-api-key")
        .expect("migrated");
    assert_eq!(migrated.recorded_key, "SIMPLELOGIN_API_KEY_FILE");
    assert_eq!(migrated.sha256, secret_sha);
    assert!(!declaration
        .store_id_mismatch(live.path())
        .expect("mismatch"));
    assert!(declaration.is_keychain_read());

    let secret_path = live
        .path()
        .join(info["secret_file"].as_str().expect("file"));
    let secret_bytes = std::fs::read(&secret_path).expect("secret file");
    assert_eq!(format!("{:x}", Sha256::digest(&secret_bytes)), secret_sha);
    let keychain = MemoryKeychain::default();
    keychain
        .set_password(KEYRING_SERVICE, account, &secret_bytes)
        .expect("mock keychain");
    std::fs::write(&secret_path, vec![0_u8; secret_bytes.len()]).expect("zero");
    std::fs::remove_file(&secret_path).expect("delete");
    drop(secret_bytes);

    let environ = BTreeMap::new();
    let dotenv = BTreeMap::new();
    let resolved = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("resolve");
    assert_eq!(
        format!("{:x}", Sha256::digest(resolved.as_slice())),
        secret_sha
    );
    let rendered = format!("{keychain:?}");
    assert!(!rendered.contains("fixture-secret"));
    assert!(!rendered.contains(&secret_sha));
    let source = RankedSecretSource {
        declaration: &declaration,
        keychain: Some(&keychain),
        env: ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
    };
    assert_eq!(
        source
            .secret_digest(SecretKey::SimpleLoginApiKey)
            .expect("digest"),
        secret_sha
    );

    let pending_dir = tempfile::tempdir().expect("tempdir");
    python("init-pending", pending_dir.path());
    let pending = load_declaration(pending_dir.path()).expect("pending");
    assert!(pending.pending.is_some());
    assert_eq!(
        pending
            .pending
            .as_ref()
            .map(|item| item.prior_backend.as_str()),
        Some("K")
    );
    assert!(pending.is_keychain_read());
    let err = put_keychain_secret(&pending, &keychain, SECRET_SIMPLELOGIN_API_KEY, b"unused")
        .expect_err("pending");
    assert!(err.to_string().contains(
        "SECRET_BACKEND_MIGRATION_PENDING: migration is pending; rerun aliaster secrets migrate or pass --abort"
    ));
    assert!(!format!("{err:?}").contains("fixture-secret"));

    let roundtrip = tempfile::tempdir().expect("tempdir");
    let mut rewritten = declaration.clone();
    rewritten.workspace = roundtrip.path().to_path_buf();
    rewritten.created_for_realpath_sha256 =
        Some(workspace_realpath_digest(roundtrip.path()).expect("digest"));
    save_declaration(&rewritten).expect("save");
    let inspected = python("inspect", roundtrip.path());
    assert_eq!(inspected["backend"].as_str(), Some("keychain"));
    assert_eq!(inspected["store_id"].as_str(), Some(store_id));
    assert_eq!(inspected["version"].as_i64(), Some(1));
    assert!(inspected["pending"].is_null());
    assert_eq!(inspected["is_keychain_read"].as_bool(), Some(true));
    assert_eq!(inspected["managed"].as_array().expect("managed").len(), 2);
    assert!(inspected["migrated_from"]["simplelogin-api-key"].is_object());
    assert_eq!(
        inspected["created_for_realpath_sha256"].as_str(),
        rewritten.created_for_realpath_sha256.as_deref()
    );
}

#[test]
fn file_pending_prior_is_not_a_keychain_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let declaration = Declaration {
        workspace: dir.path().to_path_buf(),
        backend: Some("file".to_string()),
        store_id: None,
        managed: vec!["simplelogin-api-key".to_string()],
        migrated_from: BTreeMap::new(),
        pending: Some(aliaster_secrets::PendingMigration {
            to: "file".to_string(),
            store_id: String::new(),
            prior_backend: "F".to_string(),
            sources: BTreeMap::new(),
        }),
        created_for_realpath_sha256: Some(workspace_realpath_digest(dir.path()).expect("digest")),
    };
    save_declaration(&declaration).expect("save");
    let loaded = load_declaration(dir.path()).expect("load");
    assert!(!loaded.is_keychain_read());
    assert_eq!(
        loaded
            .pending
            .as_ref()
            .map(|item| item.prior_backend.as_str()),
        Some("F")
    );
}

#[test]
fn declaration_temp_symlink_is_not_followed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"keep-me").expect("victim");
    let link = dir.path().join(".aliaster-secrets.json.tmp");
    std::os::unix::fs::symlink(&victim, &link).expect("symlink");
    let declaration = Declaration {
        workspace: dir.path().to_path_buf(),
        backend: Some("file".to_string()),
        store_id: None,
        managed: Vec::new(),
        migrated_from: BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: Some(workspace_realpath_digest(dir.path()).expect("digest")),
    };
    save_declaration(&declaration).expect("save");
    assert_eq!(std::fs::read(&victim).expect("victim"), b"keep-me");
    let saved = dir.path().join(".aliaster-secrets.json");
    let meta = std::fs::symlink_metadata(&saved).expect("declaration");
    assert!(meta.file_type().is_file());
    assert!(!meta.file_type().is_symlink());
    load_declaration(dir.path()).expect("load");
}

fn python(command: &str, workspace: &Path) -> Value {
    let program = std::env::var("ALIASTER_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/py/declaration_v1.py");
    let output = Command::new(program)
        .env("PYTHONPATH", src)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(script)
        .arg(command)
        .arg(workspace)
        .output()
        .expect("python");
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let err = if err.contains("fixture-secret") {
            format!("redacted python failure ({} bytes)", err.len())
        } else {
            err.to_string()
        };
        panic!("declaration helper failed: {err}");
    }
    serde_json::from_slice(&output.stdout).expect("json stdout")
}
