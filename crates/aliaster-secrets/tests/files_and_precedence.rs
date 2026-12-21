//! 0600 reader and ranked secret resolution. Values are compared by digest.

use aliaster_secrets::{
    active_credential_file, default_secret_backend, put_keychain_secret, read_credential_file,
    resolve_secret, Declaration, KeychainBackend, MemoryKeychain, OpCli, OpReader, ResolveEnv,
    SecretKey, KEYRING_SERVICE,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

const SENTINEL: &str = "fixture-secret-value";

#[test]
fn credential_reader_rejects_loose_files_symlinks_and_git() {
    let root = tempfile::tempdir().expect("tempdir");
    let private = root.path().join("private");
    fs::create_dir(&private).expect("dir");
    chmod(&private, 0o700);
    let ok = private.join("token");
    write_mode(&ok, 0o600, SENTINEL.as_bytes());
    let bytes = read_credential_file(&ok, "SIMPLELOGIN_API_KEY_FILE").expect("read");
    assert_eq!(digest(bytes.as_slice()), digest(SENTINEL.as_bytes()));

    let loose = private.join("loose");
    write_mode(&loose, 0o644, SENTINEL.as_bytes());
    let err = read_credential_file(&loose, "SIMPLELOGIN_API_KEY_FILE").expect_err("mode");
    assert!(err.to_string().contains("group- or world-readable"));
    assert!(!err.to_string().contains(SENTINEL));

    let target = private.join("target");
    write_mode(&target, 0o600, SENTINEL.as_bytes());
    let link = private.join("link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let err = read_credential_file(&link, "SIMPLELOGIN_API_KEY_FILE").expect_err("link");
    assert!(err.to_string().contains("must not be a symlink"));
    assert!(!err.to_string().contains(SENTINEL));

    let open_dir = root.path().join("open");
    fs::create_dir(&open_dir).expect("dir");
    chmod(&open_dir, 0o755);
    let inside = open_dir.join("token");
    write_mode(&inside, 0o600, b"other");
    let err = read_credential_file(&inside, "GMAIL_OAUTH_TOKEN_PATH").expect_err("parent");
    assert!(err.to_string().contains("mode 0700"));

    let repo = root.path().join("repo");
    fs::create_dir(&repo).expect("dir");
    chmod(&repo, 0o700);
    fs::create_dir(repo.join(".git")).expect("git");
    let nested = repo.join("creds");
    fs::create_dir(&nested).expect("dir");
    chmod(&nested, 0o700);
    let git_file = nested.join("token");
    write_mode(&git_file, 0o600, b"other");
    let err = read_credential_file(&git_file, "SIMPLELOGIN_API_KEY_FILE").expect_err("git");
    assert!(err.to_string().contains("private directory"));
    assert!(!err.to_string().contains(SENTINEL));

    // A relative path is resolved from the working directory before the
    // ancestor walk, so a 0700 subdirectory of this git checkout is rejected.
    let relative_dir = std::path::PathBuf::from(format!("credential-rel-{}", std::process::id()));
    let _cleanup = DirCleanup(&relative_dir);
    fs::create_dir(&relative_dir).expect("relative dir");
    chmod(&relative_dir, 0o700);
    let relative_file = relative_dir.join("token");
    write_mode(&relative_file, 0o600, b"other");
    let err =
        read_credential_file(&relative_file, "SIMPLELOGIN_API_KEY_FILE").expect_err("relative git");
    assert!(err.to_string().contains("private directory"));
}

struct DirCleanup<'a>(&'a Path);

impl Drop for DirCleanup<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0);
    }
}

#[test]
fn resolution_order_is_env_then_keychain_then_op_then_file() {
    if cfg!(target_os = "macos") {
        assert_eq!(default_secret_backend(), "keychain");
    } else {
        assert_eq!(default_secret_backend(), "file");
    }

    let root = tempfile::tempdir().expect("tempdir");
    let private = root.path().join("private");
    fs::create_dir(&private).expect("dir");
    chmod(&private, 0o700);
    let file = private.join("api");
    write_mode(&file, 0o600, b"from-file");
    let store_id = "ab".repeat(16);
    let declaration = keychain_declaration(&store_id);
    let keychain = MemoryKeychain::default();
    let account = format!("{store_id}/simplelogin-api-key");
    keychain
        .set_password(KEYRING_SERVICE, &account, b"from-keychain")
        .expect("set");

    let mut environ = BTreeMap::from([("SIMPLELOGIN_API_KEY".to_string(), "from-env".to_string())]);
    let dotenv = BTreeMap::from([(
        "SIMPLELOGIN_API_KEY_FILE".to_string(),
        file.display().to_string(),
    )]);
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("env");
    assert_eq!(digest(got.as_slice()), digest(b"from-env"));

    environ.insert("SIMPLELOGIN_API_KEY".to_string(), "   ".to_string());
    let err = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect_err("empty");
    assert!(err.to_string().contains("SECRET_BACKEND_EXPLICIT_DENY"));
    assert!(!err.to_string().contains("from-keychain"));

    environ.insert(
        "SIMPLELOGIN_API_KEY".to_string(),
        "  from-env  ".to_string(),
    );
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("untrimmed");
    assert_eq!(digest(got.as_slice()), digest(b"  from-env  "));

    let op_reader = FakeOp {
        body: b"from-op".to_vec(),
    };
    environ.insert(
        "SIMPLELOGIN_API_KEY".to_string(),
        "op://vault/item/field".to_string(),
    );
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: Some(&op_reader),
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("op");
    assert_eq!(digest(got.as_slice()), digest(b"from-op"));

    environ.clear();
    let missing = MemoryKeychain::default();
    let err = resolve_secret(
        &declaration,
        Some(&missing),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect_err("keychain miss does not fall through");
    assert!(err.to_string().contains("secret is not configured"));
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("keychain");
    assert_eq!(digest(got.as_slice()), digest(b"from-keychain"));
    // `*_FILE` is after the declared backend, including when the variable is
    // set empty in the process environment.
    let mut file_over_keychain =
        BTreeMap::from([("SIMPLELOGIN_API_KEY_FILE".to_string(), String::new())]);
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &file_over_keychain,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("file env does not override keychain");
    assert_eq!(digest(got.as_slice()), digest(b"from-keychain"));
    file_over_keychain.insert(
        "SIMPLELOGIN_API_KEY_FILE".to_string(),
        file.display().to_string(),
    );
    let got = resolve_secret(
        &declaration,
        Some(&keychain),
        &ResolveEnv {
            environ: &file_over_keychain,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("file path does not override keychain");
    assert_eq!(digest(got.as_slice()), digest(b"from-keychain"));

    let undeclared = Declaration {
        workspace: root.path().to_path_buf(),
        backend: None,
        store_id: None,
        managed: Vec::new(),
        migrated_from: BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: None,
    };
    let mut file_env = BTreeMap::from([(
        "SIMPLELOGIN_API_KEY_FILE".to_string(),
        file.display().to_string(),
    )]);
    let got = resolve_secret(
        &undeclared,
        None,
        &ResolveEnv {
            environ: &file_env,
            dotenv: &BTreeMap::new(),
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("file");
    assert_eq!(digest(got.as_slice()), digest(b"from-file"));

    let err = put_keychain_secret(&undeclared, &keychain, "simplelogin-api-key", b"x")
        .expect_err("undeclared");
    assert!(err.to_string().contains("SECRET_BACKEND_UNDECLARED_WRITE"));
    let file_decl = Declaration {
        backend: Some("file".to_string()),
        ..undeclared.clone()
    };
    let err = put_keychain_secret(&file_decl, &keychain, "simplelogin-api-key", b"x")
        .expect_err("file backend");
    assert!(err.to_string().contains("SECRET_BACKEND_SET_UNSUPPORTED"));

    file_env.insert("SIMPLELOGIN_API_KEY".to_string(), String::new());
    let err = resolve_secret(
        &undeclared,
        Some(&keychain),
        &ResolveEnv {
            environ: &file_env,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect_err("deny");
    assert!(err.to_string().contains("SECRET_BACKEND_EXPLICIT_DENY"));

    let args = OpCli::new()
        .read_args("op://vault/item/field")
        .expect("args");
    let text: Vec<String> = args
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        text,
        vec!["op", "read", "--no-newline", "op://vault/item/field"]
    );
    assert!(OpCli::new().read_args("not-a-reference").is_err());
}

#[test]
fn credential_files_follow_env_then_registration_then_nothing() {
    let root = tempfile::tempdir().expect("tempdir");
    chmod(root.path(), 0o700);
    let private = root.path().join("private");
    fs::create_dir(&private).expect("dir");
    chmod(&private, 0o700);
    let from_registration = private.join("registration.key");
    let from_env = private.join("env.key");
    let from_state = private.join("state.key");
    write_mode(&from_registration, 0o600, b"from-registration");
    write_mode(&from_env, 0o600, b"from-env-file");
    write_mode(&from_state, 0o600, b"from-state");
    let aliaster = root.path().join(".aliaster");
    fs::create_dir(&aliaster).expect("aliaster");
    chmod(&aliaster, 0o700);
    fs::write(
        aliaster.join("mcp-registration.json"),
        serde_json::json!({
            "credential_files": {
                "SIMPLELOGIN_API_KEY": from_registration.display().to_string(),
                "GMAIL_OAUTH_TOKEN_PATH": "${secret_file:GMAIL_OAUTH_TOKEN_PATH}",
            }
        })
        .to_string(),
    )
    .expect("registration");
    fs::write(
        aliaster.join("state.json"),
        serde_json::json!({
            "selections": {
                "credential_files": {
                    "SIMPLELOGIN_API_KEY_FILE": from_registration.display().to_string(),
                    "GMAIL_OAUTH_TOKEN_PATH": "${secret:GMAIL_OAUTH_TOKEN_PATH}",
                }
            }
        })
        .to_string(),
    )
    .expect("state");

    let declaration = Declaration {
        workspace: root.path().to_path_buf(),
        backend: None,
        store_id: None,
        managed: Vec::new(),
        migrated_from: BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: None,
    };
    let environ = BTreeMap::new();
    let dotenv = BTreeMap::new();
    let got = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("registration");
    assert_eq!(digest(got.as_slice()), digest(b"from-registration"));
    let err = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &environ,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::GmailOAuthSeed,
    )
    .expect_err("placeholder is absent");
    assert!(err.to_string().contains("secret is not configured"));
    assert!(!err.to_string().contains("from-registration"));

    let mut override_env = BTreeMap::from([(
        "SIMPLELOGIN_API_KEY_FILE".to_string(),
        from_env.display().to_string(),
    )]);
    let got = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &override_env,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("env file wins");
    assert_eq!(digest(got.as_slice()), digest(b"from-env-file"));

    override_env.insert(
        "SIMPLELOGIN_API_KEY".to_string(),
        "${secret:SIMPLELOGIN_API_KEY}".to_string(),
    );
    let got = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &override_env,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("placeholder falls through to the file env");
    assert_eq!(digest(got.as_slice()), digest(b"from-env-file"));

    let inline = BTreeMap::from([("SIMPLELOGIN_API_KEY".to_string(), "from-inline".to_string())]);
    let got = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &inline,
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect("inline env wins");
    assert_eq!(digest(got.as_slice()), digest(b"from-inline"));

    fs::write(
        aliaster.join("state.json"),
        serde_json::json!({
            "selections": {
                "credential_files": {
                    "SIMPLELOGIN_API_KEY_FILE": from_state.display().to_string(),
                }
            }
        })
        .to_string(),
    )
    .expect("conflict state");
    let err = resolve_secret(
        &declaration,
        None,
        &ResolveEnv {
            environ: &BTreeMap::new(),
            dotenv: &dotenv,
            op: None,
        },
        SecretKey::SimpleLoginApiKey,
    )
    .expect_err("conflict");
    let text = err.to_string();
    assert!(text.contains("SIMPLELOGIN_API_KEY"));
    assert!(text.contains("credential file sources conflict"));
    assert!(text.contains(&from_registration.display().to_string()));
    assert!(text.contains(&from_state.display().to_string()));
    assert!(!text.contains("from-registration"));
    assert!(!text.contains("from-state"));
    assert!(!text.contains("from-env-file"));

    let located = active_credential_file(
        SecretKey::SimpleLoginApiKey,
        root.path(),
        &BTreeMap::new(),
        &dotenv,
    )
    .expect_err("conflict still reported");
    assert!(located
        .to_string()
        .contains(&from_state.display().to_string()));
}

fn keychain_declaration(store_id: &str) -> Declaration {
    Declaration {
        workspace: Path::new("/tmp").to_path_buf(),
        backend: Some("keychain".to_string()),
        store_id: Some(store_id.to_string()),
        managed: vec!["simplelogin-api-key".to_string()],
        migrated_from: BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: None,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn chmod(path: &Path, mode: u32) {
    let mut permissions = fs::metadata(path).expect("meta").permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions).expect("chmod");
}

fn write_mode(path: &Path, mode: u32, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .expect("open");
    use std::io::Write;
    file.write_all(bytes).expect("write");
}

struct FakeOp {
    body: Vec<u8>,
}

impl OpReader for FakeOp {
    fn read_reference(
        &self,
        reference: &str,
    ) -> Result<Zeroizing<Vec<u8>>, aliaster_core::AliasterError> {
        assert!(reference.starts_with("op://"));
        Ok(Zeroizing::new(self.body.clone()))
    }
}
