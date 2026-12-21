//! Workspace open, credential seeds, and facade construction.
//!
//! Live Gmail and SimpleLogin objects come from their crates. This module does
//! not send HTTP. Fake mode (`ALIASTER_GMAIL_FAKE`) uses the file mailbox.

use crate::build_info::binary_build;
use crate::WorkspaceArgs;
use aliaster_core::{
    parse_identities_yaml, AliasProvider, AliasterError, ErrorCode, IdentitiesDocument,
    MailTransport, SecretKey, SecretSource,
};
use aliaster_engine::EngineWorkspace;
use aliaster_mcp::{FileAliasProvider, FileMailbox};
use aliaster_provider_sl::{SessionSettings, SimpleLoginProvider};
use aliaster_secrets::{active_credential_file, Declaration, RankedSecretSource, ResolveEnv};
use aliaster_store::{CaseStore, OpenOptions, StartupPurpose};
use aliaster_transport_gmail::{GmailSettings, GmailTransport};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub struct Paths {
    pub workspace: PathBuf,
    pub identities: PathBuf,
    pub cases: Option<PathBuf>,
}

pub struct Loaded {
    pub paths: Paths,
    pub workspace: EngineWorkspace,
    pub store: CaseStore,
    pub fake: bool,
    pub agent: String,
    pub declaration: Declaration,
    pub environ: BTreeMap<String, String>,
    pub dotenv: BTreeMap<String, String>,
}

type FacadePair = (Box<dyn MailTransport>, Option<Box<dyn AliasProvider>>);

pub struct Facades {
    pub transport: Box<dyn MailTransport>,
    pub provider: Option<Box<dyn AliasProvider>>,
    pub seeds: Vec<String>,
    pub digest: String,
}

pub fn gmail_fake() -> bool {
    match std::env::var("ALIASTER_GMAIL_FAKE") {
        Ok(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

pub fn resolve_paths(flag: Option<&Path>) -> Result<Paths, AliasterError> {
    let cases = std::env::var("ALIASTER_CASES")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    if let Some(workspace) = flag {
        return checked_paths(Paths {
            identities: workspace.join("identities.yaml"),
            workspace: workspace.to_path_buf(),
            cases,
        });
    }
    if let Ok(config) = std::env::var("ALIASTER_CONFIG") {
        let config = config.trim();
        if !config.is_empty() {
            let identities = PathBuf::from(config);
            let workspace = identities
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            return checked_paths(Paths {
                workspace,
                identities,
                cases,
            });
        }
    }
    let workspace = std::env::current_dir()
        .map_err(|_| AliasterError::config("the working directory is not available"))?;
    checked_paths(Paths {
        identities: workspace.join("identities.yaml"),
        workspace,
        cases,
    })
}

fn checked_paths(paths: Paths) -> Result<Paths, AliasterError> {
    let name = paths
        .identities
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if name != "identities.yaml" {
        return Err(AliasterError::config(
            "ALIASTER_CONFIG must name identities.yaml. The engine reads <workspace>/identities.yaml and will not use a different file.",
        ));
    }
    Ok(paths)
}

pub fn open_loaded(
    args: &WorkspaceArgs,
    purpose: StartupPurpose,
    agent: &str,
) -> Result<Loaded, AliasterError> {
    open_workspace_store(args, purpose, agent, false)
}

/// Same credential reads as [`open_loaded`], but the case store is read-only
/// and does not take `workspace.lock`.
pub fn open_readonly(
    args: &WorkspaceArgs,
    purpose: StartupPurpose,
    agent: &str,
) -> Result<Loaded, AliasterError> {
    open_workspace_store(args, purpose, agent, true)
}

fn open_workspace_store(
    args: &WorkspaceArgs,
    purpose: StartupPurpose,
    agent: &str,
    read_only: bool,
) -> Result<Loaded, AliasterError> {
    let paths = resolve_paths(args.workspace.as_deref())?;
    let fake = gmail_fake();
    let environ = std::env::vars().collect();
    let dotenv = load_dotenv(&paths.workspace);
    let declaration = load_declaration_or_undeclared(&paths.workspace)?;
    let seeds = match purpose {
        StartupPurpose::Business | StartupPurpose::Verify => {
            credential_seeds(fake, &declaration, &environ, &dotenv)?
        }
        StartupPurpose::Doctor | StartupPurpose::Rollback => {
            credential_seeds_lenient(fake, &declaration, &environ, &dotenv)
        }
    };
    let workspace = EngineWorkspace {
        root: paths.workspace.clone(),
        build: binary_build(),
        credential_seed_digests: seeds,
    };
    let mut options = OpenOptions::new(&paths.workspace, workspace.build.clone()).purpose(purpose);
    if let Some(cases) = &paths.cases {
        options = options.cases_path(cases);
    }
    if let Ok(exe) = std::env::current_exe() {
        options = options.executable(exe);
    }
    let store = if read_only {
        CaseStore::open_readonly(options)?
    } else {
        CaseStore::open(options)?
    };
    Ok(Loaded {
        paths,
        workspace,
        store,
        fake,
        agent: agent.trim().to_string(),
        declaration,
        environ,
        dotenv,
    })
}

pub fn secret_source<'a>(loaded: &'a Loaded) -> RankedSecretSource<'a> {
    RankedSecretSource {
        declaration: &loaded.declaration,
        keychain: None,
        env: ResolveEnv {
            environ: &loaded.environ,
            dotenv: &loaded.dotenv,
            op: None,
        },
    }
}

pub fn read_identities(loaded: &Loaded) -> Result<IdentitiesDocument, AliasterError> {
    read_identities_at(&loaded.paths.identities)
}

fn read_identities_at(path: &Path) -> Result<IdentitiesDocument, AliasterError> {
    let text = fs::read_to_string(path).map_err(|_| {
        AliasterError::config(
            "identities.yaml is missing. identities.example.yaml is a template only and is never loaded automatically.",
        )
    })?;
    parse_identities_yaml(&text)
}

/// SEND needs an AliasProvider. REPLY is delivered by the mail transport and
/// stays available when no alias credential is configured. A missing SEND
/// credential must not leave the gate open for a later `mail.send_mail`.
pub fn claims_send(document: &IdentitiesDocument) -> bool {
    claims_grant(document, "SEND")
}

fn claims_grant(document: &IdentitiesDocument, grant: &str) -> bool {
    document
        .policy
        .grants
        .values()
        .any(|grants| grants.iter().any(|item| item == grant))
}

/// Detail for a claimed SEND binding whose credential *file* cannot be
/// read. `None` when no file path is configured (an inline env value, an
/// explicit empty deny, or no credential at all). The detail names
/// `SIMPLELOGIN_API_KEY` and the path. It never contains file bytes.
pub fn missing_alias_credential_file(loaded: &Loaded) -> Option<String> {
    missing_alias_credential_file_at(&loaded.paths.workspace, &loaded.environ, &loaded.dotenv)
}

fn missing_alias_credential_file_at(
    workspace: &Path,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
) -> Option<String> {
    match active_credential_file(SecretKey::SimpleLoginApiKey, workspace, environ, dotenv) {
        Ok(Some(file)) => Some(format!(
            "SIMPLELOGIN_API_KEY credential file is missing or unreadable: {}",
            file.path
        )),
        Ok(None) => None,
        Err(err) => Some(err.message),
    }
}

pub fn ensure_claimed_alias_binding(loaded: &Loaded) -> Result<(), AliasterError> {
    let document = read_identities(loaded)?;
    if !claims_send(&document) {
        return Ok(());
    }
    let source = secret_source(loaded);
    if source.resolve_secret(SecretKey::SimpleLoginApiKey).is_ok() {
        return Ok(());
    }
    Err(alias_binding_unavailable(
        &loaded.paths.workspace,
        &loaded.environ,
        &loaded.dotenv,
    ))
}

fn alias_binding_unavailable(
    workspace: &Path,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
) -> AliasterError {
    let extra = missing_alias_credential_file_at(workspace, environ, dotenv)
        .map(|detail| format!("; {detail}"))
        .unwrap_or_default();
    AliasterError::config(format!(
        "AliasProvider binding claimed by SEND cannot be constructed; MCP does not defer failure until mail.send_mail or fall back to Gmail{extra}"
    ))
}

pub fn credential_seeds(
    fake: bool,
    declaration: &Declaration,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
) -> Result<Vec<String>, AliasterError> {
    let source = RankedSecretSource {
        declaration,
        keychain: None,
        env: ResolveEnv {
            environ,
            dotenv,
            op: None,
        },
    };
    if fake {
        let mut seeds = vec![sha256_hex(b"aliaster-gmail-fake-v1")];
        if let Some(digest) = optional_digest(&source, SecretKey::SimpleLoginApiKey)? {
            seeds.push(digest);
        }
        return Ok(seeds);
    }
    let gmail = source.secret_digest(SecretKey::GmailOAuthSeed).map_err(|_| {
        AliasterError::config(
            "live Gmail token is not available. Run `aliaster gmail authorize` and keep the token in a 0600 file.",
        )
    })?;
    let mut seeds = vec![gmail];
    if let Some(digest) = optional_digest(&source, SecretKey::SimpleLoginApiKey)? {
        seeds.push(digest);
    }
    Ok(seeds)
}

/// Seeds for doctor, secrets, discover, and rollback. A missing Gmail token
/// does not block the command.
pub fn credential_seeds_lenient(
    fake: bool,
    declaration: &Declaration,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
) -> Vec<String> {
    let source = RankedSecretSource {
        declaration,
        keychain: None,
        env: ResolveEnv {
            environ,
            dotenv,
            op: None,
        },
    };
    if fake {
        let mut seeds = vec![sha256_hex(b"aliaster-gmail-fake-v1")];
        if let Ok(Some(digest)) = optional_digest(&source, SecretKey::SimpleLoginApiKey) {
            seeds.push(digest);
        }
        return seeds;
    }
    let mut seeds = Vec::new();
    if let Ok(Some(digest)) = optional_digest(&source, SecretKey::GmailOAuthSeed) {
        seeds.push(digest);
    }
    if let Ok(Some(digest)) = optional_digest(&source, SecretKey::SimpleLoginApiKey) {
        seeds.push(digest);
    }
    seeds
}

pub fn session_settings(
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
    audit_fallback: &Path,
) -> Result<SessionSettings, AliasterError> {
    // Dotenv first, then the process environment, so an explicit variable wins
    // and a dotenv-only allowlist or readonly flag is still applied.
    let mut merged = Vec::new();
    for (key, value) in dotenv {
        merged.push((key.clone(), value.clone()));
    }
    for (key, value) in environ {
        merged.push((key.clone(), value.clone()));
    }
    let refs: Vec<(&str, &str)> = merged
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    SessionSettings::from_entries(refs, audit_fallback)
}

pub fn absolute_path(path: &Path) -> Result<PathBuf, AliasterError> {
    if path.exists() {
        return fs::canonicalize(path)
            .map_err(|_| AliasterError::config(format!("could not resolve {}", path.display())));
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => std::env::current_dir()
            .map_err(|_| AliasterError::config("the working directory is not available"))?,
    };
    let name = path.file_name().ok_or_else(|| {
        AliasterError::config(format!("path has no file name: {}", path.display()))
    })?;
    let parent = if parent.exists() {
        fs::canonicalize(&parent)
    } else {
        let cwd = std::env::current_dir()
            .map_err(|_| AliasterError::config("the working directory is not available"))?;
        fs::canonicalize(cwd.join(&parent))
    }
    .map_err(|_| AliasterError::config(format!("could not resolve {}", path.display())))?;
    Ok(parent.join(name))
}

pub trait FacadeHost {
    fn paths(&self) -> &Paths;
    fn is_fake(&self) -> bool;
    fn declaration(&self) -> &Declaration;
    fn environ(&self) -> &BTreeMap<String, String>;
    fn dotenv(&self) -> &BTreeMap<String, String>;
}

impl FacadeHost for Loaded {
    fn paths(&self) -> &Paths {
        &self.paths
    }
    fn is_fake(&self) -> bool {
        self.fake
    }
    fn declaration(&self) -> &Declaration {
        &self.declaration
    }
    fn environ(&self) -> &BTreeMap<String, String> {
        &self.environ
    }
    fn dotenv(&self) -> &BTreeMap<String, String> {
        &self.dotenv
    }
}

pub fn build_facades(loaded: &Loaded) -> Result<Facades, AliasterError> {
    build_facades_view(loaded)
}

pub fn build_facades_view(loaded: &impl FacadeHost) -> Result<Facades, AliasterError> {
    let document = read_identities_at(&loaded.paths().identities)?;
    let source = RankedSecretSource {
        declaration: loaded.declaration(),
        keychain: None,
        env: ResolveEnv {
            environ: loaded.environ(),
            dotenv: loaded.dotenv(),
            op: None,
        },
    };
    if claims_send(&document) {
        source
            .resolve_secret(SecretKey::SimpleLoginApiKey)
            .map_err(|_| {
                alias_binding_unavailable(
                    &loaded.paths().workspace,
                    loaded.environ(),
                    loaded.dotenv(),
                )
            })?;
    }
    let seeds = credential_seeds(
        loaded.is_fake(),
        loaded.declaration(),
        loaded.environ(),
        loaded.dotenv(),
    )?;
    let (transport, provider) = if loaded.is_fake() {
        fake_facades(loaded.paths(), &document, &source)?
    } else {
        live_facades(
            &document,
            &source,
            loaded.environ(),
            loaded.dotenv(),
            &loaded.paths().workspace,
        )?
    };
    let identity_bytes = fs::read(&loaded.paths().identities).unwrap_or_default();
    let digest = facade_digest(&seeds, &identity_bytes);
    Ok(Facades {
        transport,
        provider,
        seeds,
        digest,
    })
}

fn fake_facades(
    paths: &Paths,
    document: &IdentitiesDocument,
    source: &RankedSecretSource<'_>,
) -> Result<FacadePair, AliasterError> {
    let mut aliases = BTreeMap::new();
    for identity in &document.identities {
        aliases.insert(identity.name.clone(), identity.public_alias.clone());
    }
    let mailbox = FileMailbox::open(
        paths.workspace.join(".aliaster").join("fake-mailbox.json"),
        aliases,
    )?;
    let provider = if claims_send(document)
        || optional_digest(source, SecretKey::SimpleLoginApiKey)?.is_some()
    {
        Some(Box::new(FileAliasProvider::open(
            paths
                .workspace
                .join(".aliaster")
                .join("fake-alias-binds.json"),
        )?) as Box<dyn AliasProvider>)
    } else {
        None
    };
    Ok((Box::new(mailbox), provider))
}

fn live_facades(
    document: &IdentitiesDocument,
    source: &RankedSecretSource<'_>,
    environ: &BTreeMap<String, String>,
    dotenv: &BTreeMap<String, String>,
    workspace: &Path,
) -> Result<FacadePair, AliasterError> {
    let transport = GmailTransport::connect(source, GmailSettings::default()).map_err(|_| {
        AliasterError::config(
            "live Gmail token is not available. Run `aliaster gmail authorize` and keep the token in a 0600 file.",
        )
    })?;
    let provider = if claims_send(document)
        || optional_digest(source, SecretKey::SimpleLoginApiKey)?.is_some()
    {
        let mut settings =
            session_settings(environ, dotenv, &workspace.join(".aliaster/audit.jsonl"))?;
        settings.discovery = false;
        Some(Box::new(SimpleLoginProvider::connect(source, settings)?) as Box<dyn AliasProvider>)
    } else {
        None
    };
    Ok((Box::new(transport), provider))
}

pub fn optional_digest(
    source: &RankedSecretSource<'_>,
    key: SecretKey,
) -> Result<Option<String>, AliasterError> {
    match source.secret_digest(key) {
        Ok(digest) => Ok(Some(digest)),
        // A missing registration/state file must not block `policy set`.
        // `verify` checks the claimed binding itself and refuses to open.
        Err(err)
            if err.message.contains("secret is not configured")
                || err.message.contains("credential file") =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn facade_digest(seeds: &[String], identities: &[u8]) -> String {
    let mut hasher = Sha256::new();
    for seed in seeds {
        hasher.update(seed.as_bytes());
        hasher.update([0]);
    }
    hasher.update(identities);
    format!("{:x}", hasher.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn load_dotenv(workspace: &Path) -> BTreeMap<String, String> {
    let path = workspace.join(".env");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return BTreeMap::new();
    };
    if !meta.file_type().is_file() {
        return BTreeMap::new();
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        map.insert(key.trim().to_string(), value.trim().to_string());
    }
    map
}

fn load_declaration_or_undeclared(workspace: &Path) -> Result<Declaration, AliasterError> {
    if !workspace.exists() {
        return Err(AliasterError::config(format!(
            "workspace does not exist: {}",
            workspace.display()
        )));
    }
    aliaster_secrets::load_declaration(workspace)
}

pub fn require_agent(explicit: Option<&str>) -> Result<String, AliasterError> {
    let from_flag = explicit.map(str::trim).filter(|value| !value.is_empty());
    let from_env = std::env::var("ALIASTER_AGENT")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    match from_flag.map(str::to_string).or(from_env) {
        Some(agent) => Ok(agent),
        None => Err(AliasterError::new(
            ErrorCode::IdentityConfigError,
            "ALIASTER_AGENT is required so MCP calls are attributable to one principal",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const YAML: &str = r#"
identities:
  paper:
    alias: paper@example.edu
    mailbox: personal-gmail
    state: ACTIVE
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    planner:
      - SEND
  new_send_recipients:
    mode: allow-all
    allow_all_confirmed: true
  daily_quota:
    default: 20
"#;

    struct Host<'a> {
        paths: &'a Paths,
        workspace: EngineWorkspace,
        declaration: &'a Declaration,
        environ: &'a BTreeMap<String, String>,
        dotenv: &'a BTreeMap<String, String>,
    }

    impl FacadeHost for Host<'_> {
        fn paths(&self) -> &Paths {
            self.paths
        }
        fn is_fake(&self) -> bool {
            true
        }
        fn declaration(&self) -> &Declaration {
            self.declaration
        }
        fn environ(&self) -> &BTreeMap<String, String> {
            self.environ
        }
        fn dotenv(&self) -> &BTreeMap<String, String> {
            self.dotenv
        }
    }

    #[test]
    fn reload_rehashes_a_replaced_simplelogin_key_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key_dir = dir.path().join("keys");
        fs::create_dir(&key_dir).unwrap();
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let key = key_dir.join("sl.key");
        fs::write(&key, b"alpha-key-value-not-real").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dir.path().join("identities.yaml"), YAML).unwrap();
        let mut environ = BTreeMap::new();
        environ.insert(
            "SIMPLELOGIN_API_KEY_FILE".to_string(),
            key.display().to_string(),
        );
        let dotenv = BTreeMap::new();
        let declaration = Declaration {
            workspace: dir.path().to_path_buf(),
            backend: None,
            store_id: None,
            managed: Vec::new(),
            migrated_from: BTreeMap::new(),
            pending: None,
            created_for_realpath_sha256: None,
        };
        let paths = Paths {
            workspace: dir.path().to_path_buf(),
            identities: dir.path().join("identities.yaml"),
            cases: None,
        };
        let host = Host {
            paths: &paths,
            workspace: EngineWorkspace {
                root: dir.path().to_path_buf(),
                build: binary_build(),
                credential_seed_digests: Vec::new(),
            },
            declaration: &declaration,
            environ: &environ,
            dotenv: &dotenv,
        };
        let first = super::build_facades_view(&host).unwrap();
        fs::write(&key, b"beta-key-value-not-real").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let second = super::build_facades_view(&host).unwrap();
        assert_ne!(first.digest, second.digest);
        assert_ne!(first.seeds, second.seeds);
        assert!(host.workspace.credential_seed_digests.is_empty());
    }

    #[test]
    fn dotenv_settings_survive_when_the_process_overrides_one_key() {
        let mut dotenv = BTreeMap::new();
        dotenv.insert(
            "ALIASTER_DOMAIN_ALLOWLIST".to_string(),
            "vendor.example".to_string(),
        );
        dotenv.insert("ALIASTER_READONLY".to_string(), "1".to_string());
        let mut environ = BTreeMap::new();
        environ.insert(
            "ALIASTER_DOMAIN_ALLOWLIST".to_string(),
            "other.example".to_string(),
        );
        let audit = Path::new("/tmp/aliaster-audit.jsonl");
        let overridden = session_settings(&environ, &dotenv, audit).unwrap();
        assert_eq!(
            overridden.domain_allowlist,
            vec!["other.example".to_string()]
        );
        assert!(overridden.readonly);
        let dotenv_only = session_settings(&BTreeMap::new(), &dotenv, audit).unwrap();
        assert_eq!(
            dotenv_only.domain_allowlist,
            vec!["vendor.example".to_string()]
        );
        assert!(dotenv_only.readonly);
    }
}
