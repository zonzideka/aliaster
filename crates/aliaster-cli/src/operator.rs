//! Operator commands. They print status, never secret bytes or reverse aliases.

use crate::boot::{self, Loaded};
use crate::WorkspaceArgs;
use aliaster_core::{AliasProvider, AliasterError, Identity, IdentityState, InternalAliasRef};
use aliaster_engine::{
    abandon, parse_older_than, policy_set, reconcile, recover_stale, resubmit, run_doctor, verify,
    AcceptingProbe, CheckStatus, DoctorOptions, PolicyPatch, WorkspaceProbe,
};
use aliaster_provider_sl::SimpleLoginProvider;
use aliaster_secrets::{
    native_keychain_compiled, save_declaration, workspace_realpath_digest, Declaration, SecretKey,
    SecretSource, BACKEND_FILE, BACKEND_KEYCHAIN, SECRET_GMAIL_OAUTH_TOKEN,
    SECRET_SIMPLELOGIN_API_KEY,
};
use aliaster_store::{LockState, RollbackMode, RollbackOptions, StartupPurpose, WorkspaceLock};
use aliaster_transport_gmail::{authorize_gmail, AuthorizeOptions};
use async_trait::async_trait;
use clap::{Args, Subcommand};
use serde_json::json;
use std::fs::{self, OpenOptions as FsOpen};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const STARTER_IDENTITIES: &str = "\
schema_version: 1
identities:
  paper:
    alias: paper@example.com
    mailbox: personal-gmail
    state: CREATED
    send_mode: allow
mailboxes:
  personal-gmail:
    provider: gmail
    account: personal-primary
policy:
  timezone: UTC
  grants:
    planner:
      - READ
      - REPLY
      - SEND
  new_send_recipients:
    mode: allow-all
    allow_all_confirmed: true
  daily_quota:
    default: 20
";

#[derive(Args)]
pub struct InitArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
    /// `file` or `keychain`. Keychain fails closed where it is not compiled in.
    #[arg(long, default_value = "file")]
    pub secret_backend: String,
}

#[derive(Args)]
pub struct VerifyArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    /// Refresh policy proof only. The first verify cannot use this.
    #[arg(long)]
    pub offline_policy_only: bool,
}

#[derive(Args)]
pub struct DoctorArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    #[arg(long)]
    pub live: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub strict_shadows: bool,
}

#[derive(Subcommand)]
pub enum IdentityCommand {
    List(WorkspaceArgs),
    Resolve {
        name: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
    Transition {
        name: String,
        state: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    Show(WorkspaceArgs),
    Set(PolicySetArgs),
}

#[derive(Args)]
pub struct PolicySetArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    #[arg(long)]
    pub mode: Option<String>,
    #[arg(long)]
    pub quota: Option<u64>,
    #[arg(long)]
    pub recipient: Vec<String>,
    #[arg(long)]
    pub allow_all_confirmed: bool,
    /// Run `aliaster verify` after the edit.
    #[arg(long)]
    pub verify: bool,
}

#[derive(Subcommand)]
pub enum OutboxCommand {
    List(WorkspaceArgs),
    Recover {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        older_than: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
    Reconcile {
        #[arg(long)]
        request_id: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
    Resubmit {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
    Abandon {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        workspace: WorkspaceArgs,
    },
}

#[derive(Subcommand)]
pub enum SecretsCommand {
    Status(WorkspaceArgs),
    Verify(WorkspaceArgs),
}

#[derive(Subcommand)]
pub enum GmailCommand {
    Authorize {
        #[arg(long)]
        client_secrets: PathBuf,
        #[arg(long)]
        token: PathBuf,
        #[arg(long)]
        overwrite: bool,
        #[arg(long, default_value_t = 180)]
        timeout: u64,
    },
}

#[derive(Args)]
pub struct DiscoverArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    #[arg(long)]
    pub base_url: Option<String>,
}

#[derive(Args)]
pub struct RollbackArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    /// Restore the pre-cutover database snapshot. Refused once `pre_cutover_outbox_digest` changes.
    #[arg(long)]
    pub full_snapshot: bool,
    /// Cursor MCP file to restore. Defaults to `$HOME/.cursor/mcp.json`.
    #[arg(long)]
    pub cursor_mcp: Option<PathBuf>,
}

pub fn init(args: InitArgs) -> Result<i32, AliasterError> {
    let workspace = args.workspace.clone().unwrap_or(
        std::env::current_dir()
            .map_err(|_| AliasterError::config("the working directory is not available"))?,
    );
    if args.secret_backend != BACKEND_FILE && args.secret_backend != BACKEND_KEYCHAIN {
        return Err(AliasterError::config(
            "secret-backend must be file or keychain",
        ));
    }
    if args.secret_backend == BACKEND_KEYCHAIN && !native_keychain_compiled() {
        return Err(AliasterError::config(
            "keychain backend is unavailable on this platform",
        ));
    }
    fs::create_dir_all(&workspace)
        .map_err(|_| AliasterError::config("could not create the workspace"))?;
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))
        .map_err(|_| AliasterError::config("could not set the workspace mode to 0700"))?;
    let workspace = fs::canonicalize(&workspace)
        .map_err(|_| AliasterError::config("could not resolve the workspace path"))?;
    let identities = workspace.join("identities.yaml");
    if identities.exists() && !args.force {
        return Err(AliasterError::config(
            "identities.yaml already exists; pass --force to replace it",
        ));
    }
    write_private(&identities, STARTER_IDENTITIES)?;
    let declaration = declaration_for_init(&workspace, &args.secret_backend)?;
    save_declaration(&declaration)?;
    println!("initialized {}", workspace.display());
    Ok(0)
}

pub async fn verify_cmd(args: VerifyArgs) -> Result<i32, AliasterError> {
    let mut loaded = boot::open_loaded(&args.workspace, StartupPurpose::Verify, "operator")?;
    // Refuse before any digest is written. A SEND grant whose credential
    // file is missing must stay non-VERIFIED_OPEN. REPLY does not construct
    // an AliasProvider.
    boot::ensure_claimed_alias_binding(&loaded)?;
    let state = if args.offline_policy_only || loaded.fake {
        let probe = AcceptingProbe::new();
        verify(
            &mut loaded.store,
            &loaded.workspace,
            &args.workspace.actor,
            &probe,
            args.offline_policy_only,
        )
        .await?
    } else {
        let facades = boot::build_facades(&loaded)?;
        let probe = SearchProbe {
            transport: facades.transport.as_ref(),
        };
        verify(
            &mut loaded.store,
            &loaded.workspace,
            &args.workspace.actor,
            &probe,
            false,
        )
        .await?
    };
    println!("gate {}", state.as_str());
    Ok(0)
}

struct SearchProbe<'a> {
    transport: &'a dyn aliaster_core::MailTransport,
}

#[async_trait]
impl WorkspaceProbe for SearchProbe<'_> {
    async fn probe(
        &self,
        document: &aliaster_core::IdentitiesDocument,
    ) -> Result<(), AliasterError> {
        let identity = document
            .identities
            .first()
            .ok_or_else(|| AliasterError::config("verify requires at least one identity"))?;
        self.transport.search("in:inbox", identity).await?;
        Ok(())
    }
}

/// The doctor live probe is an inbox search. It does not set a Gmail refresh
/// cache, so a token refresh stays in memory and is not written.
const DOCTOR_LIVE_PROBE_WRITES_STATE: bool = false;

pub async fn doctor_cmd(args: DoctorArgs) -> Result<i32, AliasterError> {
    let loaded = boot::open_readonly(&args.workspace, StartupPurpose::Doctor, "operator")?;
    let in_use = WorkspaceLock::probe(&loaded.paths.workspace)? == LockState::Held;
    let mut report = if args.live && !loaded.fake {
        let facades = boot::build_facades(&loaded)?;
        let probe = SearchProbe {
            transport: facades.transport.as_ref(),
        };
        run_doctor(
            &loaded.store,
            &loaded.workspace,
            DoctorOptions {
                live: true,
                strict_shadows: args.strict_shadows,
                shadow_paths: &[],
                probe: Some(&probe),
                workspace_in_use: in_use,
                live_probe_writes_state: DOCTOR_LIVE_PROBE_WRITES_STATE,
            },
        )
        .await?
    } else {
        let probe = AcceptingProbe::new();
        run_doctor(
            &loaded.store,
            &loaded.workspace,
            DoctorOptions {
                live: args.live,
                strict_shadows: args.strict_shadows,
                shadow_paths: &[],
                probe: Some(&probe),
                workspace_in_use: in_use,
                live_probe_writes_state: DOCTOR_LIVE_PROBE_WRITES_STATE,
            },
        )
        .await?
    };
    attach_alias_credential_check(&loaded, &mut report);
    if args.json {
        let checks: Vec<_> = report
            .checks
            .iter()
            .map(|check| {
                json!({
                    "name": check.name,
                    "status": status_name(check.status),
                    "detail": check.detail,
                })
            })
            .collect();
        println!(
            "{}",
            json!({"ok": report.ok, "gate": report.gate.as_str(), "checks": checks})
        );
    } else {
        println!("gate {}", report.gate.as_str());
        for check in &report.checks {
            println!(
                "{} {}: {}",
                status_name(check.status),
                check.name,
                check.detail
            );
        }
    }
    Ok(if report.ok { 0 } else { 1 })
}

fn attach_alias_credential_check(loaded: &Loaded, report: &mut aliaster_engine::DoctorReport) {
    let Ok(document) = boot::read_identities(loaded) else {
        return;
    };
    if !boot::claims_send(&document) {
        return;
    }
    let source = boot::secret_source(loaded);
    let Err(err) = source.resolve_secret(SecretKey::SimpleLoginApiKey) else {
        return;
    };
    // An unset credential is not a file failure. Local doctor stays green
    // until a path is configured and that file cannot be read.
    if !err.message.contains("credential file") {
        return;
    }
    let Some(detail) = boot::missing_alias_credential_file(loaded) else {
        return;
    };
    report.checks.push(aliaster_engine::DoctorCheck {
        name: "alias_provider_credential".to_string(),
        status: CheckStatus::Fail,
        detail,
    });
    report.ok = false;
}

fn status_name(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Warn => "warn",
        CheckStatus::Fail => "fail",
    }
}

pub async fn identity_cmd(command: IdentityCommand) -> Result<i32, AliasterError> {
    match command {
        IdentityCommand::List(workspace) => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            let document = boot::read_identities(&loaded)?;
            let states = loaded.store.list_identity_states()?;
            for identity in &document.identities {
                println!(
                    "{} {} {}",
                    identity.name,
                    overlay_state(identity, &states),
                    identity.send_mode.as_str()
                );
            }
            Ok(0)
        }
        IdentityCommand::Resolve { name, workspace } => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            let document = boot::read_identities(&loaded)?;
            let identity = find_identity(&document.identities, &name)?;
            let states = loaded.store.list_identity_states()?;
            println!(
                "{} {} {} mailbox {}",
                identity.name,
                overlay_state(identity, &states),
                identity.send_mode.as_str(),
                identity.mailbox_selector
            );
            Ok(0)
        }
        IdentityCommand::Transition {
            name,
            state,
            workspace,
        } => transition(&workspace, &name, &state).await,
    }
}

async fn transition(
    workspace: &WorkspaceArgs,
    name: &str,
    target: &str,
) -> Result<i32, AliasterError> {
    let mut loaded = boot::open_loaded(workspace, StartupPurpose::Business, "operator")?;
    let document = boot::read_identities(&loaded)?;
    let identity = find_identity(&document.identities, name)?.clone();
    let states = loaded.store.list_identity_states()?;
    let current = IdentityState::parse(&overlay_state(&identity, &states))?;
    let next = current.transition(IdentityState::parse(target)?)?;
    if next.requires_alias_disable() {
        disable_remote(&loaded, &identity).await?;
    }
    let version = i64::from(identity.version.max(1));
    let linked = identity
        .linked_identity_id
        .as_ref()
        .map(|value| value.as_str().to_string());
    let id = identity.id.as_str().to_string();
    let from = current.to_string();
    let to = next.to_string();
    let actor = workspace.actor.clone();
    loaded.store.immediate(|tx| {
        tx.upsert_identity_state(&id, &to, version, linked.as_deref())?;
        tx.record_identity_event(&id, "transition", Some(&from), Some(&to), &actor, None)?;
        Ok(())
    })?;
    println!("{name} {from} -> {to}");
    Ok(0)
}

async fn disable_remote(loaded: &Loaded, identity: &Identity) -> Result<(), AliasterError> {
    let facades = boot::build_facades(loaded)?;
    let Some(provider) = facades.provider.as_ref() else {
        eprintln!("alias provider is not configured; local identity state was still updated");
        return Ok(());
    };
    let alias = InternalAliasRef {
        public_address: identity.public_alias.clone(),
        provider_alias_id: identity.bindings.alias_id.clone(),
        provider_selector: identity.alias_provider_selector.clone(),
    };
    AliasProvider::disable_alias(provider.as_ref(), &alias).await
}

pub async fn policy_cmd(command: PolicyCommand) -> Result<i32, AliasterError> {
    match command {
        PolicyCommand::Show(workspace) => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            let document = boot::read_identities(&loaded)?;
            println!("mode {}", document.policy.recipient_mode.as_str());
            println!("quota {}", document.policy.default_daily_quota);
            println!("configured {}", document.policy.configured);
            for (agent, grants) in &document.policy.grants {
                println!(
                    "grant {agent} {}",
                    grants.iter().cloned().collect::<Vec<_>>().join(",")
                );
            }
            Ok(0)
        }
        PolicyCommand::Set(args) => policy_set_cmd(args).await,
    }
}

pub async fn policy_set_cmd(args: PolicySetArgs) -> Result<i32, AliasterError> {
    let mut loaded = boot::open_loaded(&args.workspace, StartupPurpose::Business, "operator")?;
    let patch = PolicyPatch {
        mode: args.mode.clone(),
        daily_quota: args.quota,
        recipients: if args.recipient.is_empty() {
            None
        } else {
            Some(args.recipient.clone())
        },
        allow_all_confirmed: if args.allow_all_confirmed {
            Some(true)
        } else {
            None
        },
    };
    let state = policy_set(
        &mut loaded.store,
        &loaded.workspace,
        &args.workspace.actor,
        &patch,
    )?;
    println!("gate {}", state.as_str());
    let open = state.as_str() == "VERIFIED_OPEN";
    let verify_after = args.verify;
    let workspace = args.workspace;
    drop(loaded);
    if verify_after {
        return verify_cmd(VerifyArgs {
            workspace,
            offline_policy_only: false,
        })
        .await;
    }
    if !open {
        println!("Run aliaster verify to open the gate");
    }
    Ok(0)
}

pub async fn outbox_cmd(command: OutboxCommand) -> Result<i32, AliasterError> {
    match command {
        OutboxCommand::List(workspace) => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            for operation in loaded.store.list_operations()? {
                println!(
                    "{} {} {} {} {}",
                    operation.request_id,
                    operation.kind,
                    operation.state,
                    operation.identity.as_deref().unwrap_or("-"),
                    operation.case_id
                );
            }
            Ok(0)
        }
        OutboxCommand::Recover {
            request_id,
            reason,
            older_than,
            workspace,
        } => {
            let mut loaded = boot::open_loaded(&workspace, StartupPurpose::Business, "operator")?;
            let lease = parse_older_than(&older_than)?;
            let now = unix_now()?;
            let updated = recover_stale(
                &mut loaded.store,
                &request_id,
                &workspace.actor,
                &reason,
                lease,
                now,
            )?;
            println!("{} {}", updated.request_id, updated.state);
            Ok(0)
        }
        OutboxCommand::Reconcile {
            request_id,
            workspace,
        } => {
            let mut loaded = boot::open_loaded(&workspace, StartupPurpose::Business, "operator")?;
            let facades = boot::build_facades(&loaded)?;
            let outcome = reconcile(
                &mut loaded.store,
                &request_id,
                facades.transport.as_ref(),
                &workspace.actor,
            )
            .await?;
            println!(
                "{} found={} state={}",
                outcome.request_id, outcome.found, outcome.state
            );
            Ok(0)
        }
        OutboxCommand::Resubmit {
            request_id,
            reason,
            workspace,
        } => {
            eprintln!(
                "warning: resubmit can deliver a duplicate if the earlier attempt already reached the mailbox"
            );
            let mut loaded = boot::open_loaded(&workspace, StartupPurpose::Business, "operator")?;
            let facades = boot::build_facades(&loaded)?;
            let result = resubmit(
                &mut loaded.store,
                &loaded.workspace,
                facades.transport.as_ref(),
                facades.provider.as_deref(),
                &request_id,
                &workspace.actor,
                &reason,
            )
            .await?;
            println!("{}", result.to_value());
            Ok(0)
        }
        OutboxCommand::Abandon {
            request_id,
            reason,
            workspace,
        } => {
            let mut loaded = boot::open_loaded(&workspace, StartupPurpose::Business, "operator")?;
            let updated = abandon(&mut loaded.store, &request_id, &workspace.actor, &reason)?;
            println!("{} {}", updated.request_id, updated.state);
            Ok(0)
        }
    }
}

pub fn secrets_cmd(command: SecretsCommand) -> Result<i32, AliasterError> {
    match command {
        SecretsCommand::Status(workspace) => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            print_secret_status(&loaded)?;
            Ok(0)
        }
        SecretsCommand::Verify(workspace) => {
            let loaded = boot::open_loaded(&workspace, StartupPurpose::Doctor, "operator")?;
            let missing = print_secret_status(&loaded)?;
            if missing {
                Err(AliasterError::config(
                    "one or more secrets are not configured",
                ))
            } else {
                Ok(0)
            }
        }
    }
}

fn print_secret_status(loaded: &Loaded) -> Result<bool, AliasterError> {
    let source = boot::secret_source(loaded);
    println!("backend {}", source.backend_name());
    let mut missing = false;
    for (label, key) in [
        ("simplelogin_api_key", SecretKey::SimpleLoginApiKey),
        ("gmail_oauth", SecretKey::GmailOAuthSeed),
        ("gmail_refresh_cache", SecretKey::GmailOAuthRefreshCache),
        ("mcp_http_token", SecretKey::McpHttpBearerToken),
    ] {
        match source.resolve_secret(key) {
            Ok(bytes) => {
                drop(bytes);
                println!("{label} configured");
            }
            Err(_) => {
                missing = true;
                println!("{label} missing");
            }
        }
    }
    Ok(missing)
}

pub async fn gmail_cmd(command: GmailCommand) -> Result<i32, AliasterError> {
    match command {
        GmailCommand::Authorize {
            client_secrets,
            token,
            overwrite,
            timeout,
        } => {
            authorize_gmail(
                AuthorizeOptions {
                    client_secrets_path: client_secrets,
                    token_path: token,
                    overwrite,
                    timeout: Duration::from_secs(timeout),
                    token_endpoint: None,
                },
                |ready| {
                    eprintln!("{}", ready.authorization_url);
                    open_browser(&ready.authorization_url);
                },
            )
            .await?;
            eprintln!("gmail authorization stored");
            Ok(0)
        }
    }
}

fn open_browser(url: &str) {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    if Command::new(program).arg(url).spawn().is_err() {
        eprintln!("could not open a browser; open the authorization URL above");
    }
}

pub async fn discover_cmd(args: DiscoverArgs) -> Result<i32, AliasterError> {
    let loaded = boot::open_loaded(&args.workspace, StartupPurpose::Doctor, "operator")?;
    let source = boot::secret_source(&loaded);
    source
        .resolve_secret(SecretKey::SimpleLoginApiKey)
        .map_err(|_| {
            AliasterError::config(
                "SIMPLELOGIN_API_KEY is not configured; discovery did not contact the provider",
            )
        })?;
    let mut environ = loaded.environ.clone();
    if let Some(base) = args.base_url.as_deref() {
        environ.insert("SIMPLELOGIN_BASE_URL".to_string(), base.to_string());
    }
    let mut settings = boot::session_settings(
        &environ,
        &loaded.dotenv,
        &loaded.paths.workspace.join(".aliaster/audit.jsonl"),
    )?;
    settings.discovery = true;
    settings.readonly = true;
    let provider = SimpleLoginProvider::connect(&source, settings)?;
    let document = provider.session().discover().await?;
    println!("{}", document.to_value());
    Ok(0)
}

pub fn rollback_cmd(args: RollbackArgs) -> Result<i32, AliasterError> {
    let loaded = boot::open_loaded(&args.workspace, StartupPurpose::Rollback, "operator")?;
    let mode = if args.full_snapshot {
        RollbackMode::FullSnapshot
    } else {
        RollbackMode::PreserveRows
    };
    let cursor_mcp_target = args.cursor_mcp.clone().or_else(default_cursor_mcp);
    let report = loaded
        .store
        .rollback(mode, RollbackOptions { cursor_mcp_target })?;
    println!("user_version {}", report.user_version);
    for name in &report.restored {
        println!("restored {name}");
    }
    if report.reproof_required {
        print_python_regate(&report.workspace);
    }
    Ok(0)
}

fn default_cursor_mcp() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join(".cursor").join("mcp.json"))
}

fn print_python_regate(workspace: &Path) {
    let w = workspace.display();
    let bin = workspace
        .join(".venv")
        .join("bin")
        .join("aliaster")
        .display()
        .to_string();
    println!("Python gate proofs changed after cutover. Re-open the gate with:");
    println!("  \"{bin}\" template reprove-binding --workspace \"{w}\"");
    println!("  \"{bin}\" template preflight --workspace \"{w}\"");
    println!("  \"{bin}\" template activate-identity --workspace \"{w}\"");
    println!("  \"{bin}\" template finalize --workspace \"{w}\"");
    println!("  \"{bin}\" template install-mcp --workspace \"{w}\" --target ~/.cursor/mcp.json");
}

fn find_identity<'a>(
    identities: &'a [Identity],
    name: &str,
) -> Result<&'a Identity, AliasterError> {
    let needle = name.trim().to_ascii_lowercase();
    identities
        .iter()
        .find(|identity| identity.name.eq_ignore_ascii_case(&needle))
        .ok_or_else(|| AliasterError::config(format!("identity was not found: {name}")))
}

fn overlay_state(identity: &Identity, states: &[aliaster_store::IdentityStateRow]) -> String {
    states
        .iter()
        .find(|row| row.identity_id == identity.id.as_str())
        .map(|row| row.state.clone())
        .unwrap_or_else(|| identity.state.to_string())
}

fn unix_now() -> Result<i64, AliasterError> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AliasterError::config("system clock is not available"))?
        .as_secs();
    i64::try_from(secs).map_err(|_| AliasterError::config("system clock is not available"))
}

fn declaration_for_init(workspace: &Path, backend: &str) -> Result<Declaration, AliasterError> {
    let keychain = backend == BACKEND_KEYCHAIN;
    Ok(Declaration {
        workspace: workspace.to_path_buf(),
        backend: Some(backend.to_string()),
        store_id: if keychain {
            Some(new_store_id()?)
        } else {
            None
        },
        managed: if keychain {
            vec![
                SECRET_GMAIL_OAUTH_TOKEN.to_string(),
                SECRET_SIMPLELOGIN_API_KEY.to_string(),
            ]
        } else {
            Vec::new()
        },
        migrated_from: std::collections::BTreeMap::new(),
        pending: None,
        created_for_realpath_sha256: workspace_realpath_digest(workspace).ok(),
    })
}

fn new_store_id() -> Result<String, AliasterError> {
    use std::io::Read;
    let mut bytes = [0_u8; 16];
    let mut file = fs::File::open("/dev/urandom")
        .map_err(|_| AliasterError::config("could not generate a keychain store id"))?;
    file.read_exact(&mut bytes)
        .map_err(|_| AliasterError::config("could not generate a keychain store id"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn write_private(path: &Path, text: &str) -> Result<(), AliasterError> {
    let mut file = FsOpen::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| AliasterError::config(format!("could not write {}", path.display())))?;
    file.write_all(text.as_bytes())
        .map_err(|_| AliasterError::config(format!("could not write {}", path.display())))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn keychain_declaration_carries_a_loadable_store_id() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = fs::canonicalize(dir.path()).unwrap();
        let declaration = declaration_for_init(&workspace, BACKEND_KEYCHAIN).unwrap();
        let id = declaration.store_id.clone().expect("store id");
        assert_eq!(id.len(), 32);
        assert!(id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        save_declaration(&declaration).unwrap();
        let loaded = aliaster_secrets::load_declaration(&workspace).unwrap();
        assert_eq!(loaded.store_id.as_deref(), Some(id.as_str()));
        assert_eq!(loaded.backend.as_deref(), Some(BACKEND_KEYCHAIN));
    }
}
