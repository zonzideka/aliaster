//! `aliaster mcp stdio|http|install`.
//!
//! `install` writes no secret values. The registration file is mode 0600.

use crate::boot::{self, FacadeHost, Loaded};
use crate::WorkspaceArgs;
use aliaster_core::{AliasterError, SecretSource};
use aliaster_mcp::{run_stdio, serve, HttpConfig, McpRuntime, RuntimeParts, ToolNameStyle};
use aliaster_secrets::SecretKey;
use aliaster_store::StartupPurpose;
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum McpCommand {
    /// Newline-delimited JSON-RPC on stdin and stdout.
    Stdio(StdioArgs),
    /// Stateless Streamable HTTP on a loopback bind unless public bind is allowed.
    Http(HttpArgs),
    /// Merge `mcpServers.aliaster-bot` into a client config.
    Install(InstallArgs),
}

#[derive(Args)]
pub struct StdioArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    /// `dotted` (default) or `underscore`.
    #[arg(long, default_value = "dotted")]
    pub tool_name_style: String,
    #[arg(long)]
    pub agent: Option<String>,
}

#[derive(Args)]
pub struct HttpArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub bind: String,
    #[arg(long)]
    pub allow_public_bind: bool,
    #[arg(long)]
    pub allowed_origin: Vec<String>,
    #[arg(long)]
    pub allowed_host: Vec<String>,
    #[arg(long, default_value = "dotted")]
    pub tool_name_style: String,
    #[arg(long)]
    pub agent: Option<String>,
}

#[derive(Args)]
pub struct InstallArgs {
    #[command(flatten)]
    pub workspace: WorkspaceArgs,
    /// Client config to update, for example `~/.cursor/mcp.json`.
    #[arg(long)]
    pub target: PathBuf,
    /// When set, create this `aliaster-mcp` symlink to the current binary.
    #[arg(long)]
    pub symlink: Option<PathBuf>,
    #[arg(long)]
    pub agent: Option<String>,
}

pub async fn dispatch(command: McpCommand) -> Result<i32, AliasterError> {
    match command {
        McpCommand::Stdio(args) => stdio(args).await,
        McpCommand::Http(args) => http(args).await,
        McpCommand::Install(args) => install(args),
    }
}

pub async fn stdio(args: StdioArgs) -> Result<i32, AliasterError> {
    let mut runtime = match open_runtime(
        &args.workspace,
        args.agent.as_deref(),
        &args.tool_name_style,
    ) {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("{err}");
            return Ok(2);
        }
    };
    run_stdio(&mut runtime)
        .await
        .map_err(|_| AliasterError::config("MCP stdio stopped"))?;
    Ok(0)
}

pub async fn http(args: HttpArgs) -> Result<i32, AliasterError> {
    let addr: SocketAddr = args
        .bind
        .parse()
        .map_err(|_| AliasterError::config("MCP HTTP bind address is invalid"))?;
    if addr.ip().is_unspecified() && !args.allow_public_bind {
        return Err(AliasterError::config(
            "refusing to bind 0.0.0.0 or :: without --allow-public-bind",
        ));
    }
    let loaded = open_loaded(&args.workspace, args.agent.as_deref())?;
    let source = boot::secret_source(&loaded);
    let token = source
        .resolve_secret(SecretKey::McpHttpBearerToken)
        .map_err(|_| {
            AliasterError::config(
                "MCP HTTP bearer token is not configured. Set ALIASTER_MCP_HTTP_TOKEN or ALIASTER_MCP_HTTP_TOKEN_FILE. The value is never printed.",
            )
        })?;
    let mut hosts = args.allowed_host;
    if hosts.is_empty() {
        hosts.push(addr.to_string());
    }
    let config = HttpConfig::new(token.to_vec(), args.allowed_origin, hosts)?;
    let runtime = runtime_from(loaded, &args.tool_name_style)?;
    serve(addr, runtime, config).await?;
    Ok(0)
}

pub fn install(args: InstallArgs) -> Result<i32, AliasterError> {
    let agent = boot::require_agent(args.agent.as_deref())?;
    let paths = boot::resolve_paths(args.workspace.workspace.as_deref())?;
    if !paths.workspace.is_dir() {
        return Err(AliasterError::config(format!(
            "workspace does not exist: {}",
            paths.workspace.display()
        )));
    }
    let exe = std::env::current_exe().map_err(|_| {
        AliasterError::config("the current aliaster executable path is not available")
    })?;
    let workspace = boot::absolute_path(&paths.workspace)?;
    let identities = boot::absolute_path(&paths.identities)?;
    let cases = boot::absolute_path(
        &paths
            .cases
            .clone()
            .unwrap_or_else(|| paths.workspace.join("cases.db")),
    )?;
    let command = boot::absolute_path(&exe).unwrap_or_else(|_| exe.clone());
    let entry = json!({
        "command": command,
        "args": ["mcp", "stdio"],
        "cwd": workspace,
        "env": {
            "ALIASTER_CONFIG": identities,
            "ALIASTER_CASES": cases,
            "ALIASTER_AGENT": agent,
        }
    });
    if let Ok(meta) = fs::symlink_metadata(&args.target) {
        if meta.file_type().is_symlink() {
            return Err(AliasterError::config(
                "mcp install refuses a symlink target",
            ));
        }
    }
    let mut root = if args.target.is_file() {
        let text = fs::read_to_string(&args.target)
            .map_err(|_| AliasterError::config("mcp install could not read the target config"))?;
        serde_json::from_str::<Value>(&text)
            .map_err(|_| AliasterError::config("mcp install target is not JSON"))?
    } else {
        json!({})
    };
    if !root.is_object() {
        root = json!({});
    }
    if root.get("mcpServers").map(Value::is_object) != Some(true) {
        root["mcpServers"] = json!({});
    }
    root["mcpServers"]["aliaster-bot"] = entry;
    if let Some(parent) = args.target.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|_| {
                AliasterError::config("mcp install could not create the target directory")
            })?;
        }
    }
    write_private(
        &args.target,
        &format!(
            "{}\n",
            serde_json::to_string_pretty(&root).unwrap_or_else(|_| "{}".into())
        ),
    )?;
    if let Some(link) = args.symlink {
        if link.exists() {
            return Err(AliasterError::config(
                "mcp install symlink path already exists",
            ));
        }
        std::os::unix::fs::symlink(&exe, &link).map_err(|_| {
            AliasterError::config("mcp install could not create the aliaster-mcp symlink")
        })?;
    }
    println!("installed aliaster-bot");
    Ok(0)
}

fn open_loaded(args: &WorkspaceArgs, agent: Option<&str>) -> Result<Loaded, AliasterError> {
    let agent = boot::require_agent(agent)?;
    boot::open_loaded(args, StartupPurpose::Business, &agent)
}

fn open_runtime(
    args: &WorkspaceArgs,
    agent: Option<&str>,
    style: &str,
) -> Result<McpRuntime, AliasterError> {
    let loaded = open_loaded(args, agent)?;
    runtime_from(loaded, style)
}

fn runtime_from(loaded: Loaded, style: &str) -> Result<McpRuntime, AliasterError> {
    let style = ToolNameStyle::parse(style)
        .ok_or_else(|| AliasterError::config("tool-name-style must be dotted or underscore"))?;
    let facades = boot::build_facades(&loaded)?;
    let digest = facades.digest.clone();
    let mut snapshot = ReloadSnapshot::from_loaded(&loaded);
    let mut runtime = McpRuntime::new(RuntimeParts {
        store: loaded.store,
        workspace: loaded.workspace,
        agent: loaded.agent,
        transport: facades.transport,
        provider: facades.provider,
        tool_style: style,
    })?;
    runtime.set_reloader(
        Box::new(move |workspace| snapshot.rebuild(workspace)),
        digest,
    );
    Ok(runtime)
}

struct ReloadSnapshot {
    paths: boot::Paths,
    fake: bool,
    declaration: aliaster_secrets::Declaration,
    environ: std::collections::BTreeMap<String, String>,
    dotenv: std::collections::BTreeMap<String, String>,
}

impl ReloadSnapshot {
    fn from_loaded(loaded: &Loaded) -> Self {
        Self {
            paths: boot::Paths {
                workspace: loaded.paths.workspace.clone(),
                identities: loaded.paths.identities.clone(),
                cases: loaded.paths.cases.clone(),
            },
            fake: loaded.fake,
            declaration: loaded.declaration.clone(),
            environ: loaded.environ.clone(),
            dotenv: loaded.dotenv.clone(),
        }
    }

    fn rebuild(
        &mut self,
        workspace: &mut aliaster_engine::EngineWorkspace,
    ) -> Result<aliaster_mcp::ReloadOutcome, AliasterError> {
        self.dotenv = boot::load_dotenv(&self.paths.workspace);
        let loaded = ReloadView {
            paths: &self.paths,
            fake: self.fake,
            declaration: &self.declaration,
            environ: &self.environ,
            dotenv: &self.dotenv,
        };
        let rebuilt = boot::build_facades_view(&loaded)?;
        workspace.credential_seed_digests = rebuilt.seeds.clone();
        Ok(aliaster_mcp::ReloadOutcome {
            transport: rebuilt.transport,
            provider: rebuilt.provider,
            seeds: rebuilt.seeds,
            digest: rebuilt.digest,
        })
    }
}

struct ReloadView<'a> {
    paths: &'a boot::Paths,
    fake: bool,
    declaration: &'a aliaster_secrets::Declaration,
    environ: &'a std::collections::BTreeMap<String, String>,
    dotenv: &'a std::collections::BTreeMap<String, String>,
}

impl FacadeHost for ReloadView<'_> {
    fn paths(&self) -> &boot::Paths {
        self.paths
    }
    fn is_fake(&self) -> bool {
        self.fake
    }
    fn declaration(&self) -> &aliaster_secrets::Declaration {
        self.declaration
    }
    fn environ(&self) -> &std::collections::BTreeMap<String, String> {
        self.environ
    }
    fn dotenv(&self) -> &std::collections::BTreeMap<String, String> {
        self.dotenv
    }
}

fn write_private(path: &std::path::Path, text: &str) -> Result<(), AliasterError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| AliasterError::config("mcp install could not write the target config"))?;
    file.write_all(text.as_bytes())
        .map_err(|_| AliasterError::config("mcp install could not write the target config"))?;
    file.sync_all().ok();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| AliasterError::config("mcp install could not set mode 0600"))?;
    Ok(())
}
