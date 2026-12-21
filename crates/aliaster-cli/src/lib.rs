//! Operator CLI for the aliaster workspace.
//!
//! Mail and MCP commands call `aliaster-engine` and `aliaster-mcp`. They do
//! not open vendor HTTP themselves. `prepare-send` and `contact` stay inside
//! the engine and are not commands.

#![forbid(unsafe_code)]

mod boot;
mod build_info;
mod mail;
mod mcp_cmd;
mod operator;
mod self_update;

use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand};
use std::path::PathBuf;

pub use build_info::{binary_build, version_line};

#[derive(Parser)]
#[command(name = "aliaster", disable_version_flag = true)]
struct Cli {
    /// Print the build-id version line and exit.
    #[arg(long = "version", short = 'V', action = ArgAction::SetTrue)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Write a starter identities file and a file-backend secret declaration.
    Init(operator::InitArgs),
    /// Probe the workspace and open the gate.
    Verify(operator::VerifyArgs),
    /// Report local health. `--live` runs a facade probe.
    Doctor(operator::DoctorArgs),
    /// Agent mail tools. `tools` is offline.
    Mail {
        #[command(subcommand)]
        command: mail::MailCommand,
    },
    /// MCP server and client registration.
    Mcp {
        #[command(subcommand)]
        command: mcp_cmd::McpCommand,
    },
    /// List, resolve, or transition an identity.
    Identity {
        #[command(subcommand)]
        command: operator::IdentityCommand,
    },
    /// Show or edit send policy.
    Policy {
        #[command(subcommand)]
        command: operator::PolicyCommand,
    },
    /// Inspect and recover the outbox.
    Outbox {
        #[command(subcommand)]
        command: operator::OutboxCommand,
    },
    /// Report which secrets resolve. Values are never printed.
    Secrets {
        #[command(subcommand)]
        command: operator::SecretsCommand,
    },
    /// Gmail OAuth. The browser is opened here; the token stays on disk.
    Gmail {
        #[command(subcommand)]
        command: operator::GmailCommand,
    },
    /// Read-only SimpleLogin discovery through the provider facade.
    Discover(operator::DiscoverArgs),
    /// Downgrade cases.db to user_version 2 and keep every row. Refuses without a pre-Rust bundle.
    Rollback(operator::RollbackArgs),
    /// Check, install, or roll back this binary. Nothing here runs unless you invoke it.
    Update(self_update::UpdateArgs),
    /// Old template names. They call verify, policy set, or mcp install.
    Template {
        #[command(subcommand)]
        command: TemplateCommand,
    },
}

#[derive(Subcommand)]
enum TemplateCommand {
    Finalize(operator::VerifyArgs),
    Preflight(operator::VerifyArgs),
    ActivateIdentity(operator::VerifyArgs),
    ReproveBinding(operator::VerifyArgs),
    EditPolicy(operator::PolicySetArgs),
    InstallMcp(mcp_cmd::InstallArgs),
}

#[derive(Args, Clone)]
pub struct WorkspaceArgs {
    /// Workspace directory. Defaults to `ALIASTER_CONFIG`'s parent, then the working directory.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Actor recorded on verify, policy, and outbox events.
    #[arg(long, default_value = "operator")]
    pub actor: String,
}

/// Parse `args` (including argv0) and run one command. The process exit code is the return value.
pub async fn run(args: Vec<String>) -> i32 {
    if args.len() <= 1 {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        eprintln!();
        return 2;
    }
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            err.print().ok();
            return code;
        }
    };
    if cli.version && cli.command.is_none() {
        println!("{}", version_line());
        return 0;
    }
    if cli.version {
        eprintln!("--version does not take a subcommand");
        return 2;
    }
    let Some(command) = cli.command else {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        eprintln!();
        return 2;
    };
    match dispatch(command).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            err.code.process_exit_code()
        }
    }
}

async fn dispatch(command: Command) -> Result<i32, aliaster_core::AliasterError> {
    match command {
        Command::Init(args) => operator::init(args),
        Command::Verify(args) => operator::verify_cmd(args).await,
        Command::Doctor(args) => operator::doctor_cmd(args).await,
        Command::Mail { command } => Ok(mail::dispatch(command).await),
        Command::Mcp { command } => mcp_cmd::dispatch(command).await,
        Command::Identity { command } => operator::identity_cmd(command).await,
        Command::Policy { command } => operator::policy_cmd(command).await,
        Command::Outbox { command } => operator::outbox_cmd(command).await,
        Command::Secrets { command } => operator::secrets_cmd(command),
        Command::Gmail { command } => operator::gmail_cmd(command).await,
        Command::Discover(args) => operator::discover_cmd(args).await,
        Command::Rollback(args) => operator::rollback_cmd(args),
        Command::Update(args) => self_update::dispatch(args),
        Command::Template { command } => template_cmd(command).await,
    }
}

async fn template_cmd(command: TemplateCommand) -> Result<i32, aliaster_core::AliasterError> {
    match command {
        TemplateCommand::Finalize(args)
        | TemplateCommand::Preflight(args)
        | TemplateCommand::ActivateIdentity(args)
        | TemplateCommand::ReproveBinding(args) => operator::verify_cmd(args).await,
        TemplateCommand::EditPolicy(args) => operator::policy_set_cmd(args).await,
        TemplateCommand::InstallMcp(args) => mcp_cmd::install(args),
    }
}

#[cfg(test)]
mod tests {
    use aliaster_engine::{legacy_operator_command, LegacyOperatorCommand};

    #[test]
    fn template_names_stay_aliases_of_verify_and_policy_set() {
        for name in [
            "template finalize",
            "template preflight",
            "template activate-identity",
            "template reprove-binding",
        ] {
            assert_eq!(
                legacy_operator_command(name),
                Some(LegacyOperatorCommand::Verify),
                "{name}"
            );
        }
        assert_eq!(
            legacy_operator_command("template edit-policy"),
            Some(LegacyOperatorCommand::PolicySet)
        );
    }
}
