//! Offline health report. Live probes run only when the caller asks and
//! supplies a probe. This module does not open a vendor connection itself.

use crate::verify::{effective_gate, GateState, WorkspaceProbe};
use crate::workspace::{parse_unix_seconds, utc_now_secs, EngineWorkspace};
use aliaster_core::AliasterError;
use aliaster_secrets::DECLARATION_FILENAME;
use aliaster_store::CaseStore;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

const STALE_AFTER: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub gate: GateState,
    pub checks: Vec<DoctorCheck>,
}

pub struct DoctorOptions<'a> {
    pub live: bool,
    pub strict_shadows: bool,
    pub shadow_paths: &'a [std::path::PathBuf],
    pub probe: Option<&'a dyn WorkspaceProbe>,
    /// True when another process holds `workspace.lock`.
    pub workspace_in_use: bool,
    /// True when the live probe would persist tokens or other workspace state.
    /// Such a probe is skipped while the workspace is in use.
    pub live_probe_writes_state: bool,
}

pub async fn run_doctor(
    store: &CaseStore,
    workspace: &EngineWorkspace,
    options: DoctorOptions<'_>,
) -> Result<DoctorReport, AliasterError> {
    let mut checks = Vec::new();
    if options.workspace_in_use {
        checks.push(warn(
            "workspace_lock",
            "workspace is in use by another process; read-only checks only",
        ));
    } else {
        checks.push(pass("workspace_lock", "workspace lock is not held"));
    }
    let document = match crate::workspace::load_document(workspace) {
        Ok(document) => {
            checks.push(pass(
                "identities_yaml",
                format!("schema_version {}", document.schema_version),
            ));
            if document.policy.configured {
                checks.push(pass(
                    "policy",
                    format!(
                        "mode {} quota {}",
                        document.policy.recipient_mode.as_str(),
                        document.policy.default_daily_quota
                    ),
                ));
            } else {
                checks.push(fail("policy", "send policy is not configured"));
            }
            if document.identities.is_empty() {
                checks.push(fail("identity_bindings", "no identities are configured"));
            } else {
                checks.push(pass(
                    "identity_bindings",
                    format!("{} identities", document.identities.len()),
                ));
            }
            Some(document)
        }
        Err(err) => {
            checks.push(fail("identities_yaml", err.message));
            None
        }
    };

    match store.user_version() {
        Ok(3) => checks.push(pass("cases_schema", "user_version 3")),
        Ok(found) => checks.push(fail("cases_schema", format!("user_version {found}"))),
        Err(err) => checks.push(fail("cases_schema", err.message)),
    }

    check_secret_declaration(&workspace.root, &mut checks);
    check_stale_outbox(store, &mut checks)?;
    note_legacy_final_verification(&workspace.root, &mut checks);

    let gate = effective_gate(store, workspace).unwrap_or(GateState::Unverified);
    let gate_detail = format!("gate {}", gate.as_str());
    if gate == GateState::VerifiedOpen {
        checks.push(pass("workspace_gate", gate_detail));
    } else {
        checks.push(warn(
            "workspace_gate",
            format!("{gate_detail}; run aliaster verify"),
        ));
    }

    if options.strict_shadows && !options.shadow_paths.is_empty() {
        let listed = options
            .shadow_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        checks.push(fail(
            "shadow_binary",
            format!("rm the stale runtime ({listed}) and run aliaster mcp install"),
        ));
    }

    if options.live {
        if options.workspace_in_use && options.live_probe_writes_state {
            checks.push(warn(
                "live_probe",
                "skipped; the workspace is in use by another process and the live probe would write state",
            ));
        } else {
            match (options.probe, document.as_ref()) {
                (Some(probe), Some(document)) => match probe.probe(document).await {
                    Ok(()) => {
                        checks.push(pass("live_probe", "provider and transport probe passed"))
                    }
                    Err(err) => checks.push(fail("live_probe", err.message)),
                },
                _ => checks.push(fail(
                    "live_probe",
                    "live doctor requires a probe and a valid identities file",
                )),
            }
        }
    }

    let ok = checks.iter().all(|check| check.status != CheckStatus::Fail);
    Ok(DoctorReport { ok, gate, checks })
}

fn check_secret_declaration(root: &Path, checks: &mut Vec<DoctorCheck>) {
    let path = root.join(DECLARATION_FILENAME);
    if !path.exists() {
        checks.push(pass(
            "secret_declaration",
            "no declaration file; tests may inject secrets",
        ));
        return;
    }
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            checks.push(fail(
                "secret_declaration",
                "declaration must not be a symlink",
            ));
        }
        Ok(meta) if meta.mode() & 0o777 == 0o600 => {
            checks.push(pass("secret_declaration", "mode 0600"));
        }
        Ok(_) => checks.push(fail("secret_declaration", "declaration mode must be 0600")),
        Err(_) => checks.push(fail("secret_declaration", "cannot stat declaration")),
    }
}

fn check_stale_outbox(
    store: &CaseStore,
    checks: &mut Vec<DoctorCheck>,
) -> Result<(), AliasterError> {
    let now = utc_now_secs() as i64;
    let mut stale = 0_usize;
    for operation in store.list_operations()? {
        if operation.state != "preparing" && operation.state != "sending" {
            continue;
        }
        let Some(stamped) = parse_unix_seconds(&operation.updated_at) else {
            continue;
        };
        if now.saturating_sub(stamped) >= STALE_AFTER.as_secs() as i64 {
            stale += 1;
        }
    }
    if stale == 0 {
        checks.push(pass(
            "stale_outbox",
            "no preparing or sending row past the 15 minute lease",
        ));
    } else {
        checks.push(warn(
            "stale_outbox",
            format!("{stale} rows are past the 15 minute lease; run aliaster outbox recover"),
        ));
    }
    Ok(())
}

fn note_legacy_final_verification(root: &Path, checks: &mut Vec<DoctorCheck>) {
    let path = root.join(".aliaster").join("state.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        checks.push(warn(
            "legacy_final_verification",
            "legacy state.json is not valid JSON and is ignored",
        ));
        return;
    };
    match value
        .get("final_verification")
        .and_then(|item| item.as_bool())
    {
        Some(false) => checks.push(warn(
            "legacy_final_verification",
            "final_verification is false and is not a gate precondition; run aliaster verify",
        )),
        Some(true) => checks.push(pass(
            "legacy_final_verification",
            "legacy final_verification is true and is not a gate input",
        )),
        None => {}
    }
}

fn pass(name: &str, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: CheckStatus::Pass,
        detail: detail.into(),
    }
}

fn warn(name: &str, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: CheckStatus::Warn,
        detail: detail.into(),
    }
}

fn fail(name: &str, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        status: CheckStatus::Fail,
        detail: detail.into(),
    }
}
