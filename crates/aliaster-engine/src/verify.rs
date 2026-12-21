//! Three-state workspace gate.
//!
//! `policy set` never waits on `final_verification` or a health proof.
//! `verify` accepts UNVERIFIED, STALE_DRIFT, and VERIFIED_OPEN and writes
//! one new digest. Legacy template command names are aliases of those two
//! operations.

use crate::workspace::{
    atomic_write, binding_digest, credential_digest, load_document, load_states, workspace_digest,
    EngineWorkspace,
};
use aliaster_core::{
    normalize_email, AliasterError, ErrorCode, IdentitiesDocument, IdentityState, PolicyConfig,
    RecipientMode,
};
use aliaster_store::{CaseStore, StoreWrite};
use async_trait::async_trait;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const META_DIGEST: &str = "verified_digest";
pub const META_BINDING: &str = "verified_binding_digest";
pub const META_CREDENTIAL: &str = "verified_credential_digest";
pub const META_ACTOR: &str = "verified_by_actor";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    Unverified,
    StaleDrift,
    VerifiedOpen,
}

impl GateState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "UNVERIFIED",
            Self::StaleDrift => "STALE_DRIFT",
            Self::VerifiedOpen => "VERIFIED_OPEN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyOperatorCommand {
    Verify,
    PolicySet,
}

/// Old template command names call the same idempotent operations.
pub fn legacy_operator_command(name: &str) -> Option<LegacyOperatorCommand> {
    match name.trim() {
        "verify"
        | "template verify"
        | "template finalize"
        | "template preflight"
        | "template activate-identity"
        | "template reprove-binding"
        | "finalize"
        | "preflight"
        | "activate-identity"
        | "reprove-binding" => Some(LegacyOperatorCommand::Verify),
        "policy set" | "template edit-policy" | "edit-policy" | "policy edit" => {
            Some(LegacyOperatorCommand::PolicySet)
        }
        _ => None,
    }
}

#[async_trait]
pub trait WorkspaceProbe: Send + Sync {
    async fn probe(&self, document: &IdentitiesDocument) -> Result<(), AliasterError>;
}

/// Probe double for tests. It does not open a socket.
pub struct AcceptingProbe {
    calls: AtomicUsize,
}

impl AcceptingProbe {
    pub fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Default for AcceptingProbe {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl WorkspaceProbe for AcceptingProbe {
    async fn probe(&self, _document: &IdentitiesDocument) -> Result<(), AliasterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicyPatch {
    pub mode: Option<String>,
    pub daily_quota: Option<u64>,
    pub recipients: Option<Vec<String>>,
    pub allow_all_confirmed: Option<bool>,
}

pub fn effective_gate(
    store: &CaseStore,
    workspace: &EngineWorkspace,
) -> Result<GateState, AliasterError> {
    let document = load_document(workspace)?;
    let states = load_states(store)?;
    let live = workspace_digest(store, workspace, &document, &states)?;
    let verified = store.meta(META_DIGEST)?.unwrap_or_default();
    if verified.is_empty() {
        return Ok(GateState::Unverified);
    }
    if verified != live {
        return Ok(GateState::StaleDrift);
    }
    if active_count(&document, &states) == 0 {
        return Ok(GateState::Unverified);
    }
    Ok(GateState::VerifiedOpen)
}

/// `aliaster policy set`. A closed or drifted gate is not a reason to refuse.
/// `final_verification` in legacy state.json is not read.
pub fn policy_set(
    store: &mut CaseStore,
    workspace: &EngineWorkspace,
    actor: &str,
    patch: &PolicyPatch,
) -> Result<GateState, AliasterError> {
    let actor = require_actor(actor)?;
    let path = workspace.identities_path();
    let original = std::fs::read_to_string(&path)
        .map_err(|_| AliasterError::config("identities file is missing"))?;
    let document = aliaster_core::parse_identities_yaml(&original)?;
    let mut policy = document.policy.clone();
    apply_patch(&mut policy, patch)?;
    let rendered = replace_policy_yaml(&original, &policy)?;
    aliaster_core::parse_identities_yaml(&rendered)?;
    atomic_write(&path, rendered.as_bytes())?;

    let document = load_document(workspace)?;
    let states = load_states(store)?;
    let binding = binding_digest(&document);
    let credential = credential_digest(&workspace.credential_seed_digests);
    let stored_binding = store.meta(META_BINDING)?.unwrap_or_default();
    let stored_credential = store.meta(META_CREDENTIAL)?.unwrap_or_default();
    let proofs_match = !stored_binding.is_empty()
        && stored_binding == binding
        && stored_credential == credential
        && active_count(&document, &states) > 0;
    if proofs_match {
        let digest = workspace_digest(store, workspace, &document, &states)?;
        store.immediate(|tx| {
            tx.set_meta(META_DIGEST, &digest)?;
            tx.set_meta(META_ACTOR, &actor)?;
            for identity in &document.identities {
                let state = crate::workspace::effective_state(identity, &states);
                if state != IdentityState::Active {
                    continue;
                }
                tx.record_identity_event(
                    identity.id.as_str(),
                    "policy_revalidation",
                    Some("ACTIVE"),
                    Some("ACTIVE"),
                    &actor,
                    Some(&format!("workspace_digest={digest}")),
                )?;
            }
            Ok(())
        })?;
        write_gate_files(
            &workspace.root,
            GateState::VerifiedOpen,
            &digest,
            &actor,
            &workspace.build.git_sha,
        )?;
    }
    effective_gate(store, workspace)
}

/// `aliaster verify`. One pass from any gate state when the probe succeeds.
pub async fn verify(
    store: &mut CaseStore,
    workspace: &EngineWorkspace,
    actor: &str,
    probe: &dyn WorkspaceProbe,
    offline_policy_only: bool,
) -> Result<GateState, AliasterError> {
    let actor = require_actor(actor)?;
    let path = workspace.identities_path();
    let bytes =
        std::fs::read(&path).map_err(|_| AliasterError::config("identities file is missing"))?;
    let text = String::from_utf8(bytes.clone())
        .map_err(|_| AliasterError::config("identities file is not valid UTF-8"))?;
    let document = aliaster_core::parse_identities_yaml(&text)?;
    let states = load_states(store)?;
    let binding = binding_digest(&document);
    let credential = credential_digest(&workspace.credential_seed_digests);
    if offline_policy_only {
        let stored_binding = store.meta(META_BINDING)?.unwrap_or_default();
        let stored_credential = store.meta(META_CREDENTIAL)?.unwrap_or_default();
        if stored_binding.is_empty() || stored_binding != binding || stored_credential != credential
        {
            return Err(AliasterError::config(
                "offline verify requires an unchanged binding and credential proof",
            ));
        }
    } else {
        probe.probe(&document).await?;
    }
    let current =
        std::fs::read(&path).map_err(|_| AliasterError::config("identities file is missing"))?;
    if current != bytes {
        return Err(AliasterError::config(
            "identities file changed during verify; run verify again",
        ));
    }

    let projected = project_states(&document, &states);
    let digest = crate::workspace::digest_from_parts(
        &workspace.build,
        &bytes,
        &document,
        &projected,
        &workspace.credential_seed_digests,
    );
    store.immediate(|tx| {
        activate_identities(tx, &document, &states, &actor, &digest)?;
        tx.set_meta(META_DIGEST, &digest)?;
        tx.set_meta(META_BINDING, &binding)?;
        tx.set_meta(META_CREDENTIAL, &credential)?;
        tx.set_meta(META_ACTOR, &actor)?;
        Ok(())
    })?;
    write_gate_files(
        &workspace.root,
        GateState::VerifiedOpen,
        &digest,
        &actor,
        &workspace.build.git_sha,
    )?;
    effective_gate(store, workspace)
}

fn activate_identities(
    tx: &StoreWrite<'_>,
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    actor: &str,
    digest: &str,
) -> Result<(), AliasterError> {
    let mut active = 0_usize;
    for identity in &document.identities {
        let current = crate::workspace::effective_state(identity, states);
        let id = identity.id.as_str();
        let stored = tx.identity_state(id)?;
        let yaml_version = i64::from(identity.version.max(1));
        let yaml_link = identity
            .linked_identity_id
            .as_ref()
            .map(|linked| linked.as_str().to_string());
        let (version, link) = if let Some(row) = stored {
            let version = if current == IdentityState::Created {
                row.version.saturating_add(1)
            } else {
                row.version
            };
            (version, row.linked_identity_id)
        } else if current == IdentityState::Created {
            (yaml_version.saturating_add(1), yaml_link)
        } else {
            (yaml_version, yaml_link)
        };
        let next = if current == IdentityState::Created {
            IdentityState::Active
        } else {
            current
        };
        match current {
            IdentityState::Created => {
                tx.upsert_identity_state(id, "ACTIVE", version, link.as_deref())?;
                tx.record_identity_event(
                    id,
                    "lifecycle_transition",
                    Some("CREATED"),
                    Some("ACTIVE"),
                    actor,
                    Some(&format!("workspace_digest={digest}")),
                )?;
                active += 1;
            }
            IdentityState::Active => {
                tx.upsert_identity_state(id, "ACTIVE", version, link.as_deref())?;
                tx.record_identity_event(
                    id,
                    "activation_verified",
                    Some("ACTIVE"),
                    Some("ACTIVE"),
                    actor,
                    Some(&format!("workspace_digest={digest}")),
                )?;
                active += 1;
            }
            IdentityState::Compromised
            | IdentityState::Disabled
            | IdentityState::Rotated
            | IdentityState::Retired => {
                if !tx.has_lifecycle_transition(id)? {
                    return Err(AliasterError::new(
                        ErrorCode::IdentityError,
                        format!("offline identity '{id}' is missing a lifecycle audit"),
                    ));
                }
                tx.upsert_identity_state(id, next.to_string().as_str(), version, link.as_deref())?;
            }
        }
    }
    if active == 0 {
        return Err(AliasterError::new(
            ErrorCode::IdentityError,
            "active identity is required",
        ));
    }
    Ok(())
}

fn project_states(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut projected = BTreeMap::new();
    for identity in &document.identities {
        let current = crate::workspace::effective_state(identity, states);
        let next = if current == IdentityState::Created {
            IdentityState::Active
        } else {
            current
        };
        projected.insert(identity.id.as_str().to_string(), next.to_string());
    }
    projected
}

fn active_count(document: &IdentitiesDocument, states: &BTreeMap<String, String>) -> usize {
    document
        .identities
        .iter()
        .filter(|identity| {
            crate::workspace::effective_state(identity, states) == IdentityState::Active
        })
        .count()
}

fn apply_patch(policy: &mut PolicyConfig, patch: &PolicyPatch) -> Result<(), AliasterError> {
    if let Some(mode) = patch.mode.as_deref() {
        match mode.trim() {
            "allow-all" => {
                policy.recipient_mode = RecipientMode::AllowAll;
                policy.allow_all_confirmed = true;
                policy.allowed_recipients.clear();
                policy.allowed_domains.clear();
            }
            "allowlist" => {
                policy.recipient_mode = RecipientMode::Allowlist;
                policy.allow_all_confirmed = false;
            }
            "denylist" => {
                policy.recipient_mode = RecipientMode::Denylist;
                policy.allow_all_confirmed = false;
            }
            "deny-new-send" => {
                policy.recipient_mode = RecipientMode::DenyNewSend;
                policy.allow_all_confirmed = false;
                policy.allowed_recipients.clear();
                policy.allowed_domains.clear();
            }
            other => {
                return Err(AliasterError::config(format!(
                    "policy.new_send_recipients.mode must be deny-new-send, allow-all, allowlist, or denylist; got '{other}'"
                )));
            }
        }
    }
    if let Some(confirmed) = patch.allow_all_confirmed {
        policy.allow_all_confirmed = confirmed;
    }
    if let Some(quota) = patch.daily_quota {
        policy.default_daily_quota = quota;
    }
    if let Some(recipients) = &patch.recipients {
        let mut emails = std::collections::BTreeSet::new();
        for recipient in recipients {
            let Some(email) = normalize_email(recipient) else {
                return Err(AliasterError::config(
                    "policy recipient must be an email address",
                ));
            };
            emails.insert(email);
        }
        policy.allowed_recipients = emails;
    }
    policy.configured = true;
    Ok(())
}

fn replace_policy_yaml(original: &str, policy: &PolicyConfig) -> Result<String, AliasterError> {
    let rendered: serde_yaml_ng::Value = serde_yaml_ng::from_str(&render_policy(policy))
        .map_err(|_| AliasterError::config("policy section is invalid"))?;
    let mut root: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(original).map_err(|_| AliasterError::config("invalid YAML"))?;
    let Some(root_map) = root.as_mapping_mut() else {
        return Err(AliasterError::config("identities file must be a mapping"));
    };
    let policy_key = serde_yaml_ng::Value::String("policy".to_string());
    let mut kept = match root_map.get(&policy_key).cloned() {
        Some(value) => value
            .as_mapping()
            .cloned()
            .ok_or_else(|| AliasterError::config("policy section must be a mapping"))?,
        None => serde_yaml_ng::Mapping::new(),
    };
    let Some(incoming) = rendered.as_mapping() else {
        return Err(AliasterError::config("policy section is invalid"));
    };
    for name in [
        "timezone",
        "grants",
        "new_send_recipients",
        "daily_quota",
        "allowlist",
    ] {
        let key = serde_yaml_ng::Value::String(name.to_string());
        match incoming.get(&key) {
            Some(value) => {
                kept.insert(key, value.clone());
            }
            None => {
                kept.remove(&key);
            }
        }
    }
    root_map.insert(policy_key, serde_yaml_ng::Value::Mapping(kept));
    serde_yaml_ng::to_string(&root)
        .map_err(|_| AliasterError::config("cannot render identities file"))
}

fn render_policy(policy: &PolicyConfig) -> String {
    let mut text = String::from("timezone: UTC\n");
    if !policy.grants.is_empty() {
        text.push_str("grants:\n");
        for (agent, grants) in &policy.grants {
            text.push_str(&format!("  {agent}:\n"));
            for grant in grants {
                text.push_str(&format!("    - {grant}\n"));
            }
        }
    }
    text.push_str("new_send_recipients:\n");
    text.push_str(&format!("  mode: {}\n", policy.recipient_mode.as_str()));
    match policy.recipient_mode {
        RecipientMode::AllowAll => text.push_str("  allow_all_confirmed: true\n"),
        RecipientMode::Allowlist | RecipientMode::Denylist => {
            if !policy.allowed_recipients.is_empty() {
                text.push_str("  recipients:\n");
                for email in &policy.allowed_recipients {
                    text.push_str(&format!("    - {email}\n"));
                }
            }
            if !policy.allowed_domains.is_empty() {
                text.push_str("  domains:\n");
                for domain in &policy.allowed_domains {
                    text.push_str(&format!("    - {domain}\n"));
                }
            }
        }
        RecipientMode::DenyNewSend => {}
    }
    text.push_str("daily_quota:\n");
    text.push_str(&format!("  default: {}\n", policy.default_daily_quota));
    if !policy.agent_quotas.is_empty() {
        text.push_str("  agents:\n");
        for (agent, quota) in &policy.agent_quotas {
            text.push_str(&format!("    {agent}: {quota}\n"));
        }
    }
    text
}

fn write_gate_files(
    root: &Path,
    state: GateState,
    digest: &str,
    actor: &str,
    git_sha: &str,
) -> Result<(), AliasterError> {
    let dir = root.join(".aliaster");
    std::fs::create_dir_all(&dir).map_err(|_| AliasterError::config("cannot create .aliaster"))?;
    let open = state == GateState::VerifiedOpen;
    let tools: Vec<&str> = if open {
        vec![
            "mail.send_mail",
            "mail.reply_thread",
            "mail.search_mail",
            "mail.get_thread",
        ]
    } else {
        Vec::new()
    };
    let gate = json!({
        "verified_digest": digest,
        "verified_by_actor": actor,
        "verified_by_git_sha": git_sha,
        "state": state.as_str(),
        "enabled_tools": tools,
        "disabled": !open,
    });
    atomic_write(&dir.join("gate.json"), format!("{gate}\n").as_bytes())?;
    write_cursor_registration(root, open)?;
    Ok(())
}

/// Flip `disabled` on an existing `aliaster-bot` server. A missing file gets
/// a complete registration so `install_cursor_mcp` can read `mcpServers`.
fn write_cursor_registration(root: &Path, open: bool) -> Result<(), AliasterError> {
    let path = root.join(".aliaster").join("cursor-mcp.json");
    let disabled = !open;
    let mut document = if path.is_file() {
        let text = std::fs::read_to_string(&path)
            .map_err(|_| AliasterError::config("cannot read cursor MCP registration"))?;
        serde_json::from_str::<serde_json::Value>(&text)
            .map_err(|_| AliasterError::config("cursor MCP registration is invalid"))?
    } else {
        json!({})
    };
    {
        let Some(root_object) = document.as_object_mut() else {
            return Err(AliasterError::config("cursor MCP registration is invalid"));
        };
        let servers = root_object.entry("mcpServers").or_insert_with(|| json!({}));
        let Some(servers) = servers.as_object_mut() else {
            return Err(AliasterError::config("cursor MCP registration is invalid"));
        };
        match servers.get("aliaster-bot") {
            Some(serde_json::Value::Object(server)) if server.contains_key("command") => {
                let mut server = server.clone();
                server.insert("disabled".to_string(), json!(disabled));
                servers.insert(
                    "aliaster-bot".to_string(),
                    serde_json::Value::Object(server),
                );
            }
            Some(_) => {
                return Err(AliasterError::config("cursor MCP registration is invalid"));
            }
            None => {
                servers.insert("aliaster-bot".to_string(), cursor_server(root, disabled));
            }
        }
    }
    atomic_write(&path, format!("{document}\n").as_bytes())?;
    Ok(())
}

fn cursor_server(root: &Path, disabled: bool) -> serde_json::Value {
    json!({
        "command": "aliaster-mcp",
        "args": [],
        "cwd": root.display().to_string(),
        "env": {
            "ALIASTER_CONFIG": root.join("identities.yaml").display().to_string(),
            "ALIASTER_CASES": root.join("cases.db").display().to_string(),
        },
        "disabled": disabled,
    })
}

/// The three-state gate. `policy_set` never waits on a health proof.
/// `verify` is the single idempotent convergence step.
pub struct WorkspaceVerifier;

impl WorkspaceVerifier {
    pub fn state(
        store: &CaseStore,
        workspace: &EngineWorkspace,
    ) -> Result<GateState, AliasterError> {
        effective_gate(store, workspace)
    }

    pub fn policy_set(
        store: &mut CaseStore,
        workspace: &EngineWorkspace,
        actor: &str,
        patch: &PolicyPatch,
    ) -> Result<GateState, AliasterError> {
        policy_set(store, workspace, actor, patch)
    }

    pub async fn verify(
        store: &mut CaseStore,
        workspace: &EngineWorkspace,
        actor: &str,
        probe: &dyn WorkspaceProbe,
        offline_policy_only: bool,
    ) -> Result<GateState, AliasterError> {
        verify(store, workspace, actor, probe, offline_policy_only).await
    }
}

fn require_actor(actor: &str) -> Result<String, AliasterError> {
    let actor = actor.trim();
    if actor.is_empty() || actor.contains('\n') || actor.contains('\r') {
        return Err(AliasterError::new(
            ErrorCode::InvalidArguments,
            "actor is required",
        ));
    }
    Ok(actor.to_string())
}
