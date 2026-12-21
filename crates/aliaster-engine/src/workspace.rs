//! Workspace digest and identity resolution.
//!
//! `workspace_digest` is one SHA-256 over the binary major.minor, the
//! identities file bytes, effective identity states, and credential seed
//! digests. OAuth refresh-cache renewals are not part of that tuple.

use aliaster_core::{
    AliasterError, ErrorCode, IdentitiesDocument, Identity, IdentityId, IdentityState,
    InternalIdentityBindings,
};
use aliaster_store::{BinaryBuild, CaseStore};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct EngineWorkspace {
    pub root: PathBuf,
    pub build: BinaryBuild,
    pub credential_seed_digests: Vec<String>,
}

impl EngineWorkspace {
    pub fn identities_path(&self) -> PathBuf {
        self.root.join("identities.yaml")
    }
}

pub fn load_document(workspace: &EngineWorkspace) -> Result<IdentitiesDocument, AliasterError> {
    let path = workspace.identities_path();
    let text = fs::read_to_string(&path).map_err(|_| {
        AliasterError::config(format!("identities file is missing: {}", path.display()))
    })?;
    aliaster_core::parse_identities_yaml(&text)
}

pub fn load_states(store: &CaseStore) -> Result<BTreeMap<String, String>, AliasterError> {
    let mut states = BTreeMap::new();
    for row in store.list_identity_states()? {
        states.insert(row.identity_id, row.state);
    }
    Ok(states)
}

pub fn effective_state(identity: &Identity, states: &BTreeMap<String, String>) -> IdentityState {
    states
        .get(identity.id.as_str())
        .and_then(|raw| IdentityState::parse(raw).ok())
        .unwrap_or(identity.state)
}

pub fn with_state(identity: &Identity, state: IdentityState) -> Identity {
    Identity {
        id: IdentityId::from_raw(identity.id.as_str()),
        name: identity.name.clone(),
        public_alias: identity.public_alias.clone(),
        mailbox_selector: identity.mailbox_selector.clone(),
        alias_provider_selector: identity.alias_provider_selector.clone(),
        transport_selector: identity.transport_selector.clone(),
        correspondents: identity.correspondents.clone(),
        send_mode: identity.send_mode,
        state,
        version: identity.version,
        linked_identity_id: identity
            .linked_identity_id
            .as_ref()
            .map(|id| IdentityId::from_raw(id.as_str())),
        bindings: InternalIdentityBindings {
            alias_id: identity.bindings.alias_id.clone(),
            provider_ref: identity.bindings.provider_ref.clone(),
            provider_account: identity.bindings.provider_account.clone(),
        },
    }
}

pub fn resolve_identity(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    raw: &str,
    require_usable: bool,
) -> Result<Identity, AliasterError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::IdentityNotFound,
            "identity is not available",
        ));
    }
    let mut matches = Vec::new();
    for identity in &document.identities {
        if identity.name.eq_ignore_ascii_case(text)
            || identity.public_alias.eq_ignore_ascii_case(text)
        {
            matches.push(identity);
        }
    }
    if matches.len() > 1 {
        return Err(AliasterError::new(
            ErrorCode::IdentityAmbiguous,
            "identity name is ambiguous",
        ));
    }
    let Some(identity) = matches.pop() else {
        return Err(AliasterError::new(
            ErrorCode::IdentityNotFound,
            "identity is not available",
        ));
    };
    let resolved = with_state(identity, effective_state(identity, states));
    if require_usable && !resolved.state.is_usable() {
        return Err(AliasterError::new(
            ErrorCode::IdentityUnusable,
            format!(
                "identity '{}' is not usable (state={})",
                resolved.name, resolved.state
            ),
        ));
    }
    Ok(resolved)
}

/// Name this request would store, without a usability check.
/// An unknown name stays raw so it cannot match a previously resolved name.
pub fn identity_for_compare(
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    raw: &str,
) -> Result<String, AliasterError> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    match resolve_identity(document, states, text, false) {
        Ok(identity) => Ok(identity.name),
        Err(err) if err.code == ErrorCode::IdentityNotFound => Ok(text.to_string()),
        Err(err) => Err(err),
    }
}

pub fn workspace_digest(
    _store: &CaseStore,
    workspace: &EngineWorkspace,
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
) -> Result<String, AliasterError> {
    let bytes = fs::read(workspace.identities_path())
        .map_err(|_| AliasterError::config("identities file is missing"))?;
    Ok(digest_from_parts(
        &workspace.build,
        &bytes,
        document,
        states,
        &workspace.credential_seed_digests,
    ))
}

pub fn digest_from_parts(
    build: &BinaryBuild,
    identities_bytes: &[u8],
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    credential_seed_digests: &[String],
) -> String {
    let mut state_lines = Vec::new();
    for identity in &document.identities {
        let state = effective_state(identity, states);
        state_lines.push(format!("{}={}", identity.id.as_str(), state));
    }
    state_lines.sort();
    let mut credentials = credential_seed_digests.to_vec();
    credentials.sort();
    let payload = format!(
        "aliaster-workspace-digest-v1\nmajor_minor={}\nidentities_sha256={}\nidentity_states={}\ncredential_seed_digests={}\n",
        major_minor(&build.version),
        sha256(identities_bytes),
        state_lines.join(","),
        credentials.join(","),
    );
    sha256(payload.as_bytes())
}

pub fn binding_digest(document: &IdentitiesDocument) -> String {
    let mut lines = Vec::new();
    for identity in &document.identities {
        lines.push(format!(
            "{}|{}|{}|{}|{}",
            identity.name,
            identity.public_alias.to_lowercase(),
            identity.mailbox_selector,
            identity.alias_provider_selector.as_deref().unwrap_or(""),
            identity.transport_selector.as_deref().unwrap_or(""),
        ));
    }
    lines.sort();
    sha256(lines.join("\n").as_bytes())
}

pub fn credential_digest(digests: &[String]) -> String {
    let mut lines = digests.to_vec();
    lines.sort();
    sha256(lines.join("\n").as_bytes())
}

pub fn major_minor(version: &str) -> String {
    let mut parts = version.split(['.', '-', '+']);
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("0");
    format!("{major}.{minor}")
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), AliasterError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| AliasterError::config("cannot create workspace directory"))?;
        let mut perms = fs::metadata(parent)
            .map_err(|_| AliasterError::config("cannot stat workspace directory"))?
            .permissions();
        perms.set_mode(0o700);
        fs::set_permissions(parent, perms)
            .map_err(|_| AliasterError::config("cannot set directory mode"))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| AliasterError::config("cannot write workspace file"))?;
        file.write_all(bytes)
            .map_err(|_| AliasterError::config("cannot write workspace file"))?;
        file.sync_all()
            .map_err(|_| AliasterError::config("cannot write workspace file"))?;
    }
    fs::rename(&tmp, path).map_err(|_| AliasterError::config("cannot replace workspace file"))?;
    Ok(())
}

pub fn utc_today() -> String {
    format_unix_seconds(utc_now_secs())
        .chars()
        .take(10)
        .collect()
}

pub fn utc_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// UTC timestamp `YYYY-MM-DDTHH:MM:SS+00:00`.
pub fn format_unix_seconds(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = (secs % 86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = tod / 3_600;
    let minute = (tod % 3_600) / 60;
    let second = tod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (if month <= 2 { y + 1 } else { y }) as i32;
    (year, month, day)
}

pub fn parse_unix_seconds(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.len() < 19 {
        return None;
    }
    let year: i32 = text[0..4].parse().ok()?;
    let month: u32 = text[5..7].parse().ok()?;
    let day: u32 = text[8..10].parse().ok()?;
    let hour: u32 = text[11..13].parse().ok()?;
    let minute: u32 = text[14..16].parse().ok()?;
    let second: u32 = text[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year } as i64;
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u64;
    let month_index = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * month_index + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}
