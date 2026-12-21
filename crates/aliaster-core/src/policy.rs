//! Identities.yaml `policy:` parser (`schema_version` lives on the document).
//!
//! Unknown keys, secrets, and malformed recipient modes fail closed. A missing
//! policy section is an explicit deny, not an allow.

use crate::error::AliasterError;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const POLICY_TIMEZONE: &str = "UTC";
pub const GRANT_READ: &str = "READ";
pub const GRANT_REPLY: &str = "REPLY";
pub const GRANT_SEND: &str = "SEND";

const POLICY_KEYS: &[&str] = &[
    "timezone",
    "grants",
    "allowlist",
    "new_send_recipients",
    "daily_quota",
    "provisioning",
    "lifecycle",
];
const NEW_SEND_KEYS: &[&str] = &["mode", "recipients", "domains", "allow_all_confirmed"];
const LIFECYCLE_KEYS: &[&str] = &["rotation", "retention", "provider_delete"];
const ROTATION_KEYS: &[&str] = &["new_identity_on_rotate", "link_history"];
const RETENTION_KEYS: &[&str] = &["min_days", "disable_on_retire"];
const PROVIDER_DELETE_KEYS: &[&str] = &[
    "enabled",
    "require_admin_grant",
    "block_if_unreconciled",
    "min_retention_elapsed",
];
const PROVISIONING_KEYS: &[&str] = &[
    "enabled",
    "agents",
    "mailbox",
    "alias_domain",
    "alias_provider",
    "transport",
    "send_mode",
    "allowed_sites",
    "key_strategy",
    "overrides",
];
const OVERRIDE_KEYS: &[&str] = &["site", "separation"];
const ALLOWLIST_KEYS: &[&str] = &["recipients", "domains"];
const QUOTA_KEYS: &[&str] = &["default", "agents"];
const SECRET_FIELDS: &[&str] = &[
    "token",
    "tokens",
    "access_token",
    "refresh_token",
    "oauth",
    "oauth_token",
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "client_id",
    "credentials",
    "credential",
    "password",
    "private_key",
    "json_key",
    "service_account",
    "authorization",
    "bearer",
];
const KNOWN_GRANTS: &[&str] = &[GRANT_READ, GRANT_REPLY, GRANT_SEND];
const DEFAULT_RETENTION_MIN_DAYS: u64 = 30;
const PROVISION_KEY_REGISTRABLE_DOMAIN: &str = "registrable_domain";
const PROVISION_SEPARATION_PER_ACCOUNT: &str = "per_account";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientMode {
    DenyNewSend,
    AllowAll,
    Allowlist,
    Denylist,
}

impl RecipientMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DenyNewSend => "deny-new-send",
            Self::AllowAll => "allow-all",
            Self::Allowlist => "allowlist",
            Self::Denylist => "denylist",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "deny-new-send" => Some(Self::DenyNewSend),
            "allow-all" => Some(Self::AllowAll),
            "allowlist" => Some(Self::Allowlist),
            "denylist" => Some(Self::Denylist),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningConfig {
    pub enabled: bool,
    pub agents: BTreeSet<String>,
    pub mailbox: Option<String>,
    pub alias_domain: Option<String>,
    pub alias_provider: Option<String>,
    pub transport: Option<String>,
    pub send_mode: String,
    pub allowed_sites: BTreeSet<String>,
    pub key_strategy: String,
    pub separation_sites: BTreeSet<String>,
}

impl Default for ProvisioningConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            agents: BTreeSet::new(),
            mailbox: None,
            alias_domain: None,
            alias_provider: None,
            transport: None,
            send_mode: "allow".to_string(),
            allowed_sites: BTreeSet::new(),
            key_strategy: PROVISION_KEY_REGISTRABLE_DOMAIN.to_string(),
            separation_sites: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationConfig {
    pub new_identity_on_rotate: bool,
    pub link_history: bool,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            new_identity_on_rotate: false,
            link_history: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionConfig {
    pub min_days: u64,
    pub disable_on_retire: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            min_days: DEFAULT_RETENTION_MIN_DAYS,
            disable_on_retire: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDeleteConfig {
    pub enabled: bool,
    pub require_admin_grant: bool,
    pub block_if_unreconciled: bool,
    pub min_retention_elapsed: bool,
}

impl Default for ProviderDeleteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            require_admin_grant: true,
            block_if_unreconciled: true,
            min_retention_elapsed: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LifecycleConfig {
    pub rotation: RotationConfig,
    pub retention: RetentionConfig,
    pub provider_delete: ProviderDeleteConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub timezone: String,
    pub grants: BTreeMap<String, BTreeSet<String>>,
    pub allowed_recipients: BTreeSet<String>,
    pub allowed_domains: BTreeSet<String>,
    pub default_daily_quota: u64,
    pub agent_quotas: BTreeMap<String, u64>,
    pub configured: bool,
    pub provisioning: ProvisioningConfig,
    pub lifecycle: LifecycleConfig,
    pub recipient_mode: RecipientMode,
    pub allow_all_confirmed: bool,
    pub fingerprint: String,
}

impl PolicyConfig {
    pub fn fail_closed() -> Self {
        Self {
            timezone: POLICY_TIMEZONE.to_string(),
            grants: BTreeMap::new(),
            allowed_recipients: BTreeSet::new(),
            allowed_domains: BTreeSet::new(),
            default_daily_quota: 0,
            agent_quotas: BTreeMap::new(),
            configured: false,
            provisioning: ProvisioningConfig::default(),
            lifecycle: LifecycleConfig::default(),
            recipient_mode: RecipientMode::DenyNewSend,
            allow_all_confirmed: false,
            fingerprint: String::new(),
        }
    }

    pub fn grants_for(&self, agent: &str) -> BTreeSet<String> {
        self.grants
            .get(&principal_key(agent))
            .cloned()
            .unwrap_or_default()
    }

    pub fn quota_for(&self, agent: &str) -> u64 {
        let key = principal_key(agent);
        self.agent_quotas
            .get(&key)
            .copied()
            .unwrap_or(self.default_daily_quota)
    }

    pub fn list_matches(&self, email: &str) -> bool {
        let Some(normalized) = normalize_email(email) else {
            return false;
        };
        if self.allowed_recipients.contains(&normalized) {
            return true;
        }
        let domain = normalized
            .split_once('@')
            .map(|(_, domain)| domain)
            .unwrap_or("");
        if self.allowed_domains.contains(domain) {
            return true;
        }
        self.allowed_domains
            .iter()
            .any(|allowed| !allowed.is_empty() && domain.ends_with(&format!(".{allowed}")))
    }

    pub fn recipient_allowed(&self, email: &str) -> bool {
        self.new_send_decision(email).0
    }

    pub fn new_send_decision(&self, email: &str) -> (bool, &'static str, &'static str) {
        if !self.configured {
            return (false, "deny_unconfigured", "send policy is not configured");
        }
        if normalize_email(email).is_none() {
            return (false, "deny_allowlist", "recipient is not permitted");
        }
        match self.recipient_mode {
            RecipientMode::DenyNewSend => (false, "deny_new_send", "new send is denied by policy"),
            RecipientMode::AllowAll => {
                if self.allow_all_confirmed {
                    (true, "allow", "allow")
                } else {
                    (false, "deny_unconfigured", "send policy is not configured")
                }
            }
            RecipientMode::Allowlist => {
                if self.list_matches(email) {
                    (true, "allow", "allow")
                } else {
                    (false, "deny_allowlist", "recipient is not allowlisted")
                }
            }
            RecipientMode::Denylist => {
                if self.list_matches(email) {
                    (false, "deny_denylist", "recipient is not permitted")
                } else {
                    (true, "allow", "allow")
                }
            }
        }
    }
}

pub fn parse_policy_yaml(text: &str) -> Result<PolicyConfig, AliasterError> {
    if text.trim().is_empty() {
        return Ok(PolicyConfig::fail_closed());
    }
    let value = parse_yaml_value(text)?;
    if value.is_null() {
        return Ok(PolicyConfig::fail_closed());
    }
    parse_policy_value(&value)
}

pub fn parse_policy_value(value: &Value) -> Result<PolicyConfig, AliasterError> {
    if value.is_null() {
        return Ok(PolicyConfig::fail_closed());
    }
    let body = require_mapping(value, "policy")?;
    reject_secrets(body, "policy")?;
    reject_unknown(
        body,
        POLICY_KEYS,
        "policy has unsupported fields",
        "Allowed: timezone, grants, allowlist, new_send_recipients, daily_quota, provisioning.",
    )?;
    let timezone_name = match body.get("timezone") {
        None | Some(Value::Null) => POLICY_TIMEZONE.to_string(),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                POLICY_TIMEZONE.to_string()
            } else {
                trimmed.to_string()
            }
        }
        Some(other) => other.to_string(),
    };
    if !timezone_name.eq_ignore_ascii_case(POLICY_TIMEZONE) {
        return Err(AliasterError::config(format!(
            "policy.timezone must be UTC (v1); got '{timezone_name}'. Asia/Shanghai is not used so daily quota resets at 00:00 UTC."
        )));
    }
    let grants = parse_grants(body.get("grants"))?;
    let resolved = resolve_recipient_policy(body)?;
    let (default_daily_quota, agent_quotas) = parse_daily_quota(body.get("daily_quota"))?;
    let provisioning = parse_provisioning(body.get("provisioning"))?;
    let lifecycle = parse_lifecycle(body.get("lifecycle"))?;
    let fingerprint = recipient_policy_fingerprint(
        resolved.mode,
        &resolved.recipients,
        &resolved.domains,
        resolved.allow_all_confirmed,
        &grants,
        default_daily_quota,
        &agent_quotas,
    );
    Ok(PolicyConfig {
        timezone: POLICY_TIMEZONE.to_string(),
        grants,
        allowed_recipients: resolved.recipients,
        allowed_domains: resolved.domains,
        default_daily_quota,
        agent_quotas,
        configured: true,
        provisioning,
        lifecycle,
        recipient_mode: resolved.mode,
        allow_all_confirmed: resolved.allow_all_confirmed,
        fingerprint,
    })
}

struct ResolvedRecipients {
    mode: RecipientMode,
    recipients: BTreeSet<String>,
    domains: BTreeSet<String>,
    allow_all_confirmed: bool,
}

fn resolve_recipient_policy(
    body: &Map<String, Value>,
) -> Result<ResolvedRecipients, AliasterError> {
    if body.get("new_send_recipients").is_some()
        && !body.get("new_send_recipients").is_some_and(Value::is_null)
    {
        return parse_new_send(
            body.get("new_send_recipients").unwrap(),
            body.get("allowlist"),
        );
    }
    let (recipients, domains) = parse_allowlist(body.get("allowlist"))?;
    if recipients.is_empty() && domains.is_empty() {
        Ok(ResolvedRecipients {
            mode: RecipientMode::DenyNewSend,
            recipients,
            domains,
            allow_all_confirmed: false,
        })
    } else {
        Ok(ResolvedRecipients {
            mode: RecipientMode::Allowlist,
            recipients,
            domains,
            allow_all_confirmed: false,
        })
    }
}

fn parse_new_send(
    raw: &Value,
    legacy: Option<&Value>,
) -> Result<ResolvedRecipients, AliasterError> {
    let body = require_mapping(raw, "policy.new_send_recipients")?;
    reject_secrets(body, "policy.new_send_recipients")?;
    reject_unknown(
        body,
        NEW_SEND_KEYS,
        "policy.new_send_recipients has unsupported fields",
        "Allowed: mode, recipients, domains, allow_all_confirmed.",
    )?;
    let mode_raw = match body.get("mode") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(other) => other.to_string(),
    };
    if mode_raw.is_empty() {
        return Err(AliasterError::config(
            "policy.new_send_recipients.mode is required; missing mode is not allow-all",
        ));
    }
    if mode_raw == "*" {
        return Err(AliasterError::config(
            "wildcard * is not a recipient policy mode or list entry",
        ));
    }
    let mode = RecipientMode::parse(&mode_raw.to_lowercase()).ok_or_else(|| {
        AliasterError::config(format!(
            "policy.new_send_recipients.mode must be deny-new-send, allow-all, allowlist, or denylist; got '{mode_raw}'"
        ))
    })?;
    let confirmed = bool_field(
        body.get("allow_all_confirmed"),
        "policy.new_send_recipients.allow_all_confirmed",
        false,
    )?;
    let (recipients, domains) = parse_recipient_lists(
        body.get("recipients"),
        body.get("domains"),
        "policy.new_send_recipients",
    )?;
    let has_entries = !recipients.is_empty() || !domains.is_empty();
    match mode {
        RecipientMode::DenyNewSend => {
            if confirmed || has_entries {
                return Err(AliasterError::config(
                    "deny-new-send rejects list entries and allow_all_confirmed",
                ));
            }
            assert_legacy_empty(legacy, mode.as_str())?;
            Ok(ResolvedRecipients {
                mode,
                recipients: BTreeSet::new(),
                domains: BTreeSet::new(),
                allow_all_confirmed: false,
            })
        }
        RecipientMode::AllowAll => {
            if !confirmed {
                return Err(AliasterError::config(
                    "allow-all requires allow_all_confirmed: true",
                ));
            }
            if has_entries {
                return Err(AliasterError::config("allow-all rejects list entries"));
            }
            assert_legacy_empty(legacy, mode.as_str())?;
            Ok(ResolvedRecipients {
                mode,
                recipients: BTreeSet::new(),
                domains: BTreeSet::new(),
                allow_all_confirmed: true,
            })
        }
        RecipientMode::Allowlist | RecipientMode::Denylist => {
            if confirmed {
                return Err(AliasterError::config(format!(
                    "{} rejects allow_all_confirmed",
                    mode.as_str()
                )));
            }
            if !has_entries {
                return Err(AliasterError::config(format!(
                    "{} requires at least one recipient or domain; empty is not allow-all",
                    mode.as_str()
                )));
            }
            if mode == RecipientMode::Allowlist {
                assert_legacy_matches(legacy, &recipients, &domains)?;
            } else {
                assert_legacy_empty(legacy, mode.as_str())?;
            }
            Ok(ResolvedRecipients {
                mode,
                recipients,
                domains,
                allow_all_confirmed: false,
            })
        }
    }
}

fn assert_legacy_empty(raw: Option<&Value>, mode: &str) -> Result<(), AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(());
    }
    let (recipients, domains) = parse_allowlist(raw)?;
    if recipients.is_empty() && domains.is_empty() {
        Ok(())
    } else {
        Err(AliasterError::config(format!(
            "policy.allowlist must be empty when new_send_recipients.mode is {mode}"
        )))
    }
}

fn assert_legacy_matches(
    raw: Option<&Value>,
    recipients: &BTreeSet<String>,
    domains: &BTreeSet<String>,
) -> Result<(), AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(());
    }
    let (legacy_recipients, legacy_domains) = parse_allowlist(raw)?;
    if legacy_recipients.is_empty() && legacy_domains.is_empty() {
        return Ok(());
    }
    if &legacy_recipients != recipients || &legacy_domains != domains {
        return Err(AliasterError::config(
            "policy.allowlist does not match policy.new_send_recipients lists",
        ));
    }
    Ok(())
}

fn parse_recipient_lists(
    recipients_raw: Option<&Value>,
    domains_raw: Option<&Value>,
    what: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), AliasterError> {
    let mut recipients = BTreeSet::new();
    for item in string_list(recipients_raw, &format!("{what}.recipients"))? {
        if item == "*" {
            return Err(wildcard_error());
        }
        let Some(email) = normalize_email(&item) else {
            return Err(AliasterError::config(format!(
                "{what}.recipients entry '{item}' must be an email address"
            )));
        };
        recipients.insert(email);
    }
    let mut domains = BTreeSet::new();
    for item in string_list(domains_raw, &format!("{what}.domains"))? {
        if item == "*" {
            return Err(wildcard_error());
        }
        let Some(domain) = normalize_domain(&item) else {
            return Err(AliasterError::config(format!(
                "{what}.domains entry '{item}' must be a DNS domain"
            )));
        };
        domains.insert(domain);
    }
    Ok((recipients, domains))
}

fn parse_allowlist(
    raw: Option<&Value>,
) -> Result<(BTreeSet<String>, BTreeSet<String>), AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    }
    let body = require_mapping(raw.unwrap(), "policy.allowlist")?;
    reject_secrets(body, "policy.allowlist")?;
    reject_unknown(
        body,
        ALLOWLIST_KEYS,
        "policy.allowlist has unsupported fields",
        "Allowed: recipients, domains.",
    )?;
    parse_recipient_lists(
        body.get("recipients"),
        body.get("domains"),
        "policy.allowlist",
    )
}

fn parse_grants(raw: Option<&Value>) -> Result<BTreeMap<String, BTreeSet<String>>, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(BTreeMap::new());
    }
    let body = require_mapping(raw.unwrap(), "policy.grants")?;
    let mut grants = BTreeMap::new();
    for (name, value) in body {
        let principal = principal_key(name);
        if principal.is_empty() {
            return Err(AliasterError::config(
                "policy.grants keys must not be empty",
            ));
        }
        let Value::Array(items) = value else {
            return Err(AliasterError::config(format!(
                "policy.grants.{name} must be a list of READ, REPLY, and/or SEND"
            )));
        };
        let mut parsed = BTreeSet::new();
        for item in items {
            let grant = match item {
                Value::String(text) => text.trim().to_ascii_uppercase(),
                Value::Null => String::new(),
                other => other.to_string().trim().to_ascii_uppercase(),
            };
            if !KNOWN_GRANTS.contains(&grant.as_str()) {
                return Err(AliasterError::config(format!(
                    "policy.grants.{name} has unknown grant '{grant}'. Allowed: READ, REPLY, SEND."
                )));
            }
            parsed.insert(grant);
        }
        grants.insert(principal, parsed);
    }
    Ok(grants)
}

fn parse_daily_quota(raw: Option<&Value>) -> Result<(u64, BTreeMap<String, u64>), AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok((0, BTreeMap::new()));
    }
    let body = require_mapping(raw.unwrap(), "policy.daily_quota")?;
    reject_unknown(
        body,
        QUOTA_KEYS,
        "policy.daily_quota has unsupported fields",
        "Allowed: default, agents.",
    )?;
    let default = non_negative_int(body.get("default"), "policy.daily_quota.default")?;
    let Some(agents_raw) = body.get("agents") else {
        return Ok((default, BTreeMap::new()));
    };
    if agents_raw.is_null() {
        return Ok((default, BTreeMap::new()));
    }
    let agents = require_mapping(agents_raw, "policy.daily_quota.agents")?;
    let mut quotas = BTreeMap::new();
    for (name, value) in agents {
        let principal = principal_key(name);
        if principal.is_empty() {
            return Err(AliasterError::config(
                "policy.daily_quota.agents keys must not be empty",
            ));
        }
        quotas.insert(
            principal,
            non_negative_int(Some(value), &format!("policy.daily_quota.agents.{name}"))?,
        );
    }
    Ok((default, quotas))
}

fn parse_lifecycle(raw: Option<&Value>) -> Result<LifecycleConfig, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(LifecycleConfig::default());
    }
    let body = require_mapping(raw.unwrap(), "policy.lifecycle")?;
    reject_secrets(body, "policy.lifecycle")?;
    reject_unknown(
        body,
        LIFECYCLE_KEYS,
        "policy.lifecycle has unsupported fields",
        "Allowed: rotation, retention, provider_delete.",
    )?;
    Ok(LifecycleConfig {
        rotation: parse_rotation(body.get("rotation"))?,
        retention: parse_retention(body.get("retention"))?,
        provider_delete: parse_provider_delete(body.get("provider_delete"))?,
    })
}

fn parse_rotation(raw: Option<&Value>) -> Result<RotationConfig, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(RotationConfig::default());
    }
    let body = require_mapping(raw.unwrap(), "policy.lifecycle.rotation")?;
    reject_unknown(
        body,
        ROTATION_KEYS,
        "policy.lifecycle.rotation has unsupported fields",
        "Allowed: new_identity_on_rotate, link_history.",
    )?;
    Ok(RotationConfig {
        new_identity_on_rotate: bool_field(
            body.get("new_identity_on_rotate"),
            "policy.lifecycle.rotation.new_identity_on_rotate",
            false,
        )?,
        link_history: bool_field(
            body.get("link_history"),
            "policy.lifecycle.rotation.link_history",
            true,
        )?,
    })
}

fn parse_retention(raw: Option<&Value>) -> Result<RetentionConfig, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(RetentionConfig::default());
    }
    let body = require_mapping(raw.unwrap(), "policy.lifecycle.retention")?;
    reject_unknown(
        body,
        RETENTION_KEYS,
        "policy.lifecycle.retention has unsupported fields",
        "Allowed: min_days, disable_on_retire.",
    )?;
    let min_days =
        if body.get("min_days").is_none() || body.get("min_days").is_some_and(Value::is_null) {
            DEFAULT_RETENTION_MIN_DAYS
        } else {
            non_negative_int(body.get("min_days"), "policy.lifecycle.retention.min_days")?
        };
    Ok(RetentionConfig {
        min_days,
        disable_on_retire: bool_field(
            body.get("disable_on_retire"),
            "policy.lifecycle.retention.disable_on_retire",
            true,
        )?,
    })
}

fn parse_provider_delete(raw: Option<&Value>) -> Result<ProviderDeleteConfig, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(ProviderDeleteConfig::default());
    }
    let body = require_mapping(raw.unwrap(), "policy.lifecycle.provider_delete")?;
    reject_unknown(
        body,
        PROVIDER_DELETE_KEYS,
        "policy.lifecycle.provider_delete has unsupported fields",
        "Allowed: enabled, require_admin_grant, block_if_unreconciled, min_retention_elapsed.",
    )?;
    Ok(ProviderDeleteConfig {
        enabled: bool_field(
            body.get("enabled"),
            "policy.lifecycle.provider_delete.enabled",
            false,
        )?,
        require_admin_grant: bool_field(
            body.get("require_admin_grant"),
            "policy.lifecycle.provider_delete.require_admin_grant",
            true,
        )?,
        block_if_unreconciled: bool_field(
            body.get("block_if_unreconciled"),
            "policy.lifecycle.provider_delete.block_if_unreconciled",
            true,
        )?,
        min_retention_elapsed: bool_field(
            body.get("min_retention_elapsed"),
            "policy.lifecycle.provider_delete.min_retention_elapsed",
            true,
        )?,
    })
}

fn parse_provisioning(raw: Option<&Value>) -> Result<ProvisioningConfig, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(ProvisioningConfig::default());
    }
    let body = require_mapping(raw.unwrap(), "policy.provisioning")?;
    reject_secrets(body, "policy.provisioning")?;
    reject_unknown(
        body,
        PROVISIONING_KEYS,
        "policy.provisioning has unsupported fields",
        "Allowed: enabled, agents, mailbox, alias_domain, alias_provider, transport, send_mode, allowed_sites.",
    )?;
    let enabled = match body.get("enabled") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        _ => {
            return Err(AliasterError::config(
                "policy.provisioning.enabled must be a boolean",
            ))
        }
    };
    let agents = string_list(body.get("agents"), "policy.provisioning.agents")?
        .into_iter()
        .map(|item| principal_key(&item))
        .filter(|item| !item.is_empty())
        .collect();
    let mailbox = optional_name(body.get("mailbox"), "policy.provisioning.mailbox")?;
    let alias_domain =
        match optional_name(body.get("alias_domain"), "policy.provisioning.alias_domain")? {
            None => None,
            Some(raw_domain) => Some(normalize_domain(&raw_domain).ok_or_else(|| {
                AliasterError::config(format!(
                    "policy.provisioning.alias_domain '{raw_domain}' must be a DNS domain"
                ))
            })?),
        };
    let alias_provider = optional_name(
        body.get("alias_provider"),
        "policy.provisioning.alias_provider",
    )?;
    let transport = optional_name(body.get("transport"), "policy.provisioning.transport")?;
    let send_mode = match body.get("send_mode") {
        None | Some(Value::Null) => "allow".to_string(),
        Some(Value::String(text)) if text.trim().is_empty() => "allow".to_string(),
        Some(Value::String(text)) => {
            let mode = text.trim().to_lowercase();
            if !matches!(mode.as_str(), "allow" | "reply-only" | "new-thread" | "read-only") {
                return Err(AliasterError::config(format!(
                    "policy.provisioning.send_mode must be one of allow, reply-only, new-thread, read-only; got '{text}'"
                )));
            }
            mode
        }
        Some(other) => {
            return Err(AliasterError::config(format!(
                "policy.provisioning.send_mode must be one of allow, reply-only, new-thread, read-only; got '{other}'"
            )))
        }
    };
    let mut sites = BTreeSet::new();
    for item in string_list(
        body.get("allowed_sites"),
        "policy.provisioning.allowed_sites",
    )? {
        let Some(domain) = normalize_domain(&item) else {
            return Err(AliasterError::config(format!(
                "policy.provisioning.allowed_sites entry '{item}' must be a DNS domain"
            )));
        };
        sites.insert(domain);
    }
    let key_strategy = match body.get("key_strategy") {
        None | Some(Value::Null) => PROVISION_KEY_REGISTRABLE_DOMAIN.to_string(),
        Some(Value::String(text)) if text.trim().is_empty() => {
            PROVISION_KEY_REGISTRABLE_DOMAIN.to_string()
        }
        Some(Value::String(text)) => {
            let strategy = text.trim().to_lowercase();
            if strategy != PROVISION_KEY_REGISTRABLE_DOMAIN {
                return Err(AliasterError::config(format!(
                    "policy.provisioning.key_strategy must be '{PROVISION_KEY_REGISTRABLE_DOMAIN}'; got '{text}'"
                )));
            }
            strategy
        }
        Some(other) => {
            return Err(AliasterError::config(format!(
                "policy.provisioning.key_strategy must be '{PROVISION_KEY_REGISTRABLE_DOMAIN}'; got '{other}'"
            )))
        }
    };
    let separation_sites = parse_overrides(body.get("overrides"))?;
    if enabled && mailbox.is_none() {
        return Err(AliasterError::config(
            "policy.provisioning.mailbox is required when provisioning.enabled is true",
        ));
    }
    if enabled && alias_domain.is_none() {
        return Err(AliasterError::config(
            "policy.provisioning.alias_domain is required when provisioning.enabled is true",
        ));
    }
    Ok(ProvisioningConfig {
        enabled,
        agents,
        mailbox,
        alias_domain,
        alias_provider,
        transport,
        send_mode,
        allowed_sites: sites,
        key_strategy,
        separation_sites,
    })
}

fn parse_overrides(raw: Option<&Value>) -> Result<BTreeSet<String>, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(BTreeSet::new());
    }
    let Value::Array(items) = raw.unwrap() else {
        return Err(AliasterError::config(
            "policy.provisioning.overrides must be a list",
        ));
    };
    let mut sites = BTreeSet::new();
    for item in items {
        let body = require_mapping(item, "policy.provisioning.overrides entry")?;
        reject_unknown(
            body,
            OVERRIDE_KEYS,
            "policy.provisioning.overrides entry has unsupported fields",
            "Allowed: site, separation.",
        )?;
        let site = match body.get("site") {
            Some(Value::String(text)) => text.clone(),
            _ => String::new(),
        };
        let Some(domain) = normalize_domain(&site) else {
            return Err(AliasterError::config(
                "policy.provisioning.overrides entry site must be a DNS domain",
            ));
        };
        let separation = match body.get("separation") {
            Some(Value::String(text)) => text.trim().to_lowercase(),
            _ => String::new(),
        };
        if separation != PROVISION_SEPARATION_PER_ACCOUNT {
            return Err(AliasterError::config(format!(
                "policy.provisioning.overrides entry separation must be '{PROVISION_SEPARATION_PER_ACCOUNT}'; got '{}'",
                body.get("separation").map(|value| value.to_string()).unwrap_or_default()
            )));
        }
        sites.insert(domain);
    }
    Ok(sites)
}

fn recipient_policy_fingerprint(
    mode: RecipientMode,
    recipients: &BTreeSet<String>,
    domains: &BTreeSet<String>,
    allow_all_confirmed: bool,
    grants: &BTreeMap<String, BTreeSet<String>>,
    default_daily_quota: u64,
    agent_quotas: &BTreeMap<String, u64>,
) -> String {
    let grants_value = Value::Object(
        grants
            .iter()
            .map(|(key, values)| {
                let mut items: Vec<Value> = values.iter().cloned().map(Value::String).collect();
                items.sort_by_key(|left| left.to_string());
                (key.clone(), Value::Array(items))
            })
            .collect(),
    );
    let material = serde_json::json!({
        "agent_quotas": agent_quotas,
        "allow_all_confirmed": allow_all_confirmed,
        "default_daily_quota": default_daily_quota,
        "domains": domains.iter().cloned().collect::<Vec<_>>(),
        "grants": grants_value,
        "mode": mode.as_str(),
        "recipients": recipients.iter().cloned().collect::<Vec<_>>(),
    });
    let payload = serde_json::to_string(&material).expect("policy fingerprint json");
    format!("{:x}", Sha256::digest(payload.as_bytes()))
}

pub fn normalize_email(value: &str) -> Option<String> {
    let text = value.trim().to_lowercase();
    let (local, domain) = text.split_once('@')?;
    if text.matches('@').count() != 1 || local.is_empty() {
        return None;
    }
    let domain = normalize_domain(domain)?;
    Some(format!("{local}@{domain}"))
}

pub fn normalize_domain(value: &str) -> Option<String> {
    let text = value
        .trim()
        .to_lowercase()
        .trim_start_matches('@')
        .trim_end_matches('.')
        .to_string();
    if text.is_empty() || text.contains(' ') || text.contains('/') || text.contains('@') {
        return None;
    }
    let labels: Vec<&str> = text.split('.').collect();
    if labels
        .iter()
        .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return None;
    }
    Some(text)
}

pub(crate) fn parse_yaml_value(text: &str) -> Result<Value, AliasterError> {
    let yaml: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|_| AliasterError::config("invalid YAML"))?;
    serde_json::to_value(yaml).map_err(|_| AliasterError::config("invalid YAML"))
}

fn principal_key(agent: &str) -> String {
    agent.trim().to_lowercase()
}

pub(crate) fn require_mapping<'a>(
    value: &'a Value,
    what: &str,
) -> Result<&'a Map<String, Value>, AliasterError> {
    value
        .as_object()
        .ok_or_else(|| AliasterError::config(format!("{what} must be a mapping")))
}

pub(crate) fn reject_secrets(body: &Map<String, Value>, what: &str) -> Result<(), AliasterError> {
    let mut secrets: Vec<String> = body
        .keys()
        .map(|key| key.trim().to_lowercase())
        .filter(|key| SECRET_FIELDS.contains(&key.as_str()))
        .collect();
    secrets.sort();
    secrets.dedup();
    if secrets.is_empty() {
        Ok(())
    } else {
        Err(AliasterError::config(format!(
            "{what} must not contain secrets {}. Tokens belong at the adapter runtime injection boundary, never in identities.yaml.",
            py_list(&secrets)
        )))
    }
}

fn reject_unknown(
    body: &Map<String, Value>,
    allowed: &[&str],
    prefix: &str,
    suffix: &str,
) -> Result<(), AliasterError> {
    let mut unknown: Vec<String> = body
        .keys()
        .filter(|key| {
            let lower = key.trim().to_lowercase();
            !allowed.contains(&lower.as_str())
        })
        .map(|key| key.trim().to_string())
        .collect();
    unknown.sort();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(AliasterError::config(format!(
            "{prefix} {}. {suffix}",
            py_list(&unknown)
        )))
    }
}

fn bool_field(value: Option<&Value>, what: &str, default: bool) -> Result<bool, AliasterError> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => Err(AliasterError::config(format!("{what} must be a boolean"))),
    }
}

pub(crate) fn string_list(raw: Option<&Value>, what: &str) -> Result<Vec<String>, AliasterError> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let Value::String(text) = item else {
                    return Err(AliasterError::config(format!(
                        "{what} entries must be strings"
                    )));
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return Err(AliasterError::config(format!(
                        "{what} entries must not be empty"
                    )));
                }
                out.push(trimmed.to_string());
            }
            Ok(out)
        }
        _ => Err(AliasterError::config(format!(
            "{what} must be a list of strings"
        ))),
    }
}

pub(crate) fn non_negative_int(value: Option<&Value>, what: &str) -> Result<u64, AliasterError> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| AliasterError::config(format!("{what} must be a non-negative integer"))),
        _ => Err(AliasterError::config(format!(
            "{what} must be a non-negative integer"
        ))),
    }
}

pub(crate) fn optional_name(
    value: Option<&Value>,
    what: &str,
) -> Result<Option<String>, AliasterError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        _ => Err(AliasterError::config(format!("{what} must be a string"))),
    }
}

fn wildcard_error() -> AliasterError {
    AliasterError::config("wildcard * is not a recipient policy mode or list entry")
}

fn py_list(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|item| format!("'{item}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}
