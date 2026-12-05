//! Explicit identities.yaml loader.
//!
//! Callers pass the document text. There is no default path and the example
//! template is never opened from this module.

use crate::error::AliasterError;
use crate::identity::{Identity, IdentityId, InternalIdentityBindings, SendMode};
use crate::lifecycle::IdentityState;
use crate::policy::{
    non_negative_int, optional_name, parse_policy_value, parse_yaml_value, reject_secrets,
    require_mapping, string_list, PolicyConfig, POLICY_TIMEZONE,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const IDENTITIES_SCHEMA_VERSION: u32 = 1;

const IDENTITY_FIELDS: &[&str] = &[
    "alias",
    "mailbox",
    "alias_provider",
    "transport",
    "correspondents",
    "send_mode",
    "send_policy",
    "policy",
    "state",
    "id",
    "version",
    "bindings",
    "linked_identity",
];
const IDENTITY_POLICY_FIELDS: &[&str] = &["send_mode"];
const MAILBOX_FIELDS: &[&str] = &["provider", "account", "email"];
const BINDING_FIELDS: &[&str] = &["alias_id", "provider_ref", "provider_account"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub name: String,
    pub provider: String,
    pub account: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IdentitiesDocument {
    pub schema_version: u32,
    pub identities: Vec<Identity>,
    pub mailboxes: BTreeMap<String, Mailbox>,
    pub policy: PolicyConfig,
}

impl IdentitiesDocument {
    pub fn timezone(&self) -> &str {
        if self.policy.timezone.is_empty() {
            POLICY_TIMEZONE
        } else {
            &self.policy.timezone
        }
    }
}

/// Parse an identities document from explicit YAML text.
///
/// A missing `schema_version` is version 1. A newer version fails closed.
/// A missing `policy:` section is fail-closed, not an implicit allow.
pub fn parse_identities_yaml(text: &str) -> Result<IdentitiesDocument, AliasterError> {
    let value = if text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        let parsed = parse_yaml_value(text)?;
        if parsed.is_null() {
            Value::Object(Map::new())
        } else {
            parsed
        }
    };
    let root = require_mapping(&value, "identities file")?;
    let schema_version = schema_version(root)?;
    let identities = parse_identities(root.get("identities"))?;
    let mailboxes = parse_mailboxes(root.get("mailboxes"))?;
    for identity in &identities {
        if !mailboxes.contains_key(&identity.mailbox_selector) {
            return Err(AliasterError::config(format!(
                "identity mailbox is not a key in mailboxes: {}={:?}. Known mailboxes: {}.",
                identity.name,
                identity.mailbox_selector,
                if mailboxes.is_empty() {
                    "(none)".to_string()
                } else {
                    mailboxes.keys().cloned().collect::<Vec<_>>().join(", ")
                }
            )));
        }
    }
    let policy = match root.get("policy") {
        None | Some(Value::Null) => PolicyConfig::fail_closed(),
        Some(policy) => parse_policy_value(policy)?,
    };
    Ok(IdentitiesDocument {
        schema_version,
        identities,
        mailboxes,
        policy,
    })
}

fn schema_version(root: &Map<String, Value>) -> Result<u32, AliasterError> {
    match root.get("schema_version") {
        None | Some(Value::Null) => Ok(IDENTITIES_SCHEMA_VERSION),
        Some(Value::Number(number)) => match number.as_u64() {
            Some(1) => Ok(1),
            Some(found) if found > 1 => Err(AliasterError::config(format!(
                "identities schema_version {found} is newer than supported {IDENTITIES_SCHEMA_VERSION}"
            ))),
            _ => Err(AliasterError::config(format!(
                "identities schema_version {number} is not supported (supported: {IDENTITIES_SCHEMA_VERSION})"
            ))),
        },
        Some(other) => Err(AliasterError::config(format!(
            "identities schema_version {other} is not supported (supported: {IDENTITIES_SCHEMA_VERSION})"
        ))),
    }
}

fn parse_identities(raw: Option<&Value>) -> Result<Vec<Identity>, AliasterError> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let body = require_mapping(value, "identities")?;
    let mut identities = Vec::new();
    let mut seen_names = BTreeMap::<String, String>::new();
    let mut seen_aliases = BTreeMap::<String, String>::new();
    for (name, item) in body {
        let identity = parse_identity(name, item)?;
        let name_key = identity.name.to_lowercase();
        if let Some(previous) = seen_names.insert(name_key, identity.name.clone()) {
            return Err(AliasterError::config(format!(
                "duplicate identity name {:?} (case-insensitive)",
                previous
            )));
        }
        let alias_key = identity.public_alias.to_lowercase();
        if let Some(previous) = seen_aliases.insert(alias_key, identity.name.clone()) {
            return Err(AliasterError::config(format!(
                "duplicate alias {} on {previous} and {}",
                identity.public_alias, identity.name
            )));
        }
        identities.push(identity);
    }
    Ok(identities)
}

fn parse_identity(name: &str, raw: &Value) -> Result<Identity, AliasterError> {
    let ident_name = name.trim();
    if ident_name.is_empty() {
        return Err(AliasterError::config("identity name must not be empty"));
    }
    let body = require_mapping(raw, &format!("identities.{ident_name}"))?;
    reject_secrets(body, &format!("identities.{ident_name}"))?;
    reject_identity_unknown(body, &format!("identities.{ident_name}"), IDENTITY_FIELDS)?;
    let alias = scalar_string(body.get("alias"));
    let mailbox = scalar_string(body.get("mailbox"));
    if !alias.contains('@') {
        return Err(AliasterError::config(format!(
            "identities.{ident_name}.alias must be an email address"
        )));
    }
    if mailbox.is_empty() {
        return Err(AliasterError::config(format!(
            "identities.{ident_name}.mailbox is required"
        )));
    }
    let explicit_id = scalar_string(body.get("id"));
    let id = if explicit_id.is_empty() {
        IdentityId::from_name(ident_name)?
    } else {
        IdentityId::from_raw(explicit_id)
    };
    let state = match body.get("state") {
        None | Some(Value::Null) => IdentityState::Active,
        Some(Value::String(text)) if text.trim().is_empty() => IdentityState::Active,
        Some(value) => {
            let owned = value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string());
            IdentityState::parse(&owned).map_err(|_| {
                AliasterError::config(format!(
                    "identities.{ident_name}.state must be one of CREATED, ACTIVE, COMPROMISED, DISABLED, ROTATED, RETIRED; got {value}"
                ))
            })?
        }
    };
    let version = match body.get("version") {
        None | Some(Value::Null) => 1,
        Some(Value::String(text)) if text.trim().is_empty() => 1,
        Some(_) => {
            let parsed = non_negative_int(
                body.get("version"),
                &format!("identities.{ident_name}.version"),
            )?;
            if parsed < 1 {
                return Err(AliasterError::config(format!(
                    "identities.{ident_name}.version must be a positive integer"
                )));
            }
            u32::try_from(parsed).map_err(|_| {
                AliasterError::config(format!(
                    "identities.{ident_name}.version must be a positive integer"
                ))
            })?
        }
    };
    let send_mode = resolve_send_mode(ident_name, body)?;
    let correspondents = parse_correspondents(ident_name, body.get("correspondents"))?;
    let bindings = parse_bindings(ident_name, body.get("bindings"))?;
    let linked = scalar_string(body.get("linked_identity"));
    let linked_identity_id = if linked.is_empty() {
        None
    } else {
        Some(IdentityId::from_raw(linked))
    };
    Ok(Identity {
        id,
        name: ident_name.to_string(),
        public_alias: alias,
        mailbox_selector: mailbox,
        alias_provider_selector: empty_to_none(scalar_string(body.get("alias_provider"))),
        transport_selector: empty_to_none(scalar_string(body.get("transport"))),
        correspondents,
        send_mode,
        state,
        version,
        linked_identity_id,
        bindings,
    })
}

fn resolve_send_mode(name: &str, body: &Map<String, Value>) -> Result<SendMode, AliasterError> {
    let top = optional_send_mode(body.get("send_mode"), name)?;
    let nested = nested_send_mode(name, body.get("policy"))?;
    let legacy = optional_send_mode(body.get("send_policy"), name)?;
    let mut modes = Vec::new();
    for mode in [top, nested, legacy].into_iter().flatten() {
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    if modes.len() > 1 {
        return Err(AliasterError::config(format!(
            "identities.{name} send_mode is inconsistent across send_mode/policy/send_policy"
        )));
    }
    Ok(modes.first().copied().unwrap_or(SendMode::Allow))
}

fn optional_send_mode(
    value: Option<&Value>,
    name: &str,
) -> Result<Option<SendMode>, AliasterError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
        Some(Value::String(text)) => Ok(Some(SendMode::parse(text).map_err(|_| {
            AliasterError::config(format!(
                "identities.{name}.send_mode must be one of [\"allow\", \"new-thread\", \"read-only\", \"reply-only\"]; got {text:?}"
            ))
        })?)),
        Some(other) => Err(AliasterError::config(format!(
            "identities.{name}.send_mode must be one of [\"allow\", \"new-thread\", \"read-only\", \"reply-only\"]; got {other}"
        ))),
    }
}

fn nested_send_mode(name: &str, raw: Option<&Value>) -> Result<Option<SendMode>, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(None);
    }
    let body = require_mapping(raw.unwrap(), &format!("identities.{name}.policy"))?;
    reject_secrets(body, &format!("identities.{name}.policy"))?;
    reject_identity_unknown(
        body,
        &format!("identities.{name}.policy"),
        IDENTITY_POLICY_FIELDS,
    )?;
    optional_send_mode(body.get("send_mode"), name)
}

fn parse_correspondents(name: &str, raw: Option<&Value>) -> Result<Vec<String>, AliasterError> {
    let items = string_list(raw, &format!("identities.{name}.correspondents"))?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if !item.contains('@') {
            return Err(AliasterError::config(format!(
                "identities.{name}.correspondents entry '{item}' must be an email address"
            )));
        }
        let key = item.to_lowercase();
        if !seen.insert(key) {
            return Err(AliasterError::config(format!(
                "identities.{name}.correspondents duplicate {item}"
            )));
        }
        out.push(item);
    }
    Ok(out)
}

fn parse_bindings(
    name: &str,
    raw: Option<&Value>,
) -> Result<InternalIdentityBindings, AliasterError> {
    if raw.is_none() || raw.is_some_and(Value::is_null) {
        return Ok(InternalIdentityBindings::default());
    }
    let body = require_mapping(raw.unwrap(), &format!("identities.{name}.bindings"))?;
    reject_secrets(body, &format!("identities.{name}.bindings"))?;
    reject_identity_unknown(body, &format!("identities.{name}.bindings"), BINDING_FIELDS)?;
    Ok(InternalIdentityBindings {
        alias_id: optional_name(
            body.get("alias_id"),
            &format!("identities.{name}.bindings.alias_id"),
        )?,
        provider_ref: optional_name(
            body.get("provider_ref"),
            &format!("identities.{name}.bindings.provider_ref"),
        )?,
        provider_account: optional_name(
            body.get("provider_account"),
            &format!("identities.{name}.bindings.provider_account"),
        )?,
    })
}

fn parse_mailboxes(raw: Option<&Value>) -> Result<BTreeMap<String, Mailbox>, AliasterError> {
    let Some(value) = raw else {
        return Err(AliasterError::config(
            "mailboxes: section is required. Every identity.mailbox must name a key in mailboxes.",
        ));
    };
    if value.is_null() || value.as_object().is_some_and(Map::is_empty) {
        return Err(AliasterError::config(
            "mailboxes must be a non-empty mapping. Every identity.mailbox must name a key in mailboxes.",
        ));
    }
    let body = require_mapping(value, "mailboxes")?;
    let mut mailboxes = BTreeMap::new();
    for (name, item) in body {
        let key = name.trim();
        if key.is_empty() {
            return Err(AliasterError::config("mailboxes keys must not be empty"));
        }
        mailboxes.insert(key.to_string(), parse_mailbox(key, item)?);
    }
    if mailboxes.is_empty() {
        return Err(AliasterError::config(
            "mailboxes must be a non-empty mapping. Every identity.mailbox must name a key in mailboxes.",
        ));
    }
    Ok(mailboxes)
}

fn parse_mailbox(name: &str, raw: &Value) -> Result<Mailbox, AliasterError> {
    let body = require_mapping(raw, &format!("mailboxes.{name}"))?;
    reject_secrets(body, &format!("mailboxes.{name}"))?;
    reject_identity_unknown(body, &format!("mailboxes.{name}"), MAILBOX_FIELDS)?;
    let provider = scalar_string(body.get("provider"));
    if provider.is_empty() {
        return Err(AliasterError::config(format!(
            "mailboxes.{name}.provider is required"
        )));
    }
    let account = empty_to_none(scalar_string(body.get("account")));
    let email = empty_to_none(scalar_string(body.get("email")));
    if email.as_ref().is_some_and(|value| !value.contains('@')) {
        return Err(AliasterError::config(format!(
            "mailboxes.{name}.email must be an email address when set"
        )));
    }
    Ok(Mailbox {
        name: name.to_string(),
        provider,
        account,
        email,
    })
}

fn reject_identity_unknown(
    body: &Map<String, Value>,
    what: &str,
    allowed: &[&str],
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
            "{what} has unsupported fields {unknown:?}"
        )))
    }
}

fn scalar_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

fn empty_to_none(value: String) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}
