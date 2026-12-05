//! Logical identity aggregate. Bindings are never Agent-visible.

use crate::error::AliasterError;
use crate::lifecycle::IdentityState;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Service-owned logical identity id (`idn:<lowercase_name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdentityId(String);

impl IdentityId {
    pub fn from_name(name: &str) -> Result<Self, AliasterError> {
        let text = name.trim().to_lowercase();
        if text.is_empty() {
            return Err(AliasterError::config("identity name must not be empty"));
        }
        Ok(Self(format!("idn:{text}")))
    }

    /// Explicit id from YAML. Stored as written after trimming.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Per-identity send mode. Omitted YAML defaults to [`SendMode::Allow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SendMode {
    #[default]
    Allow,
    NewThread,
    ReplyOnly,
    ReadOnly,
}

impl SendMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::NewThread => "new-thread",
            Self::ReplyOnly => "reply-only",
            Self::ReadOnly => "read-only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AliasterError> {
        match raw.trim().to_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "new-thread" => Ok(Self::NewThread),
            "reply-only" => Ok(Self::ReplyOnly),
            "read-only" => Ok(Self::ReadOnly),
            _ => Err(AliasterError::config(format!(
                "send_mode must be one of allow, reply-only, new-thread, read-only; got {raw:?}"
            ))),
        }
    }
}

impl fmt::Display for SendMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Private provider bindings. Debug and Display never reveal the values.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct InternalIdentityBindings {
    pub alias_id: Option<String>,
    pub provider_ref: Option<String>,
    pub provider_account: Option<String>,
}

impl fmt::Debug for InternalIdentityBindings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InternalIdentityBindings([REDACTED])")
    }
}

impl fmt::Display for InternalIdentityBindings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Registered identity. Internal selectors stay off Agent payloads.
#[derive(Clone)]
pub struct Identity {
    pub id: IdentityId,
    pub name: String,
    pub public_alias: String,
    pub mailbox_selector: String,
    pub alias_provider_selector: Option<String>,
    pub transport_selector: Option<String>,
    pub correspondents: Vec<String>,
    pub send_mode: SendMode,
    pub state: IdentityState,
    pub version: u32,
    pub linked_identity_id: Option<IdentityId>,
    pub bindings: InternalIdentityBindings,
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("public_alias", &self.public_alias)
            .field("mailbox_selector", &self.mailbox_selector)
            .field("alias_provider_selector", &self.alias_provider_selector)
            .field("transport_selector", &self.transport_selector)
            .field("correspondents", &self.correspondents)
            .field("send_mode", &self.send_mode)
            .field("state", &self.state)
            .field("version", &self.version)
            .field("linked_identity_id", &self.linked_identity_id)
            .field("bindings", &self.bindings)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_do_not_leak_through_debug() {
        let identity = Identity {
            id: IdentityId::from_name("paper").unwrap(),
            name: "paper".to_string(),
            public_alias: "paper@example.edu".to_string(),
            mailbox_selector: "personal-gmail".to_string(),
            alias_provider_selector: None,
            transport_selector: None,
            correspondents: Vec::new(),
            send_mode: SendMode::Allow,
            state: IdentityState::Active,
            version: 1,
            linked_identity_id: None,
            bindings: InternalIdentityBindings {
                alias_id: Some("vendor-secret-alias-id".to_string()),
                provider_ref: Some("vendor-secret-ref".to_string()),
                provider_account: None,
            },
        };
        let rendered = format!("{identity:?}");
        assert!(rendered.contains("paper@example.edu"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("vendor-secret"));
        assert_eq!(identity.id.as_str(), "idn:paper");
    }
}
