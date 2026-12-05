//! Policy gateway for READ, REPLY, and SEND.
//!
//! Recipient scope and the UTC daily quota stay configurable. Every identity
//! may use `send_mode: allow`. This type does not talk to SimpleLogin or Gmail.

use aliaster_core::{AliasCapability, Identity, PolicyConfig, RecipientMode, TransportCapability};

const GRANT_READ: &str = "READ";
const GRANT_REPLY: &str = "REPLY";
const GRANT_SEND: &str = "SEND";
use std::collections::BTreeSet;

pub const OP_READ: &str = "read";
pub const OP_REPLY: &str = "reply";
pub const OP_SEND: &str = "send";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayDecision {
    pub allowed: bool,
    pub code: String,
    pub reason: String,
    pub principal: Option<String>,
    pub operation: String,
    pub send_mode: Option<String>,
    pub identity: Option<String>,
}

pub struct PolicyGateway {
    policy: PolicyConfig,
}

impl PolicyGateway {
    pub fn new(policy: PolicyConfig) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn authorize_send(
        &self,
        agent: &str,
        recipient: &str,
        identity: Option<&Identity>,
        alias_caps: &BTreeSet<AliasCapability>,
        transport_caps: &BTreeSet<TransportCapability>,
    ) -> GatewayDecision {
        if let Some(denied) = screen_identity(OP_SEND, identity, Some(alias_caps), transport_caps) {
            return denied;
        }
        let principal = principal(agent);
        if principal.is_empty() {
            return deny(
                OP_SEND,
                "deny_grant",
                "agent is required for send policy",
                None,
                identity,
            );
        }
        if !self.policy.configured {
            return deny(
                OP_SEND,
                "deny_unconfigured",
                "send policy is not configured",
                Some(principal),
                identity,
            );
        }
        if !self.policy.grants_for(&principal).contains(GRANT_SEND) {
            return deny(
                OP_SEND,
                "deny_grant",
                "agent is not granted SEND",
                Some(principal),
                identity,
            );
        }
        let (allowed, code, reason) = self.policy.new_send_decision(recipient);
        if !allowed {
            return deny(OP_SEND, code, reason, Some(principal), identity);
        }
        allow(OP_SEND, Some(principal), identity)
    }

    /// Reply authorization. `counterpart` is the real address the transport
    /// would reach, already resolved from a reverse-alias hop when that hop
    /// is the reply target. Allow-all ignores it.
    pub fn authorize_reply(
        &self,
        agent: &str,
        identity: Option<&Identity>,
        alias_caps: &BTreeSet<AliasCapability>,
        transport_caps: &BTreeSet<TransportCapability>,
        counterpart: Option<&str>,
    ) -> GatewayDecision {
        if let Some(denied) = screen_identity(OP_REPLY, identity, Some(alias_caps), transport_caps)
        {
            return denied;
        }
        let principal = principal(agent);
        if principal.is_empty() {
            return deny(
                OP_REPLY,
                "deny_grant",
                "agent is required for send policy",
                None,
                identity,
            );
        }
        if !self.policy.configured {
            return deny(
                OP_REPLY,
                "deny_unconfigured",
                "send policy is not configured",
                Some(principal),
                identity,
            );
        }
        let grants = self.policy.grants_for(&principal);
        if !grants.contains(GRANT_REPLY) && !grants.contains(GRANT_SEND) {
            return deny(
                OP_REPLY,
                "deny_grant",
                "agent is not granted REPLY or SEND",
                Some(principal),
                identity,
            );
        }
        if !matches!(self.policy.recipient_mode, RecipientMode::AllowAll) {
            let (allowed, code, reason) = self.policy.new_send_decision(counterpart.unwrap_or(""));
            if !allowed {
                return deny(OP_REPLY, code, reason, Some(principal), identity);
            }
        }
        allow(OP_REPLY, Some(principal), identity)
    }

    pub fn authorize_read(
        &self,
        agent: &str,
        identity: Option<&Identity>,
        transport_caps: &BTreeSet<TransportCapability>,
    ) -> GatewayDecision {
        if let Some(denied) = screen_identity(OP_READ, identity, None, transport_caps) {
            return denied;
        }
        let principal = principal(agent);
        if principal.is_empty() {
            return allow(OP_READ, None, identity);
        }
        if !self.policy.configured {
            return deny(
                OP_READ,
                "deny_unconfigured",
                "send policy is not configured",
                Some(principal),
                identity,
            );
        }
        if !self.policy.grants_for(&principal).contains(GRANT_READ) {
            return deny(
                OP_READ,
                "deny_grant",
                "agent is not granted READ",
                Some(principal),
                identity,
            );
        }
        allow(OP_READ, Some(principal), identity)
    }

    /// Lifecycle, send_mode, and capabilities. Grants and quota are not re-checked.
    pub fn assert_identity_policy(
        &self,
        operation: &str,
        identity: Option<&Identity>,
        alias_caps: &BTreeSet<AliasCapability>,
        transport_caps: &BTreeSet<TransportCapability>,
    ) -> GatewayDecision {
        if let Some(denied) = screen_identity(operation, identity, Some(alias_caps), transport_caps)
        {
            return denied;
        }
        allow(operation, None, identity)
    }
}

/// Capabilities advertised by the SimpleLogin product driver.
pub fn product_alias_capabilities() -> BTreeSet<AliasCapability> {
    BTreeSet::from([
        AliasCapability::CreateAlias,
        AliasCapability::DisableAlias,
        AliasCapability::CustomDomain,
        AliasCapability::ForwardInbound,
        AliasCapability::ReplyAsAlias,
        AliasCapability::InitiateAsAlias,
        AliasCapability::ContactIsolation,
        AliasCapability::CorrespondentAddress,
    ])
}

fn screen_identity(
    operation: &str,
    identity: Option<&Identity>,
    alias_caps: Option<&BTreeSet<AliasCapability>>,
    transport_caps: &BTreeSet<TransportCapability>,
) -> Option<GatewayDecision> {
    let Some(identity) = identity else {
        return Some(deny(
            operation,
            "deny_binding",
            "identity binding is required",
            None,
            None,
        ));
    };
    if identity.name.trim().is_empty()
        || !identity.public_alias.contains('@')
        || identity.mailbox_selector.trim().is_empty()
    {
        return Some(deny(
            operation,
            "deny_binding",
            "identity binding is incomplete",
            None,
            Some(identity),
        ));
    }
    if !identity.state.is_usable() {
        return Some(deny(
            operation,
            "deny_binding",
            format!(
                "identity '{}' is not usable (state={})",
                identity.name, identity.state
            ),
            None,
            Some(identity),
        ));
    }
    if operation == OP_READ {
        return transport_deny(operation, identity, transport_caps);
    }
    let mode = identity.send_mode;
    if operation == OP_SEND
        && !matches!(
            mode,
            aliaster_core::SendMode::Allow | aliaster_core::SendMode::NewThread
        )
    {
        return Some(deny(
            operation,
            "deny_send_mode",
            format!(
                "identity send_mode '{}' does not allow new threads",
                mode.as_str()
            ),
            None,
            Some(identity),
        ));
    }
    if operation == OP_REPLY
        && !matches!(
            mode,
            aliaster_core::SendMode::Allow | aliaster_core::SendMode::ReplyOnly
        )
    {
        return Some(deny(
            operation,
            "deny_send_mode",
            format!(
                "identity send_mode '{}' does not allow replies",
                mode.as_str()
            ),
            None,
            Some(identity),
        ));
    }
    if let Some(have) = alias_caps {
        let needed = alias_caps_for(operation);
        if !needed.iter().all(|cap| have.contains(cap)) {
            return Some(deny(
                operation,
                "deny_capability",
                "alias provider cannot support this send_mode",
                None,
                Some(identity),
            ));
        }
    }
    transport_deny(operation, identity, transport_caps)
}

fn transport_deny(
    operation: &str,
    identity: &Identity,
    have: &BTreeSet<TransportCapability>,
) -> Option<GatewayDecision> {
    let needed = transport_caps_for(operation);
    if needed.iter().all(|cap| have.contains(cap)) {
        None
    } else {
        Some(deny(
            operation,
            "deny_capability",
            "mail transport cannot support this operation",
            None,
            Some(identity),
        ))
    }
}

fn alias_caps_for(operation: &str) -> Vec<AliasCapability> {
    match operation {
        OP_SEND => vec![
            AliasCapability::InitiateAsAlias,
            AliasCapability::CorrespondentAddress,
        ],
        OP_REPLY => vec![AliasCapability::ReplyAsAlias],
        _ => Vec::new(),
    }
}

fn transport_caps_for(operation: &str) -> Vec<TransportCapability> {
    match operation {
        OP_READ => vec![
            TransportCapability::ReadMessages,
            TransportCapability::SearchMessages,
        ],
        OP_SEND => vec![
            TransportCapability::SendMessage,
            TransportCapability::SetMessageId,
            TransportCapability::ReconcileMessageId,
        ],
        OP_REPLY => vec![
            TransportCapability::ReplyThread,
            TransportCapability::NativeThreadRef,
        ],
        _ => Vec::new(),
    }
}

/// New-send recipient denials. These are not grant, binding, or quota misses.
pub(crate) fn recipient_denial(code: &str) -> bool {
    matches!(code, "deny_allowlist" | "deny_new_send" | "deny_denylist")
}

fn principal(agent: &str) -> String {
    agent.trim().to_lowercase()
}

fn allow(
    operation: &str,
    principal: Option<String>,
    identity: Option<&Identity>,
) -> GatewayDecision {
    GatewayDecision {
        allowed: true,
        code: "allow".to_string(),
        reason: "allow".to_string(),
        principal,
        operation: operation.to_string(),
        send_mode: identity.map(|item| item.send_mode.as_str().to_string()),
        identity: identity.map(|item| item.name.clone()),
    }
}

fn deny(
    operation: &str,
    code: &str,
    reason: impl Into<String>,
    principal: Option<String>,
    identity: Option<&Identity>,
) -> GatewayDecision {
    GatewayDecision {
        allowed: false,
        code: code.to_string(),
        reason: reason.into(),
        principal,
        operation: operation.to_string(),
        send_mode: identity.map(|item| item.send_mode.as_str().to_string()),
        identity: identity.map(|item| item.name.clone()),
    }
}
