//! Durable outbox operation state machine.

use crate::error::{AliasterError, ErrorCode};
use crate::identity::IdentityId;
use crate::refs::{MessageRef, ThreadRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// In-memory reverse-alias hop. Debug, Display, and serialization cannot reveal it.
#[derive(Clone, PartialEq, Eq)]
pub struct HiddenTransportAddress(String);

impl HiddenTransportAddress {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Operator/engine access. Never copy this into an Agent payload.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for HiddenTransportAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED_REVERSE_ALIAS]")
    }
}

impl fmt::Display for HiddenTransportAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED_REVERSE_ALIAS]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    SendMail,
    ReplyThread,
}

impl OperationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SendMail => "send_mail",
            Self::ReplyThread => "reply_thread",
        }
    }
}

/// Durable outbox state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Pending,
    Preparing,
    Sending,
    Sent,
    Failed,
    ReconcileRequired,
}

impl OperationState {
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Preparing,
        Self::Sending,
        Self::Sent,
        Self::Failed,
        Self::ReconcileRequired,
    ];

    pub fn is_in_flight(self) -> bool {
        matches!(self, Self::Pending | Self::Preparing | Self::Sending)
    }

    pub fn is_claimed(self) -> bool {
        matches!(self, Self::Preparing | Self::Sending)
    }

    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Pending, Self::Preparing)
                | (Self::Preparing, Self::Sending)
                | (Self::Sending, Self::Sent)
                | (Self::Pending, Self::Failed)
                | (Self::Preparing, Self::Failed)
                | (Self::Sending, Self::Failed)
                | (Self::Sending, Self::ReconcileRequired)
                | (Self::Failed, Self::ReconcileRequired)
                | (Self::ReconcileRequired, Self::Sent)
                | (Self::ReconcileRequired, Self::Sending)
                | (Self::ReconcileRequired, Self::Failed)
        )
    }

    pub fn transition(self, target: Self) -> Result<Self, AliasterError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(AliasterError::new(
                ErrorCode::InvalidOperationState,
                format!("cannot transition operation {self} → {target}"),
            ))
        }
    }
}

impl fmt::Display for OperationState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pending => "pending",
            Self::Preparing => "preparing",
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::ReconcileRequired => "reconcile_required",
        })
    }
}

/// One durable outbox row. `transport_to` is memory-only and never Agent-visible.
#[derive(Debug, Clone)]
pub struct OutboxEntry {
    pub request_id: String,
    pub case_id: String,
    pub kind: OperationKind,
    pub state: OperationState,
    pub agent: String,
    pub outbound_message_id: String,
    pub identity: Option<String>,
    pub identity_id: Option<IdentityId>,
    pub mailbox: Option<String>,
    pub mailbox_account: Option<String>,
    pub recipient: Option<String>,
    pub source_thread_id: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub transport_to: Option<HiddenTransportAddress>,
    /// Reply To that already passed recipient authorization.
    ///
    /// When set, the transport uses this address and does not select another
    /// recipient from a later thread snapshot. Debug redacts it.
    pub authorized_reply_to: Option<HiddenTransportAddress>,
    pub provider_message_id: Option<String>,
    pub provider_thread_id: Option<String>,
    pub service_message_id: Option<MessageRef>,
    pub service_thread_id: Option<ThreadRef>,
    pub policy_decision: Option<String>,
    pub error_code: Option<String>,
    pub error_class: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Deterministic RFC 5322 Message-ID `<mi-{sha256[:32]}@aliaster.invalid>`.
pub fn outbound_rfc822_message_id(request_id: &str) -> Result<String, AliasterError> {
    let text = request_id.trim();
    if text.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::RequestIdRequired,
            "request_id is required",
        ));
    }
    let digest = Sha256::digest(format!("mail-identity:outbound:{text}").as_bytes());
    let hex = format!("{digest:x}");
    Ok(format!("<mi-{}@aliaster.invalid>", &hex[..32]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eleven_operation_edges_and_redacted_reverse_alias() {
        let mut allowed = 0;
        for source in OperationState::ALL {
            for target in OperationState::ALL {
                if source.can_transition_to(target) {
                    allowed += 1;
                    assert_eq!(source.transition(target).unwrap(), target);
                } else {
                    assert!(source.transition(target).is_err());
                }
            }
        }
        assert_eq!(allowed, 11);
        assert!(OperationState::Preparing.is_claimed());
        assert!(OperationState::Pending.is_in_flight());
        assert!(!OperationState::Pending.is_claimed());
        assert!(!OperationState::Sent.can_transition_to(OperationState::Sending));

        let hidden = HiddenTransportAddress::new("ra+secret@simplelogin.co");
        let rendered = format!("{hidden:?} {hidden}");
        assert_eq!(
            rendered,
            "[REDACTED_REVERSE_ALIAS] [REDACTED_REVERSE_ALIAS]"
        );
        assert!(!rendered.contains("ra+secret"));
        assert!(!rendered.contains("simplelogin"));
        assert_eq!(hidden.expose(), "ra+secret@simplelogin.co");

        let marker = outbound_rfc822_message_id("paper-1").unwrap();
        assert!(marker.starts_with("<mi-"));
        assert!(marker.ends_with("@aliaster.invalid>"));
        assert_eq!(marker, outbound_rfc822_message_id(" paper-1 ").unwrap());
    }
}
