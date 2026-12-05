//! Frozen 1.0 error catalog plus the 1.1 confirmation codes that are reserved
//! and never emitted by Rust 1.0.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;

/// Stable machine codes. Serialized as `snake_case` for Agent payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidArguments,
    RequestIdRequired,
    RuntimeUnavailable,
    TemplateGateClosed,
    WorkspaceVersionMismatch,
    WorkspaceLocked,
    OperationFailed,
    IdentityError,
    IdentityNotFound,
    IdentityAmbiguous,
    IdentityUnusable,
    IdentityMismatch,
    IdentityConfigError,
    InvalidLifecycleTransition,
    PolicyDenied,
    ProvisionDenied,
    ProviderDeleteDenied,
    InFlight,
    RequestIdConflict,
    ReconcileRequired,
    AmbiguousProviderResult,
    CaseError,
    CaseNotFound,
    CaseNotUsable,
    CaseStatusError,
    CaseStoreSchemaTooNew,
    OperationNotFound,
    InvalidOperationState,
    OutboxRecoveryRejected,
    OutboxLeaseTooShort,
    OutboxLeaseActive,
    OutboxState,
    OutboxReconcileRequired,
    OutboxAttemptChanged,
    InvalidMailRef,
    MailRefNotFound,
    MailRefAmbiguous,
    MailRefError,
    UnsupportedAliasCapability,
    AliasProviderError,
    UnsupportedTransportCapability,
    MailTransportError,
    GmailAdapterError,
    InternalError,
    NeedsConfirmation,
    ConfirmationDenied,
    ConfirmationExpired,
    ConfirmationIntentMismatch,
    AliasUnavailable,
    ProviderCapabilityUnavailable,
}

impl ErrorCode {
    /// Wire name (`invalid_arguments`, `policy_denied`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArguments => "invalid_arguments",
            Self::RequestIdRequired => "request_id_required",
            Self::RuntimeUnavailable => "runtime_unavailable",
            Self::TemplateGateClosed => "template_gate_closed",
            Self::WorkspaceVersionMismatch => "workspace_version_mismatch",
            Self::WorkspaceLocked => "workspace_locked",
            Self::OperationFailed => "operation_failed",
            Self::IdentityError => "identity_error",
            Self::IdentityNotFound => "identity_not_found",
            Self::IdentityAmbiguous => "identity_ambiguous",
            Self::IdentityUnusable => "identity_unusable",
            Self::IdentityMismatch => "identity_mismatch",
            Self::IdentityConfigError => "identity_config_error",
            Self::InvalidLifecycleTransition => "invalid_lifecycle_transition",
            Self::PolicyDenied => "policy_denied",
            Self::ProvisionDenied => "provision_denied",
            Self::ProviderDeleteDenied => "provider_delete_denied",
            Self::InFlight => "in_flight",
            Self::RequestIdConflict => "request_id_conflict",
            Self::ReconcileRequired => "reconcile_required",
            Self::AmbiguousProviderResult => "ambiguous_provider_result",
            Self::CaseError => "case_error",
            Self::CaseNotFound => "case_not_found",
            Self::CaseNotUsable => "case_not_usable",
            Self::CaseStatusError => "case_status_error",
            Self::CaseStoreSchemaTooNew => "case_store_schema_too_new",
            Self::OperationNotFound => "operation_not_found",
            Self::InvalidOperationState => "invalid_operation_state",
            Self::OutboxRecoveryRejected => "outbox_recovery_rejected",
            Self::OutboxLeaseTooShort => "outbox_lease_too_short",
            Self::OutboxLeaseActive => "outbox_lease_active",
            Self::OutboxState => "outbox_state",
            Self::OutboxReconcileRequired => "outbox_reconcile_required",
            Self::OutboxAttemptChanged => "outbox_attempt_changed",
            Self::InvalidMailRef => "invalid_mail_ref",
            Self::MailRefNotFound => "mail_ref_not_found",
            Self::MailRefAmbiguous => "mail_ref_ambiguous",
            Self::MailRefError => "mail_ref_error",
            Self::UnsupportedAliasCapability => "unsupported_alias_capability",
            Self::AliasProviderError => "alias_provider_error",
            Self::UnsupportedTransportCapability => "unsupported_transport_capability",
            Self::MailTransportError => "mail_transport_error",
            Self::GmailAdapterError => "gmail_adapter_error",
            Self::InternalError => "internal_error",
            Self::NeedsConfirmation => "needs_confirmation",
            Self::ConfirmationDenied => "confirmation_denied",
            Self::ConfirmationExpired => "confirmation_expired",
            Self::ConfirmationIntentMismatch => "confirmation_intent_mismatch",
            Self::AliasUnavailable => "alias_unavailable",
            Self::ProviderCapabilityUnavailable => "provider_capability_unavailable",
        }
    }

    /// Process exit code for `mail call`. Exit 3 stays reserved for 1.1.
    pub fn process_exit_code(self) -> i32 {
        match self {
            Self::InvalidArguments
            | Self::RequestIdRequired
            | Self::RuntimeUnavailable
            | Self::TemplateGateClosed
            | Self::WorkspaceVersionMismatch
            | Self::WorkspaceLocked
            | Self::OutboxLeaseTooShort => 2,
            _ => 1,
        }
    }

    /// Fixed Agent-visible message. Never echoes operator detail, paths, or secrets.
    pub fn agent_message(self) -> &'static str {
        match self {
            Self::IdentityConfigError => "identity configuration is not usable",
            Self::IdentityNotFound => "identity is not available",
            Self::TemplateGateClosed => "template workspace gate is closed",
            Self::GmailAdapterError => "gmail operation failed",
            Self::AliasProviderError => "alias provider operation failed",
            Self::MailTransportError => "mail transport operation failed",
            Self::UnsupportedAliasCapability => "alias provider does not support this operation",
            Self::UnsupportedTransportCapability => {
                "mail transport does not support this operation"
            }
            Self::InvalidMailRef
            | Self::MailRefNotFound
            | Self::MailRefAmbiguous
            | Self::MailRefError => "mail reference is not usable",
            Self::RequestIdConflict => "request_id was already used with different content",
            _ => "operation failed",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Operator-facing error. [`AliasterError::to_agent_value`] drops `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasterError {
    pub code: ErrorCode,
    pub message: String,
}

impl AliasterError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::IdentityConfigError, message)
    }

    /// Agent payload for this error. The operator `message` is not included.
    pub fn to_agent_value(&self) -> Value {
        json!({
            "error": self.code.as_str(),
            "message": self.code.agent_message(),
        })
    }
}

impl fmt::Display for AliasterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AliasterError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_the_contract() {
        for code in [
            ErrorCode::InvalidArguments,
            ErrorCode::RequestIdRequired,
            ErrorCode::RuntimeUnavailable,
            ErrorCode::TemplateGateClosed,
            ErrorCode::WorkspaceVersionMismatch,
            ErrorCode::WorkspaceLocked,
            ErrorCode::OutboxLeaseTooShort,
        ] {
            assert_eq!(code.process_exit_code(), 2, "{code}");
        }
        assert_eq!(ErrorCode::PolicyDenied.process_exit_code(), 1);
        assert_eq!(ErrorCode::NeedsConfirmation.process_exit_code(), 1);
        assert_eq!(ErrorCode::InternalError.process_exit_code(), 1);
    }

    #[test]
    fn wire_names_are_snake_case() {
        let value = serde_json::to_value(ErrorCode::CaseStoreSchemaTooNew).unwrap();
        assert_eq!(value, serde_json::json!("case_store_schema_too_new"));
        assert_eq!(
            ErrorCode::InvalidLifecycleTransition.as_str(),
            "invalid_lifecycle_transition"
        );
    }

    #[test]
    fn agent_view_hides_operator_detail() {
        let err = AliasterError::config(
            "policy.timezone must be UTC (v1); got 'Asia/Shanghai'. /tmp/identities.yaml",
        );
        let agent = err.to_agent_value();
        let text = agent.to_string();
        assert_eq!(agent["error"], "identity_config_error");
        assert_eq!(agent["message"], "identity configuration is not usable");
        assert!(!text.contains("Asia/Shanghai"));
        assert!(!text.contains("identities.yaml"));
    }
}
