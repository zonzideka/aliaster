//! Pure domain crate for the aliaster Rust rewrite.
//!
//! No network, no SQLite, and no credential I/O. Callers pass documents in;
//! nothing in this crate opens a default identities file.

#![forbid(unsafe_code)]

mod agent;
mod case;
mod domain_policy;
mod error;
mod identities;
mod identity;
mod lifecycle;
mod outbox;
mod policy;
mod refs;
mod scrub;
mod traits;

pub use agent::{assert_agent_payload, AGENT_FORBIDDEN_FIELDS, MAIL_MCP_TOOLS};
pub use case::{Case, CaseStatus};
pub use domain_policy::{AliasRecord, DomainPolicy};
pub use error::{AliasterError, ErrorCode};
pub use identities::{
    parse_identities_yaml, IdentitiesDocument, Mailbox, IDENTITIES_SCHEMA_VERSION,
};
pub use identity::{Identity, IdentityId, InternalIdentityBindings, SendMode};
pub use lifecycle::IdentityState;
pub use outbox::{
    outbound_rfc822_message_id, HiddenTransportAddress, OperationKind, OperationState, OutboxEntry,
};
pub use policy::{
    normalize_domain, normalize_email, parse_policy_value, parse_policy_yaml, LifecycleConfig,
    PolicyConfig, ProviderDeleteConfig, ProvisioningConfig, RecipientMode, RetentionConfig,
    RotationConfig,
};
pub use refs::{
    is_message_ref, is_service_mail_ref, is_thread_ref, looks_like_provider_mail_id, MailRef,
    MailRefKind, MessageRef, ThreadRef,
};
pub use scrub::{
    address_digest, extract_emails, parse_transport_domains, static_relay_domains,
    TransportAddressFilter, LEAK_KEYWORDS, SIMPLELOGIN_RELAY_DOMAINS, TRANSPORT_DOMAINS_ENV,
};
pub use traits::{
    AliasCapability, AliasProvider, AliasSpec, InternalAliasRef, InternalRoute, MailTransport,
    ProviderReceipt, RawMessageView, RawThreadView, SecretKey, SecretSource, TransportCapability,
};

/// Monotonic workspace compatibility pin injected into the `aliaster` binary.
pub const WORKSPACE_COMPAT_VERSION: u32 = 1;
pub const WORKSPACE_COMPAT_VERSION_STR: &str = "1";
/// `cases.db` schema written by the Rust cutover (`PRAGMA user_version = 3`).
pub const CASES_SCHEMA_VERSION: u32 = 3;
pub const CASES_SCHEMA_VERSION_STR: &str = "3";
