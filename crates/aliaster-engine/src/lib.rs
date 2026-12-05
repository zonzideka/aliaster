//! Mail engine for milestone M3.
//!
//! `MailService` calls `AliasProvider` and `MailTransport`. It does not open
//! a vendor HTTP client. The workspace gate is `UNVERIFIED`, `STALE_DRIFT`,
//! or `VERIFIED_OPEN`. `policy set` does not require `final_verification`.

#![forbid(unsafe_code)]

mod doctor;
mod gateway;
mod intent;
mod outbox_ops;
mod persist;
mod service;
mod verify;
mod workspace;

pub use doctor::{run_doctor, CheckStatus, DoctorCheck, DoctorOptions, DoctorReport};
pub use gateway::{product_alias_capabilities, GatewayDecision, PolicyGateway};
pub use outbox_ops::{
    abandon, begin_reconcile, finish_reconcile, parse_older_than, reconcile, recover_stale,
    resubmit, ReconcileOutcome, ReconcileSnapshot, DEFAULT_LEASE, MIN_LEASE,
};
pub use persist::AgentSendResult;
pub use service::{GetThreadRequest, MailService, ReplyRequest, SearchRequest, SendRequest};
pub use verify::{
    effective_gate, legacy_operator_command, policy_set, verify, AcceptingProbe, GateState,
    LegacyOperatorCommand, PolicyPatch, WorkspaceProbe, WorkspaceVerifier,
};
pub use workspace::{utc_today, EngineWorkspace};
