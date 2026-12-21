//! Operator recovery for a claimed outbox row.
//!
//! `recover_stale` does not call a provider. `reconcile` searches the stored
//! Message-ID outside the database lock and writes the miss only when that
//! attempt is still `reconcile_required`. `resubmit` consumes one miss and
//! sends once. A second consumer sees `outbox_state` or `outbox_attempt_changed`.

use crate::gateway::PolicyGateway;
use crate::persist::{assert_agent_send, record_sent_tx};
use crate::service::{deliver, pinned_reply_to, prepare_send_transport, stored_reply_hop};
use crate::verify::{effective_gate, GateState};
use crate::workspace::{
    load_document, load_states, parse_unix_seconds, resolve_identity, EngineWorkspace,
};
use aliaster_core::{AliasProvider, AliasterError, ErrorCode, MailTransport};
use aliaster_store::{CaseStore, StoredOperation};
use std::time::Duration;

pub const DEFAULT_LEASE: Duration = Duration::from_secs(15 * 60);
pub const MIN_LEASE: Duration = Duration::from_secs(60);

const EVENT_RECOVER: &str = "outbox_recover";
const EVENT_RECONCILE_HIT: &str = "outbox_reconcile_hit";
const EVENT_ABANDON: &str = "outbox_abandon";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileSnapshot {
    pub request_id: String,
    pub attempt: i64,
    pub outbound_message_id: String,
    pub case_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub found: bool,
    pub state: String,
    pub request_id: String,
    pub result_message_id: Option<String>,
    pub result_thread_id: Option<String>,
    pub result_case_id: Option<String>,
}

pub fn parse_older_than(text: &str) -> Result<Duration, AliasterError> {
    let raw = text.trim().to_ascii_lowercase();
    let Some(split) = raw.find(|ch: char| !ch.is_ascii_digit()) else {
        return Err(lease_error("older-than must look like 60s, 15m, or 1h"));
    };
    if split == 0 || split != raw.len() - 1 {
        return Err(lease_error("older-than must look like 60s, 15m, or 1h"));
    }
    let amount: u64 = raw[..split]
        .parse()
        .map_err(|_| lease_error("older-than must look like 60s, 15m, or 1h"))?;
    if amount > 1_000_000 {
        return Err(lease_error("older-than is too large"));
    }
    let unit = raw.as_bytes()[split] as char;
    let seconds = match unit {
        's' => amount,
        'm' => amount.saturating_mul(60),
        'h' => amount.saturating_mul(3_600),
        _ => return Err(lease_error("older-than must look like 60s, 15m, or 1h")),
    };
    let lease = Duration::from_secs(seconds);
    require_lease(lease)?;
    Ok(lease)
}

pub fn recover_stale(
    store: &mut CaseStore,
    request_id: &str,
    actor: &str,
    reason: &str,
    older_than: Duration,
    now: i64,
) -> Result<StoredOperation, AliasterError> {
    require_lease(older_than)?;
    let actor = require_text(actor, "actor")?;
    let reason = require_text(reason, "reason")?;
    let request_id = require_text(request_id, "request_id")?;
    store.immediate(|tx| {
        let operation = require_operation(tx, &request_id)?;
        let (target, error_code) = match operation.state.as_str() {
            "preparing" => ("failed", "stale_preparing"),
            "sending" => ("reconcile_required", "stale_sending"),
            other => {
                return Err(AliasterError::new(
                    ErrorCode::OutboxState,
                    format!("recover only accepts preparing or sending (state={other})"),
                ));
            }
        };
        if !lease_elapsed(&operation.updated_at, older_than, now) {
            return Err(AliasterError::new(
                ErrorCode::OutboxLeaseActive,
                "outbox lease has not elapsed",
            ));
        }
        let from = operation.state.clone();
        let case_id = operation.case_id.clone();
        let updated = tx.transition(
            &request_id,
            &aliaster_store::OperationPatch {
                to_state: target.to_string(),
                error_code: Some(error_code.to_string()),
                error_class: Some("OutboxRecovery".to_string()),
                provider_message_id: None,
                provider_thread_id: None,
                service_message_id: None,
                service_thread_id: None,
            },
        )?;
        tx.record_event(
            &case_id,
            EVENT_RECOVER,
            &actor,
            Some(&from),
            Some(target),
            Some(&audit_reason(&request_id, &reason)),
        )?;
        Ok(updated)
    })
}

pub fn begin_reconcile(
    store: &mut CaseStore,
    request_id: &str,
) -> Result<ReconcileSnapshot, AliasterError> {
    let request_id = require_text(request_id, "request_id")?;
    store.immediate(|tx| {
        let operation = require_operation(tx, &request_id)?;
        if operation.state != "reconcile_required" {
            return Err(AliasterError::new(
                ErrorCode::OutboxState,
                format!(
                    "reconcile only accepts reconcile_required (state={})",
                    operation.state
                ),
            ));
        }
        let attempt = tx.attempt_version(&operation.case_id, &request_id)?;
        Ok(ReconcileSnapshot {
            request_id,
            attempt,
            outbound_message_id: operation.outbound_message_id,
            case_id: operation.case_id,
        })
    })
}

pub async fn finish_reconcile(
    store: &mut CaseStore,
    snapshot: &ReconcileSnapshot,
    transport: &dyn MailTransport,
    actor: &str,
) -> Result<ReconcileOutcome, AliasterError> {
    let actor = require_text(actor, "actor")?;
    let found = transport
        .find_by_rfc_message_id(&snapshot.outbound_message_id)
        .await?;
    let driver = transport.driver().to_string();
    let outcome = store.immediate(|tx| {
        if !tx.finished_attempt_holds(&snapshot.request_id, snapshot.attempt)? {
            return Err(stale_reconcile());
        }
        let operation = require_operation(tx, &snapshot.request_id)?;
        if let Some(receipt) = found.clone() {
            let result = record_sent_tx(tx, &operation, &receipt, &driver)?;
            tx.record_event(
                &operation.case_id,
                EVENT_RECONCILE_HIT,
                &actor,
                Some("reconcile_required"),
                Some("sent"),
                Some(&audit_reason(&snapshot.request_id, "marker found")),
            )?;
            Ok(ReconcileOutcome {
                found: true,
                state: "sent".to_string(),
                request_id: snapshot.request_id.clone(),
                result_message_id: Some(result.message_id),
                result_thread_id: Some(result.thread_id),
                result_case_id: Some(result.case_id),
            })
        } else {
            tx.record_unfound(&snapshot.request_id, snapshot.attempt, &actor)?;
            Ok(ReconcileOutcome {
                found: false,
                state: "reconcile_required".to_string(),
                request_id: snapshot.request_id.clone(),
                result_message_id: None,
                result_thread_id: None,
                result_case_id: None,
            })
        }
    })?;
    if outcome.found {
        let filter = aliaster_core::TransportAddressFilter::new(
            store.transport_domains()?,
            store.transport_digests()?,
            None::<String>,
        );
        assert_agent_send(
            &crate::persist::AgentSendResult {
                message_id: outcome.result_message_id.clone().unwrap_or_default(),
                thread_id: outcome.result_thread_id.clone().unwrap_or_default(),
                case_id: outcome.result_case_id.clone().unwrap_or_default(),
            },
            &filter,
        )?;
    }
    Ok(outcome)
}

pub async fn reconcile(
    store: &mut CaseStore,
    request_id: &str,
    transport: &dyn MailTransport,
    actor: &str,
) -> Result<ReconcileOutcome, AliasterError> {
    let snapshot = begin_reconcile(store, request_id)?;
    finish_reconcile(store, &snapshot, transport, actor).await
}

pub async fn resubmit(
    store: &mut CaseStore,
    workspace: &EngineWorkspace,
    transport: &dyn MailTransport,
    provider: Option<&dyn AliasProvider>,
    request_id: &str,
    actor: &str,
    reason: &str,
) -> Result<crate::persist::AgentSendResult, AliasterError> {
    let actor = require_text(actor, "actor")?;
    let reason = require_text(reason, "reason")?;
    let request_id = require_text(request_id, "request_id")?;
    if effective_gate(store, workspace)? != GateState::VerifiedOpen {
        return Err(AliasterError::new(
            ErrorCode::TemplateGateClosed,
            "template workspace gate is closed",
        ));
    }
    let document = load_document(workspace)?;
    let operation = store.get_operation(&request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    if operation.state != "reconcile_required" {
        return Err(AliasterError::new(
            ErrorCode::OutboxState,
            format!(
                "resubmit only accepts reconcile_required (state={})",
                operation.state
            ),
        ));
    }
    let states = load_states(store)?;
    if let Some(name) = operation.identity.as_deref() {
        let identity = resolve_identity(&document, &states, name, true)?;
        let operation_name = if operation.kind == "send_mail" {
            crate::gateway::OP_SEND
        } else {
            crate::gateway::OP_REPLY
        };
        let alias_caps = provider
            .map(|item| item.capabilities())
            .unwrap_or_else(crate::gateway::product_alias_capabilities);
        let decision = PolicyGateway::new(document.policy.clone()).assert_identity_policy(
            operation_name,
            Some(&identity),
            &alias_caps,
            &transport.capabilities(),
        );
        if !decision.allowed {
            return Err(AliasterError::new(
                ErrorCode::PolicyDenied,
                format!("{}: {}", decision.code, decision.reason),
            ));
        }
    }
    let (transport_to, authorized_reply_to) = if operation.kind == "send_mail" {
        (
            Some(prepare_send_transport(store, &document, provider, &operation).await?),
            None,
        )
    } else {
        match pinned_reply_to(store, &operation)? {
            Some(address) => (None, Some(address)),
            None => (stored_reply_hop(store, &operation)?, None),
        }
    };
    store.consume_unfound_and_claim(&request_id, &actor, &reason)?;
    let claimed = store.get_operation(&request_id)?.ok_or_else(|| {
        AliasterError::new(ErrorCode::OperationNotFound, "operation was not found")
    })?;
    deliver(
        store,
        &document,
        transport,
        claimed,
        transport_to,
        authorized_reply_to,
    )
    .await
}

pub fn abandon(
    store: &mut CaseStore,
    request_id: &str,
    actor: &str,
    reason: &str,
) -> Result<StoredOperation, AliasterError> {
    let actor = require_text(actor, "actor")?;
    let reason = require_text(reason, "reason")?;
    let request_id = require_text(request_id, "request_id")?;
    store.immediate(|tx| {
        let operation = require_operation(tx, &request_id)?;
        if operation.state != "reconcile_required" {
            return Err(AliasterError::new(
                ErrorCode::OutboxState,
                format!(
                    "abandon only accepts reconcile_required (state={})",
                    operation.state
                ),
            ));
        }
        let case_id = operation.case_id.clone();
        let updated = tx.transition(
            &request_id,
            &aliaster_store::OperationPatch {
                to_state: "failed".to_string(),
                error_code: Some("operator_abandoned".to_string()),
                error_class: Some("OutboxRecovery".to_string()),
                provider_message_id: None,
                provider_thread_id: None,
                service_message_id: None,
                service_thread_id: None,
            },
        )?;
        tx.record_event(
            &case_id,
            EVENT_ABANDON,
            &actor,
            Some("reconcile_required"),
            Some("failed"),
            Some(&audit_reason(&request_id, &reason)),
        )?;
        Ok(updated)
    })
}

fn require_operation(
    tx: &aliaster_store::StoreWrite<'_>,
    request_id: &str,
) -> Result<StoredOperation, AliasterError> {
    tx.get_operation(request_id)?
        .ok_or_else(|| AliasterError::new(ErrorCode::OperationNotFound, "operation was not found"))
}

fn require_lease(older_than: Duration) -> Result<(), AliasterError> {
    if older_than < MIN_LEASE {
        Err(lease_error("older-than must be at least 60 seconds"))
    } else {
        Ok(())
    }
}

fn lease_elapsed(updated_at: &str, older_than: Duration, now: i64) -> bool {
    let Some(stamped) = parse_unix_seconds(updated_at) else {
        return false;
    };
    now.saturating_sub(stamped) >= older_than.as_secs() as i64
}

fn require_text(value: &str, what: &str) -> Result<String, AliasterError> {
    let text = value.trim();
    if text.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::OutboxState,
            format!("{what} is required"),
        ));
    }
    if text.contains('\n') || text.contains('\r') {
        return Err(AliasterError::new(
            ErrorCode::OutboxState,
            format!("{what} must not contain a newline"),
        ));
    }
    Ok(text.to_string())
}

fn audit_reason(request_id: &str, reason: &str) -> String {
    format!("request_id={request_id}\n{reason}")
}

fn stale_reconcile() -> AliasterError {
    AliasterError::new(
        ErrorCode::OutboxAttemptChanged,
        "reconcile search is stale; the send attempt changed",
    )
}

fn lease_error(message: &str) -> AliasterError {
    AliasterError::new(ErrorCode::OutboxLeaseTooShort, message)
}
