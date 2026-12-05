//! Short case-store transactions around a facade call.
//!
//! The database lock is never held while SimpleLogin or Gmail is in flight.

use crate::workspace::sha256;
use aliaster_core::{
    assert_agent_payload, outbound_rfc822_message_id, AliasterError, ErrorCode,
    HiddenTransportAddress, IdentityId, MessageRef, OperationKind, OperationState, OutboxEntry,
    ProviderReceipt, ThreadRef, TransportAddressFilter,
};
use aliaster_store::{CaseStore, CaseWrite, OperationPatch, StoreWrite, StoredOperation};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSendResult {
    pub message_id: String,
    pub thread_id: String,
    pub case_id: String,
}

impl AgentSendResult {
    pub fn to_value(&self) -> Value {
        json!({
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "case_id": self.case_id,
        })
    }
}

pub fn require_request_id(raw: &str) -> Result<String, AliasterError> {
    if raw.is_empty() || raw.chars().all(char::is_whitespace) {
        return Err(AliasterError::new(
            ErrorCode::RequestIdRequired,
            "request_id is required",
        ));
    }
    let length = raw.chars().count();
    if !(1..=128).contains(&length) {
        return Err(AliasterError::new(
            ErrorCode::InvalidArguments,
            "request_id must be 1 to 128 characters",
        ));
    }
    Ok(raw.trim().to_string())
}

/// Case id derived only from the caller-supplied `request_id`.
///
/// A process-local counter would repeat after a restart and `upsert_case`
/// would overwrite an unrelated case for the same identity.
pub fn new_case_id(request_id: &str) -> String {
    let digest = sha256(format!("case:{request_id}").as_bytes());
    format!("case_{}", &digest[..32])
}

pub fn outbound_marker(request_id: &str) -> Result<String, AliasterError> {
    outbound_rfc822_message_id(request_id)
}

pub fn policy_json(allowed: bool, code: &str, reason: &str, principal: Option<&str>) -> String {
    policy_json_via(allowed, code, reason, principal, None)
}

/// `reply_via` is `hop` or `address`. It records which authorized target
/// delivery must reuse. It is not an address.
pub fn policy_json_via(
    allowed: bool,
    code: &str,
    reason: &str,
    principal: Option<&str>,
    reply_via: Option<&str>,
) -> String {
    let mut value = json!({
        "allowed": allowed,
        "code": code,
        "reason": reason,
        "principal": principal,
    });
    if let Some(via) = reply_via {
        value["reply_via"] = json!(via);
    }
    value.to_string()
}

pub fn patch_state(
    store: &mut CaseStore,
    request_id: &str,
    to_state: &str,
    error_code: Option<&str>,
    error_class: Option<&str>,
) -> Result<StoredOperation, AliasterError> {
    store.transition_details(
        request_id,
        &OperationPatch {
            to_state: to_state.to_string(),
            error_code: error_code.map(str::to_string),
            error_class: error_class.map(str::to_string),
            provider_message_id: None,
            provider_thread_id: None,
            service_message_id: None,
            service_thread_id: None,
        },
    )
}

pub fn record_sent(
    store: &mut CaseStore,
    operation: &StoredOperation,
    receipt: &ProviderReceipt,
    driver: &str,
    filter: &TransportAddressFilter,
) -> Result<AgentSendResult, AliasterError> {
    let result = store.immediate(|tx| record_sent_tx(tx, operation, receipt, driver))?;
    assert_agent_send(&result, filter)?;
    Ok(result)
}

pub fn record_sent_tx(
    tx: &StoreWrite<'_>,
    operation: &StoredOperation,
    receipt: &ProviderReceipt,
    driver: &str,
) -> Result<AgentSendResult, AliasterError> {
    let account = operation.mailbox_account.as_deref();
    let identity_id = operation.identity_id.as_deref();
    let message_id = tx.ensure_mail_ref(
        "message",
        driver,
        &receipt.provider_message_id,
        account,
        identity_id,
    )?;
    let thread_id = tx.ensure_mail_ref(
        "thread",
        driver,
        &receipt.provider_thread_id,
        account,
        identity_id,
    )?;
    tx.transition(
        &operation.request_id,
        &OperationPatch {
            to_state: "sent".to_string(),
            error_code: None,
            error_class: None,
            provider_message_id: Some(receipt.provider_message_id.clone()),
            provider_thread_id: Some(receipt.provider_thread_id.clone()),
            service_message_id: Some(message_id.clone()),
            service_thread_id: Some(thread_id.clone()),
        },
    )?;
    tx.upsert_case(&CaseWrite {
        case_id: &operation.case_id,
        identity: None,
        identity_id: None,
        recipient: None,
        status: None,
        agent: None,
        gmail_thread_id: Some(&receipt.provider_thread_id),
        provider: None,
    })?;
    Ok(AgentSendResult {
        message_id,
        thread_id,
        case_id: operation.case_id.clone(),
    })
}

pub fn cached_sent(
    operation: &StoredOperation,
    filter: &TransportAddressFilter,
) -> Result<AgentSendResult, AliasterError> {
    let message_id = operation
        .service_message_id
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AliasterError::new(
                ErrorCode::InternalError,
                "sent operation is missing a service message ref",
            )
        })?;
    let thread_id = operation
        .service_thread_id
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AliasterError::new(
                ErrorCode::InternalError,
                "sent operation is missing a service thread ref",
            )
        })?;
    let result = AgentSendResult {
        message_id,
        thread_id,
        case_id: operation.case_id.clone(),
    };
    assert_agent_send(&result, filter)?;
    Ok(result)
}

pub fn assert_agent_send(
    result: &AgentSendResult,
    filter: &TransportAddressFilter,
) -> Result<(), AliasterError> {
    assert_agent_payload(&result.to_value(), filter)
}

pub fn record_route(
    store: &mut CaseStore,
    case_id: &str,
    address: &str,
    recipient: &str,
) -> Result<(), AliasterError> {
    let case_id = case_id.to_string();
    let address = address.to_string();
    let recipient = recipient.to_string();
    store.immediate(|tx| {
        tx.record_transport_address(&address)?;
        tx.store_reverse_alias(&case_id, &address, &recipient)
    })
}

pub fn entry_from(
    operation: &StoredOperation,
    transport_to: Option<HiddenTransportAddress>,
    authorized_reply_to: Option<HiddenTransportAddress>,
) -> Result<OutboxEntry, AliasterError> {
    Ok(OutboxEntry {
        request_id: operation.request_id.clone(),
        case_id: operation.case_id.clone(),
        kind: parse_kind(&operation.kind)?,
        state: parse_state(&operation.state)?,
        agent: operation.agent.clone(),
        outbound_message_id: operation.outbound_message_id.clone(),
        identity: operation.identity.clone(),
        identity_id: operation.identity_id.as_ref().map(IdentityId::from_raw),
        mailbox: operation.mailbox.clone(),
        mailbox_account: operation.mailbox_account.clone(),
        recipient: operation.recipient.clone(),
        source_thread_id: operation.source_thread_id.clone(),
        subject: operation.subject.clone(),
        body: operation.body.clone(),
        transport_to,
        authorized_reply_to,
        provider_message_id: operation.provider_message_id.clone(),
        provider_thread_id: provider_thread_for(operation),
        service_message_id: operation
            .service_message_id
            .as_deref()
            .map(MessageRef::parse)
            .transpose()?,
        service_thread_id: operation
            .service_thread_id
            .as_deref()
            .map(ThreadRef::parse)
            .transpose()?,
        policy_decision: operation.policy_decision.clone(),
        error_code: operation.error_code.clone(),
        error_class: operation.error_class.clone(),
        created_at: operation.created_at.clone(),
        updated_at: operation.updated_at.clone(),
    })
}

/// Gmail replies read `provider_thread_id`. New replies store the provider
/// thread on `source_thread_id` until the transport returns a receipt.
fn provider_thread_for(operation: &StoredOperation) -> Option<String> {
    let stored = operation
        .provider_thread_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if stored.is_some() {
        return stored;
    }
    if operation.kind == "reply_thread" {
        operation
            .source_thread_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    } else {
        None
    }
}

pub fn parse_kind(raw: &str) -> Result<OperationKind, AliasterError> {
    match raw {
        "send_mail" => Ok(OperationKind::SendMail),
        "reply_thread" => Ok(OperationKind::ReplyThread),
        _ => Err(AliasterError::new(
            ErrorCode::OutboxState,
            "unknown outbox kind",
        )),
    }
}

pub fn parse_state(raw: &str) -> Result<OperationState, AliasterError> {
    match raw {
        "pending" => Ok(OperationState::Pending),
        "preparing" => Ok(OperationState::Preparing),
        "sending" => Ok(OperationState::Sending),
        "sent" => Ok(OperationState::Sent),
        "failed" => Ok(OperationState::Failed),
        "reconcile_required" => Ok(OperationState::ReconcileRequired),
        _ => Err(AliasterError::new(
            ErrorCode::OutboxState,
            "unknown outbox state",
        )),
    }
}

pub fn case_usable(status: &str) -> bool {
    matches!(
        status.trim().to_lowercase().as_str(),
        "" | "open" | "waiting"
    )
}
