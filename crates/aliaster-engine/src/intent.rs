//! `request_id` equivalence. Compared before a transport is selected.
//!
//! Omitted `case_id` matches the stored case. An omitted reply identity matches
//! the stored identity. A public alias and its logical name are the same
//! identity. Subject and body keep every space and newline. A conflict does
//! not echo the stored subject, body, recipient, or case.

use crate::workspace::identity_for_compare;
use aliaster_core::{is_thread_ref, AliasterError, ErrorCode, IdentitiesDocument};
use aliaster_store::{CaseStore, StoredOperation};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct SendIntent<'a> {
    pub request_id: &'a str,
    pub agent: &'a str,
    pub identity: &'a str,
    pub recipient: &'a str,
    pub subject: Option<&'a str>,
    pub body: Option<&'a str>,
    pub case_id: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct ReplyIntent<'a> {
    pub request_id: &'a str,
    pub agent: &'a str,
    pub identity: Option<&'a str>,
    pub source_thread_id: &'a str,
    pub body: Option<&'a str>,
    pub case_id: Option<&'a str>,
}

pub fn reject_send_conflict(
    store: &CaseStore,
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    intent: &SendIntent<'_>,
) -> Result<(), AliasterError> {
    let Some(existing) = store.get_operation(intent.request_id)? else {
        return Ok(());
    };
    if existing.agent.trim() != intent.agent.trim() {
        return Err(conflict());
    }
    let identity = identity_for_compare(document, states, intent.identity)?;
    if !same_send(&existing, intent, &identity) {
        return Err(conflict());
    }
    Ok(())
}

pub fn reject_reply_conflict(
    store: &CaseStore,
    document: &IdentitiesDocument,
    states: &BTreeMap<String, String>,
    intent: &ReplyIntent<'_>,
) -> Result<(), AliasterError> {
    let Some(existing) = store.get_operation(intent.request_id)? else {
        return Ok(());
    };
    if existing.agent.trim() != intent.agent.trim() {
        return Err(conflict());
    }
    let thread = thread_for_compare(store, intent.source_thread_id)?;
    let identity = match intent
        .identity
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => identity_for_compare(document, states, raw)?,
        None => String::new(),
    };
    if !same_reply(&existing, intent, &identity, thread.as_deref()) {
        return Err(conflict());
    }
    Ok(())
}

pub fn replay_or_reject_send(
    existing: &StoredOperation,
    intent: &SendIntent<'_>,
    identity: &str,
) -> Result<(), AliasterError> {
    if !same_send(existing, intent, identity) {
        return Err(conflict());
    }
    replay_state(existing)
}

pub fn replay_or_reject_reply(
    existing: &StoredOperation,
    intent: &ReplyIntent<'_>,
    identity: &str,
    thread_id: Option<&str>,
) -> Result<(), AliasterError> {
    if !same_reply(existing, intent, identity, thread_id) {
        return Err(conflict());
    }
    replay_state(existing)
}

fn same_send(existing: &StoredOperation, intent: &SendIntent<'_>, identity: &str) -> bool {
    if existing.kind != "send_mail" || existing.agent.trim() != intent.agent.trim() {
        return false;
    }
    if !identity.is_empty() && identity != existing.identity.as_deref().unwrap_or("") {
        return false;
    }
    if intent.recipient.trim() != existing.recipient.as_deref().unwrap_or("") {
        return false;
    }
    if intent.subject != existing.subject.as_deref() {
        return false;
    }
    if intent.body != existing.body.as_deref() {
        return false;
    }
    if existing.source_thread_id.as_deref().unwrap_or("").trim() != ""
        && existing.source_thread_id.is_some()
    {
        return false;
    }
    case_matches(existing, intent.case_id)
}

fn same_reply(
    existing: &StoredOperation,
    intent: &ReplyIntent<'_>,
    identity: &str,
    thread_id: Option<&str>,
) -> bool {
    if existing.kind != "reply_thread" || existing.agent.trim() != intent.agent.trim() {
        return false;
    }
    if !identity.is_empty() && identity != existing.identity.as_deref().unwrap_or("") {
        return false;
    }
    if intent.body != existing.body.as_deref() {
        return false;
    }
    if existing.subject.is_some() {
        return false;
    }
    let stored = existing
        .source_thread_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if thread_id != stored {
        return false;
    }
    case_matches(existing, intent.case_id)
}

fn case_matches(existing: &StoredOperation, provided: Option<&str>) -> bool {
    match provided.map(str::trim).filter(|value| !value.is_empty()) {
        None => true,
        Some(case_id) => case_id == existing.case_id,
    }
}

fn replay_state(existing: &StoredOperation) -> Result<(), AliasterError> {
    match existing.state.as_str() {
        "preparing" | "sending" => Err(AliasterError::new(
            ErrorCode::InFlight,
            format!("operation is in flight ({})", existing.state),
        )),
        "failed" if existing.error_code.as_deref() == Some("policy_denied") => {
            let (reason, code) = policy_denial(existing.policy_decision.as_deref());
            Err(AliasterError::new(
                ErrorCode::PolicyDenied,
                format!("{code}: {reason}"),
            ))
        }
        _ => Ok(()),
    }
}

fn policy_denial(raw: Option<&str>) -> (String, String) {
    let Some(raw) = raw else {
        return ("send policy denied".to_string(), "deny".to_string());
    };
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return ("send policy denied".to_string(), "deny".to_string());
    };
    let reason = value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("send policy denied")
        .to_string();
    let code = value
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("deny")
        .to_string();
    (reason, code)
}

pub fn thread_for_compare(store: &CaseStore, raw: &str) -> Result<Option<String>, AliasterError> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !is_thread_ref(text) {
        return Ok(Some(text.to_string()));
    }
    match store.resolve_ref(text) {
        Ok(row) if row.kind == "thread" => Ok(Some(row.provider_id)),
        Ok(_) => Ok(None),
        Err(err) if err.code == ErrorCode::MailRefNotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn require_thread_provider(store: &CaseStore, raw: &str) -> Result<String, AliasterError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(AliasterError::new(
            ErrorCode::InvalidArguments,
            "thread_id is required",
        ));
    }
    if !is_thread_ref(text) {
        return Err(AliasterError::new(
            ErrorCode::InvalidMailRef,
            "thread_id must be an opaque thread ref",
        ));
    }
    let row = store.resolve_ref(text)?;
    if row.kind != "thread" {
        return Err(AliasterError::new(
            ErrorCode::InvalidMailRef,
            "thread_id must be an opaque thread ref",
        ));
    }
    Ok(row.provider_id)
}

fn conflict() -> AliasterError {
    AliasterError::new(
        ErrorCode::RequestIdConflict,
        "request_id was already used with different content",
    )
}
