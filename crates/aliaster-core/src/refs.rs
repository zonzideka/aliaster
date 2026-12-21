//! Opaque service-owned message and thread references.

use crate::error::{AliasterError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

use crate::identity::IdentityId;

const REF_HEX_LEN: usize = 32;

/// Opaque `mid_<32 lowercase hex>` handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageRef(String);

impl MessageRef {
    pub fn parse(value: &str) -> Result<Self, AliasterError> {
        let text = value.trim();
        if is_message_ref(text) {
            Ok(Self(text.to_string()))
        } else if text.is_empty() {
            Err(AliasterError::new(
                ErrorCode::InvalidMailRef,
                "message ref is required",
            ))
        } else {
            Err(AliasterError::new(
                ErrorCode::InvalidMailRef,
                "unknown or invalid message ref",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MessageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Opaque `tid_<32 lowercase hex>` handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ThreadRef(String);

impl ThreadRef {
    pub fn parse(value: &str) -> Result<Self, AliasterError> {
        let text = value.trim();
        if is_thread_ref(text) {
            Ok(Self(text.to_string()))
        } else if text.is_empty() {
            Err(AliasterError::new(
                ErrorCode::InvalidMailRef,
                "thread ref is required",
            ))
        } else {
            Err(AliasterError::new(
                ErrorCode::InvalidMailRef,
                "unknown or invalid thread ref",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ThreadRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailRefKind {
    Message,
    Thread,
}

#[derive(Debug, Clone)]
pub struct MailRef {
    pub service_ref: String,
    pub kind: MailRefKind,
    pub provider: String,
    pub provider_id: String,
    pub mailbox_account: Option<String>,
    pub primary_identity_id: Option<IdentityId>,
    pub visible_to_identities: BTreeSet<IdentityId>,
}

pub fn is_message_ref(value: &str) -> bool {
    is_prefixed_hex(value.trim(), "mid_")
}

pub fn is_thread_ref(value: &str) -> bool {
    is_prefixed_hex(value.trim(), "tid_")
}

pub fn is_service_mail_ref(value: &str) -> bool {
    is_message_ref(value) || is_thread_ref(value)
}

pub fn looks_like_provider_mail_id(value: &str) -> bool {
    let text = value.trim();
    if text.is_empty() || is_service_mail_ref(text) {
        return false;
    }
    if is_gmail_hex(text)
        || is_fake_gmail(text)
        || is_fake_himalaya(text)
        || is_rfc_message_id(text)
    {
        return true;
    }
    false
}

fn is_prefixed_hex(text: &str, prefix: &str) -> bool {
    let Some(rest) = text.strip_prefix(prefix) else {
        return false;
    };
    rest.len() == REF_HEX_LEN
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_gmail_hex(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_fake_gmail(text: &str) -> bool {
    fake_prefixed_number(text, "gmsg-") || fake_prefixed_number(text, "gth-")
}

fn is_fake_himalaya(text: &str) -> bool {
    fake_prefixed_number(text, "hmsg-") || fake_prefixed_number(text, "hth-")
}

fn fake_prefixed_number(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_rfc_message_id(text: &str) -> bool {
    let Some(inner) = text
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
    else {
        return false;
    };
    if inner
        .chars()
        .any(|ch| ch.is_whitespace() || ch == '<' || ch == '>')
    {
        return false;
    }
    match inner.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_and_thread_refs_reject_provider_ids() {
        let mid = "mid_0123456789abcdef0123456789abcdef";
        let tid = "tid_0123456789abcdef0123456789abcdef";
        assert!(is_message_ref(mid));
        assert!(is_thread_ref(tid));
        assert!(MessageRef::parse(&format!("  {mid}  ")).is_ok());
        assert!(MessageRef::parse(tid).is_err());
        assert!(ThreadRef::parse("tid_0123456789ABCDEF0123456789ABCDEF").is_err());
        assert!(MessageRef::parse("0123456789abcdef").is_err());
        assert!(looks_like_provider_mail_id("0123456789abcdef"));
        assert!(looks_like_provider_mail_id("gmsg-7"));
        assert!(looks_like_provider_mail_id("hth-3"));
        assert!(looks_like_provider_mail_id("<mi-abc@aliaster.invalid>"));
        assert!(!looks_like_provider_mail_id(mid));
        assert!(!looks_like_provider_mail_id(""));
    }
}
