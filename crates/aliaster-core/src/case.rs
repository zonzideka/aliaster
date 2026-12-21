//! Cross-agent case summary status.

use crate::identity::IdentityId;
use crate::outbox::HiddenTransportAddress;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Waiting,
    Resolved,
    Archived,
}

impl CaseStatus {
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Open | Self::Waiting)
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "open" => Some(Self::Open),
            "waiting" => Some(Self::Waiting),
            "resolved" => Some(Self::Resolved),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Case {
    pub case_id: String,
    pub provider: Option<String>,
    pub identity: Option<String>,
    pub identity_id: Option<IdentityId>,
    pub recipient: Option<String>,
    pub gmail_thread_id: Option<String>,
    pub reverse_alias: Option<HiddenTransportAddress>,
    pub simplelogin_contact_id: Option<i64>,
    pub status: CaseStatus,
    pub agent: Option<String>,
    pub external_ticket: Option<String>,
    pub updated_at: String,
    pub last_message_at: Option<String>,
    pub next_action: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usable_statuses_are_open_and_waiting() {
        assert!(CaseStatus::Open.is_usable());
        assert!(CaseStatus::Waiting.is_usable());
        assert!(!CaseStatus::Resolved.is_usable());
        assert!(!CaseStatus::Archived.is_usable());
        let case = Case {
            case_id: "case_0123456789abcdef0123456789abcdef".to_string(),
            provider: None,
            identity: Some("paper".to_string()),
            identity_id: None,
            recipient: Some("team@paper.design".to_string()),
            gmail_thread_id: None,
            reverse_alias: Some(HiddenTransportAddress::new("ra+paper@example.edu")),
            simplelogin_contact_id: None,
            status: CaseStatus::Open,
            agent: None,
            external_ticket: None,
            updated_at: "2026-11-25T00:00:00Z".to_string(),
            last_message_at: None,
            next_action: None,
        };
        let rendered = format!("{case:?}");
        assert!(rendered.contains("[REDACTED_REVERSE_ALIAS]"));
        assert!(!rendered.contains("ra+paper"));
    }
}
